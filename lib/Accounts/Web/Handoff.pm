package Accounts::Web::Handoff;
use strict;
use warnings;
use Time::HiRes qw(time);
use Digest::SHA qw(sha256 sha256_hex);
use Web::Transport::Base64 qw(encode_web_base64url);
use Crypt::PRNG qw(random_bytes);
use Dongry::Type;
use JSON::PS;
use Promise;

# These records intentionally have no session_id or top-level account_id.
# They cannot be resumed as ordinary Accounts sessions.

sub client ($$$) {
  my ($class, $app, $id) = @_;
  my $clients = $app->config->get ('handoff_clients') || {};
  return undef unless defined $id and length $id;
  my $c = $clients->{$id};
  return undef unless ref $c eq 'HASH';
  return undef unless ($c->{redirect_uri} // '') =~ m{\Ahttps://[a-z0-9.-]+/[A-Za-z0-9/_-]+\z};
  return undef unless length ($c->{source_context} // '');
  return undef unless length ($c->{target_context} // '') and
                $c->{target_context} ne $c->{source_context};
  return undef unless length ($c->{source_context}) <= 31 and length ($c->{target_context}) <= 31;
  return undef unless ref $c->{providers} eq 'ARRAY' and @{$c->{providers}};
  return $c;
}

sub requested ($$) {
  my ($class, $app) = @_;
  return scalar grep { defined $app->bare_param ($_) }
      qw(handoff_client handoff_state handoff_challenge);
}

# Called only while starting a fresh, unauthenticated login.
sub prepare ($$$$$) {
  my ($class, $app, $session_data, $sk_context, $provider) = @_;
  my $id = $app->bare_param ('handoff_client');
  return undef unless defined $id;
  my $c = $class->client ($app, $id);
  my $challenge = $app->bare_param ('handoff_challenge') // '';
  my $state = $app->bare_param ('handoff_state') // '';
  return undef unless $c
      and $c->{source_context} eq $sk_context
      and $challenge =~ /\A[A-Za-z0-9_-]{43}\z/
      and $state =~ /\A[A-Za-z0-9_-]{32,128}\z/
      and grep { $_ eq $provider } @{$c->{providers} || []};
  return $session_data->{action}->{handoff_request} = {
    client => $id, challenge => $challenge, state => $state,
    redirect_uri => $c->{redirect_uri}, expires => time + 600,
  };
}

sub verified ($$) {
  my ($class, $data) = @_;
  my $action = $data->{action} || {};
  return undef unless ($action->{operation} // '') eq 'login'
      and defined $data->{account_id};
  my $request = $action->{handoff_request} or return undef;
  delete $request->{awaiting_selection};
  $data->{handoff_request} = $request;
  $request->{verified_account_id} = $data->{account_id};
  $request->{authentication} = {
    method => $action->{endpoint}, provider => $action->{server} // $action->{endpoint},
    login_time => $data->{login_time},
  };
  return $request;
}

sub invalid ($$) {
  $_[1]->throw_error_json ({reason => 'Invalid or expired handoff'});
}

sub account ($$$$) {
  my ($class, $app, $tr, $id) = @_;
  $class->invalid ($app) unless defined $id and "$id" =~ /\A[1-9][0-9]*\z/;
  return $tr->select ('account', {
    account_id => Dongry::Type->serialize ('text', $id),
    user_status => 1, admin_status => 1,
  }, fields => ['account_id'], source_name => 'master', lock => 'update')->then (sub {
    my $account = $_[0]->first;
    $class->invalid ($app) unless $account;
  });
}

sub main ($$$) {
  my ($class, $app, $operation) = @_;
  $app->requires_request_method ({POST => 1});
  $app->requires_api_key;
  $app->http->set_response_header ('Cache-Control' => 'no-store');
  return $app->send_error (404) unless $operation eq 'issue' or $operation eq 'redeem';
  my $tr;
  return $app->db->transaction->then (sub {
    $tr = $_[0];
    return $operation eq 'issue' ? $class->issue ($app, $tr) : $class->redeem ($app, $tr);
  })->then (sub {
    my $result = $_[0];
    return $tr->commit->then (sub { $app->send_json ($result) });
  })->catch (sub {
    my $error = $_[0];
    return Promise->reject ($error) unless $tr;
    return $tr->rollback->then (sub { die $error });
  });
}

sub issue ($$$) {
  my ($class, $app, $tr) = @_;
  my $raw = $app->bare_param ('client_info');
  $class->invalid ($app) unless defined $raw and length $raw <= 1024;
  my $info = json_bytes2perl $raw;
  $class->invalid ($app) unless ref $info eq 'HASH';
  # resume_session uses SELECT ... FOR UPDATE on this transaction.  Keep
  # that lock until both the consumed request and new grant are committed.
  return Accounts::Web->resume_session ($app, $tr)->then (sub {
    my $source = $_[0];
    $class->invalid ($app) unless $source;
    my $data = $source->get ('data');
    my $request = $data->{handoff_request} || {};
    my $c = $class->client ($app, $request->{client});
    my $auth = $request->{authentication};
    $class->invalid ($app) unless $c and ref $auth eq 'HASH'
        and defined $data->{account_id}
        and ($request->{verified_account_id} // '') eq $data->{account_id}
        and $c->{source_context} eq $source->get ('sk_context')
        and $c->{redirect_uri} eq ($request->{redirect_uri} // '')
        and ($request->{expires} // 0) > time
        and ($auth->{login_time} // 0) == ($data->{login_time} // -1)
        and grep { $_ eq ($auth->{provider} // '') } @{$c->{providers} || []};
    return $class->account ($app, $tr, $data->{account_id})->then (sub {
      my $code = encode_web_base64url random_bytes (32);
      my $now = time;
      $class->invalid ($app) unless $request->{expires} > $now and $source->get ('expires') > $now;
      my $expires = $now + 60;
      my $grant = {
        (map { $_ => $request->{$_} } qw(client challenge redirect_uri authentication)),
        source_session_id => $data->{session_id}, account_id => $data->{account_id},
        target_context => $c->{target_context}, client_info => $info,
        ($data->{no_email} ? (no_email => 1) : ()),
      };
      delete $data->{handoff_request};
      delete $data->{$auth->{provider}};
      return $tr->update ('session', {data => Dongry::Type->serialize ('json', $data)}, where => {sk => $source->get ('sk')}, source_name => 'master')->then (sub {
        return $tr->insert ('session', [{
          sk => 'h1'.sha256_hex ($code).('0' x 34), sk_context => $c->{source_context},
          created => $now, expires => $expires,
          data => Dongry::Type->serialize ('json', {handoff => $grant}),
        }], source_name => 'master');
      })->then (sub {
        return {code => $code, state => $request->{state}, redirect_uri => $c->{redirect_uri}};
      });
    });
  });
}

sub redeem ($$$) {
  my ($class, $app, $tr) = @_;
  my $id = $app->bare_param ('client_id');
  my $c = $class->client ($app, $id);
  my $code = $app->bare_param ('code') // '';
  my $verifier = $app->bare_param ('code_verifier') // '';
  $class->invalid ($app) unless $c and $code =~ /\A[A-Za-z0-9_-]{43}\z/
      and $verifier =~ /\A[A-Za-z0-9._~-]{43,128}\z/
      and ($app->bare_param ('sk_context') // '') eq $c->{source_context};
  my $key = 'h1'.sha256_hex ($code).('0' x 34);
  return $tr->select ('session', {
    sk => $key, sk_context => $c->{source_context}, expires => {'>', time},
  }, source_name => 'master', lock => 'update')->then (sub {
    my $row = $_[0]->first_as_row;
    $class->invalid ($app) unless $row and $row->get ('expires') > time;
    my $g = $row->get ('data')->{handoff} || {};
    $class->invalid ($app) unless ($g->{client} // '') eq $id
        and ref $g->{client_info} eq 'HASH'
        and ($g->{target_context} // '') eq $c->{target_context}
        and ($g->{redirect_uri} // '') eq $c->{redirect_uri}
        and ($g->{challenge} // '') eq encode_web_base64url (sha256 ($verifier))
        and ref $g->{authentication} eq 'HASH'
        and grep { $_ eq ($g->{authentication}->{provider} // '') } @{$c->{providers}};
    my $audit = {
      source_operation => 'session/handoff',
      login_method => $g->{authentication}->{method},
      ($g->{authentication}->{method} eq 'oauth' ? (service_name => $g->{authentication}->{provider}) : ()),
      source_session_id => $g->{source_session_id},
      client_info => $g->{client_info},
    };
    return $class->account ($app, $tr, $g->{account_id})->then (sub {
      # A lock wait on the account can outlast the code.
      $class->invalid ($app) unless $row->get ('expires') > time;
      return Accounts::Web->create_session ($app, $tr,
        sk_context => $c->{target_context},
        data => {account_id => $g->{account_id}, login_time => $g->{authentication}->{login_time},
                 handoff_audit => $audit, ($g->{no_email} ? (no_email => 1) : ())});
    })->then (sub {
      my $session = $_[0];
      return Accounts::Web->write_session_log ($app, $session, time, force => 1, db => $tr)->then (sub {
        return $tr->delete ('session', {sk => $key, sk_context => $c->{source_context}}, source_name => 'master');
      })->then (sub {
        return {sk => $session->get ('sk'), sk_expires => $session->get ('expires'), set_sk => 1};
      });
    });
  });
}
1;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
Affero General Public License for more details.

You does not have received a copy of the GNU Affero General Public
License along with this program, see <https://www.gnu.org/licenses/>.

=cut
