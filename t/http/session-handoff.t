use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use Digest::SHA qw(sha256);
use Web::Transport::Base64 qw(encode_web_base64url);

my $redirect = 'https://login.example.test/account/app/return';

for my $operation (qw(issue redeem)) {
  Test {
    my $current = shift;
    return $current->are_errors (
      [['session', 'handoff', $operation], {sk_context => 'web-login'}],
      [{method => 'GET', status => 405}, {bearer => undef, status => 401},
       {status => 400, reason => 'Invalid or expired handoff'}],
    );
  } n => 1, name => "/session/handoff/$operation request requirements";
}

for my $contexts (['iphone', 'web-login', 'web'], ['tablet', 'trail-entry', 'trail-session']) {
  my ($client, $source_context, $target_context) = @$contexts;
  Test {
    my $current = shift;
    my $state = 'a' x 43;
    my $verifier = 'b' x ($client eq 'iphone' ? 43 : 128);
    my $login = {sk_context => $source_context};
    my ($code, $session, $account_id);
    my $issue = sub {
      return $current->post (['session', 'handoff', 'issue'], {
        %$login, client_info => perl2json_bytes ({platform => 'ios'}),
      });
    };
    my $redeem = sub {
      return $current->post (['session', 'handoff', 'redeem'], {
        sk_context => $source_context, client_id => $client,
        code => $code, code_verifier => $verifier,
      });
    };
    return $current->post (['session'], $login)->then (sub {
      my $json = $_[0]->{json};
      $login->{sk} = $json->{sk};
      test {
        ok $json->{sk_expires} > time;
        ok $json->{set_sk};
      } $current->c;
      my $params = {
        %$login, server => 'oauth2server', callback_url => 'https://app.example.test/cb',
        handoff_client => $client, handoff_challenge => encode_web_base64url (sha256 $verifier),
        handoff_state => $state,
      };
      return $current->are_errors (
        [['login'], $params],
        [(map { my %p = %$params; delete $p{$_}; +{params => \%p, status => 400} }
              qw(handoff_client handoff_state handoff_challenge)),
         map { +{params => {%$params, %$_}, status => 400} }
             {handoff_challenge => 'short'}, {handoff_challenge => ''}, {handoff_state => ''}, {handoff_client => 'unknown'}],
      )->then (sub { return $current->post (['login'], $params) });
    })->then (sub {
      my $url = Web::URL->parse_string ($_[0]->{json}->{authorization_url});
      return $current->post (['ticket', 'add'], {%$login, ticket => 'trail'})->then (sub {
        return $current->post (['session'], $login);
      })->then (sub {
        my $resumed = $_[0]->{json};
        test { is $resumed->{sk}, $login->{sk}; ok !$resumed->{set_sk}; ok $resumed->{sk_expires} <= time + 601 } $current->c;
        return $current->are_errors (
        [['session', 'handoff', 'issue'], {%$login, client_info => '{}'}],
        [{status => 400}],
        );
      })->then (sub {
        return $current->client_for ($url)->request (url => $url, method => 'POST',
            params => {account_id => $current->generate_id (id => {})});
      });
    })->then (sub {
      my $res = $_[0];
      test { is $res->status, 302 } $current->c;
      my (undef, $query) = split /\?/, $res->header ('Location'), 2;
      return $current->post ("/cb?$query", $login);
    })->then (sub {
      my $json = $_[0]->{json};
      $account_id = $json->{account_id};
      test { ok $json->{has_handoff}; like $account_id, qr{\A[1-9][0-9]*\z} } $current->c;
      return $current->post (['info'], {%$login, with_tickets => 1})->then (sub {
        my $info = $_[0]->{json};
        test { is $info->{account_id}, $account_id; ok $info->{tickets}->{trail} } $current->c;
      });

    })->then ($issue)->then (sub {
      my $json = $_[0]->{json};
      $code = $json->{code};
      test {
        is $json->{redirect_uri}, $redirect;
        is $json->{state}, $state;
        like $code, qr{\A[A-Za-z0-9_-]{43}\z};
      } $current->c;
      return $redeem->();
    })->then (sub {
      $session = {sk_context => $target_context, sk => $_[0]->{json}->{sk}};
      test { isnt $session->{sk}, $login->{sk} } $current->c;
      return $current->post (['info'], $session);
    })->then (sub {
      my $json = $_[0]->{json};
      test { is $json->{account_id}, $account_id } $current->c;
      return $current->post (['session', 'get'], {%$session, use_sk => 1});
    })->then (sub {
      my %history = map { $_->{sk_context} => $_ } @{$_[0]->{json}->{items}};
      my $source = $history{$source_context};
      my $target = $history{$target_context};
      test {
        is $source->{log_data}->{login_method}, 'oauth';
        is $target->{log_data}->{source_session_id}, $source->{session_id};
        isnt $target->{session_id}, $source->{session_id};
        is $target->{log_data}->{service_name}, 'oauth2server';
        is_deeply $target->{log_data}->{client_info}, {platform => 'ios'};
      } $current->c;
      return $current->are_errors (
        [['session', 'handoff', 'redeem'], {sk_context => $source_context, client_id => $client,
                                            code => $code, code_verifier => $verifier}],
        [{status => 400}],
      );
    });
  } n => 23, name => "OAuth callback and handoff from $source_context to $target_context";
}

RUN;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
