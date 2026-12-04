package HandoffTest;
use strict;
use warnings;
use Tests;
use Digest::SHA qw(sha256);
use Web::Transport::Base64 qw(encode_web_base64url);
use Crypt::PRNG qw(random_bytes);
sub import ($;@) {
  my $from = shift;
  my $to = caller;
  no strict 'refs';
  for (@_) {
    my $code = $from->can ($_) or die "Unknown test helper: $_";
    *{$to . '::' . $_} = $code;
  }
}

sub login_fixture ($$$) {
  my ($t, $method, $count) = @_;
  my $f = {method => $method, addr => $t->generate_email_addr ('addr', {}),
           external_id => $t->generate_id ('external', {}), ids => []};
  return (promised_for {
    my $name = 'member' . $_[0];
    return $t->create_session ($name, {account => 1})->then (sub {
      push @{$f->{ids}}, $t->o ($name)->{account}->{account_id};
      if ($method eq 'email') {
        return $t->post ([qw(email input)], {addr => $f->{addr}}, session => $name)->then (sub {
          return $t->post ([qw(email verify)], {key => $_[0]->{json}->{key}}, session => $name);
        });
      }
      return $t->post ([qw(link add)], {server => 'oauth2server', linked_id => $f->{external_id}}, session => $name);
    });
  } [1..$count])->then (sub {
    return fresh_attempt ($t, $f);
  });
}

sub fresh_attempt ($$) {
  my ($t, $account) = @_;
  my $f = {%$account, verifier => encode_web_base64url (random_bytes 32),
           state => encode_web_base64url (random_bytes 32)};
  return $t->post (['session'], {sk_context => 'web-login'})->then (sub {
    $f->{source} = {sk_context => 'web-login', sk => $_[0]->{json}->{sk}};
    return $f;
  });
}

sub authentication_submission ($$) {
  my ($t, $f) = @_;
  my $params = {%{$f->{source}}, handoff_client => 'iphone', handoff_state => $f->{state},
                handoff_challenge => encode_web_base64url (sha256 $f->{verifier})};
  my $source = {%{$f->{source}}, source_ua => 'login-browser', source_ipaddr => '192.0.2.1'};
  if ($f->{method} eq 'email') {
    return $t->post ([qw(login email request)], {%$params, addr => $f->{addr}, source_ipaddr => $f->{external_id}})->then (sub {
      my $secret = $_[0]->{json}->{secret_number} // die "No test email";
      return [[qw(login email verify)], {%$source, addr => $f->{addr}, secret_number => $secret}];
    });
  }
  return $t->post (['login'], {%$params, server => 'oauth2server', callback_url => 'https://app.example.test/cb'})->then (sub {
    my $url = Web::URL->parse_string ($_[0]->{json}->{authorization_url});
    return $t->client_for ($url)->request (method => 'POST', url => $url, params => {account_id => $f->{external_id}});
  })->then (sub {
    my (undef, $query) = split /\?/, $_[0]->header ('Location'), 2;
    return ["/cb?$query", $source];
  });
}
sub authenticate ($$) {
  my ($t, $f) = @_;
  return authentication_submission ($t, $f)->then (sub { return $t->post (@{$_[0]}) });
}
sub issue_params ($) { return {%{$_[0]->{source}}, client_info => '{"platform":"ios"}'} }
sub redeem_params ($$) {
  my ($f, $code) = @_;
  return {sk_context => 'web-login', client_id => 'iphone', code => $code, code_verifier => $f->{verifier}};
}
sub issue_code ($$) {
  my ($t, $f) = @_;
  return $t->post ([qw(session handoff issue)], issue_params ($f))->then (sub { return $_[0]->{json}->{code} });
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
