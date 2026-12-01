package HandoffTest;
use strict;
use warnings;
use Tests;
use Digest::SHA qw(sha256);
use MIME::Base64 qw(encode_base64url);
use Crypt::PRNG qw(random_bytes);
use Exporter 'import';
our @EXPORT_OK = qw(login_fixture fresh_attempt authenticate issue_params redeem_params issue_code);

sub login_fixture {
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

sub fresh_attempt {
  my ($t, $account) = @_;
  my $f = {%$account, verifier => encode_base64url (random_bytes 32),
           state => encode_base64url (random_bytes 32)};
  return $t->post (['session'], {sk_context => 'web-login'})->then (sub {
    $f->{source} = {sk_context => 'web-login', sk => $_[0]->{json}->{sk}};
    return $f;
  });
}

sub authenticate {
  my ($t, $f) = @_;
  my $params = {%{$f->{source}}, handoff_client => 'iphone', handoff_state => $f->{state},
                handoff_challenge => encode_base64url (sha256 $f->{verifier})};
  if ($f->{method} eq 'email') {
    return $t->post ([qw(login email request)], {%$params, addr => $f->{addr}, source_ipaddr => $f->{external_id}})->then (sub {
      my $secret = $_[0]->{json}->{secret_number} // die "No test email";
      return $t->post ([qw(login email verify)], {%{$f->{source}}, addr => $f->{addr}, secret_number => $secret});
    });
  }
  return $t->post (['login'], {%$params, server => 'oauth2server', callback_url => 'https://app.example.test/cb'})->then (sub {
    my $url = Web::URL->parse_string ($_[0]->{json}->{authorization_url});
    return $t->client_for ($url)->request (method => 'POST', url => $url, params => {account_id => $f->{external_id}});
  })->then (sub {
    my (undef, $query) = split /\?/, $_[0]->header ('Location'), 2;
    return $t->post ("/cb?$query", $f->{source});
  });
}
sub issue_params { return {%{$_[0]->{source}}, client_info => '{"platform":"ios"}'} }
sub redeem_params {
  my ($f, $code) = @_;
  return {sk_context => 'web-login', client_id => 'iphone', code => $code, code_verifier => $f->{verifier}};
}
sub issue_code {
  my ($t, $f) = @_;
  return $t->post ([qw(session handoff issue)], issue_params ($f))->then (sub { return $_[0]->{json}->{code} });
}
1;
