use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use Digest::SHA qw(sha256);
use Web::Transport::Base64 qw(encode_web_base64url);

for my $approve (0, 1) {
  Test {
    my $current = shift;
    my $login = {sk_context => 'web-login'};
    my $state = 's' x 43;
    my $verifier = 'v' x 43;
    my $callback = Web::URL->parse_string ('/handoff-callback', $current->{servers_data}->{cs_client_url});
    my $issue = [qw(session handoff issue)];
    my ($oauth_state, $account_id);
    return $current->create_browser (1 => {})->then (sub {
      return $current->post (['session'], $login);
    })->then (sub {
      $login->{sk} = $_[0]->{json}->{sk};
      return $current->post (['login'], {
        %$login, server => 'oauth2server', callback_url => $callback->stringify,
        handoff_client => 'iphone', handoff_state => $state,
        handoff_challenge => encode_web_base64url (sha256 $verifier),
      });
    })->then (sub {
      my $json = $_[0]->{json};
      $oauth_state = $json->{callback_state};
      return $current->b (1)->go (Web::URL->parse_string ($json->{authorization_url}));
    })->then (sub {
      return $current->b (1)->execute (q{return !!document.querySelector('form [type=submit]')});
    })->then (sub {
      my $has_form = $_[0]->json->{value};
      test { ok $has_form, 'provider showed its authorization form' } $current->c;
      if (!$approve) {
        # Leave the form without authenticating. Also check the OAuth error
        # callback used by providers that report a denial instead of closing.
        return $current->b (1)->go (Web::URL->parse_string ('about:blank'))->then (sub {
          return $current->are_errors ([['cb'], {%$login, state => $oauth_state, error => 'access_denied'}],
                                       [{status => 400, reason => 'No |code|'}]);
        })->then (sub {
          return $current->are_errors ([$issue, {%$login, client_info => '{}'}], [{status => 400}]);
        });
      }
      return $current->b (1)->execute (q{
        setTimeout (() => document.querySelector ('form [type=submit]').click (), 0);
      })->then (sub {
        return promised_wait_until {
          return $current->b (1)->url->then (sub {
            return $_[0]->get_origin->to_ascii eq $callback->get_origin->to_ascii &&
                   $_[0]->path eq $callback->path;
          });
        } timeout => 34;
      })->then (sub {
        return $current->b (1)->url;
      })->then (sub {
        return $current->post ('/cb?' . $_[0]->query, $login);
      })->then (sub {
        my $json = $_[0]->{json};
        $account_id = $json->{account_id};
        test { ok $json->{has_handoff}; ok defined $account_id } $current->c;
      })->then (sub {
        return $current->post ($issue, {%$login, client_info => '{}'});
      })->then (sub {
        my $grant = $_[0]->{json};
        test {
          is $grant->{state}, $state;
          is $grant->{redirect_uri}, 'https://login.example.test/account/app/return';
        } $current->c;
        return $current->post ([qw(session handoff redeem)], {
          sk_context => 'web-login', client_id => 'iphone',
          code => $grant->{code}, code_verifier => $verifier,
        });
      })->then (sub {
        return $current->post (['info'], {sk_context => 'web', sk => $_[0]->{json}->{sk}});
      })->then (sub {
        my $info = $_[0]->{json};
        test { is $info->{account_id}, $account_id, 'same account in ordinary session' } $current->c;
      });
    });
  } n => ($approve ? 6 : 3), browser => 1,
    name => ($approve ? 'OAuth approval and handoff' : 'Leaving the OAuth form without approval');
}

RUN;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
