use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use HandoffTest qw(login_fixture fresh_attempt authenticate issue_code redeem_params);

for my $failure (qw(interrupted issuance-response redemption-response expired)) {
  Test {
    my $t = shift;
    my ($first, $next);
    return login_fixture ($t, 'oauth', 1)->then (sub {
      $first = shift;
      if ($failure eq 'interrupted') {
        return $t->post (['login'], {%{$first->{source}}, server => 'oauth2server',
            callback_url => 'https://app.example.test/cb', handoff_client => 'iphone',
            handoff_state => $first->{state}, handoff_challenge => 'a' x 43});
      }
      return authenticate ($t, $first)->then (sub { return issue_code ($t, $first) })->then (sub {
        # Drop the successful response at the client boundary.
        return if $failure eq 'issuance-response';
        my $params = redeem_params ($first, shift);
        return $t->post ([qw(session handoff redeem)], $params) if $failure eq 'redemption-response';
        return (promised_sleep 61)->then (sub {
          return $t->are_errors ([[qw(session handoff redeem)], $params], [{status => 400}]);
        });
      });
    })->then (sub {
      return fresh_attempt ($t, $first);
    })->then (sub {
      $next = shift;
      test {
        isnt $next->{source}->{sk}, $first->{source}->{sk};
        isnt $next->{state}, $first->{state};
        isnt $next->{verifier}, $first->{verifier};
      } $t->c;
      return authenticate ($t, $next);
    })->then (sub { return issue_code ($t, $next) })->then (sub {
      return $t->post ([qw(session handoff redeem)], redeem_params ($next, shift));
    })->then (sub {
      return $t->post (['info'], {sk_context => 'web', sk => $_[0]->{json}->{sk}});
    })->then (sub {
      my $id = $_[0]->{json}->{account_id};
      test { is $id, $first->{ids}->[0] } $t->c;
    });
  } n => ($failure eq 'expired' ? 5 : 4), name => "Fresh login after $failure";
}
RUN;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
