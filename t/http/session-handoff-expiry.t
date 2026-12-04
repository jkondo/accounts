use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use HandoffTest qw(login_fixture authentication_submission authenticate issue_params);

for my $earlier_session (0, 1) {
  Test {
    my $t = shift;
    my ($f, $start, $expires);
    return login_fixture ($t, 'oauth', 1)->then (sub {
      $f = shift;
      return unless $earlier_session;
      # Start once without completing login. The source keeps this earlier
      # deadline when a second, fresh handoff request starts on the same key.
      return authentication_submission ($t, $f)->then (sub {
        return promised_sleep 30;
      });
    })->then (sub {
      $start = time;
      return authenticate ($t, $f);
    })->then (sub {
      my $login = $_[0]->{json};
      test { ok $login->{has_handoff}; is $login->{account_id}, $f->{ids}->[0] } $t->c;
      return $t->post (['session'], $f->{source});
    })->then (sub {
      my $session = $_[0]->{json};
      $expires = $session->{sk_expires};
      test {
        is $session->{sk}, $f->{source}->{sk};
        ok !$session->{set_sk};
        ok $expires > time;
        if ($earlier_session) {
          ok $expires < $start + 590, 'source expires before the second request';
        } else {
          ok $expires >= $start + 599 && $expires <= time + 601, 'request caps the normal session at 600 seconds';
        }
      } $t->c;
      return promised_sleep ($expires - time + 2);
    })->then (sub {
      return $t->are_errors ([[qw(session handoff issue)], issue_params ($f)],
                             [{status => 400, reason => 'Invalid or expired handoff'}]);
    })->then (sub {
      my $now = time;
      test {
        ok $now > $expires, 'actually attempted issuance after expiration';
        ok $now < $start + 600, 'second request still within its 600-second lifetime' if $earlier_session;
      } $t->c;
      return $t->post (['session'], $f->{source});
    })->then (sub {
      my $after = $_[0]->{json};
      test { ok $after->{set_sk}; isnt $after->{sk}, $f->{source}->{sk}, 'expired session cannot be resumed' } $t->c;
    });
  } n => ($earlier_session ? 11 : 10), timeout => 690,
    name => ($earlier_session ? 'Source session expires before a fresh handoff request' : 'Issuance after the 600-second handoff window');
}

RUN;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
