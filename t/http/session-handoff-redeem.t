use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use HandoffTest qw(login_fixture authenticate issue_code redeem_params);
my $redeem = [qw(session handoff redeem)];

for my $condition (qw(valid expired revoked disabled)) {
  Test {
    my $t = shift;
    my ($f, $params);
    return login_fixture ($t, 'oauth', 1)->then (sub {
      $f = shift;
      return authenticate ($t, $f);
    })->then (sub { return issue_code ($t, $f) })->then (sub {
      $params = redeem_params ($f, shift);
      if ($condition eq 'expired') {
        return promised_sleep 61;
      } elsif ($condition eq 'revoked') {
        return $t->post (['info'], $f->{source})->then (sub {
          my $source_info = $_[0]->{json};
          test { ok !defined $source_info->{account_id}, 'Issuance itself revoked the source session' } $t->c;
        });
      } elsif ($condition eq 'disabled') {
        return $t->post ([qw(account admin_status)], {account_id => $f->{ids}->[0], admin_status => 2});
      }
      return $t->are_errors ([$redeem, {%$params, code_verifier => 'x' x 43}], [{status => 400}])->then (sub {
        return $t->post ($redeem, $params);
      })->then (sub {
        my $sk = $_[0]->{json}->{sk};
        test { ok $sk; isnt $sk, $f->{source}->{sk} } $t->c;
      });
    })->then (sub {
      if ($condition eq 'revoked') {
        return $t->post ($redeem, $params)->then (sub {
          return $t->post (['info'], {sk_context => 'web', sk => $_[0]->{json}->{sk}});
        })->then (sub {
          my $successor = $_[0]->{json};
          test { is $successor->{account_id}, $f->{ids}->[0]; ok $successor->{no_email} } $t->c;
        });
      }
      return $t->are_errors ([$redeem, $params], [{status => 400, reason => 'Invalid or expired handoff'}]);
    });
  } n => ($condition eq 'valid' ? 4 : $condition eq 'revoked' ? 3 : 1), name => "Redeem a $condition grant";
}
Test {
  my $t = shift;
  my ($f, $issued, $never_issued);
  return login_fixture ($t, 'oauth', 1)->then (sub {
    $f = shift;
    return authenticate ($t, $f);
  })->then (sub { return issue_code ($t, $f) })->then (sub {
    $issued = shift;
    $never_issued = ('Ab9-_' x 8) . 'YwA';
    test {
      is length $issued, 43, 'issued code has the boundary length';
      like $issued, qr/\A[A-Za-z0-9_-]+\z/, 'issued code contains only permitted characters';
      like $never_issued, qr/\A[A-Za-z0-9_-]{43}\z/, 'unknown code passes the same format check';
      isnt $never_issued, $issued;
    } $t->c;
    return $t->are_errors ([$redeem, redeem_params ($f, $never_issued)],
                           [{status => 400, reason => 'Invalid or expired handoff'}]);
  })->then (sub {
    return $t->post ($redeem, redeem_params ($f, $issued));
  })->then (sub {
    return $t->post (['info'], {sk_context => 'web', sk => $_[0]->{json}->{sk}});
  })->then (sub {
    my $id = $_[0]->{json}->{account_id};
    test { is $id, $f->{ids}->[0], 'the real code still redeems for the expected account' } $t->c;
    # The code is still well-formed, but its grant was consumed by redemption.
    return $t->are_errors ([$redeem, redeem_params ($f, $issued)],
                           [{status => 400, reason => 'Invalid or expired handoff'}]);
  });
} n => 7, name => 'Redeem distinguishes valid code syntax from a live grant';

RUN;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
