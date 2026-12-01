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
        return $t->post ([qw(session get)], {%{$f->{source}}, use_sk => 1})->then (sub {
          return $t->post ([qw(session delete)], {session_sk_context => 'web-login', session_id => $_[0]->{json}->{items}->[0]->{session_id}});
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
      return $t->are_errors ([$redeem, $params], [{status => 400, reason => 'Invalid or expired handoff'}]);
    });
  } n => ($condition eq 'valid' ? 4 : 1), name => "Redeem a $condition grant";
}
RUN;
