use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use HandoffTest qw(login_fixture authenticate issue_params issue_code redeem_params);

for my $method (qw(email oauth)) {
  for my $count (1, 2) {
    Test {
      my $t = shift;
      my ($f, $target, $expected);
      return login_fixture ($t, $method, $count)->then (sub {
        $f = shift;
        $expected = $f->{ids}->[-1];
        return authenticate ($t, $f);
      })->then (sub {
        my $result = $_[0]->{json};
        test { is !!$result->{needs_account_selection}, !!($count > 1) } $t->c;
        return $result unless $count > 1;
        test { is_deeply [sort map { $_->{account_id} } @{$result->{accounts}}], [sort @{$f->{ids}}] } $t->c;
        return $t->are_errors ([[qw(session handoff issue)], issue_params ($f)], [{status => 400}])->then (sub {
          return $t->are_errors ([[qw(login continue)], {%{$f->{source}}, selected_account_id => '0'}], [{status => 400}]);
        })->then (sub {
          return $t->post ([qw(login continue)], {%{$f->{source}}, selected_account_id => $expected});
        })->then (sub { return $_[0]->{json} });
      })->then (sub {
        my $json = shift;
        test { ok $json->{has_handoff}; is $json->{account_id}, $expected } $t->c;
        return issue_code ($t, $f);
      })->then (sub {
        return $t->post ([qw(session handoff redeem)], redeem_params ($f, shift));
      })->then (sub {
        $target = {sk => $_[0]->{json}->{sk}, sk_context => 'web'};
        return $t->post (['info'], $target);
      })->then (sub {
        my $json = $_[0]->{json};
        test { is $json->{account_id}, $expected; is $json->{terms_version}, 0; ok !$json->{needs_account_selection} } $t->c;
        return $t->post (['agree'], {%$target, version => 2});
      })->then (sub {
        return $t->post (['info'], $target);
      })->then (sub {
        my $json = $_[0]->{json};
        test { is $json->{account_id}, $expected; is $json->{terms_version}, 2 } $t->c;
      });
    } n => ($count == 1 ? 8 : 11), name => "$method handoff with $count eligible account(s)";
  }
}
RUN;
