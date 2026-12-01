use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use HandoffTest qw(login_fixture issue_params);

Test {
  my $t = shift;
  return login_fixture ($t, 'email', 1)->then (sub {
    my $f = shift;
    my $params = {%{$f->{source}}, addr => $f->{addr}, handoff_client => 'iphone',
                  handoff_state => $f->{state}, handoff_challenge => 'c' x 43};
    return $t->are_errors ([[qw(login email request)], $params], [
      {params => {%$params, addr => ''}, status => 400, reason => 'Bad email address'},
      {params => {%$params, handoff_state => ''}, status => 400, reason => 'Invalid handoff request'},
    ])->then (sub {
      return $t->post ([qw(login email request)], $params);
    })->then (sub {
      my $res = $_[0]->{json};
      test { ok $res->{should_send_email}; like $res->{secret_number}, qr/^[0-9]{8}$/ } $t->c;
      return $t->are_errors ([[qw(session handoff issue)], issue_params ($f)], [{status => 400}]);
    });
  });
} n => 4, name => 'Start email handoff and wait for verification';
RUN;
