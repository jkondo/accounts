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
      (map { +{params => {%$params, %$_}, status => 400, reason => 'Invalid handoff request'} }
           {handoff_state => ''}, {handoff_challenge => ''}, {handoff_challenge => 'short'},
           {handoff_client => 'unknown'}),
      (map { my %copy = %$params; delete $copy{$_}; +{params => \%copy, status => 400, reason => 'Invalid handoff request'} }
           qw(handoff_client handoff_state handoff_challenge)),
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

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
