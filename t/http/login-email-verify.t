use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use HandoffTest qw(login_fixture);

Test {
  my $t = shift;
  my ($f, $secret, $expires);
  return login_fixture ($t, 'email', 1)->then (sub {
    $f = shift;
    return $t->post ([qw(login email request)], {%{$f->{source}}, addr => $f->{addr}});
  })->then (sub {
    my $json = $_[0]->{json};
    $secret = $json->{secret_number};
    $expires = $json->{secret_expires};
    return $t->are_errors ([[qw(login email verify)], {%{$f->{source}}, addr => $f->{addr}, secret_number => 'incorrect'}],
                           [{status => 400, reason => 'Invalid secret number'}]);
  })->then (sub {
    # Use the public expiry timestamp and ordinary session. No test-only clock or SQL.
    return promised_sleep ($expires - time + 2);
  })->then (sub {
    return $t->are_errors ([[qw(login email verify)], {%{$f->{source}}, addr => $f->{addr}, secret_number => $secret}],
                           [{status => 400, reason => 'Expired secret number'}]);
  })->then (sub {
    return $t->post ([qw(login email request)], {%{$f->{source}}, addr => $f->{addr}});
  })->then (sub {
    return $t->post ([qw(login email verify)], {%{$f->{source}}, addr => $f->{addr}, secret_number => $_[0]->{json}->{secret_number}});
  })->then (sub {
    my $id = $_[0]->{json}->{account_id};
    test { is $id, $f->{ids}->[0] } $t->c;
  });
} n => 3, timeout => 660, name => 'Incorrect, expired and newly requested email codes';
RUN;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
