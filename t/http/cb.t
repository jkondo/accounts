use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;

Test {
  my $current = shift;
  return $current->client->request (path => ['cb'])->then (sub {
    my $res = $_[0];
    test {
      is $res->status, 405;
    } $current->c;
  });
} n => 1, name => '/cb GET';

Test {
  my $current = shift;
  return $current->client->request (path => ['cb'], method => 'POST')->then (sub {
    my $res = $_[0];
    test {
      is $res->status, 401;
    } $current->c;
  });
} n => 1, name => '/cb no auth';

Test {
  my $current = shift;
  return $current->post (['cb'], {})->then (sub { test { ok 0 } $current->c }, sub {
    my $result = $_[0];
    test {
      is $result->{status}, 400;
      is $result->{json}->{reason}, 'Bad session';
      ok ! $result->{json}->{need_reload};
      is $result->{json}->{error_for_dev}, '/cb bad session';
    } $current->c;
  });
} n => 4, name => '/cb bad session';

Test {
  my $current = shift;
  return $current->create_session (1)->then (sub {
    return $current->post (['cb'], {}, session => 1);
  })->then (sub { test { ok 0 } $current->c }, sub {
    my $result = $_[0];
    test {
      is $result->{status}, 400;
      is $result->{json}->{reason}, 'Bad callback call';
      ok ! $result->{json}->{need_reload};
    } $current->c;
  });
} n => 3, name => '/cb not in flow';

Test {
  my $current = shift;
  return $current->post (['cb'], {
    sk => rand,
  })->then (sub { test { ok 0 } $current->c }, sub {
    my $result = $_[0];
    test {
      is $result->{status}, 400;
      is $result->{json}->{reason}, 'Bad session';
      ok ! $result->{json}->{need_reload};
      is $result->{json}->{error_for_dev}, '/cb bad session';
    } $current->c;
  });
} n => 4, name => '/cb bad session, bad sk only';

Test {
  my $current = shift;
  return $current->post (['cb'], {
    sk => rand,
    state => rand,
  })->then (sub { test { ok 0 } $current->c }, sub {
    my $result = $_[0];
    test {
      is $result->{status}, 400;
      is $result->{json}->{reason}, 'Bad session';
      ok ! $result->{json}->{need_reload};
      is $result->{json}->{error_for_dev}, '/cb bad session';
    } $current->c;
  });
} n => 4, name => '/cb bad session, bad sk and state';

Test {
  my $current = shift;
  return $current->post (['cb'], {
    sk => undef,
    state => rand,
  })->then (sub { test { ok 0 } $current->c }, sub {
    my $result = $_[0];
    test {
      is $result->{status}, 400;
      is $result->{json}->{reason}, 'Bad session';
      ok $result->{json}->{need_reload};
      is $result->{json}->{error_for_dev}, '/cb bad session';
    } $current->c;
  });
} n => 4, name => '/cb state only';

Test {
  my $current = shift;
  return $current->post (['cb'], {
    sk => undef,
    state => rand,
    reloaded => 1,
  })->then (sub { test { ok 0 } $current->c }, sub {
    my $result = $_[0];
    test {
      is $result->{status}, 400;
      is $result->{json}->{reason}, 'Bad session';
      ok ! $result->{json}->{need_reload};
      is $result->{json}->{error_for_dev}, '/cb bad session';
    } $current->c;
  });
} n => 4, name => '/cb state only, reloaded';

Test {
  my $current = shift;
  return $current->post (['cb'], {
    sk => rand,
    state => rand,
    reloaded => 1,
  })->then (sub { test { ok 0 } $current->c }, sub {
    my $result = $_[0];
    test {
      is $result->{status}, 400;
      is $result->{json}->{reason}, 'Bad session';
      ok ! $result->{json}->{need_reload};
      is $result->{json}->{error_for_dev}, '/cb bad session';
    } $current->c;
  });
} n => 4, name => '/cb bad session, reloaded';

Test {
  my $t = shift;
  my $source = {sk_context => 'web-login'};
  return $t->post (['session'], $source)->then (sub {
    $source->{sk} = $_[0]->{json}->{sk};
    return $t->post (['login'], {%$source, server => 'oauth2server',
        callback_url => 'https://app.example.test/cb', handoff_client => 'iphone',
        handoff_state => 's' x 43, handoff_challenge => 'c' x 43});
  })->then (sub {
    my $url = Web::URL->parse_string ($_[0]->{json}->{authorization_url});
    return $t->are_errors ([['cb'], {%$source, state => 'incorrect'}],
                           [{status => 400, reason => 'Bad |state|'}])->then (sub {
      return $t->client_for ($url)->request (url => $url, method => 'POST', params => {account_id => $t->generate_id (id => {})});
    });
  })->then (sub {
    my (undef, $query) = split /\?/, $_[0]->header ('Location'), 2;
    return $t->post ("/cb?$query", $source);
  })->then (sub {
    my $json = $_[0]->{json};
    test { ok $json->{has_handoff}; ok $json->{account_id} } $t->c;
  });
} n => 3, name => 'OAuth callback completes pending handoff after state validation';

RUN;

=head1 LICENSE

Copyright 2015-2021 Wakaba <wakaba@suikawiki.org>.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
