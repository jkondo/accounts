use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use HandoffTest qw(login_fixture authentication_submission authenticate issue_params issue_code redeem_params);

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
          return $t->are_errors ([[qw(login continue)], $f->{source}], [
            {status => 400},
            (map { +{params => {%{$f->{source}}, selected_account_id => $_}, status => 400} }
                 ('', '0', 'invalid', '999999999')),
          ]);
        })->then (sub {
          return $t->post ([qw(login continue)], {%{$f->{source}}, source_ua => 'login-browser', source_ipaddr => '192.0.2.1', selected_account_id => $expected});
        })->then (sub { return $_[0]->{json} });
      })->then (sub {
        my $json = shift;
        test { ok $json->{has_handoff}; is $json->{account_id}, $expected } $t->c;
        return issue_code ($t, $f);
      })->then (sub {
        return $t->post ([qw(session handoff redeem)], {%{redeem_params ($f, shift)},
            source_ua => 'app-webview', source_ipaddr => '192.0.2.2'});
      })->then (sub {
        $target = {sk => $_[0]->{json}->{sk}, sk_context => 'web'};
        return $t->post ([qw(session get)], {%$target, use_sk => 1});
      })->then (sub {
        my %logs = map { $_->{sk_context} => $_->{log_data} } @{$_[0]->{json}->{items}};
        test {
          is $logs{'web-login'}->{ua}, 'login-browser';
          is $logs{'web-login'}->{ipaddr}, '192.0.2.1';
          is $logs{web}->{ua}, 'app-webview';
          is $logs{web}->{ipaddr}, '192.0.2.2';
        } $t->c;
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
    } n => ($count == 1 ? 12 : 15), name => "$method handoff with $count eligible account(s)";
  }
}
Test {
  my $t = shift;
  my $f;
  return login_fixture ($t, 'oauth', 2)->then (sub {
    $f = shift;
    return $t->post ([qw(account admin_status)], {account_id => $f->{ids}->[0], admin_status => 2});
  })->then (sub {
    return authenticate ($t, $f);
  })->then (sub {
    my $json = $_[0]->{json};
    test {
      ok !$json->{needs_account_selection};
      ok $json->{has_handoff};
      is $json->{account_id}, $f->{ids}->[1];
    } $t->c;
  });
} n => 3, name => 'Login uses the only eligible linked OAuth account';

for my $method (qw(oauth email)) {
  Test {
    my $t = shift;
    my ($f, $submission);
    return login_fixture ($t, $method, 2)->then (sub {
      $f = shift;
      return authentication_submission ($t, $f);
    })->then (sub {
      $submission = shift;
      # The provider response or email code is valid. Only eligibility changes.
      return promised_for {
        return $t->post ([qw(account admin_status)], {account_id => $_[0], admin_status => 2});
      } $f->{ids};
    })->then (sub {
      return $t->post (@$submission)->then (sub {
        die "Login accepted with all accounts disabled";
      }, sub {
        my $error = shift;
        test {
          is $error->{status}, 400;
          is $error->{json}->{reason}, 'Account disabled';
          ok !$error->{json}->{needs_account_selection};
          ok !defined $error->{json}->{account_id};
        } $t->c;
      });
    })->then (sub {
      return $t->are_errors ([[qw(session handoff issue)], issue_params ($f)],
                             [{status => 400, reason => 'Invalid or expired handoff'}]);
    });
  } n => 5, name => "$method cannot complete login with zero eligible accounts";
}

RUN;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
