use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use HandoffTest qw(login_fixture authenticate issue_code issue_params redeem_params);

my $Issue = [qw(session handoff issue)];
my $Redeem = [qw(session handoff redeem)];

sub with_login ($$) {
  my ($t, $run) = @_;
  return login_fixture ($t, 'oauth', 1)->then (sub {
    my $f = shift;
    return authenticate ($t, $f)->then (sub { return $run->($f) });
  });
}

sub rejected ($$$) {
  my ($current, $path, $params) = @_;
  return $current->are_errors ([$path, $params], [{status => 400}]);
}

# Two independent HTTP clients share the same fixture, not a connection pool.
sub concurrent_requests ($$$;$$) {
  my ($current, $path, $params, $other_path, $other_params) = @_;
  my $servers = $current->{servers_data};
  my $peer = Web::Transport::BasicClient->new_from_url ($servers->{app_client_url}, {
    proxy_manager => ServerSet::ReverseProxyProxyManager->new_from_envs ($servers->{local_envs}),
  });
  return Promise->all ([
    $current->client->request (method => 'POST', path => $path, params => $params, bearer => $servers->{app_bearer}),
    $peer->request (method => 'POST', path => $other_path // $path, params => $other_params // $params, bearer => $servers->{app_bearer}),
  ])->finally (sub { return $peer->close });
}

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my $source = $f->{source};
    my $code;
    return concurrent_requests ($current, $Issue, issue_params ($f),
        [qw(ticket add)], {%$source, ticket => 'mountain'})->then (sub {
      my ($issued, $added) = @{$_[0]};
      test { is $issued->status, 200; ok $added->status == 200 || $added->status == 400 } $current->c;
      $code = (json_bytes2perl $issued->body_bytes)->{code};
      return $current->post (['info'], {%$source, with_tickets => 1});
    })->then (sub {
      my $info = $_[0]->{json};
      test { ok !defined $info->{account_id}; ok !$info->{tickets}->{mountain} } $current->c;
      return rejected ($current, $Issue, issue_params ($f));
    })->then (sub { return $current->post ($Redeem, redeem_params ($f, $code)) });
  });
} n => 5, name => 'A concurrent ticket write cannot restore an issued source session';

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    return $current->post ([qw(session delete)], {%{$f->{source}}, use_sk => 1})->then (sub {
      return rejected ($current, $Issue, issue_params ($f));
    });
  });
} n => 1, name => 'Logout before issuance prevents issuing a code';

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    return concurrent_requests ($current, $Issue, issue_params ($f), [qw(session delete)],
        {%{$f->{source}}, use_sk => 1})->then (sub {
      my ($issued, $deleted) = @{$_[0]};
      test { is $deleted->status, 200; ok $issued->status == 200 || $issued->status == 400 } $current->c;
      return unless $issued->status == 200;
      my $code = (json_bytes2perl $issued->body_bytes)->{code};
      return $current->client->request (method => 'POST', path => $Redeem,
          params => redeem_params ($f, $code), bearer => $current->{servers_data}->{app_bearer})->then (sub {
        die 'Issued grant failed after logout' unless $_[0]->status == 200;
        return $current->client->request (method => 'POST', path => $Redeem,
            params => redeem_params ($f, $code), bearer => $current->{servers_data}->{app_bearer});
      })->then (sub {
        die 'Grant redeemed twice' unless $_[0]->status == 400;
      });
    })->then (sub {
      return $current->post (['info'], $f->{source});
    })->then (sub {
      my $info = $_[0]->{json};
      test { ok !defined $info->{account_id} } $current->c;
      return rejected ($current, $Issue, issue_params ($f));
    });
  });
} n => 4, name => 'Logout prevents new issuance and preserves an already issued grant';

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my $code;
    return concurrent_requests ($current, $Issue, issue_params ($f))->then (sub {
      my @res = sort { $a->status <=> $b->status } @{$_[0]};
      test { is_deeply [map { $_->status } @res], [200, 400] } $current->c;
      $code = (json_bytes2perl $res[0]->body_bytes)->{code};
      return concurrent_requests ($current, $Redeem, redeem_params ($f, $code));
    })->then (sub {
      my @statuses = sort map { $_->status } @{$_[0]};
      test { is_deeply \@statuses, [200, 400], 'only one exchange succeeded' } $current->c;
    });
  });
} n => 2, name => 'Simultaneous issue and exchange';

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my $params = issue_params ($f);
    return $current->are_errors ([$Issue, $params], [
      (map { my %copy = %$params; delete $copy{$_}; +{params => \%copy, status => 400} }
           qw(sk sk_context client_info)),
      (map { +{params => {%$params, sk => $_}, status => 400} } ('', 'nonexistent')),
      (map { +{params => {%$params, client_info => $_}, status => 400} }
           ('', 'null', '[]', '1', '{', perl2json_bytes ({label => 'x' x 1024}))),
    ])->then (sub {
      return issue_code ($current, $f);
    })->then (sub {
      my $params = redeem_params ($f, shift);
      return $current->are_errors ([$Redeem, $params], [
        (map { my %copy = %$params; delete $copy{$_}; +{params => \%copy, status => 400} }
             qw(client_id code code_verifier sk_context)),
        (map { +{params => {%$params, %$_}, status => 400} }
             ({code_verifier => 'x' x 43}, {code_verifier => ''}, {client_id => 'other'},
              {sk_context => 'other'}, {sk_context => ''}, {client_id => ''},
              {code => 'short'}, {code => 'c' x 44}, {code => 'c' x 8192}, {code => '!' x 43},
              {code_verifier => 'v' x 42}, {code_verifier => 'v' x 129}, {code_verifier => '!' x 43})),
      ])->then (sub { return $current->post ($Redeem, $params) });
    })->then (sub {
      return rejected ($current, $Issue, issue_params ($f));
    });
  });
} n => 3, name => 'Invalid inputs leave the valid grant usable once';

RUN;

=head1 LICENSE

Copyright 2026 Junya Kondo.

This library is free software; you can redistribute it and/or modify
it under the same terms as Perl itself.

=cut
