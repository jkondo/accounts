use strict;
use warnings;
use Path::Tiny;
use lib glob path (__FILE__)->parent->parent->parent->child ('t_deps/lib');
use Tests;
use Dongry::Database;
use Digest::SHA qw(sha256 sha256_hex);
use MIME::Base64 qw(encode_base64url);

my $Issue = [qw(session handoff issue)];
my $Redeem = [qw(session handoff redeem)];
my $Redirect = 'https://login.example.test/account/app/return';

# Each case owns a distinct account and session in the test server's database.
# The provider callback itself is exercised in session-handoff.t.
sub with_login ($$) {
  my ($current, $run) = @_;
  my $dsn = $current->{servers_data}->{test_db_dsn} or die 'Missing disposable test DB';
  my $db = Dongry::Database->new (sources => {master => {
    dsn => $dsn, anyevent => 1, writable => 1,
  }}, master_only => 1);
  my $f = {db => $db, verifier => 'v' x 43};
  return $db->execute ('SELECT UUID_SHORT() AS account_id, UUID_SHORT() AS session_id')->then (sub {
    my $row = $_[0]->first;
    $f->{account_id} = '' . $row->{account_id};
    $f->{session_id} = '' . $row->{session_id};
    $f->{sk} = sha256_hex ($f->{session_id}) . ('0' x 36);
    my $now = int time;
    $f->{data} = {
      account_id => $f->{account_id}, session_id => $f->{session_id},
      login_time => $now, google => {transient => 'fixture'},
      handoff_request => {
        client => 'iphone', state => 's' x 43, verified_account_id => $f->{account_id},
        challenge => encode_base64url (sha256 $f->{verifier}),
        redirect_uri => $Redirect, expires => $now + 600,
        authentication => {method => 'oauth', provider => 'google', login_time => $now},
      },
    };
    return $db->insert ('account', [{
      account_id => $f->{account_id}, created => $now, user_status => 1, admin_status => 1,
      terms_version => 2, name => 'Fixture',
    }]);
  })->then (sub {
    return $db->insert ('session', [{
      sk => $f->{sk}, sk_context => 'web-login', created => time, expires => time + 600,
      data => perl2json_bytes ($f->{data}),
    }]);
  })->then (sub {
    return $db->insert ('session_recent_log', [{
      sk => $f->{sk}, sk_context => 'web-login', account_id => $f->{account_id},
      session_id => $f->{session_id}, timestamp => time, expires => time + 600, data => '{}',
    }]);
  })->then (sub {
    return $run->($f);
  })->finally (sub { return $db->disconnect });
} # with_login

sub issue_params ($) {
  return {sk_context => 'web-login', sk => $_[0]->{sk}, client_info => '{"platform":"ios"}'};
}

sub redeem_params ($$) {
  return {sk_context => 'web-login', client_id => 'iphone',
          code => $_[1], code_verifier => $_[0]->{verifier}};
}

sub issue_code ($$) {
  my ($current, $f) = @_;
  return $current->post ($Issue, issue_params ($f))->then (sub { return $_[0]->{json}->{code} });
}

sub grant_key ($) {
  return 'h1' . sha256_hex ($_[0]) . ('0' x 34);
}

sub stored_data ($$$) {
  my ($f, $table, $sk) = @_;
  return $f->{db}->select ($table, {sk => $sk}, fields => ['data'])->then (sub {
    return json_bytes2perl $_[0]->first->{data};
  });
}

sub save_source ($$) {
  my ($f, $data) = @_;
  return $f->{db}->update ('session', {data => perl2json_bytes ($data)}, where => {sk => $f->{sk}});
}

sub rejected ($$$) {
  my ($current, $path, $params) = @_;
  return $current->are_errors ([$path, $params], [{status => 400}]);
}

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my ($code, $target);
    my $pending = $f->{data}->{handoff_request};
    my $audit = {
      ua => '', ipaddr => '', login_method => 'oauth', service_name => 'google',
      source_operation => 'session/handoff', source_session_id => $f->{session_id},
      client_info => {platform => 'ios'},
    };
    return $current->post ($Issue, issue_params ($f))->then (sub {
      my $result = shift;
      $code = $result->{json}->{code};
      test { is $result->{res}->header ('Cache-Control'), 'no-store' } $current->c;
      return stored_data ($f, 'session', grant_key ($code));
    })->then (sub {
      my $grant = shift;
      test {
        is_deeply $grant, {handoff => {
          client => 'iphone', target_context => 'web', client_info => {platform => 'ios'},
          authentication => $pending->{authentication}, challenge => $pending->{challenge},
          redirect_uri => $Redirect, source_session_id => $f->{session_id}, account_id => $f->{account_id},
        }}, 'only exchange fields are persisted';
      } $current->c;
      return stored_data ($f, 'session', $f->{sk});
    })->then (sub {
      my $source = shift;
      test {
        ok !exists $source->{google};
        ok !exists $source->{handoff_request};
      } $current->c;
      return $current->post ($Redeem, redeem_params ($f, $code));
    })->then (sub {
      my $result = shift;
      $target = $result->{json}->{sk};
      test {
        isnt $target, $f->{sk};
        is $result->{res}->header ('Cache-Control'), 'no-store';
      } $current->c;
      return stored_data ($f, 'session', $target);
    })->then (sub {
      my $data = shift;
      test {
        is $data->{account_id}, $f->{account_id};
        isnt $data->{session_id}, $f->{session_id};
        is $data->{login_time}, $f->{data}->{login_time};
        ok !exists $data->{handoff_request};
      } $current->c;
      return stored_data ($f, 'session_recent_log', $target);
    })->then (sub {
      my $history = shift;
      test { is_deeply $history, $audit } $current->c;
      return $current->post (['session'], {sk_context => 'web', sk => $target});
    })->then (sub {
      return stored_data ($f, 'session_recent_log', $target);
    })->then (sub {
      my $history = shift;
      test { is_deeply $history, $audit, 'history survives normal use' } $current->c;
      return $current->post ([qw(session delete)], {sk_context => 'web', sk => $target, use_sk => 1});
    })->then (sub {
      return $current->post (['info'], {sk_context => 'web', sk => $target});
    })->then (sub {
      my $info = $_[0]->{json};
      test { ok !defined $info->{account_id}, 'target session revoked' } $current->c;
    });
  });
} n => 13, name => 'Exchange records, independent session and audit history';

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
    my $source = {sk_context => 'web-login', sk => $f->{sk}};
    my $code;
    return concurrent_requests ($current, $Issue, issue_params ($f),
        [qw(ticket add)], {%$source, ticket => 'mountain'})->then (sub {
      my ($issued, $added) = @{$_[0]};
      test { is $issued->status, 200; is $added->status, 200 } $current->c;
      $code = (json_bytes2perl $issued->body_bytes)->{code};
      return $current->post (['info'], {%$source, with_tickets => 1});
    })->then (sub {
      my $info = $_[0]->{json};
      test { ok $info->{tickets}->{mountain} } $current->c;
      return rejected ($current, $Issue, issue_params ($f));
    })->then (sub { return $current->post ($Redeem, redeem_params ($f, $code)) });
  });
} n => 4, name => 'Adding a ticket during issuance preserves the ticket and consumes the request once';

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    return concurrent_requests ($current, $Issue, issue_params ($f), [qw(session delete)],
        {session_id => $f->{session_id}, session_sk_context => 'web-login'})->then (sub {
      my ($issued, $deleted) = @{$_[0]};
      test { is $deleted->status, 200; ok $issued->status == 200 || $issued->status == 400 } $current->c;
      return unless $issued->status == 200;
      my $code = (json_bytes2perl $issued->body_bytes)->{code};
      return $current->client->request (method => 'POST', path => $Redeem,
          params => redeem_params ($f, $code), bearer => $current->{servers_data}->{app_bearer})->then (sub {
        die 'Grant survived revocation' unless $_[0]->status == 400;
      });
    })->then (sub { return rejected ($current, $Issue, issue_params ($f)) });
  });
} n => 3, name => 'Revocation during issuance invalidates the source and any issued grant';

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my $code;
    return concurrent_requests ($current, $Issue, issue_params ($f))->then (sub {
      my @res = sort { $a->status <=> $b->status } @{$_[0]};
      test { is_deeply [map { $_->status } @res], [200, 400] } $current->c;
      $code = (json_bytes2perl $res[0]->body_bytes)->{code};
      return $f->{db}->execute (q{SELECT COUNT(*) AS n FROM session WHERE sk_context = 'app-handoff-v1' AND JSON_VALUE(data, '$.handoff.source_session_id') = ?}, [$f->{session_id}]);
    })->then (sub {
      my $count = $_[0]->first->{n};
      test { is $count, 1, 'one grant persisted' } $current->c;
      return concurrent_requests ($current, $Redeem, redeem_params ($f, $code));
    })->then (sub {
      my @statuses = sort map { $_->status } @{$_[0]};
      test { is_deeply \@statuses, [200, 400], 'only one exchange succeeded' } $current->c;
    });
  });
} n => 3, name => 'Simultaneous issue and exchange';

sub target_counts ($) {
  my $f = shift;
  return $f->{db}->execute (q{
    SELECT (SELECT COUNT(*) FROM session WHERE sk_context = 'web' AND JSON_VALUE(data, '$.account_id') = ?) AS sessions,
           (SELECT COUNT(*) FROM session_recent_log WHERE sk_context = 'web' AND account_id = ?) AS logs
  }, [$f->{account_id}, $f->{account_id}])->then (sub { return $_[0]->first });
}

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my $code;
    my $id = $f->{account_id};
    die 'Invalid fixture ID' unless $id =~ /\A[0-9]+\z/;
    my $trigger = 'fail_audit_' . $id;
    return issue_code ($current, $f)->then (sub {
      $code = shift;
      return $f->{db}->execute (qq{
        CREATE TRIGGER $trigger BEFORE INSERT ON session_recent_log FOR EACH ROW
        BEGIN IF NEW.account_id = $id THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'fixture'; END IF; END
      });
    })->then (sub {
      return rejected ($current, $Redeem, redeem_params ($f, $code))->then (sub {
        return target_counts ($f);
      })->then (sub {
        my $counts = shift;
        test { is_deeply $counts, {sessions => 0, logs => 0}, 'transaction rolled back' } $current->c;
      })->finally (sub { return $f->{db}->execute ("DROP TRIGGER $trigger") });
    })->then (sub {
      return $current->post ($Redeem, redeem_params ($f, $code));
    })->then (sub {
      return target_counts ($f);
    })->then (sub {
      my $counts = shift;
      test { is_deeply $counts, {sessions => 1, logs => 1}, 'retry committed once' } $current->c;
      return rejected ($current, $Redeem, redeem_params ($f, $code));
    });
  });
} n => 4, name => 'Rollback on audit failure, retry and replay';

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my $params = issue_params ($f);
    return $current->are_errors ([$Issue, $params], [
      {params => {sk_context => 'web-login', sk => $f->{sk}}, status => 400},
      (map { +{params => {%$params, client_info => $_}, status => 400} }
           ('', 'null', '[]', '1', '{', perl2json_bytes ({label => 'x' x 1024}))),
    ])->then (sub {
      return issue_code ($current, $f);
    })->then (sub {
      my $params = redeem_params ($f, shift);
      return $current->are_errors ([$Redeem, $params], [
        (map { +{params => {%$params, %$_}, status => 400} }
             ({code_verifier => 'x' x 43}, {code_verifier => ''}, {client_id => 'other'},
              {sk_context => 'other'}, {code => 'short'})),
      ])->then (sub { return $current->post ($Redeem, $params) });
    })->then (sub {
      return rejected ($current, $Issue, issue_params ($f));
    });
  });
} n => 3, name => 'Invalid inputs leave the valid grant usable once';

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my $auth = {sk_context => 'web-login', sk => $f->{sk}};
    return $current->post (['info'], $auth)->then (sub {
      my $info = $_[0]->{json};
      test { is $info->{account_id}, $f->{account_id} } $current->c;
      return $current->post (['info'], {sk_context => 'web', sk => $f->{sk}});
    })->then (sub {
      my $info = $_[0]->{json};
      test { ok !defined $info->{account_id} } $current->c;
      return issue_code ($current, $f);
    })->then (sub {
      my $key = grant_key (shift);
      my $grant = {sk_context => 'app-handoff-v1', sk => $key};
      return $current->post (['info'], $grant)->then (sub {
        my $info = $_[0]->{json};
        test { ok !defined $info->{account_id} } $current->c;
        return $current->post ([qw(session get)], {%$grant, use_sk => 1});
      })->then (sub {
        my $items = $_[0]->{json}->{items};
        test { is_deeply $items, [], 'grant has no session history access' } $current->c;
      });
    });
  });
} n => 4, name => 'Source sessions use ordinary operations and grant records are not sessions';

for my $case (
  ['different verified account', sub { $_[0]->{verified_account_id} = '0' }],
  ['changed authentication time', sub { $_[0]->{authentication}->{login_time}-- }],
  ['unverified login', sub { delete $_[0]->{authentication} }],
  ['expired request', sub { $_[0]->{expires} = 0 }],
  ['different return URL', sub { $_[0]->{redirect_uri} = 'https://other.example.test/return' }],
  ['unregistered provider', sub { $_[0]->{authentication}->{provider} = 'other' }],
) {
  Test {
    my $current = shift;
    return with_login ($current, sub {
      my $f = shift;
      $case->[1]->($f->{data}->{handoff_request});
      return save_source ($f, $f->{data})->then (sub {
        return rejected ($current, $Issue, issue_params ($f));
      });
    });
  } n => 1, name => 'Issue refuses ' . $case->[0];
}

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    return $current->post (['agree'], {sk_context => 'web-login', sk => $f->{sk}, version => 1, downgrade => 1})->then (sub {
      return $current->are_errors ([$Issue, issue_params ($f)], [
        {status => 400, reason => 'Handoff agreement required'},
      ]);
    });
  });
} n => 1, name => 'Issue requires current terms';

for my $change (
  ['source deletion', sub {
    my ($current, $f) = @_;
    return $current->post ([qw(session delete)], {session_id => $f->{session_id}, session_sk_context => 'web-login'});
  }],
  ['source expiration', sub {
    my ($current, $f) = @_;
    return $f->{db}->update ('session', {expires => 0}, where => {sk => $f->{sk}});
  }],
  ['account deactivation', sub {
    my ($current, $f) = @_;
    return $current->post ([qw(account admin_status)], {account_id => $f->{account_id}, admin_status => 2});
  }],
) {
  Test {
    my $current = shift;
    return with_login ($current, sub {
      my $f = shift;
      return $change->[1]->($current, $f)->then (sub {
        return rejected ($current, $Issue, issue_params ($f));
      });
    });
  } n => 1, name => 'Issuance refuses ' . $change->[0];
}

for my $case (
  ['expired code', sub {
    my ($f, $code) = @_;
    return $f->{db}->update ('session', {expires => 0}, where => {sk => grant_key ($code)});
  }],
  ['expired source', sub {
    my $f = shift;
    return $f->{db}->update ('session', {expires => 0}, where => {sk => $f->{sk}});
  }],
  ['account disabled', sub {
    my ($f, $code, $current) = @_;
    return $current->post ([qw(account admin_status)], {account_id => $f->{account_id}, admin_status => 2});
  }],
  ['agreement withdrawn', sub {
    my ($f, $code, $current) = @_;
    return $current->post (['agree'], {sk_context => 'web-login', sk => $f->{sk}, version => 1, downgrade => 1});
  }],
  ['source identity changed', sub {
    my $f = shift;
    return stored_data ($f, 'session', $f->{sk})->then (sub {
      my $data = shift;
      $data->{account_id} = '1';
      return save_source ($f, $data);
    });
  }],
  ['source reauthenticated', sub {
    my $f = shift;
    return stored_data ($f, 'session', $f->{sk})->then (sub {
      my $data = shift;
      $data->{login_time}++;
      return save_source ($f, $data);
    });
  }],
) {
  Test {
    my $current = shift;
    return with_login ($current, sub {
      my $f = shift;
      return issue_code ($current, $f)->then (sub {
        my $code = shift;
        return $case->[1]->($f, $code, $current)->then (sub {
          return rejected ($current, $Redeem, redeem_params ($f, $code));
        });
      });
    });
  } n => 1, name => 'Exchange refuses ' . $case->[0];
}

Test {
  my $current = shift;
  return with_login ($current, sub {
    my $f = shift;
    my $code;
    return issue_code ($current, $f)->then (sub {
      $code = shift;
      return $current->post ([qw(session delete)], {
        session_id => $f->{session_id}, session_sk_context => 'web-login',
      });
    })->then (sub {
      return $f->{db}->select ('session', {sk => $f->{sk}}, fields => ['sk']);
    })->then (sub {
      my $source = $_[0]->first;
      test { ok !defined $source } $current->c;
      return rejected ($current, $Redeem, redeem_params ($f, $code));
    });
  });
} n => 2, name => 'Revoking the source session invalidates the grant';

Test {
  my $current = shift;
  my $ordinary;
  return $current->post (['session'], {sk_context => 'web'})->then (sub {
    $ordinary = $_[0]->{json};
    test {
      ok $ordinary->{set_sk};
      is length $ordinary->{sk}, 100;
      ok $ordinary->{sk_expires} > time + 600;
    } $current->c;
    return $current->post (['session'], {sk_context => 'web', sk => $ordinary->{sk}});
  })->then (sub {
    my $resumed = $_[0]->{json};
    test {
      is $resumed->{sk}, $ordinary->{sk};
      ok !$resumed->{set_sk};
    } $current->c;
  });
} n => 5, name => 'Ordinary Web sessions retain their lifetime and can be resumed';

RUN;
