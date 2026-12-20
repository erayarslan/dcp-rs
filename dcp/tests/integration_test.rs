use dcp_rs::{AuthMechanism, Config, Dcp, DcpEvent, StreamEndReason, StreamOffset};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn cb_host() -> String {
    std::env::var("CB_HOST").unwrap_or_else(|_| "127.0.0.1:11210".to_owned())
}

fn cb_username() -> String {
    std::env::var("CB_USERNAME").unwrap_or_else(|_| "user".to_owned())
}

fn cb_password() -> String {
    std::env::var("CB_PASSWORD").unwrap_or_else(|_| "123456".to_owned())
}

fn cb_bucket() -> String {
    std::env::var("CB_BUCKET").unwrap_or_else(|_| "dcp-test".to_owned())
}

#[test]
#[ignore = "requires live Couchbase Server (run via `make test-integration`)"]
fn integration_stream_travel_sample_snapshot() {
    let _ = env_logger::try_init();

    let expected: usize = std::env::var("CB_EXPECTED_DOCS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(31_591);

    let config = Config::builder([cb_host()], cb_username(), cb_password(), cb_bucket())
        .scope("_default")
        .collections(["_default"])
        .group_name("dcp-rs-integration")
        .build()
        .expect("valid config");

    let dcp = Arc::new(Dcp::new(config).expect("create dcp"));
    let handle = dcp.handle();

    let mutations = Arc::new(AtomicUsize::new(0));
    let snapshots = Arc::new(AtomicUsize::new(0));
    let mut_counter = Arc::clone(&mutations);
    let snap_counter = Arc::clone(&snapshots);
    let stop_handle = handle.clone();

    let started = Instant::now();
    let dcp_thread = Arc::clone(&dcp);
    let worker = thread::spawn(move || {
        dcp_thread.run(move |event| {
            match event {
                DcpEvent::Mutation(m) => {
                    assert!(!m.key.is_empty(), "mutation key should not be empty");
                    assert!(m.by_seqno > 0, "mutation seqno should be positive");
                    let count = mut_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    if count == expected {
                        stop_handle.stop();
                    }
                }
                DcpEvent::SnapshotMarker(_) => {
                    snap_counter.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            Ok(())
        })
    });

    // Guard against hanging if fewer than expected documents exist.
    let deadline = Instant::now() + Duration::from_secs(60);
    while mutations.load(Ordering::Relaxed) < expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    handle.stop();

    let run_result = worker.join().expect("stream thread panicked");
    run_result.expect("DCP stream exited with error");

    let got = mutations.load(Ordering::Relaxed);
    let elapsed = started.elapsed();
    log::info!(
        "streamed {got} mutations ({} snapshots) in {:.2}ms ({:.0} docs/s)",
        snapshots.load(Ordering::Relaxed),
        elapsed.as_secs_f64() * 1000.0,
        got as f64 / elapsed.as_secs_f64(),
    );

    assert_eq!(got, expected, "expected exact document count");
    assert!(
        snapshots.load(Ordering::Relaxed) > 0,
        "expected snapshot markers before mutations"
    );
}

#[test]
#[ignore = "requires live Couchbase Server (run via `make test-integration`)"]
fn integration_failover_logs_and_finite_vbucket_stream() {
    let _ = env_logger::try_init();

    let config = Config::builder([cb_host()], cb_username(), cb_password(), cb_bucket())
        .scope("_default")
        .collections(["_default"])
        .group_name("dcp-rs-failover-test")
        .vbuckets([0u16, 1, 2, 3])
        .stream_offset(0, StreamOffset::up_to(5))
        .stream_offset(1, StreamOffset::up_to(5))
        .stream_offset(2, StreamOffset::up_to(5))
        .stream_offset(3, StreamOffset::up_to(5))
        .build()
        .expect("valid config");

    let dcp = Dcp::new(config).expect("create dcp");
    let logs = dcp
        .get_failover_logs(&[0, 1, 2, 3])
        .expect("fetch failover logs");
    assert_eq!(logs.len(), 4);
    for vb in 0..4u16 {
        assert!(
            !logs[&vb].is_empty(),
            "vbucket {vb} should have at least one failover log entry"
        );
    }

    let handle = dcp.handle();
    let ended = Arc::new(AtomicUsize::new(0));
    let ended_clone = Arc::clone(&ended);
    let stop_handle = handle.clone();

    dcp.run(move |event| {
        if let DcpEvent::StreamEnd(se) = event {
            assert_eq!(se.reason, StreamEndReason::Ok);
            if ended_clone.fetch_add(1, Ordering::Relaxed) + 1 == 4 {
                stop_handle.stop();
            }
        }
        Ok(())
    })
    .expect("finite stream failed");

    assert_eq!(ended.load(Ordering::Relaxed), 4);
}

#[test]
#[ignore = "requires live Couchbase Server (run via `make test-integration`)"]
fn integration_plain_auth_and_no_value_mode() {
    let _ = env_logger::try_init();

    let config = Config::builder([cb_host()], cb_username(), cb_password(), cb_bucket())
        .scope("_default")
        .collections(["_default"])
        .group_name("dcp-rs-novalue-test")
        .auth_mechanism(AuthMechanism::Plain)
        .no_value(true)
        .vbuckets([0u16, 1, 2, 3, 4, 5, 6, 7])
        .build()
        .expect("valid config");

    let dcp = Dcp::new(config).expect("create dcp");
    let handle = dcp.handle();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_clone = Arc::clone(&seen);
    let stop_handle = handle.clone();

    dcp.run(move |event| {
        if let DcpEvent::Mutation(m) = event {
            assert!(
                m.value.is_empty(),
                "no_value mode should deliver empty values"
            );
            if seen_clone.fetch_add(1, Ordering::Relaxed) + 1 >= 10 {
                stop_handle.stop();
            }
        }
        Ok(())
    })
    .expect("no_value stream failed");

    assert!(seen.load(Ordering::Relaxed) >= 10);
}
