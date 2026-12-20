use dcp_rs::{
    AuthMechanism, Config, Dcp, DcpEvent, OutOfOrderSnapshots, SnapshotMarkerVersion,
    StreamEndReason, StreamOffset, VBucketState,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

    let deadline = Instant::now() + Duration::from_secs(60);
    while mutations.load(Ordering::Relaxed) < expected
        && !worker.is_finished()
        && Instant::now() < deadline
    {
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

#[test]
#[ignore = "requires live Couchbase Server (run via `make test-integration`)"]
fn integration_metadata_queries_scope_filter_and_to_latest() {
    let _ = env_logger::try_init();

    let config = Config::builder([cb_host()], cb_username(), cb_password(), cb_bucket())
        .filter_by_scope("_default")
        .group_name("dcp-rs-scope-meta-test")
        .max_marker_version(SnapshotMarkerVersion::V2_2)
        .out_of_order_snapshots(OutOfOrderSnapshots::EnabledWithSeqnoAdvanced)
        .vbuckets([0u16, 1])
        .stream_offset(0, StreamOffset::to_latest())
        .stream_offset(1, StreamOffset::to_latest())
        .build()
        .expect("valid config");

    let dcp = Dcp::new(config).expect("create dcp");

    // 1. GET_ALL_VB_SEQNOS
    let seqnos = dcp
        .get_vbucket_seqnos(Some(VBucketState::Active), None)
        .expect("get_vbucket_seqnos");
    assert!(
        seqnos.len() >= 128,
        "expected >= 128 active vbuckets, got {}",
        seqnos.len()
    );
    assert!(
        seqnos.iter().any(|s| s.seqno > 0),
        "expected non-zero high seqnos"
    );

    // 2. COLLECTIONS_GET_MANIFEST, GET_SCOPE_ID, GET_COLLECTION_ID
    let manifest = dcp
        .get_collections_manifest()
        .expect("get_collections_manifest");
    assert!(manifest.scopes.iter().any(|s| s.name == "_default"));
    let (_m_uid, sid) = dcp.get_scope_id("_default").expect("get_scope_id");
    assert_eq!(sid, 0);
    let (_m_uid2, cid) = dcp
        .get_collection_id("_default", "_default")
        .expect("get_collection_id");
    assert_eq!(cid, 0);

    // 3. STAT ("vbucket-seqno 0") and GET_RANDOM
    let stats = dcp
        .get_stats(Some("vbucket-seqno 0"))
        .expect("get_stats vbucket-seqno");
    assert!(stats.iter().any(|(k, _)| k == "vb_0:high_seqno"));
    let (rkey, rval) = dcp.get_random_key(None).expect("get_random_key");
    assert!(!rkey.is_empty(), "random key should not be empty");
    assert!(!rval.is_empty(), "random value should not be empty");

    // 4. Stream scope filter + TO_LATEST + V2.2 / OSO controls
    let mut opened = 0usize;
    let mut ended = 0usize;
    let mut mutations = 0usize;

    dcp.run_with_control(|event, ctx| {
        match event {
            DcpEvent::StreamOpened(so) => {
                assert!(
                    !so.failover_log.is_empty(),
                    "stream opened should include failover log entries"
                );
                opened += 1;
            }
            DcpEvent::Mutation(_) => {
                mutations += 1;
            }
            DcpEvent::StreamEnd(se) => {
                assert_eq!(se.reason, StreamEndReason::Ok);
                ended += 1;
                if ended == 2 {
                    ctx.stop();
                }
            }
            _ => {}
        }
        Ok(())
    })
    .expect("scope + to_latest stream failed");

    assert_eq!(opened, 2);
    assert_eq!(ended, 2);
    assert!(mutations > 0);
}

#[test]
#[ignore = "requires live Couchbase Server (run via `make test-integration`)"]
fn integration_stream_id_and_dynamic_close_stream() {
    let _ = env_logger::try_init();

    let config = Config::builder([cb_host()], cb_username(), cb_password(), cb_bucket())
        .scope("_default")
        .collections(["_default"])
        .group_name("dcp-rs-stream-id-test")
        .enable_stream_id(true)
        .vbuckets([0u16])
        .stream_offset(0, StreamOffset::from_beginning().with_stream_id(42))
        .build()
        .expect("valid config");

    let dcp = Dcp::new(config).expect("create dcp");
    let closed_requested = AtomicBool::new(false);
    let mut saw_stream_end_closed = false;

    dcp.run_with_control(|event, ctx| {
        assert_eq!(event.stream_id(), Some(42));
        match event {
            DcpEvent::Mutation(m) if !closed_requested.swap(true, Ordering::SeqCst) => {
                ctx.close_stream(m.vbucket, Some(42))?;
            }
            DcpEvent::StreamEnd(se) => {
                assert_eq!(se.vbucket, 0);
                assert_eq!(se.stream_id, Some(42));
                assert_eq!(se.reason, StreamEndReason::Closed);
                saw_stream_end_closed = true;
                ctx.stop();
            }
            _ => {}
        }
        Ok(())
    })
    .expect("stream_id + close_stream test failed");

    assert!(saw_stream_end_closed);
}

#[test]
#[ignore = "requires live Couchbase Server (run via `make test-integration`)"]
fn integration_no_value_with_underlying_datatype() {
    let _ = env_logger::try_init();

    let config = Config::builder([cb_host()], cb_username(), cb_password(), cb_bucket())
        .scope("_default")
        .collections(["_default"])
        .group_name("dcp-rs-underlying-dt-test")
        .no_value_with_underlying_datatype(true)
        .include_delete_times(true)
        .vbuckets([0u16, 1, 2, 3])
        .build()
        .expect("valid config");

    let dcp = Dcp::new(config).expect("create dcp");
    let mut seen_json_no_value = 0usize;

    dcp.run_with_control(|event, ctx| {
        if let DcpEvent::Mutation(m) = event {
            assert!(
                m.value.is_empty(),
                "no_value_with_underlying_datatype should omit value body"
            );
            if m.is_json() {
                seen_json_no_value += 1;
            }
            if seen_json_no_value >= 5 {
                ctx.stop();
            }
        }
        Ok(())
    })
    .expect("no_value_with_underlying_datatype stream failed");

    assert!(seen_json_no_value >= 5);
}

fn rest_request(method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    use base64::Engine;
    use std::fmt::Write as _;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let rest_host = std::env::var("CB_REST_HOST").unwrap_or_else(|_| "127.0.0.1:8091".to_owned());
    let auth = base64::engine::general_purpose::STANDARD.encode(format!(
        "{}:{}",
        cb_username(),
        cb_password()
    ));
    let body_bytes = body.unwrap_or("").as_bytes();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {rest_host}\r\nAuthorization: Basic {auth}\r\nConnection: close\r\n"
    );
    if body.is_some() {
        req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        let _ = write!(req, "Content-Length: {}\r\n", body_bytes.len());
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(&rest_host).expect("connect Couchbase REST API");
    stream.write_all(req.as_bytes()).expect("write HTTP header");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).expect("write HTTP body");
    }
    stream.flush().expect("flush HTTP request");

    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .expect("read HTTP response");
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp)
}

#[test]
#[ignore = "requires live Couchbase Server (run via `make test-integration`)"]
#[allow(clippy::too_many_lines)]
fn integration_live_cluster_config_and_manifest_change_handling() {
    let _ = env_logger::try_init();

    let bucket = cb_bucket();
    let scope = "dcp_rs_live_scope";
    let coll = "dcp_rs_live_coll";

    // Ensure clean starting scope/collection via Couchbase REST API.
    let _ = rest_request(
        "DELETE",
        &format!("/pools/default/buckets/{bucket}/scopes/{scope}"),
        None,
    );
    let (st, resp) = rest_request(
        "POST",
        &format!("/pools/default/buckets/{bucket}/scopes"),
        Some(&format!("name={scope}")),
    );
    assert!(st == 200 || st == 201, "create scope failed ({st}): {resp}");
    let (st, resp) = rest_request(
        "POST",
        &format!("/pools/default/buckets/{bucket}/scopes/{scope}/collections"),
        Some(&format!("name={coll}")),
    );
    assert!(
        st == 200 || st == 201,
        "create collection failed ({st}): {resp}"
    );

    let cfg = Config::builder([cb_host()], cb_username(), cb_password(), &bucket)
        .scope(scope)
        .collections([coll])
        .group_name("dcp-rs-manifest-live")
        .topology_retry_interval(Duration::from_millis(200))
        .vbuckets([0u16])
        .build()
        .expect("valid config");

    let dcp = Arc::new(Dcp::new(cfg).expect("create dcp"));

    // 1. Verify full ClusterConfig discovery and wait for async REST -> KV manifest propagation.
    let cluster_cfg = dcp.get_cluster_config().expect("get_cluster_config");
    assert!(
        cluster_cfg.num_vbuckets() >= 128,
        "expected >= 128 vbuckets in ClusterConfig"
    );
    let prop_deadline = Instant::now() + Duration::from_secs(10);
    let initial_cid = loop {
        match dcp.get_collection_id(scope, coll) {
            Ok((_uid, cid)) => break cid,
            Err(err) if Instant::now() < prop_deadline => {
                log::debug!("waiting for collection propagation ({err})");
                thread::sleep(Duration::from_millis(100));
            }
            Err(err) => panic!("initial collection id failed: {err}"),
        }
    };

    // 2. Start streaming, then drop & recreate the watched collection mid-stream.
    let handle = dcp.handle();
    let opened_count = Arc::new(AtomicUsize::new(0));
    let manifest_changed_new_cid = Arc::new(AtomicBool::new(false));
    let opened_bg = Arc::clone(&opened_count);
    let changed_bg = Arc::clone(&manifest_changed_new_cid);
    let dcp_bg = Arc::clone(&dcp);

    let worker = thread::spawn(move || {
        dcp_bg.run_with_control(move |event, ctx| {
            match event {
                DcpEvent::StreamOpened(_) => {
                    let count = opened_bg.fetch_add(1, Ordering::SeqCst) + 1;
                    if count >= 2 && changed_bg.load(Ordering::SeqCst) {
                        ctx.stop();
                    }
                }
                DcpEvent::ManifestChanged(mc) => {
                    if let Some(s) = mc.manifest.scopes.iter().find(|s| s.name == scope)
                        && let Some(c) = s.collections.iter().find(|c| c.name == coll)
                        && c.uid_u32().is_some_and(|cid| cid != initial_cid)
                    {
                        changed_bg.store(true, Ordering::SeqCst);
                    }
                }
                _ => {}
            }
            Ok(())
        })
    });

    // Wait for initial StreamOpened, then drop & recreate collection while stream is live!
    let wait_open = Instant::now() + Duration::from_secs(10);
    while opened_count.load(Ordering::SeqCst) < 1 && Instant::now() < wait_open {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        opened_count.load(Ordering::SeqCst) >= 1,
        "initial stream should have opened"
    );

    let (st, resp) = rest_request(
        "DELETE",
        &format!("/pools/default/buckets/{bucket}/scopes/{scope}/collections/{coll}"),
        None,
    );
    assert!(
        st == 200 || st == 202,
        "drop collection failed ({st}): {resp}"
    );
    let (st, resp) = rest_request(
        "POST",
        &format!("/pools/default/buckets/{bucket}/scopes/{scope}/collections"),
        Some(&format!("name={coll}")),
    );
    assert!(
        st == 200 || st == 201,
        "recreate collection failed ({st}): {resp}"
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    while (!manifest_changed_new_cid.load(Ordering::SeqCst)
        || opened_count.load(Ordering::SeqCst) < 2)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    handle.stop();
    worker.join().expect("worker panicked").expect("DCP failed");

    // Clean up test scope.
    let _ = rest_request(
        "DELETE",
        &format!("/pools/default/buckets/{bucket}/scopes/{scope}"),
        None,
    );

    assert!(
        manifest_changed_new_cid.load(Ordering::SeqCst),
        "expected ManifestChanged with recreated collection ID"
    );
    assert!(
        opened_count.load(Ordering::SeqCst) >= 2,
        "expected stream to automatically reopen with recreated collection ID"
    );
}

#[test]
#[ignore = "requires live Couchbase Server (run via `make test-integration`)"]
#[allow(clippy::too_many_lines)]
fn integration_wildcard_scope_and_collection_filter() {
    let _ = env_logger::try_init();

    let bucket = cb_bucket();
    let scope_a = "dcp_rs_wc_alpha";
    let scope_b = "dcp_rs_wc_beta";

    for s in [scope_a, scope_b] {
        let _ = rest_request(
            "DELETE",
            &format!("/pools/default/buckets/{bucket}/scopes/{s}"),
            None,
        );
        let (st, resp) = rest_request(
            "POST",
            &format!("/pools/default/buckets/{bucket}/scopes"),
            Some(&format!("name={s}")),
        );
        assert!(
            st == 200 || st == 201,
            "create scope {s} failed ({st}): {resp}"
        );
    }

    for (s, c) in [
        (scope_a, "wc_orders_1"),
        (scope_a, "wc_orders_2"),
        (scope_a, "wc_ignored"),
        (scope_b, "wc_orders_3"),
    ] {
        let (st, resp) = rest_request(
            "POST",
            &format!("/pools/default/buckets/{bucket}/scopes/{s}/collections"),
            Some(&format!("name={c}")),
        );
        assert!(
            st == 200 || st == 201,
            "create collection {s}.{c} failed ({st}): {resp}"
        );
    }

    // Wait for REST -> KV manifest propagation across all created collections.
    let probe_cfg = Config::builder([cb_host()], cb_username(), cb_password(), &bucket)
        .scope(scope_a)
        .collections(["wc_orders_1"])
        .build()
        .expect("valid probe config");
    let probe = Dcp::new(probe_cfg).expect("create probe dcp");
    let prop_deadline = Instant::now() + Duration::from_secs(10);
    let expected_cids: Vec<u32> = loop {
        let ids = [
            probe.get_collection_id(scope_a, "wc_orders_1"),
            probe.get_collection_id(scope_a, "wc_orders_2"),
            probe.get_collection_id(scope_b, "wc_orders_3"),
        ];
        if let [Ok((_, c1)), Ok((_, c2)), Ok((_, c3))] = ids {
            let mut v = vec![c1, c2, c3];
            v.sort_unstable();
            break v;
        }
        assert!(
            Instant::now() < prop_deadline,
            "timed out waiting for wildcard test collections to propagate"
        );
        thread::sleep(Duration::from_millis(100));
    };

    // 1. Verify exact wildcard resolution via Connection::resolve_stream_filter.
    let wc_cfg = Config::builder([cb_host()], cb_username(), cb_password(), &bucket)
        .scope("dcp_rs_wc_*")
        .collections(["wc_orders_*"])
        .group_name("dcp-rs-wildcard-live")
        .manifest_refresh_interval(Duration::from_millis(250))
        .vbuckets([0u16])
        .build()
        .expect("valid wildcard config");

    {
        let mut conn = dcp_rs::Connection::connect(&wc_cfg).expect("connect");
        conn.authenticate_and_select_bucket(&wc_cfg)
            .expect("auth + select");

        let resolved = conn
            .resolve_stream_filter(&wc_cfg)
            .expect("resolve wildcard filter");
        let expected_hex: Vec<String> = expected_cids.iter().map(|c| format!("{c:x}")).collect();
        assert_eq!(
            resolved,
            dcp_rs::ResolvedStreamFilter::Collections(expected_hex),
            "wildcard filter should match exact 3 orders collections across both scopes and ignore wc_ignored"
        );

        let scope_star_cfg = Config::builder([cb_host()], cb_username(), cb_password(), &bucket)
            .scope(scope_a)
            .collections(["*"])
            .build()
            .unwrap();
        let (_, sid_a) = conn.get_scope_id(scope_a).expect("get_scope_id");
        assert_eq!(
            conn.resolve_stream_filter(&scope_star_cfg).unwrap(),
            dcp_rs::ResolvedStreamFilter::Scope(format!("{sid_a:x}"))
        );

        let all_star_cfg = Config::builder([cb_host()], cb_username(), cb_password(), &bucket)
            .scope("*")
            .collections(["*"])
            .build()
            .unwrap();
        assert_eq!(
            conn.resolve_stream_filter(&all_star_cfg).unwrap(),
            dcp_rs::ResolvedStreamFilter::All
        );

        let missing_cfg = Config::builder([cb_host()], cb_username(), cb_password(), &bucket)
            .scope("dcp_rs_wc_none_*")
            .collections(["*"])
            .build()
            .unwrap();
        assert!(matches!(
            conn.resolve_stream_filter(&missing_cfg),
            Err(dcp_rs::DcpError::NoMatchingFilter { .. })
        ));
    }

    // 2. Live streaming with wildcard filter + mid-stream creation of a new matching collection!
    let dcp = Arc::new(Dcp::new(wc_cfg).expect("create wildcard dcp"));
    let handle = dcp.handle();
    let opened_count = Arc::new(AtomicUsize::new(0));
    let saw_new_coll = Arc::new(AtomicBool::new(false));
    let opened_bg = Arc::clone(&opened_count);
    let saw_new_bg = Arc::clone(&saw_new_coll);
    let dcp_bg = Arc::clone(&dcp);

    let worker = thread::spawn(move || {
        dcp_bg.run_with_control(move |event, ctx| {
            match event {
                DcpEvent::StreamOpened(_) => {
                    assert!(
                        ctx.manifest().is_some(),
                        "manifest tracker should be populated for wildcard streams"
                    );
                    let count = opened_bg.fetch_add(1, Ordering::SeqCst) + 1;
                    if count >= 2 && saw_new_bg.load(Ordering::SeqCst) {
                        ctx.stop();
                    }
                }
                DcpEvent::ManifestChanged(mc)
                    if mc.manifest.scopes.iter().any(|s| {
                        s.name == scope_b && s.collections.iter().any(|c| c.name == "wc_orders_4")
                    }) =>
                {
                    saw_new_bg.store(true, Ordering::SeqCst);
                }
                _ => {}
            }
            Ok(())
        })
    });

    let wait_open = Instant::now() + Duration::from_secs(10);
    while opened_count.load(Ordering::SeqCst) < 1 && Instant::now() < wait_open {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        opened_count.load(Ordering::SeqCst) >= 1,
        "initial wildcard stream should have opened"
    );

    // Create a brand-new collection matching "wc_orders_*" mid-stream!
    let (st, resp) = rest_request(
        "POST",
        &format!("/pools/default/buckets/{bucket}/scopes/{scope_b}/collections"),
        Some("name=wc_orders_4"),
    );
    assert!(
        st == 200 || st == 201,
        "create wc_orders_4 failed ({st}): {resp}"
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    while (!saw_new_coll.load(Ordering::SeqCst) || opened_count.load(Ordering::SeqCst) < 2)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    handle.stop();
    worker
        .join()
        .expect("wildcard worker panicked")
        .expect("wildcard DCP failed");

    // Clean up test scopes.
    for s in [scope_a, scope_b] {
        let _ = rest_request(
            "DELETE",
            &format!("/pools/default/buckets/{bucket}/scopes/{s}"),
            None,
        );
    }

    assert!(
        saw_new_coll.load(Ordering::SeqCst),
        "expected ManifestChanged including newly created wc_orders_4"
    );
    assert!(
        opened_count.load(Ordering::SeqCst) >= 2,
        "expected wildcard stream to automatically reopen when wc_orders_4 was created"
    );
}
