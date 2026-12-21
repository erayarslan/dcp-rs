use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dcp_rs::protocol::opcodes::{
    DataType, HelloFeature, Magic, NegotiatedFeatures, cmd, dcp_open_flags, server_cmd,
};
use dcp_rs::{
    AuthMechanism, BackfillOrder, CacheTransferOptions, Config, Connection, Dcp, DcpConnectionRole,
    DcpError, DcpEvent, DurabilityLevel, FramingExtras, OsoSnapshotFlags, OutOfOrderSnapshots,
    Packet, SnapshotFlags, SnapshotMarkerVersion, Status, StreamEndReason, StreamFlags,
    StreamOffset, VBucketState,
};
use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct MockServerStats {
    noop_acked: AtomicBool,
    buffer_ack_bytes: AtomicUsize,
    seen_collection_filter: std::sync::Mutex<String>,
}

fn write_pkt(stream: &mut TcpStream, pkt: &Packet, features: NegotiatedFeatures) {
    let bytes = pkt.to_bytes(features).expect("encode mock packet");
    stream.write_all(&bytes).expect("write mock packet");
    stream.flush().expect("flush mock packet");
}

fn read_pkt(stream: &mut TcpStream, features: NegotiatedFeatures) -> Packet {
    let mut scratch = Vec::new();
    Packet::read_from(stream, features, &mut scratch).expect("read client packet")
}

fn plain_handshake_server(
    stream: &mut TcpStream,
    negotiated: &[HelloFeature],
) -> NegotiatedFeatures {
    let empty = NegotiatedFeatures::empty();
    let h = read_pkt(stream, empty);
    assert_eq!(h.command, cmd::HELLO);
    let mut features = NegotiatedFeatures::empty();
    let mut h_res = Packet::response(cmd::HELLO, h.opaque, Status::Success);
    for &f in negotiated {
        features.insert(f);
        h_res.value.extend_from_slice(&f.code().to_be_bytes());
    }
    write_pkt(stream, &h_res, empty);

    let l = read_pkt(stream, features);
    assert_eq!(l.command, cmd::SASL_LIST_MECHS);
    let mut lr = Packet::response(cmd::SASL_LIST_MECHS, l.opaque, Status::Success);
    lr.value = b"PLAIN".to_vec();
    write_pkt(stream, &lr, features);

    let a = read_pkt(stream, features);
    assert_eq!(a.command, cmd::SASL_AUTH);
    write_pkt(
        stream,
        &Packet::response(cmd::SASL_AUTH, a.opaque, Status::Success),
        features,
    );

    let sb = read_pkt(stream, features);
    assert_eq!(sb.command, cmd::SELECT_BUCKET);
    write_pkt(
        stream,
        &Packet::response(cmd::SELECT_BUCKET, sb.opaque, Status::Success),
        features,
    );

    features
}

fn perform_scram_sha256_server(
    stream: &mut TcpStream,
    features: NegotiatedFeatures,
    expected_password: &str,
) {
    let list_req = read_pkt(stream, features);
    assert_eq!(list_req.command, cmd::SASL_LIST_MECHS);
    let mut list_res = Packet::response(cmd::SASL_LIST_MECHS, list_req.opaque, Status::Success);
    list_res.value = b"SCRAM-SHA256 PLAIN".to_vec();
    write_pkt(stream, &list_res, features);

    let auth_req = read_pkt(stream, features);
    assert_eq!(auth_req.command, cmd::SASL_AUTH);
    assert_eq!(auth_req.key, b"SCRAM-SHA256");
    let client_first = String::from_utf8(auth_req.value).expect("utf8");
    let client_first_bare = client_first.strip_prefix("n,,").expect("gs2 header");
    let client_nonce = client_first_bare
        .split(',')
        .find_map(|p| p.strip_prefix("r="))
        .expect("client nonce");

    let salt = b"mock-salt-123456";
    let iterations = 1024u32;
    let combined_nonce = format!("{client_nonce}srvNonce987");
    let server_first = format!(
        "r={combined_nonce},s={},i={iterations}",
        BASE64.encode(salt)
    );

    let mut challenge = Packet::response(cmd::SASL_AUTH, auth_req.opaque, Status::AuthContinue);
    challenge.value = server_first.as_bytes().to_vec();
    write_pkt(stream, &challenge, features);

    let step_req = read_pkt(stream, features);
    assert_eq!(step_req.command, cmd::SASL_STEP);
    let client_final = String::from_utf8(step_req.value).expect("utf8");
    let without_proof = format!("c=biws,r={combined_nonce}");
    let auth_msg = format!("{client_first_bare},{server_first},{without_proof}");

    let mut salted = [0u8; 32];
    pbkdf2_hmac::<Sha256>(expected_password.as_bytes(), salt, iterations, &mut salted);

    let mut mac = Hmac::<Sha256>::new_from_slice(&salted).unwrap();
    mac.update(b"Client Key");
    let client_key: [u8; 32] = mac.finalize().into_bytes().into();
    let stored_key = Sha256::digest(client_key);

    let mut mac = Hmac::<Sha256>::new_from_slice(&stored_key).unwrap();
    mac.update(auth_msg.as_bytes());
    let client_sig: [u8; 32] = mac.finalize().into_bytes().into();
    let expected_proof: Vec<u8> = client_key
        .iter()
        .zip(client_sig.iter())
        .map(|(a, b)| a ^ b)
        .collect();

    let got_proof_b64 = client_final
        .split(',')
        .find_map(|p| p.strip_prefix("p="))
        .expect("client proof");
    assert_eq!(BASE64.decode(got_proof_b64).unwrap(), expected_proof);

    let mut mac = Hmac::<Sha256>::new_from_slice(&salted).unwrap();
    mac.update(b"Server Key");
    let server_key: [u8; 32] = mac.finalize().into_bytes().into();

    let mut mac = Hmac::<Sha256>::new_from_slice(&server_key).unwrap();
    mac.update(auth_msg.as_bytes());
    let server_sig = mac.finalize().into_bytes();

    let mut final_res = Packet::response(cmd::SASL_STEP, step_req.opaque, Status::Success);
    final_res.value = format!("v={}", BASE64.encode(server_sig)).into_bytes();
    write_pkt(stream, &final_res, features);
}

#[test]
#[allow(clippy::too_many_lines)]
fn end_to_end_scram_collections_noop_flow_control_and_fast_stop() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let stats = Arc::new(MockServerStats {
        noop_acked: AtomicBool::new(false),
        buffer_ack_bytes: AtomicUsize::new(0),
        seen_collection_filter: std::sync::Mutex::new(String::new()),
    });
    let server_stats = Arc::clone(&stats);

    let server_thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let empty = NegotiatedFeatures::empty();

        // 1. HELLO
        let hello_req = read_pkt(&mut stream, empty);
        assert_eq!(hello_req.command, cmd::HELLO);
        let mut features = NegotiatedFeatures::empty();
        features.insert(HelloFeature::SelectBucket);
        features.insert(HelloFeature::Collections);
        features.insert(HelloFeature::Snappy);
        let mut hello_res = Packet::response(cmd::HELLO, hello_req.opaque, Status::Success);
        for code in [
            HelloFeature::SelectBucket.code(),
            HelloFeature::Collections.code(),
            HelloFeature::Snappy.code(),
        ] {
            hello_res.value.extend_from_slice(&code.to_be_bytes());
        }
        write_pkt(&mut stream, &hello_res, empty);

        // 2. SCRAM-SHA256
        perform_scram_sha256_server(&mut stream, features, "pass123");

        // 3. SELECT_BUCKET
        let sel_req = read_pkt(&mut stream, features);
        assert_eq!(sel_req.command, cmd::SELECT_BUCKET);
        assert_eq!(sel_req.key, b"shop");
        write_pkt(
            &mut stream,
            &Packet::response(cmd::SELECT_BUCKET, sel_req.opaque, Status::Success),
            features,
        );

        // 4. GET_CLUSTER_CONFIG -> 2 vBuckets (Snappy-compressed when SnappyEverywhere is active)
        let cfg_req = read_pkt(&mut stream, features);
        assert_eq!(cfg_req.command, cmd::GET_CLUSTER_CONFIG);
        let mut cfg_res =
            Packet::response(cmd::GET_CLUSTER_CONFIG, cfg_req.opaque, Status::Success);
        let cfg_json = br#"{"vBucketServerMap":{"vBucketMap":[[0],[0]]}}"#;
        #[cfg(feature = "snappy")]
        {
            cfg_res.datatype = DataType(DataType::JSON | DataType::SNAPPY);
            cfg_res.value = snap::raw::Encoder::new().compress_vec(cfg_json).unwrap();
        }
        #[cfg(not(feature = "snappy"))]
        {
            cfg_res.datatype = DataType(DataType::JSON);
            cfg_res.value = cfg_json.to_vec();
        }
        write_pkt(&mut stream, &cfg_res, features);

        // 5. COLLECTIONS_GET_ID -> manifest=5, cid=26 (0x1a)
        let cid_req = read_pkt(&mut stream, features);
        assert_eq!(cid_req.command, cmd::COLLECTIONS_GET_ID);
        assert_eq!(cid_req.value, b"inventory.orders");
        let mut cid_res =
            Packet::response(cmd::COLLECTIONS_GET_ID, cid_req.opaque, Status::Success);
        cid_res.extras.extend_from_slice(&5u64.to_be_bytes());
        cid_res.extras.extend_from_slice(&26u32.to_be_bytes());
        write_pkt(&mut stream, &cid_res, features);

        // 6. DCP_OPEN_CONNECTION (verify INCLUDE_DELETE_TIMES auto-set when enable_expiry_opcode is on)
        let open_req = read_pkt(&mut stream, features);
        assert_eq!(open_req.command, cmd::DCP_OPEN_CONNECTION);
        let open_flags = u32::from_be_bytes(open_req.extras[4..8].try_into().unwrap());
        assert_ne!(open_flags & dcp_open_flags::PRODUCER, 0);
        assert_ne!(open_flags & dcp_open_flags::INCLUDE_DELETE_TIMES, 0);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open_req.opaque, Status::Success),
            features,
        );

        // 7. DCP_CONTROL loop until first DCP_STREAM_REQUEST
        loop {
            let pkt = read_pkt(&mut stream, features);
            if pkt.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, pkt.opaque, Status::Success),
                    features,
                );
                continue;
            }
            assert_eq!(pkt.command, cmd::DCP_STREAM_REQUEST);
            *server_stats.seen_collection_filter.lock().unwrap() =
                String::from_utf8(pkt.value.clone()).unwrap();
            let mut sr0 = Packet::response(cmd::DCP_STREAM_REQUEST, pkt.opaque, Status::Success);
            sr0.value.extend_from_slice(&0x1111u64.to_be_bytes());
            sr0.value.extend_from_slice(&0u64.to_be_bytes());
            write_pkt(&mut stream, &sr0, features);
            break;
        }

        // Second DCP_STREAM_REQUEST (vb 1)
        let sr1_req = read_pkt(&mut stream, features);
        assert_eq!(sr1_req.command, cmd::DCP_STREAM_REQUEST);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_STREAM_REQUEST, sr1_req.opaque, Status::Success),
            features,
        );

        // Server-initiated DCP_NOOP -> verify client acknowledges it
        let noop_req = Packet::request(cmd::DCP_NOOP, 0x7777);
        write_pkt(&mut stream, &noop_req, features);
        let noop_res = read_pkt(&mut stream, features);
        assert_eq!(noop_res.command, cmd::DCP_NOOP);
        assert_eq!(noop_res.opaque, 0x7777);
        assert!(noop_res.magic.is_response());
        server_stats.noop_acked.store(true, Ordering::SeqCst);

        // SnapshotMarker + 4 mutations large enough to trigger DCP_BUFFER_ACK
        let mut snap = Packet::request(cmd::DCP_SNAPSHOT_MARKER, 100);
        snap.vbucket = 0;
        snap.extras.extend_from_slice(&1u64.to_be_bytes());
        snap.extras.extend_from_slice(&4u64.to_be_bytes());
        snap.extras.extend_from_slice(&2u32.to_be_bytes());
        write_pkt(&mut stream, &snap, features);

        for seq in 1..=4u64 {
            let mut m = Packet::request(cmd::DCP_MUTATION, 100 + seq as u32);
            m.vbucket = (seq % 2) as u16;
            m.collection_id = 26;
            m.key = format!("order-{seq}").into_bytes();
            m.extras = vec![0u8; 31];
            m.extras[0..8].copy_from_slice(&seq.to_be_bytes());
            let body = format!("{{\"id\":{seq},\"pad\":\"{}\"}}", "x".repeat(400));
            #[cfg(feature = "snappy")]
            {
                m.datatype = DataType(DataType::JSON | DataType::SNAPPY);
                m.value = snap::raw::Encoder::new()
                    .compress_vec(body.as_bytes())
                    .unwrap();
            }
            #[cfg(not(feature = "snappy"))]
            {
                m.datatype = DataType(DataType::JSON);
                m.value = body.into_bytes();
            }
            write_pkt(&mut stream, &m, features);
        }

        // Expect DCP_BUFFER_ACK from client
        let ack = read_pkt(&mut stream, features);
        assert_eq!(ack.command, cmd::DCP_BUFFER_ACK);
        let acked = u32::from_be_bytes(ack.extras[0..4].try_into().unwrap()) as usize;
        server_stats.buffer_ack_bytes.store(acked, Ordering::SeqCst);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_BUFFER_ACK, ack.opaque, Status::Success),
            features,
        );

        let mut sink = [0u8; 256];
        while matches!(std::io::Read::read(&mut stream, &mut sink), Ok(n) if n > 0) {}
    });

    let cfg = Config::builder(
        ["127.0.0.1:1".to_owned(), addr.to_string()],
        "eray",
        "pass123",
        "shop",
    )
    .scope("inventory")
    .collections(["orders"])
    .group_name("unit-mock")
    .connection_buffer_size(1024)
    .buffer_ack_threshold(0.25)
    .connect_timeout(Duration::from_secs(2))
    .build()
    .unwrap();

    let dcp = Arc::new(Dcp::new(cfg).unwrap());
    let handle = dcp.handle();
    let seen_mutations = Arc::new(AtomicUsize::new(0));
    let seen_opened = Arc::new(AtomicUsize::new(0));
    let seen_clone = Arc::clone(&seen_mutations);
    let opened_clone = Arc::clone(&seen_opened);

    let dcp_bg = Arc::clone(&dcp);
    let client_thread = thread::spawn(move || {
        dcp_bg.run(move |ev| {
            match ev {
                DcpEvent::StreamOpened(so) => {
                    if so.vbucket == 0 {
                        assert_eq!(so.failover_log.len(), 1);
                        assert_eq!(so.failover_log[0].vb_uuid, 0x1111);
                    }
                    opened_clone.fetch_add(1, Ordering::SeqCst);
                }
                DcpEvent::Mutation(m) => {
                    assert_eq!(m.collection_id, 26);
                    assert!(m.is_json());
                    assert!(!m.datatype.is_snappy());
                    assert!(m.value_str().unwrap().contains("\"pad\":"));
                    seen_clone.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            Ok(())
        })
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while (seen_mutations.load(Ordering::SeqCst) < 4
        || stats.buffer_ack_bytes.load(Ordering::SeqCst) == 0)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(seen_opened.load(Ordering::SeqCst), 2);
    assert_eq!(seen_mutations.load(Ordering::SeqCst), 4);
    assert!(stats.noop_acked.load(Ordering::SeqCst));
    assert!(stats.buffer_ack_bytes.load(Ordering::SeqCst) >= 256);
    assert_eq!(
        *stats.seen_collection_filter.lock().unwrap(),
        r#"{"collections":["1a"]}"#
    );

    let stop_t0 = Instant::now();
    handle.stop_and_wait();
    assert!(
        stop_t0.elapsed() < Duration::from_millis(500),
        "stop() took too long: {:?}",
        stop_t0.elapsed()
    );

    client_thread.join().unwrap().unwrap();
    server_thread.join().unwrap();
}

#[test]
fn surfaces_vbucket_rollback_error_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let empty = plain_handshake_server(&mut stream, &[]);

        let open = read_pkt(&mut stream, empty);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            empty,
        );

        loop {
            let p = read_pkt(&mut stream, empty);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    empty,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            let mut rb = Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Rollback);
            rb.value = 42u64.to_be_bytes().to_vec();
            write_pkt(&mut stream, &rb, empty);
            break;
        }
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "b")
        .auth_mechanism(AuthMechanism::Plain)
        .vbuckets([7u16])
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let err = dcp.run(|_| Ok(())).expect_err("expected Rollback error");
    assert!(
        matches!(
            err,
            DcpError::Rollback {
                vbucket: 7,
                stream_id: None,
                rollback_seqno: 42
            }
        ),
        "unexpected error: {err:?}"
    );
    server.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn sync_writes_prepare_commit_abort_snapshot_ack_and_mb46634_flow_control() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let features = plain_handshake_server(
            &mut stream,
            &[
                HelloFeature::Collections,
                HelloFeature::SyncReplication,
                HelloFeature::AltRequests,
            ],
        );

        let open = read_pkt(&mut stream, features);
        assert_eq!(open.command, cmd::DCP_OPEN_CONNECTION);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            features,
        );

        let mut controls: Vec<(String, String)> = Vec::new();
        let sr_opaque = loop {
            let p = read_pkt(&mut stream, features);
            if p.command == cmd::DCP_CONTROL {
                controls.push((
                    String::from_utf8(p.key).unwrap(),
                    String::from_utf8(p.value).unwrap(),
                ));
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    features,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            write_pkt(
                &mut stream,
                &Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Success),
                features,
            );
            break p.opaque;
        };

        // Verify consumer_name is sent BEFORE enable_sync_writes!
        let cname_idx = controls
            .iter()
            .position(|(k, v)| k == "consumer_name" && v == "replica-1")
            .expect("consumer_name control");
        let sync_idx = controls
            .iter()
            .position(|(k, v)| k == "enable_sync_writes" && v == "true")
            .expect("enable_sync_writes control");
        assert!(cname_idx < sync_idx);
        assert!(
            controls
                .iter()
                .any(|(k, v)| k == "max_marker_version" && v == "2.2")
        );
        assert!(
            controls
                .iter()
                .any(|(k, v)| k == "backfill_order" && v == "sequential")
        );

        // Send SnapshotMarker V2.2 with ACK flag set (start=1, end=3)
        let mut sm = Packet::request(cmd::DCP_SNAPSHOT_MARKER, 0x5555);
        sm.vbucket = 0;
        sm.extras = vec![0x02];
        let mut sm_val = vec![0u8; 52];
        sm_val[0..8].copy_from_slice(&1u64.to_be_bytes());
        sm_val[8..16].copy_from_slice(&3u64.to_be_bytes());
        sm_val[16..20].copy_from_slice(&(SnapshotFlags::DISK | SnapshotFlags::ACK).to_be_bytes());
        sm_val[20..28].copy_from_slice(&2u64.to_be_bytes());
        sm_val[28..36].copy_from_slice(&2u64.to_be_bytes());
        sm_val[36..44].copy_from_slice(&0u64.to_be_bytes());
        sm_val[44..52].copy_from_slice(&1u64.to_be_bytes());
        sm.value = sm_val;
        let sm_bytes = sm.to_bytes(features).unwrap().len();
        write_pkt(&mut stream, &sm, features);

        // Send DCP_PREPARE (seqno=1, Majority)
        let mut prep = Packet::request(cmd::DCP_PREPARE, sr_opaque);
        prep.vbucket = 0;
        prep.collection_id = 0;
        prep.key = b"doc-sync".to_vec();
        prep.extras = vec![0u8; 31];
        prep.extras[0..8].copy_from_slice(&1u64.to_be_bytes());
        prep.extras[30] = DurabilityLevel::Majority.as_u8();
        prep.value = br#"{"durable":true}"#.to_vec();
        let prep_bytes = prep.to_bytes(features).unwrap().len();
        write_pkt(&mut stream, &prep, features);

        // Client calls ctx.seqno_ack(0, 1) -> verify opaque matches stream opaque!
        let seq_ack = read_pkt(&mut stream, features);
        assert_eq!(seq_ack.command, cmd::DCP_SEQNO_ACKNOWLEDGED);
        assert_eq!(seq_ack.vbucket, 0);
        assert_eq!(seq_ack.opaque, sr_opaque);
        assert_eq!(
            u64::from_be_bytes(seq_ack.extras[0..8].try_into().unwrap()),
            1
        );

        // Send DCP_COMMIT (prepared=1, commit=2)
        let mut commit = Packet::request(cmd::DCP_COMMIT, sr_opaque);
        commit.vbucket = 0;
        commit.key = b"doc-sync".to_vec();
        commit.extras.extend_from_slice(&1u64.to_be_bytes());
        commit.extras.extend_from_slice(&2u64.to_be_bytes());
        let commit_bytes = commit.to_bytes(features).unwrap().len();
        write_pkt(&mut stream, &commit, features);

        // Send DCP_ABORT (prepared=3, abort=3) -> completes snapshot end_seqno=3!
        let mut abort = Packet::request(cmd::DCP_ABORT, sr_opaque);
        abort.vbucket = 0;
        abort.key = b"doc-abort".to_vec();
        abort.extras.extend_from_slice(&3u64.to_be_bytes());
        abort.extras.extend_from_slice(&3u64.to_be_bytes());
        let abort_bytes = abort.to_bytes(features).unwrap().len();
        write_pkt(&mut stream, &abort, features);

        // Expect auto SnapshotMarker ACK response (opaque=0x5555) and DCP_BUFFER_ACK with +2 MB-46634 bytes!
        let mut got_snap_ack = false;
        let mut total_buf_ack = 0usize;
        for _ in 0..4 {
            let mut scratch = Vec::new();
            let Ok(pkt) = Packet::read_from(&mut stream, features, &mut scratch) else {
                break;
            };
            if pkt.command == cmd::DCP_SNAPSHOT_MARKER && pkt.magic.is_response() {
                assert_eq!(pkt.opaque, 0x5555);
                assert!(pkt.status.is_success());
                got_snap_ack = true;
            } else if pkt.command == cmd::DCP_BUFFER_ACK {
                total_buf_ack += u32::from_be_bytes(pkt.extras[0..4].try_into().unwrap()) as usize;
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_BUFFER_ACK, pkt.opaque, Status::Success),
                    features,
                );
            }
        }
        assert!(got_snap_ack, "expected automatic SnapshotMarker ACK");
        let expected_bytes = sm_bytes + (prep_bytes + 2) + commit_bytes + abort_bytes;
        assert_eq!(total_buf_ack, expected_bytes);
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "b")
        .auth_mechanism(AuthMechanism::Plain)
        .all_collections()
        .vbuckets([0u16])
        .enable_sync_writes(true)
        .consumer_name("replica-1")
        .max_marker_version(SnapshotMarkerVersion::V2_2)
        .backfill_order(BackfillOrder::Sequential)
        .connection_buffer_size(64 * 1024)
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let mut saw_prepare = false;
    let mut saw_commit = false;
    let mut saw_abort = false;

    dcp.run_with_control(|event, ctx| {
        match event {
            DcpEvent::SnapshotMarker(sm) => {
                assert_eq!(sm.purge_seqno, Some(0));
                assert_eq!(sm.high_prepared_seqno, Some(1));
                assert!(sm.flags.requires_ack());
            }
            DcpEvent::Prepare(p) => {
                saw_prepare = true;
                assert_eq!(p.durability, DurabilityLevel::Majority);
                ctx.seqno_ack(p.vbucket, p.by_seqno)?;
            }
            DcpEvent::Commit(c) => {
                saw_commit = true;
                assert_eq!(c.prepared_seqno, 1);
                assert_eq!(c.commit_seqno, 2);
            }
            DcpEvent::Abort(a) => {
                saw_abort = true;
                assert_eq!(a.abort_seqno, 3);
                // Flush remaining unacked flow-control bytes before exiting so server verifies MB-46634 total!
                ctx.flush_buffer_ack()?;
                ctx.stop();
            }
            _ => {}
        }
        Ok(())
    })
    .unwrap();

    assert!(saw_prepare && saw_commit && saw_abort);
    server.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn stream_id_scope_filter_oso_cache_transfer_and_dynamic_close_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let features = plain_handshake_server(
            &mut stream,
            &[HelloFeature::Collections, HelloFeature::AltRequests],
        );

        // COLLECTIONS_GET_SCOPE_ID ("inventory" -> uid=10, sid=8)
        let sid_req = read_pkt(&mut stream, features);
        assert_eq!(sid_req.command, cmd::COLLECTIONS_GET_SCOPE_ID);
        assert_eq!(sid_req.value, b"inventory");
        let mut sid_res = Packet::response(
            cmd::COLLECTIONS_GET_SCOPE_ID,
            sid_req.opaque,
            Status::Success,
        );
        sid_res.extras.extend_from_slice(&10u64.to_be_bytes());
        sid_res.extras.extend_from_slice(&8u32.to_be_bytes());
        write_pkt(&mut stream, &sid_res, features);

        let open = read_pkt(&mut stream, features);
        assert_eq!(open.command, cmd::DCP_OPEN_CONNECTION);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            features,
        );

        let sr_opaque = loop {
            let p = read_pkt(&mut stream, features);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    features,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            let flags = StreamFlags(u32::from_be_bytes(p.extras[0..4].try_into().unwrap()));
            assert!(flags.contains(StreamFlags::CACHE_TRANSFER));
            let val: serde_json::Value = serde_json::from_slice(&p.value).unwrap();
            assert_eq!(val["scope"], "8");
            assert_eq!(val["sid"], 12);
            assert_eq!(val["cts"]["all_keys"], true);
            write_pkt(
                &mut stream,
                &Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Success),
                features,
            );
            break p.opaque;
        };

        let sid_frame = FramingExtras {
            stream_id: Some(12),
            ..FramingExtras::default()
        };

        // CacheTransfer + CacheTransferEnd with StreamID=12
        let mut ct = Packet::request(cmd::DCP_CACHE_TRANSFER, sr_opaque);
        ct.vbucket = 0;
        ct.frames = sid_frame.clone();
        ct.value.extend_from_slice(&100u64.to_be_bytes());
        ct.value.extend_from_slice(&1u64.to_be_bytes());
        ct.value.extend_from_slice(&1u64.to_be_bytes());
        ct.value.extend_from_slice(&2u32.to_be_bytes());
        ct.value.extend_from_slice(&0u32.to_be_bytes());
        ct.value.extend_from_slice(&0u32.to_be_bytes());
        ct.value.extend_from_slice(&3u16.to_be_bytes());
        ct.value.push(DataType::RAW);
        ct.value.push(7);
        ct.value.push(0); // cid=0
        ct.value.extend_from_slice(b"k1");
        ct.value.extend_from_slice(b"v1");
        write_pkt(&mut stream, &ct, features);

        let mut cte = Packet::request(cmd::DCP_CACHE_TRANSFER_END, sr_opaque);
        cte.vbucket = 0;
        cte.frames = sid_frame.clone();
        write_pkt(&mut stream, &cte, features);

        // OSO Snapshot Start & End
        let mut oso_start = Packet::request(cmd::DCP_OSO_SNAPSHOT, sr_opaque);
        oso_start.vbucket = 0;
        oso_start.frames = sid_frame.clone();
        oso_start.extras = OsoSnapshotFlags::Start.as_u32().to_be_bytes().to_vec();
        write_pkt(&mut stream, &oso_start, features);

        let mut oso_end = Packet::request(cmd::DCP_OSO_SNAPSHOT, sr_opaque);
        oso_end.vbucket = 0;
        oso_end.frames = sid_frame.clone();
        oso_end.extras = OsoSnapshotFlags::End.as_u32().to_be_bytes().to_vec();
        write_pkt(&mut stream, &oso_end, features);

        // Client calls ctx.close_stream(0, Some(12)) -> verify DcpStreamId framing extra!
        let close_req = read_pkt(&mut stream, features);
        assert_eq!(close_req.command, cmd::DCP_CLOSE_STREAM);
        assert_eq!(close_req.vbucket, 0);
        assert_eq!(close_req.frames.stream_id, Some(12));
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_CLOSE_STREAM, close_req.opaque, Status::Success),
            features,
        );

        let mut end = Packet::request(cmd::DCP_STREAM_END, sr_opaque);
        end.vbucket = 0;
        end.frames = sid_frame;
        end.extras = 1u32.to_be_bytes().to_vec(); // Closed
        write_pkt(&mut stream, &end, features);
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "b")
        .auth_mechanism(AuthMechanism::Plain)
        .filter_by_scope("inventory")
        .vbuckets([0u16])
        .enable_stream_id(true)
        .enable_cache_transfer(true)
        .out_of_order_snapshots(OutOfOrderSnapshots::EnabledWithSeqnoAdvanced)
        .stream_offset(
            0,
            StreamOffset::from_beginning()
                .with_stream_id(12)
                .with_cache_transfer(CacheTransferOptions {
                    free_memory: Some(1024 * 1024),
                    all_keys: Some(true),
                }),
        )
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let mut saw_ct = false;
    let mut saw_cte = false;
    let mut saw_oso_start = false;
    let mut saw_oso_end = false;
    let mut saw_closed = false;

    dcp.run_with_control(|event, ctx| {
        assert_eq!(event.stream_id(), Some(12));
        match event {
            DcpEvent::CacheTransfer(ct) => {
                saw_ct = true;
                assert_eq!(ct.items.len(), 1);
                assert_eq!(ct.items[0].key, b"k1");
                assert_eq!(ct.items[0].value, b"v1");
            }
            DcpEvent::CacheTransferEnd(_) => saw_cte = true,
            DcpEvent::OsoSnapshot(o) if o.flags == OsoSnapshotFlags::Start => saw_oso_start = true,
            DcpEvent::OsoSnapshot(o) if o.flags == OsoSnapshotFlags::End => {
                saw_oso_end = true;
                ctx.close_stream(0, Some(12))?;
            }
            DcpEvent::StreamEnd(se) => {
                assert_eq!(se.reason, StreamEndReason::Closed);
                saw_closed = true;
                ctx.stop();
            }
            _ => {}
        }
        Ok(())
    })
    .unwrap();

    assert!(saw_ct && saw_cte && saw_oso_start && saw_oso_end && saw_closed);
    server.join().unwrap();
}

#[test]
fn metadata_commands_and_consumer_add_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let features = plain_handshake_server(&mut stream, &[HelloFeature::Collections]);

        // 1. GET_ALL_VB_SEQNOS (state=Active, cid=8)
        let req = read_pkt(&mut stream, features);
        assert_eq!(req.command, cmd::GET_ALL_VB_SEQNOS);
        assert_eq!(req.extras.len(), 8);
        assert_eq!(u32::from_be_bytes(req.extras[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_be_bytes(req.extras[4..8].try_into().unwrap()), 8);
        let mut res = Packet::response(cmd::GET_ALL_VB_SEQNOS, req.opaque, Status::Success);
        res.value.extend_from_slice(&0u16.to_be_bytes());
        res.value.extend_from_slice(&123u64.to_be_bytes());
        write_pkt(&mut stream, &res, features);

        // 2. COLLECTIONS_GET_MANIFEST
        let req = read_pkt(&mut stream, features);
        assert_eq!(req.command, cmd::COLLECTIONS_GET_MANIFEST);
        let mut res = Packet::response(cmd::COLLECTIONS_GET_MANIFEST, req.opaque, Status::Success);
        res.value = br#"{"uid":"a","scopes":[{"name":"_default","uid":"0","collections":[{"name":"_default","uid":"0"}]}]}"#.to_vec();
        write_pkt(&mut stream, &res, features);

        // 3. STAT ("vbucket-seqno 0") -> 2 entries + empty terminator
        let req = read_pkt(&mut stream, features);
        assert_eq!(req.command, cmd::STAT);
        assert_eq!(req.key, b"vbucket-seqno 0");
        for (k, v) in [
            ("vb_0:high_seqno", "123"),
            ("vb_0:vb_uuid", "999"),
            ("", ""),
        ] {
            let mut r = Packet::response(cmd::STAT, req.opaque, Status::Success);
            r.key = k.as_bytes().to_vec();
            r.value = v.as_bytes().to_vec();
            write_pkt(&mut stream, &r, features);
        }

        // 4. SEQNO_PERSISTENCE
        let req = read_pkt(&mut stream, features);
        assert_eq!(req.command, cmd::SEQNO_PERSISTENCE);
        assert_eq!(req.vbucket, 3);
        assert_eq!(u64::from_be_bytes(req.extras[0..8].try_into().unwrap()), 55);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::SEQNO_PERSISTENCE, req.opaque, Status::Success),
            features,
        );

        // 5. GET_RANDOM
        let req = read_pkt(&mut stream, features);
        assert_eq!(req.command, cmd::GET_RANDOM);
        let mut r = Packet::response(cmd::GET_RANDOM, req.opaque, Status::Success);
        r.key = b"rand_key".to_vec();
        r.value = b"rand_val".to_vec();
        write_pkt(&mut stream, &r, features);

        // 6. Consumer DCP_OPEN_CONNECTION + DCP_ADD_STREAM
        let req = read_pkt(&mut stream, features);
        assert_eq!(req.command, cmd::DCP_OPEN_CONNECTION);
        let flags = u32::from_be_bytes(req.extras[4..8].try_into().unwrap());
        assert_eq!(flags, dcp_open_flags::CONSUMER);
        assert_eq!(
            String::from_utf8(req.value).unwrap(),
            r#"{"consumer_name":"c1"}"#
        );
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, req.opaque, Status::Success),
            features,
        );

        let add = read_pkt(&mut stream, features);
        assert_eq!(add.command, cmd::DCP_ADD_STREAM);
        assert_eq!(add.vbucket, 5);
        let mut add_res = Packet::response(cmd::DCP_ADD_STREAM, add.opaque, Status::Success);
        add_res.extras = 0xfeed_beef_u32.to_be_bytes().to_vec();
        write_pkt(&mut stream, &add_res, features);
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "b")
        .auth_mechanism(AuthMechanism::Plain)
        .role(DcpConnectionRole::Consumer {
            consumer_name: Some("c1".to_owned()),
        })
        .build()
        .unwrap();

    let mut conn = Connection::connect(&cfg).unwrap();
    conn.authenticate_and_select_bucket(&cfg).unwrap();

    let seqnos = conn
        .get_vbucket_seqnos(Some(VBucketState::Active), Some(8))
        .unwrap();
    assert_eq!(seqnos.len(), 1);
    assert_eq!(seqnos[0].seqno, 123);

    let manifest = conn.get_collections_manifest().unwrap();
    assert_eq!(manifest.uid_u64(), Some(10));
    assert_eq!(manifest.scopes[0].name, "_default");

    let stats = conn.get_stats(Some("vbucket-seqno 0")).unwrap();
    assert_eq!(stats.len(), 2);
    assert_eq!(stats[0], ("vb_0:high_seqno".to_owned(), "123".to_owned()));

    conn.persist_seqno(3, 55).unwrap();
    let (rk, rv) = conn.get_random_key(None).unwrap();
    assert_eq!(rk, b"rand_key");
    assert_eq!(rv, b"rand_val");

    conn.open_dcp_connection(&cfg).unwrap();
    let stream_opaque = conn.add_stream(5, StreamFlags::ACTIVE_VB_ONLY).unwrap();
    assert_eq!(stream_opaque, 0xfeed_beef);

    server.join().unwrap();
}

#[test]
fn detects_dead_connection_when_server_goes_silent() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let empty = plain_handshake_server(&mut stream, &[]);

        let open = read_pkt(&mut stream, empty);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            empty,
        );

        loop {
            let p = read_pkt(&mut stream, empty);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    empty,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            write_pkt(
                &mut stream,
                &Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Success),
                empty,
            );
            break;
        }

        // Stay completely silent until the client disconnects on DeadConnection timeout.
        let mut buf = [0u8; 64];
        while matches!(std::io::Read::read(&mut stream, &mut buf), Ok(n) if n > 0) {}
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "b")
        .auth_mechanism(AuthMechanism::Plain)
        .vbuckets([0u16])
        .dead_connection_timeout(Duration::from_millis(120))
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let err = dcp
        .run(|_| Ok(()))
        .expect_err("expected DeadConnection error");
    assert!(
        matches!(err, DcpError::DeadConnection { .. }),
        "unexpected error: {err:?}"
    );
    server.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_node_cluster_routing_and_live_rebalance() {
    let listener_a = TcpListener::bind("127.0.0.1:0").expect("bind node A");
    let listener_b = TcpListener::bind("127.0.0.1:0").expect("bind node B");
    let addr_a = listener_a.local_addr().unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    let cfg_rev1 = format!(
        r#"{{
            "rev": 1,
            "revEpoch": 1,
            "name": "shop",
            "vBucketServerMap": {{
                "serverList": ["{addr_a}", "{addr_b}"],
                "vBucketMap": [[0], [0], [1], [1]]
            }},
            "nodesExt": [
                {{"hostname": "127.0.0.1", "services": {{"kv": {}}}}},
                {{"hostname": "127.0.0.1", "services": {{"kv": {}}}}}
            ]
        }}"#,
        addr_a.port(),
        addr_b.port()
    );
    let cfg_rev2 = format!(
        r#"{{
            "rev": 2,
            "revEpoch": 1,
            "name": "shop",
            "vBucketServerMap": {{
                "serverList": ["{addr_a}", "{addr_b}"],
                "vBucketMap": [[0], [1], [1], [1]]
            }},
            "nodesExt": [
                {{"hostname": "127.0.0.1", "services": {{"kv": {}}}}},
                {{"hostname": "127.0.0.1", "services": {{"kv": {}}}}}
            ]
        }}"#,
        addr_a.port(),
        addr_b.port()
    );

    let closed_vb1_on_a = Arc::new(AtomicBool::new(false));
    let closed_vb1_on_a_srv = Arc::clone(&closed_vb1_on_a);
    let resumed_vb1_seqno_on_b = Arc::new(AtomicUsize::new(0));
    let resumed_vb1_seqno_on_b_srv = Arc::clone(&resumed_vb1_seqno_on_b);

    let server_a = thread::spawn(move || {
        let (mut stream, _) = listener_a.accept().expect("accept A");
        let features = plain_handshake_server(
            &mut stream,
            &[
                HelloFeature::Duplex,
                HelloFeature::ClusterMapChangeNotification,
            ],
        );

        // Initial GET_CLUSTER_CONFIG
        let cfg_req = read_pkt(&mut stream, features);
        assert_eq!(cfg_req.command, cmd::GET_CLUSTER_CONFIG);
        let mut cfg_res =
            Packet::response(cmd::GET_CLUSTER_CONFIG, cfg_req.opaque, Status::Success);
        cfg_res.value = cfg_rev1.into_bytes();
        write_pkt(&mut stream, &cfg_res, features);

        // DCP_OPEN + DCP_CONTROL + 2 stream requests (vb 0, vb 1)
        let open = read_pkt(&mut stream, features);
        assert_eq!(open.command, cmd::DCP_OPEN_CONNECTION);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            features,
        );

        let mut opened = 0usize;
        let mut vb1_opaque = 0u32;
        while opened < 2 {
            let p = read_pkt(&mut stream, features);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    features,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            assert!(p.vbucket == 0 || p.vbucket == 1);
            if p.vbucket == 1 {
                vb1_opaque = p.opaque;
            }
            let mut sr = Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Success);
            sr.value.extend_from_slice(&0xaaaa_u64.to_be_bytes());
            sr.value.extend_from_slice(&0u64.to_be_bytes());
            write_pkt(&mut stream, &sr, features);
            opened += 1;
        }

        // Send snapshot + mutations seq 1..=2 on vb 1, and seq 1 on vb 0.
        let mut snap = Packet::request(cmd::DCP_SNAPSHOT_MARKER, vb1_opaque);
        snap.vbucket = 1;
        snap.extras.extend_from_slice(&1u64.to_be_bytes());
        snap.extras.extend_from_slice(&2u64.to_be_bytes());
        snap.extras
            .extend_from_slice(&(SnapshotFlags::MEMORY | SnapshotFlags::ACK).to_be_bytes());
        write_pkt(&mut stream, &snap, features);

        for (vb, seq) in [(0u16, 1u64), (1, 1), (1, 2)] {
            let mut m = Packet::request(cmd::DCP_MUTATION, 500 + seq as u32);
            m.vbucket = vb;
            m.key = format!("a-vb{vb}-s{seq}").into_bytes();
            m.extras = vec![0u8; 31];
            m.extras[0..8].copy_from_slice(&seq.to_be_bytes());
            m.value = b"from-a".to_vec();
            write_pkt(&mut stream, &m, features);
        }

        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let ack = read_pkt(&mut stream, features);
        assert_eq!(
            (ack.command, ack.opaque),
            (cmd::DCP_SNAPSHOT_MARKER, vb1_opaque)
        );

        // Push duplex ClustermapChangeNotification (magic 0x82, opcode 0x01) moving vb 1 -> node B!
        let mut push = Packet {
            magic: Magic::ServerRequest,
            command: server_cmd::CLUSTERMAP_CHANGE_NOTIFICATION,
            key: b"shop".to_vec(),
            value: cfg_rev2.into_bytes(),
            ..Packet::default()
        };
        push.extras.extend_from_slice(&1i64.to_be_bytes());
        push.extras.extend_from_slice(&2i64.to_be_bytes());
        write_pkt(&mut stream, &push, features);

        // This packet was already queued on A when the vBucket moved.
        let mut late = Packet::request(cmd::DCP_MUTATION, vb1_opaque);
        late.vbucket = 1;
        late.key = b"stale".to_vec();
        late.extras = vec![0; 31];
        late.extras[..8].copy_from_slice(&3u64.to_be_bytes());
        write_pkt(&mut stream, &late, features);

        // Expect client to send DCP_CLOSE_STREAM for vb 1 on node A!
        let mut scratch = Vec::new();
        while let Ok(pkt) = Packet::read_from(&mut stream, features, &mut scratch) {
            if pkt.command == cmd::DCP_CLOSE_STREAM && pkt.vbucket == 1 {
                closed_vb1_on_a_srv.store(true, Ordering::SeqCst);
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CLOSE_STREAM, pkt.opaque, Status::Success),
                    features,
                );
            } else if pkt.command == cmd::DCP_BUFFER_ACK {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_BUFFER_ACK, pkt.opaque, Status::Success),
                    features,
                );
            }
        }
    });

    let server_b = thread::spawn(move || {
        let (mut stream, _) = listener_b.accept().expect("accept B");
        let features = plain_handshake_server(
            &mut stream,
            &[
                HelloFeature::Duplex,
                HelloFeature::ClusterMapChangeNotification,
            ],
        );

        let open = read_pkt(&mut stream, features);
        assert_eq!(open.command, cmd::DCP_OPEN_CONNECTION);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            features,
        );

        let mut opened = 0usize;
        while opened < 2 {
            let p = read_pkt(&mut stream, features);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    features,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            assert!(p.vbucket == 2 || p.vbucket == 3);
            write_pkt(
                &mut stream,
                &Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Success),
                features,
            );
            opened += 1;
        }

        // Send initial mutations for vb 2 and vb 3.
        for vb in [2u16, 3u16] {
            let mut m = Packet::request(cmd::DCP_MUTATION, 600 + u32::from(vb));
            m.vbucket = vb;
            m.key = format!("b-vb{vb}-s1").into_bytes();
            m.extras = vec![0u8; 31];
            m.extras[0..8].copy_from_slice(&1u64.to_be_bytes());
            m.value = b"from-b".to_vec();
            write_pkt(&mut stream, &m, features);
        }

        // Wait for migrated vb 1 DCP_STREAM_REQUEST from coordinator and verify exact checkpoint seqno!
        let mut scratch = Vec::new();
        while let Ok(pkt) = Packet::read_from(&mut stream, features, &mut scratch) {
            assert_ne!(
                pkt.command,
                cmd::DCP_SNAPSHOT_MARKER,
                "node B received node A's ACK"
            );
            if pkt.command == cmd::DCP_STREAM_REQUEST && pkt.vbucket == 1 {
                let start_seqno = u64::from_be_bytes(pkt.extras[8..16].try_into().unwrap());
                let vb_uuid = u64::from_be_bytes(pkt.extras[24..32].try_into().unwrap());
                assert_eq!(vb_uuid, 0xaaaa);
                resumed_vb1_seqno_on_b_srv.store(start_seqno as usize, Ordering::SeqCst);
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_STREAM_REQUEST, pkt.opaque, Status::Success),
                    features,
                );

                // Stream post-rebalance mutation seqno 3 on vb 1 from node B!
                let mut m = Packet::request(cmd::DCP_MUTATION, 703);
                m.vbucket = 1;
                m.key = b"b-vb1-s3".to_vec();
                m.extras = vec![0u8; 31];
                m.extras[0..8].copy_from_slice(&3u64.to_be_bytes());
                m.value = b"migrated".to_vec();
                write_pkt(&mut stream, &m, features);
            } else if pkt.command == cmd::DCP_BUFFER_ACK {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_BUFFER_ACK, pkt.opaque, Status::Success),
                    features,
                );
            }
        }
    });

    let cfg = Config::builder([addr_a.to_string()], "u", "p", "shop")
        .auth_mechanism(AuthMechanism::Plain)
        .all_collections()
        .auto_ack_snapshots(false)
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let mut keys = Vec::new();
    let mut saw_cluster_map_v2 = false;
    let mut marker = None;

    dcp.run_with_control(|event, ctx| {
        match event {
            DcpEvent::ClusterMapChanged(cm) if cm.rev == 2 => {
                saw_cluster_map_v2 = true;
            }
            DcpEvent::SnapshotMarker(_) => marker = ctx.snapshot_opaque(),
            DcpEvent::Mutation(m) => {
                let k = m.key_str().unwrap().to_owned();
                assert_ne!(k, "stale");
                if k == "a-vb1-s2" {
                    ctx.ack_snapshot(marker.take().unwrap())?;
                }
                keys.push(k.clone());
                if k == "b-vb1-s3" {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !closed_vb1_on_a.load(Ordering::SeqCst) && Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(5));
                    }
                    ctx.stop();
                }
            }
            _ => {}
        }
        Ok(())
    })
    .unwrap();

    assert!(saw_cluster_map_v2, "expected ClusterMapChanged rev=2 event");
    assert!(
        keys.iter().any(|k| k == "a-vb0-s1")
            && keys.iter().any(|k| k == "a-vb1-s2")
            && keys.iter().any(|k| k == "b-vb2-s1")
            && keys.iter().any(|k| k == "b-vb3-s1")
            && keys.iter().any(|k| k == "b-vb1-s3"),
        "missing expected mutations across nodes: {keys:?}"
    );
    assert!(
        closed_vb1_on_a.load(Ordering::SeqCst),
        "node A should have received DCP_CLOSE_STREAM for migrated vb 1"
    );
    assert_eq!(
        resumed_vb1_seqno_on_b.load(Ordering::SeqCst),
        2,
        "node B should resume vb 1 from exact checkpoint seqno 2"
    );

    server_a.join().unwrap();
    server_b.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn manifest_change_drop_and_recreate_collection_reopens_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let features = plain_handshake_server(
            &mut stream,
            &[HelloFeature::Collections, HelloFeature::Duplex],
        );

        // Initial COLLECTIONS_GET_ID -> manifest_uid=1, cid=0x1a (26)
        let cid_req = read_pkt(&mut stream, features);
        assert_eq!(cid_req.command, cmd::COLLECTIONS_GET_ID);
        assert_eq!(cid_req.value, b"inventory.orders");
        let mut cid_res =
            Packet::response(cmd::COLLECTIONS_GET_ID, cid_req.opaque, Status::Success);
        cid_res.extras.extend_from_slice(&1u64.to_be_bytes());
        cid_res.extras.extend_from_slice(&0x1a_u32.to_be_bytes());
        write_pkt(&mut stream, &cid_res, features);

        let open = read_pkt(&mut stream, features);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            features,
        );

        // Wait for initial DCP_STREAM_REQUEST filtering cid 1a
        let sr1_opaque = loop {
            let p = read_pkt(&mut stream, features);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    features,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            assert_eq!(
                String::from_utf8(p.value).unwrap(),
                r#"{"collections":["1a"]}"#
            );
            let mut sr = Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Success);
            sr.value.extend_from_slice(&0xbeef_u64.to_be_bytes());
            sr.value.extend_from_slice(&0u64.to_be_bytes());
            write_pkt(&mut stream, &sr, features);
            break p.opaque;
        };

        // 1. Mutation in original collection 0x1a (seq 1)
        let mut m1 = Packet::request(cmd::DCP_MUTATION, sr1_opaque);
        m1.vbucket = 0;
        m1.collection_id = 0x1a;
        m1.key = b"old-order".to_vec();
        m1.extras = vec![0u8; 31];
        m1.extras[0..8].copy_from_slice(&1u64.to_be_bytes());
        m1.value = b"v1".to_vec();
        write_pkt(&mut stream, &m1, features);

        // 2. SystemEvent DropCollection (cid=0x1a, manifest_uid=2, seq=2) + StreamEnd(FilterEmpty)
        let mut drop_ev = Packet::request(cmd::DCP_SYSTEM_EVENT, sr1_opaque);
        drop_ev.vbucket = 0;
        drop_ev.extras.extend_from_slice(&2u64.to_be_bytes());
        drop_ev.extras.extend_from_slice(&1u32.to_be_bytes()); // DropCollection
        drop_ev.extras.push(0); // v0
        drop_ev.value.extend_from_slice(&2u64.to_be_bytes()); // manifest_uid=2
        drop_ev.value.extend_from_slice(&8u32.to_be_bytes()); // scope_id=8
        drop_ev.value.extend_from_slice(&0x1a_u32.to_be_bytes()); // cid=0x1a
        write_pkt(&mut stream, &drop_ev, features);

        let mut end = Packet::request(cmd::DCP_STREAM_END, sr1_opaque);
        end.vbucket = 0;
        end.extras = 7u32.to_be_bytes().to_vec(); // FilterEmpty
        write_pkt(&mut stream, &end, features);

        // 3. Client automatically pipelines COLLECTIONS_GET_MANIFEST -> return uid=3 with recreated orders cid=0x1b!
        let mut scratch = Vec::new();
        while let Ok(pkt) = Packet::read_from(&mut stream, features, &mut scratch) {
            match pkt.command {
                cmd::COLLECTIONS_GET_MANIFEST => {
                    let mut m_res = Packet::response(
                        cmd::COLLECTIONS_GET_MANIFEST,
                        pkt.opaque,
                        Status::Success,
                    );
                    m_res.value = br#"{
                        "uid": "3",
                        "scopes": [{
                            "name": "inventory",
                            "uid": "8",
                            "collections": [{"name": "orders", "uid": "1b"}]
                        }]
                    }"#
                    .to_vec();
                    write_pkt(&mut stream, &m_res, features);
                }
                cmd::DCP_STREAM_REQUEST => {
                    // Verify client reopened with the NEW collection ID "1b" starting from seqno 2!
                    assert_eq!(
                        String::from_utf8(pkt.value).unwrap(),
                        r#"{"collections":["1b"]}"#
                    );
                    let start_seqno = u64::from_be_bytes(pkt.extras[8..16].try_into().unwrap());
                    assert_eq!(start_seqno, 2);
                    write_pkt(
                        &mut stream,
                        &Packet::response(cmd::DCP_STREAM_REQUEST, pkt.opaque, Status::Success),
                        features,
                    );

                    // Deliver mutation from recreated collection 0x1b!
                    let mut m2 = Packet::request(cmd::DCP_MUTATION, pkt.opaque);
                    m2.vbucket = 0;
                    m2.collection_id = 0x1b;
                    m2.key = b"new-order".to_vec();
                    m2.extras = vec![0u8; 31];
                    m2.extras[0..8].copy_from_slice(&3u64.to_be_bytes());
                    m2.value = b"v2".to_vec();
                    write_pkt(&mut stream, &m2, features);
                }
                cmd::DCP_BUFFER_ACK => {
                    write_pkt(
                        &mut stream,
                        &Packet::response(cmd::DCP_BUFFER_ACK, pkt.opaque, Status::Success),
                        features,
                    );
                }
                _ => {}
            }
        }
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "shop")
        .auth_mechanism(AuthMechanism::Plain)
        .scope("inventory")
        .collections(["orders"])
        .vbuckets([0u16])
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let mut saw_manifest_uid_3 = false;
    let mut saw_old_cid = false;
    let mut saw_new_cid = false;

    dcp.run_with_control(|event, ctx| {
        match event {
            DcpEvent::ManifestChanged(mc) if mc.manifest_uid == 3 => {
                saw_manifest_uid_3 = true;
            }
            DcpEvent::Mutation(m) if m.collection_id == 0x1a => {
                assert_eq!(m.key_str(), Some("old-order"));
                saw_old_cid = true;
            }
            DcpEvent::Mutation(m) if m.collection_id == 0x1b => {
                assert_eq!(m.key_str(), Some("new-order"));
                saw_new_cid = true;
                ctx.stop();
            }
            _ => {}
        }
        Ok(())
    })
    .unwrap();

    assert!(saw_old_cid);
    assert!(saw_manifest_uid_3);
    assert!(saw_new_cid);
    server.join().unwrap();
}

#[test]
fn auto_rollback_fetches_failover_log_and_resumes() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let empty = plain_handshake_server(&mut stream, &[]);

        let open = read_pkt(&mut stream, empty);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            empty,
        );

        // First stream request -> Rollback(10)
        loop {
            let p = read_pkt(&mut stream, empty);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    empty,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            let mut rb = Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Rollback);
            rb.value = 10u64.to_be_bytes().to_vec();
            write_pkt(&mut stream, &rb, empty);
            break;
        }

        // Expect DCP_GET_FAILOVER_LOG
        let fl_req = read_pkt(&mut stream, empty);
        assert_eq!(fl_req.command, cmd::DCP_GET_FAILOVER_LOG);
        let mut fl_res =
            Packet::response(cmd::DCP_GET_FAILOVER_LOG, fl_req.opaque, Status::Success);
        fl_res.value.extend_from_slice(&0xfeed_u64.to_be_bytes());
        fl_res.value.extend_from_slice(&0u64.to_be_bytes());
        write_pkt(&mut stream, &fl_res, empty);

        // Expect resumed DCP_STREAM_REQUEST at seqno 10 with vb_uuid 0xfeed
        let sr2 = read_pkt(&mut stream, empty);
        assert_eq!(sr2.command, cmd::DCP_STREAM_REQUEST);
        assert_eq!(
            u64::from_be_bytes(sr2.extras[8..16].try_into().unwrap()),
            10
        );
        assert_eq!(
            u64::from_be_bytes(sr2.extras[24..32].try_into().unwrap()),
            0xfeed
        );
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_STREAM_REQUEST, sr2.opaque, Status::Success),
            empty,
        );

        let mut m = Packet::request(cmd::DCP_MUTATION, sr2.opaque);
        m.vbucket = 0;
        m.key = b"after-rb".to_vec();
        m.extras = vec![0u8; 31];
        m.extras[0..8].copy_from_slice(&11u64.to_be_bytes());
        m.value = b"ok".to_vec();
        write_pkt(&mut stream, &m, empty);
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "b")
        .auth_mechanism(AuthMechanism::Plain)
        .vbuckets([0u16])
        .auto_rollback(true)
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let mut saw_rollback_event = false;
    let mut saw_resumed_mutation = false;

    dcp.run_with_control(|event, ctx| {
        match event {
            DcpEvent::Rollback(rb) => {
                assert_eq!(rb.vbucket, 0);
                assert_eq!(rb.rollback_seqno, 10);
                saw_rollback_event = true;
            }
            DcpEvent::Mutation(m) => {
                assert_eq!(m.by_seqno, 11);
                assert_eq!(m.key_str(), Some("after-rb"));
                saw_resumed_mutation = true;
                ctx.stop();
            }
            _ => {}
        }
        Ok(())
    })
    .unwrap();

    assert!(saw_rollback_event);
    assert!(saw_resumed_mutation);
    server.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn wildcard_filter_resolves_manifest_and_expands_on_live_manifest_change() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let features = plain_handshake_server(
            &mut stream,
            &[
                HelloFeature::Collections,
                HelloFeature::Duplex,
                HelloFeature::ClusterMapChangeNotification,
            ],
        );

        // 1. Initial wildcard resolution fetches COLLECTIONS_GET_MANIFEST (uid=1).
        let man_req = read_pkt(&mut stream, features);
        assert_eq!(man_req.command, cmd::COLLECTIONS_GET_MANIFEST);
        let mut man_res = Packet::response(
            cmd::COLLECTIONS_GET_MANIFEST,
            man_req.opaque,
            Status::Success,
        );
        man_res.value = br#"{
            "uid": "1",
            "scopes": [
                {
                    "name": "_system",
                    "uid": "1",
                    "collections": [{"name": "_query", "uid": "2"}]
                },
                {
                    "name": "tenant_1",
                    "uid": "8",
                    "collections": [
                        {"name": "orders_us", "uid": "10"},
                        {"name": "other", "uid": "11"}
                    ]
                },
                {
                    "name": "tenant_2",
                    "uid": "9",
                    "collections": [
                        {"name": "orders_eu", "uid": "20"}
                    ]
                }
            ]
        }"#
        .to_vec();
        write_pkt(&mut stream, &man_res, features);

        let open = read_pkt(&mut stream, features);
        assert_eq!(open.command, cmd::DCP_OPEN_CONNECTION);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            features,
        );

        // 2. Expect initial DCP_STREAM_REQUEST with sorted matched IDs ["10","20"].
        let sr1_opaque = loop {
            let p = read_pkt(&mut stream, features);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    features,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            assert_eq!(
                String::from_utf8(p.value).unwrap(),
                r#"{"collections":["10","20"]}"#
            );
            let mut sr = Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Success);
            sr.value.extend_from_slice(&0x1234_u64.to_be_bytes());
            sr.value.extend_from_slice(&0u64.to_be_bytes());
            write_pkt(&mut stream, &sr, features);
            break p.opaque;
        };

        // 3. Deliver mutation in 0x10 (seq 1).
        let mut m1 = Packet::request(cmd::DCP_MUTATION, sr1_opaque);
        m1.vbucket = 0;
        m1.collection_id = 0x10;
        m1.key = b"us-1".to_vec();
        m1.extras = vec![0u8; 31];
        m1.extras[0..8].copy_from_slice(&1u64.to_be_bytes());
        m1.value = b"v1".to_vec();
        write_pkt(&mut stream, &m1, features);

        // 4. Push ClustermapChangeNotification bumping collectionsManifestUid -> "2".
        let mut push = Packet {
            magic: Magic::ServerRequest,
            command: server_cmd::CLUSTERMAP_CHANGE_NOTIFICATION,
            key: b"shop".to_vec(),
            value: format!(
                r#"{{
                    "rev": 2,
                    "revEpoch": 1,
                    "name": "shop",
                    "collectionsManifestUid": "2",
                    "vBucketServerMap": {{
                        "serverList": ["{addr}"],
                        "vBucketMap": [[0]]
                    }},
                    "nodesExt": [{{"hostname": "127.0.0.1", "services": {{"kv": {}}}}}]
                }}"#,
                addr.port()
            )
            .into_bytes(),
            ..Packet::default()
        };
        push.extras.extend_from_slice(&1i64.to_be_bytes());
        push.extras.extend_from_slice(&2i64.to_be_bytes());
        write_pkt(&mut stream, &push, features);

        // 5. Handle refreshed COLLECTIONS_GET_MANIFEST (uid=2 adding tenant_2.orders_ap = 0x21),
        //    graceful DCP_CLOSE_STREAM, and reopened DCP_STREAM_REQUEST with ["10","20","21"]!
        let mut saw_close = false;
        let mut scratch = Vec::new();
        while let Ok(pkt) = Packet::read_from(&mut stream, features, &mut scratch) {
            match pkt.command {
                cmd::COLLECTIONS_GET_MANIFEST => {
                    let mut m_res = Packet::response(
                        cmd::COLLECTIONS_GET_MANIFEST,
                        pkt.opaque,
                        Status::Success,
                    );
                    m_res.value = br#"{
                        "uid": "2",
                        "scopes": [
                            {
                                "name": "tenant_1",
                                "uid": "8",
                                "collections": [
                                    {"name": "orders_us", "uid": "10"},
                                    {"name": "other", "uid": "11"}
                                ]
                            },
                            {
                                "name": "tenant_2",
                                "uid": "9",
                                "collections": [
                                    {"name": "orders_eu", "uid": "20"},
                                    {"name": "orders_ap", "uid": "21"}
                                ]
                            }
                        ]
                    }"#
                    .to_vec();
                    write_pkt(&mut stream, &m_res, features);
                }
                cmd::DCP_CLOSE_STREAM => {
                    saw_close = true;
                    // Send both StreamEnd(Closed) for old opaque and DCP_CLOSE_STREAM response.
                    let mut end = Packet::request(cmd::DCP_STREAM_END, sr1_opaque);
                    end.vbucket = 0;
                    end.extras = 1u32.to_be_bytes().to_vec(); // Closed
                    write_pkt(&mut stream, &end, features);
                    write_pkt(
                        &mut stream,
                        &Packet::response(cmd::DCP_CLOSE_STREAM, pkt.opaque, Status::Success),
                        features,
                    );
                }
                cmd::DCP_STREAM_REQUEST => {
                    assert!(saw_close, "client must close old stream before reopening");
                    assert_eq!(
                        String::from_utf8(pkt.value).unwrap(),
                        r#"{"collections":["10","20","21"]}"#
                    );
                    let start_seqno = u64::from_be_bytes(pkt.extras[8..16].try_into().unwrap());
                    assert_eq!(start_seqno, 1);
                    write_pkt(
                        &mut stream,
                        &Packet::response(cmd::DCP_STREAM_REQUEST, pkt.opaque, Status::Success),
                        features,
                    );

                    // Deliver mutation from newly matched collection 0x21!
                    let mut m2 = Packet::request(cmd::DCP_MUTATION, pkt.opaque);
                    m2.vbucket = 0;
                    m2.collection_id = 0x21;
                    m2.key = b"ap-1".to_vec();
                    m2.extras = vec![0u8; 31];
                    m2.extras[0..8].copy_from_slice(&2u64.to_be_bytes());
                    m2.value = b"v2".to_vec();
                    write_pkt(&mut stream, &m2, features);
                }
                cmd::DCP_BUFFER_ACK => {
                    write_pkt(
                        &mut stream,
                        &Packet::response(cmd::DCP_BUFFER_ACK, pkt.opaque, Status::Success),
                        features,
                    );
                }
                _ => {}
            }
        }
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "shop")
        .auth_mechanism(AuthMechanism::Plain)
        .scope("tenant_*")
        .collections(["orders_*"])
        .vbuckets([0u16])
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let mut initial_manifest_present = false;
    let mut saw_us = false;
    let mut saw_manifest_uid_2 = false;
    let mut saw_ap = false;

    dcp.run_with_control(|event, ctx| {
        match event {
            DcpEvent::StreamOpened(_) if !saw_us => {
                initial_manifest_present = ctx.manifest().is_some_and(|m| m.manifest_uid() == 1);
            }
            DcpEvent::Mutation(m) if m.collection_id == 0x10 => {
                assert_eq!(m.key_str(), Some("us-1"));
                saw_us = true;
            }
            DcpEvent::ManifestChanged(mc) if mc.manifest_uid == 2 => {
                saw_manifest_uid_2 = true;
            }
            DcpEvent::Mutation(m) if m.collection_id == 0x21 => {
                assert_eq!(m.key_str(), Some("ap-1"));
                saw_ap = true;
                ctx.stop();
            }
            _ => {}
        }
        Ok(())
    })
    .unwrap();

    assert!(
        initial_manifest_present,
        "initial ManifestTracker should be populated immediately after wildcard resolution"
    );
    assert!(saw_us);
    assert!(saw_manifest_uid_2);
    assert!(saw_ap);
    server.join().unwrap();
}

#[test]
fn wildcard_filter_shortcuts_and_no_match_error() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let features = plain_handshake_server(&mut stream, &[HelloFeature::Collections]);

        // 1. scope("inventory").collections(["*"]) -> COLLECTIONS_GET_SCOPE_ID("inventory")
        let sid_req = read_pkt(&mut stream, features);
        assert_eq!(sid_req.command, cmd::COLLECTIONS_GET_SCOPE_ID);
        assert_eq!(sid_req.value, b"inventory");
        let mut sid_res = Packet::response(
            cmd::COLLECTIONS_GET_SCOPE_ID,
            sid_req.opaque,
            Status::Success,
        );
        sid_res.extras.extend_from_slice(&5u64.to_be_bytes());
        sid_res.extras.extend_from_slice(&0x8_u32.to_be_bytes());
        write_pkt(&mut stream, &sid_res, features);

        // 2. scope("missing_*").collections(["orders_*"]) -> COLLECTIONS_GET_MANIFEST
        let man_req = read_pkt(&mut stream, features);
        assert_eq!(man_req.command, cmd::COLLECTIONS_GET_MANIFEST);
        let mut man_res = Packet::response(
            cmd::COLLECTIONS_GET_MANIFEST,
            man_req.opaque,
            Status::Success,
        );
        man_res.value = br#"{"uid":"5","scopes":[{"name":"_default","uid":"0","collections":[{"name":"_default","uid":"0"}]}]}"#.to_vec();
        write_pkt(&mut stream, &man_res, features);
    });

    let base_cfg = Config::builder([addr.to_string()], "u", "p", "b")
        .auth_mechanism(AuthMechanism::Plain)
        .build()
        .unwrap();
    let mut conn = Connection::connect(&base_cfg).unwrap();
    conn.authenticate_and_select_bucket(&base_cfg).unwrap();

    // scope("*") + collections(["*"]) resolves locally to All without hitting the server.
    let star_all = Config::builder([addr.to_string()], "u", "p", "b")
        .scope("*")
        .collections(["*"])
        .build()
        .unwrap();
    assert_eq!(
        conn.resolve_stream_filter(&star_all).unwrap(),
        dcp_rs::ResolvedStreamFilter::All
    );

    // Exact scope + "*" resolves via COLLECTIONS_GET_SCOPE_ID to native Scope filter.
    let scope_star = Config::builder([addr.to_string()], "u", "p", "b")
        .scope("inventory")
        .collections(["*"])
        .build()
        .unwrap();
    assert_eq!(
        conn.resolve_stream_filter(&scope_star).unwrap(),
        dcp_rs::ResolvedStreamFilter::Scope("8".to_owned())
    );

    // Non-matching wildcard returns NoMatchingFilter.
    let no_match = Config::builder([addr.to_string()], "u", "p", "b")
        .scope("missing_*")
        .collections(["orders_*"])
        .build()
        .unwrap();
    let err = conn.resolve_stream_filter(&no_match).unwrap_err();
    assert!(
        matches!(err, DcpError::NoMatchingFilter { .. }),
        "expected NoMatchingFilter, got {err:?}"
    );

    server.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn wildcard_periodic_manifest_refresh_discovers_new_collection_without_server_push() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let features = plain_handshake_server(&mut stream, &[HelloFeature::Collections]);

        // Initial manifest: only orders_1 (cid 0x10).
        let man1 = read_pkt(&mut stream, features);
        assert_eq!(man1.command, cmd::COLLECTIONS_GET_MANIFEST);
        let mut r1 = Packet::response(cmd::COLLECTIONS_GET_MANIFEST, man1.opaque, Status::Success);
        r1.value = br#"{"uid":"1","scopes":[{"name":"shop","uid":"8","collections":[{"name":"orders_1","uid":"10"}]}]}"#.to_vec();
        write_pkt(&mut stream, &r1, features);

        let open = read_pkt(&mut stream, features);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            features,
        );

        let sr1_opaque = loop {
            let p = read_pkt(&mut stream, features);
            if p.command == cmd::DCP_CONTROL {
                write_pkt(
                    &mut stream,
                    &Packet::response(cmd::DCP_CONTROL, p.opaque, Status::Success),
                    features,
                );
                continue;
            }
            assert_eq!(p.command, cmd::DCP_STREAM_REQUEST);
            assert_eq!(
                String::from_utf8(p.value).unwrap(),
                r#"{"collections":["10"]}"#
            );
            write_pkt(
                &mut stream,
                &Packet::response(cmd::DCP_STREAM_REQUEST, p.opaque, Status::Success),
                features,
            );
            break p.opaque;
        };

        // Do NOT push ClustermapChangeNotification; wait for periodic COLLECTIONS_GET_MANIFEST poll!
        let mut scratch = Vec::new();
        while let Ok(pkt) = Packet::read_from(&mut stream, features, &mut scratch) {
            match pkt.command {
                cmd::COLLECTIONS_GET_MANIFEST => {
                    let mut r2 = Packet::response(
                        cmd::COLLECTIONS_GET_MANIFEST,
                        pkt.opaque,
                        Status::Success,
                    );
                    r2.value = br#"{"uid":"2","scopes":[{"name":"shop","uid":"8","collections":[{"name":"orders_1","uid":"10"},{"name":"orders_2","uid":"11"}]}]}"#.to_vec();
                    write_pkt(&mut stream, &r2, features);
                }
                cmd::DCP_CLOSE_STREAM => {
                    let mut end = Packet::request(cmd::DCP_STREAM_END, sr1_opaque);
                    end.vbucket = 0;
                    end.extras = 1u32.to_be_bytes().to_vec();
                    write_pkt(&mut stream, &end, features);
                    write_pkt(
                        &mut stream,
                        &Packet::response(cmd::DCP_CLOSE_STREAM, pkt.opaque, Status::Success),
                        features,
                    );
                }
                cmd::DCP_STREAM_REQUEST => {
                    assert_eq!(
                        String::from_utf8(pkt.value).unwrap(),
                        r#"{"collections":["10","11"]}"#
                    );
                    write_pkt(
                        &mut stream,
                        &Packet::response(cmd::DCP_STREAM_REQUEST, pkt.opaque, Status::Success),
                        features,
                    );
                    let mut m = Packet::request(cmd::DCP_MUTATION, pkt.opaque);
                    m.vbucket = 0;
                    m.collection_id = 0x11;
                    m.key = b"from-orders-2".to_vec();
                    m.extras = vec![0u8; 31];
                    m.extras[0..8].copy_from_slice(&5u64.to_be_bytes());
                    m.value = b"ok".to_vec();
                    write_pkt(&mut stream, &m, features);
                }
                _ => {}
            }
        }
    });

    let cfg = Config::builder([addr.to_string()], "u", "p", "b")
        .auth_mechanism(AuthMechanism::Plain)
        .scope("shop")
        .collections(["orders_*"])
        .manifest_refresh_interval(Duration::from_millis(50))
        .vbuckets([0u16])
        .build()
        .unwrap();

    let dcp = Dcp::new(cfg).unwrap();
    let mut saw_orders_2 = false;
    dcp.run_with_control(|event, ctx| {
        if let DcpEvent::Mutation(m) = event
            && m.collection_id == 0x11
        {
            assert_eq!(m.key_str(), Some("from-orders-2"));
            saw_orders_2 = true;
            ctx.stop();
        }
        Ok(())
    })
    .unwrap();

    assert!(saw_orders_2);
    server.join().unwrap();
}

fn accept_stream(stream: &mut TcpStream, features: NegotiatedFeatures) -> Packet {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    loop {
        let req = read_pkt(stream, features);
        match req.command {
            cmd::DCP_OPEN_CONNECTION | cmd::DCP_CONTROL => {
                write_pkt(
                    stream,
                    &Packet::response(req.command, req.opaque, Status::Success),
                    features,
                );
            }
            cmd::DCP_STREAM_REQUEST => return req,
            other => panic!("unexpected request {other:#x}"),
        }
    }
}

fn reply_success(stream: &mut TcpStream, req: &Packet, features: NegotiatedFeatures) {
    write_pkt(
        stream,
        &Packet::response(req.command, req.opaque, Status::Success),
        features,
    );
}

#[test]
fn same_owner_refresh_resumes_after_missing_map_and_state_change() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let features = plain_handshake_server(&mut stream, &[]);
        let req = accept_stream(&mut stream, features);
        write_pkt(
            &mut stream,
            &Packet::response(req.command, req.opaque, Status::NotMyVBucket),
            features,
        );
        for expected_start in [0, 7] {
            let req = read_pkt(&mut stream, features);
            assert_eq!(req.command, cmd::GET_CLUSTER_CONFIG);
            let mut response = Packet::response(req.command, req.opaque, Status::Success);
            response.value = br#"{"rev":1,"vBucketServerMap":{"vBucketMap":[[0]]}}"#.to_vec();
            write_pkt(&mut stream, &response, features);
            let req = read_pkt(&mut stream, features);
            assert_eq!(req.command, cmd::DCP_STREAM_REQUEST);
            assert_eq!(
                u64::from_be_bytes(req.extras[8..16].try_into().unwrap()),
                expected_start
            );
            reply_success(&mut stream, &req, features);
            if expected_start == 0 {
                let mut advanced = Packet::request(cmd::DCP_SEQNO_ADVANCED, req.opaque);
                advanced.extras = 7u64.to_be_bytes().to_vec();
                write_pkt(&mut stream, &advanced, features);
                let mut end = Packet::request(cmd::DCP_STREAM_END, req.opaque);
                end.extras = 2u32.to_be_bytes().to_vec();
                write_pkt(&mut stream, &end, features);
            }
        }
    });
    let config = Config::builder([addr.to_string()], "u", "p", "b")
        .vbuckets([0])
        .build()
        .unwrap();
    let mut count = 0;
    Dcp::new(config)
        .unwrap()
        .run_with_control(|event, ctx| {
            if matches!(event, DcpEvent::StreamOpened(_)) {
                count += 1;
                if count == 2 {
                    ctx.stop();
                }
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(count, 2);
    server.join().unwrap();
}

#[test]
fn single_item_snapshot_is_acknowledged_after_its_item() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let features = plain_handshake_server(&mut stream, &[]);
        let req = accept_stream(&mut stream, features);
        reply_success(&mut stream, &req, features);
        let mut marker = Packet::request(cmd::DCP_SNAPSHOT_MARKER, 42);
        marker.extras.extend_from_slice(&5u64.to_be_bytes());
        marker.extras.extend_from_slice(&5u64.to_be_bytes());
        marker
            .extras
            .extend_from_slice(&SnapshotFlags::ACK.to_be_bytes());
        write_pkt(&mut stream, &marker, features);
        write_pkt(&mut stream, &Packet::request(cmd::DCP_NOOP, 1), features);
        assert_eq!(read_pkt(&mut stream, features).command, cmd::DCP_NOOP);
        let mut advanced = Packet::request(cmd::DCP_SEQNO_ADVANCED, req.opaque);
        advanced.extras = 5u64.to_be_bytes().to_vec();
        write_pkt(&mut stream, &advanced, features);
        let ack = read_pkt(&mut stream, features);
        assert_eq!(ack.command, cmd::DCP_SNAPSHOT_MARKER);
        assert_eq!(ack.opaque, 42);
    });
    let config = Config::builder([addr.to_string()], "u", "p", "b")
        .vbuckets([0])
        .build()
        .unwrap();
    Dcp::new(config)
        .unwrap()
        .run_with_control(|event, ctx| {
            if matches!(event, DcpEvent::SnapshotMarker(_)) {
                assert_eq!(ctx.snapshot_opaque(), Some(42));
            }
            if event.seqno() == Some(5) {
                ctx.stop();
            }
            Ok(())
        })
        .unwrap();
    server.join().unwrap();
}

#[test]
fn callback_can_stop_and_wait_and_client_can_restart() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let features = plain_handshake_server(&mut stream, &[]);
            let req = accept_stream(&mut stream, features);
            reply_success(&mut stream, &req, features);
        }
    });
    let config = Config::builder([addr.to_string()], "u", "p", "b")
        .vbuckets([0])
        .build()
        .unwrap();
    let dcp = Dcp::new(config).unwrap();
    let handle = dcp.handle();
    let mut opens = 0;
    for _ in 0..2 {
        dcp.run(|event| {
            if matches!(event, DcpEvent::StreamOpened(_)) {
                opens += 1;
                handle.stop_and_wait();
            }
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(opens, 2);
    server.join().unwrap();
}

#[test]
fn transient_stream_end_resumes_only_the_affected_stream_id() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let features = plain_handshake_server(
            &mut stream,
            &[HelloFeature::Collections, HelloFeature::AltRequests],
        );
        let first = accept_stream(&mut stream, features);
        reply_success(&mut stream, &first, features);
        let second = read_pkt(&mut stream, features);
        assert_eq!(second.command, cmd::DCP_STREAM_REQUEST);
        reply_success(&mut stream, &second, features);
        for (opaque, sid, seq) in [(first.opaque, 1, 7u64), (second.opaque, 2, 99)] {
            let mut advance = Packet::request(cmd::DCP_SEQNO_ADVANCED, opaque);
            advance.frames.stream_id = Some(sid);
            advance.extras = seq.to_be_bytes().to_vec();
            write_pkt(&mut stream, &advance, features);
        }
        let mut end = Packet::request(cmd::DCP_STREAM_END, first.opaque);
        end.frames.stream_id = Some(1);
        end.extras = 4u32.to_be_bytes().to_vec(); // TooSlow
        write_pkt(&mut stream, &end, features);
        let reopened = read_pkt(&mut stream, features);
        assert_eq!(reopened.command, cmd::DCP_STREAM_REQUEST);
        assert_eq!(reopened.value, br#"{"sid":1}"#);
        assert_eq!(
            u64::from_be_bytes(reopened.extras[8..16].try_into().unwrap()),
            7
        );
        reply_success(&mut stream, &reopened, features);
    });
    let config = Config::builder([addr.to_string()], "u", "p", "b")
        .all_collections()
        .vbuckets([0])
        .enable_stream_id(true)
        .stream_offset(0, StreamOffset::from_beginning().with_stream_id(1))
        .build()
        .unwrap();
    let mut opened = Vec::new();
    Dcp::new(config)
        .unwrap()
        .run_with_control(|event, ctx| {
            if let DcpEvent::StreamOpened(so) = event {
                opened.push(so.stream_id.unwrap());
                match opened.len() {
                    1 => ctx.open_stream(0, StreamOffset::from_beginning().with_stream_id(2))?,
                    3 => ctx.stop(),
                    _ => {}
                }
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(opened, [1, 2, 1]);
    server.join().unwrap();
}
