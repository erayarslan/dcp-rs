use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use dcp_rs::protocol::opcodes::{DataType, HelloFeature, NegotiatedFeatures, cmd};
use dcp_rs::{AuthMechanism, Config, Dcp, DcpError, DcpEvent, Packet, Status};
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

fn perform_scram_sha256_server(
    stream: &mut TcpStream,
    features: NegotiatedFeatures,
    expected_password: &str,
) {
    // SASL_LIST_MECHS
    let list_req = read_pkt(stream, features);
    assert_eq!(list_req.command, cmd::SASL_LIST_MECHS);
    let mut list_res = Packet::response(cmd::SASL_LIST_MECHS, list_req.opaque, Status::Success);
    list_res.value = b"SCRAM-SHA256 PLAIN".to_vec();
    write_pkt(stream, &list_res, features);

    // SASL_AUTH (client-first)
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

    // SASL_STEP (client-final)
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

        // 4. GET_CLUSTER_CONFIG -> 2 vBuckets
        let cfg_req = read_pkt(&mut stream, features);
        assert_eq!(cfg_req.command, cmd::GET_CLUSTER_CONFIG);
        let mut cfg_res =
            Packet::response(cmd::GET_CLUSTER_CONFIG, cfg_req.opaque, Status::Success);
        cfg_res.value = br#"{"vBucketServerMap":{"vBucketMap":[[0],[0]]}}"#.to_vec();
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

        // 6. DCP_OPEN_CONNECTION
        let open_req = read_pkt(&mut stream, features);
        assert_eq!(open_req.command, cmd::DCP_OPEN_CONNECTION);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open_req.opaque, Status::Success),
            features,
        );

        // 7. DCP_CONTROL (buffer size, enable_noop, set_noop_interval, enable_expiry, stream_end)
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
            // First DCP_STREAM_REQUEST (vb 0)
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

        // Send a server-initiated DCP_NOOP and verify client acknowledges it!
        let noop_req = Packet::request(cmd::DCP_NOOP, 0x7777);
        write_pkt(&mut stream, &noop_req, features);
        let noop_res = read_pkt(&mut stream, features);
        assert_eq!(noop_res.command, cmd::DCP_NOOP);
        assert_eq!(noop_res.opaque, 0x7777);
        assert!(noop_res.magic.is_response());
        server_stats.noop_acked.store(true, Ordering::SeqCst);

        // Send a SnapshotMarker + 4 mutations large enough to trigger DCP_BUFFER_ACK.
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

        // Keep draining until the client closes the connection on stop().
        let mut sink = [0u8; 256];
        while matches!(std::io::Read::read(&mut stream, &mut sink), Ok(n) if n > 0) {}
    });

    // Include an unreachable seed host first to also exercise multi-host fallback.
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
    let seen_clone = Arc::clone(&seen_mutations);

    let dcp_bg = Arc::clone(&dcp);
    let client_thread = thread::spawn(move || {
        dcp_bg.run(move |ev| {
            if let DcpEvent::Mutation(m) = ev {
                assert_eq!(m.collection_id, 26);
                assert!(m.is_json());
                assert!(!m.datatype.is_snappy());
                assert!(m.value_str().unwrap().contains("\"pad\":"));
                seen_clone.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })
    });

    // Wait until all 4 mutations and buffer ack are observed.
    let deadline = Instant::now() + Duration::from_secs(5);
    while (seen_mutations.load(Ordering::SeqCst) < 4
        || stats.buffer_ack_bytes.load(Ordering::SeqCst) == 0)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(seen_mutations.load(Ordering::SeqCst), 4);
    assert!(stats.noop_acked.load(Ordering::SeqCst));
    assert!(stats.buffer_ack_bytes.load(Ordering::SeqCst) >= 256);
    assert_eq!(
        *stats.seen_collection_filter.lock().unwrap(),
        r#"{"collections":["1a"]}"#
    );

    // Verify stop() wakes an idle blocked read almost instantaneously (< 500ms).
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
        let empty = NegotiatedFeatures::empty();

        // HELLO -> no features
        let h = read_pkt(&mut stream, empty);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::HELLO, h.opaque, Status::Success),
            empty,
        );
        // SASL_LIST_MECHS -> PLAIN
        let l = read_pkt(&mut stream, empty);
        let mut lr = Packet::response(cmd::SASL_LIST_MECHS, l.opaque, Status::Success);
        lr.value = b"PLAIN".to_vec();
        write_pkt(&mut stream, &lr, empty);
        // SASL_AUTH
        let a = read_pkt(&mut stream, empty);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::SASL_AUTH, a.opaque, Status::Success),
            empty,
        );
        // SELECT_BUCKET
        let sb = read_pkt(&mut stream, empty);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::SELECT_BUCKET, sb.opaque, Status::Success),
            empty,
        );
        // DCP_OPEN
        let open = read_pkt(&mut stream, empty);
        write_pkt(
            &mut stream,
            &Packet::response(cmd::DCP_OPEN_CONNECTION, open.opaque, Status::Success),
            empty,
        );
        // DCP_CONTROL + DCP_STREAM_REQUEST -> respond with Rollback(42)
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
                rollback_seqno: 42
            }
        ),
        "unexpected error: {err:?}"
    );
    server.join().unwrap();
}
