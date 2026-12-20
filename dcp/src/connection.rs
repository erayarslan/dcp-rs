use crate::config::{Config, StreamOffset};
use crate::error::{DcpError, Result, Status};
use crate::event::{DcpEvent, FailoverEntry};
use crate::protocol::opcodes::{
    HelloFeature, NegotiatedFeatures, cmd, dcp_open_flags, is_flow_controlled_dcp_command,
};
use crate::protocol::packet::Packet;
use crate::protocol::scram::{ScramClient, SelectedMechanism, encode_plain_payload};
use crate::transport::{ShutdownHandle, Transport};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

const DEFAULT_VBUCKET_COUNT: u16 = 1024;
const CLIENT_AGENT: &str = concat!("dcp-rs/v", env!("CARGO_PKG_VERSION"));

/// Per-connection DCP protocol session (no global mutable state).
#[derive(Debug)]
pub struct Connection {
    transport: Transport,
    features: NegotiatedFeatures,
    next_opaque: AtomicU32,
    read_scratch: Vec<u8>,
    write_scratch: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct ClusterConfigPartial {
    #[serde(rename = "vBucketServerMap")]
    vbucket_server_map: Option<VBucketServerMap>,
}

#[derive(Debug, Deserialize)]
struct VBucketServerMap {
    #[serde(rename = "vBucketMap")]
    vbucket_map: Vec<Vec<i32>>,
}

impl Connection {
    /// Connects to Couchbase Server and returns a fresh unauthenticated session.
    pub fn connect(config: &Config) -> Result<Self> {
        let transport = Transport::connect(config)?;
        Ok(Self::from_transport(transport))
    }

    /// Wraps an already-established [`Transport`].
    pub fn from_transport(transport: Transport) -> Self {
        Self {
            transport,
            features: NegotiatedFeatures::empty(),
            next_opaque: AtomicU32::new(1),
            read_scratch: Vec::with_capacity(16 * 1024),
            write_scratch: Vec::with_capacity(4096),
        }
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.transport.shutdown_handle()
    }

    pub fn features(&self) -> NegotiatedFeatures {
        self.features
    }

    fn alloc_opaque(&self) -> u32 {
        self.next_opaque.fetch_add(1, Ordering::Relaxed)
    }

    fn send_packet(&mut self, packet: &Packet) -> Result<()> {
        packet.encode_into(&mut self.write_scratch, self.features)?;
        self.transport.write_all(&self.write_scratch)
    }

    fn send_and_recv(&mut self, packet: &Packet) -> Result<Packet> {
        self.send_packet(packet)?;
        self.transport.flush()?;
        let response =
            Packet::read_from(&mut self.transport, self.features, &mut self.read_scratch)?;
        if response.opaque != packet.opaque {
            return Err(DcpError::Protocol(format!(
                "unexpected opaque in handshake response: got {}, expected {}",
                response.opaque, packet.opaque
            )));
        }
        Ok(response)
    }

    /// Runs HELLO, SASL authentication, and `SELECT_BUCKET`.
    pub fn authenticate_and_select_bucket(&mut self, config: &Config) -> Result<()> {
        self.negotiate_hello(config)?;
        self.authenticate(config)?;
        self.select_bucket(&config.bucket)?;
        Ok(())
    }

    fn negotiate_hello(&mut self, config: &Config) -> Result<()> {
        let mut requested = vec![
            HelloFeature::TcpNoDelay,
            HelloFeature::Xattr,
            HelloFeature::XError,
            HelloFeature::SelectBucket,
            HelloFeature::Json,
            HelloFeature::Duplex,
            HelloFeature::AltRequests,
            HelloFeature::Collections,
            HelloFeature::PreserveExpiry,
            HelloFeature::CreateAsDeleted,
        ];
        if config.dcp.snappy && cfg!(feature = "snappy") {
            requested.push(HelloFeature::Snappy);
        }

        let mut features_bytes = Vec::with_capacity(requested.len() * 2);
        for f in &requested {
            features_bytes.extend_from_slice(&f.code().to_be_bytes());
        }

        let mut uid_bytes = [0u8; 16];
        let _ = getrandom::fill(&mut uid_bytes);
        let client_id = format!(
            "{:016x}/{:016x}",
            u64::from_be_bytes(uid_bytes[0..8].try_into().unwrap_or([0; 8])),
            u64::from_be_bytes(uid_bytes[8..16].try_into().unwrap_or([0; 8])),
        );

        let mut pkt = Packet::request(cmd::HELLO, self.alloc_opaque());
        pkt.key = format!("{{\"a\":\"{CLIENT_AGENT}\",\"i\":\"{client_id}\"}}").into_bytes();
        pkt.value = features_bytes;

        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;

        let mut negotiated = NegotiatedFeatures::empty();
        for &chunk in resp.value.as_chunks::<2>().0 {
            let code = u16::from_be_bytes(chunk);
            negotiated.insert_code(code);
        }
        self.features = negotiated;
        log::debug!(
            "HELLO negotiated on {}: collections={}, snappy={}, alt_requests={}",
            self.transport.connected_host(),
            self.features.contains(HelloFeature::Collections),
            self.features.contains(HelloFeature::Snappy),
            self.features.contains(HelloFeature::AltRequests),
        );
        Ok(())
    }

    fn authenticate(&mut self, config: &Config) -> Result<()> {
        let list_pkt = Packet::request(cmd::SASL_LIST_MECHS, self.alloc_opaque());
        let list_resp = self.send_and_recv(&list_pkt)?;
        ensure_success(&list_resp)?;

        let server_mechs = String::from_utf8_lossy(&list_resp.value);
        let mech = SelectedMechanism::select(config.auth_mechanism, &server_mechs)?;
        log::debug!("authenticating with SASL mechanism {}", mech.sasl_name());

        if mech == SelectedMechanism::Plain {
            let mut auth_pkt = Packet::request(cmd::SASL_AUTH, self.alloc_opaque());
            auth_pkt.key = mech.sasl_name().as_bytes().to_vec();
            auth_pkt.value = encode_plain_payload(&config.username, &config.password);

            let resp = self.send_and_recv(&auth_pkt)?;
            if !resp.status.is_success() {
                return Err(DcpError::Authentication(format!(
                    "PLAIN auth rejected with {}: {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.value)
                )));
            }
            return Ok(());
        }

        let mut scram = ScramClient::new(mech, &config.username, &config.password)?;

        let mut auth_pkt = Packet::request(cmd::SASL_AUTH, self.alloc_opaque());
        auth_pkt.key = mech.sasl_name().as_bytes().to_vec();
        auth_pkt.value = scram.client_first_message().into_bytes();

        let first_resp = self.send_and_recv(&auth_pkt)?;
        if first_resp.status != Status::AuthContinue {
            return Err(DcpError::Authentication(format!(
                "{} challenge step failed with {}: {}",
                mech.sasl_name(),
                first_resp.status,
                String::from_utf8_lossy(&first_resp.value)
            )));
        }

        let server_first = std::str::from_utf8(&first_resp.value).map_err(|e| {
            DcpError::Authentication(format!("invalid UTF-8 in SCRAM server-first: {e}"))
        })?;
        let client_final = scram.process_server_first(server_first)?;

        let mut step_pkt = Packet::request(cmd::SASL_STEP, self.alloc_opaque());
        step_pkt.key = mech.sasl_name().as_bytes().to_vec();
        step_pkt.value = client_final.into_bytes();

        let final_resp = self.send_and_recv(&step_pkt)?;
        if !final_resp.status.is_success() {
            return Err(DcpError::Authentication(format!(
                "{} final step rejected with {}: {}",
                mech.sasl_name(),
                final_resp.status,
                String::from_utf8_lossy(&final_resp.value)
            )));
        }

        let server_final = std::str::from_utf8(&final_resp.value).map_err(|e| {
            DcpError::Authentication(format!("invalid UTF-8 in SCRAM server-final: {e}"))
        })?;
        scram.verify_server_final(server_final)?;
        Ok(())
    }

    fn select_bucket(&mut self, bucket: &str) -> Result<()> {
        let mut pkt = Packet::request(cmd::SELECT_BUCKET, self.alloc_opaque());
        pkt.key = bucket.as_bytes().to_vec();
        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)
    }

    /// Queries `GET_CLUSTER_CONFIG` (`0xb5`) to discover the bucket's exact vBucket count.
    /// Falls back to `1024` if the server does not return a `vBucketServerMap`.
    pub fn discover_vbucket_count(&mut self) -> u16 {
        let pkt = Packet::request(cmd::GET_CLUSTER_CONFIG, self.alloc_opaque());
        match self.send_and_recv(&pkt) {
            Ok(resp) if resp.status.is_success() => {
                match serde_json::from_slice::<ClusterConfigPartial>(&resp.value) {
                    Ok(cfg) => {
                        if let Some(map) = cfg.vbucket_server_map
                            && let Ok(count) = u16::try_from(map.vbucket_map.len())
                            && count > 0
                        {
                            log::debug!("discovered {count} vBuckets from cluster config");
                            return count;
                        }
                    }
                    Err(e) => {
                        log::debug!(
                            "could not parse cluster config JSON ({e}); using 1024 vBuckets"
                        );
                    }
                }
            }
            Ok(resp) => {
                log::debug!(
                    "GET_CLUSTER_CONFIG returned {}; using default {DEFAULT_VBUCKET_COUNT} vBuckets",
                    resp.status
                );
            }
            Err(e) => {
                log::debug!(
                    "GET_CLUSTER_CONFIG failed ({e}); using default {DEFAULT_VBUCKET_COUNT} vBuckets"
                );
            }
        }
        DEFAULT_VBUCKET_COUNT
    }

    /// Resolves `(scope_name, collection_name)` to `(manifest_uid, collection_id)`.
    pub fn get_collection_id(
        &mut self,
        scope_name: &str,
        collection_name: &str,
    ) -> Result<(u64, u32)> {
        let mut pkt = Packet::request(cmd::COLLECTIONS_GET_ID, self.alloc_opaque());
        pkt.value = format!("{scope_name}.{collection_name}").into_bytes();

        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;

        if resp.extras.len() < 12 {
            return Err(DcpError::Protocol(format!(
                "COLLECTIONS_GET_ID response extras too short: {} bytes (expected 12)",
                resp.extras.len()
            )));
        }
        let manifest_uid = u64::from_be_bytes(resp.extras[0..8].try_into().unwrap_or([0; 8]));
        let collection_id = u32::from_be_bytes(resp.extras[8..12].try_into().unwrap_or([0; 4]));
        Ok((manifest_uid, collection_id))
    }

    /// Fetches the failover log for a single vBucket (`DCP_GET_FAILOVER_LOG`, `0x54`).
    pub fn get_failover_log(&mut self, vbucket: u16) -> Result<Vec<FailoverEntry>> {
        let mut pkt = Packet::request(cmd::DCP_GET_FAILOVER_LOG, self.alloc_opaque());
        pkt.vbucket = vbucket;
        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;
        resp.parse_failover_log()
    }

    /// Opens the DCP producer connection and applies DCP control parameters (flow control, NOOP, expiry opcode).
    pub fn open_dcp_connection(&mut self, config: &Config) -> Result<()> {
        let mut flags = dcp_open_flags::PRODUCER;
        if config.dcp.include_xattrs && self.features.contains(HelloFeature::Xattr) {
            flags |= dcp_open_flags::INCLUDE_XATTRS;
        }
        if config.dcp.no_value {
            flags |= dcp_open_flags::NO_VALUE;
        }
        if config.dcp.include_delete_times {
            flags |= dcp_open_flags::INCLUDE_DELETE_TIMES;
        }

        let mut extras = Vec::with_capacity(8);
        extras.extend_from_slice(&0u32.to_be_bytes());
        extras.extend_from_slice(&flags.to_be_bytes());

        let mut pkt = Packet::request(cmd::DCP_OPEN_CONNECTION, self.alloc_opaque());
        pkt.key = config.dcp.group.name.as_bytes().to_vec();
        pkt.extras = extras;

        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;

        if config.dcp.connection_buffer_size > 0 {
            self.send_dcp_control(
                "connection_buffer_size",
                &config.dcp.connection_buffer_size.to_string(),
                true,
            )?;
        }

        if !config.dcp.noop_interval.is_zero() {
            self.send_dcp_control("enable_noop", "true", true)?;
            let secs = config.dcp.noop_interval.as_secs().max(1);
            self.send_dcp_control("set_noop_interval", &secs.to_string(), false)?;
        }

        if config.dcp.enable_expiry_opcode {
            self.send_dcp_control("enable_expiry_opcode", "true", false)?;
        }

        self.send_dcp_control("set_priority", config.dcp.priority.as_str(), false)?;
        self.send_dcp_control("send_stream_end_on_client_close_stream", "true", false)?;
        Ok(())
    }

    fn send_dcp_control(&mut self, key: &str, value: &str, required: bool) -> Result<()> {
        let mut pkt = Packet::request(cmd::DCP_CONTROL, self.alloc_opaque());
        pkt.key = key.as_bytes().to_vec();
        pkt.value = value.as_bytes().to_vec();

        let resp = self.send_and_recv(&pkt)?;
        if resp.status.is_success() {
            return Ok(());
        }
        if required {
            return ensure_success(&resp);
        }
        log::debug!(
            "optional DCP_CONTROL {key}={value} ignored by server ({})",
            resp.status
        );
        Ok(())
    }

    /// Resolves collection filter JSON payload for `DCP_STREAM_REQUEST` when Collections are negotiated.
    pub fn build_collection_filter(&mut self, config: &Config) -> Result<Vec<u8>> {
        if !self.features.contains(HelloFeature::Collections) || config.collection_names.is_empty()
        {
            return Ok(Vec::new());
        }

        let mut hex_ids = Vec::with_capacity(config.collection_names.len());
        for coll in &config.collection_names {
            let (_manifest_uid, cid) = self.get_collection_id(&config.scope_name, coll)?;
            hex_ids.push(format!("{cid:x}"));
        }

        let filter = serde_json::json!({ "collections": hex_ids });
        serde_json::to_vec(&filter)
            .map_err(|e| DcpError::Protocol(format!("serialize collection filter JSON: {e}")))
    }

    /// Sends `DCP_STREAM_REQUEST` for every vBucket in `vbuckets` and enters the synchronous streaming loop.
    pub fn stream_vbuckets<F>(
        &mut self,
        config: &Config,
        vbuckets: &[u16],
        collection_filter: &[u8],
        listener: &mut F,
    ) -> Result<()>
    where
        F: FnMut(DcpEvent) -> Result<()>,
    {
        let mut pending_requests =
            self.send_stream_requests(config, vbuckets, collection_filter)?;

        let flow_control_enabled = config.dcp.connection_buffer_size > 0;
        let ack_threshold = if flow_control_enabled {
            ((f64::from(config.dcp.connection_buffer_size)
                * f64::from(config.dcp.buffer_ack_threshold))
            .round() as u32)
                .max(1)
        } else {
            0
        };
        let decompress_snappy = config.dcp.snappy && self.features.contains(HelloFeature::Snappy);
        let mut unacked_bytes: u32 = 0;

        while !self.transport.shutdown_handle().is_closed() {
            let packet =
                match Packet::read_from(&mut self.transport, self.features, &mut self.read_scratch)
                {
                    Ok(p) => p,
                    Err(_) if self.transport.shutdown_handle().is_closed() => return Ok(()),
                    Err(e) => return Err(e),
                };

            if packet.command == cmd::DCP_NOOP && packet.magic.is_request() {
                let ack = Packet::response(cmd::DCP_NOOP, packet.opaque, Status::Success);
                self.send_packet(&ack)?;
                self.transport.flush()?;
                continue;
            }

            if packet.magic.is_response() {
                handle_stream_response(&packet, &mut pending_requests)?;
                continue;
            }

            let wire_len = packet.wire_len;
            let flow_controlled = is_flow_controlled_dcp_command(packet.command);

            if let Some(event) = packet.into_dcp_event(decompress_snappy)? {
                listener(event)?;
            }

            if flow_control_enabled && flow_controlled {
                unacked_bytes = unacked_bytes.saturating_add(wire_len as u32);
                if unacked_bytes >= ack_threshold {
                    self.send_buffer_ack(unacked_bytes)?;
                    unacked_bytes = 0;
                }
            }
        }

        Ok(())
    }

    fn send_stream_requests(
        &mut self,
        config: &Config,
        vbuckets: &[u16],
        collection_filter: &[u8],
    ) -> Result<HashMap<u32, u16>> {
        let mut pending = HashMap::with_capacity(vbuckets.len());
        let mut batch_buf = Vec::with_capacity(vbuckets.len() * (72 + collection_filter.len()));
        let mut req_extras = [0u8; 48];

        for &vb in vbuckets {
            let offset = config
                .stream_offsets
                .get(&vb)
                .copied()
                .unwrap_or_else(StreamOffset::from_beginning);

            req_extras[0..8].fill(0);
            req_extras[8..16].copy_from_slice(&offset.start_seqno.to_be_bytes());
            req_extras[16..24].copy_from_slice(&offset.end_seqno.to_be_bytes());
            req_extras[24..32].copy_from_slice(&offset.vb_uuid.to_be_bytes());
            req_extras[32..40].copy_from_slice(&offset.snap_start_seqno.to_be_bytes());
            req_extras[40..48].copy_from_slice(&offset.snap_end_seqno.to_be_bytes());

            let opaque = self.alloc_opaque();
            let mut pkt = Packet::request(cmd::DCP_STREAM_REQUEST, opaque);
            pkt.vbucket = vb;
            pkt.extras = req_extras.to_vec();
            if !collection_filter.is_empty() {
                pkt.value = collection_filter.to_vec();
            }

            pkt.encode_into(&mut self.write_scratch, self.features)?;
            batch_buf.extend_from_slice(&self.write_scratch);
            pending.insert(opaque, vb);
        }
        if !batch_buf.is_empty() {
            self.transport.write_all(&batch_buf)?;
            self.transport.flush()?;
        }
        Ok(pending)
    }

    fn send_buffer_ack(&mut self, bytes: u32) -> Result<()> {
        let mut pkt = Packet::request(cmd::DCP_BUFFER_ACK, self.alloc_opaque());
        pkt.extras = bytes.to_be_bytes().to_vec();
        self.send_packet(&pkt)?;
        self.transport.flush()
    }
}

fn handle_stream_response(packet: &Packet, pending_requests: &mut HashMap<u32, u16>) -> Result<()> {
    match packet.command {
        cmd::DCP_STREAM_REQUEST => {
            let vb = pending_requests.remove(&packet.opaque).unwrap_or(0);
            match packet.status {
                Status::Success => {
                    let _ = packet.parse_failover_log();
                    Ok(())
                }
                Status::Rollback => {
                    let rollback_seqno = if packet.value.len() >= 8 {
                        u64::from_be_bytes(packet.value[0..8].try_into().unwrap_or([0; 8]))
                    } else {
                        0
                    };
                    Err(DcpError::Rollback {
                        vbucket: vb,
                        rollback_seqno,
                    })
                }
                status => Err(DcpError::ServerStatus {
                    command: packet.command,
                    status,
                    message: format!("vbucket {vb}: {}", String::from_utf8_lossy(&packet.value)),
                }),
            }
        }
        cmd::DCP_BUFFER_ACK => {
            if !packet.status.is_success() {
                log::warn!("DCP_BUFFER_ACK returned {}", packet.status);
            }
            Ok(())
        }
        _ => ensure_success(packet),
    }
}

fn ensure_success(packet: &Packet) -> Result<()> {
    if packet.status.is_success() {
        Ok(())
    } else {
        Err(DcpError::ServerStatus {
            command: packet.command,
            status: packet.status,
            message: String::from_utf8_lossy(&packet.value).into_owned(),
        })
    }
}
