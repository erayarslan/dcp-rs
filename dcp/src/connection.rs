use crate::cluster::{
    ClusterConfig, ManifestTracker, VBucketCheckpoint, is_match_all_wildcard, is_wildcard_pattern,
};
use crate::config::{Config, DcpConnectionRole, SnapshotMarkerVersion, StreamOffset};
use crate::error::{DcpError, Result, Status};
use crate::event::{
    ClusterMapChangedEvent, CollectionManifest, DcpEvent, FailoverEntry, ManifestChangedEvent,
    RollbackEvent, StreamOpenedEvent, VBucketSeqno,
};
use crate::protocol::opcodes::{
    HelloFeature, Magic, NegotiatedFeatures, StreamEndReason, StreamFlags, SystemEventType,
    VBucketState, cmd, dcp_open_flags, flow_control_ack_bytes, server_cmd,
};
use crate::protocol::packet::{FramingExtras, Packet};
use crate::protocol::scram::{ScramClient, SelectedMechanism, encode_plain_payload};
use crate::transport::{ShutdownHandle, Transport};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

const DEFAULT_VBUCKET_COUNT: u16 = 1024;
const CLIENT_AGENT: &str = concat!("dcp-rs/v", env!("CARGO_PKG_VERSION"));
const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Resolved bucket/scope/collection filter applied to `DCP_STREAM_REQUEST` JSON values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ResolvedStreamFilter {
    /// Stream all scopes and collections in the bucket.
    #[default]
    All,
    /// Filter to a single scope (hexadecimal scope ID).
    Scope(String),
    /// Filter to specific collections (hexadecimal collection IDs).
    Collections(Vec<String>),
}

/// Control commands delivered to a per-node worker loop in multi-node cluster mode.
#[derive(Debug)]
pub(crate) enum NodeCommand {
    OpenStream {
        vbucket: u16,
        offset: StreamOffset,
    },
    CloseStream {
        vbucket: u16,
        stream_id: Option<u16>,
    },
    SeqnoAck {
        vbucket: u16,
        prepared_seqno: u64,
    },
    AckSnapshot {
        opaque: u32,
    },
    FlushBufferAck,
    RequestClusterConfig,
    RequestCollectionsManifest,
    UpdateFilter(ResolvedStreamFilter),
}

/// Topology/manifest signal emitted by a node streaming loop to the cluster coordinator.
#[derive(Debug)]
pub(crate) enum TopologySignal {
    ClusterConfigUpdated(ClusterConfig),
    ManifestUpdated {
        manifest_uid: u64,
        manifest: CollectionManifest,
    },
    VBucketNeedsReroute {
        vbucket: u16,
        checkpoint: VBucketCheckpoint,
    },
}

/// State handed off when promoting a single-node session to multi-node orchestration.
#[derive(Debug)]
pub(crate) struct ClusterPromotion {
    pub cluster_config: ClusterConfig,
    pub manifest_uid: u64,
    pub manifest: Option<ManifestTracker>,
    pub filter: ResolvedStreamFilter,
    pub checkpoints: HashMap<u16, VBucketCheckpoint>,
}

/// Result of a single-node streaming loop execution.
#[derive(Debug)]
pub(crate) enum NodeStreamOutcome {
    /// Stopped gracefully (by user `stop()` or `DcpHandle::stop()`).
    Stopped,
    /// Topology changed such that vBuckets must be distributed/migrated via multi-node orchestration.
    PromoteToCluster(Box<ClusterPromotion>),
}

/// Backend powering [`StreamContext`], supporting both direct single-node connections and
/// multi-node cluster orchestration with identical methods.
pub(crate) enum StreamContextBackend<'a> {
    Direct {
        conn: &'a mut Connection,
        filter: &'a ResolvedStreamFilter,
        cluster_config: Option<&'a ClusterConfig>,
        manifest: Option<&'a ManifestTracker>,
        pending_requests: &'a mut HashMap<u32, (u16, Option<u16>)>,
        active_streams: &'a mut HashMap<(u16, Option<u16>), u32>,
        checkpoints: &'a mut HashMap<u16, VBucketCheckpoint>,
        unacked_bytes: &'a mut u32,
        flow_control_enabled: bool,
        manifest_refresh_in_flight: &'a mut bool,
        config_refresh_in_flight: &'a mut bool,
    },
    Cluster {
        features: NegotiatedFeatures,
        cluster_config: Option<&'a ClusterConfig>,
        manifest: Option<&'a ManifestTracker>,
        dispatch: &'a mut dyn FnMut(Option<u16>, NodeCommand) -> Result<()>,
    },
}

impl std::fmt::Debug for StreamContextBackend<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct { .. } => f.write_str("StreamContextBackend::Direct"),
            Self::Cluster { .. } => f.write_str("StreamContextBackend::Cluster"),
        }
    }
}

/// Interactive handle passed to listeners in [`crate::Dcp::run_with_control`] and
/// [`Connection::stream_vbuckets_with_control`], enabling mid-stream protocol operations
/// (`open_stream`, `close_stream`, `seqno_ack`, `ack_snapshot`, `flush_buffer_ack`,
/// `request_cluster_config`, `request_collections_manifest`, `stop`) on both single-node
/// and multi-node clusters.
#[derive(Debug)]
pub struct StreamContext<'a> {
    backend: StreamContextBackend<'a>,
    stop_requested: bool,
}

impl<'a> StreamContext<'a> {
    pub(crate) fn from_cluster(
        features: NegotiatedFeatures,
        cluster_config: Option<&'a ClusterConfig>,
        manifest: Option<&'a ManifestTracker>,
        dispatch: &'a mut dyn FnMut(Option<u16>, NodeCommand) -> Result<()>,
    ) -> Self {
        Self {
            backend: StreamContextBackend::Cluster {
                features,
                cluster_config,
                manifest,
                dispatch,
            },
            stop_requested: false,
        }
    }

    pub(crate) const fn is_stop_requested(&self) -> bool {
        self.stop_requested
    }

    /// Returns the HELLO features negotiated on this connection.
    pub fn features(&self) -> NegotiatedFeatures {
        match &self.backend {
            StreamContextBackend::Direct { conn, .. } => conn.features(),
            StreamContextBackend::Cluster { features, .. } => *features,
        }
    }

    /// Returns the latest known [`ClusterConfig`], if available.
    pub fn cluster_config(&self) -> Option<&ClusterConfig> {
        match &self.backend {
            StreamContextBackend::Direct { cluster_config, .. }
            | StreamContextBackend::Cluster { cluster_config, .. } => *cluster_config,
        }
    }

    /// Returns the latest tracked [`ManifestTracker`], if a manifest has been loaded.
    pub fn manifest(&self) -> Option<&ManifestTracker> {
        match &self.backend {
            StreamContextBackend::Direct { manifest, .. }
            | StreamContextBackend::Cluster { manifest, .. } => *manifest,
        }
    }

    /// Opens an additional DCP stream (or re-opens a closed/rolled-back vBucket stream) mid-session.
    ///
    /// When `enable_stream_id` is enabled, set `offset.stream_id = Some(sid)` (`1..=65535`) to run
    /// multiple concurrent streams for the same vBucket.
    pub fn open_stream(&mut self, vbucket: u16, offset: StreamOffset) -> Result<()> {
        match &mut self.backend {
            StreamContextBackend::Direct {
                conn,
                filter,
                pending_requests,
                checkpoints,
                ..
            } => {
                let opaque = conn.send_single_stream_request(vbucket, offset, filter)?;
                pending_requests.insert(opaque, (vbucket, offset.stream_id));
                checkpoints.insert(vbucket, VBucketCheckpoint::new(offset));
                Ok(())
            }
            StreamContextBackend::Cluster { dispatch, .. } => {
                dispatch(Some(vbucket), NodeCommand::OpenStream { vbucket, offset })
            }
        }
    }

    /// Sends `DCP_CLOSE_STREAM` (`0x52`) for `vbucket` (and optional `stream_id` when `enable_stream_id` is active).
    pub fn close_stream(&mut self, vbucket: u16, stream_id: Option<u16>) -> Result<()> {
        match &mut self.backend {
            StreamContextBackend::Direct { conn, .. } => {
                let _ = conn.send_close_stream_async(vbucket, stream_id)?;
                Ok(())
            }
            StreamContextBackend::Cluster { dispatch, .. } => dispatch(
                Some(vbucket),
                NodeCommand::CloseStream { vbucket, stream_id },
            ),
        }
    }

    /// Sends `DCP_SEQNO_ACKNOWLEDGED` (`0x61`) acknowledging `prepared_seqno` on `vbucket`.
    ///
    /// Requires `enable_sync_writes(true)` and a non-empty `consumer_name(...)` on the connection.
    /// Uses the tracked active stream's opaque token automatically.
    pub fn seqno_ack(&mut self, vbucket: u16, prepared_seqno: u64) -> Result<()> {
        match &mut self.backend {
            StreamContextBackend::Direct {
                conn,
                active_streams,
                ..
            } => {
                let opaque = active_streams
                    .get(&(vbucket, None))
                    .copied()
                    .ok_or_else(|| {
                        DcpError::Protocol(format!(
                            "cannot send DCP_SEQNO_ACKNOWLEDGED for vbucket {vbucket}: no active stream opaque"
                        ))
                    })?;
                conn.send_seqno_acknowledged(vbucket, opaque, prepared_seqno)
            }
            StreamContextBackend::Cluster { dispatch, .. } => dispatch(
                Some(vbucket),
                NodeCommand::SeqnoAck {
                    vbucket,
                    prepared_seqno,
                },
            ),
        }
    }

    /// Sends an explicit `DCP_SNAPSHOT_MARKER` acknowledgement response for `opaque`.
    pub fn ack_snapshot(&mut self, opaque: u32) -> Result<()> {
        match &mut self.backend {
            StreamContextBackend::Direct { conn, .. } => {
                let resp = Packet::response(cmd::DCP_SNAPSHOT_MARKER, opaque, Status::Success);
                conn.send_packet(&resp)?;
                conn.transport.flush()
            }
            StreamContextBackend::Cluster { dispatch, .. } => {
                dispatch(None, NodeCommand::AckSnapshot { opaque })
            }
        }
    }

    /// Immediately flushes any pending DCP flow-control bytes via `DCP_BUFFER_ACK` (`0x5d`).
    pub fn flush_buffer_ack(&mut self) -> Result<()> {
        match &mut self.backend {
            StreamContextBackend::Direct {
                conn,
                unacked_bytes,
                flow_control_enabled,
                ..
            } => {
                if *flow_control_enabled && **unacked_bytes > 0 {
                    let bytes = **unacked_bytes;
                    conn.send_buffer_ack(bytes)?;
                    **unacked_bytes = 0;
                }
                Ok(())
            }
            StreamContextBackend::Cluster { dispatch, .. } => {
                dispatch(None, NodeCommand::FlushBufferAck)
            }
        }
    }

    /// Pipelines an asynchronous `GET_CLUSTER_CONFIG` (`0xb5`) refresh on the active connection.
    ///
    /// When the response arrives, [`DcpEvent::ClusterMapChanged`] is delivered to the listener.
    pub fn request_cluster_config(&mut self) -> Result<()> {
        match &mut self.backend {
            StreamContextBackend::Direct {
                conn,
                config_refresh_in_flight,
                ..
            } => {
                if !**config_refresh_in_flight {
                    conn.send_get_cluster_config_async()?;
                    **config_refresh_in_flight = true;
                }
                Ok(())
            }
            StreamContextBackend::Cluster { dispatch, .. } => {
                dispatch(None, NodeCommand::RequestClusterConfig)
            }
        }
    }

    /// Pipelines an asynchronous `COLLECTIONS_GET_MANIFEST` (`0xba`) refresh on the active connection.
    ///
    /// When the response arrives, [`DcpEvent::ManifestChanged`] is delivered to the listener.
    pub fn request_collections_manifest(&mut self) -> Result<()> {
        match &mut self.backend {
            StreamContextBackend::Direct {
                conn,
                manifest_refresh_in_flight,
                ..
            } => {
                if !**manifest_refresh_in_flight {
                    conn.send_get_collections_manifest_async()?;
                    **manifest_refresh_in_flight = true;
                }
                Ok(())
            }
            StreamContextBackend::Cluster { dispatch, .. } => {
                dispatch(None, NodeCommand::RequestCollectionsManifest)
            }
        }
    }

    /// Gracefully stops the streaming loop after the current callback returns.
    pub fn stop(&mut self) {
        self.stop_requested = true;
    }
}

/// Per-connection DCP protocol session (no global mutable state).
#[derive(Debug)]
pub struct Connection {
    transport: Transport,
    features: NegotiatedFeatures,
    next_opaque: AtomicU32,
    read_scratch: Vec<u8>,
    write_scratch: Vec<u8>,
    pending_cluster_events: VecDeque<ClusterMapChangedEvent>,
}

impl Connection {
    /// Connects to Couchbase Server and returns a fresh unauthenticated session.
    pub fn connect(config: &Config) -> Result<Self> {
        let transport = Transport::connect(config)?;
        Ok(Self::from_transport(transport))
    }

    /// Connects to a specific Couchbase KV node address using credentials/TLS settings from `config`.
    pub fn connect_host(host: &str, config: &Config) -> Result<Self> {
        let mut single_cfg = config.clone();
        single_cfg.hosts = vec![host.to_owned()];
        Self::connect(&single_cfg)
    }

    /// Wraps an already-established [`Transport`].
    pub fn from_transport(transport: Transport) -> Self {
        Self {
            transport,
            features: NegotiatedFeatures::empty(),
            next_opaque: AtomicU32::new(1),
            read_scratch: Vec::with_capacity(16 * 1024),
            write_scratch: Vec::with_capacity(4096),
            pending_cluster_events: VecDeque::new(),
        }
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.transport.shutdown_handle()
    }

    pub fn connected_host(&self) -> &str {
        self.transport.connected_host()
    }

    pub fn features(&self) -> NegotiatedFeatures {
        self.features
    }

    /// Drains any server-pushed [`ClusterMapChangedEvent`] received during handshake/control commands.
    pub fn take_pending_cluster_events(&mut self) -> Vec<ClusterMapChangedEvent> {
        self.pending_cluster_events.drain(..).collect()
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
        self.read_response_for_opaque(packet.opaque)
    }

    /// Reads until the response matching `expected_opaque` arrives, safely queueing any duplex
    /// server-initiated `ClustermapChangeNotification` (`0x82`) injected mid-command.
    fn read_response_for_opaque(&mut self, expected_opaque: u32) -> Result<Packet> {
        loop {
            let packet =
                Packet::read_from(&mut self.transport, self.features, &mut self.read_scratch)?;
            if packet.magic == Magic::ServerRequest {
                if packet.command == server_cmd::CLUSTERMAP_CHANGE_NOTIFICATION {
                    match packet.into_clustermap_change_notification() {
                        Ok(ev) => self.pending_cluster_events.push_back(ev),
                        Err(e) => {
                            log::warn!(
                                "failed decoding ServerRequest ClustermapChangeNotification: {e}"
                            );
                        }
                    }
                } else {
                    log::debug!(
                        "ignoring unsolicited ServerRequest opcode 0x{:02x}",
                        packet.command
                    );
                }
                continue;
            }
            if packet.opaque != expected_opaque {
                return Err(DcpError::Protocol(format!(
                    "unexpected opaque in response: got {}, expected {expected_opaque}",
                    packet.opaque
                )));
            }
            return Ok(packet);
        }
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
            HelloFeature::SyncReplication,
            HelloFeature::Collections,
            HelloFeature::PreserveExpiry,
            HelloFeature::CreateAsDeleted,
        ];
        if config.dcp.enable_clustermap_change_notification {
            requested.push(HelloFeature::ClusterMapChangeNotification);
            requested.push(HelloFeature::DedupeNotMyVbucketClustermap);
        }
        if config.dcp.snappy && cfg!(feature = "snappy") {
            requested.push(HelloFeature::Snappy);
            requested.push(HelloFeature::SnappyEverywhere);
        }
        if config.dcp.skip_deletes_in_initial_backfill {
            requested.push(HelloFeature::DcpSkipDeletesInInitialBackfill);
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
            "HELLO negotiated on {}: collections={}, snappy={}, alt_requests={}, cccp_push={}",
            self.transport.connected_host(),
            self.features.contains(HelloFeature::Collections),
            self.features.contains(HelloFeature::Snappy),
            self.features.contains(HelloFeature::AltRequests),
            self.features
                .contains(HelloFeature::ClusterMapChangeNotification),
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

    /// Fetches and parses the bucket's full [`ClusterConfig`] (`GET_CLUSTER_CONFIG`, `0xb5`).
    pub fn get_cluster_config(&mut self) -> Result<ClusterConfig> {
        let pkt = Packet::request(cmd::GET_CLUSTER_CONFIG, self.alloc_opaque());
        let mut resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;
        resp.decompress_value()?;
        ClusterConfig::from_json_slice(&resp.value)
    }

    /// Queries `GET_CLUSTER_CONFIG` (`0xb5`) to discover the bucket's exact vBucket count.
    /// Falls back to `1024` if the server does not return a `vBucketServerMap`.
    pub fn discover_vbucket_count(&mut self) -> u16 {
        match self.get_cluster_config() {
            Ok(cfg) => {
                let count = cfg.num_vbuckets();
                if count > 0 {
                    log::debug!("discovered {count} vBuckets from cluster config");
                    return count;
                }
            }
            Err(e) => {
                log::debug!(
                    "GET_CLUSTER_CONFIG failed ({e}); using default {DEFAULT_VBUCKET_COUNT} vBuckets"
                );
            }
        }
        DEFAULT_VBUCKET_COUNT
    }

    /// Fetches the current collections manifest (`COLLECTIONS_GET_MANIFEST`, `0xba`).
    pub fn get_collections_manifest(&mut self) -> Result<CollectionManifest> {
        let raw = self.get_collections_manifest_raw()?;
        serde_json::from_str(&raw)
            .map_err(|e| DcpError::Protocol(format!("parse collections manifest JSON: {e}")))
    }

    /// Fetches the raw JSON collections manifest (`COLLECTIONS_GET_MANIFEST`, `0xba`).
    pub fn get_collections_manifest_raw(&mut self) -> Result<String> {
        let pkt = Packet::request(cmd::COLLECTIONS_GET_MANIFEST, self.alloc_opaque());
        let mut resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;
        resp.decompress_value()?;
        String::from_utf8(resp.value).map_err(|e| {
            DcpError::Protocol(format!("collections manifest is not valid UTF-8: {e}"))
        })
    }

    /// Resolves `(scope_name, collection_name)` to `(manifest_uid, collection_id)` (`COLLECTIONS_GET_ID`, `0xbb`).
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

    /// Resolves `scope_name` to `(manifest_uid, scope_id)` (`COLLECTIONS_GET_SCOPE_ID`, `0xbc`).
    pub fn get_scope_id(&mut self, scope_name: &str) -> Result<(u64, u32)> {
        let mut pkt = Packet::request(cmd::COLLECTIONS_GET_SCOPE_ID, self.alloc_opaque());
        pkt.value = scope_name.as_bytes().to_vec();

        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;

        if resp.extras.len() < 12 {
            return Err(DcpError::Protocol(format!(
                "COLLECTIONS_GET_SCOPE_ID response extras too short: {} bytes (expected 12)",
                resp.extras.len()
            )));
        }
        let manifest_uid = u64::from_be_bytes(resp.extras[0..8].try_into().unwrap_or([0; 8]));
        let scope_id = u32::from_be_bytes(resp.extras[8..12].try_into().unwrap_or([0; 4]));
        Ok((manifest_uid, scope_id))
    }

    /// Queries high sequence numbers for all vBuckets on this node (`GET_ALL_VB_SEQNOS`, `0x48`).
    pub fn get_vbucket_seqnos(
        &mut self,
        state: Option<VBucketState>,
        collection_id: Option<u32>,
    ) -> Result<Vec<VBucketSeqno>> {
        let mut pkt = Packet::request(cmd::GET_ALL_VB_SEQNOS, self.alloc_opaque());
        match (state, collection_id) {
            (None, None) => {}
            (Some(s), None) => {
                pkt.extras
                    .extend_from_slice(&u32::from(s.as_u8()).to_be_bytes());
            }
            (opt_s, Some(cid)) => {
                let state_u32 = opt_s.map_or(0u32, |s| u32::from(s.as_u8()));
                pkt.extras.extend_from_slice(&state_u32.to_be_bytes());
                pkt.extras.extend_from_slice(&cid.to_be_bytes());
            }
        }

        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;
        resp.parse_vbucket_seqnos()
    }

    /// Queries memcached/DCP stats (`STAT`, `0x10`), e.g. `"vbucket-seqno"`, `"dcp"`, `"dcp-vbtakeover 0"`.
    pub fn get_stats(&mut self, key: Option<&str>) -> Result<Vec<(String, String)>> {
        let opaque = self.alloc_opaque();
        let mut pkt = Packet::request(cmd::STAT, opaque);
        if let Some(k) = key {
            pkt.key = k.as_bytes().to_vec();
        }
        self.send_packet(&pkt)?;
        self.transport.flush()?;

        let mut stats = Vec::new();
        loop {
            let resp = self.read_response_for_opaque(opaque)?;
            ensure_success(&resp)?;
            if resp.key.is_empty() && resp.value.is_empty() {
                break;
            }
            stats.push((
                String::from_utf8_lossy(&resp.key).into_owned(),
                String::from_utf8_lossy(&resp.value).into_owned(),
            ));
        }
        Ok(stats)
    }

    /// Waits until `seqno` is persisted to disk for `vbucket` (`SEQNO_PERSISTENCE`, `0xb7`).
    pub fn persist_seqno(&mut self, vbucket: u16, seqno: u64) -> Result<()> {
        let mut pkt = Packet::request(cmd::SEQNO_PERSISTENCE, self.alloc_opaque());
        pkt.vbucket = vbucket;
        pkt.extras = seqno.to_be_bytes().to_vec();
        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)
    }

    /// Fetches a random key and value from the bucket (`GET_RANDOM`, `0xb6`).
    pub fn get_random_key(&mut self, collection_id: Option<u32>) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut pkt = Packet::request(cmd::GET_RANDOM, self.alloc_opaque());
        if let Some(cid) = collection_id {
            pkt.collection_id = cid;
        }
        let mut resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;
        resp.decompress_value()?;
        Ok((resp.key, resp.value))
    }

    /// Fetches the failover log for a single vBucket (`DCP_GET_FAILOVER_LOG`, `0x54`).
    pub fn get_failover_log(&mut self, vbucket: u16) -> Result<Vec<FailoverEntry>> {
        let mut pkt = Packet::request(cmd::DCP_GET_FAILOVER_LOG, self.alloc_opaque());
        pkt.vbucket = vbucket;
        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;
        resp.parse_failover_log()
    }

    /// Sends `DCP_ADD_STREAM` (`0x51`) to a DCP Consumer endpoint and returns the assigned stream opaque.
    pub fn add_stream(&mut self, vbucket: u16, flags: StreamFlags) -> Result<u32> {
        let mut pkt = Packet::request(cmd::DCP_ADD_STREAM, self.alloc_opaque());
        pkt.vbucket = vbucket;
        pkt.extras = flags.bits().to_be_bytes().to_vec();

        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;
        if resp.extras.len() < 4 {
            return Err(DcpError::Protocol(format!(
                "DCP_ADD_STREAM response extras too short: {} bytes (expected 4)",
                resp.extras.len()
            )));
        }
        Ok(u32::from_be_bytes(
            resp.extras[0..4].try_into().unwrap_or([0; 4]),
        ))
    }

    /// Synchronously sends `DCP_CLOSE_STREAM` (`0x52`) and awaits its response (for idle/non-streaming sessions).
    pub fn close_stream(&mut self, vbucket: u16, stream_id: Option<u16>) -> Result<()> {
        let pkt = self.build_close_stream_packet(vbucket, stream_id);
        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)
    }

    fn send_close_stream_async(&mut self, vbucket: u16, stream_id: Option<u16>) -> Result<u32> {
        let pkt = self.build_close_stream_packet(vbucket, stream_id);
        let opaque = pkt.opaque;
        self.send_packet(&pkt)?;
        self.transport.flush()?;
        Ok(opaque)
    }

    fn send_get_cluster_config_async(&mut self) -> Result<u32> {
        let opaque = self.alloc_opaque();
        let pkt = Packet::request(cmd::GET_CLUSTER_CONFIG, opaque);
        self.send_packet(&pkt)?;
        self.transport.flush()?;
        Ok(opaque)
    }

    fn send_get_collections_manifest_async(&mut self) -> Result<u32> {
        let opaque = self.alloc_opaque();
        let pkt = Packet::request(cmd::COLLECTIONS_GET_MANIFEST, opaque);
        self.send_packet(&pkt)?;
        self.transport.flush()?;
        Ok(opaque)
    }

    fn send_get_failover_log_async(&mut self, vbucket: u16) -> Result<u32> {
        let opaque = self.alloc_opaque();
        let mut pkt = Packet::request(cmd::DCP_GET_FAILOVER_LOG, opaque);
        pkt.vbucket = vbucket;
        self.send_packet(&pkt)?;
        self.transport.flush()?;
        Ok(opaque)
    }

    fn build_close_stream_packet(&self, vbucket: u16, stream_id: Option<u16>) -> Packet {
        let mut pkt = Packet::request(cmd::DCP_CLOSE_STREAM, self.alloc_opaque());
        pkt.vbucket = vbucket;
        if let Some(sid) = stream_id {
            pkt.frames = FramingExtras {
                stream_id: Some(sid),
                ..FramingExtras::default()
            };
        }
        pkt
    }

    /// Sends `DCP_SEQNO_ACKNOWLEDGED` (`0x61`) reporting the highest prepared seqno for `SyncWrites`.
    pub fn send_seqno_acknowledged(
        &mut self,
        vbucket: u16,
        opaque: u32,
        prepared_seqno: u64,
    ) -> Result<()> {
        let mut pkt = Packet::request(cmd::DCP_SEQNO_ACKNOWLEDGED, opaque);
        pkt.vbucket = vbucket;
        pkt.extras = prepared_seqno.to_be_bytes().to_vec();
        self.send_packet(&pkt)?;
        self.transport.flush()
    }

    /// Opens the DCP connection (`DCP_OPEN_CONNECTION`, `0x50`) and applies all configured
    /// `DCP_CONTROL` (`0x5e`) parameters.
    #[allow(clippy::too_many_lines)]
    pub fn open_dcp_connection(&mut self, config: &Config) -> Result<()> {
        let (flags, value) = match &config.dcp.role {
            DcpConnectionRole::Producer => {
                let mut f = dcp_open_flags::PRODUCER;
                if config.dcp.include_xattrs && self.features.contains(HelloFeature::Xattr) {
                    f |= dcp_open_flags::INCLUDE_XATTRS;
                }
                if config.dcp.no_value {
                    f |= dcp_open_flags::NO_VALUE;
                }
                if config.dcp.no_value_with_underlying_datatype {
                    f |= dcp_open_flags::NO_VALUE_WITH_UNDERLYING_DATATYPE;
                }
                if config.dcp.include_delete_times || config.dcp.enable_expiry_opcode {
                    f |= dcp_open_flags::INCLUDE_DELETE_TIMES;
                }
                if config.dcp.include_deleted_user_xattrs {
                    f |= dcp_open_flags::INCLUDE_DELETED_USER_XATTRS;
                }
                if config.dcp.skip_deletes_in_initial_backfill {
                    f |= dcp_open_flags::SKIP_DELETES_IN_INITIAL_BACKFILL;
                }
                (f, Vec::new())
            }
            DcpConnectionRole::Consumer { consumer_name } => {
                let val = if let Some(name) = consumer_name {
                    serde_json::to_vec(&serde_json::json!({ "consumer_name": name })).map_err(
                        |e| DcpError::Protocol(format!("serialize consumer_name JSON: {e}")),
                    )?
                } else {
                    Vec::new()
                };
                (dcp_open_flags::CONSUMER, val)
            }
        };

        let mut extras = Vec::with_capacity(8);
        extras.extend_from_slice(&0u32.to_be_bytes());
        extras.extend_from_slice(&flags.to_be_bytes());

        let mut pkt = Packet::request(cmd::DCP_OPEN_CONNECTION, self.alloc_opaque());
        pkt.key = config.dcp.group.name.as_bytes().to_vec();
        pkt.extras = extras;
        pkt.value = value;

        let resp = self.send_and_recv(&pkt)?;
        ensure_success(&resp)?;

        if !matches!(config.dcp.role, DcpConnectionRole::Producer) {
            return Ok(());
        }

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

        if config.dcp.supports_cursor_dropping {
            self.send_dcp_control("supports_cursor_dropping", "true", false)?;
        }
        if config.dcp.supports_hifi_mfu {
            self.send_dcp_control("supports_hifi_MFU", "true", false)?;
        }
        if config.dcp.force_value_compression && self.features.contains(HelloFeature::Snappy) {
            self.send_dcp_control("force_value_compression", "true", false)?;
        }
        if let Some(order) = config.dcp.backfill_order {
            self.send_dcp_control("backfill_order", order.as_str(), false)?;
        }
        if config.dcp.v7_dcp_status_codes {
            self.send_dcp_control("v7_dcp_status_codes", "true", false)?;
        }
        if config.dcp.flatbuffers_system_events {
            self.send_dcp_control("flatbuffers_system_events", "true", false)?;
        }
        if config.dcp.change_streams {
            self.send_dcp_control("change_streams", "true", true)?;
        }
        if config.dcp.max_marker_version == SnapshotMarkerVersion::V2_2
            && self.features.contains(HelloFeature::Collections)
        {
            self.send_dcp_control("max_marker_version", "2.2", false)?;
        }
        if let Some(val) = config.dcp.out_of_order_snapshots.as_control_value() {
            self.send_dcp_control("enable_out_of_order_snapshots", val, false)?;
        }
        if config.dcp.include_deleted_user_xattrs {
            self.send_dcp_control("include_deleted_user_xattrs", "true", false)?;
        }
        if config.dcp.enable_cache_transfer {
            self.send_dcp_control("cache_transfer", "true", true)?;
        }
        if let Some(name) = &config.dcp.consumer_name {
            self.send_dcp_control("consumer_name", name, true)?;
        }
        if config.dcp.enable_sync_writes {
            self.send_dcp_control("enable_sync_writes", "true", true)?;
        }
        if config.dcp.enable_stream_id {
            self.send_dcp_control("enable_stream_id", "true", true)?;
        }

        Ok(())
    }

    /// Sends a single `DCP_CONTROL` (`0x5e`) key/value parameter.
    pub fn send_dcp_control(&mut self, key: &str, value: &str, required: bool) -> Result<()> {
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

    /// Resolves scope/collection names (including `*` and `?` wildcards) into
    /// `(ResolvedStreamFilter, manifest_uid, Option<ManifestTracker>)` when Collections are negotiated.
    pub(crate) fn resolve_stream_filter_with_manifest(
        &mut self,
        config: &Config,
    ) -> Result<(ResolvedStreamFilter, u64, Option<ManifestTracker>)> {
        if !self.features.contains(HelloFeature::Collections) {
            return Ok((ResolvedStreamFilter::All, 0, None));
        }
        if !config.scope_only && config.collection_names.is_empty() {
            return Ok((ResolvedStreamFilter::All, 0, None));
        }

        let scope_is_wildcard = is_wildcard_pattern(&config.scope_name);
        let scope_match_all = is_match_all_wildcard(&config.scope_name);
        let coll_match_all = config.scope_only
            || config
                .collection_names
                .iter()
                .any(|c| is_match_all_wildcard(c));

        if scope_match_all && coll_match_all {
            return Ok((ResolvedStreamFilter::All, 0, None));
        }

        if !scope_is_wildcard && coll_match_all {
            let (manifest_uid, sid) = self.get_scope_id(&config.scope_name)?;
            return Ok((
                ResolvedStreamFilter::Scope(format!("{sid:x}")),
                manifest_uid,
                None,
            ));
        }

        if !scope_is_wildcard
            && !config
                .collection_names
                .iter()
                .any(|c| is_wildcard_pattern(c))
        {
            let mut cids = Vec::with_capacity(config.collection_names.len());
            let mut max_uid = 0u64;
            for coll in &config.collection_names {
                let (manifest_uid, cid) = self.get_collection_id(&config.scope_name, coll)?;
                max_uid = max_uid.max(manifest_uid);
                cids.push(cid);
            }
            cids.sort_unstable();
            cids.dedup();
            let hex_ids = cids.into_iter().map(|cid| format!("{cid:x}")).collect();
            return Ok((ResolvedStreamFilter::Collections(hex_ids), max_uid, None));
        }

        let manifest = self.get_collections_manifest()?;
        let tracker = ManifestTracker::from_manifest(manifest);
        let manifest_uid = tracker.manifest_uid();
        let filter = tracker
            .resolve_filter(config)
            .ok_or_else(|| DcpError::NoMatchingFilter {
                scope: config.scope_name.clone(),
                collections: config.collection_names.clone(),
            })?;
        Ok((filter, manifest_uid, Some(tracker)))
    }

    /// Resolves scope/collection names (including `*` and `?` wildcards) into
    /// `(ResolvedStreamFilter, manifest_uid)` when Collections are negotiated.
    pub fn resolve_stream_filter_with_uid(
        &mut self,
        config: &Config,
    ) -> Result<(ResolvedStreamFilter, u64)> {
        self.resolve_stream_filter_with_manifest(config)
            .map(|(filter, uid, _)| (filter, uid))
    }

    /// Resolves scope/collection names into a [`ResolvedStreamFilter`] when Collections are negotiated.
    pub fn resolve_stream_filter(&mut self, config: &Config) -> Result<ResolvedStreamFilter> {
        self.resolve_stream_filter_with_uid(config)
            .map(|(filter, _)| filter)
    }

    /// Resolves collection filter JSON payload for `DCP_STREAM_REQUEST` when Collections are negotiated.
    pub fn build_collection_filter(&mut self, config: &Config) -> Result<Vec<u8>> {
        let resolved = self.resolve_stream_filter(config)?;
        build_stream_request_value(&resolved, &StreamOffset::from_beginning())
    }

    /// Sends `DCP_STREAM_REQUEST` for every vBucket in `vbuckets` and enters the synchronous streaming loop.
    pub fn stream_vbuckets<F>(
        &mut self,
        config: &Config,
        vbuckets: &[u16],
        filter: &ResolvedStreamFilter,
        listener: &mut F,
    ) -> Result<()>
    where
        F: FnMut(DcpEvent) -> Result<()>,
    {
        self.stream_vbuckets_with_control(config, vbuckets, filter, &mut |event, _ctx| {
            listener(event)
        })
    }

    /// Sends `DCP_STREAM_REQUEST` for every vBucket in `vbuckets` and enters the synchronous
    /// streaming loop, providing a [`StreamContext`] on every event for dynamic stream control.
    pub fn stream_vbuckets_with_control<F>(
        &mut self,
        config: &Config,
        vbuckets: &[u16],
        filter: &ResolvedStreamFilter,
        listener: &mut F,
    ) -> Result<()>
    where
        F: FnMut(DcpEvent, &mut StreamContext<'_>) -> Result<()>,
    {
        let checkpoints: HashMap<u16, VBucketCheckpoint> = vbuckets
            .iter()
            .map(|&vb| {
                let offset = config.stream_offsets.get(&vb).copied().unwrap_or_else(|| {
                    StreamOffset::from_beginning().with_flags(config.dcp.default_stream_flags)
                });
                (vb, VBucketCheckpoint::new(offset))
            })
            .collect();
        let _ = self.run_stream_loop(
            config,
            vbuckets,
            checkpoints,
            filter.clone(),
            0,
            None,
            None,
            None,
            listener,
            &mut |_| Ok(false),
        )?;
        Ok(())
    }

    /// Core streaming engine shared by single-node connections and multi-node cluster workers.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) fn run_stream_loop<F, T>(
        &mut self,
        config: &Config,
        vbuckets: &[u16],
        mut checkpoints: HashMap<u16, VBucketCheckpoint>,
        mut filter: ResolvedStreamFilter,
        mut known_manifest_uid: u64,
        mut cluster_config: Option<ClusterConfig>,
        mut manifest_tracker: Option<ManifestTracker>,
        cmd_rx: Option<&Receiver<NodeCommand>>,
        listener: &mut F,
        on_topology: &mut T,
    ) -> Result<NodeStreamOutcome>
    where
        F: FnMut(DcpEvent, &mut StreamContext<'_>) -> Result<()>,
        T: FnMut(TopologySignal) -> Result<bool>,
    {
        if let Some(cc) = &cluster_config
            && let Some(uid) = cc.collections_manifest_uid_u64()
        {
            known_manifest_uid = known_manifest_uid.max(uid);
        }
        if let Some(mt) = &manifest_tracker {
            known_manifest_uid = known_manifest_uid.max(mt.manifest_uid());
        }

        let mut pending_requests =
            self.send_stream_requests_from_checkpoints(vbuckets, &checkpoints, &filter)?;
        let mut active_streams: HashMap<(u16, Option<u16>), u32> =
            HashMap::with_capacity(vbuckets.len());
        let mut pending_snapshot_acks: HashMap<(u16, Option<u16>), (u32, u64)> = HashMap::new();
        let mut pending_rollback_failovers: HashMap<u32, (u16, Option<u16>, u64)> = HashMap::new();
        let mut pending_close_for_reopen: HashMap<u32, (u16, Option<u16>)> = HashMap::new();
        let mut reopening_old_opaques: HashSet<u32> = HashSet::new();
        let mut stale_pending_requests: HashSet<u32> = HashSet::new();
        let mut waiting_manifest_reopen: HashSet<u16> = HashSet::new();
        let mut failed_filter: Option<ResolvedStreamFilter> = None;
        let mut manifest_refresh_in_flight = false;
        let mut config_refresh_in_flight = false;
        let mut last_manifest_poll = Instant::now();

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
        let auto_ack_snapshots = config.dcp.auto_ack_snapshots;
        let dead_timeout = config.dcp.effective_dead_connection_timeout();
        let is_worker_mode = cmd_rx.is_some();
        let wildcard_manifest_poll_interval = if config.dcp.auto_handle_manifest_changes
            && !config.dcp.manifest_refresh_interval.is_zero()
            && config.has_dynamic_wildcard_filter()
            && self.features.contains(HelloFeature::Collections)
        {
            Some(config.dcp.manifest_refresh_interval)
        } else {
            None
        };

        let compute_socket_timeout = |waiting_reopen: bool| -> Option<Duration> {
            let mut poll: Option<Duration> = if is_worker_mode {
                Some(WORKER_POLL_INTERVAL)
            } else {
                None
            };
            if waiting_reopen {
                let retry = config
                    .dcp
                    .topology_retry_interval
                    .max(Duration::from_millis(50));
                poll = Some(poll.map_or(retry, |p| p.min(retry)));
            }
            if let Some(wc_poll) = wildcard_manifest_poll_interval {
                let capped = wc_poll.max(Duration::from_millis(25));
                poll = Some(poll.map_or(capped, |p| p.min(capped)));
            }
            match (dead_timeout, poll) {
                (Some(d), Some(p)) => Some(d.min(p)),
                (Some(d), None) => Some(d),
                (None, Some(p)) => Some(p),
                (None, None) => None,
            }
        };

        let mut current_socket_timeout = compute_socket_timeout(false);
        if current_socket_timeout.is_some() {
            self.transport.set_read_timeout(current_socket_timeout)?;
        }

        let mut unacked_bytes: u32 = 0;
        let mut last_activity = Instant::now();

        // Drain any ServerRequest ClustermapChangeNotification buffered during handshake.
        for cm_ev in self.take_pending_cluster_events() {
            if let Some(ref cfg_new) = cm_ev.config {
                let newer = cluster_config
                    .as_ref()
                    .is_none_or(|cur| cfg_new.is_newer_than(cur));
                if newer {
                    cluster_config = Some(cfg_new.clone());
                    if on_topology(TopologySignal::ClusterConfigUpdated(cfg_new.clone()))? {
                        return Ok(NodeStreamOutcome::PromoteToCluster(Box::new(
                            ClusterPromotion {
                                cluster_config: cfg_new.clone(),
                                manifest_uid: known_manifest_uid,
                                manifest: manifest_tracker,
                                filter,
                                checkpoints,
                            },
                        )));
                    }
                }
            }
            let stop = invoke_direct_listener(
                self,
                DcpEvent::ClusterMapChanged(cm_ev),
                &filter,
                cluster_config.as_ref(),
                manifest_tracker.as_ref(),
                &mut pending_requests,
                &mut active_streams,
                &mut checkpoints,
                &mut unacked_bytes,
                flow_control_enabled,
                &mut manifest_refresh_in_flight,
                &mut config_refresh_in_flight,
                listener,
            )?;
            if stop {
                return Ok(NodeStreamOutcome::Stopped);
            }
        }

        while !self.transport.shutdown_handle().is_closed() {
            // Drain any coordinator commands when running as a multi-node worker.
            if let Some(rx) = cmd_rx {
                while let Ok(cmd_msg) = rx.try_recv() {
                    self.apply_node_command(
                        cmd_msg,
                        &mut filter,
                        &mut pending_requests,
                        &mut active_streams,
                        &mut checkpoints,
                        &mut pending_close_for_reopen,
                        &mut reopening_old_opaques,
                        &mut stale_pending_requests,
                        &mut waiting_manifest_reopen,
                        &mut unacked_bytes,
                        flow_control_enabled,
                        &mut manifest_refresh_in_flight,
                        &mut config_refresh_in_flight,
                    )?;
                }
            }

            // Adjust socket read timeout if waiting_manifest_reopen status toggled.
            let desired_timeout = compute_socket_timeout(!waiting_manifest_reopen.is_empty());
            if desired_timeout != current_socket_timeout {
                self.transport.set_read_timeout(desired_timeout)?;
                current_socket_timeout = desired_timeout;
            }

            // Periodically refresh the manifest when waiting for dropped collections to reappear
            // or when watching a dynamic wildcard filter that can match newly created collections.
            let effective_manifest_poll = if !waiting_manifest_reopen.is_empty()
                && config.dcp.auto_handle_manifest_changes
                && self.features.contains(HelloFeature::Collections)
            {
                Some(
                    wildcard_manifest_poll_interval
                        .map_or(config.dcp.topology_retry_interval, |w| {
                            w.min(config.dcp.topology_retry_interval)
                        }),
                )
            } else {
                wildcard_manifest_poll_interval
            };
            if let Some(interval) = effective_manifest_poll
                && !manifest_refresh_in_flight
                && last_manifest_poll.elapsed() >= interval
            {
                self.send_get_collections_manifest_async()?;
                manifest_refresh_in_flight = true;
                last_manifest_poll = Instant::now();
            }

            let packet =
                match Packet::read_from(&mut self.transport, self.features, &mut self.read_scratch)
                {
                    Ok(p) => {
                        last_activity = Instant::now();
                        p
                    }
                    Err(_) if self.transport.shutdown_handle().is_closed() => {
                        return Ok(NodeStreamOutcome::Stopped);
                    }
                    Err(DcpError::Io(ref io_err))
                        if matches!(io_err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                    {
                        if let Some(timeout) = dead_timeout {
                            let idle = last_activity.elapsed();
                            if idle >= timeout {
                                return Err(DcpError::DeadConnection { idle });
                            }
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                };

            // 1. Handle duplex ServerRequest packets (magic 0x82), e.g. ClustermapChangeNotification.
            if packet.magic == Magic::ServerRequest {
                if packet.command == server_cmd::CLUSTERMAP_CHANGE_NOTIFICATION {
                    let cm_ev = packet.into_clustermap_change_notification()?;
                    let mut should_promote = false;
                    let mut promoted_cfg: Option<ClusterConfig> = None;

                    if let Some(ref cfg_new) = cm_ev.config {
                        if let Some(new_uid) = cfg_new.collections_manifest_uid_u64()
                            && new_uid > known_manifest_uid
                            && config.dcp.auto_handle_manifest_changes
                            && !manifest_refresh_in_flight
                            && self.features.contains(HelloFeature::Collections)
                        {
                            self.send_get_collections_manifest_async()?;
                            manifest_refresh_in_flight = true;
                            last_manifest_poll = Instant::now();
                        }
                        let is_newer = cluster_config
                            .as_ref()
                            .is_none_or(|cur| cfg_new.is_newer_than(cur));
                        if is_newer {
                            cluster_config = Some(cfg_new.clone());
                            if on_topology(TopologySignal::ClusterConfigUpdated(cfg_new.clone()))?
                                || (!is_worker_mode
                                    && config.dcp.auto_handle_topology_changes
                                    && self.cluster_requires_migration(
                                        cfg_new,
                                        config,
                                        &checkpoints,
                                    ))
                            {
                                should_promote = true;
                                promoted_cfg = Some(cfg_new.clone());
                            }
                        }
                    } else if (config.dcp.auto_handle_topology_changes
                        || config.dcp.auto_handle_manifest_changes)
                        && !config_refresh_in_flight
                    {
                        // Brief notification (no JSON payload): fetch full cluster config asynchronously.
                        self.send_get_cluster_config_async()?;
                        config_refresh_in_flight = true;
                    }

                    let stop = invoke_direct_listener(
                        self,
                        DcpEvent::ClusterMapChanged(cm_ev),
                        &filter,
                        cluster_config.as_ref(),
                        manifest_tracker.as_ref(),
                        &mut pending_requests,
                        &mut active_streams,
                        &mut checkpoints,
                        &mut unacked_bytes,
                        flow_control_enabled,
                        &mut manifest_refresh_in_flight,
                        &mut config_refresh_in_flight,
                        listener,
                    )?;
                    if stop {
                        return Ok(NodeStreamOutcome::Stopped);
                    }
                    if should_promote && let Some(cfg_new) = promoted_cfg {
                        return Ok(NodeStreamOutcome::PromoteToCluster(Box::new(
                            ClusterPromotion {
                                cluster_config: cfg_new,
                                manifest_uid: known_manifest_uid,
                                manifest: manifest_tracker,
                                filter,
                                checkpoints,
                            },
                        )));
                    }
                } else {
                    log::debug!(
                        "ignoring unsupported ServerRequest opcode 0x{:02x}",
                        packet.command
                    );
                }
                continue;
            }

            // 2. Server-initiated DCP_NOOP keep-alive.
            if packet.command == cmd::DCP_NOOP && packet.magic.is_request() {
                let ack = Packet::response(cmd::DCP_NOOP, packet.opaque, Status::Success);
                self.send_packet(&ack)?;
                self.transport.flush()?;
                continue;
            }

            // 3. Responses to client-initiated requests (stream requests, cluster config, manifest, failover log).
            if packet.magic.is_response() {
                match packet.command {
                    cmd::GET_CLUSTER_CONFIG => {
                        config_refresh_in_flight = false;
                        if packet.status.is_success() {
                            let mut pkt = packet;
                            pkt.decompress_value()?;
                            let cfg_new = ClusterConfig::from_json_slice(&pkt.value)?;
                            let rev_epoch = cfg_new.rev_epoch;
                            let rev = cfg_new.rev;
                            let bucket = cfg_new.name.clone();
                            let is_newer = cluster_config
                                .as_ref()
                                .is_none_or(|cur| cfg_new.is_newer_than(cur));
                            if let Some(new_uid) = cfg_new.collections_manifest_uid_u64()
                                && new_uid > known_manifest_uid
                                && config.dcp.auto_handle_manifest_changes
                                && !manifest_refresh_in_flight
                                && self.features.contains(HelloFeature::Collections)
                            {
                                self.send_get_collections_manifest_async()?;
                                manifest_refresh_in_flight = true;
                                last_manifest_poll = Instant::now();
                            }
                            if is_newer {
                                cluster_config = Some(cfg_new.clone());
                            }
                            let should_promote =
                                on_topology(TopologySignal::ClusterConfigUpdated(cfg_new.clone()))?
                                    || (!is_worker_mode
                                        && config.dcp.auto_handle_topology_changes
                                        && self.cluster_requires_migration(
                                            &cfg_new,
                                            config,
                                            &checkpoints,
                                        ));

                            let stop = invoke_direct_listener(
                                self,
                                DcpEvent::ClusterMapChanged(ClusterMapChangedEvent {
                                    bucket,
                                    rev_epoch,
                                    rev,
                                    config: Some(cfg_new.clone()),
                                }),
                                &filter,
                                cluster_config.as_ref(),
                                manifest_tracker.as_ref(),
                                &mut pending_requests,
                                &mut active_streams,
                                &mut checkpoints,
                                &mut unacked_bytes,
                                flow_control_enabled,
                                &mut manifest_refresh_in_flight,
                                &mut config_refresh_in_flight,
                                listener,
                            )?;
                            if stop {
                                return Ok(NodeStreamOutcome::Stopped);
                            }
                            if should_promote {
                                return Ok(NodeStreamOutcome::PromoteToCluster(Box::new(
                                    ClusterPromotion {
                                        cluster_config: cfg_new,
                                        manifest_uid: known_manifest_uid,
                                        manifest: manifest_tracker,
                                        filter,
                                        checkpoints,
                                    },
                                )));
                            }
                        } else {
                            log::warn!("async GET_CLUSTER_CONFIG returned {}", packet.status);
                        }
                    }
                    cmd::COLLECTIONS_GET_MANIFEST => {
                        manifest_refresh_in_flight = false;
                        if packet.status.is_success() {
                            let mut pkt = packet;
                            pkt.decompress_value()?;
                            let manifest: CollectionManifest = serde_json::from_slice(&pkt.value)
                                .map_err(|e| {
                                DcpError::Protocol(format!("parse collections manifest JSON: {e}"))
                            })?;
                            let new_uid = manifest.uid_u64().unwrap_or(0);
                            let advanced = if let Some(mt) = &mut manifest_tracker {
                                mt.update_manifest(manifest.clone())
                            } else {
                                let mt = ManifestTracker::from_manifest(manifest.clone());
                                let adv = new_uid > known_manifest_uid || known_manifest_uid == 0;
                                manifest_tracker = Some(mt);
                                adv
                            };
                            known_manifest_uid = known_manifest_uid.max(new_uid);

                            if advanced {
                                let _ = on_topology(TopologySignal::ManifestUpdated {
                                    manifest_uid: new_uid,
                                    manifest: manifest.clone(),
                                })?;
                                let stop = invoke_direct_listener(
                                    self,
                                    DcpEvent::ManifestChanged(ManifestChangedEvent {
                                        manifest_uid: new_uid,
                                        manifest,
                                    }),
                                    &filter,
                                    cluster_config.as_ref(),
                                    manifest_tracker.as_ref(),
                                    &mut pending_requests,
                                    &mut active_streams,
                                    &mut checkpoints,
                                    &mut unacked_bytes,
                                    flow_control_enabled,
                                    &mut manifest_refresh_in_flight,
                                    &mut config_refresh_in_flight,
                                    listener,
                                )?;
                                if stop {
                                    return Ok(NodeStreamOutcome::Stopped);
                                }
                            }

                            // Re-resolve configured scope/collection filter against the new manifest.
                            if config.dcp.auto_handle_manifest_changes
                                && let Some(mt) = &manifest_tracker
                                && let Some(new_filter) = mt.resolve_filter(config)
                            {
                                let filter_changed = new_filter != filter;
                                let differs_from_failed = failed_filter
                                    .as_ref()
                                    .is_none_or(|failed| failed != &new_filter);

                                if filter_changed {
                                    filter = new_filter;
                                    failed_filter = None;
                                    stale_pending_requests.extend(pending_requests.keys().copied());
                                    // Gracefully close active streams and reopen them once DCP_CLOSE_STREAM completes.
                                    let active_entries: Vec<((u16, Option<u16>), u32)> =
                                        active_streams.drain().collect();
                                    for ((vb, sid), old_opaque) in active_entries {
                                        reopening_old_opaques.insert(old_opaque);
                                        let close_opaque = self.send_close_stream_async(vb, sid)?;
                                        pending_close_for_reopen.insert(close_opaque, (vb, sid));
                                    }
                                }
                                // Reopen any streams that ended with FilterEmpty / UnknownCollection,
                                // avoiding re-submitting a filter that already failed against the server.
                                if !waiting_manifest_reopen.is_empty() && differs_from_failed {
                                    failed_filter = None;
                                    let to_reopen: Vec<u16> =
                                        waiting_manifest_reopen.drain().collect();
                                    for vb in to_reopen {
                                        let offset = checkpoints.get(&vb).map_or_else(
                                            StreamOffset::from_beginning,
                                            VBucketCheckpoint::resume_offset,
                                        );
                                        let opaque =
                                            self.send_single_stream_request(vb, offset, &filter)?;
                                        pending_requests.insert(opaque, (vb, offset.stream_id));
                                    }
                                }
                            }
                        } else {
                            log::warn!("async COLLECTIONS_GET_MANIFEST returned {}", packet.status);
                        }
                    }
                    cmd::DCP_GET_FAILOVER_LOG => {
                        if let Some((vb, sid, rollback_seqno)) =
                            pending_rollback_failovers.remove(&packet.opaque)
                        {
                            ensure_success(&packet)?;
                            let failover_log = packet.parse_failover_log()?;
                            let cp = checkpoints.entry(vb).or_insert_with(|| {
                                VBucketCheckpoint::new(StreamOffset::from_beginning())
                            });
                            cp.record_failover_log(&failover_log);
                            cp.offset.start_seqno = rollback_seqno;
                            cp.offset.snap_start_seqno = rollback_seqno;
                            cp.offset.snap_end_seqno = rollback_seqno;
                            cp.offset.stream_id = sid;
                            let offset = cp.resume_offset();
                            let opaque = self.send_single_stream_request(vb, offset, &filter)?;
                            pending_requests.insert(opaque, (vb, sid));
                        } else {
                            ensure_success(&packet)?;
                        }
                    }
                    cmd::DCP_STREAM_REQUEST => {
                        let (vb, stream_id) = pending_requests
                            .remove(&packet.opaque)
                            .unwrap_or((packet.vbucket, packet.frames.stream_id));
                        match packet.status {
                            Status::Success => {
                                let failover_log = packet.parse_failover_log()?;
                                let cp = checkpoints.entry(vb).or_insert_with(|| {
                                    VBucketCheckpoint::new(StreamOffset::from_beginning())
                                });
                                cp.completed = false;
                                cp.record_failover_log(&failover_log);
                                if stale_pending_requests.remove(&packet.opaque) {
                                    reopening_old_opaques.insert(packet.opaque);
                                    let close_opaque =
                                        self.send_close_stream_async(vb, stream_id)?;
                                    pending_close_for_reopen.insert(close_opaque, (vb, stream_id));
                                    continue;
                                }
                                active_streams.insert((vb, stream_id), packet.opaque);
                                let opened = StreamOpenedEvent {
                                    vbucket: vb,
                                    stream_id,
                                    failover_log,
                                };
                                let stop = invoke_direct_listener(
                                    self,
                                    DcpEvent::StreamOpened(opened),
                                    &filter,
                                    cluster_config.as_ref(),
                                    manifest_tracker.as_ref(),
                                    &mut pending_requests,
                                    &mut active_streams,
                                    &mut checkpoints,
                                    &mut unacked_bytes,
                                    flow_control_enabled,
                                    &mut manifest_refresh_in_flight,
                                    &mut config_refresh_in_flight,
                                    listener,
                                )?;
                                if stop {
                                    return Ok(NodeStreamOutcome::Stopped);
                                }
                            }
                            Status::Rollback => {
                                let rollback_seqno = if packet.value.len() >= 8 {
                                    u64::from_be_bytes(
                                        packet.value[0..8].try_into().unwrap_or([0; 8]),
                                    )
                                } else {
                                    0
                                };
                                if config.dcp.auto_rollback {
                                    let stop = invoke_direct_listener(
                                        self,
                                        DcpEvent::Rollback(RollbackEvent {
                                            vbucket: vb,
                                            stream_id,
                                            rollback_seqno,
                                        }),
                                        &filter,
                                        cluster_config.as_ref(),
                                        manifest_tracker.as_ref(),
                                        &mut pending_requests,
                                        &mut active_streams,
                                        &mut checkpoints,
                                        &mut unacked_bytes,
                                        flow_control_enabled,
                                        &mut manifest_refresh_in_flight,
                                        &mut config_refresh_in_flight,
                                        listener,
                                    )?;
                                    if stop {
                                        return Ok(NodeStreamOutcome::Stopped);
                                    }
                                    let fl_opaque = self.send_get_failover_log_async(vb)?;
                                    pending_rollback_failovers
                                        .insert(fl_opaque, (vb, stream_id, rollback_seqno));
                                } else {
                                    return Err(DcpError::Rollback {
                                        vbucket: vb,
                                        stream_id,
                                        rollback_seqno,
                                    });
                                }
                            }
                            Status::NotMyVBucket if config.dcp.auto_handle_topology_changes => {
                                let mut pkt = packet;
                                let _ = pkt.decompress_value();
                                let cp = checkpoints.get(&vb).copied().unwrap_or_else(|| {
                                    VBucketCheckpoint::new(StreamOffset::from_beginning())
                                });
                                if let Ok(cfg_new) = ClusterConfig::from_json_slice(&pkt.value)
                                    && cfg_new.num_vbuckets() > 0
                                {
                                    let rev_epoch = cfg_new.rev_epoch;
                                    let rev = cfg_new.rev;
                                    let bucket = cfg_new.name.clone();
                                    let is_newer = cluster_config
                                        .as_ref()
                                        .is_none_or(|cur| cfg_new.is_newer_than(cur));
                                    if is_newer {
                                        cluster_config = Some(cfg_new.clone());
                                    }
                                    let _ = on_topology(TopologySignal::ClusterConfigUpdated(
                                        cfg_new.clone(),
                                    ))?;
                                    let _ = on_topology(TopologySignal::VBucketNeedsReroute {
                                        vbucket: vb,
                                        checkpoint: cp,
                                    })?;
                                    let stop = invoke_direct_listener(
                                        self,
                                        DcpEvent::ClusterMapChanged(ClusterMapChangedEvent {
                                            bucket,
                                            rev_epoch,
                                            rev,
                                            config: Some(cfg_new.clone()),
                                        }),
                                        &filter,
                                        cluster_config.as_ref(),
                                        manifest_tracker.as_ref(),
                                        &mut pending_requests,
                                        &mut active_streams,
                                        &mut checkpoints,
                                        &mut unacked_bytes,
                                        flow_control_enabled,
                                        &mut manifest_refresh_in_flight,
                                        &mut config_refresh_in_flight,
                                        listener,
                                    )?;
                                    if stop {
                                        return Ok(NodeStreamOutcome::Stopped);
                                    }
                                    if !is_worker_mode {
                                        return Ok(NodeStreamOutcome::PromoteToCluster(Box::new(
                                            ClusterPromotion {
                                                cluster_config: cfg_new,
                                                manifest_uid: known_manifest_uid,
                                                manifest: manifest_tracker,
                                                filter,
                                                checkpoints,
                                            },
                                        )));
                                    }
                                } else {
                                    let _ = on_topology(TopologySignal::VBucketNeedsReroute {
                                        vbucket: vb,
                                        checkpoint: cp,
                                    })?;
                                    if !config_refresh_in_flight {
                                        self.send_get_cluster_config_async()?;
                                        config_refresh_in_flight = true;
                                    }
                                }
                            }
                            Status::UnknownCollection | Status::UnknownScope
                                if config.dcp.auto_handle_manifest_changes =>
                            {
                                failed_filter = Some(filter.clone());
                                waiting_manifest_reopen.insert(vb);
                                if !manifest_refresh_in_flight
                                    && last_manifest_poll.elapsed()
                                        >= config.dcp.topology_retry_interval
                                {
                                    self.send_get_collections_manifest_async()?;
                                    manifest_refresh_in_flight = true;
                                    last_manifest_poll = Instant::now();
                                }
                            }
                            status => {
                                let msg = decoded_error_payload(&packet);
                                return Err(DcpError::ServerStatus {
                                    command: packet.command,
                                    status,
                                    message: format!("vbucket {vb}: {msg}"),
                                });
                            }
                        }
                    }
                    cmd::DCP_CLOSE_STREAM => {
                        if !packet.status.is_success()
                            && !matches!(
                                packet.status,
                                Status::KeyNotFound | Status::DcpStreamNotFound
                            )
                        {
                            log::warn!("DCP_CLOSE_STREAM returned {}", packet.status);
                        }
                        if let Some((vb, sid)) = pending_close_for_reopen.remove(&packet.opaque) {
                            let mut offset = checkpoints.get(&vb).map_or_else(
                                StreamOffset::from_beginning,
                                VBucketCheckpoint::resume_offset,
                            );
                            offset.stream_id = sid;
                            let opaque = self.send_single_stream_request(vb, offset, &filter)?;
                            pending_requests.insert(opaque, (vb, sid));
                        }
                    }
                    cmd::DCP_BUFFER_ACK => {
                        if !packet.status.is_success() {
                            log::warn!("DCP_BUFFER_ACK returned {}", packet.status);
                        }
                    }
                    cmd::DCP_SEQNO_ACKNOWLEDGED => {
                        if !packet.status.is_success() {
                            log::warn!("DCP_SEQNO_ACKNOWLEDGED returned {}", packet.status);
                        }
                    }
                    _ => ensure_success(&packet)?,
                }
                continue;
            }

            // 4. Server-sent DCP data & lifecycle requests.
            let ack_bytes = flow_control_ack_bytes(packet.command, packet.wire_len);
            if flow_control_enabled && ack_bytes > 0 {
                unacked_bytes = unacked_bytes.saturating_add(ack_bytes as u32);
            }
            let pkt_opaque = packet.opaque;

            if let Some(event) = packet.into_dcp_event(decompress_snappy)? {
                let was_reopen_close = matches!(event, DcpEvent::StreamEnd(_))
                    && reopening_old_opaques.remove(&pkt_opaque);
                // Update per-vBucket checkpoints and snapshot-ACK tracking.
                let vb = event.vbucket();
                if let Some(cp) = checkpoints.get_mut(&vb) {
                    match &event {
                        DcpEvent::SnapshotMarker(sm) => {
                            cp.record_snapshot(sm.start_seqno, sm.end_seqno);
                        }
                        DcpEvent::StreamEnd(se)
                            if matches!(
                                se.reason,
                                StreamEndReason::Ok | StreamEndReason::Closed
                            ) && !was_reopen_close =>
                        {
                            cp.completed = true;
                        }
                        _ => {
                            if let Some(seqno) = event.seqno() {
                                cp.record_seqno(seqno);
                            }
                        }
                    }
                }

                // Trigger manifest refresh on SystemEvent / StreamEnd(FilterEmpty).
                let mut need_manifest_refresh = false;
                let mut topology_end_vb: Option<(u16, Option<u16>, StreamEndReason)> = None;

                match &event {
                    DcpEvent::SystemEvent(sy) if config.dcp.auto_handle_manifest_changes => {
                        let advanced = if let Some(mt) = &mut manifest_tracker {
                            mt.apply_system_event(sy)
                        } else if let Some(meta) = sy.metadata {
                            meta.manifest_uid > known_manifest_uid
                        } else {
                            matches!(
                                sy.event_type,
                                SystemEventType::CreateCollection
                                    | SystemEventType::DropCollection
                                    | SystemEventType::CreateScope
                                    | SystemEventType::DropScope
                                    | SystemEventType::ModifyCollection
                            )
                        };
                        if advanced {
                            need_manifest_refresh = true;
                        }
                    }
                    DcpEvent::StreamEnd(se) => match se.reason {
                        StreamEndReason::FilterEmpty if config.dcp.auto_handle_manifest_changes => {
                            failed_filter = Some(filter.clone());
                            waiting_manifest_reopen.insert(se.vbucket);
                            need_manifest_refresh = true;
                        }
                        StreamEndReason::StateChanged
                        | StreamEndReason::Disconnected
                        | StreamEndReason::TooSlow
                        | StreamEndReason::BackfillFail
                            if config.dcp.auto_handle_topology_changes =>
                        {
                            topology_end_vb = Some((se.vbucket, se.stream_id, se.reason));
                        }
                        StreamEndReason::Rollback if config.dcp.auto_rollback => {
                            topology_end_vb = Some((se.vbucket, se.stream_id, se.reason));
                        }
                        _ => {}
                    },
                    _ => {}
                }

                let snap_ack_opaque = track_stream_state(
                    &event,
                    pkt_opaque,
                    auto_ack_snapshots,
                    &mut active_streams,
                    &mut pending_snapshot_acks,
                );

                let stop = invoke_direct_listener(
                    self,
                    event,
                    &filter,
                    cluster_config.as_ref(),
                    manifest_tracker.as_ref(),
                    &mut pending_requests,
                    &mut active_streams,
                    &mut checkpoints,
                    &mut unacked_bytes,
                    flow_control_enabled,
                    &mut manifest_refresh_in_flight,
                    &mut config_refresh_in_flight,
                    listener,
                )?;

                if let Some(marker_opaque) = snap_ack_opaque {
                    let resp =
                        Packet::response(cmd::DCP_SNAPSHOT_MARKER, marker_opaque, Status::Success);
                    self.send_packet(&resp)?;
                    self.transport.flush()?;
                }

                if stop {
                    return Ok(NodeStreamOutcome::Stopped);
                }

                if need_manifest_refresh
                    && !manifest_refresh_in_flight
                    && self.features.contains(HelloFeature::Collections)
                {
                    self.send_get_collections_manifest_async()?;
                    manifest_refresh_in_flight = true;
                    last_manifest_poll = Instant::now();
                }

                if let Some((ended_vb, _ended_sid, reason)) = topology_end_vb {
                    let cp = checkpoints
                        .get(&ended_vb)
                        .copied()
                        .unwrap_or_else(|| VBucketCheckpoint::new(StreamOffset::from_beginning()));
                    if is_worker_mode {
                        let _ = on_topology(TopologySignal::VBucketNeedsReroute {
                            vbucket: ended_vb,
                            checkpoint: cp,
                        })?;
                    } else if matches!(
                        reason,
                        StreamEndReason::StateChanged | StreamEndReason::Disconnected
                    ) {
                        // Refresh cluster config to see whether the vBucket moved to another node.
                        if !config_refresh_in_flight {
                            self.send_get_cluster_config_async()?;
                            config_refresh_in_flight = true;
                        }
                    } else {
                        // Transient local end (TooSlow / BackfillFail / auto-rollback): reopen locally.
                        let offset = cp.resume_offset();
                        let opaque = self.send_single_stream_request(ended_vb, offset, &filter)?;
                        pending_requests.insert(opaque, (ended_vb, offset.stream_id));
                    }
                }
            }

            if flow_control_enabled && unacked_bytes >= ack_threshold {
                self.send_buffer_ack(unacked_bytes)?;
                unacked_bytes = 0;
            }
        }

        Ok(NodeStreamOutcome::Stopped)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_node_command(
        &mut self,
        cmd_msg: NodeCommand,
        filter: &mut ResolvedStreamFilter,
        pending_requests: &mut HashMap<u32, (u16, Option<u16>)>,
        active_streams: &mut HashMap<(u16, Option<u16>), u32>,
        checkpoints: &mut HashMap<u16, VBucketCheckpoint>,
        pending_close_for_reopen: &mut HashMap<u32, (u16, Option<u16>)>,
        reopening_old_opaques: &mut HashSet<u32>,
        stale_pending_requests: &mut HashSet<u32>,
        waiting_manifest_reopen: &mut HashSet<u16>,
        unacked_bytes: &mut u32,
        flow_control_enabled: bool,
        manifest_refresh_in_flight: &mut bool,
        config_refresh_in_flight: &mut bool,
    ) -> Result<()> {
        match cmd_msg {
            NodeCommand::OpenStream { vbucket, offset } => {
                let opaque = self.send_single_stream_request(vbucket, offset, filter)?;
                pending_requests.insert(opaque, (vbucket, offset.stream_id));
                checkpoints.insert(vbucket, VBucketCheckpoint::new(offset));
                waiting_manifest_reopen.remove(&vbucket);
            }
            NodeCommand::CloseStream { vbucket, stream_id } => {
                let _ = self.send_close_stream_async(vbucket, stream_id)?;
                active_streams.remove(&(vbucket, stream_id));
                waiting_manifest_reopen.remove(&vbucket);
            }
            NodeCommand::SeqnoAck {
                vbucket,
                prepared_seqno,
            } => {
                if let Some(&opaque) = active_streams.get(&(vbucket, None)) {
                    self.send_seqno_acknowledged(vbucket, opaque, prepared_seqno)?;
                }
            }
            NodeCommand::AckSnapshot { opaque } => {
                let resp = Packet::response(cmd::DCP_SNAPSHOT_MARKER, opaque, Status::Success);
                self.send_packet(&resp)?;
                self.transport.flush()?;
            }
            NodeCommand::FlushBufferAck => {
                if flow_control_enabled && *unacked_bytes > 0 {
                    let bytes = *unacked_bytes;
                    self.send_buffer_ack(bytes)?;
                    *unacked_bytes = 0;
                }
            }
            NodeCommand::RequestClusterConfig => {
                if !*config_refresh_in_flight {
                    self.send_get_cluster_config_async()?;
                    *config_refresh_in_flight = true;
                }
            }
            NodeCommand::RequestCollectionsManifest => {
                if !*manifest_refresh_in_flight {
                    self.send_get_collections_manifest_async()?;
                    *manifest_refresh_in_flight = true;
                }
            }
            NodeCommand::UpdateFilter(new_filter) => {
                if *filter != new_filter {
                    *filter = new_filter;
                    stale_pending_requests.extend(pending_requests.keys().copied());
                    let active_entries: Vec<((u16, Option<u16>), u32)> =
                        active_streams.drain().collect();
                    for ((vb, sid), old_opaque) in active_entries {
                        reopening_old_opaques.insert(old_opaque);
                        let close_opaque = self.send_close_stream_async(vb, sid)?;
                        pending_close_for_reopen.insert(close_opaque, (vb, sid));
                    }
                    let waiting: Vec<u16> = waiting_manifest_reopen.drain().collect();
                    for vb in waiting {
                        let offset = checkpoints.get(&vb).map_or_else(
                            StreamOffset::from_beginning,
                            VBucketCheckpoint::resume_offset,
                        );
                        let opaque = self.send_single_stream_request(vb, offset, filter)?;
                        pending_requests.insert(opaque, (vb, offset.stream_id));
                    }
                }
            }
        }
        Ok(())
    }

    fn cluster_requires_migration(
        &self,
        cfg: &ClusterConfig,
        config: &Config,
        checkpoints: &HashMap<u16, VBucketCheckpoint>,
    ) -> bool {
        let use_tls = is_tls_enabled(config);
        let current_host = self.connected_host();
        for (&vb, cp) in checkpoints {
            if cp.completed {
                continue;
            }
            match cfg.active_node_for_vbucket(vb, use_tls, current_host) {
                Some(owner) if owner != current_host => return true,
                None => return true,
                _ => {}
            }
        }
        false
    }

    fn send_single_stream_request(
        &mut self,
        vbucket: u16,
        offset: StreamOffset,
        filter: &ResolvedStreamFilter,
    ) -> Result<u32> {
        let (opaque, pkt) = self.build_stream_request_packet(vbucket, offset, filter)?;
        self.send_packet(&pkt)?;
        self.transport.flush()?;
        Ok(opaque)
    }

    fn build_stream_request_packet(
        &self,
        vbucket: u16,
        offset: StreamOffset,
        filter: &ResolvedStreamFilter,
    ) -> Result<(u32, Packet)> {
        let mut req_extras = [0u8; 48];
        req_extras[0..4].copy_from_slice(&offset.flags.bits().to_be_bytes());
        req_extras[4..8].fill(0);
        req_extras[8..16].copy_from_slice(&offset.start_seqno.to_be_bytes());
        req_extras[16..24].copy_from_slice(&offset.end_seqno.to_be_bytes());
        req_extras[24..32].copy_from_slice(&offset.vb_uuid.to_be_bytes());
        req_extras[32..40].copy_from_slice(&offset.snap_start_seqno.to_be_bytes());
        req_extras[40..48].copy_from_slice(&offset.snap_end_seqno.to_be_bytes());

        let opaque = self.alloc_opaque();
        let mut pkt = Packet::request(cmd::DCP_STREAM_REQUEST, opaque);
        pkt.vbucket = vbucket;
        pkt.extras = req_extras.to_vec();
        let val = build_stream_request_value(filter, &offset)?;
        if !val.is_empty() {
            pkt.value = val;
        }
        Ok((opaque, pkt))
    }

    fn send_stream_requests_from_checkpoints(
        &mut self,
        vbuckets: &[u16],
        checkpoints: &HashMap<u16, VBucketCheckpoint>,
        filter: &ResolvedStreamFilter,
    ) -> Result<HashMap<u32, (u16, Option<u16>)>> {
        let mut pending = HashMap::with_capacity(vbuckets.len());
        let mut batch_buf = Vec::with_capacity(vbuckets.len() * 128);

        for &vb in vbuckets {
            let offset = checkpoints.get(&vb).map_or_else(
                StreamOffset::from_beginning,
                VBucketCheckpoint::resume_offset,
            );

            let (opaque, pkt) = self.build_stream_request_packet(vb, offset, filter)?;
            pkt.encode_into(&mut self.write_scratch, self.features)?;
            batch_buf.extend_from_slice(&self.write_scratch);
            pending.insert(opaque, (vb, offset.stream_id));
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

#[allow(clippy::too_many_arguments)]
fn invoke_direct_listener<F>(
    conn: &mut Connection,
    event: DcpEvent,
    filter: &ResolvedStreamFilter,
    cluster_config: Option<&ClusterConfig>,
    manifest: Option<&ManifestTracker>,
    pending_requests: &mut HashMap<u32, (u16, Option<u16>)>,
    active_streams: &mut HashMap<(u16, Option<u16>), u32>,
    checkpoints: &mut HashMap<u16, VBucketCheckpoint>,
    unacked_bytes: &mut u32,
    flow_control_enabled: bool,
    manifest_refresh_in_flight: &mut bool,
    config_refresh_in_flight: &mut bool,
    listener: &mut F,
) -> Result<bool>
where
    F: FnMut(DcpEvent, &mut StreamContext<'_>) -> Result<()>,
{
    let mut ctx = StreamContext {
        backend: StreamContextBackend::Direct {
            conn,
            filter,
            cluster_config,
            manifest,
            pending_requests,
            active_streams,
            checkpoints,
            unacked_bytes,
            flow_control_enabled,
            manifest_refresh_in_flight,
            config_refresh_in_flight,
        },
        stop_requested: false,
    };
    listener(event, &mut ctx)?;
    Ok(ctx.stop_requested)
}

pub(crate) fn is_tls_enabled(config: &Config) -> bool {
    #[cfg(feature = "tls")]
    {
        config.tls.as_ref().is_some_and(|t| t.enabled)
    }
    #[cfg(not(feature = "tls"))]
    {
        let _ = config;
        false
    }
}

/// Builds the JSON value payload for `DCP_STREAM_REQUEST` (`stream-request-value.md`).
pub fn build_stream_request_value(
    filter: &ResolvedStreamFilter,
    offset: &StreamOffset,
) -> Result<Vec<u8>> {
    let mut obj = serde_json::Map::new();

    if let Some(uid) = offset.manifest_uid {
        obj.insert(
            "uid".to_owned(),
            serde_json::Value::String(format!("{uid:x}")),
        );
    }
    if let Some(sid) = offset.stream_id {
        obj.insert("sid".to_owned(), serde_json::Value::from(sid));
    }
    match filter {
        ResolvedStreamFilter::All => {}
        ResolvedStreamFilter::Scope(hex_sid) => {
            obj.insert(
                "scope".to_owned(),
                serde_json::Value::String(hex_sid.clone()),
            );
        }
        ResolvedStreamFilter::Collections(hex_cids) => {
            let arr = hex_cids
                .iter()
                .map(|id| serde_json::Value::String(id.clone()))
                .collect();
            obj.insert("collections".to_owned(), serde_json::Value::Array(arr));
        }
    }
    if let Some(purge) = offset.purge_seqno {
        obj.insert(
            "purge_seqno".to_owned(),
            serde_json::Value::String(purge.to_string()),
        );
    }
    if let Some(cts) = offset.cache_transfer {
        let mut cts_obj = serde_json::Map::new();
        if let Some(free_mem) = cts.free_memory {
            cts_obj.insert("free_memory".to_owned(), serde_json::Value::from(free_mem));
        }
        if let Some(all_keys) = cts.all_keys {
            cts_obj.insert("all_keys".to_owned(), serde_json::Value::Bool(all_keys));
        }
        obj.insert("cts".to_owned(), serde_json::Value::Object(cts_obj));
    }

    if obj.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::to_vec(&serde_json::Value::Object(obj))
        .map_err(|e| DcpError::Protocol(format!("serialize DCP_STREAM_REQUEST JSON: {e}")))
}

fn track_stream_state(
    event: &DcpEvent,
    pkt_opaque: u32,
    auto_ack_snapshots: bool,
    active_streams: &mut HashMap<(u16, Option<u16>), u32>,
    pending_snapshot_acks: &mut HashMap<(u16, Option<u16>), (u32, u64)>,
) -> Option<u32> {
    let key = (event.vbucket(), event.stream_id());
    match event {
        DcpEvent::SnapshotMarker(sm) if auto_ack_snapshots && sm.flags.requires_ack() => {
            if sm.start_seqno == sm.end_seqno {
                return Some(pkt_opaque);
            }
            pending_snapshot_acks.insert(key, (pkt_opaque, sm.end_seqno));
            None
        }
        DcpEvent::StreamEnd(_) => {
            if active_streams.get(&key) == Some(&pkt_opaque) {
                active_streams.remove(&key);
                pending_snapshot_acks.remove(&key);
            }
            None
        }
        _ => {
            if auto_ack_snapshots
                && let Some(seqno) = event.seqno()
                && let Some(&(marker_opaque, end_seqno)) = pending_snapshot_acks.get(&key)
                && seqno >= end_seqno
            {
                pending_snapshot_acks.remove(&key);
                return Some(marker_opaque);
            }
            None
        }
    }
}

fn ensure_success(packet: &Packet) -> Result<()> {
    if packet.status.is_success() {
        Ok(())
    } else {
        Err(DcpError::ServerStatus {
            command: packet.command,
            status: packet.status,
            message: decoded_error_payload(packet),
        })
    }
}

fn decoded_error_payload(packet: &Packet) -> String {
    if packet.datatype.is_snappy() && !packet.value.is_empty() {
        let mut cloned = packet.clone();
        if cloned.decompress_value().is_ok() {
            return String::from_utf8_lossy(&cloned.value).into_owned();
        }
    }
    String::from_utf8_lossy(&packet.value).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CacheTransferOptions;

    #[test]
    fn serializes_stream_request_json_variants() {
        assert_eq!(
            build_stream_request_value(&ResolvedStreamFilter::All, &StreamOffset::from_beginning())
                .unwrap(),
            Vec::<u8>::new()
        );

        let c_val = build_stream_request_value(
            &ResolvedStreamFilter::Collections(vec!["1a".to_owned(), "2b".to_owned()]),
            &StreamOffset::from_beginning(),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(c_val).unwrap(),
            r#"{"collections":["1a","2b"]}"#
        );

        let full_offset = StreamOffset::from_beginning()
            .with_manifest_uid(0x2a)
            .with_stream_id(7)
            .with_purge_seqno(9001)
            .with_cache_transfer(CacheTransferOptions {
                free_memory: Some(1_048_576),
                all_keys: Some(true),
            });
        let full_json: serde_json::Value = serde_json::from_slice(
            &build_stream_request_value(&ResolvedStreamFilter::Scope("8".to_owned()), &full_offset)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(full_json["uid"], "2a");
        assert_eq!(full_json["sid"], 7);
        assert_eq!(full_json["scope"], "8");
        assert_eq!(full_json["purge_seqno"], "9001");
        assert_eq!(full_json["cts"]["free_memory"], 1_048_576);
        assert_eq!(full_json["cts"]["all_keys"], true);
    }
}
