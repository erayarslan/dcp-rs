use crate::error::{DcpError, Result};
use crate::protocol::opcodes::StreamFlags;
use std::collections::HashMap;
use std::fmt;
#[cfg(feature = "tls")]
use std::path::PathBuf;
use std::time::Duration;

/// Default DCP flow-control connection buffer size (20 MiB).
pub const DEFAULT_CONNECTION_BUFFER_SIZE: u32 = 20 * 1024 * 1024;
/// Default fraction of `connection_buffer_size` consumed before sending `DCP_BUFFER_ACK`.
pub const DEFAULT_BUFFER_ACK_THRESHOLD: f32 = 0.2;
/// Default DCP server NOOP heartbeat interval.
pub const DEFAULT_NOOP_INTERVAL: Duration = Duration::from_secs(20);
/// Default TCP connect timeout per seed host.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default buffered TCP reader capacity (64 KiB).
pub const DEFAULT_READ_BUFFER_SIZE: usize = 64 * 1024;
/// Default backoff interval when retrying topology changes / unassigned vBuckets.
pub const DEFAULT_TOPOLOGY_RETRY_INTERVAL: Duration = Duration::from_millis(500);
/// Default periodic `COLLECTIONS_GET_MANIFEST` refresh interval for wildcard scope/collection filters.
pub const DEFAULT_MANIFEST_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Maximum allowed length of a DCP connection name (`DCP_OPEN_CONNECTION`).
pub const MAX_CONNECTION_NAME_LEN: usize = 200;

/// SASL authentication mechanism preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMechanism {
    /// Automatically choose the strongest mechanism advertised by the server
    /// (`SCRAM-SHA512` > `SCRAM-SHA256` > `SCRAM-SHA1` > `PLAIN`).
    #[default]
    Auto,
    ScramSha512,
    ScramSha256,
    ScramSha1,
    Plain,
}

/// Role passed in `DCP_OPEN_CONNECTION` (`0x50`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DcpConnectionRole {
    /// Standard DCP Producer endpoint (streams mutations from Couchbase Server to this client).
    #[default]
    Producer,
    /// DCP Consumer endpoint (receives `DCP_ADD_STREAM` / pushes mutations into Couchbase Server).
    Consumer {
        /// Optional JSON `{"consumer_name": "..."}` value sent in `DCP_OPEN_CONNECTION`.
        consumer_name: Option<String>,
    },
}

/// Producer backfill scheduling order (`DCP_CONTROL` `backfill_order`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackfillOrder {
    RoundRobin,
    Sequential,
}

impl BackfillOrder {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::Sequential => "sequential",
        }
    }
}

/// Out-of-Sequence-Order backfill snapshots mode (`DCP_CONTROL` `enable_out_of_order_snapshots`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutOfOrderSnapshots {
    #[default]
    Disabled,
    /// `"true"` — enables `DCP_OSO_SNAPSHOT` (`0x65`) for collection-filtered backfills.
    Enabled,
    /// `"true_with_seqno_advanced"` — also emits `DCP_SEQNO_ADVANCED` at end of OSO backfill.
    EnabledWithSeqnoAdvanced,
}

impl OutOfOrderSnapshots {
    pub const fn as_control_value(self) -> Option<&'static str> {
        match self {
            Self::Disabled => None,
            Self::Enabled => Some("true"),
            Self::EnabledWithSeqnoAdvanced => Some("true_with_seqno_advanced"),
        }
    }
}

/// Requested maximum Snapshot Marker protocol version (`DCP_CONTROL` `max_marker_version`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SnapshotMarkerVersion {
    /// Server default (V1, or V2.0 when `SyncReplication` is enabled).
    #[default]
    Default,
    /// Opt in to Snapshot Marker V2.2 (`purge_seqno` and `high_prepared_seqno`; requires Collections).
    V2_2,
}

/// Optional `cts` object inside `DCP_STREAM_REQUEST` JSON value for `CacheTransfer` streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheTransferOptions {
    /// Soft memory budget in bytes the consumer is willing to absorb for transferred values.
    pub free_memory: Option<u64>,
    /// When `true`, transfer all eligible keys (downgrading to key+metadata only under memory pressure).
    pub all_keys: Option<bool>,
}

/// Per-vBucket flags, sequence range, failover state, and JSON options for `DCP_STREAM_REQUEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOffset {
    pub flags: StreamFlags,
    pub start_seqno: u64,
    pub end_seqno: u64,
    pub vb_uuid: u64,
    pub snap_start_seqno: u64,
    pub snap_end_seqno: u64,
    /// Optional non-zero Stream ID (`1..=65535`) when `enable_stream_id` is enabled.
    pub stream_id: Option<u16>,
    /// Optional manifest UID (`"uid"` hex field in stream request JSON).
    pub manifest_uid: Option<u64>,
    /// Optional client-known purge seqno (`"purge_seqno"` decimal string in stream request JSON).
    pub purge_seqno: Option<u64>,
    /// Optional `CacheTransfer` parameters (`"cts"` JSON object; pair with [`StreamFlags::CACHE_TRANSFER`]).
    pub cache_transfer: Option<CacheTransferOptions>,
}

impl Default for StreamOffset {
    fn default() -> Self {
        Self::from_beginning()
    }
}

impl StreamOffset {
    pub(crate) fn validate(&self, vb: u16, enable_stream_id: bool) -> Result<()> {
        if self.stream_id == Some(0) || self.stream_id.is_some() != enable_stream_id {
            return Err(DcpError::Config(format!(
                "stream_offset for vbucket {vb} requires a nonzero stream_id exactly when enable_stream_id is true"
            )));
        }
        if self.start_seqno > self.end_seqno {
            return Err(DcpError::Config(format!(
                "start_seqno exceeds end_seqno for vbucket {vb}"
            )));
        }
        Ok(())
    }

    /// Stream from sequence 0 indefinitely (`end_seqno = u64::MAX`).
    pub const fn from_beginning() -> Self {
        Self {
            flags: StreamFlags::NONE,
            start_seqno: 0,
            end_seqno: u64::MAX,
            vb_uuid: 0,
            snap_start_seqno: 0,
            snap_end_seqno: 0,
            stream_id: None,
            manifest_uid: None,
            purge_seqno: None,
            cache_transfer: None,
        }
    }

    /// Stream from sequence 0 up to `end_seqno` (inclusive), then receive `StreamEnd`.
    pub const fn up_to(end_seqno: u64) -> Self {
        Self {
            end_seqno,
            ..Self::from_beginning()
        }
    }

    /// Stream from sequence 0 up to the server's current high seqno (`StreamFlags::TO_LATEST`), then end.
    pub const fn to_latest() -> Self {
        Self {
            flags: StreamFlags::TO_LATEST,
            ..Self::from_beginning()
        }
    }

    /// Stream only mutations written after the server's current high seqno (`StreamFlags::FROM_LATEST`).
    pub const fn from_latest() -> Self {
        Self {
            flags: StreamFlags::FROM_LATEST,
            ..Self::from_beginning()
        }
    }

    /// Stream only items currently persisted on disk (`StreamFlags::DISK_ONLY`).
    pub const fn disk_only() -> Self {
        Self {
            flags: StreamFlags::DISK_ONLY,
            ..Self::from_beginning()
        }
    }

    pub const fn with_flags(mut self, flags: StreamFlags) -> Self {
        self.flags = flags;
        self
    }

    pub const fn with_stream_id(mut self, stream_id: u16) -> Self {
        self.stream_id = Some(stream_id);
        self
    }

    pub const fn with_manifest_uid(mut self, manifest_uid: u64) -> Self {
        self.manifest_uid = Some(manifest_uid);
        self
    }

    pub const fn with_purge_seqno(mut self, purge_seqno: u64) -> Self {
        self.purge_seqno = Some(purge_seqno);
        self
    }

    pub const fn with_cache_transfer(mut self, options: CacheTransferOptions) -> Self {
        self.flags = self.flags.with_cache_transfer();
        self.cache_transfer = Some(options);
        self
    }
}

/// Optional TLS / mTLS settings (enabled with the `tls` crate feature).
#[cfg(feature = "tls")]
#[derive(Clone, Default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub ca_cert_path: Option<PathBuf>,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
    pub server_name: Option<String>,
    pub danger_accept_invalid_certs: bool,
}

#[cfg(feature = "tls")]
impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("enabled", &self.enabled)
            .field("ca_cert_path", &self.ca_cert_path)
            .field(
                "ca_cert_pem",
                &self.ca_cert_pem.as_ref().map(|_| "<redacted>"),
            )
            .field("client_cert_path", &self.client_cert_path)
            .field("client_key_path", &self.client_key_path)
            .field("server_name", &self.server_name)
            .field(
                "danger_accept_invalid_certs",
                &self.danger_accept_invalid_certs,
            )
            .finish()
    }
}

/// Consumer group identification for DCP connection naming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupConfig {
    pub name: String,
}

impl Default for GroupConfig {
    fn default() -> Self {
        Self {
            name: "dcp-rs".to_owned(),
        }
    }
}

/// Couchbase DCP connection backfill priority (`DCP_CONTROL` `set_priority`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DcpPriority {
    Low,
    Medium,
    #[default]
    High,
}

impl DcpPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Complete Couchbase DCP protocol open-flags and `DCP_CONTROL` configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq)]
pub struct DcpConfig {
    pub group: GroupConfig,
    /// Producer (default) or Consumer connection role.
    pub role: DcpConnectionRole,
    /// DCP producer backfill priority (`low`, `medium`, or `high`).
    pub priority: DcpPriority,
    /// Flow-control connection buffer size in bytes (`0` disables flow control).
    pub connection_buffer_size: u32,
    /// Fraction of `connection_buffer_size` consumed before sending `DCP_BUFFER_ACK` (`(0.0, 1.0]`).
    pub buffer_ack_threshold: f32,
    /// Server NOOP heartbeat interval (`Duration::ZERO` disables NOOP).
    pub noop_interval: Duration,
    /// Client dead-connection idle timeout.
    ///
    /// - `None` (default): automatically uses `2 * noop_interval` when NOOP is enabled, or disabled when NOOP is off.
    /// - `Some(Duration::ZERO)`: disables client-side idle read timeout.
    /// - `Some(d)`: disconnects with [`DcpError::DeadConnection`] if no packets arrive for `d`.
    pub dead_connection_timeout: Option<Duration>,
    /// Request dedicated `DCP_EXPIRATION` opcodes (`0x59`) instead of `DCP_DELETION`.
    /// Automatically enables `INCLUDE_DELETE_TIMES` in `DCP_OPEN_CONNECTION` as required by Couchbase Server.
    pub enable_expiry_opcode: bool,
    /// Request extended attributes (XATTRs) in DCP payloads (`DCP_OPEN_INCLUDE_XATTRS`).
    pub include_xattrs: bool,
    /// Request delete timestamps on deletion/expiration events (`DCP_OPEN_INCLUDE_DELETE_TIMES`).
    pub include_delete_times: bool,
    /// Request user XATTRs in deletion payloads (`DCP_OPEN_INCLUDE_DELETED_USER_XATTRS`).
    pub include_deleted_user_xattrs: bool,
    /// Stream keys and metadata without document bodies (`DCP_OPEN_NO_VALUE`).
    pub no_value: bool,
    /// Stream keys and metadata without bodies while preserving underlying document datatype
    /// (`DCP_OPEN_NO_VALUE_WITH_UNDERLYING_DATATYPE`, mutually exclusive with `no_value`).
    pub no_value_with_underlying_datatype: bool,
    /// Skip sending deletions during the initial disk backfill (`DCP_OPEN_SKIP_DELETES_IN_INITIAL_BACKFILL`).
    pub skip_deletes_in_initial_backfill: bool,
    /// Negotiate Snappy compression when the `snappy` feature is enabled.
    pub snappy: bool,
    /// Request server-side Snappy compression even for uncompressed items (`DCP_CONTROL` `force_value_compression`).
    pub force_value_compression: bool,
    /// Allow Couchbase Server to drop this connection's checkpoint cursor under memory pressure
    /// (`DCP_CONTROL` `supports_cursor_dropping`; recommended enabled by default).
    pub supports_cursor_dropping: bool,
    /// Advertise `HiFi` MFU eviction support (`DCP_CONTROL` `supports_hifi_MFU`).
    pub supports_hifi_mfu: bool,
    /// Enable multiple concurrent streams per vBucket via `DcpStreamId` framing extras
    /// (`DCP_CONTROL` `enable_stream_id`; mutually exclusive with `enable_sync_writes`).
    pub enable_stream_id: bool,
    /// Enable Synchronous Replication (`DCP_PREPARE`, `DCP_COMMIT`, `DCP_ABORT`, `DCP_SEQNO_ACKNOWLEDGED`)
    /// (`DCP_CONTROL` `enable_sync_writes`; mutually exclusive with `enable_stream_id`).
    pub enable_sync_writes: bool,
    /// Consumer name advertised via `DCP_CONTROL` `consumer_name` (required for `DCP_SEQNO_ACKNOWLEDGED`).
    pub consumer_name: Option<String>,
    /// Out-of-Sequence-Order snapshots for collection-filtered backfills (`enable_out_of_order_snapshots`).
    pub out_of_order_snapshots: OutOfOrderSnapshots,
    /// Producer backfill scheduling order (`backfill_order`).
    pub backfill_order: Option<BackfillOrder>,
    /// Enable V7 DCP status codes (`DcpStreamNotFound = 0x0a`, `OpaqueNoMatch = 0x0b`).
    pub v7_dcp_status_codes: bool,
    /// Opt into FlatBuffers-encoded V2 `DCP_SYSTEM_EVENT` payloads and `ModifyCollection` events.
    pub flatbuffers_system_events: bool,
    /// Enable change streams / history snapshots on Magma buckets with history retention (`change_streams`).
    pub change_streams: bool,
    /// Requested Snapshot Marker maximum version (`max_marker_version`).
    pub max_marker_version: SnapshotMarkerVersion,
    /// Probe/enable `CacheTransfer` support via `DCP_CONTROL` `cache_transfer`.
    pub enable_cache_transfer: bool,
    /// Default [`StreamFlags`] applied to vBuckets without an explicit [`StreamOffset`].
    pub default_stream_flags: StreamFlags,
    /// Automatically reply to `DCP_SNAPSHOT_MARKER` requests that carry `SnapshotFlags::ACK`
    /// once the snapshot's `end_seqno` is reached.
    pub auto_ack_snapshots: bool,
    /// Negotiate server-pushed `ClustermapChangeNotification` (`0x0d`) and
    /// `DedupeNotMyVbucketClustermap` (`0x1e`) in HELLO.
    pub enable_clustermap_change_notification: bool,
    /// Automatically route vBuckets across all KV nodes in the cluster map and recover from
    /// topology changes (rebalance, failover, `NotMyVBucket`, `StateChanged`, node disconnect)
    /// by migrating streams from their last tracked checkpoint.
    pub auto_handle_topology_changes: bool,
    /// Automatically refresh the bucket's collections manifest (`0xba`) on `DCP_SYSTEM_EVENT`,
    /// `ClusterConfig::collections_manifest_uid` updates, `StreamEndReason::FilterEmpty`, or
    /// `UnknownCollection`/`UnknownScope`, emitting [`DcpEvent::ManifestChanged`](crate::DcpEvent::ManifestChanged)
    /// and reopening streams when watched scope/collection IDs change.
    pub auto_handle_manifest_changes: bool,
    /// Automatically handle `Status::Rollback` by fetching the failover log, emitting
    /// [`DcpEvent::Rollback`](crate::DcpEvent::Rollback), and resuming from `rollback_seqno`.
    /// Disabled (`false`) by default so callers that maintain external checkpoints receive
    /// [`DcpError::Rollback`] explicitly.
    pub auto_rollback: bool,
    /// Backoff interval between retries when reconnecting nodes or waiting for unassigned vBuckets.
    pub topology_retry_interval: Duration,
    /// Periodic `COLLECTIONS_GET_MANIFEST` (`0xba`) refresh interval used to discover newly created
    /// scopes or collections matching a wildcard filter (Couchbase Server does not push
    /// `DCP_SYSTEM_EVENT` or `ClustermapChangeNotification` for collections outside the active
    /// stream filter).
    ///
    /// Ignored for exact filters, match-all filters (`"*"`/`"*"`), and single-exact-scope filters
    /// (`scope("s").collections(["*"])`) which Couchbase handles natively. Set to `Duration::ZERO`
    /// to disable periodic polling.
    pub manifest_refresh_interval: Duration,
}

impl Default for DcpConfig {
    fn default() -> Self {
        Self {
            group: GroupConfig::default(),
            role: DcpConnectionRole::Producer,
            priority: DcpPriority::High,
            connection_buffer_size: DEFAULT_CONNECTION_BUFFER_SIZE,
            buffer_ack_threshold: DEFAULT_BUFFER_ACK_THRESHOLD,
            noop_interval: DEFAULT_NOOP_INTERVAL,
            dead_connection_timeout: None,
            enable_expiry_opcode: true,
            include_xattrs: false,
            include_delete_times: false,
            include_deleted_user_xattrs: false,
            no_value: false,
            no_value_with_underlying_datatype: false,
            skip_deletes_in_initial_backfill: false,
            snappy: cfg!(feature = "snappy"),
            force_value_compression: false,
            supports_cursor_dropping: true,
            supports_hifi_mfu: false,
            enable_stream_id: false,
            enable_sync_writes: false,
            consumer_name: None,
            out_of_order_snapshots: OutOfOrderSnapshots::Disabled,
            backfill_order: None,
            v7_dcp_status_codes: true,
            flatbuffers_system_events: false,
            change_streams: false,
            max_marker_version: SnapshotMarkerVersion::Default,
            enable_cache_transfer: false,
            default_stream_flags: StreamFlags::NONE,
            auto_ack_snapshots: true,
            enable_clustermap_change_notification: true,
            auto_handle_topology_changes: true,
            auto_handle_manifest_changes: true,
            auto_rollback: false,
            topology_retry_interval: DEFAULT_TOPOLOGY_RETRY_INTERVAL,
            manifest_refresh_interval: DEFAULT_MANIFEST_REFRESH_INTERVAL,
        }
    }
}

impl DcpConfig {
    /// Computes the effective client dead-connection idle timeout (`None` if disabled).
    pub fn effective_dead_connection_timeout(&self) -> Option<Duration> {
        match self.dead_connection_timeout {
            Some(d) if d.is_zero() => None,
            Some(d) => Some(d),
            None if !self.noop_interval.is_zero() => {
                // The server control is expressed in whole seconds with a minimum of one.
                Duration::from_secs(self.noop_interval.as_secs().max(1)).checked_mul(2)
            }
            None => None,
        }
    }
}

/// Client configuration for connecting to Couchbase Server over DCP.
#[derive(Clone)]
pub struct Config {
    pub hosts: Vec<String>,
    pub username: String,
    pub password: String,
    pub bucket: String,
    pub scope_name: String,
    pub collection_names: Vec<String>,
    /// When `true`, filters the DCP stream to the entire `scope_name` (`{"scope": "<hex>"}`)
    /// instead of individual collections (requires `collection_names` to be empty).
    pub scope_only: bool,
    pub dcp: DcpConfig,
    pub auth_mechanism: AuthMechanism,
    /// Timeout for each TCP connect, handshake or command read, and socket write.
    /// Streaming reads use the DCP idle timeout and polling intervals.
    pub connect_timeout: Duration,
    pub read_buffer_size: usize,
    /// Specific vBuckets to stream. When `None`, discovers and streams all vBuckets for the bucket.
    pub vbuckets: Option<Vec<u16>>,
    /// Optional per-vBucket starting/ending stream offsets and flags.
    pub stream_offsets: HashMap<u16, StreamOffset>,
    #[cfg(feature = "tls")]
    pub tls: Option<TlsConfig>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("Config");
        s.field("hosts", &self.hosts)
            .field("username", &self.username)
            .field("password", &"***")
            .field("bucket", &self.bucket)
            .field("scope_name", &self.scope_name)
            .field("collection_names", &self.collection_names)
            .field("scope_only", &self.scope_only)
            .field("dcp", &self.dcp)
            .field("auth_mechanism", &self.auth_mechanism)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_buffer_size", &self.read_buffer_size)
            .field("vbuckets", &self.vbuckets)
            .field("stream_offsets_len", &self.stream_offsets.len());
        #[cfg(feature = "tls")]
        s.field("tls", &self.tls);
        s.finish()
    }
}

impl Config {
    pub(crate) fn tls_enabled(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            self.tls.as_ref().is_some_and(|t| t.enabled)
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = self;
            false
        }
    }

    /// Creates a fluent [`ConfigBuilder`] with sensible defaults.
    pub fn builder(
        hosts: impl IntoIterator<Item = impl Into<String>>,
        username: impl Into<String>,
        password: impl Into<String>,
        bucket: impl Into<String>,
    ) -> ConfigBuilder {
        ConfigBuilder {
            config: Self {
                hosts: hosts.into_iter().map(Into::into).collect(),
                username: username.into(),
                password: password.into(),
                bucket: bucket.into(),
                scope_name: "_default".to_owned(),
                collection_names: vec!["_default".to_owned()],
                scope_only: false,
                dcp: DcpConfig::default(),
                auth_mechanism: AuthMechanism::Auto,
                connect_timeout: DEFAULT_CONNECT_TIMEOUT,
                read_buffer_size: DEFAULT_READ_BUFFER_SIZE,
                vbuckets: None,
                stream_offsets: HashMap::new(),
                #[cfg(feature = "tls")]
                tls: None,
            },
        }
    }

    /// Returns `true` when this config uses a wildcard scope or collection filter whose matched
    /// collection ID set can expand dynamically when new scopes or collections are created
    /// (requiring periodic manifest checks because Couchbase does not push system events for
    /// unmatched collections).
    pub fn has_dynamic_wildcard_filter(&self) -> bool {
        if !self.scope_only && self.collection_names.is_empty() {
            return false;
        }
        let scope_is_wildcard = crate::cluster::is_wildcard_pattern(&self.scope_name);
        let scope_match_all = crate::cluster::is_match_all_wildcard(&self.scope_name);
        let coll_match_all = self.scope_only
            || self
                .collection_names
                .iter()
                .any(|c| crate::cluster::is_match_all_wildcard(c));

        if scope_match_all && coll_match_all {
            return false;
        }
        if !scope_is_wildcard && coll_match_all {
            return false;
        }
        scope_is_wildcard
            || self
                .collection_names
                .iter()
                .any(|c| crate::cluster::is_wildcard_pattern(c))
    }

    fn validate_streams(&self) -> Result<()> {
        if let Some(vbs) = &self.vbuckets {
            let unique: std::collections::HashSet<_> = vbs.iter().collect();
            if vbs.is_empty() || unique.len() != vbs.len() {
                return Err(DcpError::Config(
                    "vbuckets must be nonempty and unique".to_owned(),
                ));
            }
            if self.dcp.enable_stream_id
                && vbs.iter().any(|vb| !self.stream_offsets.contains_key(vb))
            {
                return Err(DcpError::Config(
                    "each selected vbucket needs a stream_id when enable_stream_id is true"
                        .to_owned(),
                ));
            }
        }
        for (&vb, offset) in &self.stream_offsets {
            offset.validate(vb, self.dcp.enable_stream_id)?;
        }
        Ok(())
    }

    /// Validates configuration invariants before establishing a network connection.
    pub fn validate(&self) -> Result<()> {
        if self.hosts.is_empty() || self.hosts.iter().all(|h| h.trim().is_empty()) {
            return Err(DcpError::Config(
                "at least one non-empty host is required".to_owned(),
            ));
        }
        if self.bucket.trim().is_empty() {
            return Err(DcpError::Config("bucket name must not be empty".to_owned()));
        }
        if self.dcp.group.name.trim().is_empty() {
            return Err(DcpError::Config(
                "dcp.group.name must not be empty".to_owned(),
            ));
        }
        if self.dcp.group.name.len() > MAX_CONNECTION_NAME_LEN {
            return Err(DcpError::Config(format!(
                "dcp.group.name exceeds maximum length of {MAX_CONNECTION_NAME_LEN} bytes"
            )));
        }
        if self.dcp.connection_buffer_size > 0
            && (!self.dcp.buffer_ack_threshold.is_finite()
                || self.dcp.buffer_ack_threshold <= 0.0
                || self.dcp.buffer_ack_threshold > 1.0)
        {
            return Err(DcpError::Config(
                "dcp.buffer_ack_threshold must be in (0.0, 1.0]".to_owned(),
            ));
        }
        if self.read_buffer_size == 0 {
            return Err(DcpError::Config(
                "read_buffer_size must be greater than 0".to_owned(),
            ));
        }
        if self.connect_timeout.is_zero() || self.dcp.topology_retry_interval.is_zero() {
            return Err(DcpError::Config(
                "connect_timeout and topology_retry_interval must be positive".to_owned(),
            ));
        }
        if self.scope_only && !self.collection_names.is_empty() {
            return Err(DcpError::Config(
                "scope_only filter cannot be combined with explicit collection_names".to_owned(),
            ));
        }
        if (self.scope_only || !self.collection_names.is_empty())
            && self.scope_name.trim().is_empty()
        {
            return Err(DcpError::Config(
                "scope_name must not be empty when scope or collection filtering is enabled"
                    .to_owned(),
            ));
        }
        if self.collection_names.iter().any(|c| c.trim().is_empty()) {
            return Err(DcpError::Config(
                "collection_names must not contain empty entries".to_owned(),
            ));
        }
        if self.dcp.no_value && self.dcp.no_value_with_underlying_datatype {
            return Err(DcpError::Config(
                "no_value and no_value_with_underlying_datatype are mutually exclusive".to_owned(),
            ));
        }
        if self.dcp.enable_stream_id && self.dcp.enable_sync_writes {
            return Err(DcpError::Config(
                "enable_stream_id and enable_sync_writes are mutually exclusive (Couchbase MB-32318)"
                    .to_owned(),
            ));
        }
        if self.dcp.force_value_compression && (!self.dcp.snappy || !cfg!(feature = "snappy")) {
            return Err(DcpError::Config(
                "force_value_compression requires snappy to be enabled".to_owned(),
            ));
        }
        if let Some(name) = &self.dcp.consumer_name
            && name.is_empty()
        {
            return Err(DcpError::Config(
                "dcp.consumer_name must not be empty when set".to_owned(),
            ));
        }
        self.validate_streams()?;
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls
            && tls.enabled
            && tls.client_cert_path.is_some() != tls.client_key_path.is_some()
        {
            return Err(DcpError::Config(
                "tls.client_cert_path and tls.client_key_path must both be set for mTLS".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Fluent builder for [`Config`].
#[derive(Debug, Clone)]
pub struct ConfigBuilder {
    config: Config,
}

impl ConfigBuilder {
    /// Sets the scope name or wildcard pattern (`*` for zero or more characters, `?` for any single character).
    pub fn scope(mut self, scope_name: impl Into<String>) -> Self {
        self.config.scope_name = scope_name.into();
        self
    }

    /// Sets the collection names or wildcard patterns (`*` and `?`) to stream within [`Self::scope`].
    pub fn collections(
        mut self,
        collection_names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.config.collection_names = collection_names.into_iter().map(Into::into).collect();
        if !self.config.collection_names.is_empty() {
            self.config.scope_only = false;
        }
        self
    }

    /// Streams all collections belonging to scopes matching `scope_name` (supports `*` and `?` wildcards).
    ///
    /// Exact scope names resolve to a native `{"scope": "<hex>"}` filter; wildcard patterns matching
    /// multiple scopes resolve their collections from the live manifest (`COLLECTIONS_GET_MANIFEST`),
    /// and `"*"` streams the entire bucket.
    pub fn filter_by_scope(mut self, scope_name: impl Into<String>) -> Self {
        self.config.scope_name = scope_name.into();
        self.config.collection_names.clear();
        self.config.scope_only = true;
        self
    }

    /// Streams every scope and collection in the bucket (clears scope and collection filters).
    pub fn all_collections(mut self) -> Self {
        self.config.collection_names.clear();
        self.config.scope_only = false;
        self
    }

    pub fn group_name(mut self, name: impl Into<String>) -> Self {
        self.config.dcp.group.name = name.into();
        self
    }

    pub fn role(mut self, role: DcpConnectionRole) -> Self {
        self.config.dcp.role = role;
        self
    }

    pub fn priority(mut self, priority: DcpPriority) -> Self {
        self.config.dcp.priority = priority;
        self
    }

    pub fn auth_mechanism(mut self, mechanism: AuthMechanism) -> Self {
        self.config.auth_mechanism = mechanism;
        self
    }

    pub fn connection_buffer_size(mut self, bytes: u32) -> Self {
        self.config.dcp.connection_buffer_size = bytes;
        self
    }

    pub fn buffer_ack_threshold(mut self, ratio: f32) -> Self {
        self.config.dcp.buffer_ack_threshold = ratio;
        self
    }

    pub fn noop_interval(mut self, interval: Duration) -> Self {
        self.config.dcp.noop_interval = interval;
        self
    }

    pub fn dead_connection_timeout(mut self, timeout: Duration) -> Self {
        self.config.dcp.dead_connection_timeout = Some(timeout);
        self
    }

    pub fn enable_expiry_opcode(mut self, enabled: bool) -> Self {
        self.config.dcp.enable_expiry_opcode = enabled;
        self
    }

    pub fn include_xattrs(mut self, enabled: bool) -> Self {
        self.config.dcp.include_xattrs = enabled;
        self
    }

    pub fn include_delete_times(mut self, enabled: bool) -> Self {
        self.config.dcp.include_delete_times = enabled;
        self
    }

    pub fn include_deleted_user_xattrs(mut self, enabled: bool) -> Self {
        self.config.dcp.include_deleted_user_xattrs = enabled;
        self
    }

    pub fn no_value(mut self, enabled: bool) -> Self {
        self.config.dcp.no_value = enabled;
        self
    }

    pub fn no_value_with_underlying_datatype(mut self, enabled: bool) -> Self {
        self.config.dcp.no_value_with_underlying_datatype = enabled;
        self
    }

    pub fn skip_deletes_in_initial_backfill(mut self, enabled: bool) -> Self {
        self.config.dcp.skip_deletes_in_initial_backfill = enabled;
        self
    }

    pub fn snappy(mut self, enabled: bool) -> Self {
        self.config.dcp.snappy = enabled;
        self
    }

    pub fn force_value_compression(mut self, enabled: bool) -> Self {
        self.config.dcp.force_value_compression = enabled;
        self
    }

    pub fn supports_cursor_dropping(mut self, enabled: bool) -> Self {
        self.config.dcp.supports_cursor_dropping = enabled;
        self
    }

    pub fn supports_hifi_mfu(mut self, enabled: bool) -> Self {
        self.config.dcp.supports_hifi_mfu = enabled;
        self
    }

    pub fn enable_stream_id(mut self, enabled: bool) -> Self {
        self.config.dcp.enable_stream_id = enabled;
        self
    }

    pub fn enable_sync_writes(mut self, enabled: bool) -> Self {
        self.config.dcp.enable_sync_writes = enabled;
        self
    }

    pub fn consumer_name(mut self, name: impl Into<String>) -> Self {
        self.config.dcp.consumer_name = Some(name.into());
        self
    }

    pub fn out_of_order_snapshots(mut self, mode: OutOfOrderSnapshots) -> Self {
        self.config.dcp.out_of_order_snapshots = mode;
        self
    }

    pub fn backfill_order(mut self, order: BackfillOrder) -> Self {
        self.config.dcp.backfill_order = Some(order);
        self
    }

    pub fn v7_dcp_status_codes(mut self, enabled: bool) -> Self {
        self.config.dcp.v7_dcp_status_codes = enabled;
        self
    }

    pub fn flatbuffers_system_events(mut self, enabled: bool) -> Self {
        self.config.dcp.flatbuffers_system_events = enabled;
        self
    }

    pub fn change_streams(mut self, enabled: bool) -> Self {
        self.config.dcp.change_streams = enabled;
        self
    }

    pub fn max_marker_version(mut self, version: SnapshotMarkerVersion) -> Self {
        self.config.dcp.max_marker_version = version;
        self
    }

    pub fn enable_cache_transfer(mut self, enabled: bool) -> Self {
        self.config.dcp.enable_cache_transfer = enabled;
        self
    }

    pub fn default_stream_flags(mut self, flags: StreamFlags) -> Self {
        self.config.dcp.default_stream_flags = flags;
        self
    }

    pub fn auto_ack_snapshots(mut self, enabled: bool) -> Self {
        self.config.dcp.auto_ack_snapshots = enabled;
        self
    }

    pub fn enable_clustermap_change_notification(mut self, enabled: bool) -> Self {
        self.config.dcp.enable_clustermap_change_notification = enabled;
        self
    }

    pub fn auto_handle_topology_changes(mut self, enabled: bool) -> Self {
        self.config.dcp.auto_handle_topology_changes = enabled;
        self
    }

    pub fn auto_handle_manifest_changes(mut self, enabled: bool) -> Self {
        self.config.dcp.auto_handle_manifest_changes = enabled;
        self
    }

    pub fn auto_rollback(mut self, enabled: bool) -> Self {
        self.config.dcp.auto_rollback = enabled;
        self
    }

    pub fn topology_retry_interval(mut self, interval: Duration) -> Self {
        self.config.dcp.topology_retry_interval = interval;
        self
    }

    /// Sets the periodic `COLLECTIONS_GET_MANIFEST` refresh interval for dynamic wildcard filters
    /// (`Duration::ZERO` disables periodic polling).
    pub fn manifest_refresh_interval(mut self, interval: Duration) -> Self {
        self.config.dcp.manifest_refresh_interval = interval;
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.config.connect_timeout = timeout;
        self
    }

    pub fn read_buffer_size(mut self, bytes: usize) -> Self {
        self.config.read_buffer_size = bytes;
        self
    }

    pub fn vbuckets(mut self, vbuckets: impl IntoIterator<Item = u16>) -> Self {
        self.config.vbuckets = Some(vbuckets.into_iter().collect());
        self
    }

    pub fn stream_offset(mut self, vbucket: u16, offset: StreamOffset) -> Self {
        self.config.stream_offsets.insert(vbucket, offset);
        self
    }

    pub fn stream_offsets(mut self, offsets: HashMap<u16, StreamOffset>) -> Self {
        self.config.stream_offsets = offsets;
        self
    }

    #[cfg(feature = "tls")]
    pub fn tls(mut self, tls: TlsConfig) -> Self {
        self.config.tls = Some(tls);
        self
    }

    /// Validates and returns the completed [`Config`].
    pub fn build(self) -> Result<Config> {
        self.config.validate()?;
        Ok(self.config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_password() {
        let cfg = Config::builder(["localhost:11210"], "admin", "super-secret-pw", "bucket")
            .build()
            .unwrap();
        let formatted = format!("{cfg:?}");
        assert!(formatted.contains("password: \"***\""));
        assert!(!formatted.contains("super-secret-pw"));
    }

    #[test]
    fn validate_rejects_invalid_configs() {
        assert!(
            Config::builder(Vec::<String>::new(), "u", "p", "b")
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "")
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .group_name("   ")
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .group_name("a".repeat(MAX_CONNECTION_NAME_LEN + 1))
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .buffer_ack_threshold(0.0)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .buffer_ack_threshold(1.5)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .read_buffer_size(0)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("")
                .collections(["_default"])
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("inventory")
                .collections([""])
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .no_value(true)
                .no_value_with_underlying_datatype(true)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .enable_stream_id(true)
                .enable_sync_writes(true)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .snappy(false)
                .force_value_compression(true)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .enable_stream_id(true)
                .stream_offset(0, StreamOffset::from_beginning().with_stream_id(0))
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .stream_offset(0, StreamOffset::from_beginning().with_stream_id(1))
                .build()
                .is_err()
        );
    }

    #[test]
    fn rejects_ambiguous_streams_and_invalid_timeouts() {
        let config = || Config::builder(["db"], "u", "p", "b");
        assert!(config().vbuckets([]).build().is_err());
        assert!(config().vbuckets([1, 1]).build().is_err());
        assert!(
            config()
                .vbuckets([1])
                .enable_stream_id(true)
                .build()
                .is_err()
        );
        assert!(config().connect_timeout(Duration::ZERO).build().is_err());
        assert!(
            config()
                .topology_retry_interval(Duration::ZERO)
                .build()
                .is_err()
        );
        let mut offset = StreamOffset::up_to(10);
        offset.start_seqno = 11;
        assert!(config().stream_offset(0, offset).build().is_err());
        let cfg = config()
            .noop_interval(Duration::from_millis(100))
            .build()
            .unwrap();
        assert_eq!(
            cfg.dcp.effective_dead_connection_timeout(),
            Some(Duration::from_secs(2))
        );
    }

    #[test]
    fn dead_connection_timeout_defaults_to_twice_noop() {
        let cfg = Config::builder(["localhost:11210"], "u", "p", "b")
            .noop_interval(Duration::from_secs(15))
            .build()
            .unwrap();
        assert_eq!(
            cfg.dcp.effective_dead_connection_timeout(),
            Some(Duration::from_secs(30))
        );

        let disabled = Config::builder(["localhost:11210"], "u", "p", "b")
            .noop_interval(Duration::from_secs(15))
            .dead_connection_timeout(Duration::ZERO)
            .build()
            .unwrap();
        assert_eq!(disabled.dcp.effective_dead_connection_timeout(), None);
    }

    #[test]
    fn validate_accepts_wildcard_filters() {
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("*")
                .collections(["*"])
                .build()
                .is_ok()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .filter_by_scope("tenant_*")
                .build()
                .is_ok()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("inv*")
                .collections(["order_?"])
                .build()
                .is_ok()
        );

        assert!(
            !Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("*")
                .collections(["*"])
                .build()
                .unwrap()
                .has_dynamic_wildcard_filter()
        );
        assert!(
            !Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("inventory")
                .collections(["*"])
                .build()
                .unwrap()
                .has_dynamic_wildcard_filter()
        );
        assert!(
            !Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("inventory")
                .collections(["orders"])
                .build()
                .unwrap()
                .has_dynamic_wildcard_filter()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .filter_by_scope("tenant_*")
                .build()
                .unwrap()
                .has_dynamic_wildcard_filter()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("inventory")
                .collections(["orders_*"])
                .build()
                .unwrap()
                .has_dynamic_wildcard_filter()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("*")
                .collections(["orders"])
                .build()
                .unwrap()
                .has_dynamic_wildcard_filter()
        );
    }
}
