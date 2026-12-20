use crate::cluster::ClusterConfig;
use crate::error::Result;
use crate::protocol::opcodes::{
    DataType, DurabilityLevel, OsoSnapshotFlags, StreamEndReason, SystemEventType, VBucketState,
};
use crate::protocol::xattr::{Xattr, parse_xattrs, strip_xattrs};
use serde::Deserialize;
use std::fmt;

/// Single entry in a vBucket failover log returned by Couchbase Server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailoverEntry {
    pub vb_uuid: u64,
    pub seqno: u64,
}

/// High sequence number for a single vBucket returned by `GET_ALL_VB_SEQNOS` (`0x48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VBucketSeqno {
    pub vbucket: u16,
    pub seqno: u64,
}

/// Parsed Couchbase collections manifest returned by `COLLECTIONS_GET_MANIFEST` (`0xba`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CollectionManifest {
    pub uid: String,
    #[serde(default)]
    pub scopes: Vec<ScopeManifest>,
}

impl CollectionManifest {
    /// Parses the manifest's hexadecimal `uid` string into a `u64`.
    pub fn uid_u64(&self) -> Option<u64> {
        u64::from_str_radix(&self.uid, 16).ok()
    }
}

/// Scope entry inside [`CollectionManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ScopeManifest {
    pub name: String,
    pub uid: String,
    #[serde(default)]
    pub collections: Vec<CollectionSpec>,
}

impl ScopeManifest {
    /// Parses the scope's hexadecimal `uid` string into a `u32`.
    pub fn uid_u32(&self) -> Option<u32> {
        u32::from_str_radix(&self.uid, 16).ok()
    }
}

/// Collection entry inside [`ScopeManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CollectionSpec {
    pub name: String,
    pub uid: String,
    #[serde(rename = "maxTTL", default)]
    pub max_ttl: Option<u32>,
    #[serde(default)]
    pub history: Option<bool>,
}

impl CollectionSpec {
    /// Parses the collection's hexadecimal `uid` string into a `u32`.
    pub fn uid_u32(&self) -> Option<u32> {
        u32::from_str_radix(&self.uid, 16).ok()
    }
}

/// Snapshot marker bitflags returned in `DCP_SNAPSHOT_MARKER` (`0x56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SnapshotFlags(pub u32);

impl SnapshotFlags {
    /// Snapshot contains in-memory items (`0x01`).
    pub const MEMORY: u32 = 0x01;
    /// Snapshot contains on-disk items (`0x02`).
    pub const DISK: u32 = 0x02;
    /// Intra-cluster checkpoint marker (`0x04`).
    pub const CHECKPOINT: u32 = 0x04;
    /// Server requests an acknowledgement once the entire snapshot has been received (`0x08`).
    pub const ACK: u32 = 0x08;
    /// History snapshot for change streams (`0x10`, non-deduplicated mutations).
    pub const HISTORY: u32 = 0x10;
    /// Snapshot may contain duplicate keys (`0x20`).
    pub const MAY_CONTAIN_DUPLICATES: u32 = 0x20;

    pub const fn is_memory(self) -> bool {
        (self.0 & Self::MEMORY) != 0
    }

    pub const fn is_disk(self) -> bool {
        (self.0 & Self::DISK) != 0
    }

    pub const fn is_checkpoint(self) -> bool {
        (self.0 & Self::CHECKPOINT) != 0
    }

    pub const fn requires_ack(self) -> bool {
        (self.0 & Self::ACK) != 0
    }

    pub const fn is_history(self) -> bool {
        (self.0 & Self::HISTORY) != 0
    }

    pub const fn may_contain_duplicates(self) -> bool {
        (self.0 & Self::MAY_CONTAIN_DUPLICATES) != 0
    }
}

/// Emitted when a `DCP_STREAM_REQUEST` (`0x53`) succeeds, delivering the vBucket's failover log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamOpenedEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub failover_log: Vec<FailoverEntry>,
}

/// Document insert or update event (`DCP_MUTATION`, `0x57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub cas: u64,
    pub by_seqno: u64,
    pub rev_seqno: u64,
    pub flags: u32,
    pub expiration: u32,
    pub lock_time: u32,
    pub datatype: DataType,
    pub nru: u8,
    /// Trailing extended metadata bytes (`nmeta`), if present on legacy servers.
    pub ext_meta: Vec<u8>,
}

impl MutationEvent {
    /// Returns the document key as a UTF-8 string slice if valid UTF-8.
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }

    /// Returns the document value as a UTF-8 string slice if valid UTF-8.
    pub fn value_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }

    /// Returns true if the server marked the document body as JSON.
    pub const fn is_json(&self) -> bool {
        self.datatype.is_json()
    }

    /// Returns true if the value starts with a 4-byte length-prefixed XATTR section.
    pub const fn has_xattrs(&self) -> bool {
        self.datatype.has_xattrs()
    }

    /// Parses leading XATTR key-value pairs and returns `(xattrs, document_body)` when XATTRs are present.
    pub fn xattrs(&self) -> Result<(Vec<Xattr<'_>>, &[u8])> {
        if !self.has_xattrs() {
            return Ok((Vec::new(), &self.value));
        }
        parse_xattrs(&self.value)
    }

    /// Strips the leading XATTR section when `datatype` has the XATTR bit set, returning the document body.
    pub fn body_without_xattrs(&self) -> &[u8] {
        if !self.has_xattrs() {
            return &self.value;
        }
        strip_xattrs(&self.value)
    }
}

/// Document deletion event (`DCP_DELETION`, `0x58`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub cas: u64,
    pub by_seqno: u64,
    pub rev_seqno: u64,
    pub delete_time: u32,
    pub datatype: DataType,
    /// Trailing extended metadata bytes (`nmeta`) for V1 deletion packets, if present.
    pub ext_meta: Vec<u8>,
}

impl DeletionEvent {
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }

    pub const fn has_xattrs(&self) -> bool {
        self.datatype.has_xattrs()
    }

    pub fn xattrs(&self) -> Result<(Vec<Xattr<'_>>, &[u8])> {
        if !self.has_xattrs() {
            return Ok((Vec::new(), &self.value));
        }
        parse_xattrs(&self.value)
    }

    pub fn body_without_xattrs(&self) -> &[u8] {
        if !self.has_xattrs() {
            return &self.value;
        }
        strip_xattrs(&self.value)
    }
}

/// Document expiration event (`DCP_EXPIRATION`, `0x59`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpirationEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub cas: u64,
    pub by_seqno: u64,
    pub rev_seqno: u64,
    pub delete_time: u32,
    pub datatype: DataType,
}

impl ExpirationEvent {
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }

    pub const fn has_xattrs(&self) -> bool {
        self.datatype.has_xattrs()
    }

    pub fn xattrs(&self) -> Result<(Vec<Xattr<'_>>, &[u8])> {
        if !self.has_xattrs() {
            return Ok((Vec::new(), &self.value));
        }
        parse_xattrs(&self.value)
    }

    pub fn body_without_xattrs(&self) -> &[u8] {
        if !self.has_xattrs() {
            return &self.value;
        }
        strip_xattrs(&self.value)
    }
}

/// Snapshot boundary marker (`DCP_SNAPSHOT_MARKER`, `0x56`, supports V1, V2.0, and V2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotMarkerEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub start_seqno: u64,
    pub end_seqno: u64,
    pub flags: SnapshotFlags,
    /// Present in Snapshot Marker V2.0 and V2.2.
    pub max_visible_seqno: Option<u64>,
    /// Present in Snapshot Marker V2.0 and V2.2 (valid when `flags.is_disk()` is true).
    pub high_completed_seqno: Option<u64>,
    /// Present in Snapshot Marker V2.2 (`max_marker_version = 2.2`).
    pub purge_seqno: Option<u64>,
    /// Present in Snapshot Marker V2.2 (`max_marker_version = 2.2`, disk snapshots).
    pub high_prepared_seqno: Option<u64>,
}

/// End-of-stream notification for a vBucket (`DCP_STREAM_END`, `0x55`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamEndEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub reason: StreamEndReason,
}

/// Sequence-number advancement notification (`DCP_SEQNO_ADVANCED`, `0x64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqnoAdvancedEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub by_seqno: u64,
}

/// Decoded structured metadata from a V0 or V1 `DCP_SYSTEM_EVENT` (`0x5f`) payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemEventMetadata {
    pub manifest_uid: u64,
    pub scope_id: u32,
    pub collection_id: Option<u32>,
    pub max_ttl: Option<u32>,
}

/// Collection / scope lifecycle system event (`DCP_SYSTEM_EVENT`, `0x5f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub by_seqno: u64,
    pub event_type: SystemEventType,
    pub version: u8,
    pub key: Vec<u8>,
    /// Raw wire payload (fixed binary struct for v0/v1, `FlatBuffers` bytes for v2).
    pub value: Vec<u8>,
    /// Decoded structured fields when `version` is `0` or `1`.
    pub metadata: Option<SystemEventMetadata>,
}

impl SystemEvent {
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }
}

/// Prepared synchronous write event (`DCP_PREPARE`, `0x60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub cas: u64,
    pub by_seqno: u64,
    pub rev_seqno: u64,
    pub flags: u32,
    pub expiration: u32,
    pub lock_time: u32,
    pub datatype: DataType,
    pub nru: u8,
    pub deleted: bool,
    pub durability: DurabilityLevel,
}

impl PrepareEvent {
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }

    pub fn value_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }

    pub const fn is_json(&self) -> bool {
        self.datatype.is_json()
    }

    pub const fn has_xattrs(&self) -> bool {
        self.datatype.has_xattrs()
    }

    pub fn xattrs(&self) -> Result<(Vec<Xattr<'_>>, &[u8])> {
        if !self.has_xattrs() {
            return Ok((Vec::new(), &self.value));
        }
        parse_xattrs(&self.value)
    }

    pub fn body_without_xattrs(&self) -> &[u8] {
        if !self.has_xattrs() {
            return &self.value;
        }
        strip_xattrs(&self.value)
    }
}

/// Synchronous write commit event (`DCP_COMMIT`, `0x62`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub prepared_seqno: u64,
    pub commit_seqno: u64,
}

impl CommitEvent {
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }
}

/// Synchronous write abort event (`DCP_ABORT`, `0x63`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbortEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub prepared_seqno: u64,
    pub abort_seqno: u64,
}

impl AbortEvent {
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }
}

/// Out-of-Sequence-Order backfill snapshot boundary (`DCP_OSO_SNAPSHOT`, `0x65`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsoSnapshotEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub flags: OsoSnapshotFlags,
}

/// Legacy vBucket flush event (`DCP_FLUSH`, `0x5a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
}

/// vBucket state transition event (`DCP_SET_VBUCKET_STATE`, `0x5b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetVBucketStateEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub state: VBucketState,
    /// Optional JSON metadata payload (`topology`, `use_snapshot`, `next_expected_state`).
    pub metadata: Vec<u8>,
}

impl SetVBucketStateEvent {
    pub fn metadata_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.metadata).ok()
    }
}

/// Single resident item delivered inside a [`CacheTransferEvent`] (`DCP_CACHE_TRANSFER`, `0x66`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheTransferItem {
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub cas: u64,
    pub by_seqno: u64,
    pub rev_seqno: u64,
    pub flags: u32,
    pub expiration: u32,
    pub datatype: DataType,
    pub cache_hint: u8,
}

impl CacheTransferItem {
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }

    pub fn value_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }

    pub const fn is_json(&self) -> bool {
        self.datatype.is_json()
    }

    pub const fn has_xattrs(&self) -> bool {
        self.datatype.has_xattrs()
    }

    pub fn xattrs(&self) -> Result<(Vec<Xattr<'_>>, &[u8])> {
        if !self.has_xattrs() {
            return Ok((Vec::new(), &self.value));
        }
        parse_xattrs(&self.value)
    }

    pub fn body_without_xattrs(&self) -> &[u8] {
        if !self.has_xattrs() {
            return &self.value;
        }
        strip_xattrs(&self.value)
    }
}

/// Batch of resident hash-table items transferred during `CacheTransfer` (`DCP_CACHE_TRANSFER`, `0x66`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheTransferEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub items: Vec<CacheTransferItem>,
}

/// End of the `CacheTransfer` phase before regular `ActiveStream` resumes (`DCP_CACHE_TRANSFER_END`, `0x67`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheTransferEndEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
}

/// Cluster map change notification pushed by Couchbase Server (`ServerOpcode::ClustermapChangeNotification`,
/// `0x01` with `Magic::ServerRequest`) or refreshed via `GET_CLUSTER_CONFIG` (`0xb5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterMapChangedEvent {
    pub bucket: String,
    pub rev_epoch: i64,
    pub rev: i64,
    /// Full parsed cluster map when available (`None` for brief server push notifications before refresh).
    pub config: Option<ClusterConfig>,
}

/// Bucket collections manifest update (`COLLECTIONS_GET_MANIFEST`, `0xba`) detected via
/// `DCP_SYSTEM_EVENT`, `ClusterConfig::collections_manifest_uid`, or `StreamEndReason::FilterEmpty`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestChangedEvent {
    pub manifest_uid: u64,
    pub manifest: CollectionManifest,
}

/// Notification that a vBucket rolled back automatically when `auto_rollback(true)` is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackEvent {
    pub vbucket: u16,
    pub stream_id: Option<u16>,
    pub rollback_seqno: u64,
}

/// Typed Couchbase DCP stream event delivered to user listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DcpEvent {
    StreamOpened(StreamOpenedEvent),
    Mutation(MutationEvent),
    Deletion(DeletionEvent),
    Expiration(ExpirationEvent),
    SnapshotMarker(SnapshotMarkerEvent),
    StreamEnd(StreamEndEvent),
    SeqnoAdvanced(SeqnoAdvancedEvent),
    SystemEvent(SystemEvent),
    Prepare(PrepareEvent),
    Commit(CommitEvent),
    Abort(AbortEvent),
    OsoSnapshot(OsoSnapshotEvent),
    Flush(FlushEvent),
    SetVBucketState(SetVBucketStateEvent),
    CacheTransfer(CacheTransferEvent),
    CacheTransferEnd(CacheTransferEndEvent),
    ClusterMapChanged(ClusterMapChangedEvent),
    ManifestChanged(ManifestChangedEvent),
    Rollback(RollbackEvent),
}

impl DcpEvent {
    /// Returns the vBucket ID associated with this event (`0` for bucket/cluster-wide events).
    pub const fn vbucket(&self) -> u16 {
        match self {
            Self::StreamOpened(e) => e.vbucket,
            Self::Mutation(e) => e.vbucket,
            Self::Deletion(e) => e.vbucket,
            Self::Expiration(e) => e.vbucket,
            Self::SnapshotMarker(e) => e.vbucket,
            Self::StreamEnd(e) => e.vbucket,
            Self::SeqnoAdvanced(e) => e.vbucket,
            Self::SystemEvent(e) => e.vbucket,
            Self::Prepare(e) => e.vbucket,
            Self::Commit(e) => e.vbucket,
            Self::Abort(e) => e.vbucket,
            Self::OsoSnapshot(e) => e.vbucket,
            Self::Flush(e) => e.vbucket,
            Self::SetVBucketState(e) => e.vbucket,
            Self::CacheTransfer(e) => e.vbucket,
            Self::CacheTransferEnd(e) => e.vbucket,
            Self::Rollback(e) => e.vbucket,
            Self::ClusterMapChanged(_) | Self::ManifestChanged(_) => 0,
        }
    }

    /// Returns the optional DCP Stream ID (`enable_stream_id`) carried in framing extras.
    pub const fn stream_id(&self) -> Option<u16> {
        match self {
            Self::StreamOpened(e) => e.stream_id,
            Self::Mutation(e) => e.stream_id,
            Self::Deletion(e) => e.stream_id,
            Self::Expiration(e) => e.stream_id,
            Self::SnapshotMarker(e) => e.stream_id,
            Self::StreamEnd(e) => e.stream_id,
            Self::SeqnoAdvanced(e) => e.stream_id,
            Self::SystemEvent(e) => e.stream_id,
            Self::Prepare(e) => e.stream_id,
            Self::Commit(e) => e.stream_id,
            Self::Abort(e) => e.stream_id,
            Self::OsoSnapshot(e) => e.stream_id,
            Self::Flush(e) => e.stream_id,
            Self::SetVBucketState(e) => e.stream_id,
            Self::CacheTransfer(e) => e.stream_id,
            Self::CacheTransferEnd(e) => e.stream_id,
            Self::Rollback(e) => e.stream_id,
            Self::ClusterMapChanged(_) | Self::ManifestChanged(_) => None,
        }
    }

    /// Returns the primary sequence number of this event when applicable.
    pub const fn seqno(&self) -> Option<u64> {
        match self {
            Self::Mutation(e) => Some(e.by_seqno),
            Self::Deletion(e) => Some(e.by_seqno),
            Self::Expiration(e) => Some(e.by_seqno),
            Self::SeqnoAdvanced(e) => Some(e.by_seqno),
            Self::SystemEvent(e) => Some(e.by_seqno),
            Self::Prepare(e) => Some(e.by_seqno),
            Self::Commit(e) => Some(e.commit_seqno),
            Self::Abort(e) => Some(e.abort_seqno),
            Self::StreamOpened(_)
            | Self::SnapshotMarker(_)
            | Self::StreamEnd(_)
            | Self::OsoSnapshot(_)
            | Self::Flush(_)
            | Self::SetVBucketState(_)
            | Self::CacheTransfer(_)
            | Self::CacheTransferEnd(_)
            | Self::ClusterMapChanged(_)
            | Self::ManifestChanged(_)
            | Self::Rollback(_) => None,
        }
    }

    /// Returns true if this event is a document data event (mutation, deletion, or expiration).
    pub const fn is_document_event(&self) -> bool {
        matches!(
            self,
            Self::Mutation(_) | Self::Deletion(_) | Self::Expiration(_)
        )
    }

    /// Returns true if this event is a cluster-wide or bucket-wide metadata notification.
    pub const fn is_cluster_event(&self) -> bool {
        matches!(self, Self::ClusterMapChanged(_) | Self::ManifestChanged(_))
    }
}

impl fmt::Display for DcpEvent {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StreamOpened(s) => write!(
                f,
                "StreamOpened {{ vb: {}, sid: {:?}, failover_entries: {} }}",
                s.vbucket,
                s.stream_id,
                s.failover_log.len(),
            ),
            Self::Mutation(m) => write!(
                f,
                "Mutation {{ vb: {}, cid: {}, seqno: {}, key: {:?}, len: {} }}",
                m.vbucket,
                m.collection_id,
                m.by_seqno,
                String::from_utf8_lossy(&m.key),
                m.value.len(),
            ),
            Self::Deletion(d) => write!(
                f,
                "Deletion {{ vb: {}, cid: {}, seqno: {}, key: {:?} }}",
                d.vbucket,
                d.collection_id,
                d.by_seqno,
                String::from_utf8_lossy(&d.key),
            ),
            Self::Expiration(e) => write!(
                f,
                "Expiration {{ vb: {}, cid: {}, seqno: {}, key: {:?} }}",
                e.vbucket,
                e.collection_id,
                e.by_seqno,
                String::from_utf8_lossy(&e.key),
            ),
            Self::SnapshotMarker(s) => write!(
                f,
                "SnapshotMarker {{ vb: {}, start: {}, end: {}, flags: 0x{:x} }}",
                s.vbucket, s.start_seqno, s.end_seqno, s.flags.0,
            ),
            Self::StreamEnd(e) => write!(
                f,
                "StreamEnd {{ vb: {}, reason: {:?} }}",
                e.vbucket, e.reason,
            ),
            Self::SeqnoAdvanced(s) => write!(
                f,
                "SeqnoAdvanced {{ vb: {}, seqno: {} }}",
                s.vbucket, s.by_seqno,
            ),
            Self::SystemEvent(s) => write!(
                f,
                "SystemEvent {{ vb: {}, seqno: {}, type: {:?}, key: {:?} }}",
                s.vbucket,
                s.by_seqno,
                s.event_type,
                String::from_utf8_lossy(&s.key),
            ),
            Self::Prepare(p) => write!(
                f,
                "Prepare {{ vb: {}, cid: {}, seqno: {}, durability: {:?}, deleted: {}, key: {:?} }}",
                p.vbucket,
                p.collection_id,
                p.by_seqno,
                p.durability,
                p.deleted,
                String::from_utf8_lossy(&p.key),
            ),
            Self::Commit(c) => write!(
                f,
                "Commit {{ vb: {}, cid: {}, prepared: {}, commit: {}, key: {:?} }}",
                c.vbucket,
                c.collection_id,
                c.prepared_seqno,
                c.commit_seqno,
                String::from_utf8_lossy(&c.key),
            ),
            Self::Abort(a) => write!(
                f,
                "Abort {{ vb: {}, cid: {}, prepared: {}, abort: {}, key: {:?} }}",
                a.vbucket,
                a.collection_id,
                a.prepared_seqno,
                a.abort_seqno,
                String::from_utf8_lossy(&a.key),
            ),
            Self::OsoSnapshot(o) => write!(
                f,
                "OsoSnapshot {{ vb: {}, flags: {:?} }}",
                o.vbucket, o.flags,
            ),
            Self::Flush(fl) => write!(f, "Flush {{ vb: {} }}", fl.vbucket),
            Self::SetVBucketState(sv) => write!(
                f,
                "SetVBucketState {{ vb: {}, state: {:?} }}",
                sv.vbucket, sv.state,
            ),
            Self::CacheTransfer(ct) => write!(
                f,
                "CacheTransfer {{ vb: {}, items: {} }}",
                ct.vbucket,
                ct.items.len(),
            ),
            Self::CacheTransferEnd(cte) => write!(f, "CacheTransferEnd {{ vb: {} }}", cte.vbucket),
            Self::ClusterMapChanged(cm) => write!(
                f,
                "ClusterMapChanged {{ bucket: {:?}, epoch: {}, rev: {}, has_config: {} }}",
                cm.bucket,
                cm.rev_epoch,
                cm.rev,
                cm.config.is_some(),
            ),
            Self::ManifestChanged(mc) => write!(
                f,
                "ManifestChanged {{ uid: 0x{:x}, scopes: {} }}",
                mc.manifest_uid,
                mc.manifest.scopes.len(),
            ),
            Self::Rollback(rb) => write!(
                f,
                "Rollback {{ vb: {}, sid: {:?}, seqno: {} }}",
                rb.vbucket, rb.stream_id, rb.rollback_seqno,
            ),
        }
    }
}
