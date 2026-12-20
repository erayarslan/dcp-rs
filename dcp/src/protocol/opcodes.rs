use std::ops::{BitOr, BitOrAssign};

/// Binary protocol magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Magic {
    ClientRequest = 0x80,
    ServerResponse = 0x81,
    ServerRequest = 0x82,
    ClientResponse = 0x83,
    AltClientRequest = 0x08,
    AltServerResponse = 0x18,
}

impl TryFrom<u8> for Magic {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x80 => Ok(Self::ClientRequest),
            0x81 => Ok(Self::ServerResponse),
            0x82 => Ok(Self::ServerRequest),
            0x83 => Ok(Self::ClientResponse),
            0x08 => Ok(Self::AltClientRequest),
            0x18 => Ok(Self::AltServerResponse),
            other => Err(other),
        }
    }
}

impl Magic {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn is_request(self) -> bool {
        matches!(
            self,
            Self::ClientRequest | Self::AltClientRequest | Self::ServerRequest
        )
    }

    pub const fn is_response(self) -> bool {
        matches!(
            self,
            Self::ServerResponse | Self::AltServerResponse | Self::ClientResponse
        )
    }

    pub const fn has_framing_extras(self) -> bool {
        matches!(self, Self::AltClientRequest | Self::AltServerResponse)
    }
}

/// Memcached / Couchbase DCP command opcodes.
#[allow(dead_code)]
pub mod cmd {
    pub const STAT: u8 = 0x10;
    pub const HELLO: u8 = 0x1f;
    pub const SASL_LIST_MECHS: u8 = 0x20;
    pub const SASL_AUTH: u8 = 0x21;
    pub const SASL_STEP: u8 = 0x22;

    pub const GET_ALL_VB_SEQNOS: u8 = 0x48;

    // Complete Couchbase DCP opcode range (0x50..=0x67)
    pub const DCP_OPEN_CONNECTION: u8 = 0x50;
    pub const DCP_ADD_STREAM: u8 = 0x51;
    pub const DCP_CLOSE_STREAM: u8 = 0x52;
    pub const DCP_STREAM_REQUEST: u8 = 0x53;
    pub const DCP_GET_FAILOVER_LOG: u8 = 0x54;
    pub const DCP_STREAM_END: u8 = 0x55;
    pub const DCP_SNAPSHOT_MARKER: u8 = 0x56;
    pub const DCP_MUTATION: u8 = 0x57;
    pub const DCP_DELETION: u8 = 0x58;
    pub const DCP_EXPIRATION: u8 = 0x59;
    pub const DCP_FLUSH: u8 = 0x5a;
    pub const DCP_SET_VBUCKET_STATE: u8 = 0x5b;
    pub const DCP_NOOP: u8 = 0x5c;
    pub const DCP_BUFFER_ACK: u8 = 0x5d;
    pub const DCP_CONTROL: u8 = 0x5e;
    pub const DCP_SYSTEM_EVENT: u8 = 0x5f;
    pub const DCP_PREPARE: u8 = 0x60;
    pub const DCP_SEQNO_ACKNOWLEDGED: u8 = 0x61;
    pub const DCP_COMMIT: u8 = 0x62;
    pub const DCP_ABORT: u8 = 0x63;
    pub const DCP_SEQNO_ADVANCED: u8 = 0x64;
    pub const DCP_OSO_SNAPSHOT: u8 = 0x65;
    pub const DCP_CACHE_TRANSFER: u8 = 0x66;
    pub const DCP_CACHE_TRANSFER_END: u8 = 0x67;

    pub const SELECT_BUCKET: u8 = 0x89;
    pub const OBSERVE_SEQNO: u8 = 0x91;
    pub const OBSERVE: u8 = 0x92;
    pub const GET_FAILOVER_LOG: u8 = 0x96;
    pub const GET_CLUSTER_CONFIG: u8 = 0xb5;
    pub const GET_RANDOM: u8 = 0xb6;
    pub const SEQNO_PERSISTENCE: u8 = 0xb7;
    pub const COLLECTIONS_GET_MANIFEST: u8 = 0xba;
    pub const COLLECTIONS_GET_ID: u8 = 0xbb;
    pub const COLLECTIONS_GET_SCOPE_ID: u8 = 0xbc;
}

/// Server-initiated duplex command opcodes (`Magic::ServerRequest = 0x82`).
#[allow(dead_code)]
pub mod server_cmd {
    pub const CLUSTERMAP_CHANGE_NOTIFICATION: u8 = 0x01;
    pub const AUTHENTICATE: u8 = 0x02;
    pub const ACTIVE_EXTERNAL_USERS: u8 = 0x03;
    pub const GET_AUTHORIZATION: u8 = 0x04;
}

/// `DCP_OPEN_CONNECTION` (`0x50`) bitflags.
pub mod dcp_open_flags {
    /// Open a DCP Consumer connection (bit 0 clear).
    pub const CONSUMER: u32 = 0x0000_0000;
    /// Open a DCP Producer connection (bit 0 set).
    pub const PRODUCER: u32 = 0x0000_0001;
    /// Include extended attributes (XATTRs) in mutation/deletion/expiration payloads.
    pub const INCLUDE_XATTRS: u32 = 0x0000_0004;
    /// Strip document bodies (datatype becomes `0` unless `INCLUDE_XATTRS` is also set).
    pub const NO_VALUE: u32 = 0x0000_0008;
    /// Include deletion timestamps (enables Deletion V2 and `DCP_EXPIRATION`).
    pub const INCLUDE_DELETE_TIMES: u32 = 0x0000_0020;
    /// Strip document bodies while preserving the underlying document's datatype bits.
    /// Mutually exclusive with [`NO_VALUE`].
    pub const NO_VALUE_WITH_UNDERLYING_DATATYPE: u32 = 0x0000_0040;
    /// Include user XATTRs in deletion payloads.
    pub const INCLUDE_DELETED_USER_XATTRS: u32 = 0x0000_0100;
    /// Skip sending deletions during the initial backfill phase.
    pub const SKIP_DELETES_IN_INITIAL_BACKFILL: u32 = 0x0000_0200;
}

/// Bitflags for `DCP_STREAM_REQUEST` (`0x53`) and `DCP_ADD_STREAM` (`0x51`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct StreamFlags(pub u32);

impl StreamFlags {
    pub const NONE: Self = Self(0x0000_0000);
    /// Transfer vBucket ownership during rebalance takeover (`0x0001`).
    pub const TAKEOVER: Self = Self(0x0000_0001);
    /// Stream only items currently persisted on disk (`0x0002`).
    pub const DISK_ONLY: Self = Self(0x0000_0002);
    /// Server overrides `end_seqno` with the vBucket's current high seqno (`0x0004`).
    pub const TO_LATEST: Self = Self(0x0000_0004);
    /// Add stream only if the vBucket is currently active (`0x0010`).
    pub const ACTIVE_VB_ONLY: Self = Self(0x0000_0010);
    /// Enforce vBucket UUID check even when `start_seqno == 0` (`0x0020`).
    pub const STRICT_VB_UUID: Self = Self(0x0000_0020);
    /// Server overrides `start_seqno` with the vBucket's current high seqno (`0x0040`).
    pub const FROM_LATEST: Self = Self(0x0000_0040);
    /// Do not force rollback to 0 solely because `snap_start_seqno < purge_seqno` (`0x0080`).
    pub const IGNORE_PURGED_TOMBSTONES: Self = Self(0x0000_0080);
    /// Perform a hash-table `CacheTransfer` phase before regular DCP streaming (`0x0100`).
    pub const CACHE_TRANSFER: Self = Self(0x0000_0100);

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn with_takeover(self) -> Self {
        self.union(Self::TAKEOVER)
    }

    pub const fn with_disk_only(self) -> Self {
        self.union(Self::DISK_ONLY)
    }

    pub const fn with_to_latest(self) -> Self {
        self.union(Self::TO_LATEST)
    }

    pub const fn with_active_vb_only(self) -> Self {
        self.union(Self::ACTIVE_VB_ONLY)
    }

    pub const fn with_strict_vb_uuid(self) -> Self {
        self.union(Self::STRICT_VB_UUID)
    }

    pub const fn with_from_latest(self) -> Self {
        self.union(Self::FROM_LATEST)
    }

    pub const fn with_ignore_purged_tombstones(self) -> Self {
        self.union(Self::IGNORE_PURGED_TOMBSTONES)
    }

    pub const fn with_cache_transfer(self) -> Self {
        self.union(Self::CACHE_TRANSFER)
    }
}

impl BitOr for StreamFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for StreamFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Couchbase vBucket state (`DCP_SET_VBUCKET_STATE` `0x5b`, `GET_ALL_VB_SEQNOS` `0x48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VBucketState {
    Active,
    Replica,
    Pending,
    Dead,
    Unknown(u8),
}

impl From<u8> for VBucketState {
    fn from(code: u8) -> Self {
        match code {
            0x01 => Self::Active,
            0x02 => Self::Replica,
            0x03 => Self::Pending,
            0x04 => Self::Dead,
            other => Self::Unknown(other),
        }
    }
}

impl VBucketState {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Active => 0x01,
            Self::Replica => 0x02,
            Self::Pending => 0x03,
            Self::Dead => 0x04,
            Self::Unknown(v) => v,
        }
    }
}

/// Synchronous replication durability level carried in `DCP_PREPARE` (`0x60`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DurabilityLevel {
    None,
    Majority,
    MajorityAndPersistOnMaster,
    PersistToMajority,
    Unknown(u8),
}

impl From<u8> for DurabilityLevel {
    fn from(code: u8) -> Self {
        match code {
            0 => Self::None,
            1 => Self::Majority,
            2 => Self::MajorityAndPersistOnMaster,
            3 => Self::PersistToMajority,
            other => Self::Unknown(other),
        }
    }
}

impl DurabilityLevel {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Majority => 1,
            Self::MajorityAndPersistOnMaster => 2,
            Self::PersistToMajority => 3,
            Self::Unknown(v) => v,
        }
    }
}

/// Out-of-Sequence-Order snapshot marker phase (`DCP_OSO_SNAPSHOT`, `0x65`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OsoSnapshotFlags {
    Start,
    End,
    Unknown(u32),
}

impl From<u32> for OsoSnapshotFlags {
    fn from(flags: u32) -> Self {
        match flags {
            0x01 => Self::Start,
            0x02 => Self::End,
            other => Self::Unknown(other),
        }
    }
}

impl OsoSnapshotFlags {
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Start => 0x01,
            Self::End => 0x02,
            Self::Unknown(v) => v,
        }
    }
}

/// HELLO feature codes negotiated with Couchbase Server (`cb::mcbp::Feature`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum HelloFeature {
    Datatype = 0x0001,
    Tls = 0x0002,
    TcpNoDelay = 0x0003,
    MutationSeqno = 0x0004,
    TcpDelay = 0x0005,
    Xattr = 0x0006,
    XError = 0x0007,
    SelectBucket = 0x0008,
    Snappy = 0x000a,
    Json = 0x000b,
    Duplex = 0x000c,
    ClusterMapChangeNotification = 0x000d,
    UnorderedExecution = 0x000e,
    Tracing = 0x000f,
    AltRequests = 0x0010,
    SyncReplication = 0x0011,
    Collections = 0x0012,
    SnappyEverywhere = 0x0013,
    PreserveExpiry = 0x0014,
    VAttr = 0x0015,
    PointInTimeRecovery = 0x0016,
    CreateAsDeleted = 0x0017,
    SubdocDocumentMacroSupport = 0x0018,
    ReportUnitUsage = 0x001a,
    DedupeNotMyVbucketClustermap = 0x001e,
    ClusterMapChangeNotificationBrief = 0x001f,
    DcpSkipDeletesInInitialBackfill = 0x0026,
}

impl HelloFeature {
    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn bit(self) -> u64 {
        1u64 << (self as u16)
    }
}

/// Compact, lock-free bitmask of HELLO features negotiated on a single connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NegotiatedFeatures(u64);

impl NegotiatedFeatures {
    pub const fn empty() -> Self {
        Self(0)
    }

    pub fn insert_code(&mut self, code: u16) {
        if code < 64 {
            self.0 |= 1u64 << code;
        }
    }

    pub fn insert(&mut self, feature: HelloFeature) {
        self.0 |= feature.bit();
    }

    pub const fn contains(self, feature: HelloFeature) -> bool {
        (self.0 & feature.bit()) != 0
    }

    pub const fn contains_code(self, code: u16) -> bool {
        code < 64 && (self.0 & (1u64 << code)) != 0
    }

    pub fn from_codes(codes: &[u16]) -> Self {
        let mut features = Self::empty();
        for &code in codes {
            features.insert_code(code);
        }
        features
    }
}

/// Memcached / Couchbase packet datatype bitflags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DataType(pub u8);

impl DataType {
    pub const RAW: u8 = 0x00;
    pub const JSON: u8 = 0x01;
    pub const SNAPPY: u8 = 0x02;
    pub const XATTR: u8 = 0x04;

    pub const fn is_json(self) -> bool {
        (self.0 & Self::JSON) != 0
    }

    pub const fn is_snappy(self) -> bool {
        (self.0 & Self::SNAPPY) != 0
    }

    pub const fn has_xattrs(self) -> bool {
        (self.0 & Self::XATTR) != 0
    }

    pub const fn without_snappy(self) -> Self {
        Self(self.0 & !Self::SNAPPY)
    }
}

/// Reason a vBucket DCP stream ended (`DCP_STREAM_END`, `0x55`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamEndReason {
    Ok,
    Closed,
    StateChanged,
    Disconnected,
    TooSlow,
    BackfillFail,
    Rollback,
    FilterEmpty,
    LostPrivileges,
    Other(u32),
}

impl From<u32> for StreamEndReason {
    fn from(flags: u32) -> Self {
        match flags {
            0 => Self::Ok,
            1 => Self::Closed,
            2 => Self::StateChanged,
            3 => Self::Disconnected,
            4 => Self::TooSlow,
            5 => Self::BackfillFail,
            6 => Self::Rollback,
            7 => Self::FilterEmpty,
            8 => Self::LostPrivileges,
            other => Self::Other(other),
        }
    }
}

/// DCP collection/scope system event types (`DCP_SYSTEM_EVENT`, `0x5f`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SystemEventType {
    /// Collection creation or flush (`0` / `BeginCollection`).
    CreateCollection,
    /// Collection drop (`1` / `EndCollection`).
    DropCollection,
    /// Scope creation (`3`).
    CreateScope,
    /// Scope drop (`4`).
    DropScope,
    /// Collection modification (`5`, e.g., TTL or history change; requires `FlatBuffers` opt-in).
    ModifyCollection,
    Unknown(u32),
}

impl From<u32> for SystemEventType {
    fn from(code: u32) -> Self {
        match code {
            0 => Self::CreateCollection,
            1 => Self::DropCollection,
            3 => Self::CreateScope,
            4 => Self::DropScope,
            5 => Self::ModifyCollection,
            other => Self::Unknown(other),
        }
    }
}

/// Commands whose key carries a leading ULEB128 collection ID when `HelloFeature::Collections` is active.
const COLLECTION_ENABLED_TABLE: [bool; 256] = {
    let mut table = [false; 256];
    let ops: [usize; 37] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0e, 0x0f, 0x1c, 0x1d, 0x57, 0x58, 0x59, 0x60,
        0x62, 0x63, 0x83, 0x94, 0x95, 0xa0, 0xa2, 0xa8, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb,
        0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2,
    ];
    let mut i = 0;
    while i < ops.len() {
        table[ops[i]] = true;
        i += 1;
    }
    table
};

/// Returns true if `command` carries a ULEB128 collection ID prefix in its key when collections are negotiated.
#[inline]
pub const fn is_command_collection_enabled(command: u8) -> bool {
    COLLECTION_ENABLED_TABLE[command as usize]
}

/// Returns true if `command` counts toward DCP flow-control buffer acknowledgment (`DCP_BUFFER_ACK`).
///
/// Per Couchbase `flow-control.md`, every server-sent DCP request except `DCP_NOOP` requires
/// flow-control accounting.
#[inline]
pub const fn is_flow_controlled_dcp_command(command: u8) -> bool {
    matches!(
        command,
        cmd::DCP_STREAM_END
            | cmd::DCP_SNAPSHOT_MARKER
            | cmd::DCP_MUTATION
            | cmd::DCP_DELETION
            | cmd::DCP_EXPIRATION
            | cmd::DCP_FLUSH
            | cmd::DCP_SET_VBUCKET_STATE
            | cmd::DCP_SYSTEM_EVENT
            | cmd::DCP_PREPARE
            | cmd::DCP_COMMIT
            | cmd::DCP_ABORT
            | cmd::DCP_SEQNO_ADVANCED
            | cmd::DCP_OSO_SNAPSHOT
            | cmd::DCP_CACHE_TRANSFER
            | cmd::DCP_CACHE_TRANSFER_END
    )
}

/// Returns the byte count to acknowledge in `DCP_BUFFER_ACK` for a server-sent DCP request.
///
/// Accounts for Couchbase MB-46634 where `DCP_PREPARE` (`0x60`) accounts for 2 extra bytes on the
/// producer side (`prepareBaseMsgBytes = 57` vs 55 wire header+extras bytes).
#[inline]
pub const fn flow_control_ack_bytes(command: u8, wire_len: usize) -> usize {
    if !is_flow_controlled_dcp_command(command) {
        return 0;
    }
    if command == cmd::DCP_PREPARE {
        wire_len.saturating_add(2)
    } else {
        wire_len
    }
}
