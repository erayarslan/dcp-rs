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
    pub const HELLO: u8 = 0x1f;
    pub const SASL_LIST_MECHS: u8 = 0x20;
    pub const SASL_AUTH: u8 = 0x21;
    pub const SASL_STEP: u8 = 0x22;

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
    pub const DCP_NOOP: u8 = 0x5c;
    pub const DCP_BUFFER_ACK: u8 = 0x5d;
    pub const DCP_CONTROL: u8 = 0x5e;
    pub const DCP_SYSTEM_EVENT: u8 = 0x5f;
    pub const DCP_SEQNO_ADVANCED: u8 = 0x64;

    pub const SELECT_BUCKET: u8 = 0x89;
    pub const OBSERVE: u8 = 0x92;
    pub const GET_CLUSTER_CONFIG: u8 = 0xb5;
    pub const GET_RANDOM: u8 = 0xb6;
    pub const COLLECTIONS_GET_MANIFEST: u8 = 0xba;
    pub const COLLECTIONS_GET_ID: u8 = 0xbb;
}

/// `DCP_OPEN_CONNECTION` flags.
pub mod dcp_open_flags {
    pub const PRODUCER: u32 = 0x0000_0001;
    pub const INCLUDE_XATTRS: u32 = 0x0000_0004;
    pub const NO_VALUE: u32 = 0x0000_0008;
    pub const INCLUDE_DELETE_TIMES: u32 = 0x0000_0020;
}

/// HELLO feature codes negotiated with Couchbase Server.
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
    OpenTracing = 0x0013,
    PreserveExpiry = 0x0014,
    PointInTimeRecovery = 0x0016,
    CreateAsDeleted = 0x0017,
}

impl HelloFeature {
    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn bit(self) -> u32 {
        1u32 << (self as u16)
    }
}

/// Compact, lock-free bitmask of HELLO features negotiated on a single connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NegotiatedFeatures(u32);

impl NegotiatedFeatures {
    pub const fn empty() -> Self {
        Self(0)
    }

    pub fn insert_code(&mut self, code: u16) {
        if code < 32 {
            self.0 |= 1u32 << code;
        }
    }

    pub fn insert(&mut self, feature: HelloFeature) {
        self.0 |= feature.bit();
    }

    pub const fn contains(self, feature: HelloFeature) -> bool {
        (self.0 & feature.bit()) != 0
    }

    pub const fn contains_code(self, code: u16) -> bool {
        code < 32 && (self.0 & (1u32 << code)) != 0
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
    CreateCollection,
    DropCollection,
    FlushCollection,
    CreateScope,
    DropScope,
    Unknown(u32),
}

impl From<u32> for SystemEventType {
    fn from(code: u32) -> Self {
        match code {
            0 => Self::CreateCollection,
            1 => Self::DropCollection,
            2 => Self::FlushCollection,
            3 => Self::CreateScope,
            4 => Self::DropScope,
            other => Self::Unknown(other),
        }
    }
}

/// Commands whose key carries a leading ULEB128 collection ID when `HelloFeature::Collections` is active.
const COLLECTION_ENABLED_TABLE: [bool; 256] = {
    let mut table = [false; 256];
    let ops: [usize; 34] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0e, 0x0f, 0x1c, 0x1d, 0x57, 0x58, 0x59, 0x83,
        0x94, 0x95, 0xa0, 0xa2, 0xa8, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce,
        0xcf, 0xd0, 0xd1, 0xd2,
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
#[inline]
pub const fn is_flow_controlled_dcp_command(command: u8) -> bool {
    matches!(
        command,
        cmd::DCP_STREAM_END
            | cmd::DCP_SNAPSHOT_MARKER
            | cmd::DCP_MUTATION
            | cmd::DCP_DELETION
            | cmd::DCP_EXPIRATION
            | cmd::DCP_SYSTEM_EVENT
            | cmd::DCP_SEQNO_ADVANCED
    )
}
