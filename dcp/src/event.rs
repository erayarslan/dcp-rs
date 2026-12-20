use crate::protocol::opcodes::{DataType, StreamEndReason, SystemEventType};
use std::fmt;

/// Single entry in a vBucket failover log returned by Couchbase Server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailoverEntry {
    pub vb_uuid: u64,
    pub seqno: u64,
}

/// Snapshot marker bitflags returned in `DCP_SNAPSHOT_MARKER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SnapshotFlags(pub u32);

impl SnapshotFlags {
    pub const MEMORY: u32 = 0x01;
    pub const DISK: u32 = 0x02;
    pub const CHECKPOINT: u32 = 0x04;
    pub const ACK: u32 = 0x08;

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
}

/// Document insert or update event (`DCP_MUTATION`, `0x57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationEvent {
    pub vbucket: u16,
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

    /// Strips the leading XATTR section when `datatype` has the XATTR bit set, returning the document body.
    pub fn body_without_xattrs(&self) -> &[u8] {
        if !self.has_xattrs() || self.value.len() < 4 {
            return &self.value;
        }
        let xattr_len =
            u32::from_be_bytes([self.value[0], self.value[1], self.value[2], self.value[3]])
                as usize;
        let offset = 4usize.saturating_add(xattr_len);
        if offset <= self.value.len() {
            &self.value[offset..]
        } else {
            &self.value
        }
    }
}

/// Document deletion event (`DCP_DELETION`, `0x58`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionEvent {
    pub vbucket: u16,
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub cas: u64,
    pub by_seqno: u64,
    pub rev_seqno: u64,
    pub delete_time: u32,
    pub datatype: DataType,
}

impl DeletionEvent {
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }
}

/// Document expiration event (`DCP_EXPIRATION`, `0x59`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpirationEvent {
    pub vbucket: u16,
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
}

/// Snapshot boundary marker (`DCP_SNAPSHOT_MARKER`, `0x56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotMarkerEvent {
    pub vbucket: u16,
    pub start_seqno: u64,
    pub end_seqno: u64,
    pub flags: SnapshotFlags,
    pub max_visible_seqno: Option<u64>,
    pub high_completed_seqno: Option<u64>,
}

/// End-of-stream notification for a vBucket (`DCP_STREAM_END`, `0x55`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamEndEvent {
    pub vbucket: u16,
    pub reason: StreamEndReason,
}

/// Sequence-number advancement notification (`DCP_SEQNO_ADVANCED`, `0x64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeqnoAdvancedEvent {
    pub vbucket: u16,
    pub by_seqno: u64,
}

/// Collection / scope lifecycle system event (`DCP_SYSTEM_EVENT`, `0x5f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemEvent {
    pub vbucket: u16,
    pub by_seqno: u64,
    pub event_type: SystemEventType,
    pub version: u8,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Typed Couchbase DCP stream event delivered to user listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DcpEvent {
    Mutation(MutationEvent),
    Deletion(DeletionEvent),
    Expiration(ExpirationEvent),
    SnapshotMarker(SnapshotMarkerEvent),
    StreamEnd(StreamEndEvent),
    SeqnoAdvanced(SeqnoAdvancedEvent),
    SystemEvent(SystemEvent),
}

impl DcpEvent {
    /// Returns the vBucket ID associated with this event.
    pub const fn vbucket(&self) -> u16 {
        match self {
            Self::Mutation(e) => e.vbucket,
            Self::Deletion(e) => e.vbucket,
            Self::Expiration(e) => e.vbucket,
            Self::SnapshotMarker(e) => e.vbucket,
            Self::StreamEnd(e) => e.vbucket,
            Self::SeqnoAdvanced(e) => e.vbucket,
            Self::SystemEvent(e) => e.vbucket,
        }
    }

    /// Returns the document sequence number when applicable.
    pub const fn seqno(&self) -> Option<u64> {
        match self {
            Self::Mutation(e) => Some(e.by_seqno),
            Self::Deletion(e) => Some(e.by_seqno),
            Self::Expiration(e) => Some(e.by_seqno),
            Self::SeqnoAdvanced(e) => Some(e.by_seqno),
            Self::SystemEvent(e) => Some(e.by_seqno),
            Self::SnapshotMarker(_) | Self::StreamEnd(_) => None,
        }
    }

    /// Returns true if this event is a document data event (mutation, deletion, or expiration).
    pub const fn is_document_event(&self) -> bool {
        matches!(
            self,
            Self::Mutation(_) | Self::Deletion(_) | Self::Expiration(_)
        )
    }
}

impl fmt::Display for DcpEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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
        }
    }
}
