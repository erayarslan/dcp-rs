use crate::cluster::ClusterConfig;
use crate::error::{DcpError, Result, Status};
use crate::event::{
    AbortEvent, CacheTransferEndEvent, CacheTransferEvent, CacheTransferItem,
    ClusterMapChangedEvent, CommitEvent, DcpEvent, DeletionEvent, ExpirationEvent, FailoverEntry,
    FlushEvent, MutationEvent, OsoSnapshotEvent, PrepareEvent, SeqnoAdvancedEvent,
    SetVBucketStateEvent, SnapshotFlags, SnapshotMarkerEvent, StreamEndEvent, SystemEvent,
    SystemEventMetadata, VBucketSeqno,
};
use crate::protocol::opcodes::{
    DataType, DurabilityLevel, HelloFeature, Magic, NegotiatedFeatures, OsoSnapshotFlags,
    StreamEndReason, SystemEventType, VBucketState, cmd, is_command_collection_enabled, server_cmd,
};
use crate::protocol::uleb128::{decode_uleb128_u32, encode_uleb128_u32};
use std::fmt;
use std::io::{ErrorKind, Read};

/// Fixed Memcached / Couchbase binary packet header size in bytes.
pub const HEADER_LEN: usize = 24;

/// Maximum accepted single packet body size (64 MiB safety cap; Couchbase max doc is 20 MiB).
const MAX_BODY_LEN: usize = 64 * 1024 * 1024;

/// Retains the current frame across socket polling timeouts. Body bytes live
/// in the caller's reusable scratch buffer.
#[derive(Default)]
pub(crate) struct PacketReadState {
    header: [u8; HEADER_LEN],
    pub(crate) bytes_read: usize,
}

fn read_section(
    reader: &mut impl Read,
    mut remaining: &mut [u8],
    progress: &mut usize,
) -> Result<()> {
    while !remaining.is_empty() {
        match reader.read(remaining) {
            Ok(0) => return Err(std::io::Error::from(ErrorKind::UnexpectedEof).into()),
            Ok(n) => {
                *progress += n;
                remaining = &mut remaining[n..];
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Fixed per-item metadata header length in `DCP_CACHE_TRANSFER` (`0x66`).
const CACHE_TRANSFER_PAYLOAD_LEN: usize = 40;

#[cfg(feature = "snappy")]
const MAX_DECOMPRESSED_LEN: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurabilityFrame {
    pub level: u8,
    pub timeout_ms: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedFrame {
    pub frame_type: u8,
    pub body: Vec<u8>,
}

/// Optional flexible framing extras (RFC 0x08 / 0x18 alt-request/response frames).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FramingExtras {
    pub barrier: bool,
    pub durability: Option<DurabilityFrame>,
    pub stream_id: Option<u16>,
    pub open_tracing: Option<Vec<u8>>,
    pub server_duration: Option<u16>,
    pub user_impersonation: Option<Vec<u8>>,
    pub preserve_expiry: bool,
    pub read_units: Option<u16>,
    pub write_units: Option<u16>,
    pub unsupported: Vec<UnsupportedFrame>,
}

impl FramingExtras {
    pub fn is_empty(&self) -> bool {
        !self.barrier
            && self.durability.is_none()
            && self.stream_id.is_none()
            && self.open_tracing.is_none()
            && self.server_duration.is_none()
            && self.user_impersonation.is_none()
            && !self.preserve_expiry
            && self.read_units.is_none()
            && self.write_units.is_none()
            && self.unsupported.is_empty()
    }

    fn encoded_len(&self) -> usize {
        let mut len = 0usize;
        if self.barrier {
            len += 1;
        }
        if let Some(d) = &self.durability {
            len += if d.timeout_ms.is_some() { 4 } else { 2 };
        }
        if self.stream_id.is_some() {
            len += 3;
        }
        if let Some(ctx) = &self.open_tracing {
            len += frame_header_len(3, ctx.len()) + ctx.len();
        }
        if self.server_duration.is_some() {
            len += 3;
        }
        if let Some(user) = &self.user_impersonation {
            len += frame_header_len(4, user.len()) + user.len();
        }
        if self.preserve_expiry {
            len += 1;
        }
        if self.read_units.is_some() {
            len += 3;
        }
        if self.write_units.is_some() {
            len += 3;
        }
        for frame in &self.unsupported {
            len += frame_header_len(frame.frame_type, frame.body.len()) + frame.body.len();
        }
        len
    }
}

/// Low-level Memcached / Couchbase binary protocol packet.
#[derive(Clone, PartialEq, Eq)]
pub struct Packet {
    pub magic: Magic,
    pub command: u8,
    pub datatype: DataType,
    pub status: Status,
    pub vbucket: u16,
    pub opaque: u32,
    pub cas: u64,
    pub collection_id: u32,
    pub key: Vec<u8>,
    pub extras: Vec<u8>,
    pub value: Vec<u8>,
    pub frames: FramingExtras,
    /// Total wire size (`HEADER_LEN + body_len`) populated when decoded from a stream.
    pub wire_len: usize,
}

impl fmt::Debug for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The value may contain a SASL exchange or a full document.
        f.debug_struct("Packet")
            .field("magic", &self.magic)
            .field("command", &self.command)
            .field("datatype", &self.datatype)
            .field("status", &self.status)
            .field("vbucket", &self.vbucket)
            .field("opaque", &self.opaque)
            .field("cas", &self.cas)
            .field("collection_id", &self.collection_id)
            .field("key", &self.key)
            .field("extras", &self.extras)
            .field("value_len", &self.value.len())
            .field("frames", &self.frames)
            .field("wire_len", &self.wire_len)
            .finish()
    }
}

impl Default for Packet {
    fn default() -> Self {
        Self {
            magic: Magic::ClientRequest,
            command: 0,
            datatype: DataType::default(),
            status: Status::Success,
            vbucket: 0,
            opaque: 0,
            cas: 0,
            collection_id: 0,
            key: Vec::new(),
            extras: Vec::new(),
            value: Vec::new(),
            frames: FramingExtras::default(),
            wire_len: 0,
        }
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Packet {{ magic: {:?}, cmd: 0x{:02x}, status: {}, vb: {}, opaque: {}, key: {:?}, value_len: {} }}",
            self.magic,
            self.command,
            self.status,
            self.vbucket,
            self.opaque,
            String::from_utf8_lossy(&self.key),
            self.value.len(),
        )
    }
}

impl Packet {
    /// Constructs a new client request packet with the given command and opaque token.
    pub fn request(command: u8, opaque: u32) -> Self {
        Self {
            magic: Magic::ClientRequest,
            command,
            opaque,
            ..Self::default()
        }
    }

    /// Constructs a new client/server response packet with the given command and opaque token.
    pub fn response(command: u8, opaque: u32, status: Status) -> Self {
        Self {
            magic: Magic::ServerResponse,
            command,
            opaque,
            status,
            ..Self::default()
        }
    }

    /// Reads and decodes a single packet from `reader`, reusing `scratch` to avoid intermediate allocations.
    pub fn read_from<R: Read>(
        reader: &mut R,
        features: NegotiatedFeatures,
        scratch: &mut Vec<u8>,
    ) -> Result<Self> {
        Self::read_incremental(reader, features, scratch, &mut PacketReadState::default())
    }

    pub(crate) fn read_incremental(
        reader: &mut impl Read,
        features: NegotiatedFeatures,
        scratch: &mut Vec<u8>,
        state: &mut PacketReadState,
    ) -> Result<Self> {
        if state.bytes_read < HEADER_LEN {
            read_section(
                reader,
                &mut state.header[state.bytes_read..],
                &mut state.bytes_read,
            )?;
        }
        let header = &state.header;

        let magic = Magic::try_from(header[0])
            .map_err(|raw| DcpError::Protocol(format!("unknown packet magic byte 0x{raw:02x}")))?;
        let command = header[1];
        let ext_len = usize::from(header[4]);
        let datatype = DataType(header[5]);
        let status_or_vb = u16::from_be_bytes([header[6], header[7]]);
        let body_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
        let opaque = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
        let cas = u64::from_be_bytes([
            header[16], header[17], header[18], header[19], header[20], header[21], header[22],
            header[23],
        ]);

        if body_len > MAX_BODY_LEN {
            return Err(DcpError::Protocol(format!(
                "packet body length {body_len} exceeds safety limit {MAX_BODY_LEN}"
            )));
        }

        let (frames_len, key_len) = if magic.has_framing_extras() {
            (usize::from(header[2]), usize::from(header[3]))
        } else {
            (0, usize::from(u16::from_be_bytes([header[2], header[3]])))
        };

        let meta_total = frames_len
            .checked_add(ext_len)
            .and_then(|v| v.checked_add(key_len))
            .ok_or_else(|| DcpError::Protocol("packet section lengths overflow".to_owned()))?;
        if meta_total > body_len {
            return Err(DcpError::Protocol(format!(
                "packet framing+extras+key ({meta_total}) exceeds body length ({body_len})"
            )));
        }

        scratch.resize(body_len, 0);
        read_section(
            reader,
            &mut scratch[state.bytes_read - HEADER_LEN..],
            &mut state.bytes_read,
        )?;
        state.bytes_read = 0;

        let (normalized_magic, vbucket, status) = match magic {
            Magic::ClientRequest | Magic::AltClientRequest => {
                (Magic::ClientRequest, status_or_vb, Status::Success)
            }
            Magic::ServerResponse | Magic::AltServerResponse => {
                (Magic::ServerResponse, 0, Status::from(status_or_vb))
            }
            Magic::ServerRequest => (Magic::ServerRequest, status_or_vb, Status::Success),
            Magic::ClientResponse => (Magic::ClientResponse, 0, Status::from(status_or_vb)),
        };

        let frames = if frames_len > 0 {
            decode_frames(magic, &scratch[..frames_len])?
        } else {
            FramingExtras::default()
        };

        let ext_end = frames_len + ext_len;
        let key_end = ext_end + key_len;

        let extras = scratch[frames_len..ext_end].to_vec();
        let raw_key = &scratch[ext_end..key_end];
        let value = scratch[key_end..body_len].to_vec();

        // Duplex opcodes have a separate namespace (e.g. 0x01 is a cluster
        // notification with a raw bucket name, not a SET document key).
        let (collection_id, key) = if features.contains(HelloFeature::Collections)
            && !matches!(magic, Magic::ServerRequest | Magic::ClientResponse)
        {
            if command == cmd::OBSERVE {
                return Err(DcpError::Protocol(
                    "observe command is not supported when collections are enabled".to_owned(),
                ));
            }
            if !raw_key.is_empty() && is_command_collection_enabled(command) {
                let (cid, consumed) = decode_uleb128_u32(raw_key)?;
                (cid, raw_key[consumed..].to_vec())
            } else {
                (0, raw_key.to_vec())
            }
        } else {
            (0, raw_key.to_vec())
        };

        Ok(Self {
            magic: normalized_magic,
            command,
            datatype,
            status,
            vbucket,
            opaque,
            cas,
            collection_id,
            key,
            extras,
            value,
            frames,
            wire_len: HEADER_LEN + body_len,
        })
    }

    /// Encodes this packet into `out` (clearing `out` first so callers can reuse buffers).
    pub fn encode_into(&self, out: &mut Vec<u8>, features: NegotiatedFeatures) -> Result<()> {
        out.clear();

        let (encoded_key, encoded_extras) = self.encode_collection_fields(features)?;

        let frames_len = self.frames.encoded_len();
        let ext_len = encoded_extras.len();
        let key_len = encoded_key.len();
        let val_len = self.value.len();

        let pkt_magic = if frames_len > 0 || self.magic.has_framing_extras() {
            if frames_len > usize::from(u8::MAX) {
                return Err(DcpError::Protocol(format!(
                    "framing extras length {frames_len} exceeds 255 bytes"
                )));
            }
            if key_len > usize::from(u8::MAX) {
                return Err(DcpError::Protocol(format!(
                    "key length {key_len} exceeds 255 bytes when framing extras are present"
                )));
            }
            match self.magic {
                Magic::ClientRequest | Magic::AltClientRequest => {
                    if !features.contains(HelloFeature::AltRequests) {
                        return Err(DcpError::Protocol(
                            "cannot encode request framing extras without AltRequests feature"
                                .to_owned(),
                        ));
                    }
                    Magic::AltClientRequest
                }
                Magic::ServerResponse | Magic::AltServerResponse => Magic::AltServerResponse,
                other => {
                    return Err(DcpError::Protocol(format!(
                        "framing extras not supported for magic {other:?}"
                    )));
                }
            }
        } else {
            self.magic
        };

        if ext_len > usize::from(u8::MAX) {
            return Err(DcpError::Protocol(format!(
                "extras length {ext_len} exceeds 255 bytes"
            )));
        }
        if key_len > usize::from(u16::MAX) {
            return Err(DcpError::Protocol(format!(
                "key length {key_len} exceeds 65535 bytes"
            )));
        }

        let body_len = frames_len + ext_len + key_len + val_len;
        let body_len_u32 = u32::try_from(body_len).map_err(|_| {
            DcpError::Protocol(format!("packet body length {body_len} overflows u32"))
        })?;

        out.reserve(HEADER_LEN + body_len);
        out.push(pkt_magic.as_u8());
        out.push(self.command);

        if pkt_magic.has_framing_extras() {
            out.push(frames_len as u8);
            out.push(key_len as u8);
        } else {
            out.extend_from_slice(&(key_len as u16).to_be_bytes());
        }

        out.push(ext_len as u8);
        out.push(self.datatype.0);

        match self.magic {
            Magic::ClientRequest | Magic::AltClientRequest | Magic::ServerRequest => {
                if !self.status.is_success() {
                    return Err(DcpError::Protocol(
                        "request packet must not specify non-zero status".to_owned(),
                    ));
                }
                out.extend_from_slice(&self.vbucket.to_be_bytes());
            }
            Magic::ServerResponse | Magic::AltServerResponse | Magic::ClientResponse => {
                if self.vbucket != 0 {
                    return Err(DcpError::Protocol(
                        "response packet must not specify non-zero vbucket".to_owned(),
                    ));
                }
                out.extend_from_slice(&self.status.as_u16().to_be_bytes());
            }
        }

        out.extend_from_slice(&body_len_u32.to_be_bytes());
        out.extend_from_slice(&self.opaque.to_be_bytes());
        out.extend_from_slice(&self.cas.to_be_bytes());

        if frames_len > 0 {
            encode_frames(out, self.magic, &self.frames, features)?;
        }

        out.extend_from_slice(&encoded_extras);
        out.extend_from_slice(&encoded_key);
        out.extend_from_slice(&self.value);
        Ok(())
    }

    /// Convenience helper encoding this packet into a freshly allocated `Vec<u8>`.
    pub fn to_bytes(&self, features: NegotiatedFeatures) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.encode_into(&mut buf, features)?;
        Ok(buf)
    }

    fn encode_collection_fields(&self, features: NegotiatedFeatures) -> Result<(Vec<u8>, Vec<u8>)> {
        if !features.contains(HelloFeature::Collections)
            || matches!(self.magic, Magic::ServerRequest | Magic::ClientResponse)
        {
            if self.collection_id > 0 {
                return Err(DcpError::Protocol(
                    "cannot encode collection_id on this packet without collection support"
                        .to_owned(),
                ));
            }
            return Ok((self.key.clone(), self.extras.clone()));
        }

        if self.command == cmd::OBSERVE {
            return Err(DcpError::Protocol(
                "observe command is not supported when collections are enabled".to_owned(),
            ));
        }

        if is_command_collection_enabled(self.command) {
            let mut key = Vec::with_capacity(self.key.len() + 5);
            encode_uleb128_u32(&mut key, self.collection_id);
            key.extend_from_slice(&self.key);
            Ok((key, self.extras.clone()))
        } else if self.command == cmd::GET_RANDOM && self.magic.is_request() {
            let mut extras = Vec::with_capacity(4 + self.extras.len());
            extras.extend_from_slice(&self.collection_id.to_be_bytes());
            extras.extend_from_slice(&self.extras);
            Ok((self.key.clone(), extras))
        } else if self.collection_id > 0 {
            Err(DcpError::Protocol(format!(
                "cannot encode collection_id on non-collection command 0x{:02x}",
                self.command
            )))
        } else {
            Ok((self.key.clone(), self.extras.clone()))
        }
    }

    /// Parses a failover log response body (`DCP_STREAM_REQUEST` or `DCP_GET_FAILOVER_LOG`).
    pub fn parse_failover_log(&self) -> Result<Vec<FailoverEntry>> {
        if !self.value.len().is_multiple_of(16) {
            return Err(DcpError::Protocol(format!(
                "invalid failover log length {} (must be a multiple of 16)",
                self.value.len()
            )));
        }
        let (chunks, _) = self.value.as_chunks::<16>();
        let mut entries = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let vb_uuid = u64::from_be_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            let seqno = u64::from_be_bytes([
                chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14],
                chunk[15],
            ]);
            entries.push(FailoverEntry { vb_uuid, seqno });
        }
        Ok(entries)
    }

    /// Parses a `GET_ALL_VB_SEQNOS` (`0x48`) response body (`[u16 vbucket][u64 seqno]` pairs).
    pub fn parse_vbucket_seqnos(&self) -> Result<Vec<VBucketSeqno>> {
        if !self.value.len().is_multiple_of(10) {
            return Err(DcpError::Protocol(format!(
                "invalid GET_ALL_VB_SEQNOS length {} (must be a multiple of 10)",
                self.value.len()
            )));
        }
        let (chunks, _) = self.value.as_chunks::<10>();
        let mut out = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let vbucket = u16::from_be_bytes([chunk[0], chunk[1]]);
            let seqno = u64::from_be_bytes([
                chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7], chunk[8], chunk[9],
            ]);
            out.push(VBucketSeqno { vbucket, seqno });
        }
        Ok(out)
    }

    /// Decompresses `self.value` in place when [`DataType::SNAPPY`] is set (e.g. when
    /// [`HelloFeature::SnappyEverywhere`] is negotiated on control/config responses).
    pub fn decompress_value(&mut self) -> Result<()> {
        if !self.datatype.is_snappy() || self.value.is_empty() {
            return Ok(());
        }
        let raw = std::mem::take(&mut self.value);
        let (decompressed, dt) = maybe_decompress(raw, self.datatype, true)?;
        self.value = decompressed;
        self.datatype = dt;
        Ok(())
    }

    /// Decodes a server-initiated duplex `ClustermapChangeNotification` (`Magic::ServerRequest`,
    /// opcode `0x01`) packet into a [`ClusterMapChangedEvent`].
    ///
    /// Supports both legacy 4-byte (`u32` rev) and modern 16-byte (`i64` epoch + `i64` rev) extras,
    /// and transparently decompresses Snappy-compressed cluster map payloads.
    pub fn into_clustermap_change_notification(mut self) -> Result<ClusterMapChangedEvent> {
        if self.magic != Magic::ServerRequest
            || self.command != server_cmd::CLUSTERMAP_CHANGE_NOTIFICATION
        {
            return Err(DcpError::Protocol(format!(
                "expected ServerRequest ClustermapChangeNotification, got {:?} 0x{:02x}",
                self.magic, self.command
            )));
        }

        let (rev_epoch, rev) = match self.extras.len() {
            4 => (0i64, i64::from(read_be_u32(&self.extras, 0)?)),
            16 => (
                i64::from_be_bytes(self.extras[0..8].try_into().unwrap_or([0; 8])),
                i64::from_be_bytes(self.extras[8..16].try_into().unwrap_or([0; 8])),
            ),
            len => {
                return Err(DcpError::Protocol(format!(
                    "ClustermapChangeNotification unexpected extras length {len} (expected 4 or 16)"
                )));
            }
        };

        let bucket = String::from_utf8_lossy(&self.key).into_owned();
        let config = if self.value.is_empty() {
            None
        } else {
            self.decompress_value()?;
            Some(ClusterConfig::from_json_slice(&self.value)?)
        };

        Ok(ClusterMapChangedEvent {
            bucket,
            rev_epoch,
            rev,
            config,
        })
    }

    /// Converts a server-sent DCP stream packet into a typed [`DcpEvent`].
    ///
    /// Returns `Ok(None)` if this packet is not a stream event opcode.
    pub fn into_dcp_event(self, decompress_snappy: bool) -> Result<Option<DcpEvent>> {
        match self.command {
            cmd::DCP_MUTATION => self.decode_mutation(decompress_snappy).map(Some),
            cmd::DCP_DELETION => self.decode_deletion(decompress_snappy).map(Some),
            cmd::DCP_EXPIRATION => self.decode_expiration(decompress_snappy).map(Some),
            cmd::DCP_SNAPSHOT_MARKER => self.decode_snapshot_marker().map(Some),
            cmd::DCP_STREAM_END => self.decode_stream_end().map(Some),
            cmd::DCP_SEQNO_ADVANCED => self.decode_seqno_advanced().map(Some),
            cmd::DCP_SYSTEM_EVENT => self.decode_system_event().map(Some),
            cmd::DCP_PREPARE => self.decode_prepare(decompress_snappy).map(Some),
            cmd::DCP_COMMIT => self.decode_commit().map(Some),
            cmd::DCP_ABORT => self.decode_abort().map(Some),
            cmd::DCP_OSO_SNAPSHOT => self.decode_oso_snapshot().map(Some),
            cmd::DCP_FLUSH => Ok(Some(DcpEvent::Flush(FlushEvent {
                vbucket: self.vbucket,
                stream_id: self.frames.stream_id,
            }))),
            cmd::DCP_SET_VBUCKET_STATE => self.decode_set_vbucket_state().map(Some),
            cmd::DCP_CACHE_TRANSFER => self.decode_cache_transfer(decompress_snappy).map(Some),
            cmd::DCP_CACHE_TRANSFER_END => {
                Ok(Some(DcpEvent::CacheTransferEnd(CacheTransferEndEvent {
                    vbucket: self.vbucket,
                    stream_id: self.frames.stream_id,
                })))
            }
            _ => Ok(None),
        }
    }

    fn decode_mutation(self, decompress_snappy: bool) -> Result<DcpEvent> {
        if self.extras.len() < 31 {
            return Err(DcpError::Protocol(format!(
                "DCP_MUTATION extras too short: {} bytes (expected >= 31)",
                self.extras.len()
            )));
        }
        let by_seqno = read_be_u64(&self.extras, 0)?;
        let rev_seqno = read_be_u64(&self.extras, 8)?;
        let flags = read_be_u32(&self.extras, 16)?;
        let expiration = read_be_u32(&self.extras, 20)?;
        let lock_time = read_be_u32(&self.extras, 24)?;
        let nmeta = usize::from(read_be_u16(&self.extras, 28)?);
        let nru = self.extras[30];

        let (raw_value, ext_meta) = split_ext_meta(self.value, nmeta)?;
        let (value, datatype) = maybe_decompress(raw_value, self.datatype, decompress_snappy)?;

        Ok(DcpEvent::Mutation(MutationEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            collection_id: self.collection_id,
            key: self.key,
            value,
            cas: self.cas,
            by_seqno,
            rev_seqno,
            flags,
            expiration,
            lock_time,
            datatype,
            nru,
            ext_meta,
        }))
    }

    fn decode_deletion(self, decompress_snappy: bool) -> Result<DcpEvent> {
        if self.extras.len() < 18 {
            return Err(DcpError::Protocol(format!(
                "DCP_DELETION extras too short: {} bytes (expected >= 18)",
                self.extras.len()
            )));
        }
        let by_seqno = read_be_u64(&self.extras, 0)?;
        let rev_seqno = read_be_u64(&self.extras, 8)?;
        let (delete_time, nmeta) = if self.extras.len() >= 21 {
            (read_be_u32(&self.extras, 16)?, 0usize)
        } else {
            (0u32, usize::from(read_be_u16(&self.extras, 16)?))
        };

        let (raw_value, ext_meta) = split_ext_meta(self.value, nmeta)?;
        let (value, datatype) = maybe_decompress(raw_value, self.datatype, decompress_snappy)?;

        Ok(DcpEvent::Deletion(DeletionEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            collection_id: self.collection_id,
            key: self.key,
            value,
            cas: self.cas,
            by_seqno,
            rev_seqno,
            delete_time,
            datatype,
            ext_meta,
        }))
    }

    fn decode_expiration(self, decompress_snappy: bool) -> Result<DcpEvent> {
        if self.extras.len() < 18 {
            return Err(DcpError::Protocol(format!(
                "DCP_EXPIRATION extras too short: {} bytes (expected >= 18)",
                self.extras.len()
            )));
        }
        let by_seqno = read_be_u64(&self.extras, 0)?;
        let rev_seqno = read_be_u64(&self.extras, 8)?;
        let delete_time = if self.extras.len() >= 20 {
            read_be_u32(&self.extras, 16)?
        } else {
            0
        };

        let (value, datatype) = maybe_decompress(self.value, self.datatype, decompress_snappy)?;

        Ok(DcpEvent::Expiration(ExpirationEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            collection_id: self.collection_id,
            key: self.key,
            value,
            cas: self.cas,
            by_seqno,
            rev_seqno,
            delete_time,
            datatype,
        }))
    }

    fn decode_snapshot_marker(self) -> Result<DcpEvent> {
        if self.extras.len() >= 20 {
            // Snapshot Marker V1
            let start_seqno = read_be_u64(&self.extras, 0)?;
            let end_seqno = read_be_u64(&self.extras, 8)?;
            let flags = SnapshotFlags(read_be_u32(&self.extras, 16)?);
            return Ok(DcpEvent::SnapshotMarker(SnapshotMarkerEvent {
                vbucket: self.vbucket,
                stream_id: self.frames.stream_id,
                start_seqno,
                end_seqno,
                flags,
                max_visible_seqno: None,
                high_completed_seqno: None,
                purge_seqno: None,
                high_prepared_seqno: None,
            }));
        }

        if self.extras.len() == 1 {
            // Snapshot Marker V2.x:
            //   version 0x00 => V2.0 (36 bytes: start, end, flags, max_visible_seqno, high_completed_seqno)
            //   version 0x02 => V2.2 (52 bytes: V2.0 + purge_seqno, high_prepared_seqno)
            //   version 0x01 => removed from spec (tolerated gracefully if value >= 20 bytes)
            let version = self.extras[0];
            if !matches!(version, 0..=2) {
                return Err(DcpError::Protocol(format!(
                    "unsupported DCP_SNAPSHOT_MARKER v2 version byte 0x{version:02x}"
                )));
            }
            let min_len = match version {
                2 => 52,
                0 => 36,
                _ => 20,
            };
            if self.value.len() < min_len {
                return Err(DcpError::Protocol(format!(
                    "DCP_SNAPSHOT_MARKER v2.{version} value too short: {} bytes (expected >= {min_len})",
                    self.value.len()
                )));
            }
            let start_seqno = read_be_u64(&self.value, 0)?;
            let end_seqno = read_be_u64(&self.value, 8)?;
            let flags = SnapshotFlags(read_be_u32(&self.value, 16)?);
            let max_visible_seqno = if self.value.len() >= 28 {
                Some(read_be_u64(&self.value, 20)?)
            } else {
                None
            };
            let high_completed_seqno = if self.value.len() >= 36 {
                Some(read_be_u64(&self.value, 28)?)
            } else {
                None
            };
            let purge_seqno = if self.value.len() >= 44 {
                Some(read_be_u64(&self.value, 36)?)
            } else {
                None
            };
            let high_prepared_seqno = if self.value.len() >= 52 {
                Some(read_be_u64(&self.value, 44)?)
            } else {
                None
            };
            return Ok(DcpEvent::SnapshotMarker(SnapshotMarkerEvent {
                vbucket: self.vbucket,
                stream_id: self.frames.stream_id,
                start_seqno,
                end_seqno,
                flags,
                max_visible_seqno,
                high_completed_seqno,
                purge_seqno,
                high_prepared_seqno,
            }));
        }

        Err(DcpError::Protocol(format!(
            "unrecognized DCP_SNAPSHOT_MARKER format (extras len {}, value len {})",
            self.extras.len(),
            self.value.len()
        )))
    }

    fn decode_stream_end(self) -> Result<DcpEvent> {
        if self.extras.len() < 4 {
            return Err(DcpError::Protocol(format!(
                "DCP_STREAM_END extras too short: {} bytes (expected 4)",
                self.extras.len()
            )));
        }
        let reason = StreamEndReason::from(read_be_u32(&self.extras, 0)?);
        Ok(DcpEvent::StreamEnd(StreamEndEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            reason,
        }))
    }

    fn decode_seqno_advanced(self) -> Result<DcpEvent> {
        if self.extras.len() < 8 {
            return Err(DcpError::Protocol(format!(
                "DCP_SEQNO_ADVANCED extras too short: {} bytes (expected 8)",
                self.extras.len()
            )));
        }
        let by_seqno = read_be_u64(&self.extras, 0)?;
        Ok(DcpEvent::SeqnoAdvanced(SeqnoAdvancedEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            by_seqno,
        }))
    }

    fn decode_system_event(self) -> Result<DcpEvent> {
        if self.extras.len() < 13 {
            return Err(DcpError::Protocol(format!(
                "DCP_SYSTEM_EVENT extras too short: {} bytes (expected >= 13)",
                self.extras.len()
            )));
        }
        let by_seqno = read_be_u64(&self.extras, 0)?;
        let event_type = SystemEventType::from(read_be_u32(&self.extras, 8)?);
        let version = self.extras[12];
        let metadata = parse_system_event_metadata(event_type, version, &self.value)?;

        Ok(DcpEvent::SystemEvent(SystemEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            by_seqno,
            event_type,
            version,
            key: self.key,
            value: self.value,
            metadata,
        }))
    }

    fn decode_prepare(self, decompress_snappy: bool) -> Result<DcpEvent> {
        if self.extras.len() < 31 {
            return Err(DcpError::Protocol(format!(
                "DCP_PREPARE extras too short: {} bytes (expected >= 31)",
                self.extras.len()
            )));
        }
        let by_seqno = read_be_u64(&self.extras, 0)?;
        let rev_seqno = read_be_u64(&self.extras, 8)?;
        let flags = read_be_u32(&self.extras, 16)?;
        let expiration = read_be_u32(&self.extras, 20)?;
        let lock_time = read_be_u32(&self.extras, 24)?;
        let nru = self.extras[28];
        let deleted = self.extras[29] != 0;
        let durability = DurabilityLevel::from(self.extras[30]);

        let (value, datatype) = maybe_decompress(self.value, self.datatype, decompress_snappy)?;

        Ok(DcpEvent::Prepare(PrepareEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            collection_id: self.collection_id,
            key: self.key,
            value,
            cas: self.cas,
            by_seqno,
            rev_seqno,
            flags,
            expiration,
            lock_time,
            datatype,
            nru,
            deleted,
            durability,
        }))
    }

    fn decode_commit(self) -> Result<DcpEvent> {
        if self.extras.len() < 16 {
            return Err(DcpError::Protocol(format!(
                "DCP_COMMIT extras too short: {} bytes (expected 16)",
                self.extras.len()
            )));
        }
        let prepared_seqno = read_be_u64(&self.extras, 0)?;
        let commit_seqno = read_be_u64(&self.extras, 8)?;
        Ok(DcpEvent::Commit(CommitEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            collection_id: self.collection_id,
            key: self.key,
            prepared_seqno,
            commit_seqno,
        }))
    }

    fn decode_abort(self) -> Result<DcpEvent> {
        if self.extras.len() < 16 {
            return Err(DcpError::Protocol(format!(
                "DCP_ABORT extras too short: {} bytes (expected 16)",
                self.extras.len()
            )));
        }
        let prepared_seqno = read_be_u64(&self.extras, 0)?;
        let abort_seqno = read_be_u64(&self.extras, 8)?;
        Ok(DcpEvent::Abort(AbortEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            collection_id: self.collection_id,
            key: self.key,
            prepared_seqno,
            abort_seqno,
        }))
    }

    fn decode_oso_snapshot(self) -> Result<DcpEvent> {
        if self.extras.len() < 4 {
            return Err(DcpError::Protocol(format!(
                "DCP_OSO_SNAPSHOT extras too short: {} bytes (expected 4)",
                self.extras.len()
            )));
        }
        let flags = OsoSnapshotFlags::from(read_be_u32(&self.extras, 0)?);
        Ok(DcpEvent::OsoSnapshot(OsoSnapshotEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            flags,
        }))
    }

    fn decode_set_vbucket_state(self) -> Result<DcpEvent> {
        if self.extras.is_empty() {
            return Err(DcpError::Protocol(
                "DCP_SET_VBUCKET_STATE missing 1-byte state extra".to_owned(),
            ));
        }
        let state = VBucketState::from(self.extras[0]);
        Ok(DcpEvent::SetVBucketState(SetVBucketStateEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            state,
            metadata: self.value,
        }))
    }

    fn decode_cache_transfer(self, decompress_snappy: bool) -> Result<DcpEvent> {
        if self.value.len() < CACHE_TRANSFER_PAYLOAD_LEN + 2 {
            return Err(DcpError::Protocol(format!(
                "DCP_CACHE_TRANSFER body too short: {} bytes (minimum {})",
                self.value.len(),
                CACHE_TRANSFER_PAYLOAD_LEN + 2
            )));
        }

        let mut items = Vec::new();
        let mut pos = 0usize;
        while pos < self.value.len() {
            if self.value.len() - pos < CACHE_TRANSFER_PAYLOAD_LEN {
                return Err(DcpError::Protocol(format!(
                    "truncated DCP_CACHE_TRANSFER header at offset {pos}"
                )));
            }
            let hdr = &self.value[pos..pos + CACHE_TRANSFER_PAYLOAD_LEN];
            let cas = read_be_u64(hdr, 0)?;
            let by_seqno = read_be_u64(hdr, 8)?;
            let rev_seqno = read_be_u64(hdr, 16)?;
            let value_len = read_be_u32(hdr, 24)? as usize;
            let flags = read_be_u32(hdr, 28)?;
            let expiration = read_be_u32(hdr, 32)?;
            let key_len = usize::from(read_be_u16(hdr, 36)?);
            let raw_datatype = DataType(hdr[38]);
            let cache_hint = hdr[39];

            if key_len < 2 {
                return Err(DcpError::Protocol(format!(
                    "invalid DCP_CACHE_TRANSFER key_len {key_len} (minimum 2)"
                )));
            }

            let record_len = CACHE_TRANSFER_PAYLOAD_LEN
                .checked_add(key_len)
                .and_then(|n| n.checked_add(value_len))
                .ok_or_else(|| {
                    DcpError::Protocol(
                        "DCP_CACHE_TRANSFER record length overflows usize".to_owned(),
                    )
                })?;
            if self.value.len() - pos < record_len {
                return Err(DcpError::Protocol(format!(
                    "truncated DCP_CACHE_TRANSFER item at offset {pos}: need {record_len} bytes, have {}",
                    self.value.len() - pos
                )));
            }

            let key_start = pos + CACHE_TRANSFER_PAYLOAD_LEN;
            let val_start = key_start + key_len;
            let raw_key = &self.value[key_start..val_start];
            let (collection_id, consumed) = decode_uleb128_u32(raw_key)?;
            let key = raw_key[consumed..].to_vec();

            let raw_val = self.value[val_start..val_start + value_len].to_vec();
            let (value, datatype) = maybe_decompress(raw_val, raw_datatype, decompress_snappy)?;

            items.push(CacheTransferItem {
                collection_id,
                key,
                value,
                cas,
                by_seqno,
                rev_seqno,
                flags,
                expiration,
                datatype,
                cache_hint,
            });
            pos += record_len;
        }

        Ok(DcpEvent::CacheTransfer(CacheTransferEvent {
            vbucket: self.vbucket,
            stream_id: self.frames.stream_id,
            items,
        }))
    }
}

fn split_ext_meta(mut value: Vec<u8>, nmeta: usize) -> Result<(Vec<u8>, Vec<u8>)> {
    if nmeta == 0 {
        return Ok((value, Vec::new()));
    }
    if nmeta > value.len() {
        return Err(DcpError::Protocol(format!(
            "extended metadata size {nmeta} exceeds packet value length {}",
            value.len()
        )));
    }
    let ext_meta = value.split_off(value.len() - nmeta);
    Ok((value, ext_meta))
}

fn parse_system_event_metadata(
    event_type: SystemEventType,
    version: u8,
    value: &[u8],
) -> Result<Option<SystemEventMetadata>> {
    // Version 2 payloads are FlatBuffers binary blobs (preserved raw in `SystemEvent::value`).
    if version >= 2 || value.is_empty() {
        return Ok(None);
    }

    match (event_type, version) {
        (SystemEventType::CreateCollection | SystemEventType::DropCollection, 0)
            if value.len() >= 16 =>
        {
            Ok(Some(SystemEventMetadata {
                manifest_uid: read_be_u64(value, 0)?,
                scope_id: read_be_u32(value, 8)?,
                collection_id: Some(read_be_u32(value, 12)?),
                max_ttl: None,
            }))
        }
        (SystemEventType::CreateCollection, 1) if value.len() >= 20 => {
            Ok(Some(SystemEventMetadata {
                manifest_uid: read_be_u64(value, 0)?,
                scope_id: read_be_u32(value, 8)?,
                collection_id: Some(read_be_u32(value, 12)?),
                max_ttl: Some(read_be_u32(value, 16)?),
            }))
        }
        (SystemEventType::CreateScope | SystemEventType::DropScope, 0) if value.len() >= 12 => {
            Ok(Some(SystemEventMetadata {
                manifest_uid: read_be_u64(value, 0)?,
                scope_id: read_be_u32(value, 8)?,
                collection_id: None,
                max_ttl: None,
            }))
        }
        _ => Ok(None),
    }
}

fn read_be_u16(buf: &[u8], offset: usize) -> Result<u16> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or_else(|| DcpError::Protocol("unexpected end of buffer reading u16".to_owned()))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_be_u32(buf: &[u8], offset: usize) -> Result<u32> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| DcpError::Protocol("unexpected end of buffer reading u32".to_owned()))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_u64(buf: &[u8], offset: usize) -> Result<u64> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or_else(|| DcpError::Protocol("unexpected end of buffer reading u64".to_owned()))?;
    Ok(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn frame_header_len(frame_type: u8, body_len: usize) -> usize {
    1 + usize::from(frame_type >= 15) + usize::from(body_len >= 15)
}

fn write_frame_header(out: &mut Vec<u8>, frame_type: u8, body_len: usize) -> Result<()> {
    if body_len > 270 {
        return Err(DcpError::Protocol(format!(
            "frame body length {body_len} exceeds binary framing limit (270)"
        )));
    }
    let id_nibble = frame_type.min(15);
    let len_nibble = body_len.min(15) as u8;
    out.push((id_nibble << 4) | len_nibble);
    if frame_type >= 15 {
        out.push(frame_type - 15);
    }
    if body_len >= 15 {
        out.push((body_len - 15) as u8);
    }
    Ok(())
}

fn decode_frames(magic: Magic, frames_buf: &[u8]) -> Result<FramingExtras> {
    let mut frames = FramingExtras::default();
    let mut pos = 0usize;

    while pos < frames_buf.len() {
        let header = frames_buf[pos];
        pos += 1;

        let mut frame_type = (header & 0xf0) >> 4;
        if frame_type == 15 {
            let ext = *frames_buf.get(pos).ok_or_else(|| {
                DcpError::Protocol("truncated extended frame type byte".to_owned())
            })?;
            pos += 1;
            frame_type = 15u8
                .checked_add(ext)
                .ok_or_else(|| DcpError::Protocol("extended frame type overflows u8".to_owned()))?;
        }

        let mut frame_len = usize::from(header & 0x0f);
        if frame_len == 15 {
            let ext = *frames_buf.get(pos).ok_or_else(|| {
                DcpError::Protocol("truncated extended frame length byte".to_owned())
            })?;
            pos += 1;
            frame_len = 15 + usize::from(ext);
        }

        let body = frames_buf.get(pos..pos + frame_len).ok_or_else(|| {
            DcpError::Protocol(format!(
                "frame body ({frame_len} bytes at offset {pos}) exceeds framing extras ({})",
                frames_buf.len()
            ))
        })?;
        pos += frame_len;

        match magic {
            Magic::AltClientRequest => decode_req_frame(&mut frames, frame_type, body)?,
            Magic::AltServerResponse => decode_res_frame(&mut frames, frame_type, body)?,
            other => {
                return Err(DcpError::Protocol(format!(
                    "unexpected magic {other:?} while decoding frames"
                )));
            }
        }
    }

    Ok(frames)
}

fn decode_req_frame(frames: &mut FramingExtras, frame_type: u8, body: &[u8]) -> Result<()> {
    match (frame_type, body.len()) {
        (0, 0) => frames.barrier = true,
        (1, 1) => {
            frames.durability = Some(DurabilityFrame {
                level: body[0],
                timeout_ms: None,
            });
        }
        (1, 3) => {
            frames.durability = Some(DurabilityFrame {
                level: body[0],
                timeout_ms: Some(read_be_u16(body, 1)?),
            });
        }
        (2, 2) => frames.stream_id = Some(read_be_u16(body, 0)?),
        (3, _) => frames.open_tracing = Some(body.to_vec()),
        (4, _) => frames.user_impersonation = Some(body.to_vec()),
        (5, 0) => frames.preserve_expiry = true,
        _ => frames.unsupported.push(UnsupportedFrame {
            frame_type,
            body: body.to_vec(),
        }),
    }
    Ok(())
}

fn decode_res_frame(frames: &mut FramingExtras, frame_type: u8, body: &[u8]) -> Result<()> {
    match (frame_type, body.len()) {
        (0, 2) => frames.server_duration = Some(read_be_u16(body, 0)?),
        (1, 2) => frames.read_units = Some(read_be_u16(body, 0)?),
        (2, 2) => frames.write_units = Some(read_be_u16(body, 0)?),
        _ => frames.unsupported.push(UnsupportedFrame {
            frame_type,
            body: body.to_vec(),
        }),
    }
    Ok(())
}

fn encode_frames(
    out: &mut Vec<u8>,
    magic: Magic,
    frames: &FramingExtras,
    features: NegotiatedFeatures,
) -> Result<()> {
    if frames.barrier {
        ensure_req_frame(magic, "barrier")?;
        write_frame_header(out, 0, 0)?;
    }

    if let Some(dur) = &frames.durability {
        ensure_req_frame(magic, "durability")?;
        if !features.contains(HelloFeature::SyncReplication) {
            return Err(DcpError::Protocol(
                "cannot encode durability frame without SyncReplication feature".to_owned(),
            ));
        }
        if let Some(timeout) = dur.timeout_ms {
            write_frame_header(out, 1, 3)?;
            out.push(dur.level);
            out.extend_from_slice(&timeout.to_be_bytes());
        } else {
            write_frame_header(out, 1, 1)?;
            out.push(dur.level);
        }
    }

    if let Some(stream_id) = frames.stream_id {
        ensure_req_frame(magic, "stream_id")?;
        write_frame_header(out, 2, 2)?;
        out.extend_from_slice(&stream_id.to_be_bytes());
    }

    if let Some(ctx) = &frames.open_tracing {
        ensure_req_frame(magic, "open_tracing")?;
        if !features.contains(HelloFeature::Tracing) {
            return Err(DcpError::Protocol(
                "cannot encode open_tracing frame without Tracing feature".to_owned(),
            ));
        }
        write_frame_header(out, 3, ctx.len())?;
        out.extend_from_slice(ctx);
    }

    if let Some(user) = &frames.user_impersonation {
        ensure_req_frame(magic, "user_impersonation")?;
        write_frame_header(out, 4, user.len())?;
        out.extend_from_slice(user);
    }

    if frames.preserve_expiry {
        ensure_req_frame(magic, "preserve_expiry")?;
        if !features.contains(HelloFeature::PreserveExpiry) {
            return Err(DcpError::Protocol(
                "cannot encode preserve_expiry frame without PreserveExpiry feature".to_owned(),
            ));
        }
        write_frame_header(out, 5, 0)?;
    }

    if let Some(dur) = frames.server_duration {
        ensure_res_frame(magic, "server_duration")?;
        if !features.contains(HelloFeature::Tracing) {
            return Err(DcpError::Protocol(
                "cannot encode server_duration frame without Tracing feature".to_owned(),
            ));
        }
        write_frame_header(out, 0, 2)?;
        out.extend_from_slice(&dur.to_be_bytes());
    }

    if let Some(ru) = frames.read_units {
        ensure_res_frame(magic, "read_units")?;
        write_frame_header(out, 1, 2)?;
        out.extend_from_slice(&ru.to_be_bytes());
    }

    if let Some(wu) = frames.write_units {
        ensure_res_frame(magic, "write_units")?;
        write_frame_header(out, 2, 2)?;
        out.extend_from_slice(&wu.to_be_bytes());
    }

    for frame in &frames.unsupported {
        write_frame_header(out, frame.frame_type, frame.body.len())?;
        out.extend_from_slice(&frame.body);
    }

    Ok(())
}

fn ensure_req_frame(magic: Magic, name: &str) -> Result<()> {
    if matches!(magic, Magic::ClientRequest | Magic::AltClientRequest) {
        Ok(())
    } else {
        Err(DcpError::Protocol(format!(
            "cannot encode {name} frame in non-request packet"
        )))
    }
}

fn ensure_res_frame(magic: Magic, name: &str) -> Result<()> {
    if matches!(magic, Magic::ServerResponse | Magic::AltServerResponse) {
        Ok(())
    } else {
        Err(DcpError::Protocol(format!(
            "cannot encode {name} frame in non-response packet"
        )))
    }
}

/// Decompresses a Snappy-compressed document blob when enabled.
///
/// Per Couchbase `Document.md` and `kv_engine/xattr/utils.cc`, when both `SNAPPY` and `XATTR`
/// datatype bits are set, the *entire* blob (`[4B xattr_len][xattrs][body]`) is compressed as a
/// single Snappy stream; therefore Snappy inflation always happens first.
#[cfg(feature = "snappy")]
fn maybe_decompress(
    value: Vec<u8>,
    datatype: DataType,
    decompress: bool,
) -> Result<(Vec<u8>, DataType)> {
    if !decompress || !datatype.is_snappy() || value.is_empty() {
        return Ok((value, datatype));
    }

    let decompressed = decompress_snappy_checked(&value)?;
    Ok((decompressed, datatype.without_snappy()))
}

#[cfg(feature = "snappy")]
fn decompress_snappy_checked(input: &[u8]) -> Result<Vec<u8>> {
    let expected = snap::raw::decompress_len(input)
        .map_err(|e| DcpError::Decompression(format!("invalid snappy header: {e}")))?;
    if expected > MAX_DECOMPRESSED_LEN {
        return Err(DcpError::Decompression(format!(
            "snappy payload expands to {expected} bytes (limit {MAX_DECOMPRESSED_LEN})"
        )));
    }
    snap::raw::Decoder::new()
        .decompress_vec(input)
        .map_err(|e| DcpError::Decompression(format!("snappy decode failed: {e}")))
}

#[cfg(not(feature = "snappy"))]
#[allow(clippy::unnecessary_wraps)]
fn maybe_decompress(
    value: Vec<u8>,
    datatype: DataType,
    _decompress: bool,
) -> Result<(Vec<u8>, DataType)> {
    Ok((value, datatype))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn all_features() -> NegotiatedFeatures {
        let mut f = NegotiatedFeatures::empty();
        f.insert(HelloFeature::Collections);
        f.insert(HelloFeature::AltRequests);
        f.insert(HelloFeature::SyncReplication);
        f.insert(HelloFeature::PreserveExpiry);
        f.insert(HelloFeature::Tracing);
        f.insert(HelloFeature::Snappy);
        f.insert(HelloFeature::DcpSkipDeletesInInitialBackfill);
        f
    }

    #[test]
    fn incremental_read_resumes_after_header_and_body_timeouts() {
        struct Timeout;
        impl Read for Timeout {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(ErrorKind::TimedOut.into())
            }
        }
        let features = all_features();
        let mut pkt = Packet::request(cmd::DCP_MUTATION, 42);
        pkt.collection_id = 256;
        pkt.key = b"document".to_vec();
        pkt.value = b"some data".to_vec();
        let bytes = pkt.to_bytes(features).unwrap();
        let mut state = PacketReadState::default();
        let mut scratch = Vec::new();
        for chunk in [&bytes[..8], &bytes[8..HEADER_LEN + 2]] {
            let mut reader = chunk.chain(Timeout);
            let err = Packet::read_incremental(&mut reader, features, &mut scratch, &mut state)
                .unwrap_err();
            assert!(matches!(err, DcpError::Io(e) if e.kind() == ErrorKind::TimedOut));
        }
        let mut rest = bytes[HEADER_LEN + 2..].chain(bytes.as_slice());
        pkt.wire_len = bytes.len();
        for _ in 0..2 {
            assert_eq!(
                Packet::read_incremental(&mut rest, features, &mut scratch, &mut state).unwrap(),
                pkt
            );
        }
    }

    #[test]
    fn duplex_bucket_name_is_never_collection_prefixed() {
        let push = Packet {
            magic: Magic::ServerRequest,
            command: server_cmd::CLUSTERMAP_CHANGE_NOTIFICATION,
            key: b"shop".to_vec(),
            extras: 1u32.to_be_bytes().to_vec(),
            ..Packet::default()
        };
        let wire = push.to_bytes(NegotiatedFeatures::empty()).unwrap();
        assert_eq!(push.to_bytes(all_features()).unwrap(), wire);
        let decoded =
            Packet::read_from(&mut wire.as_slice(), all_features(), &mut Vec::new()).unwrap();
        assert_eq!(
            decoded
                .into_clustermap_change_notification()
                .unwrap()
                .bucket,
            "shop"
        );
    }

    #[test]
    fn roundtrip_collection_id_multibyte_key() {
        let features = all_features();
        assert!(features.contains(HelloFeature::DcpSkipDeletesInInitialBackfill));

        let pkt = Packet {
            magic: Magic::ClientRequest,
            command: cmd::DCP_MUTATION,
            datatype: DataType(DataType::JSON),
            vbucket: 77,
            opaque: 1234,
            cas: 0xdead_beef_cafe_babe,
            collection_id: 300,
            key: b"order::42".to_vec(),
            extras: vec![1u8; 31],
            value: br#"{"ok":true}"#.to_vec(),
            ..Packet::default()
        };

        let wire = pkt.to_bytes(features).unwrap();
        let mut scratch = Vec::new();
        let decoded = Packet::read_from(&mut Cursor::new(&wire), features, &mut scratch).unwrap();
        assert_eq!(decoded.collection_id, 300);
        assert_eq!(decoded.key, b"order::42");
        assert_eq!(decoded.value, br#"{"ok":true}"#);
        assert_eq!(decoded.vbucket, 77);
        assert_eq!(decoded.cas, 0xdead_beef_cafe_babe);
        assert_eq!(decoded.wire_len, wire.len());
    }

    #[test]
    fn roundtrip_request_and_response_framing_extras() {
        let features = all_features();

        let req = Packet {
            magic: Magic::ClientRequest,
            command: cmd::DCP_MUTATION,
            vbucket: 3,
            opaque: 7,
            collection_id: 9,
            key: b"k".to_vec(),
            extras: vec![0u8; 31],
            value: b"v".to_vec(),
            frames: FramingExtras {
                barrier: true,
                durability: Some(DurabilityFrame {
                    level: 2,
                    timeout_ms: Some(2500),
                }),
                stream_id: Some(42),
                open_tracing: Some(vec![0xaa; 20]),
                user_impersonation: Some(b"alice".to_vec()),
                preserve_expiry: true,
                ..FramingExtras::default()
            },
            ..Packet::default()
        };
        let wire = req.to_bytes(features).unwrap();
        assert_eq!(wire[0], Magic::AltClientRequest.as_u8());
        let mut scratch = Vec::new();
        let dec = Packet::read_from(&mut Cursor::new(&wire), features, &mut scratch).unwrap();
        assert_eq!(dec.frames, req.frames);
        assert_eq!(dec.collection_id, 9);
        assert_eq!(dec.key, b"k");

        let res = Packet {
            magic: Magic::ServerResponse,
            command: cmd::HELLO,
            status: Status::Success,
            opaque: 8,
            frames: FramingExtras {
                server_duration: Some(120),
                read_units: Some(4),
                write_units: Some(2),
                ..FramingExtras::default()
            },
            ..Packet::default()
        };
        let wire = res.to_bytes(features).unwrap();
        assert_eq!(wire[0], Magic::AltServerResponse.as_u8());
        let dec = Packet::read_from(&mut Cursor::new(&wire), features, &mut scratch).unwrap();
        assert_eq!(dec.frames, res.frames);
    }

    #[test]
    fn rejects_malformed_wire_packets_without_panicking() {
        let mut scratch = Vec::new();
        let f = NegotiatedFeatures::empty();

        let mut bad_magic = [0u8; HEADER_LEN];
        bad_magic[0] = 0x99;
        assert!(Packet::read_from(&mut Cursor::new(&bad_magic), f, &mut scratch).is_err());

        let mut bad_lens = [0u8; HEADER_LEN];
        bad_lens[0] = Magic::ClientRequest.as_u8();
        bad_lens[2..4].copy_from_slice(&100u16.to_be_bytes());
        bad_lens[8..12].copy_from_slice(&10u32.to_be_bytes());
        assert!(Packet::read_from(&mut Cursor::new(&bad_lens), f, &mut scratch).is_err());

        let mut bad_frame = vec![0u8; HEADER_LEN + 2];
        bad_frame[0] = Magic::AltClientRequest.as_u8();
        bad_frame[2] = 2;
        bad_frame[8..12].copy_from_slice(&2u32.to_be_bytes());
        bad_frame[HEADER_LEN] = 0x25;
        assert!(Packet::read_from(&mut Cursor::new(&bad_frame), f, &mut scratch).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn decodes_all_dcp_event_variants() {
        // Mutation with nmeta and stream_id
        let mut m_extras = vec![0u8; 31];
        m_extras[0..8].copy_from_slice(&10u64.to_be_bytes());
        m_extras[8..16].copy_from_slice(&2u64.to_be_bytes());
        m_extras[16..20].copy_from_slice(&0x0200_0000u32.to_be_bytes());
        m_extras[20..24].copy_from_slice(&60u32.to_be_bytes());
        m_extras[28..30].copy_from_slice(&3u16.to_be_bytes());
        m_extras[30] = 0xff;
        let mut m_val = br#"{"a":1}"#.to_vec();
        m_val.extend_from_slice(b"ext");
        let m_pkt = Packet {
            command: cmd::DCP_MUTATION,
            vbucket: 5,
            collection_id: 12,
            cas: 99,
            datatype: DataType(DataType::JSON),
            key: b"doc1".to_vec(),
            extras: m_extras,
            value: m_val,
            frames: FramingExtras {
                stream_id: Some(7),
                ..FramingExtras::default()
            },
            ..Packet::default()
        };
        let Some(DcpEvent::Mutation(m)) = m_pkt.into_dcp_event(true).unwrap() else {
            panic!("expected Mutation");
        };
        assert_eq!(m.vbucket, 5);
        assert_eq!(m.stream_id, Some(7));
        assert_eq!(m.collection_id, 12);
        assert_eq!(m.by_seqno, 10);
        assert_eq!(m.expiration, 60);
        assert_eq!(m.value, br#"{"a":1}"#);
        assert_eq!(m.ext_meta, b"ext");
        assert!(m.is_json());

        // Deletion V2 with delete_time (21 bytes)
        let mut d_extras = vec![0u8; 21];
        d_extras[0..8].copy_from_slice(&11u64.to_be_bytes());
        d_extras[8..16].copy_from_slice(&3u64.to_be_bytes());
        d_extras[16..20].copy_from_slice(&1_700_000_000u32.to_be_bytes());
        let d_pkt = Packet {
            command: cmd::DCP_DELETION,
            vbucket: 5,
            key: b"doc1".to_vec(),
            extras: d_extras,
            ..Packet::default()
        };
        let Some(DcpEvent::Deletion(d)) = d_pkt.into_dcp_event(true).unwrap() else {
            panic!("expected Deletion");
        };
        assert_eq!(d.by_seqno, 11);
        assert_eq!(d.delete_time, 1_700_000_000);

        // Expiration
        let mut e_extras = vec![0u8; 20];
        e_extras[0..8].copy_from_slice(&12u64.to_be_bytes());
        e_extras[16..20].copy_from_slice(&1_700_000_010u32.to_be_bytes());
        let e_pkt = Packet {
            command: cmd::DCP_EXPIRATION,
            vbucket: 5,
            key: b"doc2".to_vec(),
            extras: e_extras,
            ..Packet::default()
        };
        assert!(matches!(
            e_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::Expiration(e)) if e.by_seqno == 12 && e.delete_time == 1_700_000_010
        ));

        // SnapshotMarker V1, V2.0 (version=0x00), and V2.2 (version=0x02)
        let mut s1 = vec![0u8; 20];
        s1[0..8].copy_from_slice(&1u64.to_be_bytes());
        s1[8..16].copy_from_slice(&50u64.to_be_bytes());
        s1[16..20].copy_from_slice(&SnapshotFlags::DISK.to_be_bytes());
        let s1_pkt = Packet {
            command: cmd::DCP_SNAPSHOT_MARKER,
            vbucket: 1,
            extras: s1,
            ..Packet::default()
        };
        assert!(matches!(
            s1_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::SnapshotMarker(sm))
                if sm.start_seqno == 1 && sm.end_seqno == 50 && sm.flags.is_disk()
        ));

        let mut s20_val = vec![0u8; 36];
        s20_val[0..8].copy_from_slice(&51u64.to_be_bytes());
        s20_val[8..16].copy_from_slice(&100u64.to_be_bytes());
        s20_val[16..20]
            .copy_from_slice(&(SnapshotFlags::MEMORY | SnapshotFlags::HISTORY).to_be_bytes());
        s20_val[20..28].copy_from_slice(&99u64.to_be_bytes());
        s20_val[28..36].copy_from_slice(&98u64.to_be_bytes());
        let s20_pkt = Packet {
            command: cmd::DCP_SNAPSHOT_MARKER,
            vbucket: 2,
            extras: vec![0x00],
            value: s20_val,
            ..Packet::default()
        };
        assert!(matches!(
            s20_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::SnapshotMarker(sm))
                if sm.start_seqno == 51
                    && sm.end_seqno == 100
                    && sm.flags.is_history()
                    && sm.max_visible_seqno == Some(99)
                    && sm.high_completed_seqno == Some(98)
                    && sm.purge_seqno.is_none()
        ));

        let mut s22_val = vec![0u8; 52];
        s22_val[0..8].copy_from_slice(&101u64.to_be_bytes());
        s22_val[8..16].copy_from_slice(&200u64.to_be_bytes());
        s22_val[16..20].copy_from_slice(
            &(SnapshotFlags::DISK | SnapshotFlags::MAY_CONTAIN_DUPLICATES).to_be_bytes(),
        );
        s22_val[20..28].copy_from_slice(&199u64.to_be_bytes());
        s22_val[28..36].copy_from_slice(&198u64.to_be_bytes());
        s22_val[36..44].copy_from_slice(&15u64.to_be_bytes());
        s22_val[44..52].copy_from_slice(&197u64.to_be_bytes());
        let s22_pkt = Packet {
            command: cmd::DCP_SNAPSHOT_MARKER,
            vbucket: 2,
            extras: vec![0x02],
            value: s22_val,
            ..Packet::default()
        };
        assert!(matches!(
            s22_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::SnapshotMarker(sm))
                if sm.flags.may_contain_duplicates()
                    && sm.purge_seqno == Some(15)
                    && sm.high_prepared_seqno == Some(197)
        ));

        // StreamEnd, SeqnoAdvanced, SystemEvent (v1 CreateCollection with max_ttl)
        let se_pkt = Packet {
            command: cmd::DCP_STREAM_END,
            vbucket: 3,
            extras: 6u32.to_be_bytes().to_vec(),
            ..Packet::default()
        };
        assert!(matches!(
            se_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::StreamEnd(se)) if se.reason == StreamEndReason::Rollback
        ));

        let sa_pkt = Packet {
            command: cmd::DCP_SEQNO_ADVANCED,
            vbucket: 3,
            extras: 555u64.to_be_bytes().to_vec(),
            ..Packet::default()
        };
        assert!(matches!(
            sa_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::SeqnoAdvanced(sa)) if sa.by_seqno == 555
        ));

        let mut sys_ex = vec![0u8; 13];
        sys_ex[0..8].copy_from_slice(&700u64.to_be_bytes());
        sys_ex[8..12].copy_from_slice(&0u32.to_be_bytes());
        sys_ex[12] = 1;
        let mut sys_val = Vec::new();
        sys_val.extend_from_slice(&2u64.to_be_bytes());
        sys_val.extend_from_slice(&8u32.to_be_bytes());
        sys_val.extend_from_slice(&12u32.to_be_bytes());
        sys_val.extend_from_slice(&72_000u32.to_be_bytes());
        let sys_pkt = Packet {
            command: cmd::DCP_SYSTEM_EVENT,
            vbucket: 4,
            extras: sys_ex,
            key: b"orders".to_vec(),
            value: sys_val,
            ..Packet::default()
        };
        let Some(DcpEvent::SystemEvent(sy)) = sys_pkt.into_dcp_event(true).unwrap() else {
            panic!("expected SystemEvent");
        };
        assert_eq!(sy.by_seqno, 700);
        assert_eq!(sy.event_type, SystemEventType::CreateCollection);
        assert_eq!(
            sy.metadata,
            Some(SystemEventMetadata {
                manifest_uid: 2,
                scope_id: 8,
                collection_id: Some(12),
                max_ttl: Some(72_000),
            })
        );

        // Prepare, Commit, Abort
        let mut p_ex = vec![0u8; 31];
        p_ex[0..8].copy_from_slice(&4u64.to_be_bytes());
        p_ex[8..16].copy_from_slice(&1u64.to_be_bytes());
        p_ex[28] = 0;
        p_ex[29] = 0;
        p_ex[30] = 1; // Majority
        let p_pkt = Packet {
            command: cmd::DCP_PREPARE,
            vbucket: 9,
            collection_id: 8,
            key: b"hello".to_vec(),
            extras: p_ex,
            value: b"world".to_vec(),
            ..Packet::default()
        };
        let Some(DcpEvent::Prepare(p)) = p_pkt.into_dcp_event(true).unwrap() else {
            panic!("expected Prepare");
        };
        assert_eq!(p.by_seqno, 4);
        assert_eq!(p.durability, DurabilityLevel::Majority);
        assert!(!p.deleted);
        assert_eq!(p.value, b"world");

        let mut c_ex = vec![0u8; 16];
        c_ex[0..8].copy_from_slice(&4u64.to_be_bytes());
        c_ex[8..16].copy_from_slice(&5u64.to_be_bytes());
        let c_pkt = Packet {
            command: cmd::DCP_COMMIT,
            vbucket: 9,
            collection_id: 8,
            key: b"hello".to_vec(),
            extras: c_ex,
            ..Packet::default()
        };
        assert!(matches!(
            c_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::Commit(c)) if c.prepared_seqno == 4 && c.commit_seqno == 5
        ));

        let mut a_ex = vec![0u8; 16];
        a_ex[0..8].copy_from_slice(&6u64.to_be_bytes());
        a_ex[8..16].copy_from_slice(&7u64.to_be_bytes());
        let a_pkt = Packet {
            command: cmd::DCP_ABORT,
            vbucket: 9,
            collection_id: 8,
            key: b"hello".to_vec(),
            extras: a_ex,
            ..Packet::default()
        };
        assert!(matches!(
            a_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::Abort(a)) if a.prepared_seqno == 6 && a.abort_seqno == 7
        ));

        // OSO Snapshot, Flush, SetVBucketState, CacheTransfer, CacheTransferEnd
        let oso_pkt = Packet {
            command: cmd::DCP_OSO_SNAPSHOT,
            vbucket: 10,
            extras: 1u32.to_be_bytes().to_vec(),
            ..Packet::default()
        };
        assert!(matches!(
            oso_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::OsoSnapshot(o)) if o.flags == OsoSnapshotFlags::Start
        ));

        let fl_pkt = Packet {
            command: cmd::DCP_FLUSH,
            vbucket: 10,
            ..Packet::default()
        };
        assert!(matches!(
            fl_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::Flush(fl)) if fl.vbucket == 10
        ));

        let sv_pkt = Packet {
            command: cmd::DCP_SET_VBUCKET_STATE,
            vbucket: 10,
            extras: vec![0x01],
            value: br#"{"next_expected_state":"active"}"#.to_vec(),
            ..Packet::default()
        };
        assert!(matches!(
            sv_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::SetVBucketState(sv)) if sv.state == VBucketState::Active
        ));

        // CacheTransfer with 2 packed items (one with value, one key-only)
        let mut ct_body = Vec::new();
        // Item 1: cid=8 (1 byte uleb128) + "hello" = 6 bytes, val="world" (5 bytes)
        ct_body.extend_from_slice(&0x1111u64.to_be_bytes());
        ct_body.extend_from_slice(&4u64.to_be_bytes());
        ct_body.extend_from_slice(&1u64.to_be_bytes());
        ct_body.extend_from_slice(&5u32.to_be_bytes());
        ct_body.extend_from_slice(&0u32.to_be_bytes());
        ct_body.extend_from_slice(&0u32.to_be_bytes());
        ct_body.extend_from_slice(&6u16.to_be_bytes());
        ct_body.push(DataType::RAW);
        ct_body.push(0x0a);
        ct_body.push(0x08);
        ct_body.extend_from_slice(b"hello");
        ct_body.extend_from_slice(b"world");
        // Item 2: cid=0 + "k2" = 3 bytes, val_len=0 (key-only downgrade preserving JSON datatype)
        ct_body.extend_from_slice(&0x2222u64.to_be_bytes());
        ct_body.extend_from_slice(&9u64.to_be_bytes());
        ct_body.extend_from_slice(&2u64.to_be_bytes());
        ct_body.extend_from_slice(&0u32.to_be_bytes());
        ct_body.extend_from_slice(&0u32.to_be_bytes());
        ct_body.extend_from_slice(&0u32.to_be_bytes());
        ct_body.extend_from_slice(&3u16.to_be_bytes());
        ct_body.push(DataType::JSON);
        ct_body.push(0x05);
        ct_body.push(0x00);
        ct_body.extend_from_slice(b"k2");

        let ct_pkt = Packet {
            command: cmd::DCP_CACHE_TRANSFER,
            vbucket: 11,
            value: ct_body,
            ..Packet::default()
        };
        let Some(DcpEvent::CacheTransfer(ct)) = ct_pkt.into_dcp_event(true).unwrap() else {
            panic!("expected CacheTransfer");
        };
        assert_eq!(ct.items.len(), 2);
        assert_eq!(ct.items[0].collection_id, 8);
        assert_eq!(ct.items[0].key, b"hello");
        assert_eq!(ct.items[0].value, b"world");
        assert_eq!(ct.items[0].cache_hint, 0x0a);
        assert_eq!(ct.items[1].collection_id, 0);
        assert_eq!(ct.items[1].key, b"k2");
        assert_eq!(ct.items[1].value, Vec::<u8>::new());
        assert!(ct.items[1].is_json());

        let cte_pkt = Packet {
            command: cmd::DCP_CACHE_TRANSFER_END,
            vbucket: 11,
            ..Packet::default()
        };
        assert!(matches!(
            cte_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::CacheTransferEnd(cte)) if cte.vbucket == 11
        ));

        // GET_ALL_VB_SEQNOS parser
        let mut seq_val = Vec::new();
        seq_val.extend_from_slice(&10u16.to_be_bytes());
        seq_val.extend_from_slice(&21_554u64.to_be_bytes());
        seq_val.extend_from_slice(&13u16.to_be_bytes());
        seq_val.extend_from_slice(&99u64.to_be_bytes());
        let seq_pkt = Packet {
            command: cmd::GET_ALL_VB_SEQNOS,
            value: seq_val,
            ..Packet::default()
        };
        assert_eq!(
            seq_pkt.parse_vbucket_seqnos().unwrap(),
            vec![
                VBucketSeqno {
                    vbucket: 10,
                    seqno: 21_554
                },
                VBucketSeqno {
                    vbucket: 13,
                    seqno: 99
                },
            ]
        );
    }

    #[cfg(feature = "snappy")]
    #[test]
    fn decompresses_snappy_and_xattr_snappy_mutations() {
        let json = br#"{"airline":"Turkish Airlines","country":"Turkey"}"#;
        let compressed = snap::raw::Encoder::new().compress_vec(json).unwrap();

        let pkt = Packet {
            command: cmd::DCP_MUTATION,
            datatype: DataType(DataType::JSON | DataType::SNAPPY),
            key: b"k1".to_vec(),
            extras: vec![0u8; 31],
            value: compressed,
            ..Packet::default()
        };
        let Some(DcpEvent::Mutation(m)) = pkt.into_dcp_event(true).unwrap() else {
            panic!("expected Mutation");
        };
        assert_eq!(m.value, json);
        assert!(!m.datatype.is_snappy());
        assert!(m.is_json());

        // Per Couchbase Document.md & kv_engine/xattr/utils.cc, XATTR+SNAPPY compresses the entire blob.
        let mut xattr_section = Vec::new();
        let k = b"meta";
        let v = br#"{"v":1}"#;
        xattr_section.extend_from_slice(&((k.len() + 1 + v.len() + 1) as u32).to_be_bytes());
        xattr_section.extend_from_slice(k);
        xattr_section.push(0);
        xattr_section.extend_from_slice(v);
        xattr_section.push(0);

        let mut uncompressed_blob = Vec::new();
        uncompressed_blob.extend_from_slice(&(xattr_section.len() as u32).to_be_bytes());
        uncompressed_blob.extend_from_slice(&xattr_section);
        uncompressed_blob.extend_from_slice(json);

        let compressed_blob = snap::raw::Encoder::new()
            .compress_vec(&uncompressed_blob)
            .unwrap();

        let mixed_pkt = Packet {
            command: cmd::DCP_MUTATION,
            datatype: DataType(DataType::JSON | DataType::SNAPPY | DataType::XATTR),
            key: b"k2".to_vec(),
            extras: vec![0u8; 31],
            value: compressed_blob,
            ..Packet::default()
        };
        let Some(DcpEvent::Mutation(m2)) = mixed_pkt.into_dcp_event(true).unwrap() else {
            panic!("expected Mutation");
        };
        assert!(m2.has_xattrs());
        assert!(!m2.datatype.is_snappy());
        assert_eq!(m2.body_without_xattrs(), json);
        let (xattrs, body) = m2.xattrs().unwrap();
        assert_eq!(xattrs.len(), 1);
        assert_eq!(xattrs[0].key_str(), Some("meta"));
        assert_eq!(xattrs[0].value_str(), Some(r#"{"v":1}"#));
        assert_eq!(body, json);
    }
}
