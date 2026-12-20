use crate::error::{DcpError, Result, Status};
use crate::event::{
    DcpEvent, DeletionEvent, ExpirationEvent, FailoverEntry, MutationEvent, SeqnoAdvancedEvent,
    SnapshotFlags, SnapshotMarkerEvent, StreamEndEvent, SystemEvent,
};
use crate::protocol::opcodes::{
    DataType, HelloFeature, Magic, NegotiatedFeatures, StreamEndReason, SystemEventType, cmd,
    is_command_collection_enabled,
};
use crate::protocol::uleb128::{decode_uleb128_u32, encode_uleb128_u32};
use std::fmt;
use std::io::Read;

/// Fixed Memcached / Couchbase binary packet header size in bytes.
pub const HEADER_LEN: usize = 24;

/// Maximum accepted single packet body size (64 MiB safety cap; Couchbase max doc is 20 MiB).
const MAX_BODY_LEN: usize = 64 * 1024 * 1024;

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
#[derive(Debug, Clone, PartialEq, Eq)]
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
        let mut header = [0u8; HEADER_LEN];
        reader.read_exact(&mut header)?;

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
        if body_len > 0 {
            reader.read_exact(scratch)?;
        }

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

        let (collection_id, key) = if features.contains(HelloFeature::Collections) {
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

        let pkt_magic = if frames_len > 0 {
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
        if !features.contains(HelloFeature::Collections) {
            if self.collection_id > 0 {
                return Err(DcpError::Protocol(
                    "cannot encode non-zero collection_id without Collections feature".to_owned(),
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
        } else if self.command == cmd::GET_RANDOM {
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
        let nru = self.extras[30];

        let (value, datatype) = maybe_decompress(self.value, self.datatype, decompress_snappy)?;

        Ok(DcpEvent::Mutation(MutationEvent {
            vbucket: self.vbucket,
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
        let delete_time = if self.extras.len() >= 21 {
            read_be_u32(&self.extras, 16)?
        } else {
            0
        };

        let (value, datatype) = maybe_decompress(self.value, self.datatype, decompress_snappy)?;

        Ok(DcpEvent::Deletion(DeletionEvent {
            vbucket: self.vbucket,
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
            // Snapshot Marker v1
            let start_seqno = read_be_u64(&self.extras, 0)?;
            let end_seqno = read_be_u64(&self.extras, 8)?;
            let flags = SnapshotFlags(read_be_u32(&self.extras, 16)?);
            return Ok(DcpEvent::SnapshotMarker(SnapshotMarkerEvent {
                vbucket: self.vbucket,
                start_seqno,
                end_seqno,
                flags,
                max_visible_seqno: None,
                high_completed_seqno: None,
            }));
        }

        if self.extras.len() == 1 && (self.extras[0] == 1 || self.extras[0] == 2) {
            // Snapshot Marker v2.0 / v2.2 (payload carried in value)
            if self.value.len() < 20 {
                return Err(DcpError::Protocol(format!(
                    "DCP_SNAPSHOT_MARKER v2 value too short: {} bytes",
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
            return Ok(DcpEvent::SnapshotMarker(SnapshotMarkerEvent {
                vbucket: self.vbucket,
                start_seqno,
                end_seqno,
                flags,
                max_visible_seqno,
                high_completed_seqno,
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
        Ok(DcpEvent::SystemEvent(SystemEvent {
            vbucket: self.vbucket,
            by_seqno,
            event_type,
            version,
            key: self.key,
            value: self.value,
        }))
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
        if !features.contains(HelloFeature::OpenTracing) {
            return Err(DcpError::Protocol(
                "cannot encode open_tracing frame without OpenTracing feature".to_owned(),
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

#[cfg(feature = "snappy")]
fn maybe_decompress(
    value: Vec<u8>,
    datatype: DataType,
    decompress: bool,
) -> Result<(Vec<u8>, DataType)> {
    if !decompress || !datatype.is_snappy() || value.is_empty() {
        return Ok((value, datatype));
    }

    if datatype.has_xattrs() {
        if value.len() < 4 {
            return Err(DcpError::Decompression(
                "xattr-framed snappy payload shorter than 4 bytes".to_owned(),
            ));
        }
        let xattr_len = read_be_u32(&value, 0)? as usize;
        let prefix_len = 4usize
            .checked_add(xattr_len)
            .ok_or_else(|| DcpError::Decompression("xattr section length overflow".to_owned()))?;
        if prefix_len > value.len() {
            return Err(DcpError::Decompression(format!(
                "xattr section length {prefix_len} exceeds value length {}",
                value.len()
            )));
        }
        let compressed_body = &value[prefix_len..];
        let body = decompress_snappy_checked(compressed_body)?;
        let mut combined = Vec::with_capacity(prefix_len + body.len());
        combined.extend_from_slice(&value[..prefix_len]);
        combined.extend_from_slice(&body);
        return Ok((combined, datatype.without_snappy()));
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
        f.insert(HelloFeature::OpenTracing);
        f.insert(HelloFeature::PreserveExpiry);
        f.insert(HelloFeature::Tracing);
        f.insert(HelloFeature::Snappy);
        f
    }

    #[test]
    fn roundtrip_collection_id_multibyte_key() {
        let features = all_features();
        let pkt = Packet {
            magic: Magic::ClientRequest,
            command: cmd::DCP_MUTATION,
            datatype: DataType(DataType::JSON),
            vbucket: 77,
            opaque: 1234,
            cas: 0xdead_beef_cafe_babe,
            collection_id: 300, // >= 128 tests multi-byte ULEB128!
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

        // Request framing extras (barrier, durability+timeout, stream_id, tracing, impersonation, preserve_expiry)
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
                open_tracing: Some(vec![0xaa; 20]), // >= 15 tests extended length!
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

        // Response framing extras (server_duration, read_units, write_units)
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

        // Unknown magic
        let mut bad_magic = [0u8; HEADER_LEN];
        bad_magic[0] = 0x99;
        assert!(Packet::read_from(&mut Cursor::new(&bad_magic), f, &mut scratch).is_err());

        // key_len + ext_len > body_len
        let mut bad_lens = [0u8; HEADER_LEN];
        bad_lens[0] = Magic::ClientRequest.as_u8();
        bad_lens[2..4].copy_from_slice(&100u16.to_be_bytes());
        bad_lens[8..12].copy_from_slice(&10u32.to_be_bytes());
        assert!(Packet::read_from(&mut Cursor::new(&bad_lens), f, &mut scratch).is_err());

        // Truncated frame body
        let mut bad_frame = vec![0u8; HEADER_LEN + 2];
        bad_frame[0] = Magic::AltClientRequest.as_u8();
        bad_frame[2] = 2; // frames_len = 2
        bad_frame[8..12].copy_from_slice(&2u32.to_be_bytes());
        bad_frame[HEADER_LEN] = 0x25; // type 2, len 5 (exceeds 2 bytes!)
        assert!(Packet::read_from(&mut Cursor::new(&bad_frame), f, &mut scratch).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn decodes_all_dcp_event_variants() {
        // Mutation
        let mut m_extras = vec![0u8; 31];
        m_extras[0..8].copy_from_slice(&10u64.to_be_bytes());
        m_extras[8..16].copy_from_slice(&2u64.to_be_bytes());
        m_extras[16..20].copy_from_slice(&0x0200_0000u32.to_be_bytes());
        m_extras[20..24].copy_from_slice(&60u32.to_be_bytes());
        m_extras[30] = 0xff;
        let m_pkt = Packet {
            command: cmd::DCP_MUTATION,
            vbucket: 5,
            collection_id: 12,
            cas: 99,
            datatype: DataType(DataType::JSON),
            key: b"doc1".to_vec(),
            extras: m_extras,
            value: br#"{"a":1}"#.to_vec(),
            ..Packet::default()
        };
        let Some(DcpEvent::Mutation(m)) = m_pkt.into_dcp_event(true).unwrap() else {
            panic!("expected Mutation");
        };
        assert_eq!(m.vbucket, 5);
        assert_eq!(m.collection_id, 12);
        assert_eq!(m.by_seqno, 10);
        assert_eq!(m.expiration, 60);
        assert!(m.is_json());

        // Deletion with delete_time (21 bytes)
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

        // SnapshotMarker v1 & v2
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
            Some(DcpEvent::SnapshotMarker(sm)) if sm.start_seqno == 1 && sm.end_seqno == 50 && sm.flags.is_disk()
        ));

        let mut s2_val = vec![0u8; 36];
        s2_val[0..8].copy_from_slice(&51u64.to_be_bytes());
        s2_val[8..16].copy_from_slice(&100u64.to_be_bytes());
        s2_val[16..20].copy_from_slice(&SnapshotFlags::MEMORY.to_be_bytes());
        s2_val[20..28].copy_from_slice(&99u64.to_be_bytes());
        s2_val[28..36].copy_from_slice(&98u64.to_be_bytes());
        let s2_pkt = Packet {
            command: cmd::DCP_SNAPSHOT_MARKER,
            vbucket: 2,
            extras: vec![1],
            value: s2_val,
            ..Packet::default()
        };
        assert!(matches!(
            s2_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::SnapshotMarker(sm))
                if sm.start_seqno == 51
                    && sm.end_seqno == 100
                    && sm.max_visible_seqno == Some(99)
                    && sm.high_completed_seqno == Some(98)
        ));

        // StreamEnd, SeqnoAdvanced, SystemEvent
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
        let sys_pkt = Packet {
            command: cmd::DCP_SYSTEM_EVENT,
            vbucket: 4,
            extras: sys_ex,
            key: b"orders".to_vec(),
            ..Packet::default()
        };
        assert!(matches!(
            sys_pkt.into_dcp_event(true).unwrap(),
            Some(DcpEvent::SystemEvent(sy)) if sy.by_seqno == 700 && sy.event_type == SystemEventType::CreateCollection
        ));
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
            value: compressed.clone(),
            ..Packet::default()
        };
        let Some(DcpEvent::Mutation(m)) = pkt.into_dcp_event(true).unwrap() else {
            panic!("expected Mutation");
        };
        assert_eq!(m.value, json);
        assert!(!m.datatype.is_snappy());
        assert!(m.is_json());

        // XATTR + SNAPPY: xattr prefix stays uncompressed, trailing body decompresses.
        let xattr_bytes = b"\x00\x00\x00\x04test";
        let mut mixed = Vec::new();
        mixed.extend_from_slice(&(xattr_bytes.len() as u32).to_be_bytes());
        mixed.extend_from_slice(xattr_bytes);
        mixed.extend_from_slice(&compressed);

        let mixed_pkt = Packet {
            command: cmd::DCP_MUTATION,
            datatype: DataType(DataType::JSON | DataType::SNAPPY | DataType::XATTR),
            key: b"k2".to_vec(),
            extras: vec![0u8; 31],
            value: mixed,
            ..Packet::default()
        };
        let Some(DcpEvent::Mutation(m2)) = mixed_pkt.into_dcp_event(true).unwrap() else {
            panic!("expected Mutation");
        };
        assert!(m2.has_xattrs());
        assert!(!m2.datatype.is_snappy());
        assert_eq!(m2.body_without_xattrs(), json);
    }
}
