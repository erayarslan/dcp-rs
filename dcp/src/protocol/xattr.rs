use crate::error::{DcpError, Result};

/// A single Couchbase Extended Attribute (XATTR) key-value pair borrowed from a document payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xattr<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
}

impl<'a> Xattr<'a> {
    /// Returns the XATTR key as a UTF-8 string slice if valid UTF-8.
    pub fn key_str(&self) -> Option<&'a str> {
        std::str::from_utf8(self.key).ok()
    }

    /// Returns the XATTR value as a UTF-8 string slice if valid UTF-8.
    pub fn value_str(&self) -> Option<&'a str> {
        std::str::from_utf8(self.value).ok()
    }

    /// Returns true if this is a Couchbase system XATTR (key starts with `_`).
    pub fn is_system(&self) -> bool {
        self.key.first() == Some(&b'_')
    }
}

/// Parses a Couchbase XATTR-framed document blob (`[u32 total_xattr_len][pairs...][body]`).
///
/// Returns `(xattrs, document_body)` borrowing directly from `payload`.
/// Callers should only invoke this on uncompressed payloads whose [`DataType::XATTR`](crate::DataType::XATTR)
/// bit is set.
pub fn parse_xattrs(payload: &[u8]) -> Result<(Vec<Xattr<'_>>, &[u8])> {
    if payload.len() < 4 {
        return Err(DcpError::Protocol(format!(
            "XATTR payload shorter than 4-byte length prefix ({} bytes)",
            payload.len()
        )));
    }
    let total_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let body_offset = 4usize
        .checked_add(total_len)
        .ok_or_else(|| DcpError::Protocol("XATTR section length overflows usize".to_owned()))?;
    if body_offset > payload.len() {
        return Err(DcpError::Protocol(format!(
            "XATTR section ({total_len} bytes + 4-byte prefix) exceeds payload length ({})",
            payload.len()
        )));
    }

    let xattr_buf = &payload[4..body_offset];
    let body = &payload[body_offset..];
    let mut xattrs = Vec::new();
    let mut pos = 0usize;

    while pos < xattr_buf.len() {
        if xattr_buf.len() - pos < 4 {
            return Err(DcpError::Protocol(format!(
                "truncated XATTR pair length at offset {pos}"
            )));
        }
        let pair_len = u32::from_be_bytes([
            xattr_buf[pos],
            xattr_buf[pos + 1],
            xattr_buf[pos + 2],
            xattr_buf[pos + 3],
        ]) as usize;
        pos += 4;

        let pair_end = pos
            .checked_add(pair_len)
            .ok_or_else(|| DcpError::Protocol("XATTR pair length overflows usize".to_owned()))?;
        let pair = xattr_buf.get(pos..pair_end).ok_or_else(|| {
            DcpError::Protocol(format!(
                "XATTR pair ({pair_len} bytes at offset {pos}) exceeds section ({} bytes)",
                xattr_buf.len()
            ))
        })?;
        pos = pair_end;

        let nul_pos = pair.iter().position(|&b| b == 0).ok_or_else(|| {
            DcpError::Protocol("malformed XATTR pair missing key NUL terminator".to_owned())
        })?;
        let key = &pair[..nul_pos];
        let val_with_nul = &pair[nul_pos + 1..];
        let value = val_with_nul.strip_suffix(&[0]).unwrap_or(val_with_nul);

        xattrs.push(Xattr { key, value });
    }

    Ok((xattrs, body))
}

/// Strips the leading XATTR section from `payload`, returning the trailing document body slice.
pub fn strip_xattrs(payload: &[u8]) -> &[u8] {
    if payload.len() < 4 {
        return payload;
    }
    let xattr_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let offset = 4usize.saturating_add(xattr_len);
    if offset <= payload.len() {
        &payload[offset..]
    } else {
        payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_xattr_blob(pairs: &[(&[u8], &[u8])], body: &[u8]) -> Vec<u8> {
        let mut section = Vec::new();
        for (k, v) in pairs {
            let pair_len = (k.len() + 1 + v.len() + 1) as u32;
            section.extend_from_slice(&pair_len.to_be_bytes());
            section.extend_from_slice(k);
            section.push(0);
            section.extend_from_slice(v);
            section.push(0);
        }
        let mut out = Vec::with_capacity(4 + section.len() + body.len());
        out.extend_from_slice(&(section.len() as u32).to_be_bytes());
        out.extend_from_slice(&section);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn parses_multiple_system_and_user_xattrs() {
        let blob = build_xattr_blob(
            &[
                (b"_sync", br#"{"cas":"deadbeef"}"#),
                (b"meta", br#"{"author":"eray"}"#),
            ],
            br#"{"hello":"world"}"#,
        );
        let (xattrs, body) = parse_xattrs(&blob).unwrap();
        assert_eq!(xattrs.len(), 2);
        assert_eq!(xattrs[0].key_str(), Some("_sync"));
        assert_eq!(xattrs[0].value_str(), Some(r#"{"cas":"deadbeef"}"#));
        assert!(xattrs[0].is_system());
        assert_eq!(xattrs[1].key_str(), Some("meta"));
        assert!(!xattrs[1].is_system());
        assert_eq!(body, br#"{"hello":"world"}"#);
        assert_eq!(strip_xattrs(&blob), body);
    }

    #[test]
    fn rejects_truncated_xattr_blob() {
        assert!(parse_xattrs(&[0, 0]).is_err());
        assert!(parse_xattrs(&[0, 0, 0, 20, 1, 2, 3]).is_err());
    }
}
