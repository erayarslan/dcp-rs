use crate::error::{DcpError, Result};

/// Encodes a 32-bit unsigned integer in ULEB128 format, appending 1..=5 bytes to `out`.
#[inline]
pub fn encode_uleb128_u32(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Decodes a 32-bit unsigned ULEB128 integer from the start of `input`.
///
/// Returns `(decoded_value, bytes_consumed)`.
#[inline]
pub fn decode_uleb128_u32(input: &[u8]) -> Result<(u32, usize)> {
    if input.is_empty() {
        return Err(DcpError::Protocol(
            "cannot decode ULEB128 from empty slice".to_owned(),
        ));
    }

    let mut result: u64 = 0;
    for (idx, &byte) in input.iter().enumerate() {
        let shift = idx * 7;
        if shift >= 35 {
            return Err(DcpError::Protocol(
                "ULEB128 value exceeds 32-bit limit".to_owned(),
            ));
        }

        result |= u64::from(byte & 0x7f) << shift;

        if (byte & 0x80) == 0 {
            let value = u32::try_from(result).map_err(|_| {
                DcpError::Protocol("ULEB128 decoded integer overflows u32".to_owned())
            })?;
            return Ok((value, idx + 1));
        }
    }

    Err(DcpError::Protocol(
        "truncated ULEB128 value (missing terminating byte)".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_boundaries_including_multibyte() {
        let values = [
            0u32,
            1,
            127,
            128,
            255,
            16_383,
            16_384,
            2_097_151,
            2_097_152,
            268_435_455,
            268_435_456,
            u32::MAX,
        ];
        for &v in &values {
            let mut buf = Vec::new();
            encode_uleb128_u32(&mut buf, v);
            buf.extend_from_slice(b"trailing_key");

            let (decoded, consumed) = decode_uleb128_u32(&buf).expect("decode uleb128");
            assert_eq!(decoded, v);
            assert_eq!(&buf[consumed..], b"trailing_key");
        }
    }

    #[test]
    fn rejects_empty_truncated_and_overflow() {
        assert!(decode_uleb128_u32(&[]).is_err());
        assert!(decode_uleb128_u32(&[0x80]).is_err());
        assert!(decode_uleb128_u32(&[0x80, 0x80, 0x80, 0x80]).is_err());
        // 5th byte sets bits above 32-bit boundary (0x10 << 28 overflows u32)
        assert!(decode_uleb128_u32(&[0xff, 0xff, 0xff, 0xff, 0x10]).is_err());
        // 6 bytes exceeds 32-bit shift limit
        assert!(decode_uleb128_u32(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01]).is_err());
    }
}
