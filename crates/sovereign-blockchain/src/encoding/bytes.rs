use std::fmt;

/// Maximum byte length allowed for a single length-prefixed field during decoding.
/// Keeps untrusted or corrupted network frames from triggering OOM panics.
pub const MAX_FIELD_LEN: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodingError {
    UnexpectedEof,
    TrailingBytes(usize),
    LengthExceedsLimit { len: usize, max: usize },
    InvalidTag(u8),
}

impl fmt::Display for EncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected end of input while decoding"),
            Self::TrailingBytes(n) => write!(f, "{n} unexpected trailing bytes after decode"),
            Self::LengthExceedsLimit { len, max } => {
                write!(f, "field length {len} exceeds maximum {max}")
            }
            Self::InvalidTag(tag) => write!(f, "invalid enum/version tag: {tag:#x}"),
        }
    }
}

impl std::error::Error for EncodingError {}

/// Deterministic wire/canonical encoding contract for consensus types.
pub trait Codec: Sized {
    fn encode_to(&self, out: &mut Vec<u8>);
    fn decode_from(reader: &mut ByteReader<'_>) -> Result<Self, EncodingError>;

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_to(&mut out);
        out
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, EncodingError> {
        let mut reader = ByteReader::new(bytes);
        let value = Self::decode_from(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(EncodingError::TrailingBytes(reader.remaining()));
        }
        Ok(value)
    }
}

/// Cursor for reading deterministic bytes without panicking on malformed input.
pub struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], EncodingError> {
        let end = self.pos.checked_add(len).ok_or(EncodingError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(EncodingError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

pub fn write_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

pub fn read_u8(reader: &mut ByteReader<'_>) -> Result<u8, EncodingError> {
    Ok(reader.take(1)?[0])
}

pub fn write_u32_le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub fn read_u32_le(reader: &mut ByteReader<'_>) -> Result<u32, EncodingError> {
    let bytes = reader.take(4)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

pub fn write_u64_le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub fn read_u64_le(reader: &mut ByteReader<'_>) -> Result<u64, EncodingError> {
    let bytes = reader.take(8)?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

/// Length-prefixed byte slice using a `u32` little-endian length header.
pub fn write_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<(), EncodingError> {
    let len = u32::try_from(data.len()).map_err(|_| EncodingError::LengthExceedsLimit {
        len: data.len(),
        max: u32::MAX as usize,
    })?;
    write_u32_le(out, len);
    out.extend_from_slice(data);
    Ok(())
}

pub fn read_bytes<'a>(
    reader: &mut ByteReader<'a>,
    max_len: usize,
) -> Result<&'a [u8], EncodingError> {
    let limit = max_len.min(MAX_FIELD_LEN);
    let len = read_u32_le(reader)? as usize;
    if len > limit {
        return Err(EncodingError::LengthExceedsLimit { len, max: limit });
    }
    reader.take(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_primitives_and_bytes() {
        let mut buf = Vec::new();
        write_u8(&mut buf, 0x01);
        write_u32_le(&mut buf, 0xDEAD_BEEF);
        write_u64_le(&mut buf, 100_000_000);
        write_bytes(&mut buf, b"sovereign").unwrap();

        let mut reader = ByteReader::new(&buf);
        assert_eq!(read_u8(&mut reader).unwrap(), 0x01);
        assert_eq!(read_u32_le(&mut reader).unwrap(), 0xDEAD_BEEF);
        assert_eq!(read_u64_le(&mut reader).unwrap(), 100_000_000);
        assert_eq!(read_bytes(&mut reader, 64).unwrap(), b"sovereign");
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn rejects_truncated_and_oversized_fields() {
        let mut buf = Vec::new();
        write_u32_le(&mut buf, 10_000_000);

        let mut reader = ByteReader::new(&buf);
        let err = read_bytes(&mut reader, 1024).unwrap_err();
        assert!(matches!(err, EncodingError::LengthExceedsLimit { .. }));

        let mut short_reader = ByteReader::new(&[1, 2, 3]);
        assert_eq!(read_u32_le(&mut short_reader).unwrap_err(), EncodingError::UnexpectedEof);
    }
}
