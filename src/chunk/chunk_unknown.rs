use super::Chunk;
use super::chunk_header::CHUNK_HEADER_SIZE;
use super::chunk_header::ChunkHeader;
use crate::error::Result;
use bytes::BufMut;
use bytes::Bytes;
use bytes::BytesMut;
use core::any::Any;
use core::fmt;

/// Unrecognized SCTP chunk preserved during decoding so the association can
/// apply RFC 9260 section 3.2 upper-two-bit action rules.
#[derive(Default, Debug, Clone)]
pub(crate) struct ChunkUnknown {
    pub(crate) header: ChunkHeader,
    /// Unpadded chunk bytes (header + value) echoed in an Unrecognized Chunk
    /// Type error cause when bit 6 of the chunk type is set.
    pub(crate) raw: Bytes,
}

impl ChunkUnknown {
    /// RFC 9260 section 3.2 bit 7: `1` (`0x80..=0xFF`) skips this chunk and
    /// continues processing further chunks; `0` (`0x00..=0x7F`) stops packet
    /// processing at this chunk.
    pub(crate) fn should_continue(&self) -> bool {
        (self.header.typ.0 & 0x80) != 0
    }

    /// RFC 9260 section 3.2 bit 6: `1` (`0x40..=0x7F` or `0xC0..=0xFF`) reports
    /// the unrecognized chunk in an ERROR chunk.
    pub(crate) fn should_report(&self) -> bool {
        (self.header.typ.0 & 0x40) != 0
    }
}

impl fmt::Display for ChunkUnknown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.header)
    }
}

impl Chunk for ChunkUnknown {
    fn header(&self) -> ChunkHeader {
        self.header.clone()
    }

    fn unmarshal(raw: &Bytes) -> Result<Self> {
        let header = ChunkHeader::unmarshal(raw)?;
        let total_len = CHUNK_HEADER_SIZE + header.value_length as usize;
        Ok(Self {
            header,
            raw: raw.slice(0..total_len),
        })
    }

    fn marshal_to(&self, writer: &mut BytesMut) -> Result<usize> {
        writer.put_slice(&self.raw);
        Ok(writer.len())
    }

    fn check(&self) -> Result<()> {
        Ok(())
    }

    fn value_length(&self) -> usize {
        self.header.value_length as usize
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}
