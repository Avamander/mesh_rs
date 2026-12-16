//! Bounds-checked little-endian byte reader for sequential wire parsing.
//!
//! Provides structured byte slicing for protocol parsers: each read advances an internal cursor
//! and returns [`ProtoError::Truncated`] without panicking when buffer capacity is insufficient.
//! Every MeshCore wire field is little-endian.

use crate::types::ProtoError;

/// Forward-only cursor over a byte slice
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Consume the next `n` bytes. A read that runs short leaves the cursor untouched.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if fewer than `n` bytes remain.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let end = self.pos.checked_add(n).ok_or(ProtoError::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(ProtoError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    /// Consume a fixed-size `[u8; N]`.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if fewer than `N` bytes remain.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtoError> {
        Ok(self.take(N)?.try_into().expect("take yields exactly N bytes"))
    }

    /// Consume a 32-byte field such as a public key.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if fewer than 32 bytes remain.
    #[inline(never)]
    pub fn array32(&mut self) -> Result<[u8; 32], ProtoError> {
        self.array::<32>()
    }

    /// Consume one byte.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if the buffer is empty.
    pub fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.array::<1>()?[0])
    }

    /// Consume one byte as a signed `i8`.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if the buffer is empty.
    pub fn i8(&mut self) -> Result<i8, ProtoError> {
        Ok(self.u8()?.cast_signed())
    }

    /// Consume a little-endian `u16`.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if fewer than 2 bytes remain.
    pub fn u16_le(&mut self) -> Result<u16, ProtoError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    /// Consume a little-endian `i16`.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if fewer than 2 bytes remain.
    pub fn i16_le(&mut self) -> Result<i16, ProtoError> {
        Ok(self.u16_le()?.cast_signed())
    }

    /// Consume a little-endian `u32`.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if fewer than 4 bytes remain.
    pub fn u32_le(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// Consume a little-endian `i32`.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if fewer than 4 bytes remain.
    pub fn i32_le(&mut self) -> Result<i32, ProtoError> {
        Ok(i32::from_le_bytes(self.array()?))
    }

    /// Consume a fixed `width`-byte field and return its bytes up to the first NUL, dropping the
    /// zero padding. The whole field is consumed even when the string is shorter than `width`.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if fewer than `width` bytes remain.
    pub fn c_str(&mut self, width: usize) -> Result<&'a [u8], ProtoError> {
        let field = self.take(width)?;
        let end = field.iter().position(|&b| b == 0).unwrap_or(width);
        Ok(&field[..end])
    }

    /// Consume and return all remaining bytes (empty if none)
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each read consumes exactly its own width, and rest() drains the tail
    #[test]
    fn sequential_reads() {
        let buf = [0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC, 0xDD, 0x10, 0x20, 0x99];
        let mut r = Reader::new(&buf);
        assert_eq!(r.u8().unwrap(), 0x01);
        assert_eq!(r.u16_le().unwrap(), 0x0302);
        assert_eq!(r.array::<4>().unwrap(), [0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(r.u16_le().unwrap(), 0x2010);
        assert_eq!(r.remaining(), 1);
        assert_eq!(r.rest(), &[0x99]);
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.rest(), &[] as &[u8]);
    }

    // A read exceeding available bytes returns Truncated and preserves the cursor position, allowing
    // a narrower follow-up read to consume remaining bytes.
    #[test]
    fn short_read_keeps_cursor() {
        let buf = [0x01, 0x02];
        let mut r = Reader::new(&buf);
        assert_eq!(r.u8().unwrap(), 0x01);
        assert_eq!(r.u32_le(), Err(ProtoError::Truncated));
        assert_eq!(r.remaining(), 1);
        assert_eq!(r.u8().unwrap(), 0x02);

        let buf = [1u8, 2, 3];
        let mut r = Reader::new(&buf);
        assert_eq!(r.take(2).unwrap(), &[1, 2]);
        assert_eq!(r.array::<2>(), Err(ProtoError::Truncated));
        assert_eq!(r.take(4), Err(ProtoError::Truncated));
        assert_eq!(r.remaining(), 1);
        assert_eq!(r.take(1).unwrap(), &[3]);
    }
}
