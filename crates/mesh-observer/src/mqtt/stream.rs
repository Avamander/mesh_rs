//! Formatting sinks that measure a payload and capture one window of it.
//!
//! Payload writers are synchronous and stream writes are asynchronous.
//! A payload is therefore sent without a full buffer by running its writer once to measure it and once per window.

use core::fmt;

/// Payload bytes captured per writer call
pub const WINDOW: usize = 512;

/// Sink that counts the bytes written and discards them
#[derive(Debug, Default, Clone, Copy)]
pub struct CountingSink {
    len: usize,
}

impl CountingSink {
    /// Number of bytes written
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Write for CountingSink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.len += s.len();
        Ok(())
    }
}

/// Sink that captures up to [`WINDOW`] bytes from offset `skip` and counts all bytes written
pub(super) struct WindowSink {
    skip: usize,
    buf: [u8; WINDOW],
    /// Number of captured bytes
    filled: usize,
    /// Number of bytes written, including those outside the window
    total: usize,
}

impl WindowSink {
    pub(super) fn new(skip: usize) -> WindowSink {
        WindowSink {
            skip,
            buf: [0; WINDOW],
            filled: 0,
            total: 0,
        }
    }

    pub(super) fn captured(&self) -> &[u8] {
        &self.buf[..self.filled]
    }

    /// Number of bytes written, including those outside the window
    pub(super) fn total(&self) -> usize {
        self.total
    }
}

impl fmt::Write for WindowSink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let start = self.total;
        self.total += bytes.len();
        // Copy the portion of this write that overlaps the capture window
        let lo = self.skip.max(start);
        let hi = (self.skip + WINDOW).min(self.total);
        if lo < hi {
            let src = &bytes[lo - start..hi - start];
            let dst = lo - self.skip;
            self.buf[dst..dst + src.len()].copy_from_slice(src);
            self.filled = dst + src.len();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;

    /// Only the bytes inside the window are captured, and all bytes are counted
    #[test]
    fn window_counts_the_rest() {
        let body: std::string::String = (0..2000u32).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        // (skip, body chunks)
        for (skip, piece) in [(0, 7), (WINDOW, 1), (WINDOW - 3, 5), (3 * WINDOW, 2000)] {
            let mut sink = WindowSink::new(skip);
            for chunk in body.as_bytes().chunks(piece) {
                sink.write_str(core::str::from_utf8(chunk).unwrap()).unwrap();
            }
            let end = (skip + WINDOW).min(body.len());
            assert_eq!(
                sink.captured(),
                &body.as_bytes()[skip..end],
                "skip {skip}, piece {piece}"
            );
            assert_eq!(sink.total(), body.len());
        }
        let mut count = CountingSink::default();
        count.write_str(&body).unwrap();
        assert_eq!(count.len(), body.len());
    }
}
