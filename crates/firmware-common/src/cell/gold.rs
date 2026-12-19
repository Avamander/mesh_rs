//! Length-31 Gold sequence `c(n)` of 36.211 7.2, used for LTE scrambling and reference signals

/// Pseudo-random sequence generator with its first 1600 outputs discarded
pub struct Gold {
    /// `x1(n)` to `x1(n + 30)` in bits 0 to 30
    x1: u32,
    /// `x2(n)` to `x2(n + 30)` in bits 0 to 30
    x2: u32,
}

impl Gold {
    /// Generator positioned at `c(0)` for initial value `c_init`
    #[must_use]
    pub fn new(c_init: u32) -> Self {
        let mut gold = Self {
            x1: 1,
            x2: c_init & 0x7fff_ffff,
        };
        gold.skip(1600);
        gold
    }

    /// Next bit of `c(n)`
    pub fn next_bit(&mut self) -> u8 {
        let out = ((self.x1 ^ self.x2) & 1) as u8;
        let x1 = (self.x1 ^ (self.x1 >> 3)) & 1;
        let x2 = (self.x2 ^ (self.x2 >> 1) ^ (self.x2 >> 2) ^ (self.x2 >> 3)) & 1;
        self.x1 = (self.x1 >> 1) | (x1 << 30);
        self.x2 = (self.x2 >> 1) | (x2 << 30);
        out
    }

    /// Advance by `count` bits
    pub fn skip(&mut self, count: usize) {
        for _ in 0..count {
            self.next_bit();
        }
    }
}
