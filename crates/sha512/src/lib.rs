//! SHA-512 (FIPS 180-4) with the 80 rounds rolled into a loop, trading throughput for flash.
//! The `unrolled` feature unrolls eight rounds for throughput.

#![no_std]

/// Fractional square roots of the first 8 primes, the initial hash value
const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// Fractional cube roots of the first 80 primes, the round constants
const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Streaming SHA-512 producing a 64-byte digest
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    /// Partial block awaiting its 128th byte
    block: [u8; 128],
    fill: usize,
    /// Total message bytes, wide enough for the 128-bit length field
    len: u128,
}

impl Sha512 {
    #[must_use]
    pub fn new() -> Self {
        Sha512 {
            state: IV,
            block: [0; 128],
            fill: 0,
            len: 0,
        }
    }

    #[inline]
    pub fn update(&mut self, data: impl AsRef<[u8]>) {
        self.update_bytes(data.as_ref());
    }

    fn update_bytes(&mut self, mut data: &[u8]) {
        self.len += data.len() as u128;
        if self.fill > 0 {
            let take = data.len().min(128 - self.fill);
            self.block[self.fill..self.fill + take].copy_from_slice(&data[..take]);
            self.fill += take;
            if self.fill < 128 {
                return;
            }
            compress(&mut self.state, &self.block);
            self.fill = 0;
            data = &data[take..];
        }
        let (blocks, rest) = data.as_chunks::<128>();
        for block in blocks {
            compress(&mut self.state, block);
        }
        self.block[..rest.len()].copy_from_slice(rest);
        self.fill = rest.len();
    }

    #[must_use]
    pub fn finalize(mut self) -> [u8; 64] {
        // The message ends with 0x80, zeros, then the bit length as a 128-bit big-endian field
        let bits = self.len << 3;
        self.block[self.fill] = 0x80;
        self.block[self.fill + 1..].fill(0);
        // A tail past 111 bytes does not leave room for the length field, so it requires one more block
        if self.fill > 111 {
            compress(&mut self.state, &self.block);
            self.block.fill(0);
        }
        self.block[112..].copy_from_slice(&bits.to_be_bytes());
        compress(&mut self.state, &self.block);
        let mut out = [0u8; 64];
        for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }

    /// One-shot digest of `data`
    #[must_use]
    pub fn digest(data: impl AsRef<[u8]>) -> [u8; 64] {
        let mut hasher = Sha512::new();
        hasher.update(data);
        hasher.finalize()
    }
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

/// One compression over a 128-byte block, eight rounds per iteration.
/// The message schedule is computed in place, 16 words at a time.
#[cfg(feature = "unrolled")]
fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 16];
    for (word, chunk) in w.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    // The variables rotate by name, so no values move between rounds
    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $w:expr) => {
            let s1 = $e.rotate_right(14) ^ $e.rotate_right(18) ^ $e.rotate_right(41);
            let t1 = $h
                .wrapping_add(s1)
                .wrapping_add($g ^ ($e & ($f ^ $g)))
                .wrapping_add($k)
                .wrapping_add($w);
            let s0 = $a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39);
            $d = $d.wrapping_add(t1);
            $h = t1.wrapping_add(s0).wrapping_add(($a & $b) | ($c & ($a | $b)));
        };
    }
    for (i, k) in K.as_chunks::<8>().0.iter().enumerate() {
        if i >= 2 && i % 2 == 0 {
            for j in 0..16 {
                let (x, y) = (w[(j + 1) % 16], w[(j + 14) % 16]);
                let s0 = x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
                let s1 = y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6);
                w[j] = w[j].wrapping_add(s0).wrapping_add(w[(j + 9) % 16]).wrapping_add(s1);
            }
        }
        let v = &w.as_chunks::<8>().0[i % 2];
        round!(a, b, c, d, e, f, g, h, k[0], v[0]);
        round!(h, a, b, c, d, e, f, g, k[1], v[1]);
        round!(g, h, a, b, c, d, e, f, k[2], v[2]);
        round!(f, g, h, a, b, c, d, e, k[3], v[3]);
        round!(e, f, g, h, a, b, c, d, k[4], v[4]);
        round!(d, e, f, g, h, a, b, c, k[5], v[5]);
        round!(c, d, e, f, g, h, a, b, k[6], v[6]);
        round!(b, c, d, e, f, g, h, a, k[7], v[7]);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// One compression over a 128-byte block
#[cfg(not(feature = "unrolled"))]
fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (word, chunk) in w.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (&ki, &wi) in K.iter().zip(w.iter()) {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(ki).wrapping_add(wi);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(test)]
mod tests {
    use sha2::Digest;

    use super::*;

    fn hex64(s: &str) -> [u8; 64] {
        let mut out = [0u8; 64];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    /// 256 distinct bytes, so a misplaced offset or a flipped endianness cannot cancel out
    fn pattern() -> [u8; 256] {
        let mut buf = [0u8; 256];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        buf
    }

    #[test]
    fn fips_known_answers() {
        assert_eq!(
            Sha512::digest(b""),
            hex64(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            )
        );
        assert_eq!(
            Sha512::digest(b"abc"),
            hex64(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    /// Lengths straddling the 111/112 length-field threshold and the 128-byte block edge
    #[test]
    fn padding_boundaries() {
        let buf = pattern();
        for len in [0usize, 1, 55, 56, 111, 112, 113, 127, 128, 129, 240, 256] {
            let oracle = sha2::Sha512::digest(&buf[..len]);
            assert_eq!(Sha512::digest(&buf[..len])[..], oracle[..], "{len} B");
        }
    }

    #[test]
    fn streaming_matches_one_shot() {
        let buf = pattern();
        let one_shot = Sha512::digest(buf);
        for (a, b) in [
            (0, 0),
            (1, 5),
            (64, 128),
            (111, 223),
            (127, 129),
            (128, 128),
            (128, 256),
        ] {
            let mut hasher = Sha512::new();
            hasher.update(&buf[..a]);
            hasher.update(&buf[a..b]);
            hasher.update(&buf[b..]);
            assert_eq!(hasher.finalize(), one_shot, "split at {a} and {b}");
        }
    }
}
