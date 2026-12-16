// Leading `::` selects the external `hmac` crate instead of the local `hmac` module
use ::hmac::{Hmac, KeyInit, Mac};
#[cfg(feature = "sha1")]
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::*;

/// Engine input recorded instead of transferred
#[derive(Default)]
struct Recorder {
    transfers: std::vec::Vec<(std::vec::Vec<u8>, bool)>,
}

impl Recorder {
    fn run(frags: &[&[u8]], ram: impl Fn(&[u8]) -> bool) -> (Self, bool) {
        let mut rec = Recorder::default();
        let mut block = Block([0; BLOCK]);
        let padded = stage(frags, &mut block, ram, |data, pad| {
            rec.transfers.push((data.to_vec(), pad));
        });
        (rec, padded)
    }

    fn bytes(&self) -> std::vec::Vec<u8> {
        self.transfers.iter().flat_map(|(d, _)| d.clone()).collect()
    }

    /// Check transfer-sequence invariants regardless of which paths produced it:
    /// the message arrives whole, non-final transfers are capped block multiples, and the final
    /// transfer has 1..=64 bytes and is the only padded one.
    fn check(&self, frags: &[&[u8]], padded: bool, case: &str) {
        let total: usize = frags.iter().map(|f| f.len()).sum();
        assert_eq!(self.bytes(), frags.concat(), "{case}: input {total} B");
        assert_eq!(padded, total > 0, "{case}: input {total} B");
        for (i, (data, pad)) in self.transfers.iter().enumerate() {
            let last = i + 1 == self.transfers.len();
            assert_eq!(*pad, last, "{case}: transfer {i} of {total} B");
            if last {
                assert!((1..=BLOCK).contains(&data.len()), "{case}: tail of {total} B");
            } else {
                assert!(
                    data.len().is_multiple_of(BLOCK) && data.len() <= DIRECT_MAX,
                    "{case}: transfer {i} of {data_len} B",
                    data_len = data.len()
                );
            }
        }
    }
}

/// Every message reaches the engine whole, in blocks it can close on: the caller's fragment
/// boundaries change neither what is hashed nor where padding lands.
#[test]
fn staged_blocks_and_tail() {
    let long: std::vec::Vec<u8> = (0..200u32).map(|i| i as u8).collect();
    let cases: &[&[&[u8]]] = &[
        &[],
        &[&[]],
        &[&[7]],
        &[&long[..63]],
        &[&long[..64]],
        &[&long[..65]],
        &[&long[..128]],
        &[&long[..1], &long[1..64]],
        &[&long[..30], &long[30..70], &long[70..200]],
        &[&long[..64], &[], &long[64..128]],
    ];
    for frags in cases {
        let total: usize = frags.iter().map(|f| f.len()).sum();
        let (rec, padded) = Recorder::run(frags, |_| false);
        rec.check(frags, padded, "staged");
        for (i, (data, _)) in rec.transfers.iter().enumerate() {
            if i + 1 < rec.transfers.len() {
                assert_eq!(data.len(), BLOCK, "staged transfer {i} of {total} B");
            }
        }
    }
}

/// The direct path passes whole-block RAM runs to the DMA in place: the same invariants hold
/// with every fragment eligible, with none, and with eligibility flipping mid-message.
#[test]
fn direct_runs_capped() {
    let long: std::vec::Vec<u8> = (0..20_000u32).map(|i| (i * 13 + 5) as u8).collect();
    let cases: &[&[&[u8]]] = &[
        &[&long[..64]],
        &[&long[..65]],
        &[&long[..128]],
        &[&long[..129]],
        &[&long[..4096]],
        &[&long[..20_000]],
        &[&long[..10], &long[10..1000], &long[1000..1024]],
        &[&long[..63], &long[63..64], &long[64..300]],
        &[&long[..4096], &[], &long[4096..4160]],
    ];
    for frags in cases {
        // Everything eligible, nothing eligible, and only fragments past a size threshold,
        // which is the pattern of a mixed flash-and-RAM message.
        for (name, ram) in [
            ("all", &(|_: &[u8]| true) as &dyn Fn(&[u8]) -> bool),
            ("none", &|_: &[u8]| false),
            ("mixed", &|d: &[u8]| d.len() > 100),
        ] {
            let (rec, padded) = Recorder::run(frags, ram);
            rec.check(frags, padded, name);
        }
    }

    // The cap splits an oversized run rather than letting the transfer grow past the bound
    let (rec, _) = Recorder::run(&[&long[..20_000]], |_| true);
    assert!(rec.transfers.len() >= 3, "20 kB crosses the cap twice");

    // A run ending flush on a block boundary leaves the closing transfer its data
    let (rec, padded) = Recorder::run(&[&long[..8192]], |_| true);
    rec.check(&[&long[..8192]], padded, "flush");
}

/// The engine as software, checking everything on the driver side of the `Engine` trait:
/// that a message arrives whole whatever the fragments were, that exactly one transfer closes it,
/// and that each algorithm reads the digest length it defines.
#[derive(Default)]
struct SoftEngine {
    algo: Option<Algo>,
    fed: std::vec::Vec<u8>,
    digest: std::vec::Vec<u8>,
}

impl SoftEngine {
    fn finish(&mut self) {
        self.digest = match self.algo.expect("a digest was begun") {
            #[cfg(feature = "sha1")]
            Algo::Sha1 => Sha1::digest(&self.fed).to_vec(),
            Algo::Sha256 => Sha256::digest(&self.fed).to_vec(),
        };
    }
}

impl Engine for SoftEngine {
    fn begin(&mut self, algo: Algo) {
        self.algo = Some(algo);
        self.fed.clear();
        self.digest.clear();
    }

    fn feed(&mut self, data: &[u8], pad: bool) {
        self.fed.extend_from_slice(data);
        if pad {
            self.finish();
        }
    }

    fn force_pad(&mut self) {
        self.finish();
    }

    fn read(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.digest);
    }
}

/// Both digests, over the lengths that land either side of every block and padding boundary,
/// each fed whole and split three ways.
#[test]
fn digests_across_sizes() {
    let msg: std::vec::Vec<u8> = (0..300u32).map(|i| (i * 37 + 11) as u8).collect();
    let mut e = SoftEngine::default();
    for len in [0usize, 1, 3, 32, 55, 56, 63, 64, 65, 100, 127, 128, 200, 300] {
        let (a, b) = (len / 3, 2 * len / 3);
        let split: [&[u8]; 4] = [&[], &msg[..a], &msg[a..b], &msg[b..len]];
        for frags in [&[&msg[..len]][..], &split[..]] {
            #[cfg(feature = "sha1")]
            {
                let mut sha1 = [0u8; 20];
                digest_into(&mut e, Algo::Sha1, frags, &mut sha1);
                assert_eq!(sha1[..], Sha1::digest(&msg[..len])[..], "sha1 {len} B");
            }

            let mut sha256 = [0u8; 32];
            digest_into(&mut e, Algo::Sha256, frags, &mut sha256);
            assert_eq!(sha256[..], Sha256::digest(&msg[..len])[..], "sha256 {len} B");
        }
    }
}

/// The direct path produces the same digest as the staged one, whichever fragments take it
#[test]
fn direct_and_staged_agree() {
    let msg: std::vec::Vec<u8> = (0..9_000u32).map(|i| (i * 41 + 3) as u8).collect();
    for len in [64usize, 65, 200, 4096, 8192, 8193, 9000] {
        for ram in [&(|_: &[u8]| true) as &dyn Fn(&[u8]) -> bool, &|d: &[u8]| d.len() > 100] {
            let mut e = SoftEngine::default();
            e.begin(Algo::Sha256);
            let mut block = Block([0; BLOCK]);
            let (a, b) = (len / 3, 2 * len / 3);
            let frags: [&[u8]; 3] = [&msg[..a], &msg[a..b], &msg[b..len]];
            let padded = stage(&frags, &mut block, ram, |data, pad| e.feed(data, pad));
            assert!(padded, "{len} B produced a closing transfer");
            let mut out = [0u8; 32];
            Engine::read(&mut e, &mut out);
            assert_eq!(out[..], Sha256::digest(&msg[..len])[..], "{len} B");
        }
    }
}

/// The ipad/opad construction, over the key lengths that pick different branches: shorter than
/// the block, exactly a block, and long enough to be hashed first.
#[test]
fn hmac_key_lengths() {
    let data = b"the quick brown fox jumps over the lazy dog";
    let mut e = SoftEngine::default();
    for key_len in [0usize, 1, 16, 32, 63, 64, 65, 131] {
        let key: std::vec::Vec<u8> = (0..key_len).map(|i| (i * 7 + 1) as u8).collect();
        let mut want = Hmac::<Sha256>::new_from_slice(&key).unwrap();
        want.update(data);
        let want: [u8; 32] = want.finalize().into_bytes().into();
        assert_eq!(hmac(&mut e, &key, data), want, "key {key_len} B");
    }
}

/// RFC 4231 case 6, an external vector for the long-key branch
#[test]
fn hmac_matches_rfc_4231() {
    let key = [0xAAu8; 131];
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let want = [
        0x60, 0xE4, 0x31, 0x59, 0x1E, 0xE0, 0xB6, 0x7F, 0x0D, 0x8A, 0x26, 0xAA, 0xCB, 0xF5, 0xB7, 0x7F, 0x8E, 0x0B,
        0xC6, 0x21, 0x37, 0x28, 0xC5, 0x14, 0x05, 0x46, 0x04, 0x0F, 0x0E, 0xE3, 0x7F, 0x54,
    ];
    assert_eq!(hmac(&mut SoftEngine::default(), &key, data), want);
}
