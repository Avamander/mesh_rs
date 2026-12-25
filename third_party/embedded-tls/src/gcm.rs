//! AES-128-GCM (NIST SP 800-38D) with 96-bit nonces and 128-bit tags.
//!
//! The AES block function runs on the engine registered through [`set_aes_engine`], or in software if none is
//! registered.
//! GHASH uses 32-bit widening multiplications, whose operands and results do not index memory or select branches.

use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadCore, AeadInOut, Error, Key, KeyInit, KeySizeUser, Nonce, Tag, TagPosition};
use aes_gcm::aes::Aes128;
use aes_gcm::aes::cipher::BlockCipherEncrypt;
use digest::consts::{U12, U16};
use digest::{CtOutput, OutputSizeUser};

const BLOCK: usize = 16;

/// Counter blocks encrypted per engine call, which limits how long one call occupies a shared engine
const BATCH: usize = 16;

/// Maximum plaintext length in bytes under one nonce
const PLAINTEXT_MAX: u64 = (1 << 36) - 32;

/// Platform AES-128-ECB block encryption callback.
/// Encrypts each block in place under the 16-byte key, or leaves the blocks unmodified and returns `false` when the
/// engine is busy.
pub struct AesEngine(pub fn(&[u8; BLOCK], &mut [[u8; BLOCK]]) -> bool);

static ENGINE: AtomicPtr<AesEngine> = AtomicPtr::new(ptr::null_mut());

/// Register the AES block encryption for all TLS connections
pub fn set_aes_engine(engine: &'static AesEngine) {
    ENGINE.store(ptr::from_ref(engine).cast_mut(), Ordering::Release);
}

fn aes_engine() -> Option<&'static AesEngine> {
    // SAFETY: the pointer is null or came from the `&'static AesEngine` stored by `set_aes_engine`, and it is only
    // read through a shared reference.
    unsafe { ENGINE.load(Ordering::Acquire).as_ref() }
}

enum BlockCipher {
    Engine(&'static AesEngine, [u8; BLOCK]),
    Software(Aes128),
}

impl BlockCipher {
    fn encrypt(&self, blocks: &mut [[u8; BLOCK]]) {
        match self {
            Self::Engine(engine, key) => {
                if !(engine.0)(key, blocks) {
                    encrypt_in_software(&Aes128::new(key.into()), blocks);
                }
            }
            Self::Software(aes) => encrypt_in_software(aes, blocks),
        }
    }
}

fn encrypt_in_software(aes: &Aes128, blocks: &mut [[u8; BLOCK]]) {
    for block in blocks {
        aes.encrypt_block(block.into());
    }
}

/// AES-128-GCM under one key
pub struct Aes128Gcm {
    cipher: BlockCipher,
    /// GHASH key, the encrypted zero block
    hash_key: Element,
}

impl KeySizeUser for Aes128Gcm {
    type KeySize = U16;
}

impl KeyInit for Aes128Gcm {
    fn new(key: &Key<Self>) -> Self {
        let cipher = match aes_engine() {
            Some(engine) => BlockCipher::Engine(engine, (*key).into()),
            None => BlockCipher::Software(Aes128::new(key)),
        };
        let mut block = [[0; BLOCK]];
        cipher.encrypt(&mut block);
        Self {
            cipher,
            hash_key: Element::from_block(&block[0]),
        }
    }
}

impl AeadCore for Aes128Gcm {
    type NonceSize = U12;
    type TagSize = U16;
    const TAG_POSITION: TagPosition = TagPosition::Postfix;
}

impl AeadInOut for Aes128Gcm {
    fn encrypt_inout_detached(
        &self,
        nonce: &Nonce<Self>,
        associated_data: &[u8],
        mut buffer: InOutBuf<'_, '_, u8>,
    ) -> Result<Tag<Self>, Error> {
        if buffer.len() as u64 > PLAINTEXT_MAX {
            return Err(Error);
        }
        self.apply_keystream(nonce, buffer.reborrow());
        Ok(self.tag(nonce, associated_data, buffer.get_out()))
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &Nonce<Self>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        tag: &Tag<Self>,
    ) -> Result<(), Error> {
        if buffer.len() as u64 > PLAINTEXT_MAX {
            return Err(Error);
        }
        // `CtOutput` compares in constant time
        let expected = CtOutput::<Ghash>::new(self.tag(nonce, associated_data, buffer.get_in()));
        if expected != CtOutput::new(*tag) {
            return Err(Error);
        }
        self.apply_keystream(nonce, buffer);
        Ok(())
    }
}

impl Aes128Gcm {
    /// XOR the counter-mode keystream into `buffer`, starting at counter 2 because counter 1 masks the tag
    fn apply_keystream(&self, nonce: &Nonce<Self>, buffer: InOutBuf<'_, '_, u8>) {
        let mut rest = buffer;
        let mut counter = 2u32;
        while !rest.is_empty() {
            let len = rest.len().min(BATCH * BLOCK);
            let (mut chunk, tail) = rest.split_at(len);
            let mut keystream = [[0; BLOCK]; BATCH];
            let blocks = &mut keystream[..len.div_ceil(BLOCK)];
            for block in blocks.iter_mut() {
                *block = counter_block(nonce, counter);
                counter = counter.wrapping_add(1);
            }
            self.cipher.encrypt(blocks);
            chunk.xor_in2out(&keystream.as_flattened()[..len]);
            rest = tail;
        }
    }

    fn tag(&self, nonce: &Nonce<Self>, associated_data: &[u8], ciphertext: &[u8]) -> Tag<Self> {
        let mut ghash = Ghash {
            key: self.hash_key,
            state: Element([0; 4]),
        };
        ghash.update_padded(associated_data);
        ghash.update_padded(ciphertext);
        let mut lengths = [0; BLOCK];
        lengths[..8].copy_from_slice(&(associated_data.len() as u64 * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&(ciphertext.len() as u64 * 8).to_be_bytes());
        ghash.update(&lengths);

        let mut mask = [counter_block(nonce, 1)];
        self.cipher.encrypt(&mut mask);
        let mut tag = ghash.state.to_block();
        for (byte, mask) in tag.iter_mut().zip(mask[0]) {
            *byte ^= mask;
        }
        tag.into()
    }
}

fn counter_block(nonce: &Nonce<Aes128Gcm>, counter: u32) -> [u8; BLOCK] {
    let mut block = [0; BLOCK];
    block[..12].copy_from_slice(nonce);
    block[12..].copy_from_slice(&counter.to_be_bytes());
    block
}

/// Element of GF(2^128) stored as four 32-bit words, least-significant word first
#[derive(Clone, Copy)]
struct Element([u32; 4]);

impl Element {
    fn from_block(block: &[u8; BLOCK]) -> Self {
        let value = u128::from_be_bytes(*block);
        Self([value as u32, (value >> 32) as u32, (value >> 64) as u32, (value >> 96) as u32])
    }

    fn to_block(self) -> [u8; BLOCK] {
        let mut block = [0; BLOCK];
        for (i, word) in self.0.iter().enumerate() {
            block[12 - 4 * i..16 - 4 * i].copy_from_slice(&word.to_be_bytes());
        }
        block
    }

    fn add(self, other: Self) -> Self {
        let (a, b) = (self.0, other.0);
        Self([a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]])
    }

    /// Product modulo x^128 + x^7 + x^2 + x + 1
    fn mul(self, other: Self) -> Self {
        let (a, b) = (self.0, other.0);
        let low = mul_64([a[0], a[1]], [b[0], b[1]]);
        let high = mul_64([a[2], a[3]], [b[2], b[3]]);
        let both = mul_64([a[0] ^ a[2], a[1] ^ a[3]], [b[0] ^ b[2], b[1] ^ b[3]]);
        let middle = [both[0] ^ low[0] ^ high[0], both[1] ^ low[1] ^ high[1]];
        let mut words = [
            low[0] as u32,
            (low[0] >> 32) as u32,
            (low[1] ^ middle[0]) as u32,
            ((low[1] ^ middle[0]) >> 32) as u32,
            (high[0] ^ middle[1]) as u32,
            ((high[0] ^ middle[1]) >> 32) as u32,
            high[1] as u32,
            (high[1] >> 32) as u32,
        ];

        // GHASH bit order is reflected, so shift the 255-bit carryless product left by one bit before reduction
        let mut carry = 0;
        for word in &mut words {
            let shifted = *word << 1 | carry;
            carry = *word >> 31;
            *word = shifted;
        }
        for i in 0..4 {
            let word = words[i];
            words[i + 4] ^= word ^ word >> 1 ^ word >> 2 ^ word >> 7;
            words[i + 3] ^= word << 31 ^ word << 30 ^ word << 25;
        }
        Self([words[4], words[5], words[6], words[7]])
    }
}

/// Carryless 64-bit by 64-bit product as low and high halves, from three 32-bit products
#[inline(always)]
fn mul_64(a: [u32; 2], b: [u32; 2]) -> [u64; 2] {
    let low = mul_32(a[0], b[0]);
    let high = mul_32(a[1], b[1]);
    let middle = mul_32(a[0] ^ a[1], b[0] ^ b[1]) ^ low ^ high;
    [low ^ middle << 32, high ^ middle >> 32]
}

/// Carryless 32-bit by 32-bit product.
/// Each operand is split into four 4-bit-spaced lanes so integer-multiply carries fall into the zeroed gaps that
/// `WIDE` clears.
/// Marked `#[inline(never)]` because `mul_64` calls it three times.
#[inline(never)]
fn mul_32(a: u32, b: u32) -> u64 {
    const MASK: u32 = 0x1111_1111;
    const WIDE: u64 = 0x1111_1111_1111_1111;
    let split = |word: u32| {
        [
            u64::from(word & MASK),
            u64::from(word & MASK << 1),
            u64::from(word & MASK << 2),
            u64::from(word & MASK << 3),
        ]
    };
    let (a, b) = (split(a), split(b));
    let product = [
        a[0] * b[0] ^ a[1] * b[3] ^ a[2] * b[2] ^ a[3] * b[1],
        a[0] * b[1] ^ a[1] * b[0] ^ a[2] * b[3] ^ a[3] * b[2],
        a[0] * b[2] ^ a[1] * b[1] ^ a[2] * b[0] ^ a[3] * b[3],
        a[0] * b[3] ^ a[1] * b[2] ^ a[2] * b[1] ^ a[3] * b[0],
    ];
    product[0] & WIDE | product[1] & WIDE << 1 | product[2] & WIDE << 2 | product[3] & WIDE << 3
}

/// GHASH authenticator state
struct Ghash {
    key: Element,
    state: Element,
}

impl OutputSizeUser for Ghash {
    type OutputSize = U16;
}

impl Ghash {
    fn update(&mut self, block: &[u8; BLOCK]) {
        self.state = self.state.add(Element::from_block(block)).mul(self.key);
    }

    /// Hash `data`, with the last block padded with zeros
    fn update_padded(&mut self, data: &[u8]) {
        let (blocks, tail) = data.as_chunks::<BLOCK>();
        for block in blocks {
            self.update(block);
        }
        if !tail.is_empty() {
            let mut block = [0; BLOCK];
            block[..tail.len()].copy_from_slice(tail);
            self.update(&block);
        }
    }
}
