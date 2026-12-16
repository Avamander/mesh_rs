//! SHA-1, SHA-256, and HMAC using the HASH engine with hardware padding.
//!
//! Hash and HMAC operations share one transfer path and differ only in mode word, initial values,
//! and state-word count. DIN DMA reads only system RAM.
//! Whole blocks already in RAM are transferred
//! directly, while flash-resident and sub-block fragments pass through a staging block.
//! Empty
//! messages use forced padding.

use core::sync::atomic::Ordering;

use nrf_pac::cc_ctl::vals::{CryptoBusyStatus, HashBusyStatus, Mode as FlowMode};
use nrf_pac::cc_hash::vals::{Endian, Mode as HashMode};
use nrf_pac::{CC_CTL, CC_DIN, CC_HASH, CC_HOST_RGF, CC_MISC};

use crate::ctl::Cc310;
// The `Engine` trait below uses the name `Engine` in this module, so the fault engine enum is renamed
use crate::fault::Engine as Faulted;

/// The block size both digests share, and so the size of every transfer but the last
const BLOCK: usize = 64;

/// FIPS 180-4's SHA-256 initial hash values, h0 first
const SHA256_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// FIPS 180-4's SHA-1 initial hash values, h0 first
#[cfg(feature = "sha1")]
const SHA1_IV: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];

/// Hash algorithm supported by the HASH engine.
/// The type has no `Debug` and SHA-1 is behind a feature, since both survive LTO unused
/// and use flash in images that never hash with SHA-1.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    #[cfg(feature = "sha1")]
    Sha1,
    Sha256,
}

impl Algo {
    fn mode(self) -> HashMode {
        match self {
            #[cfg(feature = "sha1")]
            Algo::Sha1 => HashMode::Sha1,
            Algo::Sha256 => HashMode::Sha256,
        }
    }

    fn iv(self) -> &'static [u32] {
        match self {
            #[cfg(feature = "sha1")]
            Algo::Sha1 => &SHA1_IV,
            Algo::Sha256 => &SHA256_IV,
        }
    }

    /// Digest length in bytes: one word per state register
    pub fn digest_len(self) -> usize {
        self.iv().len() * 4
    }

    /// The initial values in the order the engine requires them written, top state word first,
    /// which the PS calls out as a condition for the digest coming out right.
    fn iv_writes(self) -> impl Iterator<Item = (usize, u32)> {
        self.iv().iter().copied().enumerate().rev()
    }
}

/// Register reads to wait through before declaring the engine unresponsive.
/// The wait scales with the
/// transfer, which [`DIRECT_MAX`] caps at 8 kB, so the longest legal wait is near 1,030 reads.
const POLL_LIMIT: u32 = 20_000;

/// Most bytes in one direct transfer.
/// The completion wait scales with the transfer, so this cap keeps [`POLL_LIMIT`] tight.
const DIRECT_MAX: usize = 8192;

/// Whether the DMA can read `data` where it lies: the nRF52840's 256 kB data RAM
fn in_ram(data: &[u8]) -> bool {
    let start = data.as_ptr() as usize;
    (0x2000_0000..0x2004_0000).contains(&start) && start.checked_add(data.len()).is_some_and(|end| end <= 0x2004_0000)
}

/// Whether a transfer failed to complete. Every digest read afterwards is meaningless
pub fn timed_out() -> bool {
    crate::fault::timed_out(Faulted::Hash)
}

/// Poll `ready` to a bound, latching the timeout if it never comes
fn spin_until(ready: impl Fn() -> bool) -> bool {
    crate::fault::wait(Faulted::Hash, POLL_LIMIT, ready)
}

/// The staging block for pieces the DMA cannot read in place.
/// The block is word-aligned, and the direct path passes RAM slices at any byte offset to the DMA.
#[repr(align(4))]
struct Block([u8; BLOCK]);

/// The clocked HASH engine. Dropping it gates the engine and DMA clocks again
pub struct Hash<'a> {
    cc: &'a mut Cc310,
    /// Bytes transferred to the engine so far in the digest under way
    fed: u64,
    /// Write the running total before the closing transfer.
    /// Off by default, since the engine's counter accumulates on its own, and the probe turns it on to show the two
    /// agree.
    write_cur_len: bool,
    /// `HASH_ENDIANNESS` at engine initialization, which the PS's prose and its own reset column
    /// disagree about.
    #[cfg(feature = "probes")]
    reset_endian: u32,
}

impl<'a> Hash<'a> {
    pub(crate) fn new(cc: &'a mut Cc310) -> Self {
        CC_MISC.hash_clk().write(|w| w.set_enable(true));
        CC_MISC.dma_clk().write(|w| w.set_enable(true));
        spin_until(|| {
            let s = CC_MISC.clk_status().read();
            s.hash_clk() && s.dma_clk()
        });
        spin_until(|| CC_CTL.hash_busy().read().status() == HashBusyStatus::Idle);
        CC_CTL.crypto_ctl().write(|w| w.set_mode(FlowMode::HashActive));
        // Explicitly set big-endian input packing because the product specification's prose and reset value disagree
        #[cfg(feature = "probes")]
        let reset_endian = CC_HASH.hash_endianness().read().0;
        CC_HASH.hash_endianness().write(|w| w.set_endian(Endian::BigEndian));
        CC_HASH.hash_pad().write(|w| w.set_enable(true));
        Hash {
            cc,
            fed: 0,
            write_cur_len: false,
            #[cfg(feature = "probes")]
            reset_endian,
        }
    }

    /// SHA-256 over the concatenation of `frags`
    pub fn sha256(&mut self, frags: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        digest_into(self, Algo::Sha256, frags, &mut out);
        out
    }

    /// SHA-1 over the concatenation of `frags`, for callers whose protocol still requires it
    #[cfg(feature = "sha1")]
    pub fn sha1(&mut self, frags: &[&[u8]]) -> [u8; 20] {
        let mut out = [0u8; 20];
        digest_into(self, Algo::Sha1, frags, &mut out);
        out
    }

    /// HMAC-SHA256 of `data` under `key`
    pub fn hmac_sha256(&mut self, key: &[u8], data: &[u8]) -> [u8; 32] {
        hmac(self, key, data)
    }

    /// The engine hardware version word
    pub fn version(&self) -> u32 {
        CC_HASH.hash_version().read().0
    }

    /// The engine's capability word: which digests, padding and HMAC support it was built with
    pub fn hw_flags(&self) -> u32 {
        CC_HASH.hash_hw_flags().read().0
    }

    /// Reset the engine and clear its latch: cycle the clock to unwedge it, then its own reset while
    /// clocked. Dropping the handle gates the clocks and returns the flow to bypass.
    pub(crate) fn reset(&mut self) {
        CC_MISC.hash_clk().write(|w| w.set_enable(false));
        CC_MISC.hash_clk().write(|w| w.set_enable(true));
        CC_HASH.hash_sw_reset().write(|w| w.set_reset(true));
        crate::fault::clear(Faulted::Hash);
    }

    /// `HASH_ENDIANNESS` at engine initialization, before this handle wrote it
    #[must_use]
    #[cfg(feature = "probes")]
    pub fn reset_endianness(&self) -> u32 {
        self.reset_endian
    }

    /// A two-transfer digest waiting on only one of the two busy registers between transfers.
    ///
    /// `crypto_only` true polls `CRYPTO_BUSY` alone, false `HASH_BUSY` alone, and a wrong digest
    /// shows which register the wait depends on.
    /// Both arms return a correct digest, so the shipping path polls both registers as a safeguard.
    #[cfg(feature = "probes")]
    pub fn probe_busy_register(&mut self, first: &[u8], last: &[u8], crypto_only: bool) -> [u8; 32] {
        self.begin(Algo::Sha256);
        for (data, pad) in [(first, false), (last, true)] {
            if pad {
                CC_HASH.hash_pad_auto().write(|w| w.set_hwpad(true));
            }
            self.dma_in(data);
            spin_until(|| {
                if crypto_only {
                    CC_CTL.crypto_busy().read().status() == CryptoBusyStatus::Idle
                } else {
                    CC_CTL.hash_busy().read().status() == HashBusyStatus::Idle
                }
            });
            self.fed += data.len() as u64;
            if pad {
                CC_HASH.hash_pad_auto().write(|w| w.set_hwpad(false));
            }
        }
        let mut out = [0u8; 32];
        self.read(&mut out);
        out
    }

    /// SHA-256 over one contiguous RAM run in a single DMA transfer, skipping the staging block.
    ///
    /// The shipping path sends RAM-resident whole-block runs directly, capped at [`DIRECT_MAX`] to
    /// keep the poll bound small, and stages flash data and partial blocks.
    /// This sends the whole fragment as one padded transfer up to the DIN DMA's 64 KB limit,
    /// and a wrong digest here shows whether the engine handles that.
    #[cfg(feature = "probes")]
    pub fn sha256_one_transfer(&mut self, data: &[u8]) -> [u8; 32] {
        self.begin(Algo::Sha256);
        if data.is_empty() {
            self.force_pad();
        } else {
            self.feed(data, true);
        }
        let mut out = [0u8; 32];
        self.read(&mut out);
        out
    }

    /// SHA-256 with the byte order written the other way, restoring it before returning
    #[cfg(feature = "probes")]
    pub fn sha256_little_endian(&mut self, data: &[u8]) -> [u8; 32] {
        CC_HASH.hash_endianness().write(|w| w.set_endian(Endian::LittleEndian));
        let mut out = [0u8; 32];
        digest_into(self, Algo::Sha256, &[data], &mut out);
        CC_HASH.hash_endianness().write(|w| w.set_endian(Endian::BigEndian));
        out
    }

    /// Write the engine's count of bytes preceding the transfer about to run.
    /// The count accumulates across transfer boundaries on its own, so only the probe writes it.
    fn set_cur_len(&self, bytes: u64) {
        CC_HASH.hash_cur_len_0().write_value(bytes as u32);
        CC_HASH.hash_cur_len_1().write_value((bytes >> 32) as u32);
    }

    /// Wait until both `CRYPTO_BUSY` and `HASH_BUSY` report idle
    fn wait_idle(&self) {
        spin_until(|| {
            CC_CTL.crypto_busy().read().status() == CryptoBusyStatus::Idle
                && CC_CTL.hash_busy().read().status() == HashBusyStatus::Idle
        });
    }

    /// Bytes digested so far, the count the hardware padding's length field is built from
    pub fn cur_len(&self) -> u64 {
        u64::from(CC_HASH.hash_cur_len_0().read()) | u64::from(CC_HASH.hash_cur_len_1().read()) << 32
    }

    /// One digest split across two transfers, with the byte counter read at each step and the
    /// software write of it optionally skipped.
    /// The samples show whether the engine accumulated on its own, and the digest shows whether the padding length is
    /// correct.
    #[cfg(feature = "probes")]
    pub fn probe_cur_len(&mut self, first: &[u8], last: &[u8], write_len: bool) -> ([u64; 3], [u8; 32]) {
        self.write_cur_len = write_len;
        self.begin(Algo::Sha256);
        let c0 = self.cur_len();
        self.feed(first, false);
        let c1 = self.cur_len();
        self.feed(last, true);
        let c2 = self.cur_len();
        let mut out = [0u8; 32];
        self.read(&mut out);
        self.write_cur_len = false;
        ([c0, c1, c2], out)
    }

    /// Start the DMA on the staging block and wait for it to be fetched
    fn dma_in(&mut self, data: &[u8]) {
        CC_HOST_RGF.icr().write(|w| w.set_mem_to_din_clear(true));
        // The block was written as plain memory, so the fence keeps those stores before the trigger
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        CC_DIN.src_mem_addr().write_value(data.as_ptr() as u32);
        CC_DIN.src_mem_size().write(|w| w.set_size(data.len() as u32));
        if !spin_until(|| CC_HOST_RGF.irr().read().mem_to_din_int()) {
            // The borrow on `data` ends here, so the transfer over it is stopped first
            self.cc.stop_dma(Faulted::Hash, POLL_LIMIT);
        }
        CC_HOST_RGF.icr().write(|w| w.set_mem_to_din_clear(true));
    }
}

impl Engine for Hash<'_> {
    /// Select the digest, load its initial values and zero the byte counter the padding length
    /// comes from.
    fn begin(&mut self, algo: Algo) {
        CC_HASH.hash_control().write(|w| w.set_mode(algo.mode()));
        for (i, h) in algo.iv_writes() {
            CC_HASH.hash_h(i).write_value(h);
        }
        self.fed = 0;
        self.set_cur_len(0);
    }

    fn feed(&mut self, data: &[u8], pad: bool) {
        if timed_out() {
            return;
        }
        if pad {
            // The engine's counter continues across transfer boundaries, so the padding length is
            // right without software writing the running total.
            if self.write_cur_len {
                self.set_cur_len(self.fed);
            }
            CC_HASH.hash_pad_auto().write(|w| w.set_hwpad(true));
        }
        self.dma_in(data);
        self.wait_idle();
        self.fed += data.len() as u64;
        if pad {
            CC_HASH.hash_pad_auto().write(|w| w.set_hwpad(false));
        }
    }

    /// Close a zero-length message, which has no transfer to append the padding to
    fn force_pad(&mut self) {
        CC_HASH.hash_pad_auto().write(|w| w.set_hwpad(true));
        CC_HASH.hash_pad_force().write(|w| w.set_enable(true));
        self.wait_idle();
        CC_HASH.hash_pad_force().write(|w| w.set_enable(false));
        CC_HASH.hash_pad_auto().write(|w| w.set_hwpad(false));
    }

    /// The finished digest: the state words as the big-endian byte string both algorithms define
    fn read(&mut self, out: &mut [u8]) {
        for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *chunk = CC_HASH.hash_h(i).read().to_be_bytes();
        }
    }
}

impl Drop for Hash<'_> {
    fn drop(&mut self) {
        CC_CTL.crypto_ctl().write(|w| w.set_mode(FlowMode::Bypass));
        CC_MISC.hash_clk().write(|w| w.set_enable(false));
        CC_MISC.dma_clk().write(|w| w.set_enable(false));
    }
}

/// Split `frags` into engine transfers: whole-block runs straight from where they lie when `ram`
/// allows it, everything else through the staging block, then a final 1..=64 byte transfer that
/// padding closes. False when an empty message produced none.
fn stage(frags: &[&[u8]], block: &mut Block, ram: impl Fn(&[u8]) -> bool, mut xfer: impl FnMut(&[u8], bool)) -> bool {
    let mut fill = 0;
    for frag in frags {
        let mut rest = *frag;
        while !rest.is_empty() {
            // A full block goes out only once more data is known to follow it, so whatever is
            // left at the end is never empty.
            if fill == BLOCK {
                xfer(&block.0, false);
                fill = 0;
            }
            // A block-aligned run goes out as it lies, and the last byte is always kept back so the
            // closing transfer has data to send whatever follows.
            if fill == 0 && rest.len() > BLOCK && ram(rest) {
                let n = (rest.len() - 1).min(DIRECT_MAX) / BLOCK * BLOCK;
                xfer(&rest[..n], false);
                rest = &rest[n..];
                continue;
            }
            let n = rest.len().min(BLOCK - fill);
            block.0[fill..fill + n].copy_from_slice(&rest[..n]);
            fill += n;
            rest = &rest[n..];
        }
    }
    if fill > 0 {
        xfer(&block.0[..fill], true);
    }
    fill > 0
}

/// Operations issued for one digest.
/// This interface allows tests to drive block splitting, the
/// closing transfer, and HMAC construction without hardware.
trait Engine {
    /// Start a digest under `algo`, discarding any state from the last one
    fn begin(&mut self, algo: Algo);
    /// Issue one transfer, `pad` closing the digest with the hardware padding block
    fn feed(&mut self, data: &[u8], pad: bool);
    /// Close a digest that has no data left to append the padding to
    fn force_pad(&mut self);
    /// Read the finished digest, whose length selects which state words to read
    fn read(&mut self, out: &mut [u8]);
}

/// One digest, from initial values to `out`: whole-block runs as the fragments offer them, then a
/// closing transfer the hardware pads.
fn digest_into<E: Engine>(e: &mut E, algo: Algo, frags: &[&[u8]], out: &mut [u8]) {
    e.begin(algo);
    let mut block = Block([0; BLOCK]);
    let padded = stage(frags, &mut block, in_ram, |data, pad| e.feed(data, pad));
    if !padded {
        e.force_pad();
    }
    e.read(out);
}

/// HMAC-SHA256: a key longer than the block is replaced by its digest, shorter keys are
/// zero-padded, and the two pad blocks go in as the first fragment of their digest.
fn hmac<E: Engine>(e: &mut E, key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k0 = [0u8; BLOCK];
    if key.len() > BLOCK {
        digest_into(e, Algo::Sha256, &[key], &mut k0[..32]);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5Cu8; BLOCK];
    for ((i, o), k) in ipad.iter_mut().zip(opad.iter_mut()).zip(&k0) {
        *i ^= k;
        *o ^= k;
    }
    let mut inner = [0u8; 32];
    digest_into(e, Algo::Sha256, &[&ipad, data], &mut inner);
    let mut out = [0u8; 32];
    digest_into(e, Algo::Sha256, &[&opad, &inner], &mut out);
    out
}

#[cfg(test)]
mod tests;
