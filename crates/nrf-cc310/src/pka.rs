//! The PKA engine: a bignum modular ALU over virtual registers in the 4 kB PKA SRAM.
//!
//! Operands are little-endian 32-bit words, least significant word first.
//! Every virtual register is sized for a 256-bit operand plus 64 engine-internal bits that must be loaded as zero.

#[cfg(feature = "probes")]
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub use nrf_pac::cc_pka::vals::Opcode;
use nrf_pac::cc_pka::vals::{ConstA, PkaDoneStatus};
use nrf_pac::{CC_MISC, CC_PKA};

use crate::ctl::Cc310;
use crate::fault::Engine;

/// Words in one operand, since the driver works at a fixed 256-bit operand size
pub const OPERAND_WORDS: usize = 8;

/// An opcode's LEN field indexes the PKA_L size table: slot 0 is the modulus size every operation
/// runs at, slot 1 the double-width intermediates of the microcoded ones.
pub const LEN_OP: u8 = 0;

/// Register reads to wait through before declaring the engine unresponsive, well past the 12,273 a `ModExp`
/// takes to complete.
const POLL_LIMIT: u32 = 200_000;

/// The operand-size table as the engine holds it, for confirming that a size write took effect
#[cfg(feature = "probes")]
pub fn op_sizes() -> [u16; 8] {
    core::array::from_fn(|i| CC_PKA.pka_l(i).read().op_size())
}

/// Arm of the map refresh used to deliver an operation
#[derive(Clone, Copy)]
pub(crate) enum Path {
    /// Delivered onto the page the destination already held
    InPlace,
    /// Swapped with T0 or T1, found in two comparisons
    Scratch,
    /// Swapped with some other register, found by searching the mirror
    Search,
}

#[cfg(feature = "probes")]
static REFRESH_PATHS: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

/// Refreshes taken by each arm, in `Path` order
#[cfg(feature = "probes")]
#[must_use]
pub fn refresh_paths() -> [u32; 3] {
    core::array::from_fn(|i| REFRESH_PATHS[i].load(Ordering::Relaxed))
}

#[inline]
pub(crate) fn bump(path: Path) {
    #[cfg(feature = "probes")]
    REFRESH_PATHS[path as usize].fetch_add(1, Ordering::Relaxed);
    #[cfg(not(feature = "probes"))]
    let _ = path;
}

/// Whether an operation failed to complete. Every result read afterwards is meaningless
pub fn timed_out() -> bool {
    crate::fault::timed_out(Engine::Pka)
}

/// Poll `ready` to a bound, latching the timeout if it never comes
fn spin_until(ready: impl FnMut() -> bool) -> bool {
    crate::fault::wait(Engine::Pka, POLL_LIMIT, ready)
}

/// Whether an opcode write waits for pipe room first, which a probe can switch off
#[cfg(feature = "probes")]
static PIPE_WAIT: AtomicBool = AtomicBool::new(true);

/// Turn the pre-write `PKA_PIPE` wait on or off, and report what it was
#[cfg(feature = "probes")]
pub fn set_pipe_wait(on: bool) -> bool {
    PIPE_WAIT.swap(on, Ordering::Relaxed)
}

/// Fill every PKA register and tail with `0xA5A5_5A5A` to test next-session initialization
#[cfg(feature = "probes")]
pub fn poison_registers(cc: &mut Cc310) {
    let mut pka = cc.pka();
    for reg in 0..32u8 {
        pka.load(reg, &[0xA5A5_5A5A; VREG_WORDS]);
    }
}

/// Wait for room in the pipe before writing an opcode.
///
/// `PKA_PIPE` reads not Ready while an opcode is queued behind a running one, and a write in that state is lost.
#[inline(always)]
fn pipe_ready() -> bool {
    !pipe_wait() || spin_until(|| CC_PKA.pka_pipe().read().status())
}

/// Whether an opcode write waits for pipe room, always `true` without the `probes` feature
#[inline(always)]
fn pipe_wait() -> bool {
    #[cfg(feature = "probes")]
    {
        PIPE_WAIT.load(Ordering::Relaxed)
    }
    #[cfg(not(feature = "probes"))]
    {
        true
    }
}

/// Words per virtual register: the operand plus the 64 engine-internal bits, 64-bit aligned
pub const VREG_WORDS: usize = 10;

/// Mask for five-bit PKA register fields (32 virtual registers)
#[cfg(feature = "probes")]
const REG_MASK: u8 = 0x1F;

/// The operand fields of one opcode, in the order `OPCODE` packs them, bundled so the issue paths
/// do not take seven positional arguments of one type.
#[derive(Clone, Copy)]
struct Operands {
    a: u8,
    const_a: ConstA,
    b: u8,
    r: u8,
    tag: u8,
}

impl Operands {
    /// Operand A names a register, which is every opcode but `ModInv`
    #[cfg(feature = "probes")]
    const fn reg(a: u8, b: u8, r: u8) -> Operands {
        Operands {
            a,
            const_a: ConstA::Register,
            b,
            r,
            tag: 0,
        }
    }

    /// With operand C riding in the TAG field, as the fused multiply-add takes it
    const fn tagged(a: u8, b: u8, r: u8, tag: u8) -> Operands {
        Operands {
            a,
            const_a: ConstA::Register,
            b,
            r,
            tag,
        }
    }

    /// Operand A is the immediate `a` rather than a register index
    const fn immediate(a: u8, b: u8, r: u8) -> Operands {
        Operands {
            a,
            const_a: ConstA::Constant,
            b,
            r,
            tag: 0,
        }
    }
}

// Virtual register roles.
// N/Np/T0/T1 use the engine's reset mapping (R0/R1/R30/R31), since the engine reads N/Np itself and uses T0/T1 as
// scratch.
// One-shot operands are stored from R2, and everything past R5 is algorithm state, which the X25519 ladder keeps
// resident.
const R_N: u8 = 0;
const R_NP: u8 = 1;
const R_A: u8 = 2;
const R_B: u8 = 3;
const R_C: u8 = 4;
const R_RES: u8 = 5;

/// PKA SRAM word address of a virtual register in the boot-time partitioning, all 32 fitting the
/// 4 kB SRAM at 10 words each, a layout only the initial MEMORY_MAP programming uses.
const fn sram_addr(reg: u8) -> u32 {
    reg as u32 * VREG_WORDS as u32
}

/// N_NP_T0_T1's reset value, N at R0, Np at R1, T0 at R30, T1 at R31, which only the probe that
/// skips the context restore needs to put back.
#[cfg(feature = "probes")]
const N_NP_T0_T1_DEFAULT: u32 = 0x000F_F820;

/// PKA SRAM word address a virtual register currently maps to, read from the engine
fn map_addr(reg: u8) -> u32 {
    CC_PKA.memory_map(reg as usize).read().0
}

/// Write one opcode to the engine.
/// The write starts the operation and does not apply backpressure: issued behind a still-running operation it is
/// dropped, so every caller waits on `PKA_PIPE` first.
#[inline(always)]
fn write_opcode(op: Opcode, len: u8, ops: Operands) {
    CC_PKA.opcode().write(|w| w.0 = opcode_word(op, len, ops));
}

/// The `OPCODE` word of one operation
#[inline(always)]
const fn opcode_word(op: Opcode, len: u8, ops: Operands) -> u32 {
    let mut w = nrf_pac::cc_pka::regs::Opcode(0);
    w.set_opcode(op);
    w.set_len(len);
    w.set_reg_a(ops.a);
    w.set_const_a(ops.const_a);
    w.set_reg_b(ops.b);
    w.set_reg_r(ops.r);
    w.set_tag(ops.tag);
    w.0
}

/// One modular operation of a formula, packed as its `OPCODE` word
#[derive(Clone, Copy)]
pub(crate) struct Step(u32);

impl Step {
    /// r = a + b
    pub const fn add(a: u8, b: u8, r: u8) -> Step {
        Step(opcode_word(Opcode::ModAddInc, LEN_OP, Operands::tagged(a, b, r, 0)))
    }
    /// r = a - b
    pub const fn sub(a: u8, b: u8, r: u8) -> Step {
        Step(opcode_word(Opcode::ModSubDecNeg, LEN_OP, Operands::tagged(a, b, r, 0)))
    }
    /// r = a * b
    pub const fn mul(a: u8, b: u8, r: u8) -> Step {
        Step(opcode_word(Opcode::ModMul, LEN_OP, Operands::tagged(a, b, r, 0)))
    }
    /// r = a * b + c
    pub const fn mla(a: u8, b: u8, c: u8, r: u8) -> Step {
        Step(opcode_word(Opcode::ModMlac, LEN_OP, Operands::tagged(a, b, r, c)))
    }

    /// The step with its `b` and `r` register indices XORed with `b` and `r`
    pub fn xor_registers(self, b: u8, r: u8) -> Step {
        let mut mask = nrf_pac::cc_pka::regs::Opcode(0);
        mask.set_reg_b(b);
        mask.set_reg_r(r);
        Step(self.0 ^ mask.0)
    }

    /// Opcode and registers `a`, `b`, `c` and `r`
    #[cfg(any(test, feature = "probes"))]
    pub fn unpack(self) -> (Opcode, [u8; 4]) {
        let word = nrf_pac::cc_pka::regs::Opcode(self.0);
        (word.opcode(), [word.reg_a(), word.reg_b(), word.tag(), word.reg_r()])
    }
}

/// A modulus with its Barrett parameter `Np = floor(2^(bits + 64 + 8 - 1) / n)` (64 = the PKA
/// word, 8 = the engine's extra bits), precomputed because both are constant for a curve.
#[derive(Clone, Copy)]
pub struct Modulus {
    /// Little-endian words of n
    pub n: [u32; OPERAND_WORDS],
    /// Little-endian words of Np, where 73 bits covers every 256-bit-class modulus
    pub np: [u32; 3],
    /// Exact bit length of n, programmed as the operand size
    pub bits: u16,
}

/// The curve25519 field prime p = 2^255 - 19, whose Np is exactly 2^71
pub const P25519: Modulus = Modulus {
    n: [
        0xFFFF_FFED,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0x7FFF_FFFF,
    ],
    np: [0x0000_0000, 0x0000_0000, 0x0000_0080],
    bits: 255,
};

/// p - 2, the Fermat inversion exponent for the field above
pub const P25519_MINUS_2: [u32; OPERAND_WORDS] = [
    0xFFFF_FFEB,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0x7FFF_FFFF,
];

/// The Ed25519 group order l = 2^252 + 27742317777372353535851937790883648493, whose Np is
/// 2^72 - 1.
pub const ED25519_ORDER: Modulus = Modulus {
    n: [
        0x5CF5_D3ED,
        0x5812_631A,
        0xA2F7_9CD6,
        0x14DE_F9DE,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x1000_0000,
    ],
    np: [0xFFFF_FFFF, 0xFFFF_FFFF, 0x0000_00FF],
    bits: 253,
};

/// Pipeline behavior for operations issued back to back
#[derive(Clone, Copy, Default)]
#[cfg(feature = "probes")]
pub struct PipeArm {
    /// First words of an independent pair's two results
    pub independent: [u32; 2],
    /// First word of a pair where the second operation reads the first's destination
    pub dependent: u32,
    /// True when `PKA_DONE` read busy with a second operation queued behind a running one, confirming
    /// that one level read acts as a barrier over a whole sequence.
    pub done_while_queued: bool,
    /// First word of a dependent chain's accumulator, `chain_adds + 1` times the addend
    pub chain: u32,
    pub chain_adds: u32,
    /// The map is still a permutation of the 32 pages
    pub bijective: bool,
    /// `PKA_PIPE` still read Ready with a `ModExp` running under it, so this is the arm that would
    /// catch a part where it means something.
    pub pipe_ready_while_busy: bool,
}

/// One operation of a timed chain, with its registers from [`chain`]
#[derive(Clone, Copy)]
#[cfg(feature = "probes")]
pub struct ChainOp {
    pub op: Opcode,
    pub a: u8,
    pub b: u8,
    pub r: u8,
    /// Operand C of a fused multiply-add, else 0
    pub c: u8,
}

/// Registers of a timed chain
#[cfg(feature = "probes")]
pub mod chain {
    /// First operand, loaded by the probe and never written by a chain
    pub const A: u8 = 12;
    /// Second operand, loaded by the probe and never written by a chain
    pub const B: u8 = 13;
    /// Accumulator, which starts as a copy of `A` and is the result
    pub const ACC: u8 = 14;
    pub const ZERO: u8 = 15;
    pub const X: u8 = 16;
    pub const Y: u8 = 17;
}

/// Submission path of a timed chain
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "probes")]
pub enum ChainIssue {
    /// The driver's normal submission path
    Driver,
    /// A loop in RAM that polls `PKA_PIPE` and writes a packed word
    PipeLoop,
    /// The same loop polling `PKA_DONE` instead, so no operation is queued behind another
    DoneLoop,
}

/// Outcome of a timed chain
#[derive(Clone, Copy, Default)]
#[cfg(feature = "probes")]
pub struct ChainArm {
    /// Time from the first opcode to completion of the last, in units of the caller's clock
    pub ticks: u32,
    /// Polls that read not Ready or not Completed, which the driver path does not count
    pub waits: u32,
    /// A poll ran out of attempts
    pub timed_out: bool,
    pub result: [u32; OPERAND_WORDS],
}

/// Issue `words` in order, `rounds` times, and return the number of polls that had to repeat, or `None` if one ran out.
/// The loop runs from RAM without a call, so its own time is a few cycles and two bus accesses per opcode.
#[cfg(feature = "probes")]
#[cfg_attr(target_os = "none", unsafe(link_section = ".data.nrf_cc310.issue_chain"))]
#[allow(unsafe_code, reason = "the RAM placement takes an unsafe link_section")]
#[inline(never)]
fn issue_chain(words: &[u32], rounds: u32, wait_done: bool) -> Option<u32> {
    let mut waits = 0;
    for _ in 0..rounds {
        for &word in words {
            let mut polls = 0;
            while !(if wait_done {
                CC_PKA.pka_done().read().status() == PkaDoneStatus::Completed
            } else {
                CC_PKA.pka_pipe().read().status()
            }) {
                polls += 1;
                if polls == POLL_LIMIT {
                    return None;
                }
            }
            waits += polls;
            CC_PKA.opcode().write(|w| w.0 = word);
        }
    }
    Some(waits)
}

/// Changes a run of microcoded operations makes to the modulus context.
///
/// The probe does not restore the context and inspects everything the engine could have changed.
/// The bitmasks have one bit per item, so a console line lists what changed,
/// and the T0 and T1 samples distinguish the engine's scratch writes from a context write.
#[derive(Clone, Copy, Default)]
#[cfg(feature = "probes")]
pub struct ContextProbe {
    /// Registers whose full ten words changed: bit 0 N, bit 1 Np, bit 2 T0, bit 3 T1
    pub regs_changed: u8,
    /// Operand-size slots that changed, one bit per slot
    pub sizes_changed: u8,
    /// `N_NP_T0_T1_ADDR` changed
    pub idx_changed: bool,
    /// `MEMORY_MAP` entries that moved, in `regs_changed`'s bit order
    pub map_moved: u8,
    /// Identities that held with the operands as the run left them, where a shortfall is operand
    /// damage.
    /// `a-a == 0` holds even for a replaced operand, so 1 of 5 indicates an operation that overwrote its own input.
    pub stale_ok: u8,
    /// The same identities with the operands reloaded first, leaving only the context to be wrong
    pub reloaded_ok: u8,
    /// Identities per pass: the caller's product, `a*1 == a`, `a-a == 0`, `a+0 == a`,
    /// `a mod n == a`.
    pub checks_run: u8,
    /// N's first word and the index register, before and after, for the console line
    pub n: [u32; 2],
    pub idx: [u32; 2],
}

/// Whether the operand-size slots past the one an opcode selects affect the result.
///
/// Zeroing them one at a time cannot distinguish "the slot does nothing" from "the engine fell
/// back to another entry", so every spare is zeroed at once.
/// The second arm zeroes the named slot too, as the negative control.
#[derive(Clone, Copy, Default)]
#[cfg(feature = "probes")]
pub struct SizeTableProbe {
    /// Identities that held with slots 1..8 zeroed
    pub spare_ok: u8,
    /// The same with slot 0 zeroed too
    pub operand_ok: u8,
    /// Identities per arm: the caller's product, `a*1`, `a-a`, `a+0`, `a mod n`, `a^1`, `a*(1/a)`
    pub run: u8,
}

/// A Reduction at a chosen operand size, for finding where the width that wedges the engine starts,
/// and whether `PKA_SW_RESET` brings it back each time.
#[derive(Clone, Copy, Default)]
#[cfg(feature = "probes")]
pub struct ReduceSizeProbe {
    /// The Reduction reported completion rather than exhausting the poll bound
    pub completed: bool,
    /// Result produced by the Reduction, meaningful only when it completed
    pub got: [u32; OPERAND_WORDS],
    /// Pages whose ten words differ from the snapshot taken before the Reduction, one bit per page
    /// index, read by physical address after the reset stopped the engine.
    pub pages_written: u32,
    /// The same pages named as the virtual registers that held them at issue time, which the map
    /// being a bijection makes unambiguous.
    pub regs_written: u32,
    /// `N_NP_T0_T1_ADDR` at issue time, which records the registers T0 and T1 mapped to
    pub idx: u32,
    /// A known-answer multiply once the reset and a modulus reload had run
    pub mul_recovered: [u32; OPERAND_WORDS],
}

#[cfg(feature = "probes")]
/// One in the operand words, for the identity checks
const ONE_WORDS: [u32; OPERAND_WORDS] = [1, 0, 0, 0, 0, 0, 0, 0];

#[cfg(feature = "probes")]
/// Results [`Pka::field_identities`] checks
const FIELD_IDENTITIES: u8 = 7;

/// When the PKA clock is gated, relative to the work the engine is doing
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "probes")]
pub enum GateWhen {
    /// Barriered first, so nothing is in flight
    Idle,
    /// One ALU operation issued and not waited for
    Queued,
    /// A dependent chain issued back to back, gated after the last write
    Chain,
    /// Gated during a `ModExp`, which runs orders of magnitude longer than the gate takes to reach
    Microcoded,
}

/// Effect of gating the PKA clock on work already issued to the engine, as `Drop for Pka` does to a handle going out of
/// scope mid-sequence.
/// The arm ends with the engine reset and reloaded.
#[derive(Clone, Copy, Default)]
#[cfg(feature = "probes")]
pub struct ClockGateArm {
    /// The clock reported ready again
    pub reclocked: bool,
    /// `PKA_DONE` reached Completed once the clock was back
    pub done: bool,
    /// A timeout latched before the reset
    pub latched: bool,
    /// The map is still a permutation of the 32 pages
    pub bijective: bool,
    /// Destination register contents from the gated operation, making lost work directly observable
    pub in_flight: [u32; OPERAND_WORDS],
    /// A known-answer multiply on the re-clocked engine, before any reset
    pub mul_after: [u32; OPERAND_WORDS],
    /// The same multiply once `sw_reset` and a reload had run
    pub mul_recovered: [u32; OPERAND_WORDS],
}

/// The clocked PKA engine. Dropping it gates the engine clock again
pub struct Pka<'a> {
    /// The SRAM page assigned to each virtual register, as last set by the engine.
    /// The engine's delivery permutation is tracked and not reverted, so the entries are a permutation of the same 32
    /// pages and no page is copied.
    map: [u32; 32],
    /// The engine's map may differ from `map`, because queued operations finished after `map` was last read
    stale: bool,
    _cc: &'a mut Cc310,
    /// The modulus in force, which only the context-restoring probes read back
    ctx: Option<Modulus>,
    /// Operations issued to the engine whose completion nothing has waited for yet
    pending: bool,
}

impl<'a> Pka<'a> {
    pub(crate) fn new(cc: &'a mut Cc310) -> Self {
        CC_MISC.pka_clk().write(|w| w.set_enable(true));
        // The clock status is the first register that can fail to report ready, before any opcode
        // runs.
        spin_until(|| CC_MISC.clk_status().read().pka_clk());
        // Partition the SRAM.
        // MEMORY_MAP holds word addresses, and registers are 64-bit aligned so the raw value's bit 0 is always clear,
        // which matches the format of the PS's own example.
        for reg in 0..32u8 {
            CC_PKA.memory_map(reg as usize).write(|w| w.0 = sram_addr(reg));
        }
        let mut pka = Pka {
            _cc: cc,
            map: core::array::from_fn(|i| sram_addr(i as u8)),
            stale: false,
            ctx: None,
            pending: false,
        };
        // SRAM retains remanence across sessions because ENABLE off powers down the engine, and
        // operations read beyond the written words (including T0/T1 scratch and tail words).
        // Zero every register so each starts in a defined state.
        for reg in 0..32u8 {
            pka.load(reg, &[]);
        }
        pka
    }

    /// Enter a field: program the operand sizes and load n with its Barrett parameter
    pub fn set_modulus(&mut self, m: &Modulus) {
        self.apply_modulus(m);
        self.ctx = Some(*m);
    }

    /// Only slot 0 is programmed: the spare size slots have no effect, and a Reduction returns the
    /// correct result with every one of them zeroed.
    fn apply_modulus(&mut self, m: &Modulus) {
        CC_PKA.pka_l(LEN_OP as usize).write(|w| w.set_op_size(m.bits));
        self.load(R_N, &m.n);
        self.load(R_NP, &m.np);
    }

    /// r = (a + b) mod n, with operands already reduced below n
    #[must_use]
    pub fn mod_add(&mut self, a: &[u32; OPERAND_WORDS], b: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        self.binary_op(Opcode::ModAddInc, LEN_OP, a, b)
    }

    /// r = (a - b) mod n, with operands already reduced below n
    #[must_use]
    pub fn mod_sub(&mut self, a: &[u32; OPERAND_WORDS], b: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        self.binary_op(Opcode::ModSubDecNeg, LEN_OP, a, b)
    }

    /// r = (a * b) mod n, with operands already reduced below n
    #[must_use]
    pub fn mod_mul(&mut self, a: &[u32; OPERAND_WORDS], b: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        self.binary_op(Opcode::ModMul, LEN_OP, a, b)
    }

    /// a mod n for a full 256-bit a, run at the modulus size like everything else because the
    /// operation reads the whole register whatever the operand size is set to.
    #[must_use]
    pub fn reduce(&mut self, a: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        self.load(R_A, a);
        // The unused B field is zero, sentinel-probed to touch nothing
        self.exec(Opcode::Reduction, LEN_OP, R_A, 0, R_RES, 0);
        self.read_res()
    }

    /// r = (a * b + c) mod n, the engine's fused multiply-add, with operands already reduced
    #[must_use]
    pub fn mod_mla(
        &mut self,
        a: &[u32; OPERAND_WORDS],
        b: &[u32; OPERAND_WORDS],
        c: &[u32; OPERAND_WORDS],
    ) -> [u32; OPERAND_WORDS] {
        self.load(R_A, a);
        self.load(R_B, b);
        self.load(R_C, c);
        // Operand C is passed in the TAG field
        self.exec(Opcode::ModMlac, LEN_OP, R_A, R_B, R_RES, R_C);
        self.read_res()
    }

    /// `r = 1/a mod n`, operand A the immediate 1 rather than a register index (flagged by
    /// `CONST_A`) and the register being inverted riding in the B field, where it does not survive.
    pub(crate) fn inv_reg(&mut self, a: u8, r: u8) {
        self.exec_full(Opcode::ModInv, LEN_OP, Operands::immediate(1, a, r));
    }

    /// r = 1/b mod n, operand A the immediate 1 rather than a register index, flagged by CONST_A
    #[must_use]
    pub fn mod_inv(&mut self, b: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        self.load(R_B, b);
        self.exec_full(Opcode::ModInv, LEN_OP, Operands::immediate(1, R_B, R_RES));
        self.read_res()
    }

    /// r = (a ^ e) mod n, where the exponent is a full-width operand
    #[must_use]
    pub fn mod_exp(&mut self, a: &[u32; OPERAND_WORDS], e: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        self.load(R_A, a);
        self.load(R_B, e);
        self.exec(Opcode::ModExp, LEN_OP, R_A, R_B, R_RES, 0);
        self.read_res()
    }

    /// r = a - b with no modulus involved, the PS's own bring-up smoke operation
    #[must_use]
    #[cfg(feature = "probes")]
    pub fn sub(&mut self, a: &[u32; OPERAND_WORDS], b: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        self.binary_op(Opcode::SubDecNeg, LEN_OP, a, b)
    }

    /// Write into operand A and read straight back through the auto-incrementing SRAM port,
    /// checking the address units and the write-buffer flush.
    #[cfg(feature = "probes")]
    #[must_use]
    pub fn sram_roundtrip(&mut self, words: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        self.load(R_A, words);
        let mut out = [0; OPERAND_WORDS];
        self.read(R_A, &mut out);
        out
    }

    /// Runs `runs` microcoded operations and returns the changes they make to the modulus context.
    ///
    /// `a` must be below the modulus and nonzero, since it is the multiply operand, the subject
    /// of the identity checks, and `ModInv` needs it invertible.
    /// The context is restored before returning.
    #[cfg(feature = "probes")]
    pub fn context_probe(
        &mut self,
        op: Opcode,
        m: &Modulus,
        runs: u8,
        a: &[u32; OPERAND_WORDS],
        b: &[u32; OPERAND_WORDS],
        want: &[u32; OPERAND_WORDS],
    ) -> ContextProbe {
        const DEST: u8 = 12;
        const MX: u8 = 14;
        const ONE_R: u8 = 16;
        const ZERO_R: u8 = 18;
        const E: u8 = 20;
        const THREE: [u32; OPERAND_WORDS] = [3, 0, 0, 0, 0, 0, 0, 0];
        /// N, Np and the engine's two scratch registers
        const WATCH: [u8; 4] = [R_N, R_NP, 30, 31];
        let mut out = ContextProbe::default();
        let (mut before, mut after) = ([[0u32; VREG_WORDS]; 4], [[0u32; VREG_WORDS]; 4]);
        let (mut map_before, mut map_after) = ([0u32; 4], [0u32; 4]);

        self.set_modulus(m);
        self.load(R_A, a);
        self.load(R_B, b);
        self.load(ONE_R, &ONE_WORDS);
        self.load(ZERO_R, &[0; OPERAND_WORDS]);
        self.load(E, &THREE);

        for (i, reg) in WATCH.into_iter().enumerate() {
            self.read(reg, &mut before[i]);
            map_before[i] = self.at(reg);
        }
        let sizes_before = op_sizes();
        out.idx[0] = CC_PKA.n_np_t0_t1_addr().read().0;
        out.n[0] = before[0][0];

        // `enqueue` omits register restore, leaving hardware side effects visible
        for _ in 0..runs {
            match op {
                Opcode::ModMul => self.enqueue(op, LEN_OP, Operands::reg(R_A, R_B, DEST)),
                Opcode::ModInv => self.enqueue(op, LEN_OP, Operands::immediate(1, R_A, DEST)),
                Opcode::Reduction => self.enqueue(op, LEN_OP, Operands::reg(R_A, 0, DEST)),
                _ => self.enqueue(op, LEN_OP, Operands::reg(R_A, E, DEST)),
            }
        }
        self.barrier();

        for (i, reg) in WATCH.into_iter().enumerate() {
            self.read(reg, &mut after[i]);
            map_after[i] = self.at(reg);
            if before[i] != after[i] {
                out.regs_changed |= 1 << i;
            }
            if map_before[i] != map_after[i] {
                out.map_moved |= 1 << i;
            }
        }
        let sizes_after = op_sizes();
        for (i, (x, y)) in sizes_before.iter().zip(&sizes_after).enumerate() {
            if x != y {
                out.sizes_changed |= 1 << i;
            }
        }
        out.idx[1] = CC_PKA.n_np_t0_t1_addr().read().0;
        out.idx_changed = out.idx[0] != out.idx[1];
        out.n[1] = after[0][0];

        // Every arithmetic path the context feeds, twice: on the operands as the run left them,
        // then with them reloaded.
        // Loads do not change the context, so an operation that destroyed its own operand fails the first pass and
        // passes the second.
        let checks: [(Opcode, u8, u8, &[u32; OPERAND_WORDS]); 4] = [
            (Opcode::ModMul, R_A, R_B, want),
            (Opcode::ModMul, R_A, ONE_R, a),
            (Opcode::ModSubDecNeg, R_A, R_A, &[0; OPERAND_WORDS]),
            (Opcode::ModAddInc, R_A, ZERO_R, a),
        ];
        for pass in 0..2 {
            if pass == 1 {
                self.load(R_A, a);
                self.load(R_B, b);
                self.load(ONE_R, &ONE_WORDS);
                self.load(ZERO_R, &[0; OPERAND_WORDS]);
            }
            let mut ok = 0u8;
            for (opc, ra, rb, expect) in checks {
                self.queue(opc, LEN_OP, ra, rb, MX, 0);
                if self.read_reg(MX) == *expect {
                    ok += 1;
                }
            }
            // And Reduction itself, whose own context this is
            self.enqueue(Opcode::Reduction, LEN_OP, Operands::reg(R_A, 0, MX));
            if self.read_reg(MX) == *a {
                ok += 1;
            }
            if pass == 0 {
                out.stale_ok = ok;
            } else {
                out.reloaded_ok = ok;
            }
        }
        out.checks_run = checks.len() as u8 + 1;

        self.restore_ctx();
        out
    }

    /// A Reduction at operand size `bits`, then a multiply, then a reset and the same multiply.
    ///
    /// Destructive at the widths that wedge, so nothing after it is trustworthy until
    /// `mul_recovered` is returned.
    /// The size is written to a spare slot, so `bits` at the modulus size is the control arm.
    #[cfg(feature = "probes")]
    pub fn reduce_size_probe(
        &mut self,
        m: &Modulus,
        bits: u16,
        regs: (u8, u8),
        a: &[u32; OPERAND_WORDS],
        mul_a: &[u32; OPERAND_WORDS],
        mul_b: &[u32; OPERAND_WORDS],
    ) -> ReduceSizeProbe {
        const SLOT: u8 = 2;
        let (operand, dest) = regs;
        let mut out = ReduceSizeProbe::default();
        self.set_modulus(m);
        self.load(operand, a);
        // Attribution has to be captured before the reset puts the map back to the identity
        let owner: [u8; 32] = core::array::from_fn(|r| self.page_of(r as u8));
        out.idx = CC_PKA.n_np_t0_t1_addr().read().0;

        // Every page the operation does not need starts at a distinct value, or a write landing the
        // bytes already there reads as no write at all.
        let needed = [self.page_of(R_N), self.page_of(R_NP), self.page_of(operand)];
        for page in 0..32u32 {
            if needed.contains(&(page as u8)) {
                continue;
            }
            CC_PKA.pka_sram_waddr().write_value(page * VREG_WORDS as u32);
            for word in 0..VREG_WORDS as u32 {
                CC_PKA.pka_sram_wdata().write_value(0x5EED_0000 | page << 8 | word);
            }
        }

        let before = self.page_digests();
        self.set_op_size(SLOT, bits);
        self.exec(Opcode::Reduction, SLOT, operand, 0, dest, 0);
        out.completed = !timed_out();
        if out.completed {
            out.got = self.read_reg(dest);
        }

        // The reset comes before the damage is read, not after: a Reduction that never reported
        // completion may still be writing the SRAM, and reading through it samples a race.
        self.sw_reset();
        let after = self.page_digests();
        for (page, (b, a)) in before.iter().zip(&after).enumerate() {
            if b != a {
                out.pages_written |= 1 << page;
                if let Some(reg) = owner.iter().position(|&p| usize::from(p) == page) {
                    out.regs_written |= 1 << reg;
                }
            }
        }

        self.set_modulus(m);
        out.mul_recovered = self.mod_mul(mul_a, mul_b);
        out
    }

    /// Whether PKA SRAM survives `PKA_SW_RESET`, which [`Pka::reduce_size_probe`] depends on.
    /// A reset that cleared SRAM would report every page as written, so the probe result would be meaningless.
    #[cfg(feature = "probes")]
    pub fn reset_preserves_sram(&mut self) -> bool {
        const PROBE: u8 = 20;
        const SENTINEL: [u32; OPERAND_WORDS] = [0x5157_A5A5; OPERAND_WORDS];
        self.load(PROBE, &SENTINEL);
        let page = u32::from(self.page_of(PROBE));
        self.sw_reset();
        CC_PKA.pka_sram_raddr().write_value(page * VREG_WORDS as u32);
        SENTINEL.iter().all(|&w| CC_PKA.pka_sram_rdata().read() == w)
    }

    /// A fingerprint of every page over the whole virtual register, so a scribble into the engine's
    /// tail words counts, read by physical address so the mirror does not affect the result.
    #[cfg(feature = "probes")]
    fn page_digests(&mut self) -> [u32; 32] {
        core::array::from_fn(|page| {
            CC_PKA.pka_sram_raddr().write_value(page as u32 * VREG_WORDS as u32);
            (0..VREG_WORDS).fold(0u32, |acc, _| acc.rotate_left(7) ^ CC_PKA.pka_sram_rdata().read())
        })
    }

    /// Returns the physical page that a virtual register currently maps to
    #[cfg(feature = "probes")]
    fn page_of(&self, reg: u8) -> u8 {
        (self.at(reg) / VREG_WORDS as u32) as u8
    }

    /// Whether the spare operand-size slots do anything, and a control that checks the probe
    /// detects a slot that matters.
    #[cfg(feature = "probes")]
    pub fn size_table_probe(
        &mut self,
        m: &Modulus,
        a: &[u32; OPERAND_WORDS],
        b: &[u32; OPERAND_WORDS],
        want: &[u32; OPERAND_WORDS],
    ) -> SizeTableProbe {
        let mut out = SizeTableProbe::default();
        for first in [1u8, 0] {
            self.set_modulus(m);
            for slot in first..8 {
                self.set_op_size(slot, 0);
            }
            let ok = self.field_identities(a, b, want);
            if first == 1 {
                out.spare_ok = ok;
            } else {
                out.operand_ok = ok;
            }
            // The control arm can hang, and a latch would make the next arm a row of no-ops
            self.sw_reset();
        }
        out.run = FIELD_IDENTITIES;
        // Nothing else writes the spares now, so the probe puts them back itself
        let full = (u32::from(m.bits).div_ceil(64) * 64 + 64) as u16;
        for slot in 1..8 {
            self.set_op_size(slot, full);
        }
        self.set_modulus(m);
        out
    }

    /// The results a working modulus context must produce, counted, every operand reloaded first
    /// since `ModInv` overwrites the register it reads.
    #[cfg(feature = "probes")]
    fn field_identities(
        &mut self,
        a: &[u32; OPERAND_WORDS],
        b: &[u32; OPERAND_WORDS],
        want: &[u32; OPERAND_WORDS],
    ) -> u8 {
        const RA: u8 = 21;
        const RB: u8 = 22;
        const ONE_R: u8 = 23;
        const ZERO_R: u8 = 24;
        const MX: u8 = 25;
        const MY: u8 = 26;
        const ZERO: [u32; OPERAND_WORDS] = [0; OPERAND_WORDS];
        let mut ok = 0u8;
        let alu: [(Opcode, u8, u8, &[u32; OPERAND_WORDS]); 4] = [
            (Opcode::ModMul, RA, RB, want),
            (Opcode::ModMul, RA, ONE_R, a),
            (Opcode::ModSubDecNeg, RA, RA, &ZERO),
            (Opcode::ModAddInc, RA, ZERO_R, a),
        ];
        for (op, x, y, expect) in alu {
            self.load(RA, a);
            self.load(RB, b);
            self.load(ONE_R, &ONE_WORDS);
            self.load(ZERO_R, &ZERO);
            self.queue(op, LEN_OP, x, y, MX, 0);
            ok += u8::from(self.read_reg(MX) == *expect);
        }
        // `a` is below the modulus, so reducing it is the identity
        self.load(RA, a);
        self.enqueue(Opcode::Reduction, LEN_OP, Operands::reg(RA, 0, MX));
        ok += u8::from(self.read_reg(MX) == *a);
        self.load(RA, a);
        self.load(ONE_R, &ONE_WORDS);
        self.enqueue(Opcode::ModExp, LEN_OP, Operands::reg(RA, ONE_R, MX));
        ok += u8::from(self.read_reg(MX) == *a);
        self.load(RA, a);
        self.enqueue(Opcode::ModInv, LEN_OP, Operands::immediate(1, RA, MX));
        self.barrier();
        self.load(RA, a);
        self.queue(Opcode::ModMul, LEN_OP, RA, MX, MY, 0);
        ok += u8::from(self.read_reg(MY) == ONE_WORDS);
        ok
    }

    /// Whether the engine's two extra words past the operand have to be zero.
    ///
    /// Every `load` zeroes them on the reading that the engine requires it, which is the ladder's
    /// hottest path.
    /// This multiplies with a sentinel-filled tail instead, for the caller to compare against the same operands
    /// through the normal path.
    #[cfg(feature = "probes")]
    pub fn dirty_tail_probe(&mut self, a: &[u32; OPERAND_WORDS], b: &[u32; OPERAND_WORDS]) -> [u32; OPERAND_WORDS] {
        const TAIL: u32 = 0xDEAD_BEEF;
        for (reg, words) in [(R_A, a), (R_B, b)] {
            self.barrier();
            CC_PKA.pka_sram_waddr().write_value(self.at(reg));
            for &w in words {
                CC_PKA.pka_sram_wdata().write_value(w);
            }
            for _ in OPERAND_WORDS..VREG_WORDS {
                CC_PKA.pka_sram_wdata().write_value(TAIL);
            }
        }
        self.exec(Opcode::ModMul, LEN_OP, R_A, R_B, R_RES, 0);
        self.read_res()
    }

    /// Program one of the operand-size slots an opcode's `LEN` field selects by index
    #[cfg(feature = "probes")]
    pub fn set_op_size(&mut self, slot: u8, bits: u16) {
        CC_PKA.pka_l(slot as usize).write(|w| w.set_op_size(bits));
    }

    /// Rewrite the modulus context, for the probes that deliberately skip doing so
    #[cfg(feature = "probes")]
    fn restore_ctx(&mut self) {
        CC_PKA.n_np_t0_t1_addr().write(|w| w.0 = N_NP_T0_T1_DEFAULT);
        if let Some(m) = self.ctx {
            self.apply_modulus(&m);
        }
    }

    /// Read any virtual register, for inspecting engine state a normal operation hides
    #[cfg(feature = "probes")]
    #[must_use]
    pub fn read_reg(&mut self, reg: u8) -> [u32; OPERAND_WORDS] {
        let mut out = [0; OPERAND_WORDS];
        self.read(reg & REG_MASK, &mut out);
        out
    }

    /// Write any virtual register, zeroing the engine's extra words as every load must.
    ///
    /// The index is masked to the five bits of an opcode field, which keeps it inside the
    /// mirror but not off N or Np: writing R0 replaces the modulus, and every later result is wrong
    /// with nothing latched.
    #[cfg(feature = "probes")]
    pub fn write_reg(&mut self, reg: u8, words: &[u32; OPERAND_WORDS]) {
        self.load(reg & REG_MASK, words);
    }

    /// Run one raw opcode at a chosen operand-size slot
    #[cfg(feature = "probes")]
    pub fn raw_op(&mut self, op: Opcode, len: u8, a: u8, b: u8, r: u8, tag: u8) {
        // Reduction above the operand field hangs the engine until a reset, and this is the only
        // way a caller outside the module picks a size at all.
        debug_assert!(
            op != Opcode::Reduction || len == LEN_OP,
            "Reduction runs at the modulus size or wedges the engine"
        );
        self.exec(op, len, a & REG_MASK, b & REG_MASK, r & REG_MASK, tag);
    }

    /// The engine hardware version word
    #[must_use]
    #[cfg(feature = "probes")]
    pub fn version(&self) -> u32 {
        CC_PKA.pka_version().read()
    }

    fn binary_op(
        &mut self,
        op: Opcode,
        len: u8,
        a: &[u32; OPERAND_WORDS],
        b: &[u32; OPERAND_WORDS],
    ) -> [u32; OPERAND_WORDS] {
        self.load(R_A, a);
        self.load(R_B, b);
        self.exec(op, len, R_A, R_B, R_RES, 0);
        self.read_res()
    }

    /// Issue one operation to the engine without waiting for it, leaving the next barrier (a load,
    /// a read or a microcoded operation) to take up its result and the map.
    #[inline]
    pub(crate) fn queue(&mut self, op: Opcode, len: u8, a: u8, b: u8, r: u8, tag: u8) {
        self.enqueue(op, len, Operands::tagged(a, b, r, tag));
    }

    /// Run one operation and poll it to completion, `tag` holding operand C for the fused ops.
    /// A poll that runs out of attempts latches a timeout and makes every later operation a no-op.
    pub(crate) fn exec(&mut self, op: Opcode, len: u8, a: u8, b: u8, r: u8, tag: u8) {
        self.exec_full(op, len, Operands::tagged(a, b, r, tag));
    }

    /// `exec` with operand A's interpretation spelled out, for the operations that take an
    /// immediate there rather than a register.
    fn exec_full(&mut self, op: Opcode, len: u8, ops: Operands) {
        if timed_out() {
            return;
        }
        // Anything already queued finishes first: this path's single-read map update names one
        // destination, and the microcoded operations must not share a pipeline with the ALU set.
        self.barrier();
        // If the queue timed out, the engine accepts no operation and its map is not reliable until a reset
        if timed_out() {
            return;
        }
        // The update after this operation needs the map from before the operation runs
        if self.stale {
            self.reread_map();
        }
        if !pipe_ready() {
            return;
        }
        write_opcode(op, len, ops);
        // The opcode write deasserts DONE before it can be read back, so completion is a bare
        // single poll of the DONE level.
        if !spin_until(|| CC_PKA.pka_done().read().status() == PkaDoneStatus::Completed) {
            self.stale = true;
            return;
        }
        // The delivery permutation is visible by the first map read once DONE reads Completed, so
        // the scan needs no fence.
        // The map is read only after DONE reads Completed, since an engine that never finished may still be writing map
        // entries.
        self.refresh_map(ops.r);
    }

    /// Reset the engine, clear the latched timeout, and restore the SRAM partitioning the reset
    /// discards, leaving the caller to reload the modulus and its operands.
    pub fn sw_reset(&mut self) {
        CC_PKA.pka_sw_reset().write_value(nrf_pac::cc_pka::regs::PkaSwReset(1));
        for reg in 0..32u8 {
            CC_PKA.memory_map(reg as usize).write(|w| w.0 = sram_addr(reg));
        }
        self.map = core::array::from_fn(|i| sram_addr(i as u8));
        self.stale = false;
        // The reset discards anything queued, so nothing is left to wait for.
        // The SRAM content is preserved across this reset, so the defined-state guarantee from the session's start
        // applies.
        self.pending = false;
        crate::fault::clear(Engine::Pka);
    }

    /// Load a value and zero the register tail, whose extra bits the engine requires cleared.
    ///
    /// The barrier first waits for queued operations, since the engine holds PKA SRAM only
    /// while working.
    /// A one-shot operation already ended on the DONE poll in [`Pka::exec`], so no further idle poll is needed.
    /// Port writes commit on their own, without the WCLEAR, whose only observed effect is a stray zero.
    pub(crate) fn load(&mut self, reg: u8, words: &[u32]) {
        // More than a register holds would run on into the next page
        debug_assert!(words.len() <= VREG_WORDS, "operand longer than a register");
        self.barrier();
        CC_PKA.pka_sram_waddr().write_value(self.at(reg));
        for &w in words {
            CC_PKA.pka_sram_wdata().write_value(w);
        }
        for _ in words.len()..VREG_WORDS {
            CC_PKA.pka_sram_wdata().write_value(0);
        }
    }

    /// Measures the pipeline behavior for operations issued back to back, which the split into enqueue and barrier
    /// depends on.
    #[cfg(feature = "probes")]
    pub fn pipe_hazard_probe(&mut self, a: &[u32; OPERAND_WORDS], b: &[u32; OPERAND_WORDS]) -> PipeArm {
        const R1: u8 = 12;
        const R2: u8 = 14;
        const RM: u8 = 16;
        const RS: u8 = 18;
        const ACC: u8 = 20;
        /// Additions in the chain, so the accumulator comes out at `CHAIN + 1` times `a`
        const CHAIN: u32 = 16;
        let mut out = PipeArm::default();

        // Sample `PKA_PIPE` during a 1.30 ms `ModExp` so the engine is guaranteed to be busy
        self.load(R_A, a);
        self.load(R_B, b);
        self.enqueue(Opcode::ModExp, LEN_OP, Operands::reg(R_A, R_B, R1));
        out.pipe_ready_while_busy = CC_PKA.pka_pipe().read().status();
        self.barrier();

        // Two independent operations, the second written while the first may still run
        self.load(R_A, a);
        self.load(R_B, b);
        self.enqueue(Opcode::ModAddInc, LEN_OP, Operands::reg(R_A, R_B, R1));
        self.enqueue(Opcode::ModMul, LEN_OP, Operands::reg(R_A, R_B, R2));
        out.done_while_queued = CC_PKA.pka_done().read().status() != PkaDoneStatus::Completed;
        self.barrier();
        out.independent = [self.read_reg(R1)[0], self.read_reg(R2)[0]];

        // The add reads the multiply's destination, so it is right only if the queued operation
        // resolves its registers after the multiply's delivery swap.
        self.load(R_A, a);
        self.load(R_B, b);
        self.enqueue(Opcode::ModMul, LEN_OP, Operands::reg(R_A, R_B, RM));
        self.enqueue(Opcode::ModAddInc, LEN_OP, Operands::reg(RM, R_A, RS));
        self.barrier();
        out.dependent = self.read_reg(RS)[0];

        // A chain of dependent operations issued back to back, each reading the one before.
        // A lost write leaves the accumulator short.
        self.load(R_A, a);
        self.load(ACC, a);
        for _ in 0..CHAIN {
            self.enqueue(Opcode::ModAddInc, LEN_OP, Operands::reg(ACC, R_A, ACC));
        }
        self.barrier();
        out.chain = self.read_reg(ACC)[0];
        out.chain_adds = CHAIN;

        out.bijective = self.map_is_bijective();
        out
    }

    /// Time `ops`, up to eight of them, issued in order `rounds` times, with `now` as a free-running up-counter
    #[cfg(feature = "probes")]
    pub fn chain_probe(
        &mut self,
        ops: &[ChainOp],
        rounds: u32,
        issue: ChainIssue,
        operands: [&[u32; OPERAND_WORDS]; 2],
        now: impl Fn() -> u32,
    ) -> ChainArm {
        let [a, b] = operands;
        for (reg, words) in [(chain::A, a), (chain::B, b), (chain::ACC, a), (chain::ZERO, &[0; 8])] {
            self.load(reg, words);
        }
        let pack = |o: &ChainOp| opcode_word(o.op, LEN_OP, Operands::tagged(o.a, o.b, o.r, o.c));
        let words: [u32; 8] = core::array::from_fn(|i| ops.get(i).map_or(0, pack));
        let mut out = ChainArm::default();
        let start = now();
        if issue == ChainIssue::Driver {
            for _ in 0..rounds {
                for o in ops {
                    self.queue(o.op, LEN_OP, o.a, o.b, o.r, o.c);
                }
            }
        } else {
            let waits = issue_chain(&words[..ops.len()], rounds, issue == ChainIssue::DoneLoop);
            out.timed_out = waits.is_none();
            out.waits = waits.unwrap_or(0);
            self.pending = true;
        }
        self.barrier();
        out.ticks = now().wrapping_sub(start);
        out.timed_out |= timed_out();
        out.result = self.read_reg(chain::ACC);
        out
    }

    /// Whether the map assigns each page to exactly one register
    #[cfg(feature = "probes")]
    fn map_is_bijective(&self) -> bool {
        let mut seen = [false; 32];
        for reg in 0..32 {
            let slot = (self.at(reg) / VREG_WORDS as u32) as usize;
            if slot >= seen.len() || seen[slot] {
                return false;
            }
            seen[slot] = true;
        }
        true
    }

    /// Measures the effect of gating the PKA clock on work already issued to the engine.
    ///
    /// `a` and `b` are the multiply operands, the chain's addend and the exponentiation's base.
    /// The clock is gated with `when`'s work outstanding and enabled again immediately.
    /// A known-answer multiply then runs before and after a reset, so a wedge and a recovery produce different
    /// results.
    #[cfg(feature = "probes")]
    pub fn clock_gate_probe(
        &mut self,
        when: GateWhen,
        m: &Modulus,
        a: &[u32; OPERAND_WORDS],
        b: &[u32; OPERAND_WORDS],
    ) -> ClockGateArm {
        const DEST: u8 = 12;
        const ACC: u8 = 14;
        const CHAIN: u32 = 17;
        let mut out = ClockGateArm::default();

        self.set_modulus(m);
        self.load(R_A, a);
        self.load(R_B, b);
        match when {
            GateWhen::Idle => self.barrier(),
            GateWhen::Queued => {
                self.enqueue(Opcode::ModMul, LEN_OP, Operands::reg(R_A, R_B, DEST));
            }
            GateWhen::Chain => {
                self.load(ACC, a);
                for _ in 0..CHAIN {
                    self.enqueue(Opcode::ModAddInc, LEN_OP, Operands::reg(ACC, R_A, ACC));
                }
            }
            GateWhen::Microcoded => {
                self.enqueue(Opcode::ModExp, LEN_OP, Operands::reg(R_A, R_B, DEST));
            }
        }

        CC_MISC.pka_clk().write(|w| w.set_enable(false));
        CC_MISC.pka_clk().write(|w| w.set_enable(true));
        // Poll both conditions with explicit loops so clock recovery failure and operation hang are distinguished
        let mut polls = 0;
        while !CC_MISC.clk_status().read().pka_clk() && polls < POLL_LIMIT {
            polls += 1;
        }
        out.reclocked = CC_MISC.clk_status().read().pka_clk();
        polls = 0;
        while CC_PKA.pka_done().read().status() != PkaDoneStatus::Completed && polls < POLL_LIMIT {
            polls += 1;
        }
        out.done = CC_PKA.pka_done().read().status() == PkaDoneStatus::Completed;

        // Completion is settled above, so the reads below must not barrier into a second wait
        self.pending = false;
        self.reread_map();
        out.bijective = self.map_is_bijective();
        out.in_flight = self.read_reg(if when == GateWhen::Chain { ACC } else { DEST });
        out.mul_after = self.mod_mul(a, b);
        out.latched = timed_out();

        self.sw_reset();
        self.set_modulus(m);
        out.mul_recovered = self.mod_mul(a, b);
        out
    }

    /// Issue a dependent chain to the engine and return with it still running, so the caller can
    /// drop the handle the way a path that never reads its result does.
    #[cfg(feature = "probes")]
    pub fn leave_in_flight(&mut self, a: &[u32; OPERAND_WORDS], adds: u32) {
        const ACC: u8 = 20;
        self.load(R_A, a);
        self.load(ACC, a);
        for _ in 0..adds {
            self.enqueue(Opcode::ModAddInc, LEN_OP, Operands::reg(ACC, R_A, ACC));
        }
    }

    /// Queue one operation without waiting for it to finish
    #[inline(always)]
    fn enqueue(&mut self, op: Opcode, len: u8, ops: Operands) {
        let base = opcode_word(op, len, Operands { a: 0, b: 0, ..ops });
        self.issue(base, ops.a, ops.b);
    }

    /// Write the opcode `base` with its operand registers once the pipe has room, without waiting for it to finish.
    ///
    /// The wait is required: without it the write after a slow operation is lost.
    ///
    /// Runs from RAM and calls nothing in flash, because it runs once per field operation.
    /// The destination is packed into `base` by the caller, so every argument fits in a register.
    #[cfg_attr(target_os = "none", unsafe(link_section = ".data.nrf_cc310.enqueue"))]
    #[allow(unsafe_code, reason = "the RAM placement takes an unsafe link_section")]
    #[inline(never)]
    fn issue(&mut self, base: u32, a: u8, b: u8) {
        if timed_out() || !pipe_ready() {
            return;
        }
        let mut word = nrf_pac::cc_pka::regs::Opcode(base);
        word.set_reg_a(a);
        word.set_reg_b(b);
        CC_PKA.opcode().write_value(word);
        self.pending = true;
    }

    /// Write the opcodes of `steps` in order, each once the pipe has room, without waiting for the last to finish.
    ///
    /// Runs from RAM and calls into flash only on a timeout.
    /// The engine runs one operation with another queued, so an add after a multiply is submitted while the multiply
    /// runs, and the formulas alternate them where the operands allow.
    #[cfg_attr(target_os = "none", unsafe(link_section = ".data.nrf_cc310.run"))]
    #[allow(unsafe_code, reason = "the RAM placement takes an unsafe link_section")]
    #[inline(never)]
    pub(crate) fn run_steps(&mut self, steps: &[Step]) {
        if timed_out() {
            return;
        }
        let wait = pipe_wait();
        let limit = if crate::fault::injected() { 0 } else { POLL_LIMIT };
        self.pending = true;
        let mut longest = 0;
        for &Step(word) in steps {
            let mut polls = 0;
            while wait && (polls == limit || !CC_PKA.pka_pipe().read().status()) {
                if polls == limit {
                    crate::fault::latch(Engine::Pka);
                    return;
                }
                polls += 1;
            }
            longest = longest.max(polls);
            CC_PKA.opcode().write(|w| w.0 = word);
        }
        crate::fault::polled(Engine::Pka, longest);
    }

    /// Wait for everything queued and mark the map stale.
    /// DONE means completed *and* none waiting, so one level read covers a whole queue,
    /// which the swap rule for a single destination cannot.
    /// The 32 entries are not reread here, since a load or a read needs only the entry of its register.
    fn barrier(&mut self) {
        if !self.pending {
            return;
        }
        // A timeout leaves the map stale too, since the engine may still be writing entries until it is reset
        spin_until(|| CC_PKA.pka_done().read().status() == PkaDoneStatus::Completed);
        self.stale = true;
        self.pending = false;
    }

    /// Take up the engine's map after an operation whose destination was `r`.
    ///
    /// Delivery is a two-entry swap: the destination receives some register's page and that register
    /// receives the destination's page.
    /// The partner is not fixed, so the mirror is searched for the register that holds the page assigned to the
    /// destination.
    /// That takes one bus read, plus a RAM search where the partner is not a scratch register,
    /// against 32 bus reads to reread the map.
    fn refresh_map(&mut self, r: u8) {
        let destination_page = map_addr(r);
        // Delivery in place swaps nothing: the result was computed onto the page the destination
        // already used.
        if destination_page == self.map[r as usize] {
            bump(Path::InPlace);
            return;
        }
        // The partner is one of the two scratch registers on all but the Reduction cases, so those
        // two are checked before the search.
        let partner = if destination_page == self.map[30] {
            bump(Path::Scratch);
            Some(30)
        } else if destination_page == self.map[31] {
            bump(Path::Scratch);
            Some(31)
        } else {
            bump(Path::Search);
            self.map.iter().position(|&page| page == destination_page)
        };
        match partner {
            Some(partner) => self.map.swap(r as usize, partner),
            // An address outside the 32 pages means the partitioning is lost, which only a reset
            // rewrites.
            None => crate::fault::latch(Engine::Pka),
        }
    }

    /// Read every entry back, for a sequence with many destinations
    fn reread_map(&mut self) {
        for (reg, entry) in self.map.iter_mut().enumerate() {
            *entry = map_addr(reg as u8);
        }
        self.stale = false;
    }

    /// Current page offset of a virtual register, read from the engine while `map` is stale.
    /// Nothing may be queued, since the engine changes the map until DONE reads Completed.
    fn at(&self, reg: u8) -> u32 {
        if self.stale {
            map_addr(reg)
        } else {
            self.map[reg as usize]
        }
    }

    /// Read a virtual register through the auto-incrementing port, as many words as `out` holds, so
    /// `VREG_WORDS` of it reaches the engine's extra bits past the operand.
    pub(crate) fn read(&mut self, reg: u8, out: &mut [u32]) {
        self.barrier();
        CC_PKA.pka_sram_raddr().write_value(self.at(reg));
        for w in out.iter_mut() {
            *w = CC_PKA.pka_sram_rdata().read();
        }
    }

    fn read_res(&mut self) -> [u32; OPERAND_WORDS] {
        let mut out = [0; OPERAND_WORDS];
        self.read(R_RES, &mut out);
        out
    }
}

impl Drop for Pka<'_> {
    fn drop(&mut self) {
        // Every path out of this type ends in a read, which barriers, so nothing is queued at this point today.
        // Barriering here enforces that, since gating the clock over work the engine has not finished is not a
        // defined abort.
        self.barrier();
        CC_MISC.pka_clk().write(|w| w.set_enable(false));
    }
}
