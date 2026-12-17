# CC310 implementation notes

Measured behavior and driver requirements.
See [README.md](README.md) for the API, usage and feature list.

## Performance details

Time per operation in chains of 4,096 dependent opcodes, mod p = 2^255 - 19:

| Opcode                       | Through the driver | Engine limit | `PKA_DONE` wait per opcode |
|------------------------------|-------------------:|-------------:|---------------------------:|
| `ModAddInc`, `ModSubDecNeg`  |            1.80 µs |      0.70 µs |                    0.74 µs |
| `ModMul`, including a square |            4.81 µs |      4.81 µs |                    5.11 µs |
| `ModMulN`                    |            3.42 µs |      3.42 µs |                    3.86 µs |
| `ModMlac`                    |            4.89 µs |      4.89 µs |                    5.42 µs |

The engine limit is the time in a loop in RAM that only polls `PKA_PIPE` and writes `OPCODE`.
It is limited by the bus accesses for adds and subtracts, and by the engine for multiplies.
An add is submitted while a multiply runs, so a formula takes less time than the sum of its rows.
Formulas are submitted as a whole by a loop in RAM, which did not shorten X25519 or P-256 against one call per opcode.
Their time is therefore engine time, and only fewer or faster multiplies reduce it.

| Operation                      | Time    | Note                                                              |
|--------------------------------|---------|-------------------------------------------------------------------|
| `ModMul`, isolated one-shot    | 23 µs   | includes submission and the completion barrier                    |
| `ModExp`, arbitrary exponent   | 1.30 ms |                                                                   |
| `ModExp` by p−2 (an inversion) | 1.75 ms | p−2 is 255 bits nearly all set, so it takes longer than the above |
| `ModInv` (same value)          | 0.51 ms | worst of eight inputs 0.52 ms                                     |

A step of `ModExp` takes about 3.5 µs, and the exponent p−2 needs 505 of them.
Inversion and square root mod 2^255−19 instead queue 265 and 262 multiplies, which take about 1.27 ms.
The P-256 exponent p−2 has 128 bits set, so a multiply chain saves nothing there and `ModExp` is used.

Opcode submission function runs from RAM (`.data.nrf_cc310.enqueue` and `.data.nrf_cc310.run`, copied at boot) to avoid flash variance.

## Hardware notes

The CRYPTOCELL chapter of Nordic's nRF52840 Product Specification (PS) documents the register map but omits integration
behavior.
The requirements below come primarily from measurements, and where they contradict the PS prose, the driver follows the
measurements. **Read these notes before changing `pka.rs`, `hash.rs`, `aes.rs` or `rng.rs`.**

### The cell

- Set `CRYPTOCELL.ENABLE = 1` before accessing CC registers, then enable the required engine clock through CC_MISC.
  To power down, finish pending tasks, clear interrupts through `RNG_ICR` and then `ICR`, and set `ENABLE = 0`.
  `HOST_IRR` reads `0x200` after a workload, confirming that an interrupt is pending.
- **CRYPTOCELL must be disabled for System ON IDLE.**
  Leaving it enabled prevents sleep.
  Completion is polled without NVIC interrupts.
  `IMR` resets to `0x01FFFFFF`, masking every source, so setting `HOST_IMR.PKA_EXP_MASK` has no additional effect on
  this part.
- **DMA accesses SRAM only**, with a limit of 65,535 B per transaction.
  Stage flash, QSPI and `.rodata` inputs in RAM.
- MPSL/SDC reserves RTC0, TIMER0, ECB, RADIO, CLOCK, TEMP and PPI 17 to 31 on the nRF52840.
  It does not reserve **CRYPTOCELL**, so BLE does not contend for this engine.
  Security state (LCS lifecycle, KDR and KPRTL) survives disabling the cell but is erased by reset.
- KDR is a write-once key that the engine can use without exposing it to software.
  Provisioning it would require an immutable bootloader.

Poll limits are based on the longest observed waits:

| Engine | Longest wait observed         | Bound   | Margin |
|--------|-------------------------------|---------|--------|
| PKA    | 12,273 reads (`ModExp`)       | 200,000 | ~16x   |
| HASH   | 513 reads (one 4 kB transfer) | 20,000  | ~39x   |
| AES    | 30 reads (96 B)               | 20,000  | ~600x  |

HASH polling time scales with transfer size: 9 reads per 64-byte block and 513 reads for a 4 kB transfer.
The direct path limits transfers to 8 kB (`DIRECT_MAX`), giving an expected maximum near 1,030 reads and a margin of
about 19x.

### PKA

The PKA is a modular arithmetic unit for operands of 128 to 3136 bits.
It supports ModAdd/ModSub/ModMul, lazy `ModMulN` (result < 2N), `ModExp`, `ModInv`, `Division`, `Reduction`, fused
multiply-add (`ModMLAC`), shifts, logic and comparison through `PKA_STATUS.ALU_OUT_ZERO`.
Its 32 virtual registers map into 4 kB of SRAM through `MEMORY_MAP[i]`.
N/Np/T0/T1 have special roles and default to R0/R1/R30/R31.
Each register is 64-bit aligned and contains the operand followed by 64 zero bits.

**Results are assigned by swapping `MEMORY_MAP` entries.**
The destination swaps entries with one other register, usually T0 or T1.
`Reduction` can also swap with operand and temporary registers.
The driver maintains a mirror of this map and follows each swap.
It does not restore the previous mapping.
The entries remain a permutation of the same 32 pages, with scratch space on pages not assigned to registers.

To refresh the mirror, the driver reads the destination entry, finds the register that previously mapped to that
page, and swaps their entries.
The new mapping is visible on the first read after DONE reports Completed, so no additional completion barrier is
needed.
The partner is T0 or T1 in most deliveries, so those two entries are compared before the mirror is searched.

Microcoded operations use the incremental refresh above, which takes one bus read per operation.
The completion barrier after queued ALU operations only marks the mirror stale.
While it is stale, loads and reads take the entry of their register from the engine.
The next microcoded operation rereads all 32 entries first, because its incremental refresh needs the map from before
the operation.

**`Reduction` fails with operand sizes above 256 bits.**
The threshold matches the eight-word operand field, while the failure mode depends on the modulus.
The driver specifies the modulus width, avoiding both cases below.

| Operand size | mod p (255 bits)                | mod l (253 bits)                               |
|--------------|---------------------------------|------------------------------------------------|
| modulus bits | correct                         | correct                                        |
| 256          | correct                         | correct                                        |
| 257 and up   | hangs, latches, later ops no-op | reports success, returns the operand unreduced |

Neither failure changes N or Np.
After resetting the engine, physical-address reads of all 32 pages show three modified pages under p (T0, T1 and one not
assigned to a scratch register), and one or two under l.
Changing operand and destination registers produces the same modified-page mask.
This indicates engine scratch activity rather than an overrun.
`PKA_SW_RESET` followed by reloading the modulus recovers every tested case.

When investigating a stalled engine, reset it before reading SRAM, use physical addresses, and pre-fill unused pages
with distinct values.
The register-map mirror may no longer be valid.
Operations issued after the stall do nothing and return stale contents, which may coincidentally resemble a correct
result.

Opcode-level rules:

- **Zero the two words after each operand.**
  The driver does this when loading data.
  Filling both operand tails with sentinel values corrupts every word of a multiplication result.
- **Wait on `PKA_PIPE` before each `OPCODE` write.**
  Repeated identical opcodes can work without waiting, but a mixed sequence of multiplication, addition and fused
  multiply-add can lose the write following a slow operation.
  The pipeline has a depth of one: it reads Ready while one operation runs and not Ready while another is queued
  behind it.
  In a chain of 4,096 multiplies, 67,236 polls read not Ready.
- **One Completed read from `PKA_DONE` confirms that the whole queue has finished.**
  DONE is a level, and an `OPCODE` write clears it before a subsequent read, so polling immediately is safe.
  The opcode field in `PKA_STATUS` reports the last opcode written, not the last one executed.
- **Dependent operations need no intermediate barrier.**
  Each operation resolves its virtual registers when it runs, after the preceding operation's mapping swap.
- **SRAM addresses are in words.**
  Worked example uses word-addressed `MEMORY_MAP` values directly in `WADDR`.
  Operands consist of little-endian 32-bit words, transferred in reverse order through the auto-incrementing
  `PKA_SRAM_WADDR`/`WDATA` and `RADDR`/`RDATA` ports.
- **Do not use `WCLEAR`.**
  A full ten-word port write reads back correctly without flushing.
  `WCLEAR` writes an unwanted zero at the current auto-increment position.
  `SRAM_DATA_READY` applies to RNG SRAM DMA.
- **Barrett `Np = floor(2^(N+A+X-1)/n)`**, with A=64 and X=8.
  Constants are precomputed for p = 2^255−19 (`Np` = 2^71), group order L (`Np` = 2^72−1) and the P-256 field.
- **Only the operand-size slot selected by an opcode matters.**
  The driver programs slot 0.
  Slots 1 to 7 can remain zero for both ALU and microcoded operations, so no paired size slots are required.
  Zeroing the selected slot fails.
- **Microcoded operations preserve the modulus context.**
  `ModExp`, `Reduction`, `ModInv` and `Division` leave N, Np, all eight size slots, `N_NP_T0_T1_ADDR` and their own map
  entries unchanged.
  Only T0 and T1 move.
  The driver does not restore context after these operations.
- **`ModInv` and `Division` overwrite their input register.**
  `ModExp`, `Reduction` and `ModMul` do not.
  `ModInv` leaves N, Np, T0 and T1 unchanged and can operate in place.
  Reload inputs before reusing them after inversion or division.
- **`Reduction` still swaps mappings when the input is below the modulus.**
  The destination receives the source's page, and the source receives the destination's former page.
  No calculation or copy is needed.
  Restoring the old map would expose stale contents.
- **After a multiply, `Reduction` reduces the register named by operand A**, not the multiply's destination unless that
  register is explicitly selected.
- **Set `Reduction`'s unused operand-B field to zero.**
- **`ModInv` requires operand A to be immediate 1**, selected with `CONST_A`.
  It does not take a register index there.
- **`PKA_SW_RESET` recovers a stalled engine and clears the SRAM partitioning.**
  Rewrite the map, then reload the modulus and operands.
- **The clock is ready when the enable write returns in measurements.**
  Keep the check after `PKA_CLK`: register writes would be lost if the clock were not ready.
- **`IRR.PKA` fires for every opcode.**
  Interrupt-driven completion would enter the NVIC for each queued ALU operation.
  Arm's runtime instead masks the source and polls `PKA_DONE`.

Widening T0/T1 scratch space breaks fused multiply-add.

### HASH

The HASH engine supports digests up to SHA-256, with automatic padding through `HASH_PAD_AUTO`.
The running digest is loaded and read through `HASH_H[0..7]`.

- **Poll `CRYPTO_BUSY` and `HASH_BUSY`.**
  Each alone produced the correct digest for a whole-block transfer followed by a tail.
  Neither was shown to be faulty.
  The driver checks both together.
- **Set `HASH_ENDIANNESS` to 1 (`BigEndian`).**
  It already resets to that value, as the PS reset table states.
  Reversing it produces the wrong digest.
  The driver writes the value explicitly.
- **`HASH_CUR_LEN` accumulates automatically across transfers.**
  `begin` zeroes it to start a new digest, and no manual update is needed before the final transfer.
- **Retain the last full block for the final padded transfer.**
  This keeps the staging path's final transfer nonempty, except for a zero-length message, which needs `HASH_PAD_FORCE`.
  The hardware itself can pad a final transfer whose length is a whole number of blocks.
- **Use DMA.**
  The CPU-fed `DIN_BUFFER` port stalls when padding extends beyond the message's final compression block.
  It is also slower at the measured sizes: 26 to 38 µs compared with 16 µs for DMA.
- **One transfer per message is up to 4.5x faster than one per block.**
  It avoids repeated setup, polling and interrupt clearing.
  DIN DMA supports up to 65,535 B per transfer.

  | Message | Staged, one transfer per 64 B | One transfer |
  |---------|-------------------------------|--------------|
  | 200 B   | 38 µs                         | 19 µs        |
  | 1 kB    | 122 µs                        | 34 µs        |
  | 4 kB    | 450 µs                        | 99 µs        |

DMA can read whole blocks directly from RAM.
The driver limits these transfers to 8 kB to keep the polling bound small.
It stages flash data, partial blocks and data spanning fragment boundaries.
The last 1 to 64 bytes always use the staging block so the final padded transfer contains data.

### AES

The hardware supports 128-bit keys in ECB/CBC/CTR/CBC-MAC/CMAC modes.
This driver implements ECB.

- **Write key registers in ascending order** (`AES_KEY_0[0..3]`).
  They are write-only, and descending writes fail the FIPS-197 vector.
  The session key persists until the cell is disabled or reset.
- **Configure the destination before the source.**
  Writing `SRC_MEM_SIZE` starts the transfer, so the output buffer must already be configured.
- ECB has no chaining, so multiple blocks can use one DMA transfer.
- **DMA accepts any byte alignment.**
  The FIPS vector passes at all four offsets within a word.
  The driver checks the 65,535-byte transfer limit because the size field would otherwise silently truncate the length.
- **ECB ignores the IV.**
  Filling `AES_IV_0` with `0xA5A5A5A5` does not change the test ciphertext, so the driver leaves it unwritten.
- The CPU `DIRECT_ACCESS` path through `DIN_BUFFER`/`DOUT_BUFFER` is slower at every measured size: 5 µs versus 4 µs for
  DMA on one block, and 15 µs versus 8 µs at 96 B.
  The driver does not implement it.

### RNG

The TRNG collects 192 bits of ring-oscillator noise at a time, independently of the nRF52840 peripheral RNG's thermal
noise.
It supports four chain lengths (ROSC1 to ROSC4), with device-specific sample counts in `FICR.TRNG90B`.
The shortest chain that passes the hardware SP 800-90B health tests is fastest.
After a rejection, the driver selects the next longer chain and retries.

- **Register writes can be lost immediately after `RNG_SW_RESET`.**
  Retry clock-enable and `SAMPLE_CNT` writes until the count reads back correctly.
  Without the count, sampling can fail to complete.
- **Unmask `RNG_IMR` before polling `HOST_IRR.RNG_INT`.**
  Its reset value of `0x3F` masks every source, preventing `RNG_ISR` from reaching `RNG_INT`.
  Leaving it masked causes timeouts and zero data.
  `HOST_IMR` is a separate downstream mask, so unmasking the engine alone does not raise a CPU interrupt or require a
  handler.
- **`RNG_INT` reports one collection, not DMA completion.**
  It fires for each 192-bit sample, including the first in a multi-sample run.
  Wait for `RNG_DMA.ENABLE` to clear itself to detect the end of the run.
- **Clearing `RNG_DMA.ENABLE` during a run is not a supported abort.**
  Afterwards, register-path collections can set `EHR_VALID` while `EHR_DATA` returns zeros.
  Reconfigure the engine to recover.
- **Set only the active chain's bit in `RNG_DMA_ROSC_LEN`.**
  Each set bit adds a collection.
  A run holds up to 85 samples, limited by the 2 kB SRAM rather than the eight-bit `SAMPLES_NUM` field.
  `SRAM_ADDR` uses byte addresses.
  Discard the first `SRAM_DATA` read because it returns data from the previous address.
- **Stop the oscillator between collections to save power.**
  Leaving it running still produces valid, distinct samples.
  Clearing `EHR_VALID`, rather than restarting the oscillator, prepares the engine for another collection.
- **Recovery by increasing chain length was verified.**
  No health-test rejection occurred during normal measurements.
  Reducing `SAMPLE_CNT` forced one.
  The driver selected ROSC2, reloaded its FICR configuration and collected successfully.

The meshcore-rs firmware XORs CC310 TRNG collections into its key draws alongside the nRF52840 RNG peripheral.
It does not use the CC310 TRNG as a bulk source because of its low throughput:

| Path                    | 256 B  | Rate       |
|-------------------------|--------|------------|
| CC310 register path     | 682 ms | 375 B/s    |
| CC310 DMA path          | 677 ms | 377 B/s    |
| nRF52840 RNG peripheral | 10 ms  | 25,191 B/s |

The CC310 is about 66 times slower than the nRF52840 RNG peripheral.
Collection itself dominates the time: 4,700 samples at ROSC1.
EHR reads and the DMA handshake add little overhead, and oscillator stop/start accounts for 4.5%.
