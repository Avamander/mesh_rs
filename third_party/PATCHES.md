# Patched third-party crates

`lora-phy` and `lora-modulation` are vendored from [lora-rs](https://github.com/lora-rs/lora-rs) at commit `aef7483ed953fffe80bd19fdd71fa3fc01aa978b`.
Modifications are distributed under `AGPL-3.0-only`.

## lora-modulation

- `src/lib.rs`: added the 2.4 GHz bandwidths `_203KHz`, `_406KHz`, `_812KHz` and `_1625KHz` to `Bandwidth`, with formatting updates elsewhere.
- `README.md`: updated to reflect the vendored fork.
- `Cargo.toml`: set `license` to `AGPL-3.0-only AND MIT`.

## lora-phy

Removed:

- `src/lorawan_radio.rs`, the `lorawan-radio` feature and the `lorawan-device` dependency.
- `src/lr1110/`, `src/lr1110_interface.rs` and `GenericLr1110InterfaceVariant` in `src/iv.rs` (LR11xx radios are driven by `crates/lr11xx`).

Changed:

- `src/lib.rs`: added `prepare_for_cad_with_offset`, which sets an offset on the CAD detection peak and the symbol count for the next CAD.
- `src/lib.rs`: split `tx` into `start_tx` and `finish_tx`, and renamed `abort_cad` to `abort`.
- `src/lib.rs`: moved the interrupt handling at the end of an operation to `finish_irq`, and the return to standby after a failed or aborted operation to `stop`, which saves flash.
- `src/lib.rs` and `src/mod_traits.rs`: added `set_xosc_standby`, which selects the standby mode after each operation on a chip that supports it.
- `src/mod_traits.rs`: updated `do_cad` to accept the symbol count.
- `src/mod_params.rs`: added `CrcMismatch` and `CadTimeout` to `RadioError`, and changed receive duty-cycle parameters to microseconds (`rx_us` and `sleep_us`).
- `src/sx126x/mod.rs`: added `tcxo_wakeup_us` and `ocp_ma` to the board configuration, removed the fixed 10 ms TCXO delay, and set bit 0 of register `0x08B5` on the SX1262 against receiver gain lockup.
  CAD `detPeak` uses the per-bandwidth table from [ZephCore](https://github.com/liquidraver/ZephCore) (MIT) with a symbol-count correction and the offset, clamped to `12..=48`.
- `src/sx126x/variant.rs`: added `has_agc_lockup` to `Sx126xVariant`.
- `src/sx126x/radio_kind_params.rs`: added register `RxAgc` (`0x08B5`), and returned `UnavailableBandwidth` for the 2.4 GHz widths.
- `src/sx127x/mod.rs`: switched frequency-to-PLL step conversion to `u64` for full resolution.
- `src/sx127x/radio_kind_params.rs`: added registers `RegIfFreq2` and `RegIfFreq1`.
- `src/sx127x/sx1276.rs`: added errata handling for silicon V1b (`RegVersion` `0x12`).
- `Cargo.toml` and `README.md`: updated for the removals above, and set `license` to `AGPL-3.0-only AND MIT`.

## embedded-tls

`embedded-tls` is vendored from [embedded-tls](https://github.com/drogue-iot/embedded-tls) 0.18.0 (crates.io).
Modifications are distributed under `AGPL-3.0-only`.

Removed:

- `tests/`, `WINDOWS.md`, `rust-toolchain.toml`, `Cargo.lock`, repository dotfiles, and the test targets and dev-dependencies in `Cargo.toml`.
- The `webpki` and `rsa` features, `src/webpki.rs`, the RSA branches in `src/pki.rs`, the RSA algorithm identifiers in `src/der_certificate.rs` and the RSA signature size in `src/handshake/certificate_verify.rs`.
- The `ecdsa`, `generic-array`, `typenum` and `heapless` 0.6 dependencies.

Changed:

- `Cargo.toml`: updated RustCrypto dependencies to match the firmware (`aes-gcm` 0.11, `digest` 0.11, `hmac` 0.13, `hkdf` 0.13, `sha2` 0.11, `p256` and `p384` 0.14, `ed25519-dalek` 3 and `signature` 3), enabled the `heapless` feature on `der` for `src/der_certificate.rs`, and set `license` to `AGPL-3.0-only AND Apache-2.0`.
- `src/config.rs`, `src/key_schedule.rs`, `src/connection.rs`, `src/handshake/binder.rs` and `src/handshake/finished.rs`: replaced `generic-array` with `hybrid-array`, replaced `AeadInPlace` with `AeadInOut`, and changed the HKDF label buffer to a 70-byte `heapless::Vec`.
- `src/config.rs`: implemented `SignerMut` directly on `NoSign` and the new `P256Signer`, because `signature` 3 has no blanket impl from `Signer`.
- `src/handshake/client_hello.rs`: generated the key share through `KeyRng`, which adapts the provider's `rand_core` 0.6 RNG (implemented by `reqwless` 0.14) to the `rand_core` 0.10 traits required by `p256` 0.14.
- `src/gcm.rs` (new), `src/config.rs` and `src/lib.rs`: replaced `aes_gcm::Aes128Gcm` with an AES-128-GCM implementation that encrypts blocks on the engine registered through `set_aes_engine`, or in software, and computes GHASH with constant-time 32-bit widening multiplications.
  `Cargo.toml` enables the `mac` feature of `digest` for its constant-time tag comparison.
- `src/pki.rs`: updated `CertificateChain::new` to start verification below the configured CA when present in the server's chain, so an intermediate CA works as a trust anchor even when the server also sends certificates above it, CA flag enforcement. SAN support.

## codec2

`codec2` is vendored from [codec2](https://github.com/scriptjunkie/codec2) 0.3.1 (crates.io, commit `24ec3b7c5b9892c268e180802ee3a5ce7737f214`), a Rust port of the C library [Codec 2](https://github.com/drowe67/codec2).
Modifications were made on 2026-12-30 and are distributed under `LGPL-2.1-only`, unlike those of the crates above.

Licences:

- The published `Cargo.toml` declares `LGPL-2.1-only AND MIT`, and neither the package nor its repository contains a licence text or an MIT notice.
- `src/lib.rs` contains the header "Codec 2 is an open source (LGPL 2.1) low bit rate speech codec."
- `src/kiss_fft.rs` has the 3-clause BSD licence of KISS FFT, Copyright (c) 2003-2010 Mark Borgerding.
- `src/codebookd.rs`, `src/codebookge.rs` and `src/codebookjvm.rs` contain codebooks of the C library, whose generated files are "under The LGPL".
- `src/nlp.rs` and `src/quantise.rs` do not have licence headers, and the C files from which they were ported are under "the GNU Lesser General Public License version 2.1, as published by the Free Software Foundation", without a later version option.
- `LICENSE-LGPL-2.1` is the file `COPYING` of the C library.
- `tests/data/speech.raw` is samples 6000 to 14319 of `raw/hts1a.raw` in the C library, which does not include a licence statement for its recordings beyond `COPYING`.
  The other files in `tests/data/` are the output of `c2enc` and `c2dec` at commit `e7795cfa61346ef3cd5635d55562f818bb288fc6` for that excerpt.

Removed:

- The 1300, 1400, 1600 and 2400 bit/s modes, and with them `src/codebook.rs`.
- The `micromath` feature and dependency, `README.md`, `Cargo.lock` and the tests in `src/lib.rs`.
- Every use of `alloc`.

Changed:

- `Cargo.toml`: added `libm`, set the edition to 2024 and added `BSD-3-Clause` to `license`.
- `src/lib.rs`: moved every buffer, including the FFT buffers and the harmonic amplitudes and phases, into `Codec2`.
  `Codec2::EMPTY` and `Codec2::start` replace `Codec2::new` and initialise the state in place, `Codec2Mode` provides the frame sizes, and the random phase generator is per object rather than global.
- `src/math.rs` (new): single-precision `sin_cos` replacement for `libm` (which computes `sinf`/`cosf` in double precision), and an `exp10` helper via `libm::expf`.
- `src/kiss_fft.rs`: reduced to radix 4 and 2 with one twiddle table for the complex and real transforms in both directions.
- `src/lib.rs`: reduced the harmonic arrays from 160 to 80 entries, because `Wo` has at most 79 harmonics below 4 kHz.
- `src/quantise.rs`: `decode_WoE` limits the predicted energy to -50 to 80 dB, because repeated corrupt frames overflowed it to infinity.
- `src/quantise.rs`: `levinson_durbin` also replaces a reflection coefficient of exactly 1, which caused a division by zero, and NaN.
- `src/quantise.rs`: replaced the two calculations of the post filter gain, a square root and a power, with one power.
- `src/quantise.rs`: `encode_lsps_vq` and `decode_lsps_vq` select each codebook vector once, because the Xtensa LLVM backend fails on a bounds check per element.
- `src/codebook*.rs`: replaced the codebook structures with plain statics, and stored identical codebooks once.

Corrected to match the C library:

- `src/quantise.rs`: `postfilter` updated the background noise estimate in voiced frames instead of unvoiced frames.
- `src/quantise.rs`: `synthesise` dropped the overlap of the previous frame at the last sample of each 10 ms frame.
- `src/nlp.rs`: `post_process_sub_multiples` omitted the last bin of each search interval and compared the previous pitch as a fraction of a bin.
- `src/lib.rs`: `hs_pitch_refinement` now accumulates the bin of each harmonic (up to 79 harmonics at the lowest pitch), matching the C loop.
