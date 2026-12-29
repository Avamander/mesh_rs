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
