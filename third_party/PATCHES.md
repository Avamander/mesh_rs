# Patched third-party crates

`lora-phy` and `lora-modulation` are copies of the crates of the same names from [lora-rs](https://github.com/lora-rs/lora-rs) at commit `aef7483ed953fffe80bd19fdd71fa3fc01aa978b`.
Modifications are distributed under `AGPL-3.0-only`.

## lora-modulation

- `src/lib.rs`: `Bandwidth` gains the 2.4 GHz widths `_203KHz`, `_406KHz`, `_812KHz` and `_1625KHz`.
- `src/lib.rs`: formatting only elsewhere.
- `README.md`: reworded.
- `Cargo.toml`: `license` reads `AGPL-3.0-only AND MIT`.

## lora-phy

Removed:

- `src/lorawan_radio.rs`, the `lorawan-radio` feature and the `lorawan-device` dependency.
- `src/lr1110/`, `src/lr1110_interface.rs` and `GenericLr1110InterfaceVariant` in `src/iv.rs`.
  The LR11xx radios are driven by `crates/lr11xx`.

Changed:

- `src/lib.rs`: `prepare_for_cad_with_offset` sets an offset added to the CAD detection peak and the number of symbols
  the next CAD correlates over.
- `src/mod_traits.rs`: `do_cad` takes the symbol count.
- `src/mod_params.rs`: `RadioError` gains `CrcMismatch` and `CadTimeout`, and the receive duty cycle parameters are in
  microseconds (`rx_us` and `sleep_us`).
- `src/sx126x/mod.rs`: the board configuration gains `tcxo_wakeup_us`, `ocp_ma` and `rx_patch`, and the fixed 10 ms TCXO
  allowance is gone.
- `src/sx126x/mod.rs`: the CAD detPeak is the per-bandwidth table of
  [ZephCore](https://github.com/liquidraver/ZephCore) (MIT) with a symbol-count correction, plus the offset, clamped to
  12..48.
- `src/sx126x/radio_kind_params.rs`: register `RxPatch` (`0x08B5`), and the 2.4 GHz widths return
  `UnavailableBandwidth`.
- `src/sx127x/mod.rs`: the frequency to PLL step conversion runs in `u64` at full resolution.
- `src/sx127x/radio_kind_params.rs`: registers `RegIfFreq2` and `RegIfFreq1`.
- `src/sx127x/sx1276.rs`: the errata handling for silicon V1b (`RegVersion` `0x12`).
- `Cargo.toml` and `README.md`: follow the removals above.

## embedded-tls

`embedded-tls` is a copy of the crate of the same name, version 0.18.0 from crates.io ([embedded-tls](https://github.com/drogue-iot/embedded-tls)).
Modifications are distributed under `AGPL-3.0-only`.

Removed:

- `tests/`, `WINDOWS.md`, `rust-toolchain.toml`, `Cargo.lock`, the repository dotfiles, and the test targets and
  dev-dependencies in `Cargo.toml`.
- The `webpki` and `rsa` features with `src/webpki.rs`, the RSA branches of `src/pki.rs`, the RSA algorithm identifiers
  in `src/der_certificate.rs` and the RSA signature size in `src/handshake/certificate_verify.rs`.
- The `ecdsa`, `generic-array`, `typenum` and `heapless` 0.6 dependencies.

Changed:

- `Cargo.toml`: the RustCrypto dependencies are the versions the firmware uses: `aes-gcm` 0.11, `digest` 0.11, `hmac`
  0.13, `hkdf` 0.13, `sha2` 0.11, `p256` and `p384` 0.14, `ed25519-dalek` 3 and `signature` 3.
  `der` gains its `heapless` feature, which `src/der_certificate.rs` requires.
  `license` reads `AGPL-3.0-only AND Apache-2.0`.
- `src/config.rs`, `src/key_schedule.rs`, `src/connection.rs`, `src/handshake/binder.rs` and
  `src/handshake/finished.rs`: `hybrid-array` arrays replace `generic-array`, `AeadInOut` replaces `AeadInPlace`, and
  the HKDF label buffer is a 70-byte `heapless::Vec`.
- `src/config.rs`: `NoSign` and the new `P256Signer` implement `SignerMut` directly, as `signature` 3 has no blanket
  impl from `Signer`.
- `src/handshake/client_hello.rs`: the key share is generated through `KeyRng`, which presents the provider's
  `rand_core` 0.6 RNG to `p256` 0.14 through the `rand_core` 0.10 traits.
  The provider RNG trait stays on `rand_core` 0.6, which `reqwless` 0.14 implements.
- `src/pki.rs`: `CertificateChain::new` starts the chain walk below the server's copy of the configured CA, so an
  issuing CA works as the anchor when the server also sends the certificates above it.
