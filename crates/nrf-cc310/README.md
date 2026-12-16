# nrf-cc310

A pure-Rust `no_std` driver for the nRF52840's CryptoCell CC310, using its documented register interface instead of
Nordic's `nrf_cc310` binary.
Completion is polled, so no `CRYPTOCELL_IRQn` handler is needed.
The driver uses `nrf-pac` without `rt`, leaving the firmware in control of the vector table.

## Implemented

| Primitive                              | Engine                                        | Entry point                                     |
|----------------------------------------|-----------------------------------------------|-------------------------------------------------|
| X25519 ECDH                            | PKA Montgomery ladder                         | `algo::x25519`                                  |
| Ed25519 verify                         | PKA double-scalar multiply                    | `ed25519::verify`                               |
| Ed25519 sign                           | PKA fixed-base multiply                       | `ed25519::sign`                                 |
| Ed25519 public key, Edwards→Montgomery | PKA                                           | `ed25519::public_key`, `ed25519::to_montgomery` |
| NIST P-256 public key and ECDH         | PKA                                           | `p256::public_key`, `p256::ecdh`                |
| SHA-256, SHA-1                         | HASH, hardware padding                        | `Hash::sha256`, `Hash::sha1`                    |
| HMAC-SHA-256                           | HASH                                          | `Hash::hmac_sha256`                             |
| AES-128-ECB                            | AES, DMA both ways                            | `Aes::ecb`                                      |
| TRNG                                   | ring oscillator, SP 800-90B tests in hardware | `Trng::fill`, `Trng::fill_dma`                  |

Verification follows strict RFC 8032 rules and matches `ed25519-dalek`'s `verify_strict` results, including rejection
reasons.
Signing accepts an expanded key, which the binary library's `CRYS_ECEDW_Sign` does not support.

## Using it

`Cc310::claim` acquires and enables the cell.
Engines borrow the handle one at a time, with their clocks enabled for the duration of the borrow.
Dropping the handle powers down the cell.
**The device cannot enter System ON IDLE while CRYPTOCELL is enabled.**

```rust
let mut cc = Cc310::claim().expect("cell free");
let shared = nrf_cc310::algo::x25519(&mut cc, &secret, &peer_public);
```

Only one caller can use the cell at a time.
Never hold the handle across an `.await`.
A caller waiting for the cell spins without yielding, preventing the executor from resuming the task that would release
it.

An engine records a fault if an operation times out.
Its register contents from then on are stale and must not be used as results.
Check `Cc310::faulted`, then call `Cc310::recover` to reset the affected engine.
Reload all operands after recovery.

## Features

| Feature  | Effect                                                                                  |
|----------|-----------------------------------------------------------------------------------------|
| `sha1`   | the HASH engine's second digest                                                         |
| `trng`   | the ring-oscillator TRNG                                                                |
| `probes` | raw opcodes, operand sizes and fault injection for on-target tests, disabled by default |
