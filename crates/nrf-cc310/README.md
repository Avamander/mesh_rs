# nrf-cc310

A pure-Rust `no_std` driver for the nRF52840's CryptoCell CC310, using its documented register interface instead of
Nordic's `nrf_cc310` binary.
Completion is polled, so no `CRYPTOCELL_IRQn` handler is needed.
The driver uses `nrf-pac` without `rt`, leaving the firmware in control of the vector table.

See [HARDWARE.md](HARDWARE.md) for PKA opcode timings, DMA limits and other measured hardware behavior.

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

All features are disabled by default.

| Feature           | Effect                                                             |
|-------------------|--------------------------------------------------------------------|
| `sha1`            | HASH engine's second digest                                        |
| `trng`            | ring-oscillator TRNG                                               |
| `probes`          | raw opcodes, operand sizes and fault injection for on-target tests |
| `ed25519-comb`    | 1.5 KB table for faster Ed25519 signing and key derivation         |
| `sha512-unrolled` | faster SHA-512 for Ed25519, at a larger code size                  |

## Performance

Measured on nRF52840 at 64 MHz.

| Operation (ms)     | Input | This driver | SW equivalent | Alternative implementation using CC310 library | Alternative SW implementation |
|--------------------|------:|------------:|--------------:|-----------------------------------------------:|------------------------------:|
| Ed25519 sign       |  68 B |         7.5 |          48.8 |                                            N/A |                          11.7 |
| Ed25519 verify     |  68 B |        18.0 |          51.6 |                                           18.2 |                         108.2 |
| Ed25519 public key |  64 B |         6.6 |          44.5 |                                            N/A |                          11.0 |
| X25519 ECDH        |  32 B |        16.5 |          52.8 |                                            N/A |                          30.1 |
| P-256 key pair     |  32 B |        18.5 |         188.4 |                                           18.7 |                             - |
| P-256 ECDH         |  64 B |        18.5 |         188.6 |                                           18.8 |                             - |

| Operation (µs)      | Input | This driver | SW equivalent | Alternative implementation using CC310 library | Alternative SW implementation |
|---------------------|------:|------------:|--------------:|-----------------------------------------------:|------------------------------:|
| AES-128-ECB encrypt |  48 B |        16.2 |         773.6 |                                           65.7 |                         258.5 |
| AES-128-ECB decrypt |  48 B |        30.4 |         774.6 |                                           64.8 |                         447.6 |
| Encrypt then MAC    |  48 B |       133.6 |        1166.2 |                                          304.3 |                         581.0 |
| MAC then decrypt    |  48 B |       123.6 |        1142.4 |                                          303.2 |                         769.4 |
| Packet hash         | 184 B |        54.9 |         305.7 |                                            N/A |                         302.8 |
| ACK hash            |  57 B |        39.4 |         175.8 |                                           69.0 |                         159.4 |
| Transport code      | 184 B |       128.7 |         580.2 |                                            N/A |                         535.8 |

Benchmarks were run with `opt-level = "z"` to reflect real-life conditions. The alternative implementation was built with `-Ofast`.

Note: It is very likely that there are opportunities for further optimization, but the current implementation should already exceed that of alternatives.