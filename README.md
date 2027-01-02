# humbra-cast

Cast v2 sender implementations from the Humbra project: a **native Blood** library and a **Rust** crate. Both discover Google Cast receivers, authenticate the receiver with the Open Screen device proof bound to the live TLS connection, and control playback over bounded connections. **No receiver has been verified end to end with either implementation yet.**

| Path | Language | State |
| --- | --- | --- |
| `lib.blood`, `src/*.blood` | Blood | Bounded Cast v2 wire codec, DNS discovery and sender state, device-auth challenge/response parsing and a fail-closed quarantine model. Authenticated transport is **blocked** on upstream TLS capabilities; see [`docs/transport-design.md`](docs/transport-design.md) and [`docs/upstream-tls.md`](docs/upstream-tls.md). |
| `rust/` | Rust | Complete sender used by Humbra: mDNS discovery, TLS with an authenticated device proof (trusted Cast roots, exact SPKI revocation, audio-only policy, Gen 2 expiry grace), serialized request/response, heartbeats, buffered and live loads, seek, bounded I/O and timeouts. |

The Rust crate is what Humbra's desktop and terminal apps ship today. The Blood library is the native implementation being completed; it becomes usable when upstream Blood exposes a connection whose exact peer certificate can be verified before any application byte is sent.

## Rust crate

```text
cd rust
cargo test --lib          # 27 tests, 1 manual LAN discovery test ignored
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
```

Humbra consumes it as a path dependency with a version, so publishing Humbra requires publishing this crate first:

```toml
humbra-cast = { path = "../../../humbra-cast/rust", version = "0.1.0" }
```

`Device`, `Session`, `MediaStreamType`, `discover` and `is_recoverable` are the public surface. A session refuses to send `CONNECT`, `LAUNCH` or a media URL before the receiver proof verifies; there is no unauthenticated mode.

## Blood library

```text
blood check
BLOOD_NO_VERDICT_CACHE=1 blood test --engine native
BLOOD_NO_VERDICT_CACHE=1 blood test --release
blood lint
nu scripts/tests/test_properties.nu
```

See [`docs/property-testing.md`](docs/property-testing.md) for the seeded and VM tape lanes and how to replay a reduced failure. Discovery results are untrusted. Requiring a nonce echo, SHA-256 and a current signed CRL is a deliberate fail-closed policy, not a reason to add an insecure fallback.

Blood is pre-alpha; its upstream warns about ownership-checker gaps and unaudited cryptography/TLS. Do not treat compilation as a security review.

## Shared fixtures

`rust/fixtures/cast_auth/` holds the Cast, Eureka and CRL root certificates with their provenance and Open Screen licence. Keep the Blood and Rust test vectors in step when either implementation changes.

## Publishing

Blood Bank indexes public GitHub repositories with the `blood-lang` topic and a root `package.blood`. Chromecast is a Google trademark: choose a distinct public name before any public release. No tag or release has been created.
