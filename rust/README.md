# humbra-cast (Rust)

The Rust implementation of the Humbra Cast sender: receiver discovery, the Open Screen
device-auth handshake bound to the live TLS certificate, and one bounded worker that
owns the connection, services heartbeats and correlates requests by id.

This crate is the transport Humbra ships. The Blood package at the repository root is the
native implementation, held to the same golden fixtures in `../fixtures/interop/` and
documented in `../docs/interop.md`. Neither implementation claims working Cast playback
until it is verified on a physical receiver.

```rust
use humbra_cast::{discover, Device, Session};
use std::time::Duration;

let devices: Vec<Device> = discover(Duration::from_secs(4))?;
# Ok::<(), anyhow::Error>(())
```

## Trust model

Discovery is unauthenticated. `Session::connect` performs the Cast device-auth challenge
on the connection, verifies the signed nonce and the exact TLS peer certificate against
the pinned Cast roots, requires a current signed CRL, and refuses every application or
media command until that proof verifies. There is no unverified-connection option.

The policy is deliberately strict: receivers without a nonce echo, SHA-256 proof or a
fresh signed CRL are refused rather than downgraded. An audio-only certificate chain is
rejected for video casting.

## Checks

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS='-D warnings' cargo doc --no-deps
cargo +1.90.0 check --all-targets
```

`cargo test` runs the unit tests plus `tests/interop.rs`, which decodes the shared
`fixtures/interop/fixtures.json` with this crate's protobuf layer. One test is ignored by
default: it contacts the local network to list real receivers.

## Limits

- Authenticated playback, heartbeats and control are verified against loopback TLS
  fixtures, not against a physical receiver.
- The generated Cast protobuf marks `protocol_version` and `payload_type` as `required`,
  so the transport decodes with `merge_from_bytes` and fills the proto2 defaults, matching
  the Blood decoder and the fixtures.
- Seeking is exposed only where the receiver reports a duration; live streams refuse it.

## License

MIT. The Cast trust anchors under `fixtures/cast_auth/` come from Open Screen; see
`fixtures/cast_auth/OPENSCREEN-LICENSE`.
