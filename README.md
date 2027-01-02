# Humbra Cast

Cast sender libraries for the Humbra media platform. The repository was formerly named `humbra_cast`; the existing Blood package and namespace retain that name for source compatibility. A standalone Rust library and shared interoperability fixtures are in development.

Native Blood building blocks for a Google Cast sender. **Not a working Humbra Cast player or a full Google Cast SDK implementation.** No receiver has been authenticated or played media with this library.

## Implemented

| Module | What it does |
| --- | --- |
| `humbra_cast.discovery*` | Bounded mDNS DNS parsing and TTL-aware resolution of PTR, SRV, TXT, A and AAAA records. Live IPv4/IPv6 QU queries collect unicast replies; explicit IPv4 source or caller-selected IPv6 scope is supported. Multicast-only announcements and automatic IPv6 interface selection are not supported. |
| `humbra_cast.wire` | Bounded Cast v2.0 protobuf and length-prefix framing for UTF-8 and binary payloads. Newer protocol versions and chunking are unsupported. |
| `humbra_cast.messages`, `humbra_cast.responses`, `humbra_cast.session` | Transport-independent sender state machine for routing, heartbeat, timeouts, launch, status, volume/mute and buffered media load/play/pause/stop/seek. Caller supplies a monotonic clock and handles all authenticated I/O; one application request may be pending at a time. |
| `humbra_cast.device_auth`, `humbra_cast.auth_response` | Nonce challenge encoding, bounded response parsing, and construction of the signed transcript. **No signature, chain, or CRL verification.** |
| `humbra_cast.transport` | A transport-independent quarantine policy model. Binds one challenge and response to copied inputs, rejects invalid message ordering, and never permits application writes. **No socket ownership, TLS provider, or trusted promotion.** |

Discovery results are untrusted. Do not send a media URL or other application data on a connection until the receiver identity is verified. Blood 0.0.30’s public TLS API requires normal hostname/root verification and does not expose the peer’s exact certificate DER; Cast DeviceAuth needs that DER and a quarantined handshake before application I/O. The pure Blood provider is TLS 1.3 only and unaudited. See [transport design](docs/transport-design.md) and the [upstream TLS investigation](docs/upstream-tls.md). Blood dev exposes peer certificates, but its ordinary connection can send application bytes before Cast proof verification; this is not a quarantined or authenticated transport. No alternate insecure mode or native-language shim is provided.

## Development

```text
blood --version
blood check
BLOOD_NO_VERDICT_CACHE=1 blood test --engine native
BLOOD_NO_VERDICT_CACHE=1 blood test --release
blood lint
```

See [property and fuzz testing](docs/property-testing.md) for seed sweeps, VM tape campaigns and failure replay.

Linux x86-64: 82 tests passed in both native and release mode on Blood 0.0.29. Tests cover synthetic protocol frames and local IPv4/IPv6 UDP sockets, not real receivers. Run host-network tests with the native engine; the VM does not provide their required host services. The manifest grants Net and Clock to tests only. The package has no native dependencies and no entry point or FFI exports. A consumer of the earlier library revision compiled and ran on Blood 0.0.30; a checksum-verified 0.0.30 compiler also passed the 71-test snapshot before the final regression was added. Verify the latest official release before provisioning CI rather than changing the workstation toolchain silently.

## Next steps

1. Establish the TLS capabilities and Cast certificate, signature and CRL verification described in the transport design. Fail closed; do not deliver application frames before authentication.
2. Verify live discovery, authenticated connection, heartbeats, and media controls on documented physical receiver models.
3. Independently review interoperability and security before public release. [Blood Bank](https://bloodbank.console.so/about.html) discovers libraries from public GitHub repositories with the `blood-lang` topic, a root `package.blood` with no `entry`, and a leading `///` description. A SemVer Git tag allows users to pin their install. No public repository, topic or tag has been created. Humbra Cast is a Google trademark; choose a distinct public name before release.
