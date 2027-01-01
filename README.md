# chromecast

An experimental, native Blood library for building Google Cast senders. This is **not a working Chromecast player** and is not an implementation of the complete Google Cast SDK.

## Status

- `chromecast.discovery.query()` builds the multicast DNS PTR query for `_googlecast._tcp.local` as owned bytes. `chromecast.discovery.response_header()` checks and extracts a fixed DNS response header; it does not parse resource records or establish trust.
- `chromecast.wire` provides Cast protobuf and length-prefix helpers with bounded decoding, and `chromecast.messages` builds JSON payloads for a subset of sender and media commands. These are protocol building blocks, not a connected sender.
- Receiver discovery, live networking, secure transport, receiver authentication, Cast sessions and actual media control are not implemented or verified.
- Never treat mDNS discovery or an encrypted connection alone as proof of receiver identity. Cast device authentication and its trust model must be implemented and independently reviewed before sending secrets or claiming authenticated communication.
- No real Chromecast, other operating system, or end-to-end playback has been tested. Nothing here should be used in production.

Blood is pre-alpha and may change incompatibly; its upstream also cautions about ownership-checker gaps and unaudited cryptography/TLS. This package currently has no dependencies or host capability grants; callers may pass capabilities, so manifest limits are not a complete sandbox.

## Development

Use an installed Blood compiler; the package does not pin a toolchain. Verify the latest stable version from official upstream release metadata before provisioning a fresh CI runner. Development checks used **Blood 0.0.30** on Linux x86-64, verified as the latest upstream release on 2027-01-01. The task-local official Linux archive was checked against its published SHA256SUMS; the globally installed compiler was not changed. The 0.0.30 check and lint passed, as did all 22 uncached tests in both default and release mode. Do not silently substitute a different toolchain if the desired one is unavailable.

```text
blood --version
blood check
BLOOD_NO_VERDICT_CACHE=1 blood test
BLOOD_NO_VERDICT_CACHE=1 blood test --release
blood lint
```

This is a Blood library package, not an executable or a C-ABI library. `blood build` needs a binary entry or explicit FFI exports; neither is present. A temporary offline workspace consumer calling `chromecast.discovery.query()` was compiled and run on Linux x86-64 with Blood 0.0.30. Release-mode tests compile and run the tested code; neither check establishes device interoperability.

## Roadmap before a useful sender

1. Parse bounded mDNS responses and safely resolve PTR/SRV/TXT/A/AAAA records; test malformed packets and real devices.
2. Implement and verify Cast message framing, sender state and media commands.
3. Establish an audited and compatible TLS/receiver-authentication approach without bypassing certificate or device identity validation.
4. Exercise authenticated discovery, connection, playback and reconnection on documented receiver models and platforms.
5. Publish only after independent interoperability/security review and release checks. Blood packages are Git/tag based. Blood Bank discovers a public GitHub repository with the `blood-lang` topic, a root `package.blood` without `entry`, and a top-level `///` description; it crawls daily. A SemVer tag such as `v0.1.0` permits consumers to pin a release. No public repository, topic, tag or release has been created. Chromecast is a Google mark: settle a public name before publication.
