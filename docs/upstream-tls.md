# Upstream TLS seam investigation

Status: **blocked; design sketch, not an implemented or reviewed security boundary.** No authenticated Cast transport or production TLS provider is supplied by this project. A passing parser or quarantine model is not a verified receiver. Keep application writes disabled until an independently reviewed verifier and a connection-bound quarantined transport exist.

## Observed upstream interfaces

Investigated `anomalyco/blood` dev commit [`20d39e81b14052c969b563986f7a39f1fb5c06cb`](https://github.com/anomalyco/blood/tree/20d39e81b14052c969b563986f7a39f1fb5c06cb), not a released toolchain. Compared with tag [`v0.0.30`](https://github.com/anomalyco/blood/tree/v0.0.30) (`c28f09053cb2fdabfd3bd6ee6aa8222ad3614309`).

- Release 0.0.30's `pkg/tls/service.blood` has `Tls.open_client` and `Tls.seal_pair`, but no `Tls.peer_certs` or public verification policy. Its normal client path requires the configured certificate/name policy.
- Dev's `Tls.open_client` returns the ordinary `Conn` even with `VerifyPolicy.DangerAcceptInvalidCerts`; after handshake, `Tls.peer_certs(c)` returns the presented chain when the path fault was bypassed. The documented mode still checks TLS handshake signatures and Finished, and exposes the first bypassed fault. It does **not** make a Cast identity decision or quarantine the connection.
- Dev's ordinary `Tls.seal_pair(c, head, body, tx)` accepts application bytes for an established `Conn`, regardless of whether a separate Cast proof has been verified. A caller that owns the `Conn` can invoke it directly; hiding a boolean or checking a sans-I/O model in another object does not restrict that capability.
- Upstream describes its pure Blood TLS as **early pre-alpha and unaudited**, with TLS 1.3 only and no CRL checking. There is no reviewed Cast device certificate path, proof-signature and signed-CRL verifier in this project. A peer certificate exposed by a TLS API is evidence to verify, not proof by itself.

## Direct reproduction

In an isolated checkout of the dev commit, the existing `VerifyPolicy defaults to Strict and propagates DangerAcceptInvalidCerts through ClientConfig` test successfully establishes a test connection with `UnknownIssuer`, then obtains `Tls.peer_certs(c)`. The following probe was inserted immediately after the existing `assert seen.len() == 2` within that test:

```blood
let app_tx: Vec<u8> = []
Tls.seal_pair(c, [0x73u8, 0x65u8, 0x63u8, 0x72u8, 0x65u8, 0x74u8], [], mut app_tx)?
assert !app_tx.is_empty()
```

With installed Blood 0.0.29 on Linux x86-64, `BLOOD_NO_VERDICT_CACHE=1 blood test service_tests.blood -k 'VerifyPolicy defaults to Strict' --engine native --offline` passed once before and once with the probe: `picked=1 executed=1 passed=1`. This uses upstream's deterministic handshake fixture; it shows that the public API will seal arbitrary application data on the unverified test connection. It does **not** send bytes to a receiver, prove socket ownership, test interoperability, or security-audit TLS. The experimental checkout and probe were removed. The installed compiler was used offline; latest-toolchain execution was not performed for this dev checkout.

## Smallest useful upstream design sketch

The exact API and implementation require upstream design and security review. A possible staged change is:

1. Add an opaque, linear *provisional* capability that privately owns the provider's raw `Conn` and is bound to the exact completed TLS handshake. Do not expose that raw `Conn`, an unrestricted `seal_pair`, a `Deref`-like escape, or a caller-constructible success flag. A wrapper is only an enforcement boundary when the caller cannot also retain the underlying `Conn` or obtain its encryption keys; the current `DangerAcceptInvalidCerts` API alone cannot establish that guarantee.
2. Its handshake must continue to verify the TLS `CertificateVerify` signature and Finished, supported schemes, and resource limits. It must return the exact peer leaf DER retained from **that** connection and leave Cast TLS certificate lifetime policy to an explicitly identified verifier. Allocate and return a fresh OS-random nonce. Bind it and the exact DER to one attempt. Merely returning copies of caller-supplied bytes does not establish provenance or freshness.
3. While provisional, offer only a bounded, single Cast DeviceAuth challenge/response exchange; generic application data, CONNECT, LAUNCH and media URLs remain unavailable. Decrypted frames, namespaces, routing, lengths, total deadline and cancellation need validation. Reject unsupported modes and consume/close the handle on failure. The TLS provider is sans-I/O, so whoever owns the live socket must also own this provisional capability and enforce byte/time bounds; a TLS handle alone cannot close an independently held socket.
4. Promotion must be an atomic consume operation inside the owning transport, invoked only after a **vetted Cast verifier** has verified the nonce echo, signature over `nonce || exact_tls_leaf_der`, device chain to reviewed Cast roots, policy and current signed CRL. The verifier must not expose a caller-forgeable success token or accept a stale proof from another attempt. On failure, destroy keys and close the socket. On success, expose only the authenticated connection and run bounded heartbeat/request handling.
5. Keep normal strict Web-PKI behavior unchanged. Never silently fall back to `DangerAcceptInvalidCerts` as the application connection. Reconnection means a new TLS session, nonce and proof.

This is not a patch claim: preserving provider-private connection ownership and proving a trust decision across the TLS/transport/verifier boundary require an upstream API decision and an independently reviewed verifier, neither of which currently exists here. `DangerAcceptInvalidCerts` is an unrestricted API and is not an acceptable replacement. A downstream wrapper can model this boundary for trusted callers, but cannot impose it on other callers retaining `Conn` or socket access.

## Tests required before a proposal is considered complete

- Real TLS loopback verifies handshake signatures and Finished, detects tampering, and obtains exactly the leaf sent by that connection. A compiler-level negative test proves a caller cannot access generic writes or the raw connection during quarantine.
- Successful fixture proof promotes only once; wrong/old/cross-connection nonce or leaf, altered signature, unknown root, revoked or expired signer/CRL and unsupported algorithms all fail and close. Use independent Open Screen and malformed certificate/CRL vectors, not only fake booleans. Check RSA/PSS and device-policy support against chosen explicit compatibility scope.
- Fragmentation, partial records, oversized messages, duplicate frames, timeout, cancellation, EOF and I/O failures must clean up exactly once; record pending writes and prove no application frame was sealed or sent before promotion.
- Run native and applicable VM/release lanes plus loopback/integration on a selected supported compiler. Record compiler, target, executed/refused tests and resource limits. Finally test authenticated playback against specific real receivers; neither unit tests nor transport encryption establish interoperability.
