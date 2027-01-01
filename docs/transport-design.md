# Device authentication and transport design

Status: **design and untrusted-message parsing only**. There is no authenticated
Blood connection, no live playback and no security review. Do not send a movie
URL or any other application data using these building blocks. The API in
`chromecast.auth_response` does not verify a certificate or signature; a
successfully parsed `Response` is still untrusted.

## Required connection invariant

A Cast receiver commonly presents a TLS certificate that is not Web-PKI
hostname-trusted. Discovery names and addresses are also untrusted. A future
implementation must not simply disable TLS checks and hand the resulting stream
to the application. Instead it needs a **quarantined** connection capability:

1. Establish a bounded TLS session with an audited implementation. Verify the
   TLS handshake's signature/proof of private-key possession and Finished
   messages; postponing *identity* verification must not skip these checks.
   Capture the exact leaf certificate DER from this same connection, enforce the
   Cast-specific TLS-certificate validity and lifetime policy, and reject
   unsupported TLS versions or algorithms. Apply read, write and total
   handshake deadlines and frame-size limits.
2. Generate a fresh unpredictable 16-byte nonce with an OS-backed CSPRNG. Send
   only the Cast DeviceAuth challenge; receive a bounded response. No CONNECT,
   LAUNCH, media URL, credentials, or caller-provided application bytes may use
   this connection before authentication. Bind the response to the same TLS
   session and nonce; never retry a nonce or reuse a provisional connection.
3. Validate the response's signer certificate chain against the correct Google
   Cast trust anchors, intended key usage and lifetime, and the Cast signed CRL
   and revocation policy. Verify the response signature over exactly
   `nonce || peer_tls_leaf_der` using the stated, supported signature and hash
   algorithms. A parse, encryption, discovered name, or self-signed certificate
   alone establishes no receiver identity. Expiry, missing/invalid revocation
   evidence, unsupported algorithms, timeout or wrong nonce fail closed.
4. Only successful proof verification consumes the provisional capability and
   returns an authenticated session. Every failure closes it, drops buffers,
   and invalidates pending requests. Reconnection repeats the entire protocol
   using a new TLS session and nonce. The authenticated channel loop must handle
   PING/PONG while idle, correlate responses, and bound I/O and memory.

These are requirements for a future integration, not implemented guarantees.
The current parser chooses a strict subset: explicit RSASSA-PKCS1-v1.5 and
SHA-256, 16-byte nonce echo, a nonempty CRL field, at most 16 intermediates, at
most 128 fields per protobuf message and 1 MiB per DeviceAuth payload. Duplicate
security fields, groups and malformed input are rejected. This is intentionally
stricter than protobuf defaults and can reject older or otherwise compatible
receivers. A present CRL is **not** a checked or current CRL. The exact
transcript helper simply concatenates inputs; it is not a signature verifier.

## Upstream requirements

The Blood 0.0.30 TLS APIs examined during this work expose `Tls.open_client`
with `ServerName` and `TrustStore` and an established `PeerInfo` that does not
return the peer's leaf DER. Its ordinary client handshake performs conventional
certificate-path/name verification before returning the connection. For Cast,
the needed safe upstream interface is not a general `insecure` switch:

- A typed, non-forgeable provisional TLS capability that has completed and
  verified the cryptographic TLS handshake but cannot be used for arbitrary
  application writes; access to the exact peer leaf DER tied to that connection.
- A narrowly restricted DeviceAuth exchange while provisional, followed by an
  atomic promotion only after Cast proof and policy verification. Errors,
  timeout, cancellation and close consume the provisional handle.
- A reviewed provider with the receiver-compatible TLS versions and signature
  schemes, bounded nonblocking I/O, and an OS-backed entropy source.
- Vetted Cast path and signature verification and signed-CRL processing,
  including correctly sourced trust anchors, validity, key/issuer revocation,
  algorithm and certificate constraints, and security/interoperability tests.

The local Blood source `pkg/tls/README.md` describes its TLS as **early
pre-alpha and unaudited**, TLS 1.3 only, with no OCSP/CRL checking. The pure
Blood provider therefore cannot presently be represented as an audited
production solution. The separate AWS-LC provider uses FFI and is not an
all-Blood implementation. No bespoke C/Rust helper, homegrown cryptography or
verification bypass has been introduced here. Receiver TLS-version requirements
must be measured on each supported device; TLS 1.3-only support is an
interoperability risk, not proof that any particular model fails.

References: Open Screen `cast/common/channel/proto/cast_channel.proto` and
`cast/certificate/` at
<https://github.com/chromium/openscreen>; Blood TLS service and peer types at
<https://github.com/anomalyco/blood/tree/v0.0.30/pkg/tls>. Cast receiver
trust-anchor provenance and revocation policy need independent review before a
working authenticated sender can be declared.

## Verification boundaries

The response-vector test was independently encoded with `protoc` 36.2 from the
Open Screen field numbers; test certificate and signature bytes are synthetic,
not real credentials. Tests check bounded parsing, malformed messages, nonce and
algorithm handling and transcript construction. They do not prove the schema,
cryptography, device identity, TLS compatibility, replay resistance across
connections, or playback. Linux x86-64 on locally installed Blood 0.0.29 is the
currently exercised environment for this change; upstream/compiler 0.0.30 and
real receivers require their own gates. Blood is pre-alpha and its own
ownership checks and cryptography are not a security audit.
