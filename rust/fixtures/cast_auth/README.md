# Cast DeviceAuth trust anchors

These certificates are Google Cast trust anchors, not test keys. They were
extracted byte-for-byte from the following Open Screen repository files at
commit `7113726c8d4b42cf26fefdf7cd3dbb9b0fffde26`:

- `cast-root.der`: `cast/common/certificate/cast_root_ca_cert_der-inc.h`
- `eureka-root.der`: `cast/common/certificate/eureka_root_ca_der-inc.h`
- `cast-crl-root.der`: `cast/common/certificate/cast_crl_root_ca_cert_der-inc.h`

Source: <https://chromium.googlesource.com/openscreen/+/7113726c8d4b42cf26fefdf7cd3dbb9b0fffde26/cast/common/certificate/>

Open Screen is provided under the BSD 3-Clause license in `OPENSCREEN-LICENSE`.
Unit tests generate independent ephemeral test roots and private keys at runtime;
no Google private keys or real receiver credentials are included. These anchors
must be monitored for future upstream changes. Passing synthetic tests does not
establish interoperability with any physical receiver.

The verifier requires a matching 16-byte nonce, SHA-256 with RSA PKCS#1 v1.5,
and a current, correctly signed version-0 Cast CRL; it checks revoked public
keys and issuer/serial ranges. It fails closed if the CRL is missing, invalid,
stale or unsupported, with no bundled fallback. Receivers that omit the nonce,
only support SHA-1, do not provide a current CRL, or require PSS are rejected.
It does not implement chunked DeviceAuth or prove interoperability with legacy
receivers. A trustworthy system clock and a fresh random challenge are required.
