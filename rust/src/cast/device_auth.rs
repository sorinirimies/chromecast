//! Google Cast DeviceAuth challenge verification.
//!
//! Authentication binds a fresh 16-byte nonce and the exact TLS peer certificate
//! to a device certificate chaining to an embedded Cast root. The current policy
//! deliberately requires SHA-256, nonce echo and a current signed Cast CRL; older
//! receivers that omit them are rejected instead of silently weakening security.
//! Trust anchors and protocol definitions originate in Open Screen (BSD-3-Clause):
//! `7113726c8d4b42cf26fefdf7cd3dbb9b0fffde26`, see fixture provenance.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::Id,
    sign::Verifier,
    stack::Stack,
    x509::{
        X509, X509StoreContext, X509VerifyResult, store::X509StoreBuilder, verify::X509VerifyParam,
    },
};
use prost::Message;
use x509_parser::{
    extensions::ParsedExtension,
    prelude::{FromDer, X509Certificate},
};

const CAST_ROOT: &[u8] = include_bytes!("../../fixtures/cast_auth/cast-root.der");
const EUREKA_ROOT: &[u8] = include_bytes!("../../fixtures/cast_auth/eureka-root.der");
const CRL_ROOT: &[u8] = include_bytes!("../../fixtures/cast_auth/cast-crl-root.der");
const MAX_AUTH_PAYLOAD: usize = 1024 * 1024;
const MAX_TLS_LIFETIME: Duration = Duration::from_secs(4 * 24 * 60 * 60);

#[derive(Clone, PartialEq, Message)]
struct DeviceAuthMessage {
    #[prost(message, optional, tag = "1")]
    challenge: Option<AuthChallenge>,
    #[prost(message, optional, tag = "2")]
    response: Option<AuthResponse>,
    #[prost(message, optional, tag = "3")]
    error: Option<AuthError>,
}
#[derive(Clone, PartialEq, Message)]
struct AuthChallenge {
    #[prost(int32, optional, tag = "1")]
    signature_algorithm: Option<i32>,
    #[prost(bytes, optional, tag = "2")]
    sender_nonce: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "3")]
    hash_algorithm: Option<i32>,
}
#[derive(Clone, PartialEq, Message)]
struct AuthResponse {
    #[prost(bytes, optional, tag = "1")]
    signature: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "2")]
    certificate: Option<Vec<u8>>,
    #[prost(bytes, repeated, tag = "3")]
    intermediates: Vec<Vec<u8>>,
    #[prost(int32, optional, tag = "4")]
    signature_algorithm: Option<i32>,
    #[prost(bytes, optional, tag = "5")]
    sender_nonce: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "6")]
    hash_algorithm: Option<i32>,
    #[prost(bytes, optional, tag = "7")]
    crl: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
struct AuthError {
    #[prost(int32, optional, tag = "1")]
    error_type: Option<i32>,
}
#[derive(Clone, PartialEq, Message)]
struct CrlBundle {
    #[prost(message, repeated, tag = "1")]
    crls: Vec<Crl>,
}
#[derive(Clone, PartialEq, Message)]
struct Crl {
    #[prost(bytes, optional, tag = "1")]
    tbs: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "2")]
    signer: Option<Vec<u8>>,
    #[prost(bytes, optional, tag = "3")]
    signature: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Message)]
struct TbsCrl {
    #[prost(uint64, optional, tag = "1")]
    version: Option<u64>,
    #[prost(uint64, optional, tag = "2")]
    not_before: Option<u64>,
    #[prost(uint64, optional, tag = "3")]
    not_after: Option<u64>,
    #[prost(bytes, repeated, tag = "4")]
    revoked_keys: Vec<Vec<u8>>,
    #[prost(message, repeated, tag = "5")]
    revoked_serials: Vec<SerialRange>,
}
#[derive(Clone, PartialEq, Message)]
struct SerialRange {
    #[prost(bytes, optional, tag = "1")]
    issuer_key_hash: Option<Vec<u8>>,
    #[prost(uint64, optional, tag = "2")]
    first: Option<u64>,
    #[prost(uint64, optional, tag = "3")]
    last: Option<u64>,
}

/// Encode a SHA-256 DeviceAuth challenge containing a freshly generated nonce.
///
/// The nonce must come from a cryptographically secure random generator, be
/// unique per connection and be retained until `verify` returns.
pub(super) fn challenge(nonce: &[u8]) -> Result<Vec<u8>> {
    ensure!(nonce.len() == 16, "Cast nonce must be exactly 16 bytes");
    Ok(DeviceAuthMessage {
        challenge: Some(AuthChallenge {
            signature_algorithm: Some(1),
            sender_nonce: Some(nonce.to_vec()),
            hash_algorithm: Some(1),
        }),
        response: None,
        error: None,
    }
    .encode_to_vec())
}

/// Verify a binary DeviceAuth payload against the exact TLS peer certificate.
///
/// The caller must pass the certificate from the *same* live TLS connection,
/// the freshly generated nonce used in `challenge`, and a trusted wall clock.
/// This is only authentication: channel ownership, framing, timeouts and the
/// challenge/response exchange are the caller's responsibility.
pub(super) fn verify(
    peer_tls_cert_der: &[u8],
    nonce: &[u8],
    payload: &[u8],
    now: SystemTime,
) -> Result<()> {
    verify_with_roots(
        peer_tls_cert_der,
        nonce,
        payload,
        now,
        &[CAST_ROOT, EUREKA_ROOT],
        CRL_ROOT,
    )
}

fn verify_with_roots(
    peer_tls_cert_der: &[u8],
    nonce: &[u8],
    payload: &[u8],
    now: SystemTime,
    device_roots: &[&[u8]],
    crl_root: &[u8],
) -> Result<()> {
    ensure!(nonce.len() == 16, "invalid challenge nonce length");
    ensure!(
        !payload.is_empty() && payload.len() <= MAX_AUTH_PAYLOAD,
        "invalid DeviceAuth payload length"
    );
    ensure!(
        !peer_tls_cert_der.is_empty() && peer_tls_cert_der.len() <= MAX_AUTH_PAYLOAD,
        "invalid TLS certificate length"
    );
    let secs = now
        .duration_since(UNIX_EPOCH)
        .context("clock is before the Unix epoch")?
        .as_secs();
    let now_i64 = i64::try_from(secs).context("clock outside supported range")?;
    let msg = DeviceAuthMessage::decode(payload).context("malformed DeviceAuth payload")?;
    ensure!(
        msg.error.is_none() && msg.challenge.is_none(),
        "unexpected DeviceAuth message"
    );
    let response = msg.response.context("missing DeviceAuth response")?;
    ensure!(
        response.signature_algorithm.unwrap_or(1) == 1,
        "unsupported signature algorithm"
    );
    ensure!(
        response.hash_algorithm == Some(1),
        "receiver did not select SHA-256"
    );
    ensure!(
        response.sender_nonce.as_deref() == Some(nonce),
        "receiver nonce mismatch"
    );
    let peer = X509::from_der(peer_tls_cert_der).context("invalid TLS peer certificate")?;
    let now_asn = Asn1Time::from_unix(now_i64)?;
    let limit_i64 = i64::try_from(
        secs.checked_add(MAX_TLS_LIFETIME.as_secs())
            .context("clock overflow")?,
    )?;
    let limit = Asn1Time::from_unix(limit_i64)?;
    ensure!(
        peer.not_before().compare(&now_asn)? != std::cmp::Ordering::Greater,
        "TLS certificate not yet valid"
    );
    ensure!(
        peer.not_after().compare(&now_asn)? != std::cmp::Ordering::Less,
        "TLS certificate expired"
    );
    ensure!(
        peer.not_after().compare(&limit)? != std::cmp::Ordering::Greater,
        "TLS certificate lifetime exceeds four days"
    );
    let certificate = response.certificate.context("missing device certificate")?;
    let chain = certificate_chain(
        &certificate,
        &response.intermediates,
        device_roots,
        now_i64,
        ChainPolicy::Device { allow_grace: true },
    )?;
    reject_audio_only(&chain)?;
    let crl = response.crl.context("missing Cast revocation list")?;
    verify_crl(&crl, &chain, crl_root, now_i64, secs)?;
    let mut signed = Vec::with_capacity(nonce.len() + peer_tls_cert_der.len());
    signed.extend_from_slice(nonce);
    signed.extend_from_slice(peer_tls_cert_der);
    let signature = response.signature.context("missing device signature")?;
    verify_signature(&chain[0], &signed, &signature).context("invalid DeviceAuth signature")
}

#[derive(Clone, Copy)]
enum ChainPolicy {
    Device { allow_grace: bool },
    CrlSigner,
}

fn certificate_chain(
    leaf_der: &[u8],
    intermediate_ders: &[Vec<u8>],
    roots: &[&[u8]],
    now: i64,
    policy: ChainPolicy,
) -> Result<Vec<X509>> {
    ensure!(
        intermediate_ders.len() <= 16 && !roots.is_empty(),
        "invalid certificate chain length"
    );
    let leaf = X509::from_der(leaf_der).context("invalid leaf certificate")?;
    let (tail, parsed_leaf) = X509Certificate::from_der(leaf_der)
        .map_err(|_| anyhow::anyhow!("invalid device certificate DER"))?;
    ensure!(tail.is_empty(), "trailing leaf certificate bytes");
    ensure!(
        parsed_leaf.subject().iter_common_name().next().is_some(),
        "certificate common name missing"
    );
    // The device leaf has a Cast-specific mandatory digitalSignature policy.
    // Open Screen deliberately does not impose that device policy on CRL signers;
    // their chain and SHA-256 signature are checked independently below.
    if matches!(policy, ChainPolicy::Device { .. }) {
        let usage = parsed_leaf
            .key_usage()
            .map_err(|_| anyhow::anyhow!("invalid key usage"))?
            .context("certificate has no key usage")?;
        ensure!(usage.value.digital_signature(), "certificate cannot sign");
    }
    if let Some(constraints) = parsed_leaf
        .basic_constraints()
        .map_err(|_| anyhow::anyhow!("invalid basic constraints"))?
    {
        ensure!(
            !constraints.value.ca,
            "CA certificate cannot authenticate a receiver"
        );
    }
    let initial = verify_path(&leaf, intermediate_ders, roots, now)?;
    // OpenSSL X509_V_ERR_CERT_HAS_EXPIRED, defined in x509_vfy.h.
    // Other failures (including not-yet-valid certificates) never retry.
    const CERT_HAS_EXPIRED: i32 = 10;
    let chain = match initial {
        Ok(chain) => chain,
        Err(error)
            if matches!(policy, ChainPolicy::Device { allow_grace: true })
                && error.as_raw() == CERT_HAS_EXPIRED =>
        {
            let grace = expiry_grace_time(leaf_der, intermediate_ders, now)?
                .context("expired device chain does not qualify for grace")?;
            verify_path(&leaf, intermediate_ders, roots, grace)?.map_err(|error| {
                anyhow::anyhow!("untrusted Cast certificate chain after grace retry: {error}")
            })?
        }
        Err(error) => bail!("untrusted Cast certificate chain: {error}"),
    };
    for cert in &chain {
        let key = cert.public_key()?;
        ensure!(
            key.id() == Id::RSA && key.bits() >= 2048,
            "unsupported or weak Cast chain key"
        );
    }
    Ok(chain)
}

/// Compute Open Screen's bounded device-only expiry grace date from the
/// supplied leaf and intermediates. Neither TLS nor CRL validation uses this.
fn expiry_grace_time(leaf: &[u8], intermediates: &[Vec<u8>], now: i64) -> Result<Option<i64>> {
    const DAY: i64 = 86_400;
    let mut earliest = i64::MAX;
    let mut leaf_expiry = None;
    for (index, der) in std::iter::once(leaf)
        .chain(intermediates.iter().map(Vec::as_slice))
        .enumerate()
    {
        let (remaining, cert) = X509Certificate::from_der(der)
            .map_err(|_| anyhow::anyhow!("invalid device chain DER"))?;
        ensure!(remaining.is_empty(), "trailing certificate bytes");
        let start = cert.validity().not_before.timestamp();
        let end = cert.validity().not_after.timestamp();
        if end
            .checked_sub(start)
            .is_none_or(|duration| duration <= 5 * 365 * DAY)
        {
            return Ok(None);
        }
        if index == 0 {
            leaf_expiry = Some(end);
        }
        earliest = earliest.min(end);
    }
    let Some(maximum) = leaf_expiry.and_then(|end| end.checked_add(15 * 365 * DAY)) else {
        return Ok(None);
    };
    if earliest > now || now > maximum {
        return Ok(None);
    }
    Ok(earliest.checked_sub(7 * DAY))
}

fn verify_path(
    leaf: &X509,
    intermediate_ders: &[Vec<u8>],
    roots: &[&[u8]],
    now: i64,
) -> Result<std::result::Result<Vec<X509>, X509VerifyResult>> {
    let mut store = X509StoreBuilder::new()?;
    for root in roots {
        store.add_cert(X509::from_der(root)?)?;
    }
    let mut param = X509VerifyParam::new()?;
    param.set_time(now);
    store.set_param(&param)?;
    let store = store.build();
    let mut intermediates = Stack::new()?;
    for cert in intermediate_ders {
        intermediates.push(X509::from_der(cert)?)?;
    }
    let mut context = X509StoreContext::new()?;
    Ok(context.init(&store, leaf, &intermediates, |ctx| {
        if !ctx.verify_cert()? {
            return Ok(Err(ctx.error()));
        }
        match ctx.chain() {
            Some(path) => Ok(Ok(path
                .iter()
                .map(openssl::x509::X509Ref::to_owned)
                .collect())),
            None => Ok(Err(X509VerifyResult::APPLICATION_VERIFICATION)),
        }
    })?)
}

/// An audio-only certificate anywhere in the verified path restricts the
/// receiver; this application sends video and must reject such a chain.
fn reject_audio_only(chain: &[X509]) -> Result<()> {
    for cert in chain {
        let der = cert.to_der()?;
        let (remaining, parsed) = X509Certificate::from_der(&der)
            .map_err(|_| anyhow::anyhow!("invalid verified certificate"))?;
        ensure!(remaining.is_empty(), "trailing certificate bytes");
        for extension in parsed.extensions() {
            if extension.oid.to_id_string() == "2.5.29.32" {
                match extension.parsed_extension() {
                    ParsedExtension::CertificatePolicies(policies) => {
                        ensure!(
                            !policies.iter().any(|policy| policy.policy_id.to_id_string()
                                == "1.3.6.1.4.1.11129.2.5.2"),
                            "audio-only Cast certificate cannot receive video"
                        );
                    }
                    _ => bail!("invalid certificate policies extension"),
                }
            }
        }
    }
    Ok(())
}

fn verify_signature(cert: &X509, data: &[u8], signature: &[u8]) -> Result<()> {
    ensure!(!signature.is_empty(), "missing signature");
    let key = cert.public_key()?;
    ensure!(
        key.id() == Id::RSA && key.bits() >= 2048,
        "unsupported or weak signing key"
    );
    let mut verifier = Verifier::new(MessageDigest::sha256(), &key)?;
    verifier.set_rsa_padding(openssl::rsa::Padding::PKCS1)?;
    verifier.update(data)?;
    ensure!(verifier.verify(signature)?, "signature mismatch");
    Ok(())
}

/// Hash the original SubjectPublicKeyInfo TLV, not a reconstructed key.
fn spki_sha256(der: &[u8]) -> Result<[u8; 32]> {
    let (remaining, cert) = X509Certificate::from_der(der)
        .map_err(|_| anyhow::anyhow!("invalid chain certificate DER"))?;
    ensure!(remaining.is_empty(), "trailing certificate bytes");
    Ok(openssl::sha::sha256(cert.public_key().raw))
}

fn verify_crl(data: &[u8], chain: &[X509], root: &[u8], now: i64, secs: u64) -> Result<()> {
    let bundle = CrlBundle::decode(data).context("invalid Cast CRL bundle")?;
    ensure!(
        !bundle.crls.is_empty() && bundle.crls.len() <= 16,
        "invalid CRL bundle count"
    );
    for crl in bundle.crls {
        let tbs = crl.tbs.context("missing CRL body")?;
        let parsed = TbsCrl::decode(tbs.as_slice()).context("invalid CRL body")?;
        if parsed.version.unwrap_or(0) != 0 {
            continue;
        }
        let begin = parsed.not_before.context("missing CRL start")?;
        let end = parsed.not_after.context("missing CRL expiry")?;
        ensure!(begin <= secs && secs <= end, "Cast CRL is not current");
        let signer = crl.signer.context("missing CRL signer")?;
        let issuer_chain = certificate_chain(&signer, &[], &[root], now, ChainPolicy::CrlSigner)
            .context("untrusted CRL signer")?;
        verify_signature(
            &issuer_chain[0],
            &tbs,
            &crl.signature.context("missing CRL signature")?,
        )?;
        for range in &parsed.revoked_serials {
            let issuer = range
                .issuer_key_hash
                .as_deref()
                .context("missing revoked issuer")?;
            let first = range.first.context("missing serial start")?;
            let last = range.last.context("missing serial end")?;
            ensure!(
                issuer.len() == 32 && first <= last,
                "malformed revocation range"
            );
        }
        ensure!(
            parsed.revoked_keys.iter().all(|hash| hash.len() == 32),
            "malformed revoked key hash"
        );
        for (index, cert) in chain.iter().enumerate() {
            let hash = spki_sha256(&cert.to_der()?)?;
            ensure!(
                !parsed
                    .revoked_keys
                    .iter()
                    .any(|revoked| revoked.as_slice() == hash),
                "Cast certificate key revoked"
            );
            if index > 0 {
                let serial = chain[index - 1].serial_number().to_bn()?;
                ensure!(!serial.is_negative(), "negative certificate serial");
                let bytes = serial.to_vec();
                if bytes.len() <= 8 {
                    let serial = bytes
                        .into_iter()
                        .fold(0_u64, |v, b| (v << 8) | u64::from(b));
                    for range in &parsed.revoked_serials {
                        if range.issuer_key_hash.as_deref() == Some(hash.as_slice())
                            && range.first.is_some_and(|first| first <= serial)
                            && range.last.is_some_and(|last| serial <= last)
                        {
                            bail!("Cast certificate serial revoked");
                        }
                    }
                }
            }
        }
        return Ok(());
    }
    bail!("no supported Cast CRL version")
}

// Open Screen official Chromecast Gen2 regression fixture (BSD-3-Clause):
// test/data/cast/common/certificate/certificates/chromecast_gen2.pem,
// commit 7113726c8d4b42cf26fefdf7cd3dbb9b0fffde26.
#[cfg(test)]
const GEN2_CERTIFICATES_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDojCCAoqgAwIBAgIEVQdHzzANBgkqhkiG9w0BAQUFADB5MQswCQYDVQQGEwJVUzETMBEGA1U
ECAwKQ2FsaWZvcm5pYTEWMBQGA1UEBwwNTW91bnRhaW4gVmlldzETMBEGA1UECgwKR29vZ2xlIE
luYzENMAsGA1UECwwEQ2FzdDEZMBcGA1UEAwwQQ2hyb21lY2FzdCBJQ0EgMzAeFw0xNTAzMTYyM
TE0NTVaFw0zNTAzMTEyMTE0NTVaMHwxCzAJBgNVBAYTAlVTMQ0wCwYDVQQLDARDYXN0MRMwEQYD
VQQKDApHb29nbGUgSW5jMRMwEQYDVQQIDApDYWxpZm9ybmlhMRYwFAYDVQQHDA1Nb3VudGFpbiB
WaWV3MRwwGgYDVQQDDBMzWlpBSzYgRkE4RkNBM0YwRDM1MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ
8AMIIBCgKCAQEA4UZfcb3GLeQCpg0hzzOg6Or7iFShtINJnp4QxN3DWv6biSkczrw70mcOheHDi
h5L/Zu6l5Q4Q3RbDRfHv8Cc2QER8dXLlEGsgQr7eDnvw0jmtZe+iqFW9J/U+yGzp6B/MIMeJxpN
GKot8UUDMqoMNoQOtx9ptO119NGhl3ArkN75srMLo7IYtjX1uwRM7oRSWGvKlgu6zD4xXYVneS4
FBcow+ipqIwIC19lBq6/F0LunZNcE3cgLR2h+EoGmL1w3NSR6f1PERR36CalXGJA+GiaBPJ7oCK
ZVjN4cwrGbJGxQSO+5uZrITTuzVZAcEz+NGSZat9YfMIvFrGuhCErKWQIDAQABoy8wLTAJBgNVH
RMEAjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjANBgkqhkiG9w0BAQUFAAOC
AQEAY14iz7CPiLRkoneFKVKGE+GI6nQGUf4hRT1i3XwJycBklZltVZnqNCPYH6rZvbaRGXotDlz
/Y9H/orn0vbOmNIN5yALzZyLKqaqq9e977n0L7/L35unK7MXNvBj/DETubuYJRDn6bxmwvl9Lrm
g3gwKyr/5rBWiXZS55FcuRgVi39k7y7+G2k4ugop2N6QXb3HgJywWwcrNQ2Q2swhGUe5oW3EE0S
q60+v0QX0/IRjN5M26oldaSfbsEbQGZYHux2RS7foovUeRZAjpS1NLSk9PzO64abFCfmVAooi7h
4WAXHDEXP7t1p7zWnQxYqf5pFLlO6tQm8lquJrr/70PuAw==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDyTCCArGgAwIBAgIBJDANBgkqhkiG9w0BAQsFADB1MQswCQYDVQQGEwJVUzETMBEGA1UECAw
KQ2FsaWZvcm5pYTEWMBQGA1UEBwwNTW91bnRhaW4gVmlldzETMBEGA1UECgwKR29vZ2xlIEluYz
ENMAsGA1UECwwEQ2FzdDEVMBMGA1UEAwwMQ2FzdCBSb290IENBMB4XDTE1MDMxMjE2NDQzOVoXD
TI1MDMwOTE2NDQzOVoweTELMAkGA1UEBhMCVVMxEzARBgNVBAgMCkNhbGlmb3JuaWExFjAUBgNV
BAcMDU1vdW50YWluIFZpZXcxEzARBgNVBAoMCkdvb2dsZSBJbmMxDTALBgNVBAsMBENhc3QxGTA
XBgNVBAMMEENocm9tZWNhc3QgSUNBIDMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQ
DR3vuti0MHKK5WLfJzKh9jQ3ZtjbjR1JApG5FoSlVBoNVhtOzdruH6p7Y4xN4Z4TNNminxSOJrp
ywhFCI/h4HzcSzmQxy41OzPZy+yonWLEL3558lc3gWptIa3aH2ndoXiZbh2UU+5YF1+K2RIEmbZ
p7t810iIion5GBSKFTJqGz9AZDyA0+Vy7jtviLuTGhc8NcvUW9j0UAYIiArlwjy1jZuZgiajm7n
lAZC3yd3/D/bPtJv4SnBAA+2qODWSSUpaIGeSXiWoa2xJKEVBs5Udoa3vw1oSNaYvRPT7Nsz5/9
RsqGDmCRemoBMjCZZv3T79+lrnmgYT5QcOfVwP0UaFAgMBAAGjYDBeMA8GA1UdEwQIMAYBAf8CA
QAwHQYDVR0OBBYEFELWPINOToM29C2AEhiw+mTty5HdMB8GA1UdIwQYMBaAFHyaHn3feVS818xe
ypmGRXlldCgZMAsGA1UdDwQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEATMd3Swl1hKuEDJMaox8
KArIoAPPrwelSDHs4ewLUMjEh0YWwI0LgJgXgESH8tLN+PapKVKkI5nkn/L39MdjSwt6WDjb5+G
fK81l6qO+ivaZz6uirXSUFnXIt/wosf6+XxsO/tXYFoAARG4OZTIvIuEt2eQNWy+rM8gK8I4sap
n9/S519amnN41B4uVytWT7d04wvCvvdA8B3hOapJhcUJKJ7PTy3PNgIMaRLaIsMgyVp62hCooeg
od1aGkoc7SgBPa1R1lzvS4DSfiP8vRoCMNBGuLGrD8co7tq659Y+pKkm7NRzQcWbaIqoxhU5M01
IfmovSxxtryMCbegvzha4Sw==
-----END CERTIFICATE-----
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time},
        bn::BigNum,
        pkey::{PKey, Private},
        rsa::Rsa,
        sign::Signer,
        x509::{
            X509Extension, X509NameBuilder,
            extension::{BasicConstraints, KeyUsage},
        },
    };

    fn cert(
        cn: &str,
        ca: bool,
        issuer: Option<(&X509, &PKey<Private>)>,
        serial: u32,
    ) -> Result<(X509, PKey<Private>)> {
        cert_with_policy(cn, ca, issuer, serial, false)
    }

    fn cert_with_policy(
        cn: &str,
        ca: bool,
        issuer: Option<(&X509, &PKey<Private>)>,
        serial: u32,
        audio_only: bool,
    ) -> Result<(X509, PKey<Private>)> {
        cert_with_usage(cn, ca, issuer, serial, audio_only, true)
    }

    fn cert_with_usage(
        cn: &str,
        ca: bool,
        issuer: Option<(&X509, &PKey<Private>)>,
        serial: u32,
        audio_only: bool,
        key_usage: bool,
    ) -> Result<(X509, PKey<Private>)> {
        let key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", cn)?;
        let name = name.build();
        let mut b = X509::builder()?;
        b.set_version(2)?;
        let serial_num = BigNum::from_u32(serial)?;
        let asn_serial = Asn1Integer::from_bn(&serial_num)?;
        b.set_serial_number(&asn_serial)?;
        b.set_subject_name(&name)?;
        b.set_issuer_name(issuer.map_or(name.as_ref(), |(cert, _)| cert.subject_name()))?;
        b.set_pubkey(&key)?;
        let before = Asn1Time::days_from_now(0)?;
        let after = Asn1Time::days_from_now(if ca { 30 } else { 1 })?;
        b.set_not_before(&before)?;
        b.set_not_after(&after)?;
        if ca {
            b.append_extension(BasicConstraints::new().critical().ca().build()?)?;
            b.append_extension(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()?,
            )?;
        } else {
            b.append_extension(BasicConstraints::new().critical().build()?)?;
            if key_usage {
                b.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
            }
        }
        if audio_only {
            // CertificatePolicies ::= SEQUENCE { PolicyInformation { OID } }.
            let oid = Asn1Object::from_str("2.5.29.32")?;
            let policy = Asn1OctetString::new_from_bytes(&[
                0x30, 0x0e, 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02,
                0x05, 0x02,
            ])?;
            b.append_extension(X509Extension::new_from_der(&oid, false, &policy)?)?;
        }
        b.sign(issuer.map_or(&key, |(_, key)| key), MessageDigest::sha256())?;
        Ok((b.build(), key))
    }

    fn sign(key: &PKey<Private>, data: &[u8]) -> Result<Vec<u8>> {
        let mut s = Signer::new(MessageDigest::sha256(), key)?;
        s.update(data)?;
        Ok(s.sign_to_vec()?)
    }

    struct Fixture {
        tls: Vec<u8>,
        nonce: Vec<u8>,
        msg: DeviceAuthMessage,
        root: Vec<u8>,
        crl_root: Vec<u8>,
        crl_signer_key: PKey<Private>,
        now: SystemTime,
    }
    impl Fixture {
        fn new(revoked: bool) -> Result<Self> {
            Self::with_crl_signer_usage(revoked, true)
        }
        fn with_crl_signer_usage(revoked: bool, key_usage: bool) -> Result<Self> {
            let now = SystemTime::now();
            let secs = now.duration_since(UNIX_EPOCH)?.as_secs();
            let (root, root_key) = cert("test Cast root", true, None, 1)?;
            let (device, device_key) = cert("test device", false, Some((&root, &root_key)), 2)?;
            let (crl_root, crl_key) = cert("test CRL root", true, None, 3)?;
            let (crl_signer, crl_signer_key) = cert_with_usage(
                "test CRL signer",
                false,
                Some((&crl_root, &crl_key)),
                4,
                false,
                key_usage,
            )?;
            let (tls, _) = cert("test TLS", false, None, 5)?;
            let tls = tls.to_der()?;
            let nonce = vec![3; 16];
            let mut input = nonce.clone();
            input.extend_from_slice(&tls);
            let tbs = TbsCrl {
                version: Some(0),
                not_before: Some(secs - 5),
                not_after: Some(secs + 60),
                revoked_keys: if revoked {
                    vec![openssl::sha::sha256(&device.public_key()?.public_key_to_der()?).to_vec()]
                } else {
                    vec![]
                },
                revoked_serials: vec![],
            }
            .encode_to_vec();
            let crl = CrlBundle {
                crls: vec![Crl {
                    tbs: Some(tbs.clone()),
                    signer: Some(crl_signer.to_der()?),
                    signature: Some(sign(&crl_signer_key, &tbs)?),
                }],
            }
            .encode_to_vec();
            let msg = DeviceAuthMessage {
                challenge: None,
                error: None,
                response: Some(AuthResponse {
                    signature: Some(sign(&device_key, &input)?),
                    certificate: Some(device.to_der()?),
                    intermediates: vec![],
                    signature_algorithm: Some(1),
                    sender_nonce: Some(nonce.clone()),
                    hash_algorithm: Some(1),
                    crl: Some(crl),
                }),
            };
            Ok(Self {
                tls,
                nonce,
                msg,
                root: root.to_der()?,
                crl_root: crl_root.to_der()?,
                crl_signer_key,
                now: SystemTime::now(),
            })
        }
        fn verify(&self) -> Result<()> {
            verify_with_roots(
                &self.tls,
                &self.nonce,
                &self.msg.encode_to_vec(),
                self.now,
                &[&self.root],
                &self.crl_root,
            )
        }
    }

    #[test]
    fn official_gen2_long_term_expiry_grace_regression() -> Result<()> {
        let chain = X509::stack_from_pem(GEN2_CERTIFICATES_PEM.as_bytes())?;
        ensure!(chain.len() == 2, "unexpected Open Screen fixture size");
        let leaf = chain[0].to_der()?;
        let intermediates = vec![chain[1].to_der()?];
        let (_, parsed_leaf) =
            X509Certificate::from_der(&leaf).map_err(|_| anyhow::anyhow!("bad fixture"))?;
        let (_, parsed_issuer) = X509Certificate::from_der(&intermediates[0])
            .map_err(|_| anyhow::anyhow!("bad fixture"))?;
        let earliest = parsed_leaf
            .validity()
            .not_after
            .timestamp()
            .min(parsed_issuer.validity().not_after.timestamp());
        let last_grace = parsed_leaf.validity().not_after.timestamp() + 15 * 365 * 86_400;
        assert_eq!(
            expiry_grace_time(&leaf, &intermediates, earliest - 1)?,
            None
        );
        assert_eq!(
            expiry_grace_time(&leaf, &intermediates, earliest)?,
            Some(earliest - 7 * 86_400)
        );
        assert_eq!(
            expiry_grace_time(&leaf, &intermediates, last_grace)?,
            Some(earliest - 7 * 86_400)
        );
        assert_eq!(
            expiry_grace_time(&leaf, &intermediates, last_grace + 1)?,
            None
        );
        let (short_lived, _) = cert("short lived", false, None, 1)?;
        assert_eq!(
            expiry_grace_time(&short_lived.to_der()?, &[], last_grace)?,
            None
        );
        let original = certificate_chain(
            &leaf,
            &intermediates,
            &[CAST_ROOT],
            1_459_468_800,
            ChainPolicy::Device { allow_grace: true },
        )?;
        assert_eq!(original.len(), 3);
        assert!(
            certificate_chain(
                &leaf,
                &intermediates,
                &[CAST_ROOT],
                1_420_070_400,
                ChainPolicy::Device { allow_grace: true }
            )
            .is_err()
        );
        assert!(
            certificate_chain(
                &leaf,
                &intermediates,
                &[CAST_ROOT],
                2_119_478_400,
                ChainPolicy::Device { allow_grace: true }
            )
            .is_ok()
        );
        assert!(
            certificate_chain(
                &leaf,
                &intermediates,
                &[CAST_ROOT],
                2_119_478_400,
                ChainPolicy::Device { allow_grace: false }
            )
            .is_err()
        );
        assert!(
            certificate_chain(
                &leaf,
                &intermediates,
                &[CAST_ROOT],
                2_592_777_600,
                ChainPolicy::Device { allow_grace: true }
            )
            .is_err()
        );
        // Retry remains a full path verification, not an expiry bypass.
        let mut tampered = leaf.clone();
        let last = tampered.last_mut().context("empty fixture")?;
        *last ^= 1;
        assert!(
            certificate_chain(
                &tampered,
                &intermediates,
                &[CAST_ROOT],
                2_119_478_400,
                ChainPolicy::Device { allow_grace: true }
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn audio_only_policy_on_any_verified_path_certificate_is_rejected() -> Result<()> {
        for restricted in 0..3 {
            let (root, root_key) = cert_with_policy("root", true, None, 1, restricted == 2)?;
            let (intermediate, intermediate_key) = cert_with_policy(
                "intermediate",
                true,
                Some((&root, &root_key)),
                2,
                restricted == 1,
            )?;
            let (leaf, _) = cert_with_policy(
                "leaf",
                false,
                Some((&intermediate, &intermediate_key)),
                3,
                restricted == 0,
            )?;
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
            let chain = certificate_chain(
                &leaf.to_der()?,
                &[intermediate.to_der()?],
                &[&root.to_der()?],
                now,
                ChainPolicy::Device { allow_grace: true },
            )?;
            assert!(reject_audio_only(&chain).is_err());
        }
        let (root, root_key) = cert("root", true, None, 1)?;
        let (leaf, _) = cert("leaf", false, Some((&root, &root_key)), 2)?;
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let chain = certificate_chain(
            &leaf.to_der()?,
            &[],
            &[&root.to_der()?],
            now,
            ChainPolicy::Device { allow_grace: true },
        )?;
        assert!(reject_audio_only(&chain).is_ok());
        Ok(())
    }

    #[test]
    fn revocation_hash_uses_exact_spki_tlv_not_reencoded_key() -> Result<()> {
        let (original, _) = cert("alternative spki", false, None, 1)?;
        let mut der = original.to_der()?;
        let (_, parsed) =
            X509Certificate::from_der(&der).map_err(|_| anyhow::anyhow!("bad fixture"))?;
        let spki = parsed.public_key().raw;
        let start = der
            .windows(spki.len())
            .position(|slice| slice == spki)
            .context("SPKI not found")?;
        let alg = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        let alg_offset = der[start..]
            .windows(alg.len())
            .position(|slice| slice == alg)
            .context("RSA algorithm not found")?
            + start;
        // Omit AlgorithmIdentifier NULL parameters: this still parses as the same
        // RSA key, but has a different exact SubjectPublicKeyInfo TLV.
        let outer_header = shrink_der_length(&mut der, 0, 2)?;
        shrink_der_length(&mut der, outer_header, 2)?;
        shrink_der_length(&mut der, start, 2)?;
        der[alg_offset + 1] = 0x0b;
        der.drain(alg_offset + 13..alg_offset + 15);
        let parsed_openssl = X509::from_der(&der)?;
        let exact_der = parsed_openssl.to_der()?;
        let (_, parsed) = X509Certificate::from_der(&exact_der)
            .map_err(|_| anyhow::anyhow!("bad modified certificate"))?;
        let original_key_hash =
            openssl::sha::sha256(&parsed_openssl.public_key()?.public_key_to_der()?);
        let actual = spki_sha256(&exact_der)?;
        assert_eq!(actual, openssl::sha::sha256(parsed.public_key().raw));
        assert_ne!(
            actual, original_key_hash,
            "test fixture must distinguish reconstructed SPKI"
        );
        let fixture = Fixture::new(false)?;
        let mut bundle = CrlBundle::decode(
            fixture
                .msg
                .response
                .as_ref()
                .context("missing response")?
                .crl
                .as_deref()
                .context("missing CRL")?,
        )?;
        let crl = &mut bundle.crls[0];
        let mut tbs = TbsCrl::decode(crl.tbs.as_deref().context("missing CRL body")?)?;
        tbs.revoked_keys = vec![actual.to_vec()];
        let encoded = tbs.encode_to_vec();
        crl.signature = Some(sign(&fixture.crl_signer_key, &encoded)?);
        crl.tbs = Some(encoded);
        let seconds = fixture.now.duration_since(UNIX_EPOCH)?.as_secs();
        assert!(
            verify_crl(
                &bundle.encode_to_vec(),
                std::slice::from_ref(&parsed_openssl),
                &fixture.crl_root,
                i64::try_from(seconds)?,
                seconds
            )
            .is_err()
        );
        tbs.revoked_keys = vec![original_key_hash.to_vec()];
        let encoded = tbs.encode_to_vec();
        let crl = &mut bundle.crls[0];
        crl.signature = Some(sign(&fixture.crl_signer_key, &encoded)?);
        crl.tbs = Some(encoded);
        assert!(
            verify_crl(
                &bundle.encode_to_vec(),
                std::slice::from_ref(&parsed_openssl),
                &fixture.crl_root,
                i64::try_from(seconds)?,
                seconds
            )
            .is_ok()
        );
        Ok(())
    }

    fn shrink_der_length(der: &mut [u8], tag_offset: usize, delta: usize) -> Result<usize> {
        let first = *der.get(tag_offset + 1).context("missing DER length")?;
        if first & 0x80 == 0 {
            der[tag_offset + 1] = first
                .checked_sub(u8::try_from(delta)?)
                .context("short length underflow")?;
            return Ok(2);
        }
        let count = usize::from(first & 0x7f);
        ensure!((1..=4).contains(&count), "unsupported test DER length");
        let start = tag_offset + 2;
        let end = start + count;
        let bytes = der.get_mut(start..end).context("truncated DER length")?;
        let mut length = bytes
            .iter()
            .fold(0_usize, |n, b| (n << 8) | usize::from(*b));
        length = length.checked_sub(delta).context("length underflow")?;
        for byte in bytes.iter_mut().rev() {
            *byte = (length & 0xff) as u8;
            length >>= 8;
        }
        Ok(2 + count)
    }

    #[test]
    fn challenge_encodes_nonce_and_sha256() -> Result<()> {
        let nonce = [9_u8; 16];
        let message = DeviceAuthMessage::decode(challenge(&nonce)?.as_slice())?;
        let c = message.challenge.context("no challenge")?;
        assert_eq!(c.sender_nonce.as_deref(), Some(nonce.as_slice()));
        assert_eq!(c.hash_algorithm, Some(1));
        assert!(challenge(&nonce[..15]).is_err());
        Ok(())
    }
    #[test]
    fn valid_chain_nonce_tls_and_crl_are_accepted() -> Result<()> {
        Fixture::new(false)?.verify()
    }
    #[test]
    fn crl_signer_without_key_usage_is_accepted_but_device_leaf_is_not() -> Result<()> {
        let mut fixture = Fixture::with_crl_signer_usage(false, false)?;
        fixture.verify()?;
        let response = fixture.msg.response.as_mut().context("missing response")?;
        let mut bundle = CrlBundle::decode(response.crl.as_deref().context("missing CRL")?)?;
        let signer = bundle.crls[0]
            .signer
            .clone()
            .context("missing CRL signer")?;
        let now = i64::try_from(fixture.now.duration_since(UNIX_EPOCH)?.as_secs())?;
        assert!(
            certificate_chain(
                &signer,
                &[],
                &[&fixture.crl_root],
                now,
                ChainPolicy::Device { allow_grace: true }
            )
            .is_err()
        );
        bundle.crls[0]
            .signature
            .as_mut()
            .context("missing signature")?[0] ^= 1;
        response.crl = Some(bundle.encode_to_vec());
        assert!(fixture.verify().is_err());
        Ok(())
    }
    #[test]
    fn revoked_device_key_is_rejected() -> Result<()> {
        assert!(Fixture::new(true)?.verify().is_err());
        Ok(())
    }
    #[test]
    fn revoked_device_serial_is_rejected() -> Result<()> {
        let mut f = Fixture::new(false)?;
        let root = X509::from_der(&f.root)?;
        let hash = openssl::sha::sha256(&root.public_key()?.public_key_to_der()?);
        let response = f.msg.response.as_mut().context("missing response")?;
        let mut bundle = CrlBundle::decode(response.crl.as_deref().context("missing CRL")?)?;
        let crl = &mut bundle.crls[0];
        let mut tbs = TbsCrl::decode(crl.tbs.as_deref().context("missing CRL body")?)?;
        tbs.revoked_serials.push(SerialRange {
            issuer_key_hash: Some(hash.to_vec()),
            first: Some(2),
            last: Some(2),
        });
        let encoded = tbs.encode_to_vec();
        crl.signature = Some(sign(&f.crl_signer_key, &encoded)?);
        crl.tbs = Some(encoded);
        response.crl = Some(bundle.encode_to_vec());
        assert!(f.verify().is_err());
        Ok(())
    }
    #[test]
    fn nonce_tls_and_signature_are_bound_to_connection() -> Result<()> {
        let mut f = Fixture::new(false)?;
        f.nonce[0] ^= 1;
        assert!(f.verify().is_err());
        f.nonce[0] ^= 1;
        let (other, _) = cert("other TLS", false, None, 9)?;
        f.tls = other.to_der()?;
        assert!(f.verify().is_err());
        Ok(())
    }
    #[test]
    fn forged_missing_or_expired_crl_is_rejected() -> Result<()> {
        let mut f = Fixture::new(false)?;
        let response = f.msg.response.as_mut().context("missing response")?;
        let original = response.crl.take().context("missing CRL")?;
        assert!(f.verify().is_err());
        let mut crl = CrlBundle::decode(original.as_slice())?;
        crl.crls[0]
            .signature
            .as_mut()
            .context("missing signature")?[0] ^= 1;
        f.msg.response.as_mut().context("missing response")?.crl = Some(crl.encode_to_vec());
        assert!(f.verify().is_err());
        f.msg.response.as_mut().context("missing response")?.crl = Some(original);
        f.now += Duration::from_secs(120);
        assert!(
            f.verify()
                .err()
                .context("expired CRL must fail")?
                .to_string()
                .contains("CRL is not current")
        );
        f.now += Duration::from_secs(2 * 24 * 60 * 60);
        assert!(
            f.verify()
                .err()
                .context("expired TLS must fail")?
                .to_string()
                .contains("TLS certificate expired")
        );
        Ok(())
    }
    #[test]
    fn malformed_payload_missing_signature_and_bad_clock_are_rejected() -> Result<()> {
        let mut f = Fixture::new(false)?;
        assert!(
            verify_with_roots(&f.tls, &f.nonce, &[0xff], f.now, &[&f.root], &f.crl_root).is_err()
        );
        let signature = f
            .msg
            .response
            .as_mut()
            .context("missing response")?
            .signature
            .take();
        assert!(f.verify().is_err());
        f.msg
            .response
            .as_mut()
            .context("missing response")?
            .signature = signature;
        f.now = UNIX_EPOCH;
        assert!(f.verify().is_err());
        Ok(())
    }
    #[test]
    fn wrong_roots_and_downgrade_are_rejected() -> Result<()> {
        let mut f = Fixture::new(false)?;
        assert!(
            verify_with_roots(
                &f.tls,
                &f.nonce,
                &f.msg.encode_to_vec(),
                f.now,
                &[&f.crl_root],
                &f.crl_root
            )
            .is_err()
        );
        f.msg
            .response
            .as_mut()
            .context("missing response")?
            .hash_algorithm = Some(0);
        assert!(f.verify().is_err());
        Ok(())
    }
}
