use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Once};

use anyhow::{Context, Result, anyhow};
use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey, signature::Signer};
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, PublicKeyData, SanType, SigningKey,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, ServerConfig, SignatureScheme};

use crate::auth::{constant_time_eq, normalize_sha256, sha256_hex};

static INIT_CRYPTO: Once = Once::new();

/// Install the pure-Rust `rustls-rustcrypto` CryptoProvider globally (idempotent).
pub fn install_crypto_provider() {
    INIT_CRYPTO.call_once(|| {
        let _ = rustls_rustcrypto::provider().install_default();
    });
}

/// Returns our pure-Rust `CryptoProvider` instance.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    install_crypto_provider();
    Arc::new(rustls_rustcrypto::provider())
}

/// Pure-Rust ECDSA P-256 signing key adapter for `rcgen` (avoids `ring` / `aws-lc-rs`).
struct PureP256Key {
    signing: P256SigningKey,
    raw_pubkey_bytes: Vec<u8>,
}

impl PureP256Key {
    fn generate() -> Result<(Self, String)> {
        let signing = P256SigningKey::random(&mut rand::rngs::OsRng);
        let pkcs8_pem = signing
            .to_pkcs8_pem(LineEnding::LF)
            .context("failed to encode P-256 key to PKCS#8 PEM")?
            .to_string();
        // rcgen's `PublicKeyData::der_bytes()` expects the raw uncompressed SEC1 point
        // (0x04 || X || Y), which rcgen wraps into SubjectPublicKeyInfo using `algorithm()`.
        let raw_pubkey_bytes = signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        Ok((Self { signing, raw_pubkey_bytes }, pkcs8_pem))
    }
}

impl PublicKeyData for PureP256Key {
    fn der_bytes(&self) -> &[u8] {
        &self.raw_pubkey_bytes
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for PureP256Key {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        let sig: DerSignature = self.signing.sign(msg);
        Ok(sig.as_bytes().to_vec())
    }
}

/// Generated TLS certificate bundle.
#[derive(Debug, Clone)]
pub struct GeneratedTlsCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub sha256_fingerprint: String,
}

/// Generate a self-signed ECDSA P-256 TLS certificate with the given SANs (DNS names and IP addresses).
pub fn generate_self_signed_cert(sans: &[String]) -> Result<GeneratedTlsCert> {
    let mut params = CertificateParams::default();
    let mut serial_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut serial_bytes);
    serial_bytes[0] &= 0x7F; // positive ASN.1 integer
    if serial_bytes.iter().all(|&b| b == 0) {
        serial_bytes[15] = 1;
    }
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial_bytes));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Homestead Server");
    dn.push(DnType::OrganizationName, "Homestead Home Fleet");
    params.distinguished_name = dn;

    // Valid for 10 years (home LAN pinned self-signed cert)
    let now = rcgen::date_time_ymd(2025, 1, 1);
    let end = rcgen::date_time_ymd(2036, 12, 31);
    params.not_before = now;
    params.not_after = end;

    let mut san_entries = Vec::new();
    for entry in sans {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            san_entries.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = trimmed.try_into() {
            san_entries.push(SanType::DnsName(dns));
        }
    }
    if san_entries.is_empty() {
        san_entries.push(SanType::DnsName("localhost".try_into().unwrap()));
        san_entries.push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    }
    params.subject_alt_names = san_entries;

    let (key, key_pem) = PureP256Key::generate()?;
    let cert = params
        .self_signed(&key)
        .context("failed to generate self-signed TLS certificate")?;

    let sha256_fingerprint = sha256_hex(cert.der().as_ref());
    let cert_pem = cert.pem();

    Ok(GeneratedTlsCert {
        cert_pem,
        key_pem,
        sha256_fingerprint,
    })
}

/// Load or generate a self-signed TLS certificate in `cert_path` and `key_path`.
pub fn load_or_generate_tls_cert(
    cert_path: &Path,
    key_path: &Path,
    sans: &[String],
) -> Result<GeneratedTlsCert> {
    if cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read_to_string(cert_path)
            .with_context(|| format!("failed to read TLS cert {}", cert_path.display()))?;
        let key_pem = fs::read_to_string(key_path)
            .with_context(|| format!("failed to read TLS key {}", key_path.display()))?;
        let fingerprint = cert_pem_sha256(&cert_pem)?;
        return Ok(GeneratedTlsCert {
            cert_pem,
            key_pem,
            sha256_fingerprint: fingerprint,
        });
    }

    let generated = generate_self_signed_cert(sans)?;
    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(cert_path, &generated.cert_pem)?;
    fs::write(key_path, &generated.key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
    }
    Ok(generated)
}

/// Compute the SHA-256 fingerprint of the first certificate in a PEM bundle.
pub fn cert_pem_sha256(cert_pem: &str) -> Result<String> {
    let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())
        .map_err(|e| anyhow!("failed to parse PEM certificate: {e}"))?;
    Ok(sha256_hex(cert.as_ref()))
}

/// Build a `rustls::ServerConfig` from PEM cert & private key using our pure-Rust provider.
pub fn build_server_tls_config(cert_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    let provider = crypto_provider();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("failed to parse server cert PEM: {e}"))?;
    if certs.is_empty() {
        anyhow::bail!("server cert PEM contains no certificates");
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| anyhow!("failed to parse server key PEM: {e}"))?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to build rustls ServerConfig")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Custom `ServerCertVerifier` that pins the exact SHA-256 fingerprint of the server's leaf certificate
/// while still validating TLS handshake signatures using the crypto provider.
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let actual = sha256_hex(end_entity.as_ref());
        if constant_time_eq(actual.as_bytes(), self.expected_sha256.as_bytes()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "TLS certificate fingerprint mismatch: expected {}, got {}",
                self.expected_sha256, actual
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a `rustls::ClientConfig`:
/// - If `pinned_sha256` is `Some(...)`, pins that exact leaf cert SHA-256 fingerprint (zero Windows cert store friction, full MITM protection).
/// - If `pinned_sha256` is `None`, validates against standard WebPKI roots (e.g. Nginx Proxy Manager + Let's Encrypt).
pub fn build_client_tls_config(pinned_sha256: Option<&str>) -> Result<ClientConfig> {
    let provider = crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("failed to configure client TLS protocol versions")?;

    let cfg = if let Some(pin) = pinned_sha256 {
        let normalized = normalize_sha256(pin)?;
        let verifier = Arc::new(PinnedCertVerifier {
            expected_sha256: normalized,
            provider,
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_load_tls_configs() {
        let cert = generate_self_signed_cert(&[
            "localhost".into(),
            "127.0.0.1".into(),
            "192.168.1.114".into(),
            "tower.example.ts.net".into(),
        ])
        .unwrap();

        assert_eq!(cert.sha256_fingerprint.len(), 64);
        assert_eq!(
            cert_pem_sha256(&cert.cert_pem).unwrap(),
            cert.sha256_fingerprint
        );

        let _server_cfg = build_server_tls_config(&cert.cert_pem, &cert.key_pem).unwrap();
        let _client_pinned = build_client_tls_config(Some(&cert.sha256_fingerprint)).unwrap();
        let _client_webpki = build_client_tls_config(None).unwrap();
    }
}
