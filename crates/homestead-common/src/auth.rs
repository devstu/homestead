use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{
    Signature, Signer, SigningKey, Verifier, VerifyingKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, spki::der::pem::LineEnding},
};
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Domain separator prefixed to all authentication challenge payloads so signatures
/// cannot be replayed across contexts.
const AUTH_DOMAIN_PREFIX: &[u8] = b"homestead-auth-v1:";

/// Generate a fresh Ed25519 keypair.
pub fn generate_ed25519_keypair() -> (SigningKey, VerifyingKey) {
    let mut csprng = rand::rngs::OsRng;
    let signing = SigningKey::generate(&mut csprng);
    let verifying = signing.verifying_key();
    (signing, verifying)
}

/// Serialize an Ed25519 private signing key to PKCS#8 PEM.
pub fn signing_key_to_pem(key: &SigningKey) -> Result<String> {
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .context("failed to encode Ed25519 signing key as PKCS#8 PEM")?;
    Ok(pem.to_string())
}

/// Deserialize an Ed25519 private signing key from PKCS#8 PEM.
pub fn signing_key_from_pem(pem: &str) -> Result<SigningKey> {
    SigningKey::from_pkcs8_pem(pem).context("failed to parse Ed25519 signing key PKCS#8 PEM")
}

/// Encode an Ed25519 public key (32 bytes) as standard base64.
pub fn verifying_key_to_b64(key: &VerifyingKey) -> String {
    B64.encode(key.as_bytes())
}

/// Decode an Ed25519 public key from standard base64.
pub fn verifying_key_from_b64(encoded: &str) -> Result<VerifyingKey> {
    let bytes = B64
        .decode(encoded.trim())
        .context("invalid base64 public key")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be exactly 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).context("invalid Ed25519 public key bytes")
}

/// A short code for a public key, like `K7QF-2MXB`. A new PC and the dashboard both show it, so that the
/// owner can tell a PC they just set up from another device that uses its name.
pub fn approval_code(public_key_b64: &str) -> Result<String> {
    // No I, L, O or U, which are easy to misread.
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let key = verifying_key_from_b64(public_key_b64)?;
    let mut hasher = Sha256::new();
    hasher.update(b"homestead-approval-v1:");
    hasher.update(key.as_bytes());
    let code: String = hasher.finalize()[..8]
        .iter()
        .map(|b| ALPHABET[(b % 32) as usize] as char)
        .collect();
    Ok(format!("{}-{}", &code[..4], &code[4..]))
}

/// Generate a random 32-byte nonce encoded as standard base64.
pub fn generate_nonce_b64() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    B64.encode(buf)
}

/// Generate a high-entropy enrollment or admin bearer token (URL-safe hex).
pub fn generate_secret_token(prefix: &str) -> String {
    let mut buf = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    format!("{prefix}_{}", hex::encode(buf))
}

fn challenge_payload(machine_id: &str, nonce: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(AUTH_DOMAIN_PREFIX.len() + machine_id.len() + 1 + nonce.len());
    payload.extend_from_slice(AUTH_DOMAIN_PREFIX);
    payload.extend_from_slice(machine_id.as_bytes());
    payload.push(b':');
    payload.extend_from_slice(nonce.as_bytes());
    payload
}

/// Sign an authentication challenge for `machine_id` and `nonce`, returning base64 signature.
pub fn sign_challenge(signing_key: &SigningKey, machine_id: &str, nonce: &str) -> String {
    let payload = challenge_payload(machine_id, nonce);
    let sig: Signature = signing_key.sign(&payload);
    B64.encode(sig.to_bytes())
}

/// Verify an authentication challenge signature against a base64 Ed25519 public key.
pub fn verify_challenge(
    public_key_b64: &str,
    machine_id: &str,
    nonce: &str,
    signature_b64: &str,
) -> Result<()> {
    let vk = verifying_key_from_b64(public_key_b64)?;
    let sig_bytes = B64
        .decode(signature_b64.trim())
        .context("invalid base64 signature")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = challenge_payload(machine_id, nonce);
    vk.verify(&payload, &sig)
        .map_err(|_| anyhow::anyhow!("Ed25519 signature verification failed"))
}

/// Compute lowercase hex SHA-256 digest of bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Normalize a SHA-256 fingerprint string (strips colons/spaces and lowercases).
pub fn normalize_sha256(input: &str) -> Result<String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!(
            "expected 64-char hex SHA-256 fingerprint, got {} chars",
            cleaned.len()
        );
    }
    Ok(cleaned)
}

/// Derive a deterministic UUIDv5 `machine_id` from a Windows `MachineGuid` (or host seed).
pub fn derive_machine_id(seed: &str) -> String {
    // Fixed namespace UUID for Homestead machine IDs
    let ns = uuid::Uuid::parse_str("7b71a4a2-58b1-4a7d-9544-87236f85c4f1").unwrap();
    uuid::Uuid::new_v5(&ns, seed.trim().to_ascii_lowercase().as_bytes()).to_string()
}

/// Constant-time byte slice equality check for token/hash comparisons.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_roundtrip_and_challenge_auth() {
        let (sk, vk) = generate_ed25519_keypair();
        let pem = signing_key_to_pem(&sk).unwrap();
        let sk2 = signing_key_from_pem(&pem).unwrap();
        let pk_b64 = verifying_key_to_b64(&vk);

        let nonce = generate_nonce_b64();
        let machine_id = derive_machine_id("1234-ABCD-5678");
        let sig = sign_challenge(&sk2, &machine_id, &nonce);

        assert!(verify_challenge(&pk_b64, &machine_id, &nonce, &sig).is_ok());
        assert!(verify_challenge(&pk_b64, "other-machine", &nonce, &sig).is_err());
        assert!(verify_challenge(&pk_b64, &machine_id, "wrong-nonce", &sig).is_err());
    }

    #[test]
    fn approval_codes_are_stable_and_differ_between_keys() {
        // Agents and servers of different versions must agree on the code.
        let key = B64.encode(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes());
        assert_eq!(approval_code(&key).unwrap(), "K15B-TQ3V");
        let other = verifying_key_to_b64(&generate_ed25519_keypair().1);
        assert_ne!(approval_code(&other).unwrap(), approval_code(&key).unwrap());
        assert!(approval_code("not a key").is_err());
    }

    #[test]
    fn sha256_normalization() {
        let h = sha256_hex(b"hello");
        let with_colons = h
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap().to_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(normalize_sha256(&with_colons).unwrap(), h);
        assert!(normalize_sha256("short").is_err());
    }
}
