//! Versioned signature schemes and hybrid verification.
//!
//! Receipt PQC hardening, rollout step 1 (docs/receipt-pqc-hardening.md): a
//! signed artifact can carry a classical schnorr signature and an ML-DSA-65
//! (FIPS 204) signature over the same canonical digest. Hybrid verification
//! requires both to verify, so breaking either scheme alone forges nothing.
//! Classical-only artifacts keep verifying for soft rollout; scopes that
//! require hybrids reject classical-only signatures, so they cannot be
//! downgraded.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HybridVerifyError {
    #[error("missing classical (schnorr_secp256k1) component")]
    MissingClassical,
    #[error("invalid classical signature encoding: {0}")]
    InvalidClassicalEncoding(String),
    #[error("classical signature verification failed")]
    InvalidClassical,
    #[error("missing ML-DSA-65 component")]
    MissingPqc,
    #[error("invalid ML-DSA-65 signature encoding: {0}")]
    InvalidPqcEncoding(String),
    #[error("ML-DSA-65 signature verification failed")]
    InvalidPqc,
    #[error("an ML-DSA-65 verifying key is required to check this artifact")]
    PqcKeyRequired,
}

/// Every signature scheme a signed artifact may carry. Versioned so new
/// schemes extend artifacts instead of replacing them: classical-only
/// receipts stay verifiable forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureScheme {
    SchnorrSecp256k1,
    #[serde(rename = "ml_dsa_65")]
    MlDsa65,
}

/// One signature over a canonical digest: the scheme and the hex-encoded
/// signature bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureComponent {
    pub scheme: SignatureScheme,
    pub signature: String,
}

/// A multi-scheme signature over one canonical digest. New receipts carry
/// both components; each component signs exactly the same 32 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub components: Vec<SignatureComponent>,
}

/// The digest every component signs: SHA-256 over the canonical JSON
/// signable view, the same digest the classical-only path signs today.
pub fn artifact_digest(canonical_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(canonical_bytes).into()
}

/// Generate an ML-DSA-65 keypair (operator key ceremony; CLI wraps this).
pub fn generate_ml_dsa_keypair() -> (
    ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
) {
    use ml_dsa::{Generate, Keypair};
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::generate();
    let vk = sk.verifying_key();
    (sk, vk)
}

impl HybridSignature {
    /// Classical-only signature: today's format, wrapped in the versioned
    /// container.
    pub fn classical(digest: &[u8; 32], keys: &nostr::Keys) -> Self {
        Self {
            components: vec![schnorr_component(digest, keys)],
        }
    }

    /// Classical + ML-DSA-65 over the same digest.
    pub fn hybrid(
        digest: &[u8; 32],
        keys: &nostr::Keys,
        pqc_key: &ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    ) -> Self {
        Self {
            components: vec![
                schnorr_component(digest, keys),
                ml_dsa_component(digest, pqc_key),
            ],
        }
    }

    /// Verify against the signer's classical pubkey and, when the artifact
    /// carries an ML-DSA-65 component or the scope requires hybrids, the
    /// bound ML-DSA-65 verifying key.
    ///
    /// Rules: the classical component must always verify. A present ML-DSA-65
    /// component is always verified, never skipped. `require_hybrid` refuses
    /// classical-only artifacts, so a hybrid-required scope cannot be
    /// downgraded to classical-only by stripping the second component.
    pub fn verify(
        &self,
        digest: &[u8; 32],
        schnorr_pubkey_hex: &str,
        pqc_key: Option<&ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>,
        require_hybrid: bool,
    ) -> Result<(), HybridVerifyError> {
        let classical = self
            .components
            .iter()
            .find(|c| c.scheme == SignatureScheme::SchnorrSecp256k1)
            .ok_or(HybridVerifyError::MissingClassical)?;
        verify_schnorr(digest, schnorr_pubkey_hex, &classical.signature)?;
        let pqc_component = self
            .components
            .iter()
            .find(|c| c.scheme == SignatureScheme::MlDsa65);
        match (require_hybrid, pqc_component, pqc_key) {
            (false, None, _) => Ok(()),
            (true, None, _) => Err(HybridVerifyError::MissingPqc),
            (_, Some(_), None) => Err(HybridVerifyError::PqcKeyRequired),
            (_, Some(component), Some(vk)) => verify_ml_dsa(digest, vk, &component.signature),
        }
    }
}

fn schnorr_component(digest: &[u8; 32], keys: &nostr::Keys) -> SignatureComponent {
    let message = nostr::secp256k1::Message::from_digest(*digest);
    SignatureComponent {
        scheme: SignatureScheme::SchnorrSecp256k1,
        signature: hex::encode(keys.sign_schnorr(&message).serialize()),
    }
}

fn verify_schnorr(
    digest: &[u8; 32],
    pubkey_hex: &str,
    signature_hex: &str,
) -> Result<(), HybridVerifyError> {
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| HybridVerifyError::InvalidClassicalEncoding(e.to_string()))?;
    let pubkey = nostr::PublicKey::from_hex(pubkey_hex)
        .map_err(|e| HybridVerifyError::InvalidClassicalEncoding(e.to_string()))?;
    let message = nostr::secp256k1::Message::from_digest(*digest);
    let sig = nostr::secp256k1::schnorr::Signature::from_slice(&sig_bytes)
        .map_err(|e| HybridVerifyError::InvalidClassicalEncoding(e.to_string()))?;
    let secp = nostr::secp256k1::Secp256k1::verification_only();
    let xonly = pubkey
        .xonly()
        .map_err(|e| HybridVerifyError::InvalidClassicalEncoding(e.to_string()))?;
    secp.verify_schnorr(&sig, &message, &xonly)
        .map_err(|_| HybridVerifyError::InvalidClassical)
}

fn ml_dsa_component(
    digest: &[u8; 32],
    key: &ml_dsa::SigningKey<ml_dsa::MlDsa65>,
) -> SignatureComponent {
    use ml_dsa::{SignatureEncoding, Signer};
    let sig = key.sign(digest);
    SignatureComponent {
        scheme: SignatureScheme::MlDsa65,
        signature: hex::encode(sig.to_bytes().as_slice()),
    }
}

fn verify_ml_dsa(
    digest: &[u8; 32],
    key: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
    signature_hex: &str,
) -> Result<(), HybridVerifyError> {
    use ml_dsa::Verifier;
    let bytes = hex::decode(signature_hex)
        .map_err(|e| HybridVerifyError::InvalidPqcEncoding(e.to_string()))?;
    let encoded = ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(&bytes[..])
        .map_err(|e| HybridVerifyError::InvalidPqcEncoding(format!("{e:?}")))?;
    let sig = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&encoded)
        .ok_or_else(|| HybridVerifyError::InvalidPqcEncoding("malformed signature".into()))?;
    key.verify(digest, &sig)
        .map_err(|_| HybridVerifyError::InvalidPqc)
}

/// Sign `digest` with ML-DSA-65; hex-encoded signature bytes.
pub fn pqc_sign_hex(digest: &[u8; 32], key: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) -> String {
    ml_dsa_component(digest, key).signature
}

/// Verify a hex-encoded ML-DSA-65 signature over `digest`.
pub fn pqc_verify_hex(
    digest: &[u8; 32],
    key: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
    signature_hex: &str,
) -> Result<(), HybridVerifyError> {
    verify_ml_dsa(digest, key, signature_hex)
}

/// Decode an ML-DSA-65 verifying key from hex.
pub fn ml_dsa_verifying_key_from_hex(
    hex_str: &str,
) -> Result<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>, HybridVerifyError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| HybridVerifyError::InvalidPqcEncoding(e.to_string()))?;
    let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(&bytes[..])
        .map_err(|e| HybridVerifyError::InvalidPqcEncoding(format!("{e:?}")))?;
    Ok(ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded))
}

/// Rebuild an ML-DSA-65 signing key from the 32-byte seed hex that
/// `membrane keygen pqc --scheme ml-dsa-65` writes.
pub fn ml_dsa_signing_key_from_seed_hex(
    hex_str: &str,
) -> Result<ml_dsa::SigningKey<ml_dsa::MlDsa65>, HybridVerifyError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| HybridVerifyError::InvalidPqcEncoding(e.to_string()))?;
    let seed = ml_dsa::Seed::try_from(&bytes[..])
        .map_err(|_| HybridVerifyError::InvalidPqcEncoding("seed must be 32 bytes".into()))?;
    Ok(ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed))
}

/// Hex seed of an ML-DSA-65 signing key, the form
/// [`ml_dsa_signing_key_from_seed_hex`] reloads and `keygen pqc` writes.
pub fn ml_dsa_seed_hex(key: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) -> String {
    use ml_dsa::KeyExport;
    hex::encode(key.to_bytes().as_slice())
}

/// Hex verifying key for an ML-DSA-65 signing key, the form verifiers pin.
pub fn ml_dsa_verifying_key_hex(key: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) -> String {
    use ml_dsa::{KeyExport, Keypair};
    hex::encode(key.verifying_key().to_bytes().as_slice())
}

/// Binds an operator's ML-DSA-65 key to its Schnorr identity. Both keys sign
/// the same domain-separated digest, so neither key alone can rebind: an
/// attacker holding only the Schnorr key cannot attach a PQC key of their own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorKeyBundle {
    pub version: String,
    pub schnorr_pubkey: String,
    pub ml_dsa_pubkey: String,
    pub schnorr_signature: String,
    pub ml_dsa_signature: String,
}

pub const OPERATOR_BUNDLE_VERSION: &str = "membrane-operator-key-bundle/v1";

fn bundle_digest(schnorr_pubkey: &str, ml_dsa_pubkey: &str) -> [u8; 32] {
    artifact_digest(
        format!("{OPERATOR_BUNDLE_VERSION}|{schnorr_pubkey}|{ml_dsa_pubkey}").as_bytes(),
    )
}

impl OperatorKeyBundle {
    pub fn create(keys: &nostr::Keys, pqc_key: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) -> Self {
        use ml_dsa::{KeyExport, Keypair};
        let schnorr_pubkey = keys.public_key().to_hex();
        let ml_dsa_pubkey = hex::encode(pqc_key.verifying_key().to_bytes().as_slice());
        let d = bundle_digest(&schnorr_pubkey, &ml_dsa_pubkey);
        Self {
            version: OPERATOR_BUNDLE_VERSION.into(),
            schnorr_signature: schnorr_component(&d, keys).signature,
            ml_dsa_signature: pqc_sign_hex(&d, pqc_key),
            schnorr_pubkey,
            ml_dsa_pubkey,
        }
    }

    /// Both signatures must verify under the keys the bundle names. Callers
    /// compare `schnorr_pubkey` to the operator key they already trust.
    pub fn verify(&self) -> Result<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>, HybridVerifyError> {
        if self.version != OPERATOR_BUNDLE_VERSION {
            return Err(HybridVerifyError::InvalidPqcEncoding(
                "unknown bundle version".into(),
            ));
        }
        let d = bundle_digest(&self.schnorr_pubkey, &self.ml_dsa_pubkey);
        verify_schnorr(&d, &self.schnorr_pubkey, &self.schnorr_signature)?;
        let vk = ml_dsa_verifying_key_from_hex(&self.ml_dsa_pubkey)?;
        verify_ml_dsa(&d, &vk, &self.ml_dsa_signature)?;
        Ok(vk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::Keys;

    fn digest(tag: u8) -> [u8; 32] {
        artifact_digest(format!("canonical-bytes-{tag}").as_bytes())
    }

    #[test]
    fn hybrid_sign_verify_and_downgrade_refusal() {
        let keys = Keys::generate();
        let (sk, vk) = generate_ml_dsa_keypair();
        let d = digest(1);
        let sig = HybridSignature::hybrid(&d, &keys, &sk);
        let pubkey = keys.public_key().to_hex();

        // Both components verify.
        sig.verify(&d, &pubkey, Some(&vk), true).unwrap();
        sig.verify(&d, &pubkey, Some(&vk), false).unwrap();

        // A tampered digest fails both schemes.
        assert!(sig.verify(&digest(2), &pubkey, Some(&vk), true).is_err());

        // Stripping the ML-DSA component is a downgrade: refused when the
        // scope requires hybrids, accepted by classical-only verifiers.
        let stripped = HybridSignature::classical(&d, &keys);
        assert_eq!(
            stripped.verify(&d, &pubkey, Some(&vk), true),
            Err(HybridVerifyError::MissingPqc)
        );
        stripped.verify(&d, &pubkey, None, false).unwrap();

        // The wrong ML-DSA key fails; a missing key is never a pass.
        let (_, other_vk) = generate_ml_dsa_keypair();
        assert_eq!(
            sig.verify(&d, &pubkey, Some(&other_vk), true),
            Err(HybridVerifyError::InvalidPqc)
        );
        assert_eq!(
            sig.verify(&d, &pubkey, None, false),
            Err(HybridVerifyError::PqcKeyRequired)
        );

        // The wrong classical key fails.
        let other = Keys::generate();
        assert!(sig
            .verify(&d, &other.public_key().to_hex(), Some(&vk), true)
            .is_err());
    }

    #[test]
    fn scheme_encoding_is_versioned_and_stable() {
        assert_eq!(
            serde_json::to_string(&SignatureScheme::SchnorrSecp256k1).unwrap(),
            "\"schnorr_secp256k1\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureScheme::MlDsa65).unwrap(),
            "\"ml_dsa_65\""
        );
        let json =
            serde_json::to_string(&HybridSignature::classical(&digest(1), &Keys::generate()))
                .unwrap();
        let back: HybridSignature = serde_json::from_str(&json).unwrap();
        assert_eq!(back.components.len(), 1);
    }

    #[test]
    fn operator_bundle_binds_both_keys() {
        let keys = Keys::generate();
        let (sk, vk) = generate_ml_dsa_keypair();
        let bundle = OperatorKeyBundle::create(&keys, &sk);
        let got = bundle.verify().unwrap();
        assert_eq!(got.encode(), vk.encode());

        // Attacker with only the Schnorr key swaps in their own PQC key.
        let (sk2, _) = generate_ml_dsa_keypair();
        let evil = OperatorKeyBundle::create(&keys, &sk2);
        let mut forged = bundle.clone();
        forged.ml_dsa_pubkey = evil.ml_dsa_pubkey.clone();
        assert!(forged.verify().is_err());
        // Mixed: evil PQC key signing, original Schnorr signature.
        forged.ml_dsa_signature = evil.ml_dsa_signature.clone();
        assert!(forged.verify().is_err());
        // Different Schnorr identity claimed.
        let mut other = bundle.clone();
        other.schnorr_pubkey = Keys::generate().public_key().to_hex();
        assert!(other.verify().is_err());
    }

    #[test]
    fn seed_and_pubkey_hex_round_trip() {
        use ml_dsa::KeyExport;
        let (sk, vk) = generate_ml_dsa_keypair();
        let sk2 = ml_dsa_signing_key_from_seed_hex(&hex::encode(sk.to_bytes().as_slice())).unwrap();
        let vk2 = ml_dsa_verifying_key_from_hex(&hex::encode(vk.to_bytes().as_slice())).unwrap();
        let d = digest(9);
        pqc_verify_hex(&d, &vk2, &pqc_sign_hex(&d, &sk2)).unwrap();
        assert!(ml_dsa_signing_key_from_seed_hex("zz").is_err());
        assert!(ml_dsa_verifying_key_from_hex("00").is_err());
    }
}
