//! ERS-style scheduled re-anchoring of the evidence log (rollout step 2,
//! docs/receipt-pqc-hardening.md).
//!
//! Old receipts are never re-signed one by one. On a schedule (and on every
//! release) an anchor job computes the current ordered-log root, signs a
//! fresh tree head with the operator's SLH-DSA (FIPS 205) anchor key, and
//! appends it to an anchor chain. Each anchor covers (tree_size, root,
//! timestamp, previous anchor hash), so verification of an old receipt
//! checks its classical inclusion proof up to a historical root, then walks
//! the anchor chain forward to a root whose signature is still unbroken.
//!
//! Anchors use SLH-DSA-SHAKE-128s: hash-based, no lattice assumption, so a
//! lattice-family break cannot touch the archive's last line of defense.
//! SLH-DSA is slow with large signatures (~7.9 KB at 128s), which is why it
//! signs roots on a schedule, never per-receipt traffic.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// SLH-DSA parameter set for archive anchors: SHAKE-128s (FIPS 205).
pub type AnchorSlhDsa = slh_dsa::Shake128s;

/// Hex-encoded all-zeros previous-anchor hash marking the genesis anchor.
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AnchorError {
    #[error("invalid SLH-DSA key encoding: {0}")]
    InvalidKeyEncoding(String),
    #[error("invalid SLH-DSA signature encoding: {0}")]
    InvalidSignatureEncoding(String),
    #[error("anchor signature verification failed at position {0}")]
    InvalidSignature(usize),
    #[error(
        "broken chain at position {1}: prev_anchor_hash {0} does not match the previous anchor"
    )]
    BrokenChain(String, usize),
    #[error("tree size regresses at position {0}: anchors must cover a log that only grows")]
    SizeRegression(usize),
    #[error("anchor key mismatch at position {0}: every anchor must come from the pinned key")]
    KeyMismatch(usize),
    #[error("anchor chain is empty")]
    EmptyChain,
    #[error("anchor chain file is corrupt: {0}")]
    CorruptChain(String),
}

/// One anchor in the chain: a PQC-signed statement that the ordered receipt
/// log had `root` at `tree_size` entries, chained to the previous anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// Entries in the ordered receipt log covered by this anchor.
    pub tree_size: u64,
    /// Hex-encoded log root (membrane-log/v1) at tree_size.
    pub root: String,
    /// Unix seconds when the anchor was signed.
    pub timestamp: u64,
    /// Hex-encoded SHA-256 of the previous anchor's signable view, or
    /// GENESIS_PREV for the first anchor.
    pub prev_anchor_hash: String,
    /// Hex-encoded SLH-DSA verifying key of the signer (chain is
    /// self-describing; callers pin the expected key separately).
    pub slh_dsa_pubkey: String,
    /// Hex-encoded SLH-DSA-SHAKE-128s signature over the signable view.
    pub signature: String,
}

/// Generate an SLH-DSA-SHAKE-128s keypair (operator anchor-key ceremony;
/// the CLI wraps this and stores the secret as a mode-0600 file).
pub fn generate_slh_dsa_keypair() -> (
    slh_dsa::SigningKey<AnchorSlhDsa>,
    slh_dsa::VerifyingKey<AnchorSlhDsa>,
) {
    use slh_dsa::signature::Keypair;
    // SysRng is a fallible TryRng; slh-dsa wants an infallible CryptoRng.
    let mut rng = rand_core::UnwrapErr(rand::rngs::SysRng);
    let sk = slh_dsa::SigningKey::<AnchorSlhDsa>::new(&mut rng);
    let vk = sk.verifying_key();
    (sk, vk)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("not even-length hex ({} chars)", s.len()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

impl Anchor {
    /// The canonical signable view: every field except the signature, one
    /// pipe-delimited string hashed with SHA-256. Deliberately not JSON: an
    /// anchor must verify identically no matter how a middlebox reserializes
    /// it.
    pub fn signable_bytes(&self) -> Vec<u8> {
        format!(
            "membrane-anchor/v1\n{}\n{}\n{}\n{}\n{}\n",
            self.tree_size, self.root, self.timestamp, self.prev_anchor_hash, self.slh_dsa_pubkey
        )
        .into_bytes()
    }

    /// SHA-256 over the signable view; the next anchor's prev_anchor_hash.
    pub fn hash(&self) -> String {
        hex_encode(&Sha256::digest(self.signable_bytes()))
    }

    /// Sign a new anchor over (tree_size, root, timestamp), chained to
    /// `prev` (None for the genesis anchor).
    pub fn sign(
        tree_size: u64,
        root: [u8; 32],
        timestamp: u64,
        prev: Option<&Anchor>,
        sk: &slh_dsa::SigningKey<AnchorSlhDsa>,
    ) -> Self {
        use slh_dsa::signature::{Keypair, Signer};
        let vk = sk.verifying_key();
        let prev_anchor_hash = prev
            .map(|p| p.hash())
            .unwrap_or_else(|| GENESIS_PREV.to_string());
        let mut anchor = Self {
            tree_size,
            root: hex_encode(&root),
            timestamp,
            prev_anchor_hash,
            slh_dsa_pubkey: hex_encode(vk.to_bytes().as_slice()),
            signature: String::new(),
        };
        let sig: slh_dsa::Signature<AnchorSlhDsa> = sk.sign(&anchor.signable_bytes());
        anchor.signature = hex_encode(sig.to_bytes().as_slice());
        anchor
    }

    /// Verify this anchor's signature against its embedded public key.
    pub fn verify(&self) -> Result<(), AnchorError> {
        self.verify_at(0)
    }

    fn verify_at(&self, pos: usize) -> Result<(), AnchorError> {
        use slh_dsa::signature::Verifier;
        let pk_bytes = hex_decode(&self.slh_dsa_pubkey).map_err(AnchorError::InvalidKeyEncoding)?;
        let vk = slh_dsa::VerifyingKey::<AnchorSlhDsa>::try_from(pk_bytes.as_slice())
            .map_err(|e| AnchorError::InvalidKeyEncoding(e.to_string()))?;
        let sig_bytes =
            hex_decode(&self.signature).map_err(AnchorError::InvalidSignatureEncoding)?;
        let sig = slh_dsa::Signature::<AnchorSlhDsa>::try_from(sig_bytes.as_slice())
            .map_err(|e| AnchorError::InvalidSignatureEncoding(e.to_string()))?;
        vk.verify(&self.signable_bytes(), &sig)
            .map_err(|_| AnchorError::InvalidSignature(pos))
    }
}

/// Verify a whole anchor chain, oldest first. Every signature must verify,
/// every link must hash-chain to its predecessor, tree sizes must be
/// non-decreasing, and when `pinned_pubkey_hex` is given every anchor must
/// come from that key. Returns the number of anchors verified.
pub fn verify_chain(
    anchors: &[Anchor],
    pinned_pubkey_hex: Option<&str>,
) -> Result<usize, AnchorError> {
    if anchors.is_empty() {
        return Err(AnchorError::EmptyChain);
    }
    let mut prev_hash = GENESIS_PREV.to_string();
    let mut prev_size = 0u64;
    for (i, anchor) in anchors.iter().enumerate() {
        if anchor.prev_anchor_hash != prev_hash {
            return Err(AnchorError::BrokenChain(anchor.prev_anchor_hash.clone(), i));
        }
        if anchor.tree_size < prev_size {
            return Err(AnchorError::SizeRegression(i));
        }
        if let Some(pin) = pinned_pubkey_hex {
            if anchor.slh_dsa_pubkey != pin {
                return Err(AnchorError::KeyMismatch(i));
            }
        }
        anchor.verify_at(i)?;
        prev_hash = anchor.hash();
        prev_size = anchor.tree_size;
    }
    Ok(anchors.len())
}

/// Parse a chain file (one anchor JSON per line, oldest first).
pub fn parse_chain(contents: &str) -> Result<Vec<Anchor>, AnchorError> {
    let mut anchors = Vec::new();
    for (i, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let anchor: Anchor = serde_json::from_str(line)
            .map_err(|e| AnchorError::CorruptChain(format!("line {}: {e}", i + 1)))?;
        anchors.push(anchor);
    }
    Ok(anchors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn sign_and_verify_single_anchor() {
        let (sk, _vk) = generate_slh_dsa_keypair();
        let anchor = Anchor::sign(10, root(1), 1_700_000_000, None, &sk);
        assert_eq!(anchor.prev_anchor_hash, GENESIS_PREV);
        anchor.verify().expect("fresh anchor verifies");
    }

    #[test]
    fn chain_appends_and_verifies() {
        let (sk, _vk) = generate_slh_dsa_keypair();
        let a1 = Anchor::sign(10, root(1), 1_700_000_000, None, &sk);
        let a2 = Anchor::sign(25, root(2), 1_700_000_100, Some(&a1), &sk);
        let a3 = Anchor::sign(25, root(2), 1_700_000_200, Some(&a2), &sk);
        let n = verify_chain(&[a1, a2, a3], None).expect("chain verifies");
        assert_eq!(n, 3);
    }

    #[test]
    fn tampered_root_fails_verification() {
        let (sk, _vk) = generate_slh_dsa_keypair();
        let mut anchor = Anchor::sign(10, root(1), 1_700_000_000, None, &sk);
        anchor.root = hex_encode(&root(9));
        assert_eq!(anchor.verify(), Err(AnchorError::InvalidSignature(0)));
    }

    #[test]
    fn broken_link_is_rejected() {
        let (sk, _vk) = generate_slh_dsa_keypair();
        let a1 = Anchor::sign(10, root(1), 1_700_000_000, None, &sk);
        let mut a2 = Anchor::sign(25, root(2), 1_700_000_100, Some(&a1), &sk);
        a2.prev_anchor_hash = GENESIS_PREV.to_string();
        let err = verify_chain(&[a1, a2], None).unwrap_err();
        assert!(matches!(err, AnchorError::BrokenChain(_, 1)));
    }

    #[test]
    fn size_regression_is_rejected() {
        let (sk, _vk) = generate_slh_dsa_keypair();
        let a1 = Anchor::sign(25, root(1), 1_700_000_000, None, &sk);
        let a2 = Anchor::sign(10, root(2), 1_700_000_100, Some(&a1), &sk);
        assert_eq!(
            verify_chain(&[a1, a2], None),
            Err(AnchorError::SizeRegression(1))
        );
    }

    #[test]
    fn wrong_key_is_rejected_by_pin() {
        let (sk1, _vk1) = generate_slh_dsa_keypair();
        let (_sk2, vk2) = generate_slh_dsa_keypair();
        let a1 = Anchor::sign(10, root(1), 1_700_000_000, None, &sk1);
        let pin = hex_encode(vk2.to_bytes().as_slice());
        assert_eq!(
            verify_chain(&[a1], Some(&pin)),
            Err(AnchorError::KeyMismatch(0))
        );
    }

    #[test]
    fn mixed_key_chain_fails_signature_check() {
        let (sk1, _vk1) = generate_slh_dsa_keypair();
        let (sk2, _vk2) = generate_slh_dsa_keypair();
        let a1 = Anchor::sign(10, root(1), 1_700_000_000, None, &sk1);
        // Chained to a1 but signed by a different key: the link holds, the
        // pin check is what protects the operator's chain.
        let a2 = Anchor::sign(25, root(2), 1_700_000_100, Some(&a1), &sk2);
        let pin = a1.slh_dsa_pubkey.clone();
        assert_eq!(
            verify_chain(&[a1, a2], Some(&pin)),
            Err(AnchorError::KeyMismatch(1))
        );
    }

    #[test]
    fn chain_roundtrips_through_jsonl() {
        let (sk, _vk) = generate_slh_dsa_keypair();
        let a1 = Anchor::sign(10, root(1), 1_700_000_000, None, &sk);
        let a2 = Anchor::sign(25, root(2), 1_700_000_100, Some(&a1), &sk);
        let text = format!(
            "{}\n{}\n",
            serde_json::to_string(&a1).unwrap(),
            serde_json::to_string(&a2).unwrap()
        );
        let parsed = parse_chain(&text).expect("parses");
        assert_eq!(parsed, vec![a1, a2]);
    }

    #[test]
    fn empty_chain_is_rejected() {
        assert_eq!(verify_chain(&[], None), Err(AnchorError::EmptyChain));
    }

    #[test]
    fn corrupt_chain_file_is_reported_with_line() {
        // Line 1 is structurally valid JSON for an anchor (parse_chain does
        // not check signatures), line 2 is the corrupt one.
        let valid = "{\"tree_size\":1,\"root\":\"00\",\"timestamp\":1,\"prev_anchor_hash\":\"00\",\"slh_dsa_pubkey\":\"00\",\"signature\":\"00\"}";
        let err = parse_chain(&format!("{valid}\nnot json\n")).unwrap_err();
        match err {
            AnchorError::CorruptChain(msg) => assert!(msg.contains("line 2")),
            other => panic!("expected CorruptChain, got {other:?}"),
        }
    }
}
