//! JWT algorithm agility for operator OIDC and edge assertions.
//!
//! RS256 stays accepted so existing deployments keep working; ES256, ES384 and
//! EdDSA are accepted where an IdP offers them. The token header chooses the
//! validation algorithm from a fixed allowlist, and the JWKS key must match
//! that algorithm's family, so a token can never ride a key of the wrong
//! kind: no EC key under an RS256 header, no P-384 key under ES256, no P-256 key under ES384, no HMAC
//! secret at all. Errors are plain reasons; each caller wraps them in its own
//! denial context.

use jsonwebtoken::{
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, KeyOperations, PublicKeyUse},
    Algorithm, DecodingKey,
};

/// Verification-only algorithms accepted for operator and edge tokens.
pub const ALLOWED_ALGS: [Algorithm; 4] = [
    Algorithm::RS256,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Fail closed unless the header algorithm is in the allowlist.
pub fn check_header_alg(alg: Algorithm) -> Result<(), &'static str> {
    if ALLOWED_ALGS.contains(&alg) {
        Ok(())
    } else {
        Err("token algorithm is not RS256, ES256, ES384 or EdDSA")
    }
}

/// Turn a JWKS key into a decoding key for the header's algorithm, refusing
/// anything that is not a signature verification key of the matching family.
pub fn verification_key(key: &Jwk, alg: Algorithm) -> Result<DecodingKey, &'static str> {
    let (family_ok, expected) = match (alg, &key.algorithm) {
        (Algorithm::RS256, AlgorithmParameters::RSA(_)) => (true, KeyAlgorithm::RS256),
        (Algorithm::ES256, AlgorithmParameters::EllipticCurve(params)) => {
            (params.curve == EllipticCurve::P256, KeyAlgorithm::ES256)
        }
        (Algorithm::ES384, AlgorithmParameters::EllipticCurve(params)) => {
            (params.curve == EllipticCurve::P384, KeyAlgorithm::ES384)
        }
        (Algorithm::EdDSA, AlgorithmParameters::OctetKeyPair(params)) => {
            (params.curve == EllipticCurve::Ed25519, KeyAlgorithm::EdDSA)
        }
        _ => (false, KeyAlgorithm::RS256),
    };
    if !family_ok
        || key.common.key_algorithm.is_some_and(|a| a != expected)
        || key
            .common
            .public_key_use
            .as_ref()
            .is_some_and(|u| *u != PublicKeyUse::Signature)
        || key
            .common
            .key_operations
            .as_ref()
            .is_some_and(|ops| !ops.contains(&KeyOperations::Verify))
    {
        return Err("JWKS key is not a matching verification key");
    }
    DecodingKey::from_jwk(key).map_err(|_| "invalid JWKS key")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_is_rs256_es256_es384_eddsa_only() {
        for alg in [
            Algorithm::RS256,
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::EdDSA,
        ] {
            assert!(check_header_alg(alg).is_ok(), "{alg:?}");
        }
        for alg in [
            Algorithm::HS256,
            Algorithm::HS384,
            Algorithm::HS512,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
            Algorithm::RS384,
            Algorithm::RS512,
        ] {
            assert!(check_header_alg(alg).is_err(), "{alg:?}");
        }
    }
}
