//! Bearer-token validation against the operator's pinned JWKS.
//!
//! Keys come from a file the operator installed, never from the network at
//! request time. The header's algorithm must survive the gate's family
//! checks, and the claims must match the configured issuer, resource,
//! subject and scope exactly. A token for anyone else, anything else, or any
//! other purpose is a 401.

use jsonwebtoken::{decode, decode_header, jwk::JwkSet, DecodingKey, Validation};
use membrane_gate::jwt_verify;
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("token header invalid")]
    Header,
    #[error("no matching key in pinned JWKS")]
    UnknownKey,
    #[error("token signature or lifetime invalid")]
    Signature,
    #[error("token issuer, audience, subject or scope mismatch")]
    Claims,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    #[serde(default)]
    scope: String,
}

pub struct TokenValidator {
    keys: Vec<(Option<String>, DecodingKey)>,
    issuer: String,
    resource: String,
    subject: String,
    scope: String,
}

impl TokenValidator {
    /// Load the pinned JWKS, keeping only real signature verification keys.
    pub fn from_jwks_file(
        path: impl AsRef<Path>,
        issuer: &str,
        resource: &str,
        subject: &str,
        scope: &str,
    ) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path.as_ref())?;
        let set: JwkSet = serde_json::from_str(&text)?;
        let mut keys = Vec::new();
        for key in &set.keys {
            for alg in jwt_verify::ALLOWED_ALGS {
                if let Ok(decoding) = jwt_verify::verification_key(key, alg) {
                    keys.push((key.common.key_id.clone(), decoding));
                    break;
                }
            }
        }
        if keys.is_empty() {
            anyhow::bail!("no usable verification keys in {}", path.as_ref().display());
        }
        Ok(Self {
            keys,
            issuer: issuer.into(),
            resource: resource.into(),
            subject: subject.into(),
            scope: scope.into(),
        })
    }

    /// Validate a bearer token and return the approved subject. Any mismatch
    /// is an `AuthError`; there is no anonymous or fallback path.
    pub fn validate(&self, token: &str) -> Result<String, AuthError> {
        let header = decode_header(token).map_err(|_| AuthError::Header)?;
        jwt_verify::check_header_alg(header.alg).map_err(|_| AuthError::Header)?;
        let key = self
            .keys
            .iter()
            .find(|(kid, _)| kid.is_some() && *kid == header.kid)
            .or_else(|| self.keys.iter().find(|(kid, _)| kid.is_none()))
            .ok_or(AuthError::UnknownKey)?;
        let mut validation = Validation::new(header.alg);
        // Match the gate's own JWT handling (edge_auth, oidc): no expiry
        // grace, and honor not-before.
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(std::slice::from_ref(&self.issuer));
        validation.set_audience(std::slice::from_ref(&self.resource));
        let data = decode::<Claims>(token, &key.1, &validation).map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::InvalidToken
            | jsonwebtoken::errors::ErrorKind::InvalidSignature
            | jsonwebtoken::errors::ErrorKind::ExpiredSignature => AuthError::Signature,
            _ => AuthError::Claims,
        })?;
        let claims = data.claims;
        if claims.sub != self.subject {
            return Err(AuthError::Claims);
        }
        let scopes: Vec<&str> = claims.scope.split_whitespace().collect();
        if !scopes.contains(&self.scope.as_str()) {
            return Err(AuthError::Claims);
        }
        Ok(claims.sub)
    }
}
