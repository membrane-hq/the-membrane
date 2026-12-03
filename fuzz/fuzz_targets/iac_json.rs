#![no_main]

use libfuzzer_sys::fuzz_target;
use membrane_core::IntentAuthorizationCredential;

// IACs arrive as JSON from callers. Canonicalization, hashing and the
// scope-check accessors must never panic on attacker-shaped input.
fuzz_target!(|data: &[u8]| {
    if let Ok(iac) = serde_json::from_slice::<IntentAuthorizationCredential>(data) {
        let _ = iac.signable_view();
        let _ = iac.hash_hex();
        let _ = iac.is_valid_at(0);
        let _ = iac.is_valid_at(i64::MAX);
        let _ = iac.permits_channel("");
        let _ = iac.model_allowed("");
        let _ = iac.tool_allowed("");
    }
});
