#![no_main]

use libfuzzer_sys::fuzz_target;
use membrane_gate::policy::validate_registry_text;

// Registry YAML is operator-supplied config; malformed input must produce a
// validation report or an error, never a panic.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_registry_text(text);
    }
});
