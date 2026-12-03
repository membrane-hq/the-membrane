#![no_main]

use libfuzzer_sys::fuzz_target;
use membrane_gate::github::{is_github_tool, ToolInvokeRequest};

// Attacker-controlled request bodies reach this parser at the gate's tool
// boundary. Parsing and the canonical re-serialization used for signing must
// never panic.
fuzz_target!(|data: &[u8]| {
    if let Ok(req) = serde_json::from_slice::<ToolInvokeRequest>(data) {
        let _ = is_github_tool(&req.tool);
        let _ = serde_json::to_string(&req);
    }
});
