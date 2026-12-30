#![no_main]
#![forbid(unsafe_code)]
// A violated parser contract must stop libFuzzer and retain the reproducer.
#![allow(clippy::expect_used)]
use latchward_core::{Request, canonical};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let frame = latchward_mcp::valid_frame(bytes);
    if frame {
        assert!(bytes.len() <= 8192);
        let value: serde_json::Value = serde_json::from_slice(bytes).expect("accepted non-JSON");
        let normalized = serde_json::to_vec(&value).expect("JSON encoding");
        if normalized.len() <= 8192 {
            assert!(latchward_mcp::valid_frame(&normalized));
        }
    }
    // An agent can submit only a Request. The trusted Intent has no decoder.
    if let Ok(request) = serde_json::from_slice::<Request>(bytes) {
        assert!(!frame);
        let wire = canonical(&request).expect("canonical request");
        let round: Request = serde_json::from_slice(&wire).expect("canonical decoding");
        assert_eq!(wire, canonical(&round).expect("canonical round trip"));
    }
});
