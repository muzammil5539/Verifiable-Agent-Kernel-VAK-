//! Any bytes read as a receipt: refused or parsed, and checking the signature
//! of whatever parses never crashes.
#![no_main]

use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;
use vak::kernel::types::AuditReceipt;

fuzz_target!(|data: &[u8]| {
    if let Ok(receipt) = serde_json::from_slice::<AuditReceipt>(data) {
        let key = SigningKey::from_bytes(&[7; 32]).verifying_key();
        let _ = receipt.tree_head.verify(&key);
    }
});
