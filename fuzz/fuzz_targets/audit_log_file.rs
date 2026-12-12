//! Any bytes as a JSONL audit log file: opening it refuses or loads it, never
//! crashes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vak::kernel::{AuditLog, FileAuditLog};

fuzz_target!(|data: &[u8]| {
    let dir = tempfile::tempdir().expect("a temp dir");
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, data).expect("write the log file");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        if let Ok(log) = FileAuditLog::open(&path).await {
            let _ = log.entries().await;
        }
    });
});
