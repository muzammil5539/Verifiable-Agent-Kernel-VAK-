//! Randomized tests for the inputs VAK takes from people it doesn't trust.
//!
//! A verifier receives proofs, receipts and audit log files from whoever runs
//! the kernel. None of them may crash the verifier, and no change to a real
//! one may be accepted as something else. Each property runs on generated
//! input (proptest), so the suite runs on stable Rust in the normal CI job.
//!
//! ```sh
//! cargo test --test untrusted_input
//! PROPTEST_CASES=10000 cargo test --release --test untrusted_input
//! ```

use std::sync::OnceLock;

use ed25519_dalek::SigningKey;
use proptest::prelude::*;

use vak::audit::transparency::{
    verify_consistency, verify_inclusion, ConsistencyProof, Digest, InclusionProof, MerkleLog,
};
use vak::kernel::config::{AuditLogFormat, KernelConfig};
use vak::kernel::types::{AgentId, AuditReceipt, SessionId, ToolRequest};
use vak::kernel::{AuditLog, FileAuditLog, Kernel};

/// A log holding `leaves` in order.
fn log_of(leaves: &[Vec<u8>]) -> MerkleLog {
    let mut log = MerkleLog::new();
    for leaf in leaves {
        log.append(leaf);
    }
    log
}

fn leaves() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 0..16), 1..80)
}

fn digest() -> impl Strategy<Value = Digest> {
    any::<[u8; 32]>().prop_map(Digest)
}

/// Changes one bit of one digest in a proof path.
fn flip(path: &mut [Digest], which: usize, bit: u8) {
    let i = which % path.len();
    path[i].0[usize::from(bit / 8) % 32] ^= 1 << (bit % 8);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Proofs the log makes verify; any change to them, or to the leaf, the
    /// index or the size, is refused.
    #[test]
    fn inclusion_proofs_verify_and_resist_changes(
        leaves in leaves(),
        pick in any::<prop::sample::Index>(),
        size_pick in any::<prop::sample::Index>(),
        which in any::<usize>(),
        bit in any::<u8>(),
    ) {
        let log = log_of(&leaves);
        let tree_size = 1 + size_pick.index(leaves.len()) as u64;
        let index = pick.index(tree_size as usize) as u64;
        let root = log.root_at(tree_size).unwrap();
        let leaf = vak::audit::transparency::leaf_hash(&leaves[index as usize]);
        let proof = log.inclusion_proof(index, tree_size).unwrap();

        prop_assert!(verify_inclusion(&leaf, &proof, &root).is_ok());

        if !proof.path.is_empty() {
            let mut bent = proof.clone();
            flip(&mut bent.path, which, bit);
            prop_assert!(verify_inclusion(&leaf, &bent, &root).is_err());
        }

        let mut other_leaf = leaf;
        other_leaf.0[usize::from(bit / 8) % 32] ^= 1 << (bit % 8);
        prop_assert!(verify_inclusion(&other_leaf, &proof, &root).is_err());

        // The same proof for the leaf beside it fails, unless that leaf is
        // the same bytes. (The tree size isn't part of what an inclusion proof
        // proves; the signed tree head binds it.)
        let neighbour = index ^ 1;
        let moved = InclusionProof { leaf_index: neighbour, tree_size, path: proof.path.clone() };
        let twin = neighbour < tree_size && leaves[neighbour as usize] == leaves[index as usize];
        if !twin {
            prop_assert!(verify_inclusion(&leaf, &moved, &root).is_err());
        }
    }

    /// The same for consistency proofs between two sizes of one log.
    #[test]
    fn consistency_proofs_verify_and_resist_changes(
        leaves in leaves(),
        old_pick in any::<prop::sample::Index>(),
        new_pick in any::<prop::sample::Index>(),
        which in any::<usize>(),
        bit in any::<u8>(),
    ) {
        let log = log_of(&leaves);
        let a = 1 + old_pick.index(leaves.len()) as u64;
        let b = 1 + new_pick.index(leaves.len()) as u64;
        let (old_size, new_size) = (a.min(b), a.max(b));
        let (old_root, new_root) = (log.root_at(old_size).unwrap(), log.root_at(new_size).unwrap());
        let proof = log.consistency_proof(old_size, new_size).unwrap();

        prop_assert!(verify_consistency(&proof, &old_root, &new_root).is_ok());

        if !proof.path.is_empty() {
            let mut bent = proof.clone();
            flip(&mut bent.path, which, bit);
            prop_assert!(verify_consistency(&bent, &old_root, &new_root).is_err());
        }

        let mut other_root = old_root;
        other_root.0[usize::from(bit / 8) % 32] ^= 1 << (bit % 8);
        prop_assert!(verify_consistency(&proof, &other_root, &new_root).is_err());
        let mut other_new_root = new_root;
        other_new_root.0[usize::from(bit / 8) % 32] ^= 1 << (bit % 8);
        prop_assert!(verify_consistency(&proof, &old_root, &other_new_root).is_err());
    }

    /// Proofs made up from nothing never crash the verifier, whatever their
    /// sizes and paths.
    #[test]
    fn made_up_proofs_never_crash(
        leaf in digest(),
        root in digest(),
        other_root in digest(),
        leaf_index in any::<u64>(),
        tree_size in any::<u64>(),
        old_size in any::<u64>(),
        path in prop::collection::vec(digest(), 0..70),
    ) {
        let inclusion = InclusionProof { leaf_index, tree_size, path: path.clone() };
        let _ = verify_inclusion(&leaf, &inclusion, &root);
        let consistency = ConsistencyProof { old_size, new_size: tree_size, path };
        let _ = verify_consistency(&consistency, &root, &other_root);
    }

    /// A receipt is read from a file someone hands you; any bytes at all must
    /// be refused cleanly or parsed, never crash.
    #[test]
    fn any_bytes_as_a_receipt_never_crash(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(receipt) = serde_json::from_slice::<AuditReceipt>(&bytes) {
            let _ = receipt.tree_head.verify(&signing_key().verifying_key());
        }
    }

    /// Changing anything the signature covers in a real receipt makes it fail
    /// to verify.
    #[test]
    fn a_changed_receipt_fails_to_verify(field in 0..4u8, bit in any::<u8>(), delta in 1..u64::MAX) {
        let (receipt, _) = signed_run();
        let key = signing_key().verifying_key();
        prop_assert!(receipt.tree_head.verify(&key).is_ok());

        let mut changed = receipt.clone();
        match field {
            0 => changed.tree_head.head.size = changed.tree_head.head.size.wrapping_add(delta),
            1 => changed.tree_head.timestamp_ms = changed.tree_head.timestamp_ms.wrapping_add(delta),
            2 => changed.tree_head.head.root.0[usize::from(bit / 8) % 32] ^= 1 << (bit % 8),
            _ => {
                let mut sig = hex::decode(&changed.tree_head.signature).unwrap();
                let at = usize::from(bit) % sig.len();
                sig[at] ^= 1 << (bit % 8);
                changed.tree_head.signature = hex::encode(sig);
            }
        }
        prop_assert!(changed.tree_head.verify(&key).is_err());
    }
}

proptest! {
    // Each case writes and reopens a file, so fewer cases.
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Any bytes in an audit log file are refused cleanly or read, never crash.
    #[test]
    fn any_bytes_as_a_log_file_never_crash(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        let _ = reopen(&bytes);
    }

    /// Changing one byte of a real audit log file never yields a different
    /// history: the log refuses to open, or it reads back exactly as written.
    #[test]
    fn a_changed_log_file_is_refused_or_unchanged(at in any::<prop::sample::Index>(), bit in 0..8u8) {
        let (_, file) = signed_run();
        let mut bytes = file.clone();
        let i = at.index(bytes.len());
        bytes[i] ^= 1 << bit;

        if let Ok(entries) = reopen(&bytes) {
            let original = reopen(file).expect("the untouched log opens");
            prop_assert_eq!(entries, original, "byte {} changed, history changed with it", i);
        }
    }

    /// Dropping or swapping lines is refused too.
    #[test]
    fn a_log_with_lines_dropped_or_swapped_is_refused(a in any::<prop::sample::Index>(), b in any::<prop::sample::Index>(), drop in any::<bool>()) {
        let (_, file) = signed_run();
        let text = std::str::from_utf8(file).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        let n = lines.len();
        if drop {
            // Dropping the last line leaves a shorter log that is still
            // consistent: a log is append-only, not a promise about its end.
            lines.remove(a.index(n - 1));
        } else {
            let i = a.index(n);
            let j = (i + 1 + b.index(n - 1)) % n;
            lines.swap(i, j);
        }
        let changed = lines.join("\n") + "\n";
        prop_assert!(reopen(changed.as_bytes()).is_err());
    }
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// A receipt from a real run, and the audit log file that run wrote. Made
/// once and shared by every case.
fn signed_run() -> &'static (AuditReceipt, Vec<u8>) {
    static RUN: OnceLock<(AuditReceipt, Vec<u8>)> = OnceLock::new();
    RUN.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut config = KernelConfig::default();
        config.audit.log_path = Some(path.clone());
        config.audit.format = AuditLogFormat::Jsonl;
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let receipt = runtime.block_on(async {
            let kernel = Kernel::builder(config)
                .with_audit_signing_key(signing_key())
                .build()
                .await
                .unwrap();
            let (agent, session) = (AgentId::new(), SessionId::new());
            let mut receipt = None;
            for (tool, params) in [
                ("echo", serde_json::json!({"message": "one"})),
                ("not_allowed", serde_json::json!({})),
                ("echo", serde_json::json!({"message": "two"})),
            ] {
                if let Ok(response) = kernel
                    .execute(&agent, &session, ToolRequest::new(tool, params))
                    .await
                {
                    receipt = response.receipt.or(receipt);
                }
            }
            receipt.expect("an allowed call returns a receipt")
        });
        (receipt, std::fs::read(&path).unwrap())
    })
}

/// Writes `bytes` to a fresh log file and opens it, returning what it holds.
fn reopen(bytes: &[u8]) -> Result<Vec<serde_json::Value>, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, bytes).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let log = FileAuditLog::open(&path).await.map_err(|e| e.to_string())?;
        let entries = log.entries().await;
        Ok(entries
            .iter()
            .map(|e| serde_json::to_value(e).unwrap())
            .collect())
    })
}
