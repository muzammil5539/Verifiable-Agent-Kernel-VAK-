//! The five WASM skills this repo ships, packaged, signed and run through
//! `Kernel::execute` (TODO.md, "Ship the WASM skills for real").
//!
//! The modules must be built first (`make skills`, or the `cargo build -p
//! <crate> --target wasm32-unknown-unknown --release` steps CI runs), so the
//! test is ignored by default; CI's WASM job runs it with `--include-ignored`.
#![cfg(feature = "wasm")]

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use vak::kernel::types::{AgentId, SessionId, ToolRequest};
use vak::kernel::{Kernel, KernelConfig};
use vak::sandbox::packaging::package_skill;

const CRATES: [&str; 5] = [
    "calculator",
    "crypto-hasher",
    "json-validator",
    "regex-matcher",
    "text-analyzer",
];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Packages every shipped skill into `out`, signed with `key`.
fn package_all(out: &Path, key: &SigningKey) -> Vec<String> {
    let modules = repo().join("target/wasm32-unknown-unknown/release");
    CRATES
        .iter()
        .map(|krate| {
            let module = modules.join(format!("{}.wasm", krate.replace('-', "_")));
            assert!(
                module.is_file(),
                "{} is missing: run `make skills` first",
                module.display()
            );
            package_skill(
                &repo()
                    .join(".github/skills")
                    .join(krate)
                    .join("skill.yaml.in"),
                &module,
                out,
                Some(key),
            )
            .unwrap()
            .name
        })
        .collect()
}

async fn kernel(out: &Path, key: &SigningKey, names: &[String]) -> Kernel {
    let mut config = KernelConfig::default();
    config.security.skills_path = Some(out.to_path_buf());
    config.security.trusted_skill_keys = vec![hex::encode(key.verifying_key().to_bytes())];
    config.security.allowed_tools.extend(names.iter().cloned());
    Kernel::new(config).await.unwrap()
}

async fn run(kernel: &Kernel, tool: &str, input: serde_json::Value) -> serde_json::Value {
    let response = kernel
        .execute(
            &AgentId::new(),
            &SessionId::new(),
            ToolRequest::new(tool, input),
        )
        .await
        .unwrap_or_else(|e| panic!("{tool}: {e}"));
    assert!(response.success, "{tool}: {response:?}");
    response.result.unwrap_or_default()
}

#[tokio::test]
#[ignore = "needs the skill modules: run `make skills` first"]
async fn every_shipped_skill_runs_signed_through_the_kernel() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[42u8; 32]);
    let names = package_all(dir.path(), &key);
    assert_eq!(
        names,
        [
            "skill_calculator",
            "skill_crypto_hasher",
            "skill_json_validator",
            "skill_regex_matcher",
            "skill_text_analyzer",
        ]
    );
    let kernel = kernel(dir.path(), &key, &names).await;

    let out = run(
        &kernel,
        "skill_calculator",
        serde_json::json!({"action": "add", "params": {"a": 40, "b": 2}}),
    )
    .await;
    assert_eq!(out["result"], 42.0, "{out}");

    let out = run(
        &kernel,
        "skill_crypto_hasher",
        serde_json::json!({"action": "sha256", "params": {"data": "abc"}}),
    )
    .await;
    assert_eq!(
        out["result"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "{out}"
    );

    let out = run(
        &kernel,
        "skill_json_validator",
        serde_json::json!({"action": "validate", "params": {"json": "{\"a\": 1}"}}),
    )
    .await;
    assert_eq!(out["success"], true, "{out}");

    let out = run(
        &kernel,
        "skill_regex_matcher",
        serde_json::json!({"action": "find_all", "params": {"text": "a-b-a", "pattern": "a"}}),
    )
    .await;
    assert_eq!(out["success"], true, "{out}");

    let out = run(
        &kernel,
        "skill_text_analyzer",
        serde_json::json!({"action": "word_count", "params": {"text": "one two three"}}),
    )
    .await;
    assert_eq!(out["success"], true, "{out}");
    assert!(out.to_string().contains('3'), "{out}");

    // Every call is in the audit log.
    assert!(kernel.get_audit_log().await.len() >= 5);
}

#[tokio::test]
#[ignore = "needs the skill modules: run `make skills` first"]
async fn a_skill_signed_by_an_untrusted_key_does_not_load() {
    let dir = tempfile::tempdir().unwrap();
    let names = package_all(dir.path(), &SigningKey::from_bytes(&[42u8; 32]));
    // The kernel trusts another publisher only.
    let kernel = kernel(dir.path(), &SigningKey::from_bytes(&[43u8; 32]), &names).await;
    let result = kernel
        .execute(
            &AgentId::new(),
            &SessionId::new(),
            ToolRequest::new(
                "skill_calculator",
                serde_json::json!({"action": "add", "params": {"a": 1, "b": 1}}),
            ),
        )
        .await;
    assert!(
        !matches!(&result, Ok(response) if response.success),
        "{result:?}"
    );
}
