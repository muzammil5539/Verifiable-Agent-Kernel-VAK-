//! A call that didn't do what was asked is reported, and recorded, as failed.
//!
//! These fail if a calculator overflow, an unknown filter or a WASM skill's
//! own `success: false` comes back as a success.

use serde_json::{json, Value};
use vak::kernel::types::{AgentId, SessionId, ToolRequest, ToolResponse};
use vak::kernel::{Kernel, KernelConfig};

/// Runs one call and checks it failed, in the response and in the audit log.
async fn assert_fails(kernel: &Kernel, tool: &str, input: Value, reason: &str) {
    let response: ToolResponse = kernel
        .execute(
            &AgentId::new(),
            &SessionId::new(),
            ToolRequest::new(tool, input.clone()),
        )
        .await
        .unwrap();
    assert!(!response.success, "{tool} {input}: {response:?}");
    assert!(response.result.is_none(), "{tool} {input}: {response:?}");
    let error = response.error.unwrap_or_default();
    assert!(error.contains(reason), "{tool} {input}: {error}");

    let log = kernel.get_audit_log().await;
    let outcome = log.last().and_then(|e| e.outcome.as_ref()).unwrap();
    assert!(!outcome.success, "{tool} {input}: recorded as a success");
}

#[tokio::test]
async fn a_result_that_is_not_a_number_fails() {
    let kernel = Kernel::new(KernelConfig::default()).await.unwrap();
    assert_fails(
        &kernel,
        "calculator",
        json!({"operation": "multiply", "operands": [1e308, 10]}),
        "out of range",
    )
    .await;
    assert_fails(
        &kernel,
        "data_processor",
        json!({"action": "summarize", "data": [1e308, 1e308]}),
        "out of range",
    )
    .await;
}

#[tokio::test]
async fn an_unknown_filter_fails_instead_of_returning_everything() {
    let kernel = Kernel::new(KernelConfig::default()).await.unwrap();
    for predicate in [json!("number"), json!(7)] {
        assert_fails(
            &kernel,
            "data_processor",
            json!({"action": "filter", "data": [1, "a"], "predicate": predicate}),
            "Unknown 'predicate'",
        )
        .await;
    }
}

/// A WASM skill that answers `output` (under 256 bytes) to every call.
#[cfg(feature = "wasm")]
fn fixed_answer_wat(output: &str) -> String {
    format!(
        r#"(module
  (memory (export "memory") 1)
  (data (i32.const 0) "\{:02x}\00\00\00{}")
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "execute") (param i32 i32) (result i32) (i32.const 0)))"#,
        output.len(),
        output.replace('"', "\\\"")
    )
}

#[cfg(feature = "wasm")]
#[tokio::test]
async fn a_skill_that_reports_failure_is_recorded_as_failed() {
    let dir = tempfile::tempdir().unwrap();
    let output = r#"{"success":false,"error":"division by zero"}"#;
    std::fs::write(dir.path().join("refuse.wat"), fixed_answer_wat(output)).unwrap();
    let manifest = dir.path().join("refuse.yaml");
    std::fs::write(
        &manifest,
        "name: wasm_refuse\nversion: \"1.0.0\"\ndescription: Always fails\n\
         input_schema: {type: object}\noutput_schema: {type: object}\n\
         wasm_path: refuse.wat\n",
    )
    .unwrap();
    let mut registry = vak::sandbox::SkillRegistry::new_permissive_dev(dir.path().to_path_buf());
    registry.load_skill(&manifest).unwrap();
    let mut config = KernelConfig::default();
    config
        .security
        .allowed_tools
        .push("wasm_refuse".to_string());
    let kernel = Kernel::builder(config)
        .with_skill_registry(registry)
        .build()
        .await
        .unwrap();

    assert_fails(&kernel, "wasm_refuse", json!({}), "division by zero").await;
}
