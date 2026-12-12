//! Per-tool argument limits on the call path (docs/adr/0025).
//!
//! `policy.argument_limits` names a file of limits that
//! `ArgumentLimitGuard` checks, in Rust, on every call to a listed tool.
//! Each test drives `Kernel::execute`.
#![cfg(feature = "reasoner")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use vak::kernel::custom_handlers::{FunctionHandler, HandlerFuture};
use vak::kernel::guard::Assurance;
use vak::kernel::types::{AgentId, AuditEntry, KernelError, SessionId, ToolRequest, ToolResponse};
use vak::kernel::{AgentRecord, Kernel, KernelConfig, ToolHandler};

const LIMITS: &str = r"
description: what a payment may move
tools:
  - tool: transfer_funds
    constraints:
      - { name: amount_cap, type: BETWEEN, field: amount, min: 1, max: 9999 }
      - { name: known_currency, type: IN, field: currency, values: [USD, EUR] }
";

/// A tool named `name` that counts its runs.
fn counting(name: &'static str, runs: Arc<AtomicUsize>) -> impl ToolHandler + 'static {
    FunctionHandler::new(name, move |req: &ToolRequest, _agent: &AgentId| {
        let runs = runs.clone();
        let id = req.request_id;
        Box::pin(async move {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(ToolResponse::success(id, serde_json::json!("ran"), 0))
        }) as HandlerFuture
    })
}

fn write_limits(dir: &Path, text: &str) -> PathBuf {
    let path = dir.join("limits.yaml");
    std::fs::write(&path, text).unwrap();
    path
}

async fn call(
    kernel: &Kernel,
    tool: &str,
    args: serde_json::Value,
) -> Result<ToolResponse, KernelError> {
    let agent = AgentId::new();
    kernel
        .register_agent(AgentRecord::new(agent, "worker"))
        .await
        .unwrap();
    kernel
        .execute(&agent, &SessionId::new(), ToolRequest::new(tool, args))
        .await
}

fn refused_by(result: &Result<ToolResponse, KernelError>, policy_id: &str) -> String {
    match result {
        Err(KernelError::PolicyViolation {
            policy_id: id,
            reason,
        }) => {
            assert_eq!(id, policy_id, "{reason}");
            reason.clone()
        }
        other => panic!("expected {policy_id} to refuse, got {other:?}"),
    }
}

fn guards_run(entry: &AuditEntry) -> Vec<(String, Assurance)> {
    entry
        .guards
        .as_ref()
        .expect("the entry records the guards")
        .checks
        .iter()
        .map(|c| (c.guard.clone(), c.assurance))
        .collect()
}

async fn kernel_with(
    config: KernelConfig,
    tools: &[&'static str],
    runs: &Arc<AtomicUsize>,
) -> Kernel {
    let mut builder = Kernel::builder(config);
    for tool in tools {
        builder = builder.with_tool(counting(tool, runs.clone()));
    }
    builder.build().await.unwrap()
}

#[tokio::test]
async fn calls_that_break_a_limit_never_run() {
    let dir = tempfile::tempdir().unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    let mut config = KernelConfig::default();
    config.security.allowed_tools = vec!["transfer_funds".into(), "echo_back".into()];
    config.policy.argument_limits = Some(write_limits(dir.path(), LIMITS));
    let kernel = kernel_with(config, &["transfer_funds", "echo_back"], &runs).await;

    let ok = call(
        &kernel,
        "transfer_funds",
        serde_json::json!({ "amount": 500, "currency": "USD" }),
    )
    .await
    .unwrap();
    assert!(ok.success);
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    for (args, limit) in [
        (
            serde_json::json!({ "amount": 50_000, "currency": "USD" }),
            "amount_cap",
        ),
        (
            serde_json::json!({ "amount": 5, "currency": "JPY" }),
            "known_currency",
        ),
        (
            serde_json::json!({ "currency": "USD" }),
            "'amount' is missing",
        ),
    ] {
        let result = call(&kernel, "transfer_funds", args).await;
        let reason = refused_by(&result, "guard.argument_limits");
        assert!(reason.contains(limit), "{reason}");
    }
    assert_eq!(runs.load(Ordering::SeqCst), 1, "no refused call ran");

    // A tool the file doesn't list is left to the other guards.
    call(
        &kernel,
        "echo_back",
        serde_json::json!({ "amount": 50_000 }),
    )
    .await
    .unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_pass_meets_a_checked_floor_and_an_unlisted_tool_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    let mut config = KernelConfig::default();
    config.security.allowed_tools = vec!["transfer_funds".into(), "refund".into()];
    config.policy.argument_limits = Some(write_limits(dir.path(), LIMITS));
    config.policy.min_assurance = BTreeMap::from([
        ("transfer_funds".to_string(), Assurance::Checked),
        ("refund".to_string(), Assurance::Checked),
    ]);
    let kernel = kernel_with(config, &["transfer_funds", "refund"], &runs).await;

    // The guard's pass is the `checked` pass the floor asks for.
    call(
        &kernel,
        "transfer_funds",
        serde_json::json!({ "amount": 500, "currency": "EUR" }),
    )
    .await
    .unwrap();

    // `refund` has a floor but no limits, so nothing passes it.
    let result = call(&kernel, "refund", serde_json::json!({ "amount": 5 })).await;
    refused_by(&result, "policy.min_assurance");
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // An `enforced` floor is above what the guard gives.
    let mut config = KernelConfig::default();
    config.security.allowed_tools = vec!["transfer_funds".into()];
    config.policy.argument_limits = Some(write_limits(dir.path(), LIMITS));
    config.policy.min_assurance =
        BTreeMap::from([("transfer_funds".to_string(), Assurance::Enforced)]);
    let kernel = kernel_with(config, &["transfer_funds"], &runs).await;
    let result = call(
        &kernel,
        "transfer_funds",
        serde_json::json!({ "amount": 500, "currency": "EUR" }),
    )
    .await;
    refused_by(&result, "policy.min_assurance");
}

#[tokio::test]
async fn the_guard_runs_after_datalog_and_before_the_detector() {
    let dir = tempfile::tempdir().unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    let mut config = KernelConfig::default();
    config.security.allowed_tools = vec!["transfer_funds".into()];
    config.policy.constitution = true;
    config.policy.datalog = true;
    config.policy.argument_limits = Some(write_limits(dir.path(), LIMITS));
    config.policy.prompt_injection = Some(Default::default());
    let kernel = kernel_with(config, &["transfer_funds"], &runs).await;

    call(
        &kernel,
        "transfer_funds",
        serde_json::json!({ "amount": 500, "currency": "USD" }),
    )
    .await
    .unwrap();
    let entry = kernel
        .get_audit_log()
        .await
        .into_iter()
        .rev()
        .find(|e| e.guards.is_some())
        .unwrap();
    assert_eq!(
        guards_run(&entry),
        [
            ("constitution".to_string(), Assurance::Enforced),
            ("datalog".to_string(), Assurance::Enforced),
            ("argument_limits".to_string(), Assurance::Checked),
            ("prompt_injection".to_string(), Assurance::Heuristic),
        ]
    );
}

#[tokio::test]
async fn a_config_file_turns_the_limits_on() {
    let dir = tempfile::tempdir().unwrap();
    let limits = write_limits(dir.path(), LIMITS);
    let path = dir.path().join("vak.yaml");
    std::fs::write(
        &path,
        format!(
            "security:\n  allowed_tools: [transfer_funds]\npolicy:\n  argument_limits: {}\n",
            limits.display()
        ),
    )
    .unwrap();
    let config = KernelConfig::from_file(&path).unwrap();
    assert_eq!(
        config.policy.argument_limits.as_deref(),
        Some(limits.as_path())
    );

    let runs = Arc::new(AtomicUsize::new(0));
    let kernel = kernel_with(config, &["transfer_funds"], &runs).await;
    let result = call(
        &kernel,
        "transfer_funds",
        serde_json::json!({ "amount": 0, "currency": "USD" }),
    )
    .await;
    refused_by(&result, "guard.argument_limits");
}

#[tokio::test]
async fn limits_that_cant_load_or_check_nothing_refuse_to_build() {
    let dir = tempfile::tempdir().unwrap();
    for (text, expected) in [
        ("tools: []\n", "checks nothing"),
        (
            "tools: [{ tool: x, constraints: [] }]\n",
            "no enabled constraint",
        ),
        ("not: [valid\n", "policy.argument_limits"),
    ] {
        let mut config = KernelConfig::default();
        config.policy.argument_limits = Some(write_limits(dir.path(), text));
        let err = Kernel::new(config).await.err().unwrap();
        assert!(
            matches!(&err, KernelError::InvalidConfiguration { message }
                if message.starts_with("policy.argument_limits") && message.contains(expected)),
            "{text}: {err:?}"
        );
    }

    let mut config = KernelConfig::default();
    config.policy.argument_limits = Some(dir.path().join("missing.yaml"));
    assert!(matches!(
        Kernel::new(config).await,
        Err(KernelError::InvalidConfiguration { .. })
    ));
}
