//! Datalog safety rules on the request path (docs/adr/0020, finding V3).
//!
//! `DatalogGuard` runs `reasoner::datalog`'s rules, now a Datalog program
//! evaluated by Ascent, as an enforced guard. Each test drives
//! `Kernel::execute`.
#![cfg(feature = "reasoner")]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use vak::kernel::custom_handlers::{FunctionHandler, HandlerFuture};
use vak::kernel::guard::{Assurance, GuardVerdict};
use vak::kernel::types::{
    AgentId, KernelError, PolicyDecision, SessionId, ToolRequest, ToolResponse,
};
use vak::kernel::{AgentRecord, Guard, Kernel, KernelConfig, ToolHandler};
use vak::reasoner::datalog::DatalogGuard;
use vak::reasoner::{Fact, PermitScope, SafetyEngine};

const TOOLS: [&str; 5] = [
    "delete_file",
    "fs.read",
    "http_request",
    "execute_tool",
    "send_email",
];

/// A tool named `name` that counts its runs.
fn counting(name: &'static str, runs: Arc<AtomicUsize>) -> impl ToolHandler + 'static {
    FunctionHandler::new(name, move |req: &ToolRequest, _agent: &AgentId| {
        let runs = runs.clone();
        let id = req.request_id;
        Box::pin(async move {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(ToolResponse::success(id, serde_json::json!("done"), 0))
        }) as HandlerFuture
    })
}

/// A kernel that allows every tool in [`TOOLS`], guarded by `guard`.
async fn kernel(
    runs: &Arc<AtomicUsize>,
    guard: DatalogGuard,
    configure: impl FnOnce(&mut KernelConfig),
) -> Kernel {
    let mut config = KernelConfig::default();
    config.security.allowed_tools = TOOLS.iter().map(|t| (*t).to_string()).collect();
    configure(&mut config);
    let mut builder = Kernel::builder(config).with_guard(Arc::new(guard));
    for tool in TOOLS {
        builder = builder.with_tool(counting(tool, runs.clone()));
    }
    builder.build().await.unwrap()
}

async fn call(
    kernel: &Kernel,
    agent: AgentId,
    tool: &str,
    args: serde_json::Value,
) -> Result<ToolResponse, KernelError> {
    let _ = kernel
        .register_agent(AgentRecord::new(agent, "worker"))
        .await;
    kernel
        .execute(&agent, &SessionId::new(), ToolRequest::new(tool, args))
        .await
}

fn refused_by_guard(result: &Result<ToolResponse, KernelError>) -> &str {
    match result {
        Err(KernelError::PolicyViolation { policy_id, reason }) => {
            assert_eq!(policy_id, "guard.datalog", "{reason}");
            reason
        }
        other => panic!("expected the guard to refuse, got {other:?}"),
    }
}

fn ran(result: Result<ToolResponse, KernelError>) {
    assert!(result.unwrap().success);
}

#[tokio::test]
async fn a_rule_refuses_a_call_the_policy_allowed() {
    let runs = Arc::new(AtomicUsize::new(0));
    let kernel = kernel(&runs, DatalogGuard::default_rules(), |_| {}).await;
    let agent = AgentId::new();

    // An alias of a critical file, in a system path: two rules.
    let result = call(
        &kernel,
        agent,
        "delete_file",
        serde_json::json!({"path": "/etc//../etc/shadow"}),
    )
    .await;
    let reason = refused_by_guard(&result);
    assert!(
        reason.contains("RULE_001_CRITICAL_DELETE") && reason.contains("RULE_006_SYSTEM_PATH"),
        "{reason}"
    );
    // The reason is logged, so it says what the rules forbid, not the target.
    assert!(!reason.contains("shadow"), "{reason}");
    let log = kernel.get_audit_log().await;
    let entry = log.last().unwrap();
    assert!(matches!(
        &entry.decision,
        PolicyDecision::Deny { violated_policies: Some(p), .. } if p == &["guard.datalog"]
    ));
    let check = entry.guards.as_ref().unwrap().checks.last().unwrap();
    assert_eq!(
        (check.guard.as_str(), check.assurance),
        ("datalog", Assurance::Enforced)
    );

    // Every target argument is checked, not just the first.
    let result = call(
        &kernel,
        agent,
        "delete_file",
        serde_json::json!({"path": "/tmp/x", "target": "/etc/passwd"}),
    )
    .await;
    assert!(refused_by_guard(&result).contains("RULE_001"));

    // A restricted command, by its leading words.
    let result = call(
        &kernel,
        agent,
        "execute_tool",
        serde_json::json!({"tool": "rm  -rf /"}),
    )
    .await;
    assert!(refused_by_guard(&result).contains("RULE_005_RESTRICTED_TOOL"));
    assert_eq!(runs.load(Ordering::SeqCst), 0, "nothing ran");

    ran(call(
        &kernel,
        agent,
        "delete_file",
        serde_json::json!({"path": "/tmp/scratch"}),
    )
    .await);
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_call_without_a_target_to_check_is_refused() {
    let runs = Arc::new(AtomicUsize::new(0));
    let guard = DatalogGuard::default_rules().with_tool("fs.read", "read_file", "filename");
    let kernel = kernel(&runs, guard, |_| {}).await;
    let agent = AgentId::new();

    let result = call(&kernel, agent, "delete_file", serde_json::json!({})).await;
    assert!(
        refused_by_guard(&result).contains("no target to check"),
        "{result:?}"
    );
    let result = call(
        &kernel,
        agent,
        "delete_file",
        serde_json::json!({"path": ["/etc/shadow"]}),
    )
    .await;
    assert!(refused_by_guard(&result).contains("isn't a string"));

    // A mapped tool: its action and argument are the mapping's.
    let result = call(
        &kernel,
        agent,
        "fs.read",
        serde_json::json!({"filename": "app/../.env"}),
    )
    .await;
    assert!(refused_by_guard(&result).contains("RULE_003_SENSITIVE_ACCESS"));
    let result = call(
        &kernel,
        agent,
        "fs.read",
        serde_json::json!({"path": "/srv/notes.txt"}),
    )
    .await;
    assert!(refused_by_guard(&result).contains("looked for filename"));
    assert_eq!(runs.load(Ordering::SeqCst), 0);
    ran(call(
        &kernel,
        agent,
        "fs.read",
        serde_json::json!({"filename": "/srv/notes.txt"}),
    )
    .await);
}

#[tokio::test]
async fn negation_and_aggregation_decide_network_calls() {
    let (plain, trusted, risky) = (AgentId::new(), AgentId::new(), AgentId::new());
    let mut engine = SafetyEngine::new();
    for agent in [trusted, risky] {
        engine.add_fact(Fact::agent_capability(agent.to_string(), "network"));
    }
    engine.add_fact(Fact::agent_risk(risky.to_string(), 0.2));
    engine.add_fact(Fact::agent_risk(risky.to_string(), 0.9));
    engine.add_fact(Fact::external_endpoint("https://evil.com"));
    let runs = Arc::new(AtomicUsize::new(0));
    let kernel = kernel(&runs, DatalogGuard::new(engine).unwrap(), |_| {}).await;
    let fetch = |agent, url: &str| {
        let kernel = &kernel;
        let args = serde_json::json!({ "url": url });
        async move { call(kernel, agent, "http_request", args).await }
    };

    // No `network` capability: a negated atom.
    let result = fetch(plain, "https://example.org/").await;
    assert!(refused_by_guard(&result).contains("RULE_009_NETWORK_CAPABILITY"));
    // The highest of the agent's two scores.
    let result = fetch(risky, "https://example.org/").await;
    assert!(refused_by_guard(&result).contains("RULE_007_HIGH_RISK_NETWORK"));
    // An external endpoint, by host, whatever the spelling.
    let result = fetch(trusted, "HTTP://Evil.COM:8080/exfil").await;
    assert!(refused_by_guard(&result).contains("RULE_004_EXTERNAL_NETWORK"));
    assert_eq!(runs.load(Ordering::SeqCst), 0);

    ran(fetch(trusted, "https://example.org/").await);
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn warnings_escalate_and_without_a_permit_nothing_passes() {
    let wary = AgentId::new();
    let mut engine = SafetyEngine::new();
    engine.add_fact(Fact::agent_risk(wary.to_string(), 0.5));
    let guard = DatalogGuard::new(engine).unwrap();
    assert_eq!(
        (guard.name(), guard.assurance()),
        ("datalog", Assurance::Enforced)
    );
    let runs = Arc::new(AtomicUsize::new(0));
    let floored = kernel(&runs, guard, |config| {
        config.policy.min_assurance = BTreeMap::from([
            ("send_email".to_string(), Assurance::Enforced),
            ("delete_file".to_string(), Assurance::Enforced),
        ]);
    })
    .await;

    // Risk over the warning threshold, under the block one: review, which
    // the kernel refuses.
    let result = call(
        &floored,
        wary,
        "execute_tool",
        serde_json::json!({"tool": "ls"}),
    )
    .await;
    let reason = refused_by_guard(&result);
    assert!(reason.contains("approval"), "{reason}");
    let log = floored.get_audit_log().await;
    assert!(matches!(
        &log.last().unwrap().guards.as_ref().unwrap().checks[0].verdict,
        GuardVerdict::Escalate { reason } if reason.contains("0.50")
    ));

    // No rule fires: it abstains, which doesn't meet an enforced floor.
    // Nor does a tool no rule applies to.
    let calm = AgentId::new();
    for (tool, args) in [
        ("delete_file", serde_json::json!({"path": "/tmp/x"})),
        ("send_email", serde_json::json!({"to": "a@example.com"})),
    ] {
        let result = call(&floored, calm, tool, args).await;
        assert!(
            matches!(&result, Err(KernelError::PolicyViolation { policy_id, .. }) if policy_id == "policy.min_assurance"),
            "{tool}: {result:?}"
        );
        let log = floored.get_audit_log().await;
        assert_eq!(
            log.last().unwrap().guards.as_ref().unwrap().checks[0].verdict,
            GuardVerdict::Abstain
        );
    }
    assert_eq!(runs.load(Ordering::SeqCst), 0);

    // Without the floor, an uncovered tool runs.
    let open = kernel(&runs, DatalogGuard::default_rules(), |_| {}).await;
    ran(call(
        &open,
        calm,
        "send_email",
        serde_json::json!({"to": "a@example.com"}),
    )
    .await);
}

#[tokio::test]
async fn a_permit_lets_the_guard_pass_and_meet_an_enforced_floor() {
    let (reader, other) = (AgentId::new(), AgentId::new());
    let mut engine = SafetyEngine::new();
    engine.add_fact(Fact::permitted_for(
        reader.to_string(),
        "delete_file",
        PermitScope::Path("/srv/scratch".into()),
    ));
    // A permit over a critical file is still refused by the rules.
    engine.add_fact(Fact::permitted(
        "delete_file",
        PermitScope::Path("/etc".into()),
    ));
    let runs = Arc::new(AtomicUsize::new(0));
    let floored = kernel(&runs, DatalogGuard::new(engine).unwrap(), |config| {
        config.policy.min_assurance =
            BTreeMap::from([("delete_file".to_string(), Assurance::Enforced)]);
    })
    .await;

    // Every target permitted, no rule broken: a pass, which meets the floor.
    ran(call(
        &floored,
        reader,
        "delete_file",
        serde_json::json!({"path": "/srv/scratch/./old/../tmp.txt"}),
    )
    .await);
    // The decision entry, before the outcome entry, records the pass.
    let log = floored.get_audit_log().await;
    let guards = log.iter().rev().find_map(|e| e.guards.as_ref()).unwrap();
    assert_eq!(guards.checks[0].verdict, GuardVerdict::Pass);
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // Another agent, a target outside the scope, or one of two targets
    // outside it: an abstention, which the floor refuses.
    for (agent, args) in [
        (other, serde_json::json!({"path": "/srv/scratch/tmp.txt"})),
        (
            reader,
            serde_json::json!({"path": "/srv/scratch/../keep.txt"}),
        ),
        (
            reader,
            serde_json::json!({"path": "/srv/scratch/a", "target": "/home/b"}),
        ),
    ] {
        let result = call(&floored, agent, "delete_file", args.clone()).await;
        assert!(
            matches!(&result, Err(KernelError::PolicyViolation { policy_id, .. }) if policy_id == "policy.min_assurance"),
            "{args}: {result:?}"
        );
    }

    // Permitted, but a rule fires: refused by the guard.
    let result = call(
        &floored,
        reader,
        "delete_file",
        serde_json::json!({"path": "/etc/shadow"}),
    )
    .await;
    assert!(refused_by_guard(&result).contains("RULE_001_CRITICAL_DELETE"));
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_permit_makes_an_uncovered_tool_checked() {
    // send_email has no rule. With a permit, the guard checks its target:
    // a permitted recipient passes, any other abstains.
    let agent = AgentId::new();
    let mut engine = SafetyEngine::new();
    engine.add_fact(Fact::permitted(
        "send_email",
        PermitScope::Command("team@example.com".into()),
    ));
    let runs = Arc::new(AtomicUsize::new(0));
    let guard = DatalogGuard::new(engine)
        .unwrap()
        .with_tool("send_email", "send_email", "to");
    let floored = kernel(&runs, guard, |config| {
        config.policy.min_assurance =
            BTreeMap::from([("send_email".to_string(), Assurance::Enforced)]);
    })
    .await;
    ran(call(
        &floored,
        agent,
        "send_email",
        serde_json::json!({"to": "team@example.com"}),
    )
    .await);
    let result = call(
        &floored,
        agent,
        "send_email",
        serde_json::json!({"to": "someone@elsewhere.org"}),
    )
    .await;
    assert!(
        matches!(&result, Err(KernelError::PolicyViolation { policy_id, .. }) if policy_id == "policy.min_assurance"),
        "{result:?}"
    );
    // With a permit, a missing target is refused, as for a rule.
    let result = call(&floored, agent, "send_email", serde_json::json!({})).await;
    assert!(refused_by_guard(&result).contains("no target"));
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_secret_read_in_one_call_cant_be_sent_out_in_the_next() {
    let (ops, other) = (AgentId::new(), AgentId::new());
    let mut engine = SafetyEngine::new();
    for agent in [ops, other] {
        engine.add_fact(Fact::agent_capability(agent.to_string(), "network"));
    }
    engine.add_fact(Fact::agent_capability(
        ops.to_string(),
        vak::reasoner::datalog::READ_SENSITIVE,
    ));
    engine.add_fact(Fact::InternalEndpoint("https://vault.internal".into()));
    let guard = DatalogGuard::new(engine)
        .unwrap()
        .with_tool("fs.read", "read_file", "path");
    let runs = Arc::new(AtomicUsize::new(0));
    let kernel = kernel(&runs, guard, |_| {}).await;
    let fetch = |agent, url: &str| {
        let kernel = &kernel;
        let args = serde_json::json!({ "url": url });
        async move { call(kernel, agent, "http_request", args).await }
    };

    // Before the read, outbound calls run.
    ran(fetch(ops, "https://example.org/").await);
    // Reading a secret needs the capability.
    let result = call(
        &kernel,
        other,
        "fs.read",
        serde_json::json!({"path": "/srv/app/.env"}),
    )
    .await;
    assert!(refused_by_guard(&result).contains("RULE_003_SENSITIVE_ACCESS"));
    ran(call(
        &kernel,
        ops,
        "fs.read",
        serde_json::json!({"path": "/srv/app/.env"}),
    )
    .await);

    // After it, an outbound call is refused, in this session or a new one,
    // unless the endpoint is internal. Other agents are unaffected.
    let result = fetch(ops, "https://example.org/").await;
    assert!(refused_by_guard(&result).contains("RULE_010_SECRET_EGRESS"));
    let result = fetch(ops, "https://paste.example.net/upload").await;
    assert!(refused_by_guard(&result).contains("RULE_010_SECRET_EGRESS"));
    ran(fetch(ops, "https://vault.internal/v1/kv").await);
    ran(fetch(other, "https://example.org/").await);
    assert_eq!(runs.load(Ordering::SeqCst), 4);
}
