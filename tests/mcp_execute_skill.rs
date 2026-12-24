//! MCP `execute_skill` runs skills through `Kernel::execute` (finding I3),
//! as the agent the server was started for.
//!
//! These fail if the tool reports success for a skill that didn't run, if
//! it runs a skill the kernel's policy refuses, if a call it makes leaves no
//! record in the kernel's audit log, or if a caller can pick its own agent.

#![cfg(all(feature = "integrations", feature = "wasm"))]

use std::path::Path;
use std::sync::Arc;

use vak::integrations::mcp::{
    create_vak_mcp_server_for_agent, mcp_agent_id, JsonRpcRequest, McpServer,
};
use vak::kernel::types::{AgentId, PolicyDecision};
use vak::kernel::{Kernel, KernelConfig};
use vak::sandbox::SkillRegistry;

/// Echoes its input (the kernel's skill ABI).
const ECHO_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 1024))
  (func (export "alloc") (param $len i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $next))
    (global.set $next (i32.add (global.get $next) (local.get $len)))
    (local.get $p))
  (func (export "execute") (param $ptr i32) (param $len i32) (result i32)
    (i32.store (i32.const 0) (local.get $len))
    (memory.copy (i32.const 4) (local.get $ptr) (local.get $len))
    (i32.const 0)))
"#;

/// A kernel that knows the skills `wasm_echo` and `blocked_echo` (the same
/// module) and blocks the second, and an MCP server over it acting for
/// `claude-desktop`.
async fn server(dir: &Path) -> (Arc<Kernel>, McpServer) {
    server_with(dir, KernelConfig::default()).await
}

async fn server_with(dir: &Path, mut config: KernelConfig) -> (Arc<Kernel>, McpServer) {
    let mut registry = SkillRegistry::new_permissive_dev(dir.to_path_buf());
    std::fs::write(dir.join("echo.wat"), ECHO_WAT).unwrap();
    for name in ["wasm_echo", "blocked_echo"] {
        let manifest = dir.join(format!("{name}.yaml"));
        std::fs::write(
            &manifest,
            format!(
                "name: {name}\nversion: \"1.0.0\"\ndescription: Echoes its input\n\
                 input_schema: {{type: object}}\noutput_schema: {{type: object}}\n\
                 wasm_path: echo.wat\n"
            ),
        )
        .unwrap();
        registry.load_skill(&manifest).unwrap();
    }
    config.security.allowed_tools.push("wasm_echo".to_string());
    config
        .security
        .blocked_tools
        .push("blocked_echo".to_string());
    let kernel = Arc::new(
        Kernel::builder(config)
            .with_skill_registry(registry)
            .build()
            .await
            .unwrap(),
    );
    let server = create_vak_mcp_server_for_agent(kernel.clone(), "claude-desktop").await;
    (kernel, server)
}

/// Calls `execute_skill` and returns the tool result's text and `isError`.
async fn execute_skill(server: &McpServer, arguments: serde_json::Value) -> (String, bool) {
    call_tool(server, "execute_skill", arguments).await
}

/// Calls the tool `name` and returns the tool result's text and `isError`.
async fn call_tool(server: &McpServer, name: &str, arguments: serde_json::Value) -> (String, bool) {
    let response = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: serde_json::json!(1),
            method: "tools/call".to_string(),
            params: serde_json::json!({"name": name, "arguments": arguments}),
        })
        .await;
    let result = response.result.unwrap();
    let text = result["content"][0]["text"].as_str().unwrap().to_string();
    (text, result["isError"].as_bool().unwrap())
}

#[tokio::test]
async fn a_skill_runs_through_the_kernel_and_returns_its_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, server) = server(dir.path()).await;

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "wasm_echo", "input": {"x": 1}}),
    )
    .await;
    assert!(!is_error, "{text}");
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(answer["result"], serde_json::json!({"x": 1}));

    // The kernel decided and recorded it, under the agent the server was
    // started for, and the receipt points at those records.
    let log = kernel.get_audit_log().await;
    assert_eq!(log.len(), 2, "a decision leaf and an outcome leaf");
    assert!(log
        .iter()
        .all(|e| e.agent_id == mcp_agent_id("claude-desktop")));
    assert!(matches!(log[0].decision, PolicyDecision::Allow { .. }));
    assert!(log[1].outcome.as_ref().unwrap().success);
    assert_eq!(answer["receipt"]["decision_leaf"], 0);
    assert_eq!(answer["receipt"]["outcome_leaf"], 1);
}

#[tokio::test]
async fn a_skill_the_kernel_refuses_does_not_run() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, server) = server(dir.path()).await;

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "blocked_echo", "input": {"x": 1}}),
    )
    .await;
    assert!(is_error, "{text}");
    assert!(text.contains("did not run"), "{text}");
    assert!(!text.contains("\"x\""), "{text}");

    let log = kernel.get_audit_log().await;
    assert_eq!(log.len(), 1, "the refusal is recorded");
    assert!(matches!(log[0].decision, PolicyDecision::Deny { .. }));
    assert!(log[0].outcome.is_none(), "nothing ran");
}

#[tokio::test]
async fn an_unknown_skill_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (_kernel, server) = server(dir.path()).await;

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "no_such_skill", "input": {}}),
    )
    .await;
    assert!(is_error, "{text}");
    assert!(!text.contains("successfully"), "{text}");
}

#[test]
fn agent_names_map_to_stable_ids() {
    assert_eq!(
        mcp_agent_id("claude-desktop"),
        mcp_agent_id("claude-desktop")
    );
    assert_ne!(mcp_agent_id("claude-desktop"), mcp_agent_id("anonymous"));
    let uuid = "0190f5a0-0000-7000-8000-000000000001";
    assert_eq!(mcp_agent_id(uuid), AgentId::parse(uuid).unwrap());
}

#[tokio::test]
async fn a_caller_cannot_rename_itself() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, server) = server(dir.path()).await;

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "wasm_echo", "input": {"x": 1}, "agent_id": "someone-else"}),
    )
    .await;
    assert!(is_error, "{text}");
    assert!(text.contains("claude-desktop"), "{text}");
    assert!(!text.contains("\"x\""), "{text}");
    assert!(
        kernel.get_audit_log().await.is_empty(),
        "a refused rename reaches neither the policy nor the skill"
    );

    let (text, is_error) = call_tool(
        &server,
        "verify_plan",
        serde_json::json!({"plan": ["read_file"], "agent_id": "someone-else"}),
    )
    .await;
    assert!(is_error, "{text}");
    assert!(text.contains("claude-desktop"), "{text}");
}

#[tokio::test]
async fn naming_the_bound_agent_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, server) = server(dir.path()).await;
    let uuid = mcp_agent_id("claude-desktop").as_uuid().to_string();

    for claimed in ["claude-desktop", uuid.as_str()] {
        let (text, is_error) = execute_skill(
            &server,
            serde_json::json!({"skill_id": "wasm_echo", "input": {}, "agent_id": claimed}),
        )
        .await;
        assert!(!is_error, "{claimed}: {text}");
    }
    assert!(kernel
        .get_audit_log()
        .await
        .iter()
        .all(|e| e.agent_id == mcp_agent_id("claude-desktop")));
}

#[tokio::test]
async fn a_rename_cannot_shed_the_agents_budget() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = KernelConfig::default();
    config.security.max_requests_per_minute = 1;
    let (_kernel, server) = server_with(dir.path(), config).await;

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "wasm_echo", "input": {}}),
    )
    .await;
    assert!(!is_error, "{text}");

    // The budget is spent. Neither the bound name nor a new one gets another call.
    for arguments in [
        serde_json::json!({"skill_id": "wasm_echo", "input": {}}),
        serde_json::json!({"skill_id": "wasm_echo", "input": {}, "agent_id": "fresh-name"}),
    ] {
        let (text, is_error) = execute_skill(&server, arguments).await;
        assert!(is_error, "{text}");
    }
}

/// The names of the server's tools.
async fn tool_names(server: &McpServer) -> Vec<String> {
    let response = server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: serde_json::json!(1),
            method: "tools/list".to_string(),
            params: serde_json::json!({}),
        })
        .await;
    response.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect()
}

fn labelled() -> KernelConfig {
    let mut config = KernelConfig::default();
    config.policy.labels.enabled = true;
    config
}

/// With labels on, `hold: true` keeps the result in the kernel and answers
/// with a handle (ADR 0028). The agent stays trusted until it reads the
/// value; a handle in a later call's input reaches the skill as the value.
#[tokio::test]
async fn a_held_result_is_a_handle_the_agent_can_pass_on() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, server) = server_with(dir.path(), labelled()).await;
    let agent = mcp_agent_id("claude-desktop");
    assert!(tool_names(&server)
        .await
        .contains(&"read_handle".to_string()));

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "wasm_echo", "input": {"page": "text"}, "hold": true}),
    )
    .await;
    assert!(!is_error, "{text}");
    let held: serde_json::Value = serde_json::from_str(&text).unwrap();
    let handle = held["result"].clone();
    let id = handle["$vak_handle"].as_str().unwrap().to_string();
    assert_eq!(
        held["label"]["integrity"], "untrusted",
        "a skill not listed in sources is untrusted"
    );
    assert!(kernel
        .context_label(&agent)
        .await
        .unwrap_or_default()
        .is_trusted());

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "wasm_echo", "input": {"quote": handle}}),
    )
    .await;
    assert!(!is_error, "{text}");
    let used: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        used["result"],
        serde_json::json!({"quote": {"page": "text"}})
    );
    assert_eq!(used["label"]["integrity"], "untrusted");

    // read_handle takes the handle or its id, and raises the agent's label.
    for handle in [handle.clone(), serde_json::json!(id)] {
        let (text, is_error) = call_tool(
            &server,
            "read_handle",
            serde_json::json!({"handle": handle}),
        )
        .await;
        assert!(!is_error, "{text}");
        let read: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(read["value"], serde_json::json!({"page": "text"}));
    }
    assert!(!kernel.context_label(&agent).await.unwrap().is_trusted());

    // Released, it's gone.
    let release = |handle: serde_json::Value| {
        let server = &server;
        async move {
            let (text, is_error) = call_tool(
                server,
                "release_handle",
                serde_json::json!({"handle": handle}),
            )
            .await;
            assert!(!is_error, "{text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()["released"].clone()
        }
    };
    assert_eq!(release(handle.clone()).await, true);
    assert_eq!(release(serde_json::json!(id)).await, false);
    let (text, is_error) =
        call_tool(&server, "read_handle", serde_json::json!({"handle": id})).await;
    assert!(is_error, "{text}");
    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "wasm_echo", "input": {"quote": handle}}),
    )
    .await;
    assert!(is_error, "{text}");
}

/// A handle tool acts for the server's agent; naming another is refused.
#[tokio::test]
async fn a_handle_tool_cannot_be_used_as_another_agent() {
    let dir = tempfile::tempdir().unwrap();
    let (_kernel, server) = server_with(dir.path(), labelled()).await;
    let (text, is_error) = call_tool(
        &server,
        "read_handle",
        serde_json::json!({"handle": "h-1", "agent_id": "someone-else"}),
    )
    .await;
    assert!(is_error && text.contains("is refused"), "{text}");
}

/// With labels off there are no handle tools and nothing is held.
#[tokio::test]
async fn with_labels_off_nothing_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, server) = server(dir.path()).await;
    let names = tool_names(&server).await;
    assert!(!names.contains(&"read_handle".to_string()), "{names:?}");
    assert!(!names.contains(&"release_handle".to_string()), "{names:?}");

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "wasm_echo", "input": {}, "hold": true}),
    )
    .await;
    assert!(is_error && text.contains("labels are off"), "{text}");
    assert!(
        kernel.get_audit_log().await.is_empty(),
        "nothing ran or was recorded"
    );

    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "wasm_echo", "input": {}}),
    )
    .await;
    assert!(!is_error, "{text}");
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(answer.get("label").is_none());
}

#[tokio::test]
async fn a_huge_skill_id_is_refused_before_it_is_expanded() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, server) = server(dir.path()).await;

    // 4,000 bytes. Its path facts alone once took gigabytes.
    let (text, is_error) = execute_skill(
        &server,
        serde_json::json!({"skill_id": "/a".repeat(2_000), "input": {}}),
    )
    .await;
    assert!(is_error);
    assert!(text.contains("path components"), "{text}");
    assert!(kernel.get_audit_log().await.is_empty());
}
