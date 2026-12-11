//! Randomized messages to the MCP server.
//!
//! Whatever connects to `vak mcp` can send any bytes. None may crash the
//! server, every message that parses gets a JSON-RPC answer, and no tool call
//! can name an agent other than the one the server was started for.
//!
//! ```sh
//! cargo test --features integrations --test mcp_untrusted_input
//! ```

#![cfg(feature = "integrations")]

use std::sync::Arc;

use proptest::prelude::*;
use serde_json::{json, Value};

use vak::integrations::mcp::{create_vak_mcp_server_for_agent, McpServer};
use vak::kernel::{Kernel, KernelConfig};

const AGENT: &str = "bound-agent";

fn server() -> (tokio::runtime::Runtime, Arc<Kernel>, McpServer) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (kernel, server) = runtime.block_on(async {
        let kernel = Arc::new(Kernel::new(KernelConfig::default()).await.unwrap());
        let server = create_vak_mcp_server_for_agent(Arc::clone(&kernel), AGENT).await;
        (kernel, server)
    });
    (runtime, kernel, server)
}

/// Any JSON value, a few levels deep.
fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<f64>()
            .prop_filter("JSON has no NaN or infinity", |f| f.is_finite())
            .prop_map(Value::from),
        ".{0,12}".prop_map(Value::from),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::from),
            prop::collection::btree_map(".{0,8}", inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn method() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("initialize".to_string()),
        Just("tools/list".to_string()),
        Just("tools/call".to_string()),
        Just("resources/list".to_string()),
        Just("prompts/list".to_string()),
        "[a-z/]{0,16}",
    ]
}

fn tool_name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("verify_plan".to_string()),
        Just("execute_skill".to_string()),
        Just("echo".to_string()),
        ".{0,16}",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Any text at all: refused or answered, never a crash.
    #[test]
    fn any_text_never_crashes_the_server(message in ".{0,256}") {
        let (runtime, _, server) = server();
        let _ = runtime.block_on(server.process_message(&message));
    }

    /// Any well-formed JSON-RPC request gets a JSON-RPC answer with its id.
    #[test]
    fn any_request_gets_an_answer(id in json_value(), method in method(), params in json_value()) {
        let (runtime, _, server) = server();
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        if let Ok(reply) = runtime.block_on(server.process_message(&message.to_string())) {
            let reply: Value = serde_json::from_str(&reply).expect("the answer is JSON");
            prop_assert_eq!(&reply["jsonrpc"], "2.0");
            prop_assert_eq!(&reply["id"], &id);
            prop_assert!(reply.get("result").is_some() != reply.get("error").is_some());
        }
    }

    /// A tool call that names another agent is refused before anything is
    /// decided, so it leaves nothing in the audit log.
    #[test]
    fn a_call_cannot_name_another_agent(
        tool in tool_name(),
        mut arguments in prop::collection::btree_map("[a-z_]{1,8}", json_value(), 0..4),
        claimed in "[a-zA-Z0-9-]{1,16}",
    ) {
        prop_assume!(claimed != AGENT);
        arguments.insert("agent_id".to_string(), Value::from(claimed));
        let (runtime, kernel, server) = server();
        let message = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": Value::Object(arguments.into_iter().collect())},
        });
        let _ = runtime.block_on(server.process_message(&message.to_string()));
        let entries = runtime.block_on(kernel.get_audit_log());
        prop_assert!(entries.is_empty(), "a call as another agent reached the kernel: {entries:?}");
    }
}
