//! Per-call memory limits (`ToolRequest::memory_limit_bytes`) through
//! `Kernel::execute`.
//!
//! These fail if a WASM skill stops being held to the smallest of the
//! kernel's, its manifest's and the call's memory limits, if a call can raise
//! the kernel's limit, or if a built-in or handler runs with a limit it can't
//! be held to.

use vak::kernel::custom_handlers::{FunctionHandler, HandlerFuture};
use vak::kernel::types::{AgentId, KernelError, SessionId, ToolRequest, ToolResponse};
use vak::kernel::{Kernel, KernelConfig};

const MIB: u64 = 1024 * 1024;

#[test]
fn the_smaller_limit_wins() {
    let request = ToolRequest::new("t", serde_json::json!({}));
    assert_eq!(request.memory_limit(64 << 20), 64 << 20);
    let tight = request.clone().with_memory_limit(MIB);
    assert_eq!(tight.memory_limit(64 << 20), 1 << 20);
    let loose = request.with_memory_limit(1024 * MIB);
    assert_eq!(loose.memory_limit(64 << 20), 64 << 20);
}

#[test]
fn a_request_without_a_limit_reads_as_before() {
    let request: ToolRequest = serde_json::from_value(serde_json::json!({
        "request_id": uuid::Uuid::new_v4(),
        "tool_name": "echo",
        "parameters": {},
    }))
    .unwrap();
    assert_eq!(request.memory_limit_bytes, None);
    let written = serde_json::to_value(&request).unwrap();
    assert!(written.get("memory_limit_bytes").is_none(), "{written}");
}

#[tokio::test]
async fn a_built_in_with_a_memory_limit_is_refused_and_nothing_runs() {
    let kernel = Kernel::new(KernelConfig::default()).await.unwrap();
    let request = ToolRequest::new("echo", serde_json::json!({"x": 1})).with_memory_limit(MIB);
    let error = kernel
        .execute(&AgentId::new(), &SessionId::new(), request)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, KernelError::ToolExecutionFailed { reason, .. } if reason.contains("nothing ran")),
        "{error}"
    );
    let log = kernel.get_audit_log().await;
    assert_eq!(log.len(), 1);
    assert!(
        log[0].outcome.is_none(),
        "the refusal is recorded, not a run"
    );
}

#[tokio::test]
async fn a_handler_with_a_memory_limit_is_refused() {
    let handler = FunctionHandler::new("host_tool", |req: &ToolRequest, _agent: &AgentId| {
        let id = req.request_id;
        Box::pin(async move { Ok(ToolResponse::success(id, serde_json::json!("ran"), 0)) })
            as HandlerFuture
    });
    let mut config = KernelConfig::default();
    config.security.allowed_tools.push("host_tool".to_string());
    let kernel = Kernel::builder(config)
        .with_tool(handler)
        .build()
        .await
        .unwrap();
    let (agent, session) = (AgentId::new(), SessionId::new());

    let limited = ToolRequest::new("host_tool", serde_json::json!({})).with_memory_limit(MIB);
    assert!(kernel.execute(&agent, &session, limited).await.is_err());
    // Without a limit it runs as before.
    let plain = ToolRequest::new("host_tool", serde_json::json!({}));
    let response = kernel.execute(&agent, &session, plain).await.unwrap();
    assert_eq!(response.result, Some(serde_json::json!("ran")));
}

#[cfg(feature = "wasm")]
mod skills {
    use super::*;
    use std::path::Path;
    use vak::sandbox::SkillRegistry;

    /// Grows its memory by 2 MiB, then answers `true`. A failed grow traps.
    const GROW_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (data (i32.const 4) "true")
  (func (export "alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "execute") (param i32 i32) (result i32)
    (if (i32.eq (memory.grow (i32.const 32)) (i32.const -1))
      (then unreachable))
    (i32.store (i32.const 0) (i32.const 4))
    (i32.const 0)))
"#;

    /// A kernel whose only skill is `grow`, its manifest carrying
    /// `permissions`, and the kernel's limit at `kernel_mb`.
    async fn kernel(dir: &Path, permissions: &str, kernel_mb: u64) -> Kernel {
        std::fs::write(dir.join("grow.wat"), GROW_WAT).unwrap();
        let manifest = dir.join("grow.yaml");
        std::fs::write(
            &manifest,
            format!(
                "name: grow\nversion: \"1.0.0\"\ndescription: grows memory\n\
                 input_schema: {{type: object}}\noutput_schema: {{type: object}}\n\
                 wasm_path: grow.wat\n{permissions}"
            ),
        )
        .unwrap();
        let mut registry = SkillRegistry::new_permissive_dev(dir.to_path_buf());
        registry.load_skill(&manifest).unwrap();
        let mut config = KernelConfig::default();
        config.security.allowed_tools.push("grow".to_string());
        config.resources.max_memory_mb = kernel_mb;
        Kernel::builder(config)
            .with_skill_registry(registry)
            .build()
            .await
            .unwrap()
    }

    async fn run(kernel: &Kernel, request: ToolRequest) -> Result<serde_json::Value, String> {
        match kernel
            .execute(&AgentId::new(), &SessionId::new(), request)
            .await
        {
            Ok(response) if response.success => Ok(response.result.unwrap()),
            Ok(response) => Err(response.error.unwrap_or_default()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn grow() -> ToolRequest {
        ToolRequest::new("grow", serde_json::json!({}))
    }

    #[tokio::test]
    async fn a_skill_runs_within_every_limit() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = kernel(dir.path(), "", 128).await;
        assert_eq!(run(&kernel, grow()).await, Ok(serde_json::json!(true)));
        let roomy = grow().with_memory_limit(8 * MIB);
        assert_eq!(run(&kernel, roomy).await, Ok(serde_json::json!(true)));
    }

    #[tokio::test]
    async fn a_tighter_call_limit_stops_a_skill() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = kernel(dir.path(), "", 128).await;
        let tight = grow().with_memory_limit(MIB);
        assert!(run(&kernel, tight).await.is_err());
    }

    #[tokio::test]
    async fn a_call_cannot_raise_the_kernels_limit() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = kernel(dir.path(), "", 1).await;
        let asks_more = grow().with_memory_limit(1024 * MIB);
        assert!(run(&kernel, asks_more).await.is_err());
    }

    #[tokio::test]
    async fn the_manifests_limit_holds() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = kernel(dir.path(), "permissions: {max_memory_mb: 1}\n", 128).await;
        assert!(run(&kernel, grow()).await.is_err());
        let asks_more = grow().with_memory_limit(64 * MIB);
        assert!(run(&kernel, asks_more).await.is_err());
    }
}
