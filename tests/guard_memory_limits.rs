//! Memory limits set by guards, through `Kernel::execute`.
//!
//! A guard answers `GuardVerdict::Limit` to let a call through under a
//! memory limit. These fail if a WASM skill stops being held to the smallest
//! of the call's, the policy's and every guard's limit, if a limit stops
//! counting as a pass toward `policy.min_assurance`, or if a built-in runs
//! under a guard limit it can't be held to.

use std::sync::Arc;

use vak::kernel::types::{AgentId, KernelError, SessionId, ToolRequest};
use vak::kernel::{Assurance, FunctionGuard, GuardVerdict, Kernel, KernelConfig};

const MIB: u64 = 1024 * 1024;

/// A YAML policy permitting every tool, with `limit` on the rule if given.
fn policy(dir: &std::path::Path, limit: Option<u64>) -> KernelConfig {
    let mut text = String::from(
        "version: \"1.0\"\nrules:\n  - id: \"all\"\n    effect: \"permit\"\n    \
         principal: \"Agent::*\"\n    action: \"Action::\\\"Tool::execute\\\"\"\n    \
         resource: \"Tool::*\"\n",
    );
    if let Some(limit) = limit {
        text.push_str(&format!("    memory_limit_bytes: {limit}\n"));
    }
    let path = dir.join("policy.yaml");
    std::fs::write(&path, text).unwrap();
    let mut config = KernelConfig::default();
    config.policy.policy_paths = vec![path];
    config
}

/// A guard called `name` that limits calls to `tool` to `bytes` and
/// abstains on every other call.
fn limiter(name: &str, tool: &'static str, bytes: u64) -> Arc<FunctionGuard> {
    Arc::new(FunctionGuard::new(name, Assurance::Checked, move |req| {
        if req.request.tool_name == tool {
            GuardVerdict::limit(bytes, "large inputs")
        } else {
            GuardVerdict::Abstain
        }
    }))
}

#[tokio::test]
async fn a_built_in_under_a_guard_limit_is_refused_and_nothing_runs() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Kernel::builder(policy(dir.path(), None))
        .with_guard(limiter("sizer", "echo", MIB))
        .build()
        .await
        .unwrap();
    let error = kernel
        .execute(
            &AgentId::new(),
            &SessionId::new(),
            ToolRequest::new("echo", serde_json::json!({"x": 1})),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&error, KernelError::PolicyViolation { policy_id, reason }
            if policy_id == "kernel.memory_limit"
                && reason.contains("guard 'sizer'")
                && reason.contains("nothing ran")),
        "{error}"
    );
    let log = kernel.get_audit_log().await;
    assert_eq!(log.len(), 1);
    assert!(log[0].decision.is_denied());
    assert!(
        log[0].outcome.is_none(),
        "the refusal is recorded, not a run"
    );
    let checks = log[0]
        .guards
        .as_ref()
        .expect("the guard's verdict is recorded");
    assert_eq!(
        checks.checks[0].verdict,
        GuardVerdict::limit(MIB, "large inputs")
    );
}

#[tokio::test]
async fn a_guard_that_limits_another_tool_leaves_built_ins_alone() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Kernel::builder(policy(dir.path(), None))
        .with_guard(limiter("sizer", "grow", MIB))
        .build()
        .await
        .unwrap();
    let response = kernel
        .execute(
            &AgentId::new(),
            &SessionId::new(),
            ToolRequest::new("echo", serde_json::json!({"x": 1})),
        )
        .await
        .unwrap();
    assert!(response.success);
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

    /// A kernel whose only skill is `grow`, with a policy limit of
    /// `policy_limit` if given, and with each guard limiting `grow`.
    async fn kernel(
        policy_limit: Option<u64>,
        guards: &[(&str, u64)],
    ) -> (Kernel, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path: &Path = dir.path();
        std::fs::write(path.join("grow.wat"), GROW_WAT).unwrap();
        let manifest = path.join("grow.yaml");
        std::fs::write(
            &manifest,
            "name: grow\nversion: \"1.0.0\"\ndescription: grows memory\n\
             input_schema: {type: object}\noutput_schema: {type: object}\n\
             wasm_path: grow.wat\n",
        )
        .unwrap();
        let mut registry = SkillRegistry::new_permissive_dev(path.to_path_buf());
        registry.load_skill(&manifest).unwrap();
        let mut builder = Kernel::builder(policy(path, policy_limit)).with_skill_registry(registry);
        for (name, bytes) in guards {
            builder = builder.with_guard(limiter(name, "grow", *bytes));
        }
        (builder.build().await.unwrap(), dir)
    }

    async fn runs(kernel: &Kernel, request: ToolRequest) -> bool {
        kernel
            .execute(&AgentId::new(), &SessionId::new(), request)
            .await
            .unwrap()
            .success
    }

    fn grow() -> ToolRequest {
        ToolRequest::new("grow", serde_json::json!({}))
    }

    #[tokio::test]
    async fn a_guard_limit_holds() {
        let (roomy, _dir) = kernel(None, &[("sizer", 8 * MIB)]).await;
        assert!(runs(&roomy, grow()).await);
        // The call's own limit is tighter, so it holds.
        assert!(!runs(&roomy, grow().with_memory_limit(MIB)).await);

        let (tight, _dir) = kernel(None, &[("sizer", MIB)]).await;
        assert!(!runs(&tight, grow()).await);
        // A call can't raise a guard's limit.
        assert!(!runs(&tight, grow().with_memory_limit(64 * MIB)).await);
        // The guard's verdict on record names the limit.
        let log = tight.get_audit_log().await;
        let checks = log[0].guards.as_ref().unwrap();
        assert_eq!(checks.memory_limit(), Some((MIB, "sizer")));
    }

    #[tokio::test]
    async fn the_smallest_of_the_policy_and_guard_limits_holds() {
        // A guard can't loosen the policy's limit.
        let (kernel_a, _dir) = kernel(Some(MIB), &[("sizer", 8 * MIB)]).await;
        assert!(!runs(&kernel_a, grow()).await);
        // Nor can the policy loosen a guard's.
        let (kernel_b, _dir) = kernel(Some(8 * MIB), &[("sizer", MIB)]).await;
        assert!(!runs(&kernel_b, grow()).await);
        // Of two guards, the tighter holds, whichever runs first.
        let (kernel_c, _dir) = kernel(None, &[("a", 8 * MIB), ("b", MIB)]).await;
        assert!(!runs(&kernel_c, grow()).await);
        let (kernel_d, _dir) = kernel(None, &[("a", MIB), ("b", 8 * MIB)]).await;
        assert!(!runs(&kernel_d, grow()).await);
        let (kernel_e, _dir) = kernel(Some(8 * MIB), &[("a", 8 * MIB), ("b", 8 * MIB)]).await;
        assert!(runs(&kernel_e, grow()).await);
    }

    #[tokio::test]
    async fn a_limit_counts_as_a_pass_toward_min_assurance() {
        let (_, dir) = kernel(None, &[]).await;
        let skills = |config: KernelConfig| async {
            let mut registry = SkillRegistry::new_permissive_dev(dir.path().to_path_buf());
            registry.load_skill(&dir.path().join("grow.yaml")).unwrap();
            Kernel::builder(config)
                .with_skill_registry(registry)
                .with_guard(limiter("sizer", "grow", 8 * MIB))
        };
        let mut config = policy(dir.path(), None);
        config
            .policy
            .min_assurance
            .insert("grow".to_string(), Assurance::Checked);
        let kernel = skills(config.clone()).await.build().await.unwrap();
        assert!(runs(&kernel, grow()).await);

        config
            .policy
            .min_assurance
            .insert("grow".to_string(), Assurance::Enforced);
        let kernel = skills(config).await.build().await.unwrap();
        let error = kernel
            .execute(&AgentId::new(), &SessionId::new(), grow())
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("policy.min_assurance"),
            "{error}"
        );
    }
}
