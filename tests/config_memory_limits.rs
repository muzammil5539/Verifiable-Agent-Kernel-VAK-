//! Memory limits from configuration: `security.tool_memory_limit_bytes`.
//!
//! These fail if the setting stops applying under every kind of policy, if a
//! policy rule can loosen it, if the smallest matching limit stops holding,
//! if a bad pattern or a limit of 0 loads, or if a built-in runs under a
//! limit it can't be held to.

use std::collections::BTreeMap;
use std::sync::Arc;

use vak::kernel::ports::{PolicyDecisionPoint, PolicyRequest};
use vak::kernel::types::{AgentId, KernelError, PolicyDecision, SessionId, ToolRequest};
use vak::kernel::{DenyAll, Kernel, KernelConfig, MemoryLimits};

const MIB: u64 = 1024 * 1024;

fn limits(entries: &[(&str, u64)]) -> BTreeMap<String, u64> {
    entries
        .iter()
        .map(|(pattern, bytes)| ((*pattern).to_string(), *bytes))
        .collect()
}

/// A decision point that allows everything, with no limit.
#[derive(Debug)]
struct AllowAll;

#[async_trait::async_trait]
impl PolicyDecisionPoint for AllowAll {
    async fn decide(&self, _: &PolicyRequest<'_>) -> PolicyDecision {
        PolicyDecision::allow("all")
    }

    fn name(&self) -> &str {
        "allow-all"
    }
}

#[tokio::test]
async fn the_smallest_matching_limit_is_added_to_allows_only() {
    let table = limits(&[
        ("scrape_*", 8 * MIB),
        ("scrape_web", MIB),
        ("*_pdf", 4 * MIB),
    ]);
    let point = MemoryLimits::wrap(table.clone(), Arc::new(AllowAll));
    let agent = AgentId::new();
    let decide = |tool: &str| {
        let request = ToolRequest::new(tool, serde_json::json!({}));
        let point = point.clone();
        async move { point.decide(&PolicyRequest::new(&agent, &request)).await }
    };
    assert_eq!(decide("scrape_web").await.memory_limit_bytes(), Some(MIB));
    assert_eq!(
        decide("scrape_db").await.memory_limit_bytes(),
        Some(8 * MIB)
    );
    assert_eq!(
        decide("scrape_pdf").await.memory_limit_bytes(),
        Some(4 * MIB)
    );
    assert_eq!(decide("echo").await.memory_limit_bytes(), None);
    assert_eq!(point.name(), "allow-all");

    let denied = MemoryLimits::wrap(table, Arc::new(DenyAll::new("no")));
    let request = ToolRequest::new("scrape_web", serde_json::json!({}));
    let decision = denied.decide(&PolicyRequest::new(&agent, &request)).await;
    assert!(decision.is_denied());
    assert_eq!(decision.memory_limit_bytes(), None);
}

#[test]
fn a_bad_pattern_or_a_zero_limit_is_refused() {
    let mut config = KernelConfig::default();
    config.security.tool_memory_limit_bytes = limits(&[("scrape_*", MIB)]);
    assert!(config.validate().is_ok());
    for bad in [limits(&[("scr*pe", MIB)]), limits(&[("scrape_*", 0)])] {
        config.security.tool_memory_limit_bytes = bad;
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("security.tool_memory_limit_bytes"),
            "{error}"
        );
    }
}

#[test]
fn a_config_file_reads_the_setting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vak.yaml");
    std::fs::write(
        &path,
        "security:\n  tool_memory_limit_bytes:\n    \"scrape_*\": 16777216\n",
    )
    .unwrap();
    let config = KernelConfig::from_file(&path).unwrap();
    assert_eq!(
        config.security.tool_memory_limit_bytes,
        limits(&[("scrape_*", 16 * MIB)])
    );
    std::fs::write(
        &path,
        "security:\n  tool_memory_limit_bytes:\n    \"scrape_*\": 0\n",
    )
    .unwrap();
    assert!(KernelConfig::from_file(&path).is_err());
}

#[tokio::test]
async fn a_built_in_under_a_configured_limit_is_refused_and_nothing_runs() {
    let mut config = KernelConfig::default();
    config.security.tool_memory_limit_bytes = limits(&[("echo", MIB)]);
    let kernel = Kernel::new(config).await.unwrap();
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
            if policy_id == "kernel.memory_limit" && reason.contains("nothing ran")),
        "{error}"
    );
    let log = kernel.get_audit_log().await;
    assert_eq!(log.len(), 1);
    assert!(log[0].decision.is_denied());
    assert!(
        log[0].outcome.is_none(),
        "the refusal is recorded, not a run"
    );

    // A built-in no pattern names runs as before.
    let response = kernel
        .execute(
            &AgentId::new(),
            &SessionId::new(),
            ToolRequest::new(
                "calculator",
                serde_json::json!({"operation": "add", "operands": [1, 2]}),
            ),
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

    /// A kernel whose only skill is `grow`, with `configured` as
    /// `security.tool_memory_limit_bytes`, decided by the config allowlist,
    /// or by a YAML rule permitting every tool under `rule_limit` if given.
    async fn kernel(
        configured: &[(&str, u64)],
        rule_limit: Option<u64>,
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

        let mut config = KernelConfig::default();
        config.security.allowed_tools.push("grow".to_string());
        config.security.tool_memory_limit_bytes = limits(configured);
        if let Some(limit) = rule_limit {
            let policy = path.join("policy.yaml");
            std::fs::write(
                &policy,
                format!(
                    "version: \"1.0\"\nrules:\n  - id: \"all\"\n    effect: \"permit\"\n    \
                     principal: \"Agent::*\"\n    action: \"Action::\\\"Tool::execute\\\"\"\n    \
                     resource: \"Tool::*\"\n    memory_limit_bytes: {limit}\n"
                ),
            )
            .unwrap();
            config.policy.policy_paths = vec![policy];
        }
        let kernel = Kernel::builder(config)
            .with_skill_registry(registry)
            .build()
            .await
            .unwrap();
        (kernel, dir)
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
    async fn a_configured_limit_holds_under_the_config_allowlist() {
        let (roomy, _dir) = kernel(&[("grow", 8 * MIB)], None).await;
        assert_eq!(roomy.policy_decision_point().name(), "config");
        assert!(runs(&roomy, grow()).await);
        assert!(!runs(&roomy, grow().with_memory_limit(MIB)).await);

        let (tight, _dir) = kernel(&[("gr*", 8 * MIB), ("grow", MIB)], None).await;
        assert!(!runs(&tight, grow()).await);
        // A call can't raise it.
        assert!(!runs(&tight, grow().with_memory_limit(64 * MIB)).await);
        // The decision on record names the limit.
        let log = tight.get_audit_log().await;
        assert_eq!(log[0].decision.memory_limit_bytes(), Some(MIB));
    }

    #[tokio::test]
    async fn a_policy_rule_can_tighten_a_configured_limit_but_not_loosen_it() {
        let (loose_rule, _dir) = kernel(&[("grow", MIB)], Some(8 * MIB)).await;
        assert!(!runs(&loose_rule, grow()).await);
        let (tight_rule, _dir) = kernel(&[("grow", 8 * MIB)], Some(MIB)).await;
        assert!(!runs(&tight_rule, grow()).await);
        let (both_roomy, _dir) = kernel(&[("grow", 8 * MIB)], Some(8 * MIB)).await;
        assert!(runs(&both_roomy, grow()).await);
    }
}
