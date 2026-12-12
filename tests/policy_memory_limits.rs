//! Memory limits set by policy rules, through `Kernel::execute`.
//!
//! A YAML permit rule takes `memory_limit_bytes`, and a Cedar permit policy
//! takes `@memory_limit_bytes("…")`. These fail if a WASM skill stops being
//! held to the smallest of the policy's, the call's and the kernel's limits,
//! if the order of the rules changes which limit holds, if a limit on a
//! `forbid` loads, or if a built-in runs under a limit it can't be held to.

use vak::kernel::types::{AgentId, KernelError, PolicyDecision, SessionId, ToolRequest};
use vak::kernel::{Kernel, KernelConfig};
use vak::policy::enforcer::{parse_policy_set, Action, CedarEnforcer, Principal, Resource};

const MIB: u64 = 1024 * 1024;

/// A YAML policy permitting every tool, with `limit` on the rule if given,
/// and a second permit for every tool with `other` if given.
fn yaml(limit: Option<u64>, other: Option<u64>) -> String {
    let mut text = String::from("version: \"1.0\"\nrules:\n");
    for (id, limit) in [("first", limit), ("second", other)] {
        text.push_str(&format!(
            "  - id: \"{id}\"\n    effect: \"permit\"\n    principal: \"Agent::*\"\n    \
             action: \"Action::\\\"Tool::execute\\\"\"\n    resource: \"Tool::*\"\n"
        ));
        if let Some(limit) = limit {
            text.push_str(&format!("    memory_limit_bytes: {limit}\n"));
        }
    }
    text
}

async fn enforcer_limit(text: &str) -> Option<u64> {
    let enforcer = CedarEnforcer::with_defaults().unwrap();
    enforcer.load_policies_from_str(text).await.unwrap();
    let decision = enforcer
        .authorize(
            &Principal::agent("a"),
            &Action::tool_execute(),
            &Resource::tool("grow"),
            None,
        )
        .await
        .unwrap();
    assert!(decision.is_allowed(), "{decision:?}");
    decision.memory_limit_bytes
}

#[tokio::test]
async fn the_smallest_rule_limit_holds_in_either_order() {
    assert_eq!(enforcer_limit(&yaml(None, None)).await, None);
    assert_eq!(enforcer_limit(&yaml(Some(MIB), None)).await, Some(MIB));
    assert_eq!(enforcer_limit(&yaml(None, Some(MIB))).await, Some(MIB));
    assert_eq!(
        enforcer_limit(&yaml(Some(8 * MIB), Some(MIB))).await,
        Some(MIB)
    );
    assert_eq!(
        enforcer_limit(&yaml(Some(MIB), Some(8 * MIB))).await,
        Some(MIB)
    );
}

#[test]
fn a_forbid_rule_cannot_take_a_limit() {
    let text = "rules:\n  - id: \"no\"\n    effect: \"forbid\"\n    principal: \"*\"\n    \
                action: \"*\"\n    resource: \"*\"\n    memory_limit_bytes: 1024\n";
    let error = parse_policy_set(text).unwrap_err();
    assert!(error.to_string().contains("only a permit rule"), "{error}");
}

#[test]
fn the_decision_keeps_the_smaller_limit() {
    let decision = PolicyDecision::allow("ok")
        .with_memory_limit(8 * MIB)
        .with_memory_limit(MIB)
        .with_memory_limit(4 * MIB);
    assert_eq!(decision.memory_limit_bytes(), Some(MIB));
    let denied = PolicyDecision::Deny {
        reason: "no".to_string(),
        violated_policies: None,
    }
    .with_memory_limit(MIB);
    assert_eq!(denied.memory_limit_bytes(), None);
}

#[test]
fn an_allow_without_a_limit_reads_and_writes_as_before() {
    let decision: PolicyDecision =
        serde_json::from_value(serde_json::json!({"decision": "allow", "reason": "ok"})).unwrap();
    assert_eq!(decision, PolicyDecision::allow("ok"));
    let written = serde_json::to_value(&decision).unwrap();
    assert!(written.get("memory_limit_bytes").is_none(), "{written}");
}

/// A kernel whose policy is the YAML in `policy`.
async fn yaml_kernel(dir: &std::path::Path, policy: &str) -> KernelConfig {
    let path = dir.join("policy.yaml");
    std::fs::write(&path, policy).unwrap();
    let mut config = KernelConfig::default();
    config.policy.policy_paths = vec![path];
    config
}

#[tokio::test]
async fn a_built_in_under_a_policy_limit_is_refused_and_nothing_runs() {
    let dir = tempfile::tempdir().unwrap();
    let config = yaml_kernel(dir.path(), &yaml(Some(MIB), None)).await;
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
}

#[tokio::test]
async fn a_policy_without_a_limit_runs_built_ins_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let config = yaml_kernel(dir.path(), &yaml(None, None)).await;
    let kernel = Kernel::new(config).await.unwrap();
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

    /// A kernel whose only skill is `grow`, decided by `config`'s policy.
    async fn skill_kernel(dir: &Path, config: KernelConfig) -> Kernel {
        std::fs::write(dir.join("grow.wat"), GROW_WAT).unwrap();
        let manifest = dir.join("grow.yaml");
        std::fs::write(
            &manifest,
            "name: grow\nversion: \"1.0.0\"\ndescription: grows memory\n\
             input_schema: {type: object}\noutput_schema: {type: object}\n\
             wasm_path: grow.wat\n",
        )
        .unwrap();
        let mut registry = SkillRegistry::new_permissive_dev(dir.to_path_buf());
        registry.load_skill(&manifest).unwrap();
        Kernel::builder(config)
            .with_skill_registry(registry)
            .build()
            .await
            .unwrap()
    }

    async fn runs(kernel: &Kernel, request: ToolRequest) -> bool {
        let response = kernel
            .execute(&AgentId::new(), &SessionId::new(), request)
            .await
            .unwrap();
        response.success
    }

    fn grow() -> ToolRequest {
        ToolRequest::new("grow", serde_json::json!({}))
    }

    #[tokio::test]
    async fn a_yaml_rule_limit_holds() {
        let dir = tempfile::tempdir().unwrap();
        let roomy = yaml_kernel(dir.path(), &yaml(Some(8 * MIB), None)).await;
        let kernel = skill_kernel(dir.path(), roomy).await;
        assert!(runs(&kernel, grow()).await);
        // The call's own limit is tighter, so it holds.
        assert!(!runs(&kernel, grow().with_memory_limit(MIB)).await);

        let dir = tempfile::tempdir().unwrap();
        let tight = yaml_kernel(dir.path(), &yaml(Some(MIB), None)).await;
        let kernel = skill_kernel(dir.path(), tight).await;
        assert!(!runs(&kernel, grow()).await);
        // A call can't raise the policy's limit.
        assert!(!runs(&kernel, grow().with_memory_limit(64 * MIB)).await);
        // The decision on record names the limit.
        let log = kernel.get_audit_log().await;
        assert_eq!(log[0].decision.memory_limit_bytes(), Some(MIB));
    }

    #[cfg(feature = "cedar")]
    #[tokio::test]
    async fn a_cedar_annotation_limit_holds() {
        use vak::kernel::PolicyFormat;
        let write = |dir: &Path, limit: u64| {
            let path = dir.join("grow.cedar");
            std::fs::write(
                &path,
                format!(
                    "@id(\"grow\")\n@memory_limit_bytes(\"{limit}\")\n\
                     permit (principal, action in Vak::Action::\"call\", resource == Vak::Tool::\"grow\");\n"
                ),
            )
            .unwrap();
            let mut config = KernelConfig::default();
            config.policy.format = PolicyFormat::Cedar;
            config.policy.policy_paths = vec![path];
            config
        };

        let dir = tempfile::tempdir().unwrap();
        let kernel = skill_kernel(dir.path(), write(dir.path(), 8 * MIB)).await;
        assert_eq!(kernel.policy_decision_point().name(), "cedar");
        assert!(runs(&kernel, grow()).await);

        let dir = tempfile::tempdir().unwrap();
        let kernel = skill_kernel(dir.path(), write(dir.path(), MIB)).await;
        assert!(!runs(&kernel, grow()).await);
    }
}

#[cfg(feature = "cedar")]
mod cedar {
    use vak::policy::cedar::{CedarPolicyError, CedarPolicySet, VAK_SCHEMA};

    fn load(policies: &str) -> Result<CedarPolicySet, CedarPolicyError> {
        CedarPolicySet::from_sources(VAK_SCHEMA, &[("test".to_string(), policies.to_string())])
    }

    #[test]
    fn a_forbid_policy_cannot_take_a_limit() {
        let error = load(
            "permit (principal, action, resource);\n\
             @memory_limit_bytes(\"1024\")\nforbid (principal, action, resource);\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("only a permit"), "{error}");
    }

    #[test]
    fn a_limit_must_be_a_number_of_bytes() {
        let error = load("@memory_limit_bytes(\"1 MiB\")\npermit (principal, action, resource);\n")
            .unwrap_err();
        assert!(error.to_string().contains("not a whole number"), "{error}");
    }
}
