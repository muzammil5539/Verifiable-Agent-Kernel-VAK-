//! A mistyped YAML rule must fail to load or deny, never quietly permit.

use vak::policy::enforcer::{
    forbid_rule, parse_policy_set, permit_rule, Action, CedarEnforcer, EnforcerConfig, Principal,
    Resource,
};

const PERMIT_ALL: &str = r#"rules:
  - id: "permit-all"
    effect: "permit"
    principal: "*"
    action: "*"
    resource: "*"
"#;

/// `PERMIT_ALL` followed by one forbid rule over `resource` with `extra` lines.
fn with_forbid(effect: &str, resource: &str, extra: &str) -> String {
    format!(
        "{PERMIT_ALL}  - id: \"block\"\n    effect: '{effect}'\n    principal: \"*\"\n    \
         action: \"*\"\n    resource: '{resource}'\n{extra}"
    )
}

/// The same rule with one condition.
fn with_condition(condition: &str) -> String {
    with_forbid(
        "forbid",
        "*",
        &format!(
            "    conditions:\n      - '{}'\n",
            condition.replace('\'', "''")
        ),
    )
}

async fn load(yaml: &str) -> CedarEnforcer {
    let enforcer = CedarEnforcer::new(EnforcerConfig::default()).unwrap();
    enforcer.load_policies_from_str(yaml).await.unwrap();
    enforcer
}

async fn allows(
    enforcer: &CedarEnforcer,
    principal: &Principal,
    action: Action,
    resource: Resource,
) -> bool {
    enforcer
        .authorize(principal, &action, &resource, None)
        .await
        .unwrap()
        .is_allowed()
}

async fn may_run(enforcer: &CedarEnforcer, tool: &str) -> bool {
    let agent = Principal::agent("a");
    allows(
        enforcer,
        &agent,
        Action::tool_execute(),
        Resource::tool(tool),
    )
    .await
}

#[test]
fn unknown_effects_do_not_load() {
    for effect in ["deny", "Forbid", "allow", "Permit", "forbid "] {
        let error = parse_policy_set(&with_forbid(effect, "*", "")).unwrap_err();
        assert!(error.to_string().contains("effect"), "{effect}: {error}");
    }
}

#[test]
fn misspelt_keys_do_not_load() {
    let rule_key = with_forbid("forbid", "*", "    condition:\n      - \"1 == 2\"\n");
    assert!(parse_policy_set(&rule_key).is_err());
    let set_key = format!("rule: []\n{PERMIT_ALL}");
    assert!(parse_policy_set(&set_key).is_err());
}

#[test]
fn conditions_the_enforcer_cannot_read_do_not_load() {
    for condition in [
        "principal.a == 1 && principal.b == 2",
        "principal.a == 1 || principal.b == 2",
        "principal.a == \"x\" || principal.b == \"y\"",
        "1 < principal.a < 3",
        "principal.role == analyst",
        "principal.role = \"analyst\"",
        "principal.role == \"analyst",
        "principal.a b == 1",
        "",
    ] {
        assert!(
            parse_policy_set(&with_condition(condition)).is_err(),
            "{condition:?} loaded"
        );
    }
}

#[test]
fn operators_inside_quotes_are_text() {
    for condition in [
        "principal.note == \"a && b\"",
        "principal.note != \">= 2\"",
        "\"x||y\" == principal.note",
    ] {
        parse_policy_set(&with_condition(condition)).unwrap();
    }
}

#[tokio::test]
async fn comparing_different_types_fails_closed() {
    // The forbid's attribute is the string "true", the rule compares a bool.
    let forbid = load(&with_condition("principal.banned == true")).await;
    let banned = Principal::agent("a").with_attribute("banned", "true");
    assert!(
        !allows(
            &forbid,
            &banned,
            Action::tool_execute(),
            Resource::tool("t")
        )
        .await
    );

    // And a permit guarded by `!=` doesn't grant on the same mistake.
    let permit = load(
        "rules:\n  - id: p\n    effect: permit\n    principal: \"*\"\n    action: \"*\"\n    \
         resource: \"*\"\n    conditions:\n      - \"principal.banned != true\"\n",
    )
    .await;
    assert!(
        !allows(
            &permit,
            &banned,
            Action::tool_execute(),
            Resource::tool("t")
        )
        .await
    );
    let clean = Principal::agent("a").with_attribute("banned", false);
    assert!(allows(&permit, &clean, Action::tool_execute(), Resource::tool("t")).await);
}

#[tokio::test]
async fn whole_and_decimal_numbers_compare_by_value() {
    let enforcer = load(&with_condition("principal.level == 2")).await;
    let level = Principal::agent("a").with_attribute("level", 2.0);
    assert!(
        !allows(
            &enforcer,
            &level,
            Action::tool_execute(),
            Resource::tool("t")
        )
        .await
    );
}

#[tokio::test]
async fn quoted_wildcards_match() {
    for (pattern, tool) in [
        ("Tool::\"calc*\"", "calculator"),
        ("Tool::\"*ator\"", "calculator"),
        ("Tool::\"*cul*\"", "calculator"),
        ("Tool::\"calc*", "calculator"),
    ] {
        let enforcer = load(&with_forbid("forbid", pattern, "")).await;
        assert!(!may_run(&enforcer, tool).await, "{pattern} missed {tool}");
        assert!(may_run(&enforcer, "echo").await, "{pattern} took echo");
    }
}

#[tokio::test]
async fn a_rule_added_in_code_with_an_unknown_effect_forbids() {
    let enforcer = load(PERMIT_ALL).await;
    let mut rule = forbid_rule("typo", "*", "*", "*");
    rule.effect = "deny".to_string();
    enforcer.add_rule(rule).await;
    enforcer.add_rule(permit_rule("p", "*", "*", "*")).await;
    assert!(!may_run(&enforcer, "echo").await);
}

#[tokio::test]
async fn shipped_default_policy_blocks_secrets_and_climbing_paths() {
    let enforcer = CedarEnforcer::new(EnforcerConfig::default()).unwrap();
    enforcer
        .load_policies("policies/default_policies.yaml")
        .await
        .unwrap();
    let agent = Principal::agent("a");
    let read = |path: &str| allows(&enforcer, &agent, Action::file_read(), Resource::file(path));

    assert!(read("/tmp/notes.txt").await);
    assert!(read("/home/u/notes.txt").await);
    for path in [
        "/home/u/.env",
        "/home/u/app/secrets.json",
        "/home/u/.ssh/id_rsa",
        "/home/u/.aws/credentials",
        "/tmp/../etc/shadow",
        "/etc/shadow",
    ] {
        assert!(!read(path).await, "read {path}");
    }
}
