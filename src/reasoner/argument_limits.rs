//! Per-tool argument limits, checked in Rust on the kernel's call path
//! (docs/adr/0025).
//!
//! An operator lists, in a YAML or JSON file, the limits each high-risk
//! tool's arguments must meet: "`transfer_funds` moves less than 10 000",
//! "`shell_execute` runs only these commands". [`ArgumentLimitGuard`] checks
//! every call to a listed tool against them with [`ConstraintVerifier`], the
//! pure-Rust evaluator of the constraint language in
//! [`verifier`](super::verifier). No solver is involved: the call's
//! arguments are concrete values, and checking a limit against one input is
//! evaluation, not proof (finding V2 in `docs/status.md`).
//!
//! The guard's assurance is `checked`. A call that meets every limit listed
//! for its tool passes, which satisfies a `checked` floor in
//! `policy.min_assurance`; one that breaks a limit, or lacks a field a limit
//! reads, is denied; a tool the file doesn't list is left to the other
//! guards.
//!
//! ```yaml
//! tools:
//!   - tool: transfer_funds
//!     constraints:
//!       - name: amount_cap
//!         type: BETWEEN
//!         field: amount
//!         min: 1
//!         max: 9999
//!       - name: known_currency
//!         type: IN
//!         field: currency
//!         values: [USD, EUR]
//!   - tool: "shell_*"
//!     constraints:
//!       - name: no_rm
//!         type: NOT_IN
//!         field: command
//!         values: [rm, dd, mkfs]
//! ```

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::verifier::{
    Constraint, ConstraintKind, ConstraintValue, ConstraintVerifier, FormalVerifier,
};
use crate::kernel::guard::{
    tool_pattern_matches, validate_tool_pattern, Assurance, Guard, GuardRequest, GuardVerdict,
};

/// The largest limits file the kernel reads, in bytes.
pub const MAX_LIMITS_FILE_BYTES: u64 = 1024 * 1024;

/// The field a `FORBIDDEN` constraint reads.
const RESOURCE_FIELD: &str = "resource";

/// A file of argument limits: the tools it covers and their constraints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentLimits {
    /// The file format's version. Only `"1.0"` exists.
    #[serde(default = "default_version")]
    pub version: String,

    /// What the limits are for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// The tools with limits, each with its constraints.
    pub tools: Vec<ToolLimits>,
}

/// The limits on one tool's arguments.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolLimits {
    /// The tool: `*`, `prefix*`, `*suffix` or an exact name, as in
    /// `policy.min_assurance`. Every entry that matches a call applies.
    pub tool: String,

    /// Why these limits exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// The constraints the tool's arguments must all meet. A field is a key
    /// of the arguments object; `a.b` reads key `b` of the object at `a`.
    pub constraints: Vec<Constraint>,
}

fn default_version() -> String {
    "1.0".to_string()
}

impl ArgumentLimits {
    /// Reads and checks a limits file (YAML, which includes JSON).
    ///
    /// # Errors
    ///
    /// A message if the file can't be read, is larger than
    /// [`MAX_LIMITS_FILE_BYTES`], doesn't parse, or fails the checks [`Self::from_yaml`] makes.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let size = std::fs::metadata(path)
            .map_err(|e| format!("can't read {}: {e}", path.display()))?
            .len();
        if size > MAX_LIMITS_FILE_BYTES {
            return Err(format!(
                "{} is {size} bytes; the most read is {MAX_LIMITS_FILE_BYTES}",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("can't read {}: {e}", path.display()))?;
        Self::from_yaml(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Parses and checks limits from YAML or JSON text.
    ///
    /// # Errors
    ///
    /// A message if the text doesn't parse, or if the version is unknown, the file
    /// lists no tools, a tool pattern is malformed, a tool has no enabled
    /// constraint, or a constraint is malformed.
    pub fn from_yaml(text: &str) -> Result<Self, String> {
        let mut limits: Self = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
        limits.prepare()?;
        Ok(limits)
    }

    /// Checks the limits, drops the constraints marked `enabled: false`, and
    /// writes whole-number floats in them as integers.
    ///
    /// # Errors
    ///
    /// A message if the version is unknown, the file lists no tools, a tool
    /// pattern is malformed, a tool has no enabled constraint, or a
    /// constraint is malformed (a non-numeric bound, an invalid regex, an
    /// `enabled: false` inside another constraint, an empty field name).
    fn prepare(&mut self) -> Result<(), String> {
        if self.version != "1.0" {
            return Err(format!(
                "version '{}' isn't known; use \"1.0\"",
                self.version
            ));
        }
        if self.tools.is_empty() {
            return Err("tools is empty, so the file checks nothing".to_string());
        }
        let verifier = ConstraintVerifier::new();
        for entry in &mut self.tools {
            validate_tool_pattern(&entry.tool)?;
            entry.constraints.retain(|c| c.enabled);
            if entry.constraints.is_empty() {
                return Err(format!(
                    "tool '{}' has no enabled constraint, so its calls would pass unchecked",
                    entry.tool
                ));
            }
            for constraint in &mut entry.constraints {
                check_nested(constraint, true)
                    .and_then(|()| {
                        verifier
                            .validate_constraint(constraint)
                            .map_err(|e| e.to_string())
                    })
                    .map_err(|e| format!("tool '{}', '{}': {e}", entry.tool, constraint.name))?;
                normalize_constraint(constraint);
            }
        }
        Ok(())
    }
}

/// Refuses what would make a constraint mean something other than it reads:
/// `enabled: false` below the top (the verifier counts a disabled inner
/// constraint as met, so `NOT` of one always fails and `OR` with one always
/// passes), and an empty field name.
fn check_nested(constraint: &Constraint, top: bool) -> Result<(), String> {
    if !top && !constraint.enabled {
        return Err(format!(
            "'{}' sets enabled: false inside another constraint; only a top-level constraint can be turned off",
            constraint.name
        ));
    }
    let mut fields = BTreeSet::new();
    fields_read(&constraint.kind, &mut fields);
    if fields.iter().any(|f| f.is_empty()) {
        return Err("a field name can't be empty".to_string());
    }
    match &constraint.kind {
        ConstraintKind::And { constraints } | ConstraintKind::Or { constraints } => {
            if constraints.is_empty() {
                return Err(format!(
                    "'{}' has no constraints inside it",
                    constraint.name
                ));
            }
            constraints.iter().try_for_each(|c| check_nested(c, false))
        }
        ConstraintKind::Not { constraint } => check_nested(constraint, false),
        ConstraintKind::Implies {
            condition,
            consequence,
        } => check_nested(condition, false).and_then(|()| check_nested(consequence, false)),
        _ => Ok(()),
    }
}

/// Every argument field `kind` reads, nested constraints included.
fn fields_read(kind: &ConstraintKind, fields: &mut BTreeSet<String>) {
    match kind {
        ConstraintKind::Equals { field, .. }
        | ConstraintKind::NotEquals { field, .. }
        | ConstraintKind::LessThan { field, .. }
        | ConstraintKind::LessThanOrEqual { field, .. }
        | ConstraintKind::GreaterThan { field, .. }
        | ConstraintKind::GreaterThanOrEqual { field, .. }
        | ConstraintKind::In { field, .. }
        | ConstraintKind::NotIn { field, .. }
        | ConstraintKind::Contains { field, .. }
        | ConstraintKind::Matches { field, .. }
        | ConstraintKind::Between { field, .. } => {
            fields.insert(field.clone());
        }
        ConstraintKind::Forbidden { .. } => {
            fields.insert(RESOURCE_FIELD.to_string());
        }
        ConstraintKind::And { constraints } | ConstraintKind::Or { constraints } => {
            for c in constraints {
                fields_read(&c.kind, fields);
            }
        }
        ConstraintKind::Not { constraint } => fields_read(&constraint.kind, fields),
        ConstraintKind::Implies {
            condition,
            consequence,
        } => {
            fields_read(&condition.kind, fields);
            fields_read(&consequence.kind, fields);
        }
    }
}

/// The largest integer an `f64` holds exactly.
const EXACT_IN_F64: f64 = 9_007_199_254_740_992.0;

/// Writes a whole-number float as an integer, so `0.0` and `0` compare
/// equal in `EQUALS`, `IN` and their negations. Without this, an argument
/// of `0.0` would slip past `NOT_EQUALS 0`.
fn normalize(value: &mut ConstraintValue) {
    match value {
        ConstraintValue::Float(f) if f.fract() == 0.0 && f.abs() <= EXACT_IN_F64 => {
            *value = ConstraintValue::Integer(*f as i64);
        }
        ConstraintValue::List(items) => items.iter_mut().for_each(normalize),
        _ => {}
    }
}

fn normalize_constraint(constraint: &mut Constraint) {
    match &mut constraint.kind {
        ConstraintKind::Equals { value, .. }
        | ConstraintKind::NotEquals { value, .. }
        | ConstraintKind::LessThan { value, .. }
        | ConstraintKind::LessThanOrEqual { value, .. }
        | ConstraintKind::GreaterThan { value, .. }
        | ConstraintKind::GreaterThanOrEqual { value, .. } => normalize(value),
        ConstraintKind::In { values, .. } | ConstraintKind::NotIn { values, .. } => {
            values.iter_mut().for_each(normalize);
        }
        ConstraintKind::Between { min, max, .. } => {
            normalize(min);
            normalize(max);
        }
        ConstraintKind::And { constraints } | ConstraintKind::Or { constraints } => {
            constraints.iter_mut().for_each(normalize_constraint);
        }
        ConstraintKind::Not { constraint } => normalize_constraint(constraint),
        ConstraintKind::Implies {
            condition,
            consequence,
        } => {
            normalize_constraint(condition);
            normalize_constraint(consequence);
        }
        ConstraintKind::Forbidden { .. }
        | ConstraintKind::Contains { .. }
        | ConstraintKind::Matches { .. } => {}
    }
}

/// A JSON value as a constraint value. `None` for `null` and for what the
/// constraint language can't hold (an object, or a list with one in it).
fn to_value(json: &serde_json::Value) -> Option<ConstraintValue> {
    let mut value = match json {
        serde_json::Value::Null | serde_json::Value::Object(_) => return None,
        serde_json::Value::Bool(b) => ConstraintValue::Boolean(*b),
        serde_json::Value::String(s) => ConstraintValue::String(s.clone()),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => ConstraintValue::Integer(i),
            None => ConstraintValue::Float(n.as_f64()?),
        },
        serde_json::Value::Array(items) => {
            ConstraintValue::List(items.iter().map(to_value).collect::<Option<Vec<_>>>()?)
        }
    };
    normalize(&mut value);
    Some(value)
}

/// The arguments as fields: each key, and `a.b` for key `b` of the object
/// at `a`. Only the fields in `wanted` are kept.
///
/// # Errors
///
/// A message if two keys spell the same field (`{"a.b": 1, "a": {"b": 2}}`),
/// since a limit on it could then read either.
fn fields_of(
    args: &serde_json::Map<String, serde_json::Value>,
    wanted: &BTreeSet<String>,
) -> Result<HashMap<String, ConstraintValue>, String> {
    fn walk(
        prefix: &str,
        object: &serde_json::Map<String, serde_json::Value>,
        wanted: &BTreeSet<String>,
        seen: &mut BTreeSet<String>,
        out: &mut HashMap<String, ConstraintValue>,
    ) -> Result<(), String> {
        for (key, value) in object {
            let field = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            // Only walk where a wanted field can be.
            let relevant = wanted
                .iter()
                .any(|w| w == &field || w.starts_with(&format!("{field}.")));
            if !relevant {
                continue;
            }
            if !seen.insert(field.clone()) {
                return Err(format!("two argument keys spell the field '{field}'"));
            }
            if let serde_json::Value::Object(inner) = value {
                walk(&field, inner, wanted, seen, out)?;
            } else if let Some(v) = to_value(value) {
                out.insert(field, v);
            }
        }
        Ok(())
    }

    let mut out = HashMap::new();
    walk("", args, wanted, &mut BTreeSet::new(), &mut out)?;
    Ok(out)
}

/// Checks each call to a listed tool against its argument limits, in Rust,
/// with no solver (docs/adr/0025).
///
/// Assurance `checked`: a call that meets every limit passes, one that
/// breaks a limit is denied, and a tool the limits don't list is left to the
/// other guards (abstain). It fails closed: arguments that aren't an object,
/// a field a limit reads that is missing, `null` or of the wrong type, or two
/// argument keys that spell the same field are all denied.
#[derive(Debug, Clone)]
pub struct ArgumentLimitGuard {
    limits: ArgumentLimits,
    verifier: ConstraintVerifier,
}

impl ArgumentLimitGuard {
    /// The guard's name, which a refusal's `policy_id` carries as
    /// `guard.argument_limits`.
    pub const NAME: &'static str = "argument_limits";

    /// A guard over `limits`.
    ///
    /// # Errors
    ///
    /// A message if the limits fail the checks [`ArgumentLimits::from_yaml`]
    /// makes.
    pub fn new(mut limits: ArgumentLimits) -> Result<Self, String> {
        limits.prepare()?;
        Ok(Self {
            limits,
            verifier: ConstraintVerifier::new(),
        })
    }

    /// A guard over the limits in the file at `path`.
    ///
    /// # Errors
    ///
    /// As [`ArgumentLimits::from_file`].
    pub fn from_file(path: &Path) -> Result<Self, String> {
        Ok(Self {
            limits: ArgumentLimits::from_file(path)?,
            verifier: ConstraintVerifier::new(),
        })
    }

    /// The limits the guard checks.
    #[must_use]
    pub fn limits(&self) -> &ArgumentLimits {
        &self.limits
    }

    /// The verdict on calling `tool` with `args`.
    #[must_use]
    pub fn decide(&self, tool: &str, args: &serde_json::Value) -> GuardVerdict {
        let constraints: Vec<&Constraint> = self
            .limits
            .tools
            .iter()
            .filter(|entry| tool_pattern_matches(&entry.tool, tool))
            .flat_map(|entry| entry.constraints.iter())
            .collect();
        if constraints.is_empty() {
            return GuardVerdict::Abstain;
        }
        let deny = |why: String| GuardVerdict::deny(format!("{}: {tool}: {why}", Self::NAME));

        let Some(args) = args.as_object() else {
            return deny("the arguments aren't an object, so no limit can be read".to_string());
        };
        let mut wanted = BTreeSet::new();
        for constraint in &constraints {
            fields_read(&constraint.kind, &mut wanted);
        }
        let context = match fields_of(args, &wanted) {
            Ok(context) => context,
            Err(why) => return deny(why),
        };
        // Every field a limit reads must be there. The verifier would deny a
        // missing one anyway, except for FORBIDDEN, which it counts as met.
        if let Some(missing) = wanted.iter().find(|f| !context.contains_key(*f)) {
            return deny(format!(
                "'{missing}' is missing or null, and a limit reads it"
            ));
        }

        for constraint in constraints {
            match self.verifier.verify(constraint, &context) {
                Ok(result) if result.is_satisfied() => {}
                // Not the verifier's explanation: it quotes the arguments,
                // and this reason goes into the audit log as it stands.
                Ok(_) => {
                    let mut read = BTreeSet::new();
                    fields_read(&constraint.kind, &mut read);
                    let read: Vec<String> = read.iter().map(|f| format!("'{f}'")).collect();
                    return deny(format!(
                        "'{}' is not met by {}",
                        constraint.name,
                        read.join(", ")
                    ));
                }
                Err(e) => return deny(format!("'{}': {e}", constraint.name)),
            }
        }
        GuardVerdict::Pass
    }
}

#[async_trait::async_trait]
impl Guard for ArgumentLimitGuard {
    async fn check(&self, request: &GuardRequest<'_>) -> GuardVerdict {
        self.decide(&request.request.tool_name, &request.request.parameters)
    }

    fn name(&self) -> &str {
        Self::NAME
    }

    fn assurance(&self) -> Assurance {
        Assurance::Checked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const LIMITS: &str = r#"
description: payments and shell
tools:
  - tool: transfer_funds
    constraints:
      - name: amount_cap
        type: BETWEEN
        field: amount
        min: 1
        max: 9999
      - name: known_currency
        type: IN
        field: currency
        values: [USD, EUR]
  - tool: "shell_*"
    constraints:
      - name: no_rm
        type: NOT_IN
        field: command
        values: [rm, dd]
  - tool: "*"
    constraints:
      - name: off
        type: EQUALS
        field: never
        value: 1
        enabled: false
      - name: no_secrets
        type: FORBIDDEN
        resources: ["/etc/*"]
"#;

    fn guard(text: &str) -> ArgumentLimitGuard {
        ArgumentLimitGuard::new(ArgumentLimits::from_yaml(text).unwrap()).unwrap()
    }

    fn denied(verdict: GuardVerdict) -> String {
        match verdict {
            GuardVerdict::Deny { reason } => reason,
            other => panic!("expected a deny, got {other:?}"),
        }
    }

    #[test]
    fn calls_within_the_limits_pass_and_others_are_denied() {
        let g = guard(LIMITS);
        let ok = json!({ "amount": 500, "currency": "USD", "resource": "/home/a" });
        assert_eq!(g.decide("transfer_funds", &ok), GuardVerdict::Pass);

        let big = json!({ "amount": 10_000, "currency": "USD", "resource": "/home/a" });
        let why = denied(g.decide("transfer_funds", &big));
        assert!(
            why.starts_with("argument_limits: transfer_funds: 'amount_cap'"),
            "{why}"
        );

        let yen = json!({ "amount": 5, "currency": "JPY", "resource": "/home/a" });
        assert!(denied(g.decide("transfer_funds", &yen)).contains("known_currency"));

        let etc = json!({ "command": "ls", "resource": "/etc/shadow" });
        assert!(denied(g.decide("shell_run", &etc)).contains("no_secrets"));
        let rm = json!({ "command": "rm", "resource": "/tmp" });
        assert!(denied(g.decide("shell_run", &rm)).contains("no_rm"));
    }

    #[test]
    fn a_list_or_a_parent_segment_does_not_get_past_a_limit() {
        let g = guard(LIMITS);
        for resource in [
            json!(["/tmp/a", "/etc/shadow"]),
            json!("/tmp/../etc/shadow"),
            json!("//etc/shadow"),
        ] {
            let args = json!({ "command": "ls", "resource": resource });
            assert!(
                denied(g.decide("shell_run", &args)).contains("no_secrets"),
                "{args}"
            );
        }
        let listed = json!({ "command": ["rm"], "resource": "/tmp" });
        assert!(denied(g.decide("shell_run", &listed)).contains("no_rm"));
    }

    #[test]
    fn a_refusal_names_the_limit_and_not_the_arguments() {
        let g = guard(LIMITS);
        for (tool, args, secret) in [
            (
                "transfer_funds",
                json!({ "amount": 987_654, "currency": "USD", "resource": "/" }),
                "987654",
            ),
            (
                "transfer_funds",
                json!({ "amount": 5, "currency": "hunter2", "resource": "/" }),
                "hunter2",
            ),
            (
                "shell_run",
                json!({ "command": "ls", "resource": "/etc/hunter2" }),
                "hunter2",
            ),
        ] {
            let why = denied(g.decide(tool, &args));
            assert!(why.contains("is not met by '"), "{why}");
            assert!(!why.contains(secret), "{why}");
        }
    }

    #[test]
    fn a_tool_without_limits_is_left_to_the_other_guards() {
        let only_pay = r"
tools:
  - tool: transfer_funds
    constraints:
      - { name: cap, type: LESS_THAN, field: amount, value: 10 }
";
        let g = guard(only_pay);
        assert_eq!(g.decide("echo", &json!({})), GuardVerdict::Abstain);
        assert_eq!(
            g.decide("echo", &json!("not even an object")),
            GuardVerdict::Abstain
        );
    }

    #[test]
    fn what_a_limit_cant_read_is_denied() {
        let g = guard(LIMITS);
        // `resource` is missing, so FORBIDDEN, which the verifier counts as
        // met without it, can't be checked.
        let why = denied(g.decide("shell_run", &json!({ "command": "ls" })));
        assert!(why.contains("'resource' is missing"), "{why}");
        // null counts as missing.
        let null = json!({ "amount": null, "currency": "USD", "resource": "/" });
        assert!(denied(g.decide("transfer_funds", &null)).contains("'amount' is missing"));
        // The wrong type.
        let text = json!({ "amount": "500", "currency": "USD", "resource": "/" });
        assert!(denied(g.decide("transfer_funds", &text)).contains("amount_cap"));
        // Not an object.
        assert!(denied(g.decide("transfer_funds", &json!([1, 2]))).contains("aren't an object"));
        // An object where a value should be.
        let nested = json!({ "amount": { "value": 5 }, "currency": "USD", "resource": "/" });
        assert!(denied(g.decide("transfer_funds", &nested)).contains("'amount' is missing"));
    }

    #[test]
    fn nested_fields_are_read_and_ambiguous_ones_denied() {
        let text = r"
tools:
  - tool: pay
    constraints:
      - { name: cap, type: LESS_THAN, field: to.amount, value: 100 }
";
        let g = guard(text);
        assert_eq!(
            g.decide("pay", &json!({ "to": { "amount": 5 } })),
            GuardVerdict::Pass
        );
        assert!(denied(g.decide("pay", &json!({ "to": { "amount": 500 } }))).contains("cap"));
        let both = json!({ "to.amount": 5, "to": { "amount": 500 } });
        assert!(denied(g.decide("pay", &both)).contains("two argument keys"));
    }

    #[test]
    fn whole_number_floats_compare_equal_to_integers() {
        let text = r"
tools:
  - tool: pay
    constraints:
      - { name: not_zero, type: NOT_EQUALS, field: amount, value: 0 }
      - { name: tier, type: IN, field: tier, values: [1.0, 2] }
";
        let g = guard(text);
        assert!(denied(g.decide("pay", &json!({ "amount": 0.0, "tier": 1 }))).contains("not_zero"));
        assert_eq!(
            g.decide("pay", &json!({ "amount": 3, "tier": 1 })),
            GuardVerdict::Pass
        );
        assert_eq!(
            g.decide("pay", &json!({ "amount": 3, "tier": 2.0 })),
            GuardVerdict::Pass
        );
        assert!(denied(g.decide("pay", &json!({ "amount": 3, "tier": 1.5 }))).contains("tier"));
    }

    #[test]
    fn combinators_are_checked() {
        let text = r"
tools:
  - tool: pay
    constraints:
      - name: big_needs_eur
        type: IMPLIES
        condition: { name: big, type: GREATER_THAN, field: amount, value: 100 }
        consequence: { name: eur, type: EQUALS, field: currency, value: EUR }
";
        let g = guard(text);
        let small = json!({ "amount": 5, "currency": "USD" });
        assert_eq!(g.decide("pay", &small), GuardVerdict::Pass);
        let big = json!({ "amount": 500, "currency": "USD" });
        assert!(denied(g.decide("pay", &big)).contains("big_needs_eur"));
        let big_eur = json!({ "amount": 500, "currency": "EUR" });
        assert_eq!(g.decide("pay", &big_eur), GuardVerdict::Pass);
    }

    #[test]
    fn limits_that_check_nothing_or_mean_something_else_are_refused() {
        let cases = [
            ("tools: []", "checks nothing"),
            (
                "version: '2.0'\ntools: [{ tool: x, constraints: [{ name: a, type: LESS_THAN, field: f, value: 1 }] }]",
                "version",
            ),
            ("tools: [{ tool: x, constraints: [] }]", "no enabled constraint"),
            (
                "tools: [{ tool: x, constraints: [{ name: a, type: LESS_THAN, field: f, value: 1, enabled: false }] }]",
                "no enabled constraint",
            ),
            (
                "tools: [{ tool: 'pay*ment', constraints: [{ name: a, type: LESS_THAN, field: f, value: 1 }] }]",
                "pay*ment",
            ),
            (
                "tools: [{ tool: x, constraints: [{ name: a, type: LESS_THAN, field: f, value: big }] }]",
                "numeric",
            ),
            (
                "tools: [{ tool: x, constraints: [{ name: a, type: MATCHES, field: f, pattern: '(' }] }]",
                "regex",
            ),
            (
                "tools: [{ tool: x, constraints: [{ name: a, type: NOT, constraint: { name: b, type: EQUALS, field: f, value: 1, enabled: false } }] }]",
                "inside another constraint",
            ),
            (
                "tools: [{ tool: x, constraints: [{ name: a, type: OR, constraints: [] }] }]",
                "no constraints inside",
            ),
            (
                "tools: [{ tool: x, constraints: [{ name: a, type: EQUALS, field: '', value: 1 }] }]",
                "empty",
            ),
            (
                "tools: [{ tool: x, typo: 1, constraints: [{ name: a, type: EQUALS, field: f, value: 1 }] }]",
                "typo",
            ),
        ];
        for (text, expected) in cases {
            let err = ArgumentLimits::from_yaml(text).unwrap_err();
            assert!(err.contains(expected), "{text}: {err}");
        }
    }

    #[test]
    fn json_files_load_and_oversized_ones_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("limits.json");
        std::fs::write(
            &path,
            r#"{"tools":[{"tool":"pay","constraints":[{"name":"cap","type":"LESS_THAN","field":"amount","value":10}]}]}"#,
        )
        .unwrap();
        let g = ArgumentLimitGuard::from_file(&path).unwrap();
        assert_eq!(g.decide("pay", &json!({ "amount": 3 })), GuardVerdict::Pass);

        let big = dir.path().join("big.yaml");
        std::fs::write(&big, " ".repeat(MAX_LIMITS_FILE_BYTES as usize + 1)).unwrap();
        assert!(ArgumentLimits::from_file(&big)
            .unwrap_err()
            .contains("bytes"));
        assert!(ArgumentLimits::from_file(&dir.path().join("none.yaml")).is_err());
    }
}
