//! Cedar Policy Enforcer (POL-001, POL-003)
//!
//! This module provides Cedar Policy integration for formal verification
//! of agent permissions. Cedar is a purpose-built authorization language
//! that supports rigorous automated reasoning.
//!
//! # Architecture
//!
//! The enforcer acts as middleware between WASM host functions and their
//! implementations. Every action must pass through Cedar authorization
//! before execution.
//!
//! # Features
//!
//! - Formal policy verification using Cedar language
//! - Dynamic context injection (time, IP, trust score)
//! - Default-deny security model
//! - Policy hot-reloading support
//! - Policy analysis for safety invariants
//!
//! # Example
//!
//! ```rust,no_run
//! use vak::policy::enforcer::{CedarEnforcer, EnforcerConfig, Principal, Action, Resource};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let enforcer = CedarEnforcer::new(EnforcerConfig::default())?;
//!
//! // Load policies from file
//! enforcer.load_policies("policies/agent_policies.cedar").await?;
//!
//! // Check authorization
//! let principal = Principal::agent("agent-123");
//! let action = Action::new("File", "read");
//! let resource = Resource::file("/data/config.json");
//!
//! let decision = enforcer.authorize(&principal, &action, &resource, None).await?;
//! if decision.is_allowed() {
//!     // Proceed with action
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # References
//!
//! - Gap Analysis Section 2.2.1: Decoupled Policy Engine (Cedar)
//! - Cedar Policy Language: https://www.cedarpolicy.com/

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

/// Errors that can occur during policy enforcement
#[derive(Debug, Error)]
pub enum EnforcerError {
    /// Policy file not found
    #[error("Policy file not found: {0}")]
    PolicyNotFound(String),

    /// Invalid policy syntax
    #[error("Invalid policy syntax: {0}")]
    InvalidPolicy(String),

    /// Authorization denied
    #[error("Authorization denied: {action} on {resource} by {principal}")]
    Denied {
        /// The principal whose request was denied
        principal: String,
        /// The action that was denied
        action: String,
        /// The resource the action targeted
        resource: String,
        /// Explanation of why authorization was denied
        reason: String,
    },

    /// Policy evaluation error
    #[error("Policy evaluation error: {0}")]
    EvaluationError(String),

    /// Schema validation error
    #[error("Schema validation error: {0}")]
    SchemaError(String),

    /// Context error
    #[error("Context error: {0}")]
    ContextError(String),

    /// IO error
    #[error("IO error: {0}")]
    IoError(String),
}

/// Result type for enforcer operations
pub type EnforcerResult<T> = Result<T, EnforcerError>;

/// Configuration for the Cedar enforcer
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcerConfig {
    /// Enable enforcement (if false, all actions allowed but logged)
    pub enabled: bool,
    /// Default-deny mode (fail closed if no policy matches)
    pub default_deny: bool,
    /// Path to schema file (optional)
    pub schema_path: Option<String>,
    /// Enable policy caching
    pub cache_enabled: bool,
    /// Cache TTL in seconds
    pub cache_ttl_secs: u64,
    /// Log all authorization decisions
    pub audit_decisions: bool,
}

impl Default for EnforcerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_deny: true, // Fail closed as per Gap Analysis Section 3.2
            schema_path: None,
            cache_enabled: true,
            cache_ttl_secs: 300,
            audit_decisions: true,
        }
    }
}

impl EnforcerConfig {
    /// Create a permissive config for testing
    pub fn permissive() -> Self {
        Self {
            enabled: true,
            default_deny: false,
            schema_path: None,
            cache_enabled: false,
            cache_ttl_secs: 0,
            audit_decisions: false,
        }
    }

    /// Create a strict config for production
    pub fn strict() -> Self {
        Self {
            enabled: true,
            default_deny: true,
            schema_path: None,
            cache_enabled: true,
            cache_ttl_secs: 60,
            audit_decisions: true,
        }
    }
}

/// Principal (who is making the request)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Principal {
    /// Entity type (e.g., "Agent", "User", "Service")
    pub entity_type: String,
    /// Entity ID
    pub id: String,
    /// Additional attributes
    #[serde(default)]
    pub attributes: HashMap<String, serde_json::Value>,
}

impl std::hash::Hash for Principal {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.entity_type.hash(state);
        self.id.hash(state);
        // Skip attributes for hashing
    }
}

impl Principal {
    /// Create a new principal
    pub fn new(entity_type: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            entity_type: entity_type.into(),
            id: id.into(),
            attributes: HashMap::new(),
        }
    }

    /// Create an agent principal
    pub fn agent(id: impl Into<String>) -> Self {
        Self::new("Agent", id)
    }

    /// Create a user principal
    pub fn user(id: impl Into<String>) -> Self {
        Self::new("User", id)
    }

    /// Create a service principal
    pub fn service(id: impl Into<String>) -> Self {
        Self::new("Service", id)
    }

    /// Add an attribute
    pub fn with_attribute(
        mut self,
        key: impl Into<String>,
        value: impl Into<serde_json::Value>,
    ) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Get the Cedar entity UID string
    pub fn to_entity_uid(&self) -> String {
        format!("{}::\"{}\"", self.entity_type, self.id)
    }
}

/// Action being performed
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Action {
    /// Action type (e.g., "File", "Network", "Tool")
    pub action_type: String,
    /// Action name (e.g., "read", "write", "execute")
    pub name: String,
}

impl Action {
    /// Create a new action
    pub fn new(action_type: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            action_type: action_type.into(),
            name: name.into(),
        }
    }

    /// File read action
    pub fn file_read() -> Self {
        Self::new("File", "read")
    }

    /// File write action
    pub fn file_write() -> Self {
        Self::new("File", "write")
    }

    /// File delete action
    pub fn file_delete() -> Self {
        Self::new("File", "delete")
    }

    /// Network request action
    pub fn network_request() -> Self {
        Self::new("Network", "request")
    }

    /// Tool execute action
    pub fn tool_execute() -> Self {
        Self::new("Tool", "execute")
    }

    /// Get the Cedar action UID string
    pub fn to_action_uid(&self) -> String {
        format!("Action::\"{}::{}\"", self.action_type, self.name)
    }
}

/// Resource being accessed
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resource {
    /// Resource type (e.g., "File", "Endpoint", "Tool")
    pub resource_type: String,
    /// Resource ID/path
    pub id: String,
    /// Additional attributes
    #[serde(default)]
    pub attributes: HashMap<String, serde_json::Value>,
}

impl std::hash::Hash for Resource {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.resource_type.hash(state);
        self.id.hash(state);
        // Skip attributes for hashing
    }
}

impl Resource {
    /// Create a new resource
    pub fn new(resource_type: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            resource_type: resource_type.into(),
            id: id.into(),
            attributes: HashMap::new(),
        }
    }

    /// Create a file resource
    pub fn file(path: impl Into<String>) -> Self {
        Self::new("File", path)
    }

    /// Create an endpoint resource
    pub fn endpoint(url: impl Into<String>) -> Self {
        Self::new("Endpoint", url)
    }

    /// Create a tool resource
    pub fn tool(name: impl Into<String>) -> Self {
        Self::new("Tool", name)
    }

    /// Add an attribute
    pub fn with_attribute(
        mut self,
        key: impl Into<String>,
        value: impl Into<serde_json::Value>,
    ) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Get the Cedar entity UID string
    pub fn to_entity_uid(&self) -> String {
        format!("{}::\"{}\"", self.resource_type, self.id)
    }
}

/// Dynamic context for policy evaluation (POL-005)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyContext {
    /// Current timestamp (Unix seconds)
    pub timestamp: Option<u64>,
    /// Request source IP
    pub source_ip: Option<String>,
    /// Agent trust/reputation score (0.0 - 1.0)
    pub trust_score: Option<f64>,
    /// System load level (0.0 - 1.0)
    pub system_load: Option<f64>,
    /// Whether system is in alert mode
    pub alert_mode: Option<bool>,
    /// Custom attributes
    #[serde(default)]
    pub custom: HashMap<String, serde_json::Value>,
}

impl PolicyContext {
    /// Create a new empty context
    pub fn new() -> Self {
        Self::default()
    }

    /// Create context with current timestamp
    pub fn with_current_time(mut self) -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};
        self.timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
        self
    }

    /// Set trust score
    pub fn with_trust_score(mut self, score: f64) -> Self {
        self.trust_score = Some(score.clamp(0.0, 1.0));
        self
    }

    /// Set source IP
    pub fn with_source_ip(mut self, ip: impl Into<String>) -> Self {
        self.source_ip = Some(ip.into());
        self
    }

    /// Set system load
    pub fn with_system_load(mut self, load: f64) -> Self {
        self.system_load = Some(load.clamp(0.0, 1.0));
        self
    }

    /// Set alert mode
    pub fn with_alert_mode(mut self, alert: bool) -> Self {
        self.alert_mode = Some(alert);
        self
    }

    /// Add custom attribute
    pub fn with_custom(
        mut self,
        key: impl Into<String>,
        value: impl Into<serde_json::Value>,
    ) -> Self {
        self.custom.insert(key.into(), value.into());
        self
    }
}

/// Authorization decision
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    /// Whether the action is allowed
    pub allowed: bool,
    /// Reason for the decision
    pub reason: String,
    /// Policy that matched (if any)
    pub matched_policy: Option<String>,
    /// Evaluation duration in microseconds
    pub evaluation_time_us: u64,
    /// Whether this was a cached result
    pub cached: bool,
    /// The memory limit the permitting rules set, in bytes: the smallest
    /// `memory_limit_bytes` of the permit rules that match. `None` if none
    /// sets one, and always `None` on a denial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
}

impl Decision {
    /// Create an allow decision
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            allowed: true,
            reason: reason.into(),
            matched_policy: None,
            evaluation_time_us: 0,
            cached: false,
            memory_limit_bytes: None,
        }
    }

    /// Create a deny decision
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            reason: reason.into(),
            matched_policy: None,
            evaluation_time_us: 0,
            cached: false,
            memory_limit_bytes: None,
        }
    }

    /// Check if allowed
    pub fn is_allowed(&self) -> bool {
        self.allowed
    }

    /// Check if denied
    pub fn is_denied(&self) -> bool {
        !self.allowed
    }

    /// Get the reason for the decision
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Set matched policy
    pub fn with_policy(mut self, policy: impl Into<String>) -> Self {
        self.matched_policy = Some(policy.into());
        self
    }
}

/// A Cedar-style policy rule (simplified representation)
///
/// A key the struct doesn't have fails to load, so a misspelt `conditions`
/// can't turn a guarded rule into an unguarded one.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarRule {
    /// Unique rule ID
    pub id: String,
    /// Effect: "permit" or "forbid"
    pub effect: String,
    /// Principal pattern (glob or exact)
    pub principal: String,
    /// Action pattern
    pub action: String,
    /// Resource pattern
    pub resource: String,
    /// Conditions (as expressions)
    #[serde(default)]
    pub conditions: Vec<String>,
    /// Human-readable description
    pub description: Option<String>,
    /// A memory limit, in bytes, for the calls this rule permits. Only a
    /// permit rule takes one. When several matching permit rules set a
    /// limit, the smallest holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
}

/// Policy set containing multiple rules
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PolicySet {
    /// Policy rules
    pub rules: Vec<CedarRule>,
    /// Policy set version
    pub version: Option<String>,
    /// Last modified timestamp
    pub modified: Option<u64>,
}

impl PolicySet {
    /// Create an empty policy set
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a rule
    pub fn add_rule(&mut self, rule: CedarRule) {
        self.rules.push(rule);
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Get rule count
    pub fn len(&self) -> usize {
        self.rules.len()
    }
}

/// Parses a YAML policy set and checks what the types can't.
///
/// Anything the enforcer would not act on is refused here rather than ignored:
/// an unknown key, an effect other than `permit` or `forbid`, a condition it
/// can't read, and a memory limit on a forbid rule (which never lets a call
/// run).
pub fn parse_policy_set(content: &str) -> EnforcerResult<PolicySet> {
    let policy_set: PolicySet =
        serde_saphyr::from_str(content).map_err(|e| EnforcerError::InvalidPolicy(e.to_string()))?;
    for rule in &policy_set.rules {
        check_rule(rule)
            .map_err(|e| EnforcerError::InvalidPolicy(format!("rule '{}' {e}", rule.id)))?;
    }
    Ok(policy_set)
}

/// What is wrong with a rule that parsed, if anything.
fn check_rule(rule: &CedarRule) -> Result<(), String> {
    if rule.effect != "permit" && rule.effect != "forbid" {
        return Err(format!(
            "has the effect '{}'; write 'permit' or 'forbid'",
            rule.effect
        ));
    }
    if rule.effect == "forbid" && rule.memory_limit_bytes.is_some() {
        return Err(
            "is a forbid rule with a memory_limit_bytes; only a permit rule takes one".to_string(),
        );
    }
    for condition in &rule.conditions {
        parse_condition(condition).map_err(|e| format!("has a bad condition: {e}"))?;
    }
    Ok(())
}

/// Default deny policy set used when no policies are loaded
/// This implements the fail-closed requirement from Gap Analysis Section 3.2
fn default_deny_policy_set() -> PolicySet {
    PolicySet {
        rules: vec![CedarRule {
            id: "default-deny-all".to_string(),
            effect: "forbid".to_string(),
            principal: "*".to_string(),
            action: "*".to_string(),
            resource: "*".to_string(),
            conditions: vec![],
            description: Some("Default deny rule - no policies loaded (fail-closed)".to_string()),
            memory_limit_bytes: None,
        }],
        version: Some("default-deny-v1".to_string()),
        modified: Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        ),
    }
}

/// The Cedar Policy Enforcer
///
/// This is the main entry point for policy enforcement. It evaluates
/// authorization requests against loaded policies using Cedar semantics.
pub struct CedarEnforcer {
    config: EnforcerConfig,
    policies: Arc<RwLock<PolicySet>>,
    stats: EnforcerStats,
    /// Flag indicating if a valid policy was loaded
    policy_loaded: std::sync::atomic::AtomicBool,
}

/// Statistics for the enforcer
#[derive(Debug, Default)]
pub struct EnforcerStats {
    /// Total authorization requests
    pub total_requests: std::sync::atomic::AtomicU64,
    /// Allowed requests
    pub allowed_requests: std::sync::atomic::AtomicU64,
    /// Denied requests
    pub denied_requests: std::sync::atomic::AtomicU64,
    /// Errors during evaluation
    pub errors: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for CedarEnforcer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CedarEnforcer")
            .field("config", &self.config)
            .field("stats", &self.stats)
            .finish()
    }
}

impl CedarEnforcer {
    /// Create a new Cedar enforcer
    pub fn new(config: EnforcerConfig) -> EnforcerResult<Self> {
        info!(
            enabled = config.enabled,
            default_deny = config.default_deny,
            "Creating Cedar enforcer"
        );

        // Start with default-deny policy set (POL-007: fail closed)
        let initial_policies = if config.default_deny {
            default_deny_policy_set()
        } else {
            PolicySet::new()
        };

        Ok(Self {
            config,
            policies: Arc::new(RwLock::new(initial_policies)),
            stats: EnforcerStats::default(),
            policy_loaded: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Create with default configuration
    pub fn with_defaults() -> EnforcerResult<Self> {
        Self::new(EnforcerConfig::default())
    }

    /// Create a permissive enforcer for testing (always allows)
    pub fn new_permissive() -> Self {
        Self {
            config: EnforcerConfig::permissive(),
            policies: Arc::new(RwLock::new(PolicySet::new())),
            stats: EnforcerStats::default(),
            policy_loaded: std::sync::atomic::AtomicBool::new(true),
        }
    }

    /// Create an enforcer that denies everything.
    ///
    /// Used as the fail-closed result when policies were configured but could
    /// not be loaded. Distinct from [`Self::new_permissive`], which is its
    /// opposite and is for tests only.
    pub fn new_denying() -> Self {
        Self {
            config: EnforcerConfig::default(),
            policies: Arc::new(RwLock::new(PolicySet::new())),
            stats: EnforcerStats::default(),
            // Deliberately false: `authorize` short-circuits to deny when no
            // valid policies are loaded and `default_deny` is set.
            policy_loaded: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Check if valid policies have been loaded
    pub fn has_policies_loaded(&self) -> bool {
        self.policy_loaded
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Loads a policy file, appending its rules to the existing set.
    ///
    /// [`Self::load_policies`] replaces the rule set outright, so calling it
    /// once per file would keep only the last file's rules. Returns the number
    /// of rules added.
    pub async fn merge_policies<P: AsRef<Path>>(&self, path: P) -> EnforcerResult<usize> {
        let path = path.as_ref();

        if !path.exists() {
            error!(path = %path.display(), "Policy file not found");
            return Err(EnforcerError::PolicyNotFound(path.display().to_string()));
        }

        let content = tokio::fs::read_to_string(path).await.map_err(|e| {
            error!(path = %path.display(), error = %e, "Failed to read policy file");
            EnforcerError::IoError(format!("{}: {}", path.display(), e))
        })?;

        let policy_set = parse_policy_set(&content).map_err(|e| {
            error!(path = %path.display(), error = %e, "Invalid policy format");
            e
        })?;

        let added = policy_set.rules.len();

        let mut policies = self.policies.write().await;

        // Before any real load, `policies` holds the bootstrap default-deny
        // set from `new()` — a forbid-everything rule. Since forbid rules are
        // evaluated first, leaving it in place would make every merged rule
        // unreachable. Drop it on the first real load; `authorize` still fails
        // closed via the `policy_loaded` check if nothing loads.
        if !self
            .policy_loaded
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            policies.rules.clear();
        }

        policies.rules.extend(policy_set.rules);
        if policy_set.version.is_some() {
            policies.version = policy_set.version;
        }
        drop(policies);

        self.policy_loaded
            .store(true, std::sync::atomic::Ordering::Relaxed);

        Ok(added)
    }

    /// Load policies from a YAML file with proper error handling (POL-007)
    pub async fn load_policies<P: AsRef<Path>>(&self, path: P) -> EnforcerResult<()> {
        let path = path.as_ref();

        // Check file exists
        if !path.exists() {
            error!(
                path = %path.display(),
                "Policy file not found - using default-deny"
            );
            return Err(EnforcerError::PolicyNotFound(path.display().to_string()));
        }

        let content = tokio::fs::read_to_string(path).await.map_err(|e| {
            error!(
                path = %path.display(),
                error = %e,
                "Failed to read policy file - using default-deny"
            );
            EnforcerError::IoError(format!("{}: {}", path.display(), e))
        })?;

        let policy_set = parse_policy_set(&content).map_err(|e| {
            error!(
                path = %path.display(),
                error = %e,
                "Invalid policy format - using default-deny"
            );
            e
        })?;

        info!(
            path = %path.display(),
            rules = policy_set.len(),
            "Loaded policy set"
        );

        let mut policies = self.policies.write().await;
        *policies = policy_set;
        self.policy_loaded
            .store(true, std::sync::atomic::Ordering::Relaxed);

        Ok(())
    }

    /// Load policies from a string
    pub async fn load_policies_from_str(&self, content: &str) -> EnforcerResult<()> {
        let policy_set = parse_policy_set(content).map_err(|e| {
            error!(error = %e, "Invalid policy format - using default-deny");
            e
        })?;

        let mut policies = self.policies.write().await;
        *policies = policy_set;
        self.policy_loaded
            .store(true, std::sync::atomic::Ordering::Relaxed);

        Ok(())
    }

    /// Add a single rule
    pub async fn add_rule(&self, rule: CedarRule) {
        let mut policies = self.policies.write().await;
        policies.add_rule(rule);
    }

    /// Authorize a request
    pub async fn authorize(
        &self,
        principal: &Principal,
        action: &Action,
        resource: &Resource,
        context: Option<&PolicyContext>,
    ) -> EnforcerResult<Decision> {
        use std::sync::atomic::Ordering;
        use std::time::Instant;

        let start = Instant::now();
        self.stats.total_requests.fetch_add(1, Ordering::Relaxed);

        // If enforcement is disabled, allow everything
        if !self.config.enabled {
            debug!("Enforcement disabled, allowing");
            return Ok(Decision::allow("Enforcement disabled"));
        }

        let policies = self.policies.read().await;

        // POL-007: Explicit handling when no valid policies loaded
        if !self.policy_loaded.load(Ordering::Relaxed) && self.config.default_deny {
            warn!(
                principal = %principal.to_entity_uid(),
                action = %action.to_action_uid(),
                resource = %resource.to_entity_uid(),
                "No valid policies loaded - failing closed (default-deny)"
            );
            self.stats.denied_requests.fetch_add(1, Ordering::Relaxed);
            return Ok(Decision::deny(
                "No valid policies loaded - system operating in fail-closed mode. \
                 Load policies using load_policies() before authorizing requests.",
            ));
        }

        // Default deny if policies are empty (should be rare with default-deny policy set)
        if policies.is_empty() {
            if self.config.default_deny {
                warn!(
                    principal = %principal.to_entity_uid(),
                    action = %action.to_action_uid(),
                    resource = %resource.to_entity_uid(),
                    "Empty policy set, denying (default-deny mode)"
                );
                self.stats.denied_requests.fetch_add(1, Ordering::Relaxed);
                return Ok(Decision::deny("Empty policy set (default-deny)"));
            } else {
                return Ok(Decision::allow("No policies loaded (default-allow)"));
            }
        }

        // Evaluate policies
        let decision = self.evaluate_policies(&policies, principal, action, resource, context);

        let elapsed = start.elapsed();
        let mut result = match decision {
            Ok(d) => d,
            Err(e) => {
                error!(error = %e, "Policy evaluation error");
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                if self.config.default_deny {
                    Decision::deny(format!("Evaluation error: {}", e))
                } else {
                    return Err(e);
                }
            }
        };

        result.evaluation_time_us = elapsed.as_micros() as u64;

        if result.allowed {
            self.stats.allowed_requests.fetch_add(1, Ordering::Relaxed);
        } else {
            self.stats.denied_requests.fetch_add(1, Ordering::Relaxed);
        }

        if self.config.audit_decisions {
            info!(
                principal = %principal.to_entity_uid(),
                action = %action.to_action_uid(),
                resource = %resource.to_entity_uid(),
                allowed = result.allowed,
                reason = %result.reason,
                time_us = result.evaluation_time_us,
                "Authorization decision"
            );
        }

        Ok(result)
    }

    /// Evaluate policies against a request
    fn evaluate_policies(
        &self,
        policies: &PolicySet,
        principal: &Principal,
        action: &Action,
        resource: &Resource,
        context: Option<&PolicyContext>,
    ) -> EnforcerResult<Decision> {
        let principal_uid = principal.to_entity_uid();
        let action_uid = action.to_action_uid();
        let resource_uid = resource.to_entity_uid();

        // Check for explicit forbid rules first (forbid overrides permit).
        // Loading refuses any other effect; a rule added in code with one is
        // treated as a forbid, never ignored.
        for rule in &policies.rules {
            if rule.effect == "permit"
                || !self.rule_matches(rule, &principal_uid, &action_uid, &resource_uid)
            {
                continue;
            }
            match self.conditions_hold(rule, principal, resource, context) {
                Ok(true) => {
                    return Ok(Decision::deny(format!(
                        "Forbidden by rule: {}",
                        rule.description.as_deref().unwrap_or(&rule.id)
                    ))
                    .with_policy(rule.id.clone()));
                }
                Ok(false) => continue,
                Err(e) => {
                    // A forbid rule we cannot evaluate is treated as firing:
                    // an unreadable prohibition must not become permission.
                    warn!(
                        rule = %rule.id,
                        error = %e,
                        "Unevaluable condition on forbid rule - denying"
                    );
                    return Ok(Decision::deny(format!(
                        "Unevaluable condition on forbid rule '{}': {}",
                        rule.id, e
                    ))
                    .with_policy(rule.id.clone()));
                }
            }
        }

        // Check for permit rules. The first that grants names the decision;
        // every one that grants contributes its memory limit, so the
        // tightest holds whatever order the rules are in.
        let mut granted: Option<Decision> = None;
        // `File::"/tmp/*` must not cover `/tmp/../etc/shadow`, so no permit
        // rule grants a file path that climbs.
        let climbs = resource.resource_type == "File"
            && resource.id.split(['/', '\\']).any(|part| part == "..");
        for rule in policies.rules.iter().filter(|_| !climbs) {
            if rule.effect != "permit"
                || !self.rule_matches(rule, &principal_uid, &action_uid, &resource_uid)
            {
                continue;
            }
            match self.conditions_hold(rule, principal, resource, context) {
                Ok(true) => {
                    let decision = granted.get_or_insert_with(|| {
                        Decision::allow(format!(
                            "Permitted by rule: {}",
                            rule.description.as_deref().unwrap_or(&rule.id)
                        ))
                        .with_policy(rule.id.clone())
                    });
                    if let Some(limit) = rule.memory_limit_bytes {
                        decision.memory_limit_bytes =
                            Some(decision.memory_limit_bytes.map_or(limit, |l| l.min(limit)));
                    }
                }
                // A permit rule whose conditions fail (or cannot be read) simply
                // does not grant. Evaluation falls through to default-deny.
                Ok(false) => continue,
                Err(e) => {
                    warn!(
                        rule = %rule.id,
                        error = %e,
                        "Unevaluable condition on permit rule - rule does not grant"
                    );
                    continue;
                }
            }
        }

        if let Some(decision) = granted {
            return Ok(decision);
        }

        // Default decision
        if self.config.default_deny {
            Ok(Decision::deny("No matching permit rule (default-deny)"))
        } else {
            Ok(Decision::allow("No matching forbid rule (default-allow)"))
        }
    }

    /// Evaluates every condition attached to a rule. Conditions are ANDed.
    ///
    /// Conditions were previously parsed from YAML and then never read, which
    /// made every `conditions:` block in `policies/` decorative. They are now
    /// enforced.
    ///
    /// Returns `Err` when a condition cannot be parsed or its operands cannot
    /// be resolved. Callers decide what that means for their effect: an
    /// unevaluable `forbid` denies, an unevaluable `permit` does not grant.
    fn conditions_hold(
        &self,
        rule: &CedarRule,
        principal: &Principal,
        resource: &Resource,
        context: Option<&PolicyContext>,
    ) -> Result<bool, ConditionError> {
        for condition in &rule.conditions {
            if !evaluate_condition(condition, principal, resource, context)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Check if a rule matches the request
    fn rule_matches(
        &self,
        rule: &CedarRule,
        principal: &str,
        action: &str,
        resource: &str,
    ) -> bool {
        rule_pattern_matches(&rule.principal, principal)
            && rule_pattern_matches(&rule.action, action)
            && rule_pattern_matches(&rule.resource, resource)
    }

    /// Get the configuration
    pub fn config(&self) -> &EnforcerConfig {
        &self.config
    }

    /// Get enforcement statistics
    pub fn stats(&self) -> &EnforcerStats {
        &self.stats
    }

    /// Check if enforcement is enabled
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }
}

// Condition Evaluation

/// Why a policy condition could not be evaluated.
///
/// Every variant means "we do not know whether this condition holds", which is
/// deliberately distinct from "it does not hold" — the caller must fail closed
/// rather than treat uncertainty as a passing check.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConditionError {
    /// The condition is not a recognised `<operand> <op> <operand>` expression.
    #[error("malformed condition '{0}' (expected: <operand> <op> <operand>)")]
    Malformed(String),

    /// The condition joins comparisons, which one line can't do.
    #[error("compound condition '{0}': write each comparison as its own entry in conditions")]
    Compound(String),

    /// The comparison operator is not supported.
    #[error("unsupported operator '{0}'")]
    UnsupportedOperator(String),

    /// An operand referenced an attribute that the caller did not supply.
    #[error("unknown attribute '{0}'")]
    UnknownAttribute(String),

    /// The two sides could not be compared (e.g. ordering a bool against a number).
    #[error("cannot compare '{left}' and '{right}' with '{op}'")]
    Incomparable {
        /// Rendered left operand.
        left: String,
        /// Operator that was applied.
        op: String,
        /// Rendered right operand.
        right: String,
    },
}

/// Supported comparison operators, longest-first so `>=` is matched before `>`.
const CONDITION_OPERATORS: &[&str] = &[">=", "<=", "==", "!=", ">", "<"];

/// Evaluates a single condition expression such as
/// `resource.restricted == false` or `resource.owner == principal`.
///
/// Operands are resolved as follows:
/// - `resource.<attr>` / `principal.<attr>` — attribute maps on the entities
/// - `context.<field>` — the dynamic [`PolicyContext`], when one is supplied
/// - `principal` / `resource` — the bare entity UID, so ownership checks work
/// - anything else — a literal (`true`, `false`, a number, or a quoted string)
///
/// An unresolvable operand is an error rather than a `false`, so that a typo in
/// a policy file cannot quietly widen access.
fn evaluate_condition(
    condition: &str,
    principal: &Principal,
    resource: &Resource,
    context: Option<&PolicyContext>,
) -> Result<bool, ConditionError> {
    let (left, op, right) = parse_condition(condition)?;

    let left = resolve_operand(&left, principal, resource, context)?;
    let right = resolve_operand(&right, principal, resource, context)?;

    compare(&left, op, &right)
}

/// One side of a condition, as written.
#[derive(Debug)]
enum Operand<'a> {
    Principal,
    Resource,
    PrincipalAttribute(&'a str),
    ResourceAttribute(&'a str),
    ContextField(&'a str),
    Literal(serde_json::Value),
}

/// Reads `<operand> <op> <operand>`. Loading a policy and evaluating it share
/// this, so a condition that loads is one the enforcer can read.
fn parse_condition(
    condition: &str,
) -> Result<(Operand<'_>, &'static str, Operand<'_>), ConditionError> {
    let (left, op, right) = split_condition(condition.trim())?;
    Ok((parse_operand(left)?, op, parse_operand(right)?))
}

/// Splits `a == b` at its one operator. Operators inside quotes are text. A
/// second operator, `&&` or `||` is refused: reading only the first comparison
/// would drop the rest of the rule.
fn split_condition(expr: &str) -> Result<(&str, &'static str, &str), ConditionError> {
    let malformed = || ConditionError::Malformed(expr.to_string());
    let mut quote = None;
    let mut found: Option<(usize, &'static str)> = None;
    let mut skip_to = 0;

    for (idx, c) in expr.char_indices() {
        if idx < skip_to {
            continue;
        }
        if let Some(open) = quote {
            if c == open {
                quote = None;
            }
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            continue;
        }
        let rest = &expr[idx..];
        if rest.starts_with("&&") || rest.starts_with("||") {
            return Err(ConditionError::Compound(expr.to_string()));
        }
        if let Some(op) = CONDITION_OPERATORS.iter().find(|op| rest.starts_with(**op)) {
            if found.is_some() {
                return Err(ConditionError::Compound(expr.to_string()));
            }
            found = Some((idx, *op));
            skip_to = idx + op.len();
        }
    }

    let (idx, op) = found.ok_or_else(malformed)?;
    let left = expr[..idx].trim();
    let right = expr[idx + op.len()..].trim();
    if quote.is_some() || left.is_empty() || right.is_empty() {
        return Err(malformed());
    }
    Ok((left, op, right))
}

/// Reads one side of a condition.
fn parse_operand(token: &str) -> Result<Operand<'_>, ConditionError> {
    let unknown = || ConditionError::UnknownAttribute(token.to_string());
    let attribute = |name: &'static str| {
        token.strip_prefix(name).filter(|attr| {
            !attr.is_empty()
                && !attr.contains(|c: char| c.is_whitespace() || "\"'=!&|()".contains(c))
        })
    };

    match token {
        "principal" => Ok(Operand::Principal),
        "resource" => Ok(Operand::Resource),
        _ if token.starts_with("principal.") => attribute("principal.")
            .map(Operand::PrincipalAttribute)
            .ok_or_else(unknown),
        _ if token.starts_with("resource.") => attribute("resource.")
            .map(Operand::ResourceAttribute)
            .ok_or_else(unknown),
        _ if token.starts_with("context.") => attribute("context.")
            .map(Operand::ContextField)
            .ok_or_else(unknown),
        _ => parse_literal(token)
            .map(Operand::Literal)
            .ok_or_else(unknown),
    }
}

/// Resolves one side of a comparison to a JSON value.
fn resolve_operand(
    operand: &Operand<'_>,
    principal: &Principal,
    resource: &Resource,
    context: Option<&PolicyContext>,
) -> Result<serde_json::Value, ConditionError> {
    let unknown = |name: String| ConditionError::UnknownAttribute(name);
    match operand {
        // Bare entity references compare by UID, which is what makes
        // `resource.owner == principal` express ownership.
        Operand::Principal => Ok(principal.to_entity_uid().into()),
        Operand::Resource => Ok(resource.to_entity_uid().into()),
        Operand::PrincipalAttribute(attr) => principal
            .attributes
            .get(*attr)
            .cloned()
            .ok_or_else(|| unknown(format!("principal.{attr}"))),
        Operand::ResourceAttribute(attr) => resource
            .attributes
            .get(*attr)
            .cloned()
            .ok_or_else(|| unknown(format!("resource.{attr}"))),
        Operand::ContextField(field) => context
            .and_then(|ctx| context_field(ctx, field))
            .ok_or_else(|| unknown(format!("context.{field}"))),
        Operand::Literal(value) => Ok(value.clone()),
    }
}

/// Reads a named field out of the dynamic policy context.
fn context_field(ctx: &PolicyContext, field: &str) -> Option<serde_json::Value> {
    match field {
        "timestamp" => ctx.timestamp.map(Into::into),
        "source_ip" => ctx.source_ip.clone().map(Into::into),
        "trust_score" => ctx.trust_score.map(Into::into),
        "system_load" => ctx.system_load.map(Into::into),
        "alert_mode" => ctx.alert_mode.map(Into::into),
        other => ctx.custom.get(other).cloned(),
    }
}

/// Parses a literal operand. Unquoted bare words are rejected so that a
/// misspelled attribute path surfaces as an error instead of a string.
fn parse_literal(token: &str) -> Option<serde_json::Value> {
    match token {
        "true" => return Some(serde_json::Value::Bool(true)),
        "false" => return Some(serde_json::Value::Bool(false)),
        "null" => return Some(serde_json::Value::Null),
        _ => {}
    }

    if let Ok(n) = token.parse::<i64>() {
        return Some(n.into());
    }
    if let Ok(f) = token.parse::<f64>() {
        return serde_json::Number::from_f64(f).map(serde_json::Value::Number);
    }

    // Quoted string, single or double.
    let bytes = token.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        let inner = token.get(1..token.len() - 1)?;
        if (first == b'"' || first == b'\'') && first == last && !inner.contains(char::from(first))
        {
            return Some(serde_json::Value::String(inner.to_string()));
        }
    }

    None
}

/// Applies a comparison operator to two resolved values.
fn compare(
    left: &serde_json::Value,
    op: &str,
    right: &serde_json::Value,
) -> Result<bool, ConditionError> {
    let incomparable = || ConditionError::Incomparable {
        left: left.to_string(),
        op: op.to_string(),
        right: right.to_string(),
    };
    match op {
        "==" => return equals(left, right).ok_or_else(incomparable),
        "!=" => return equals(left, right).map(|e| !e).ok_or_else(incomparable),
        _ => {}
    }

    // Ordering comparisons are defined for numbers and strings only.
    let ordering = match (left, right) {
        (serde_json::Value::Number(a), serde_json::Value::Number(b)) => {
            let (a, b) = (a.as_f64(), b.as_f64());
            match (a, b) {
                (Some(a), Some(b)) => a.partial_cmp(&b),
                _ => None,
            }
        }
        (serde_json::Value::String(a), serde_json::Value::String(b)) => Some(a.cmp(b)),
        _ => None,
    };

    let ordering = ordering.ok_or_else(incomparable)?;

    match op {
        ">" => Ok(ordering.is_gt()),
        ">=" => Ok(ordering.is_ge()),
        "<" => Ok(ordering.is_lt()),
        "<=" => Ok(ordering.is_le()),
        other => Err(ConditionError::UnsupportedOperator(other.to_string())),
    }
}

/// Whether two values are equal, or `None` when they are of different types.
///
/// `"true"` is not `true`, but answering "unequal" would let `!=` grant on a
/// type mistake, so the caller treats it as unknown. `null` compares with
/// anything.
fn equals(left: &serde_json::Value, right: &serde_json::Value) -> Option<bool> {
    use serde_json::Value;
    match (left, right) {
        (Value::Null, _) | (_, Value::Null) => Some(left == right),
        // `1` and `1.0` are the same number.
        (Value::Number(a), Value::Number(b)) if a.is_f64() != b.is_f64() => {
            Some(a.as_f64() == b.as_f64())
        }
        _ if std::mem::discriminant(left) == std::mem::discriminant(right) => Some(left == right),
        _ => None,
    }
}

/// Helper function to create a quick permit rule
pub fn permit_rule(
    id: impl Into<String>,
    principal: impl Into<String>,
    action: impl Into<String>,
    resource: impl Into<String>,
) -> CedarRule {
    CedarRule {
        id: id.into(),
        effect: "permit".to_string(),
        principal: principal.into(),
        action: action.into(),
        resource: resource.into(),
        conditions: vec![],
        description: None,
        memory_limit_bytes: None,
    }
}

/// Helper function to create a quick forbid rule
pub fn forbid_rule(
    id: impl Into<String>,
    principal: impl Into<String>,
    action: impl Into<String>,
    resource: impl Into<String>,
) -> CedarRule {
    CedarRule {
        id: id.into(),
        effect: "forbid".to_string(),
        principal: principal.into(),
        action: action.into(),
        resource: resource.into(),
        conditions: vec![],
        description: None,
        memory_limit_bytes: None,
    }
}

/// Matching for a rule's `principal`, `action` and `resource`: `*` stands for
/// any run of characters, wherever it is, so `Tool::"calc*"` and
/// `File::"*.ssh/*"` work as written.
pub(crate) fn rule_pattern_matches(pattern: &str, value: &str) -> bool {
    let Some((head, rest)) = pattern.split_once('*') else {
        return pattern == value;
    };
    let (middle, tail) = rest.rsplit_once('*').unwrap_or(("", rest));
    let Some(mut between) = value
        .strip_prefix(head)
        .and_then(|after| after.strip_suffix(tail))
    else {
        return false;
    };
    for part in middle.split('*') {
        let Some(idx) = between.find(part) else {
            return false;
        };
        between = &between[idx + part.len()..];
    }
    true
}

/// Matching for the kernel's tool patterns, such as `policy.min_assurance`:
/// `*`, `prefix*`, `*suffix`, or an exact name. A tool pattern that loads means
/// the same here as in a rule.
pub(crate) fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return value.ends_with(suffix);
    }
    pattern == value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_enforcer_default_deny() {
        let enforcer = CedarEnforcer::new(EnforcerConfig::default()).unwrap();

        let principal = Principal::agent("test-agent");
        let action = Action::file_read();
        let resource = Resource::file("/etc/passwd");

        let decision = enforcer
            .authorize(&principal, &action, &resource, None)
            .await
            .unwrap();

        // With POL-007, we now fail closed with explicit message when no valid policies loaded
        assert!(decision.is_denied());
        assert!(
            decision.reason.contains("fail-closed")
                || decision.reason.contains("No valid policies"),
            "Expected fail-closed message, got: {}",
            decision.reason
        );
    }

    #[tokio::test]
    async fn test_enforcer_permit_rule() {
        let enforcer = CedarEnforcer::new(EnforcerConfig::default()).unwrap();

        // Load a valid policy to set the policy_loaded flag
        let policies_yaml = r#"
rules:
  - id: "allow-agent-read"
    effect: "permit"
    principal: "Agent::*"
    action: "Action::\"File::read\""
    resource: "File::*"
    description: "Allow agents to read files"
"#;
        enforcer
            .load_policies_from_str(policies_yaml)
            .await
            .unwrap();

        let principal = Principal::agent("test-agent");
        let action = Action::file_read();
        let resource = Resource::file("/data/test.txt");

        let decision = enforcer
            .authorize(&principal, &action, &resource, None)
            .await
            .unwrap();

        assert!(
            decision.is_allowed(),
            "Expected allowed, got: {}",
            decision.reason
        );
    }

    #[tokio::test]
    async fn test_enforcer_forbid_overrides_permit() {
        let enforcer = CedarEnforcer::new(EnforcerConfig::default()).unwrap();

        // Load policies via YAML string (sets policy_loaded flag)
        let policies_yaml = r#"
rules:
  - id: "allow-all-read"
    effect: "permit"
    principal: "*"
    action: "*"
    resource: "File::*"
    description: "Allow all file reads"
  - id: "deny-secrets"
    effect: "forbid"
    principal: "*"
    action: "*"
    resource: "File::\"/etc/shadow\""
    description: "Deny access to shadow file"
"#;
        enforcer
            .load_policies_from_str(policies_yaml)
            .await
            .unwrap();

        let principal = Principal::agent("test-agent");
        let action = Action::file_read();
        let resource = Resource::file("/etc/shadow");

        let decision = enforcer
            .authorize(&principal, &action, &resource, None)
            .await
            .unwrap();

        assert!(
            decision.is_denied(),
            "Expected denied, got: {}",
            decision.reason
        );
        assert_eq!(
            decision.matched_policy.as_deref(),
            Some("deny-secrets"),
            "Expected deny-secrets policy, got: {:?}",
            decision.matched_policy
        );
    }

    #[tokio::test]
    async fn test_policy_context() {
        let context = PolicyContext::new()
            .with_current_time()
            .with_trust_score(0.8)
            .with_source_ip("192.168.1.1")
            .with_system_load(0.5);

        assert!(context.timestamp.is_some());
        assert_eq!(context.trust_score, Some(0.8));
        assert_eq!(context.source_ip, Some("192.168.1.1".to_string()));
    }

    #[test]
    fn test_principal_entity_uid() {
        let principal = Principal::agent("agent-123");
        assert_eq!(principal.to_entity_uid(), "Agent::\"agent-123\"");

        let principal = Principal::user("user@example.com");
        assert_eq!(principal.to_entity_uid(), "User::\"user@example.com\"");
    }

    #[test]
    fn test_action_uid() {
        let action = Action::file_read();
        assert_eq!(action.to_action_uid(), "Action::\"File::read\"");
    }

    #[test]
    fn test_resource_uid() {
        let resource = Resource::file("/data/config.json");
        assert_eq!(resource.to_entity_uid(), "File::\"/data/config.json\"");
    }
}
