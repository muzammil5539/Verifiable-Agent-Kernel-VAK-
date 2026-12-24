//! ABAC (Attribute-Based Access Control) Policy Engine
//!
//! This module provides rate-limited policy evaluation with "deny on error" security.
//! Includes Cedar-style policy enforcement (POL-001, POL-003).
//!
//! # Features
//!
//! - Cedar-style policy enforcement (POL-001, POL-003)
//! - Dynamic context injection (POL-005)
//! - Policy hot-reloading (POL-006)
//! - Policy analysis & verification (POL-008)
//! - Rate-limited evaluation
//! - Context-integrated policy decisions (POL-005)

pub mod analyzer;
#[cfg(feature = "cedar")]
pub mod cedar;
pub mod context;
pub mod context_integration;
pub mod enforcer;
pub mod hot_reload;

// Re-export Cedar enforcer types (POL-001, POL-003)
pub use enforcer::{
    forbid_rule, permit_rule, Action, CedarEnforcer, CedarRule, Decision, EnforcerConfig,
    EnforcerError, EnforcerResult, PolicySet, Principal, Resource,
};
// Rename to avoid conflict with existing PolicyContext
pub use enforcer::PolicyContext as CedarContext;

// Re-export dynamic context types (POL-005)
pub use context::{
    AgentReputation, ContextConfig, ContextError, ContextProvider, ContextResult,
    DynamicContextCollector, GeolocationProvider, SystemMetrics,
};

// Re-export hot-reload types (POL-006)
pub use hot_reload::{
    HotReloadConfig, HotReloadDecision, HotReloadError, HotReloadMetrics, HotReloadResult,
    HotReloadablePolicyEngine, PolicySnapshot, PolicyVersion,
};

// Re-export context integration types (POL-005 complete)
pub use context_integration::{
    ContextSnapshot, EnrichedDecision, IntegratedPolicyEngine, IntegrationConfig, IntegrationError,
    IntegrationResult, RiskAssessment, RiskFactor,
};

// Re-export analyzer types (POL-008)
pub use analyzer::{
    AnalysisReport, AnalysisWarning, AnalyzerConfig, AnalyzerError, AnalyzerResult, CoverageReport,
    InvariantCondition, InvariantSeverity, PolicyAnalyzer, PolicyConflict, RedundantRule,
    SafetyInvariant, ViolationDetails,
};

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Policy effect: allow or deny
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyEffect {
    /// Allow the action to proceed
    Allow,
    /// Deny the action
    Deny,
}

/// Condition operator for attribute matching
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOperator {
    /// Exact equality match
    Equals,
    /// Not equal comparison
    NotEquals,
    /// String contains substring
    Contains,
    /// String starts with prefix
    StartsWith,
    /// String ends with suffix
    EndsWith,
    /// Numeric greater than
    GreaterThan,
    /// Numeric less than
    LessThan,
    /// Value is in a set
    In,
}

/// A condition that must be satisfied for a rule to match
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCondition {
    /// The attribute name to check
    pub attribute: String,
    /// The comparison operator
    pub operator: ConditionOperator,
    /// The expected value to compare against
    pub value: serde_json::Value,
}

/// A single policy rule
///
/// An unknown key is an error: a misspelt `conditions` would otherwise turn an
/// allow rule into an unconditional one.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Unique identifier for this rule
    pub id: String,
    /// Whether to allow or deny when matched
    pub effect: PolicyEffect,
    /// Glob pattern for resources this rule applies to
    pub resource_pattern: String,
    /// Glob pattern for actions this rule applies to
    pub action_pattern: String,
    /// Additional conditions that must be satisfied
    #[serde(default)]
    pub conditions: Vec<PolicyCondition>,
    /// Priority for rule ordering (higher = evaluated first)
    #[serde(default)]
    pub priority: i32,
    /// Human-readable description of the rule
    #[serde(default)]
    pub description: Option<String>,
}

/// Context for policy evaluation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyContext {
    /// The agent requesting the action
    pub agent_id: String,
    /// The role of the agent
    pub role: String,
    /// Agent attributes for condition evaluation
    pub attributes: HashMap<String, serde_json::Value>,
    /// Environment attributes for condition evaluation
    pub environment: HashMap<String, serde_json::Value>,
}

/// Result of policy evaluation
#[derive(Debug, Clone)]
pub struct PolicyDecision {
    /// Whether the action is allowed
    pub allowed: bool,
    /// ID of the rule that matched (if any)
    pub matched_rule: Option<String>,
    /// Human-readable explanation of the decision
    pub reason: String,
    /// Any errors that occurred during evaluation (denied on error for security)
    pub evaluation_errors: Vec<String>,
}

/// Policy rules configuration file format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// List of policy rules
    pub rules: Vec<PolicyRule>,
}

// Rate Limiting (Issue #13)

/// Configuration for rate limiting policy evaluations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Maximum requests per agent per second
    pub per_agent_per_second: u32,
    /// Maximum burst size (tokens in bucket)
    pub burst_size: u32,
    /// Whether rate limiting is enabled
    pub enabled: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_agent_per_second: 100,
            burst_size: 10,
            enabled: true,
        }
    }
}

impl RateLimitConfig {
    /// Create a permissive config for testing
    pub fn permissive() -> Self {
        Self {
            per_agent_per_second: 10000,
            burst_size: 1000,
            enabled: false,
        }
    }
}

/// Token bucket state for a single agent
#[derive(Debug, Clone)]
struct TokenBucket {
    /// Current number of tokens
    tokens: f64,
    /// Last time tokens were refilled
    last_refill: Instant,
    /// Tokens added per second
    rate: f64,
    /// Maximum tokens (burst size)
    max_tokens: f64,
}

impl TokenBucket {
    fn new(rate: f64, burst_size: f64) -> Self {
        Self {
            tokens: burst_size,
            last_refill: Instant::now(),
            rate,
            max_tokens: burst_size,
        }
    }

    /// Try to consume a token, returning true if allowed
    fn try_consume(&mut self) -> bool {
        self.refill();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Refill tokens based on elapsed time
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.max_tokens);
        self.last_refill = now;
    }
}

/// Rate limiter for policy evaluations
#[derive(Debug)]
pub struct RateLimiter {
    config: RateLimitConfig,
    buckets: Mutex<HashMap<String, TokenBucket>>,
}

impl RateLimiter {
    /// Create a new rate limiter with the given configuration
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Check if a request from the given agent is allowed
    pub fn check(&self, agent_id: &str) -> Result<(), PolicyError> {
        if !self.config.enabled {
            return Ok(());
        }

        let mut buckets = self
            .buckets
            .lock()
            .map_err(|_| PolicyError::RateLimitError {
                agent_id: agent_id.to_string(),
                reason: "Failed to acquire rate limiter lock".to_string(),
            })?;

        let bucket = buckets.entry(agent_id.to_string()).or_insert_with(|| {
            TokenBucket::new(
                self.config.per_agent_per_second as f64,
                self.config.burst_size as f64,
            )
        });

        if bucket.try_consume() {
            Ok(())
        } else {
            Err(PolicyError::RateLimitExceeded {
                agent_id: agent_id.to_string(),
                limit: self.config.per_agent_per_second,
            })
        }
    }

    /// Get the current configuration
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(RateLimitConfig::default())
    }
}

// Policy Evaluation Cache (Issue #40)

/// Configuration for policy evaluation caching
#[derive(Debug, Clone)]
pub struct CacheConfig {
    /// Whether caching is enabled
    pub enabled: bool,
    /// Maximum number of cached entries
    pub max_entries: usize,
    /// Time-to-live for cache entries
    pub ttl: Duration,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 1000,
            ttl: Duration::from_secs(60),
        }
    }
}

impl CacheConfig {
    /// Create a disabled cache config
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            max_entries: 0,
            ttl: Duration::ZERO,
        }
    }
}

/// A cached policy decision with expiry time
#[derive(Debug, Clone)]
struct CachedDecision {
    decision: PolicyDecision,
    expires_at: Instant,
}

/// LRU-style policy evaluation cache (Issue #40)
#[derive(Debug)]
struct PolicyCache {
    inner: Mutex<PolicyCacheInner>,
}

#[derive(Debug)]
struct PolicyCacheInner {
    entries: HashMap<String, CachedDecision>,
    config: CacheConfig,
    hits: u64,
    misses: u64,
}

impl PolicyCache {
    fn new(config: CacheConfig) -> Self {
        let max_entries = config.max_entries;
        Self {
            inner: Mutex::new(PolicyCacheInner {
                entries: HashMap::with_capacity(max_entries),
                config,
                hits: 0,
                misses: 0,
            }),
        }
    }

    /// Build a cache key from evaluation parameters
    fn cache_key(resource: &str, action: &str, context: &PolicyContext) -> String {
        format!(
            "{}:{}:{}:{}",
            context.agent_id, context.role, action, resource
        )
    }

    /// Look up a cached decision
    fn get(&self, key: &str) -> Option<PolicyDecision> {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return None,
        };

        if !inner.config.enabled {
            return None;
        }

        let result = inner.entries.get(key).and_then(|cached| {
            if Instant::now() < cached.expires_at {
                Some(cached.decision.clone())
            } else {
                None
            }
        });

        match result {
            Some(decision) => {
                inner.hits += 1;
                Some(decision)
            }
            None => {
                // Remove expired entry if it exists
                inner.entries.remove(key);
                inner.misses += 1;
                None
            }
        }
    }

    /// Insert a decision into the cache
    fn insert(&self, key: String, decision: PolicyDecision) {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return,
        };

        if !inner.config.enabled {
            return;
        }

        // Evict expired entries if at capacity
        if inner.entries.len() >= inner.config.max_entries {
            let now = Instant::now();
            inner.entries.retain(|_, v| now < v.expires_at);

            // If still at capacity, evict oldest
            if inner.entries.len() >= inner.config.max_entries {
                if let Some(oldest_key) = inner
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    inner.entries.remove(&oldest_key);
                }
            }
        }

        let ttl = inner.config.ttl;
        inner.entries.insert(
            key,
            CachedDecision {
                decision,
                expires_at: Instant::now() + ttl,
            },
        );
    }

    /// Invalidate the entire cache (called when rules change)
    fn invalidate(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.entries.clear();
        }
    }

    /// Get cache statistics
    fn stats(&self) -> (u64, u64, usize) {
        match self.inner.lock() {
            Ok(inner) => (inner.hits, inner.misses, inner.entries.len()),
            Err(_) => (0, 0, 0),
        }
    }
}

/// The ABAC Policy Engine
#[derive(Debug)]
pub struct PolicyEngine {
    rules: Vec<PolicyRule>,
    /// Rate limiter for preventing DoS attacks (Issue #13)
    rate_limiter: RateLimiter,
    /// Evaluation result cache (Issue #40)
    cache: PolicyCache,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyEngine {
    /// Create a new empty policy engine with default rate limiting and caching
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            rate_limiter: RateLimiter::default(),
            cache: PolicyCache::new(CacheConfig::default()),
        }
    }

    /// Create a new policy engine with custom rate limiting
    pub fn with_rate_limit(config: RateLimitConfig) -> Self {
        Self {
            rules: Vec::new(),
            rate_limiter: RateLimiter::new(config),
            cache: PolicyCache::new(CacheConfig::default()),
        }
    }

    /// Create a new policy engine with custom cache configuration
    pub fn with_cache(config: CacheConfig) -> Self {
        Self {
            rules: Vec::new(),
            rate_limiter: RateLimiter::default(),
            cache: PolicyCache::new(config),
        }
    }

    /// Create a new policy engine without rate limiting (for testing)
    pub fn new_unlimited() -> Self {
        Self {
            rules: Vec::new(),
            rate_limiter: RateLimiter::new(RateLimitConfig::permissive()),
            cache: PolicyCache::new(CacheConfig::disabled()),
        }
    }

    /// Load rules from a YAML file
    pub fn load_rules<P: AsRef<Path>>(&mut self, path: P) -> Result<(), PolicyError> {
        let content =
            std::fs::read_to_string(path).map_err(|e| PolicyError::IoError(e.to_string()))?;
        let config: PolicyConfig =
            serde_saphyr::from_str(&content).map_err(|e| PolicyError::ParseError(e.to_string()))?;
        self.rules = config.rules;
        self.rules.sort_by_key(|r| std::cmp::Reverse(r.priority));
        self.cache.invalidate(); // Rules changed, clear cache
        Ok(())
    }

    /// Add a rule programmatically
    pub fn add_rule(&mut self, rule: PolicyRule) {
        self.rules.push(rule);
        self.rules.sort_by_key(|r| std::cmp::Reverse(r.priority));
        self.cache.invalidate(); // Rules changed, clear cache
    }

    /// Check if the engine has any Allow rules (Issue #19: Default deny validation)
    pub fn has_allow_rules(&self) -> bool {
        self.rules.iter().any(|r| r.effect == PolicyEffect::Allow)
    }

    /// Get the number of loaded rules
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Validate that the policy configuration is production-ready
    /// Returns warnings for potentially problematic configurations
    pub fn validate_config(&self) -> Vec<String> {
        let mut warnings = Vec::new();

        if self.rules.is_empty() {
            warnings
                .push("No policies loaded - all actions will be denied (default deny)".to_string());
        } else if !self.has_allow_rules() {
            warnings.push("No Allow policies found - all actions will be denied".to_string());
        }

        // Check for overly permissive rules
        for rule in &self.rules {
            if rule.resource_pattern == "*"
                && rule.action_pattern == "*"
                && rule.effect == PolicyEffect::Allow
                && rule.conditions.is_empty()
            {
                warnings.push(format!(
                    "Rule '{}' allows all actions on all resources with no conditions (overly permissive)",
                    rule.id
                ));
            }
        }

        warnings
    }

    /// Get cache statistics: (hits, misses, current_entries) (Issue #40)
    pub fn cache_stats(&self) -> (u64, u64, usize) {
        self.cache.stats()
    }

    /// Invalidate the evaluation cache (Issue #40)
    ///
    /// Call this when external factors change that may affect policy decisions
    /// (e.g., context changes, reputation updates).
    pub fn invalidate_cache(&mut self) {
        self.cache.invalidate();
    }

    /// Evaluate a request against loaded policies with rate limiting
    ///
    /// Security: Implements "deny on error" behavior - if any condition evaluation
    /// fails, the request is denied to prevent security bypasses.
    ///
    /// Rate limiting: Returns error if agent exceeds request limit (Issue #13)
    pub fn evaluate_with_rate_limit(
        &self,
        resource: &str,
        action: &str,
        context: &PolicyContext,
    ) -> Result<PolicyDecision, PolicyError> {
        // Check rate limit first (Issue #13)
        self.rate_limiter.check(&context.agent_id)?;
        Ok(self.evaluate(resource, action, context))
    }

    /// Evaluate a request against loaded policies
    ///
    /// Security: Implements "deny on error" behavior - if any condition evaluation
    /// fails, the request is denied to prevent security bypasses.
    ///
    /// Results are cached for repeated evaluations with the same parameters (Issue #40).
    pub fn evaluate(
        &self,
        resource: &str,
        action: &str,
        context: &PolicyContext,
    ) -> PolicyDecision {
        // Check cache first (Issue #40)
        let cache_key = PolicyCache::cache_key(resource, action, context);
        if let Some(cached) = self.cache.get(&cache_key) {
            return cached;
        }

        let decision = self.evaluate_uncached(resource, action, context);

        // Only cache successful evaluations (no errors)
        if decision.evaluation_errors.is_empty() {
            self.cache.insert(cache_key, decision.clone());
        }

        decision
    }

    /// Evaluate without consulting cache (internal)
    fn evaluate_uncached(
        &self,
        resource: &str,
        action: &str,
        context: &PolicyContext,
    ) -> PolicyDecision {
        // Default deny if no rules match
        let mut decision = PolicyDecision {
            allowed: false,
            matched_rule: None,
            reason: "No matching rule found (default deny)".to_string(),
            evaluation_errors: Vec::new(),
        };

        for rule in &self.rules {
            if self.matches_pattern(&rule.resource_pattern, resource)
                && self.matches_pattern(&rule.action_pattern, action)
            {
                // Evaluate conditions with proper error handling
                match self.evaluate_conditions_safe(rule, context) {
                    Ok(true) => {
                        decision = PolicyDecision {
                            allowed: rule.effect == PolicyEffect::Allow,
                            matched_rule: Some(rule.id.clone()),
                            reason: format!("Matched rule '{}': {:?}", rule.id, rule.effect),
                            evaluation_errors: Vec::new(),
                        };
                        break;
                    }
                    Ok(false) => {
                        // Conditions didn't match, continue to next rule
                        continue;
                    }
                    Err(errors) => {
                        // Security: Deny on error to prevent bypasses
                        decision = PolicyDecision {
                            allowed: false,
                            matched_rule: Some(rule.id.clone()),
                            reason: format!(
                                "Denied due to condition evaluation error in rule '{}' (deny on error)",
                                rule.id
                            ),
                            evaluation_errors: errors,
                        };
                        // Stop here: a later allow rule must not override
                        // a rule that couldn't be checked.
                        break;
                    }
                }
            }
        }

        decision
    }

    /// Evaluate a request and return a Result for explicit error handling
    pub fn evaluate_strict(
        &self,
        resource: &str,
        action: &str,
        context: &PolicyContext,
    ) -> Result<PolicyDecision, PolicyError> {
        let decision = self.evaluate(resource, action, context);

        if !decision.evaluation_errors.is_empty() {
            return Err(PolicyError::ConditionEvaluationError {
                attribute: "multiple".to_string(),
                reason: decision.evaluation_errors.join("; "),
            });
        }

        Ok(decision)
    }

    /// Check if a pattern matches a value: `*` stands for any run of
    /// characters, wherever it is.
    fn matches_pattern(&self, pattern: &str, value: &str) -> bool {
        enforcer::rule_pattern_matches(pattern, value)
    }

    /// Evaluate a rule's conditions.
    ///
    /// Returns `Ok(true)` if all hold and `Ok(false)` if any is false. A
    /// condition that can't be checked (wrong type) is an error. A missing
    /// attribute is an error for a deny rule, so the rule isn't skipped, and
    /// leaves an allow rule unmatched.
    fn evaluate_conditions_safe(
        &self,
        rule: &PolicyRule,
        context: &PolicyContext,
    ) -> Result<bool, Vec<String>> {
        let mut errors = Vec::new();
        let mut missing = Vec::new();

        for condition in &rule.conditions {
            let actual = self.resolve_attribute(&condition.attribute, context);
            match check_condition(condition, actual.as_ref()) {
                ConditionCheck::Holds(true) => {}
                ConditionCheck::Holds(false) => return Ok(false),
                ConditionCheck::Missing => missing.push(format!(
                    "Attribute '{}' is missing, so the rule can't be checked",
                    condition.attribute
                )),
                ConditionCheck::Unusable(e) => errors.push(format!(
                    "Failed to compare attribute '{}': {}",
                    condition.attribute, e
                )),
            }
        }

        let allows = rule.effect == PolicyEffect::Allow;
        if allows && errors.is_empty() {
            return Ok(missing.is_empty());
        }

        errors.append(&mut missing);
        if errors.is_empty() {
            Ok(true)
        } else {
            Err(errors)
        }
    }

    /// Resolve an attribute from context
    fn resolve_attribute(
        &self,
        attribute: &str,
        context: &PolicyContext,
    ) -> Option<serde_json::Value> {
        match attribute {
            "agent_id" => Some(serde_json::Value::String(context.agent_id.clone())),
            "role" => Some(serde_json::Value::String(context.role.clone())),
            attr if attr.starts_with("attr.") => {
                let key = &attr[5..];
                context.attributes.get(key).cloned()
            }
            attr if attr.starts_with("env.") => {
                let key = &attr[4..];
                context.environment.get(key).cloned()
            }
            _ => context.attributes.get(attribute).cloned(),
        }
    }
}

/// Whether a condition holds for the value found, if any.
pub(crate) enum ConditionCheck {
    /// The condition could be checked
    Holds(bool),
    /// The attribute isn't there
    Missing,
    /// The values can't be compared with this operator
    Unusable(String),
}

/// Check one condition. Both policy engines in this module use this, so a
/// condition that can't be checked is never read as a plain "no".
pub(crate) fn check_condition(
    condition: &PolicyCondition,
    actual: Option<&serde_json::Value>,
) -> ConditionCheck {
    let Some(actual) = actual else {
        return ConditionCheck::Missing;
    };
    match compare_values(&condition.operator, actual, &condition.value) {
        Ok(holds) => ConditionCheck::Holds(holds),
        Err(e) => ConditionCheck::Unusable(e),
    }
}

/// Compare values using the specified operator
fn compare_values(
    operator: &ConditionOperator,
    actual: &serde_json::Value,
    expected: &serde_json::Value,
) -> Result<bool, String> {
    let strings = |name: &str| match (actual.as_str(), expected.as_str()) {
        (Some(a), Some(e)) => Ok((a, e)),
        (None, _) => Err(format!("Actual value is not a string for {name} operator")),
        (_, None) => Err(format!(
            "Expected value is not a string for {name} operator"
        )),
    };
    let numbers = |name: &str| match (actual.as_f64(), expected.as_f64()) {
        (Some(a), Some(e)) => Ok((a, e)),
        (None, _) => Err(format!("Actual value is not a number for {name} operator")),
        (_, None) => Err(format!(
            "Expected value is not a number for {name} operator"
        )),
    };
    // `"true"` is not `true`. Comparing across types would quietly answer "no".
    let same_kind = |other: &serde_json::Value| {
        other.is_null() || std::mem::discriminant(actual) == std::mem::discriminant(other)
    };

    match operator {
        ConditionOperator::Equals | ConditionOperator::NotEquals if !same_kind(expected) => {
            Err("Values have different types".to_string())
        }
        ConditionOperator::Equals => Ok(actual == expected),
        ConditionOperator::NotEquals => Ok(actual != expected),
        ConditionOperator::Contains => strings("Contains").map(|(a, e)| a.contains(e)),
        ConditionOperator::StartsWith => strings("StartsWith").map(|(a, e)| a.starts_with(e)),
        ConditionOperator::EndsWith => strings("EndsWith").map(|(a, e)| a.ends_with(e)),
        ConditionOperator::GreaterThan => numbers("GreaterThan").map(|(a, e)| a > e),
        ConditionOperator::LessThan => numbers("LessThan").map(|(a, e)| a < e),
        ConditionOperator::In => match expected.as_array() {
            Some(list) if list.contains(actual) => Ok(true),
            Some(list) if list.is_empty() || list.iter().any(same_kind) => Ok(false),
            Some(_) => Err("Values have different types".to_string()),
            None => Err("Expected value is not an array for In operator".to_string()),
        },
    }
}

/// Policy engine errors
#[derive(Debug, Clone)]
pub enum PolicyError {
    /// I/O error reading policy file
    IoError(String),
    /// Error parsing policy file
    ParseError(String),
    /// Invalid rule definition
    InvalidRule(String),
    /// Error evaluating a condition
    ConditionEvaluationError {
        /// The condition that failed
        attribute: String,
        /// The reason for the failure
        reason: String,
    },
    /// Attribute not found during evaluation
    AttributeNotFound(String),
    /// Rate limit exceeded (Issue #13)
    RateLimitExceeded {
        /// The agent that exceeded the limit
        agent_id: String,
        /// The limit that was exceeded
        limit: u32,
    },
    /// Rate limiter internal error
    RateLimitError {
        /// The agent involved
        agent_id: String,
        /// The error reason
        reason: String,
    },
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::IoError(e) => write!(f, "IO error: {}", e),
            PolicyError::ParseError(e) => write!(f, "Parse error: {}", e),
            PolicyError::InvalidRule(e) => write!(f, "Invalid rule: {}", e),
            PolicyError::ConditionEvaluationError { attribute, reason } => {
                write!(
                    f,
                    "Condition evaluation error for '{}': {}",
                    attribute, reason
                )
            }
            PolicyError::AttributeNotFound(attr) => {
                write!(f, "Attribute not found: {}", attr)
            }
            PolicyError::RateLimitExceeded { agent_id, limit } => {
                write!(
                    f,
                    "Rate limit exceeded for agent '{}': {} requests/second limit",
                    agent_id, limit
                )
            }
            PolicyError::RateLimitError { agent_id, reason } => {
                write!(f, "Rate limiter error for agent '{}': {}", agent_id, reason)
            }
        }
    }
}

impl std::error::Error for PolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_context() -> PolicyContext {
        let mut attributes = HashMap::new();
        attributes.insert("clearance".to_string(), serde_json::json!("secret"));
        attributes.insert("department".to_string(), serde_json::json!("engineering"));

        PolicyContext {
            agent_id: "agent-001".to_string(),
            role: "developer".to_string(),
            attributes,
            environment: HashMap::new(),
        }
    }

    #[test]
    fn test_allow_rule() {
        let mut engine = PolicyEngine::new();
        engine.add_rule(PolicyRule {
            id: "allow-read".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "files/*".to_string(),
            action_pattern: "read".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });

        let ctx = test_context();
        let decision = engine.evaluate("files/test.txt", "read", &ctx);
        assert!(decision.allowed);
        assert!(decision.evaluation_errors.is_empty());
    }

    #[test]
    fn test_deny_rule() {
        let mut engine = PolicyEngine::new();
        engine.add_rule(PolicyRule {
            id: "deny-delete".to_string(),
            effect: PolicyEffect::Deny,
            resource_pattern: "*".to_string(),
            action_pattern: "delete".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });

        let ctx = test_context();
        let decision = engine.evaluate("files/test.txt", "delete", &ctx);
        assert!(!decision.allowed);
        assert!(decision.evaluation_errors.is_empty());
    }

    #[test]
    fn test_condition_evaluation() {
        let mut engine = PolicyEngine::new();
        engine.add_rule(PolicyRule {
            id: "allow-secret".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "classified/*".to_string(),
            action_pattern: "*".to_string(),
            conditions: vec![PolicyCondition {
                attribute: "attr.clearance".to_string(),
                operator: ConditionOperator::Equals,
                value: serde_json::json!("secret"),
            }],
            priority: 1,
            description: None,
        });

        let ctx = test_context();
        let decision = engine.evaluate("classified/doc.pdf", "read", &ctx);
        assert!(decision.allowed);
        assert!(decision.evaluation_errors.is_empty());
    }

    #[test]
    fn test_default_deny() {
        let engine = PolicyEngine::new_unlimited();
        let ctx = test_context();
        let decision = engine.evaluate("anything", "anything", &ctx);
        assert!(!decision.allowed);
        assert!(decision.evaluation_errors.is_empty());
    }

    #[test]
    fn test_deny_on_type_mismatch_error() {
        // Test that condition evaluation errors result in denial (security)
        let mut engine = PolicyEngine::new_unlimited();
        engine.add_rule(PolicyRule {
            id: "allow-with-bad-condition".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "*".to_string(),
            action_pattern: "*".to_string(),
            conditions: vec![PolicyCondition {
                // This will cause an error because we're comparing a string with GreaterThan
                attribute: "attr.clearance".to_string(),
                operator: ConditionOperator::GreaterThan,
                value: serde_json::json!(10), // clearance is "secret", not a number
            }],
            priority: 1,
            description: None,
        });

        let ctx = test_context();
        let decision = engine.evaluate("anything", "anything", &ctx);
        // Should be denied due to condition evaluation error (deny on error)
        assert!(!decision.allowed);
        assert!(!decision.evaluation_errors.is_empty());
    }

    fn rule(
        id: &str,
        effect: PolicyEffect,
        resource: &str,
        condition: Option<(&str, serde_json::Value)>,
        priority: i32,
    ) -> PolicyRule {
        PolicyRule {
            id: id.to_string(),
            effect,
            resource_pattern: resource.to_string(),
            action_pattern: "*".to_string(),
            conditions: condition
                .into_iter()
                .map(|(attribute, value)| PolicyCondition {
                    attribute: attribute.to_string(),
                    operator: ConditionOperator::Equals,
                    value,
                })
                .collect(),
            priority,
            description: None,
        }
    }

    #[test]
    fn a_later_allow_does_not_override_a_deny_rule_that_cannot_be_checked() {
        // Missing attribute, and a string where the rule has a boolean.
        for attribute in ["attr.not_there", "attr.clearance"] {
            let mut engine = PolicyEngine::new_unlimited();
            engine.add_rule(rule(
                "block",
                PolicyEffect::Deny,
                "*",
                Some((attribute, serde_json::json!(true))),
                10,
            ));
            engine.add_rule(rule("open", PolicyEffect::Allow, "*", None, 1));

            let decision = engine.evaluate("anything", "read", &test_context());
            assert!(!decision.allowed, "{attribute}");
            assert_eq!(decision.matched_rule.as_deref(), Some("block"));
        }
    }

    #[test]
    fn a_deny_pattern_with_a_wildcard_in_the_middle_matches() {
        let mut engine = PolicyEngine::new_unlimited();
        engine.add_rule(rule(
            "block",
            PolicyEffect::Deny,
            "/home/*/.ssh/*",
            None,
            10,
        ));
        engine.add_rule(rule("open", PolicyEffect::Allow, "*", None, 1));

        let ctx = test_context();
        assert!(!engine.evaluate("/home/a/.ssh/id_rsa", "read", &ctx).allowed);
        assert!(engine.evaluate("/home/a/notes", "read", &ctx).allowed);
    }

    #[test]
    fn a_misspelt_rule_key_is_refused() {
        let yaml = "rules:\n  - id: a\n    effect: allow\n    resource_pattern: \"*\"\n    action_pattern: \"*\"\n    condtions: []\n";
        assert!(serde_saphyr::from_str::<PolicyConfig>(yaml).is_err());
    }

    #[test]
    fn test_evaluate_strict_returns_error() {
        let mut engine = PolicyEngine::new_unlimited();
        engine.add_rule(PolicyRule {
            id: "allow-with-bad-condition".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "*".to_string(),
            action_pattern: "*".to_string(),
            conditions: vec![PolicyCondition {
                attribute: "attr.clearance".to_string(),
                operator: ConditionOperator::GreaterThan,
                value: serde_json::json!(10),
            }],
            priority: 1,
            description: None,
        });

        let ctx = test_context();
        let result = engine.evaluate_strict("anything", "anything", &ctx);
        assert!(result.is_err());
    }

    // Issue #13: Rate limiting tests
    #[test]
    fn test_rate_limiting_basic() {
        let config = RateLimitConfig {
            per_agent_per_second: 2,
            burst_size: 2,
            enabled: true,
        };
        let mut engine = PolicyEngine::with_rate_limit(config);
        engine.add_rule(PolicyRule {
            id: "allow-all".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "*".to_string(),
            action_pattern: "*".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });

        let ctx = test_context();

        // First two requests should succeed (burst size = 2)
        assert!(engine
            .evaluate_with_rate_limit("test", "read", &ctx)
            .is_ok());
        assert!(engine
            .evaluate_with_rate_limit("test", "read", &ctx)
            .is_ok());

        // Third request should be rate limited
        let result = engine.evaluate_with_rate_limit("test", "read", &ctx);
        assert!(matches!(result, Err(PolicyError::RateLimitExceeded { .. })));
    }

    #[test]
    fn test_rate_limit_per_agent() {
        let config = RateLimitConfig {
            per_agent_per_second: 1,
            burst_size: 1,
            enabled: true,
        };
        let engine = PolicyEngine::with_rate_limit(config);

        let ctx1 = PolicyContext {
            agent_id: "agent-001".to_string(),
            role: "user".to_string(),
            attributes: HashMap::new(),
            environment: HashMap::new(),
        };
        let ctx2 = PolicyContext {
            agent_id: "agent-002".to_string(),
            role: "user".to_string(),
            attributes: HashMap::new(),
            environment: HashMap::new(),
        };

        // First request from agent-001 succeeds
        assert!(engine
            .evaluate_with_rate_limit("test", "read", &ctx1)
            .is_ok());

        // First request from agent-002 also succeeds (different agent)
        assert!(engine
            .evaluate_with_rate_limit("test", "read", &ctx2)
            .is_ok());

        // Second request from agent-001 should be rate limited
        let result = engine.evaluate_with_rate_limit("test", "read", &ctx1);
        assert!(
            matches!(result, Err(PolicyError::RateLimitExceeded { agent_id, .. }) if agent_id == "agent-001")
        );
    }

    // Issue #19: Default deny policy validation tests
    #[test]
    fn test_has_allow_rules() {
        let mut engine = PolicyEngine::new_unlimited();
        assert!(!engine.has_allow_rules());

        engine.add_rule(PolicyRule {
            id: "deny-all".to_string(),
            effect: PolicyEffect::Deny,
            resource_pattern: "*".to_string(),
            action_pattern: "*".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });
        assert!(!engine.has_allow_rules());

        engine.add_rule(PolicyRule {
            id: "allow-read".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "files/*".to_string(),
            action_pattern: "read".to_string(),
            conditions: vec![],
            priority: 2,
            description: None,
        });
        assert!(engine.has_allow_rules());
    }

    #[test]
    fn test_validate_config_empty() {
        let engine = PolicyEngine::new_unlimited();
        let warnings = engine.validate_config();
        assert!(!warnings.is_empty());
        assert!(warnings[0].contains("No policies loaded"));
    }

    #[test]
    fn test_validate_config_no_allow() {
        let mut engine = PolicyEngine::new_unlimited();
        engine.add_rule(PolicyRule {
            id: "deny-all".to_string(),
            effect: PolicyEffect::Deny,
            resource_pattern: "*".to_string(),
            action_pattern: "*".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });

        let warnings = engine.validate_config();
        assert!(!warnings.is_empty());
        assert!(warnings[0].contains("No Allow policies"));
    }

    #[test]
    fn test_validate_config_overly_permissive() {
        let mut engine = PolicyEngine::new_unlimited();
        engine.add_rule(PolicyRule {
            id: "allow-everything".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "*".to_string(),
            action_pattern: "*".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });

        let warnings = engine.validate_config();
        assert!(!warnings.is_empty());
        assert!(warnings[0].contains("overly permissive"));
    }

    // Issue #40: Caching tests
    #[test]
    fn test_cache_hit() {
        let mut engine = PolicyEngine::new();
        engine.add_rule(PolicyRule {
            id: "allow-read".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "files/*".to_string(),
            action_pattern: "read".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });

        let ctx = test_context();

        // First evaluation is a cache miss
        let decision1 = engine.evaluate("files/test.txt", "read", &ctx);
        assert!(decision1.allowed);

        let (hits, misses, _) = engine.cache_stats();
        assert_eq!(hits, 0);
        assert_eq!(misses, 1);

        // Second evaluation should be a cache hit
        let decision2 = engine.evaluate("files/test.txt", "read", &ctx);
        assert!(decision2.allowed);

        let (hits, misses, _) = engine.cache_stats();
        assert_eq!(hits, 1);
        assert_eq!(misses, 1);
    }

    #[test]
    fn test_cache_invalidated_on_rule_change() {
        let mut engine = PolicyEngine::new();
        engine.add_rule(PolicyRule {
            id: "allow-read".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "files/*".to_string(),
            action_pattern: "read".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });

        let ctx = test_context();
        engine.evaluate("files/test.txt", "read", &ctx);

        let (_, _, entries) = engine.cache_stats();
        assert_eq!(entries, 1);

        // Adding a new rule should invalidate cache
        engine.add_rule(PolicyRule {
            id: "deny-write".to_string(),
            effect: PolicyEffect::Deny,
            resource_pattern: "*".to_string(),
            action_pattern: "write".to_string(),
            conditions: vec![],
            priority: 2,
            description: None,
        });

        let (_, _, entries) = engine.cache_stats();
        assert_eq!(entries, 0);
    }

    #[test]
    fn test_cache_disabled() {
        let mut engine = PolicyEngine::new_unlimited(); // Cache disabled for unlimited
        engine.add_rule(PolicyRule {
            id: "allow-read".to_string(),
            effect: PolicyEffect::Allow,
            resource_pattern: "files/*".to_string(),
            action_pattern: "read".to_string(),
            conditions: vec![],
            priority: 1,
            description: None,
        });

        let ctx = test_context();
        engine.evaluate("files/test.txt", "read", &ctx);
        engine.evaluate("files/test.txt", "read", &ctx);

        let (hits, _, entries) = engine.cache_stats();
        assert_eq!(hits, 0);
        assert_eq!(entries, 0);
    }

    #[test]
    fn test_cache_config_defaults() {
        let config = CacheConfig::default();
        assert!(config.enabled);
        assert_eq!(config.max_entries, 1000);
        assert_eq!(config.ttl, Duration::from_secs(60));
    }
}
