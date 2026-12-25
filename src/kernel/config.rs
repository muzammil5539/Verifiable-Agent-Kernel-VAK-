//! # Kernel Configuration
//!
//! This module provides configuration structures for the VAK kernel.
//! Configuration can be loaded from files, environment variables, or constructed programmatically.
//!
//! ## Configuration Sources
//!
//! [`KernelConfig::from_file`] reads a YAML or JSON file over the defaults.
//! [`KernelConfig::from_env`] reads `VAK_*` environment variables over the
//! defaults. TOML files are refused.
//!
//! ## Example Configuration File (YAML)
//!
//! ```yaml
//! name: production-kernel
//! max_concurrent_agents: 100
//!
//! security:
//!   enable_sandboxing: true
//!
//! audit:
//!   enabled: true
//!   log_path: audit.jsonl
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::guard::{validate_required_level, validate_tool_pattern, Assurance};
use super::ifc::LabelConfig;
use super::types::KernelError;

/// Main kernel configuration structure.
///
/// This structure holds all configuration options for the VAK kernel.
/// It can be constructed using the builder pattern or loaded from a file.
///
/// # Example
///
/// ```rust
/// use vak::kernel::config::KernelConfig;
///
/// // Using defaults
/// let config = KernelConfig::default();
///
/// // Using builder pattern
/// let config = KernelConfig::builder()
///     .name("my-kernel")
///     .max_concurrent_agents(50)
///     .build();
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelConfig {
    /// Human-readable name for this kernel instance.
    #[serde(default = "default_name")]
    pub name: String,

    /// Maximum number of agents that can run concurrently.
    #[serde(default = "default_max_concurrent_agents")]
    pub max_concurrent_agents: usize,

    /// Maximum execution time for a single tool invocation.
    #[serde(default = "default_max_execution_time")]
    pub max_execution_time: Duration,

    /// Security-related configuration.
    #[serde(default)]
    pub security: SecurityConfig,

    /// Audit logging configuration.
    #[serde(default)]
    pub audit: AuditConfig,

    /// Policy engine configuration.
    #[serde(default)]
    pub policy: PolicyConfig,

    /// Resource limits configuration.
    #[serde(default)]
    pub resources: ResourceConfig,
}

fn default_name() -> String {
    "vak-kernel".to_string()
}

fn default_max_concurrent_agents() -> usize {
    10
}

fn default_max_execution_time() -> Duration {
    Duration::from_secs(30)
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            name: default_name(),
            max_concurrent_agents: default_max_concurrent_agents(),
            max_execution_time: default_max_execution_time(),
            security: SecurityConfig::default(),
            audit: AuditConfig::default(),
            policy: PolicyConfig::default(),
            resources: ResourceConfig::default(),
        }
    }
}

impl KernelConfig {
    /// Creates a new configuration builder.
    #[must_use]
    pub fn builder() -> KernelConfigBuilder {
        KernelConfigBuilder::default()
    }

    /// Validates the configuration and returns an error if invalid.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `max_concurrent_agents` is 0
    /// - `max_execution_time` is 0
    /// - `policy.format` is `cedar` in a build without the `cedar` feature
    /// - `policy.datalog`, `policy.argument_limits` or
    ///   `policy.prompt_injection` is set in a build without the `reasoner`
    ///   feature, or `policy.prompt_injection` has a
    ///   threshold outside `0.0..=1.0` or a `max_input_length` of 0
    /// - `policy.quorum` is set in a build without the `swarm` feature
    /// - a `policy.min_assurance` tool pattern is malformed, or requires
    ///   `experimental`
    /// - a `security.tool_memory_limit_bytes` tool pattern is malformed, or
    ///   its limit is 0
    /// - `security.require_signed_requests` is on: request signatures aren't
    ///   checked, so the kernel won't start as if they were
    /// - `audit.max_log_size_bytes` or `audit.retention_count` differs from
    ///   its default: the audit log is never trimmed
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.security.require_signed_requests {
            return Err(KernelError::InvalidConfiguration {
                message: "security.require_signed_requests is on, but VAK doesn't check request \
                          signatures yet and would accept unsigned requests; remove the setting"
                    .to_string(),
            });
        }

        for (key, changed) in [
            (
                "audit.max_log_size_bytes",
                self.audit.max_log_size_bytes != default_max_log_size(),
            ),
            (
                "audit.retention_count",
                self.audit.retention_count != default_log_retention(),
            ),
        ] {
            if changed {
                return Err(KernelError::InvalidConfiguration {
                    message: format!(
                        "{key} is set, but the audit log is never rotated or trimmed (that would \
                         break its proofs); remove the setting"
                    ),
                });
            }
        }

        for (pattern, bytes) in &self.security.tool_memory_limit_bytes {
            validate_tool_pattern(pattern)
                .and_then(|()| {
                    if *bytes == 0 {
                        Err(format!(
                            "the limit for '{pattern}' is 0 bytes, which no call can run under"
                        ))
                    } else {
                        Ok(())
                    }
                })
                .map_err(|message| KernelError::InvalidConfiguration {
                    message: format!("security.tool_memory_limit_bytes: {message}"),
                })?;
        }

        for (pattern, level) in &self.policy.min_assurance {
            validate_tool_pattern(pattern)
                .and_then(|()| validate_required_level(*level))
                .map_err(|message| KernelError::InvalidConfiguration {
                    message: format!("policy.min_assurance: {message}"),
                })?;
        }

        self.policy
            .labels
            .validate()
            .map_err(|message| KernelError::InvalidConfiguration {
                message: format!("policy.labels: {message}"),
            })?;

        if let Some(settings) = &self.policy.prompt_injection {
            settings
                .validate()
                .map_err(|message| KernelError::InvalidConfiguration {
                    message: format!("policy.prompt_injection: {message}"),
                })?;
        }

        for (key, on) in [
            ("policy.datalog", self.policy.datalog),
            (
                "policy.argument_limits",
                self.policy.argument_limits.is_some(),
            ),
            (
                "policy.prompt_injection",
                self.policy.prompt_injection.is_some(),
            ),
        ] {
            if on && !cfg!(feature = "reasoner") {
                return Err(KernelError::InvalidConfiguration {
                    message: format!(
                        "{key} is set, but this build of vak lacks the `reasoner` feature"
                    ),
                });
            }
        }

        if self.policy.quorum.is_some() && !cfg!(feature = "swarm") {
            return Err(KernelError::InvalidConfiguration {
                message: "policy.quorum is set, but this build of vak lacks the `swarm` feature"
                    .to_string(),
            });
        }

        if self.policy.format == PolicyFormat::Cedar && !cfg!(feature = "cedar") {
            return Err(KernelError::InvalidConfiguration {
                message: "policy.format is cedar, but this build of vak lacks the `cedar` feature"
                    .to_string(),
            });
        }

        if self.max_concurrent_agents == 0 {
            return Err(KernelError::InvalidConfiguration {
                message: "max_concurrent_agents must be greater than 0".to_string(),
            });
        }

        if self.max_execution_time.is_zero() {
            return Err(KernelError::InvalidConfiguration {
                message: "max_execution_time must be greater than 0".to_string(),
            });
        }

        if self.resources.max_memory_mb == 0 {
            return Err(KernelError::InvalidConfiguration {
                message: "max_memory_mb must be greater than 0".to_string(),
            });
        }

        Ok(())
    }

    /// Loads configuration from a file.
    ///
    /// Supports TOML, YAML, and JSON formats (detected by extension).
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the configuration file
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or parsed.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use vak::kernel::config::KernelConfig;
    ///
    /// let config = KernelConfig::from_file("vak.yaml")?;
    /// # Ok::<(), vak::kernel::types::KernelError>(())
    /// ```
    pub fn from_file(path: impl Into<PathBuf>) -> Result<Self, KernelError> {
        let path = path.into();

        let content =
            std::fs::read_to_string(&path).map_err(|e| KernelError::InvalidConfiguration {
                message: format!("Failed to read config file '{}': {}", path.display(), e),
            })?;

        let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");

        let config: Self = match extension.to_lowercase().as_str() {
            "yaml" | "yml" => {
                serde_saphyr::from_str(&content).map_err(|e| KernelError::InvalidConfiguration {
                    message: format!("Failed to parse YAML config: {}", e),
                })?
            }
            "json" => {
                serde_json::from_str(&content).map_err(|e| KernelError::InvalidConfiguration {
                    message: format!("Failed to parse JSON config: {}", e),
                })?
            }
            "toml" => {
                // For TOML, we need to handle Duration serialization specially
                // Using a simple key-value approach for now
                return Err(KernelError::InvalidConfiguration {
                    message: "TOML configuration is not yet supported. Use YAML or JSON."
                        .to_string(),
                });
            }
            _ => {
                return Err(KernelError::InvalidConfiguration {
                    message: format!(
                        "Unsupported config file extension: '{}'. Use .yaml, .yml, or .json",
                        extension
                    ),
                });
            }
        };

        config.validate()?;
        Ok(config)
    }

    /// Loads configuration from environment variables.
    ///
    /// Environment variables are prefixed with `VAK_` and use `__` as a separator
    /// for nested values. For example:
    /// - `VAK_NAME` sets `name`
    /// - `VAK_MAX_CONCURRENT_AGENTS` sets `max_concurrent_agents`
    /// - `VAK_SECURITY__ENABLE_SANDBOXING` sets `security.enable_sandboxing`
    ///
    /// An on/off variable takes `true`, `1`, `yes` or `on`, or `false`, `0`,
    /// `no` or `off`, in any case. Any other value is logged as an error and
    /// read as the safer of the two. Use [`KernelConfig::try_from_env`] to
    /// refuse it instead.
    ///
    /// # Example
    ///
    /// ```rust
    /// use vak::kernel::config::KernelConfig;
    ///
    /// // With VAK_NAME=my-kernel and VAK_MAX_CONCURRENT_AGENTS=50 set
    /// let config = KernelConfig::from_env();
    /// ```
    #[must_use]
    pub fn from_env() -> Self {
        let (config, errors) = Self::load_env(env_var);
        for error in errors {
            tracing::error!("{error}");
        }
        config
    }

    /// Like [`KernelConfig::from_env`], but refuses a value it doesn't
    /// recognize for an on/off variable.
    ///
    /// # Errors
    ///
    /// [`KernelError::InvalidConfiguration`] naming every such variable.
    pub fn try_from_env() -> Result<Self, KernelError> {
        let (config, errors) = Self::load_env(env_var);
        if errors.is_empty() {
            Ok(config)
        } else {
            Err(KernelError::InvalidConfiguration {
                message: errors.join("; "),
            })
        }
    }

    /// The configuration `env_var` describes, and what was wrong with it. A
    /// switch with a wrong value is set to its safer side.
    fn load_env(env_var: impl Fn(&str) -> Option<String>) -> (Self, Vec<String>) {
        let mut errors = Vec::new();
        // `safe` is the side a switch takes when its value can't be read.
        let mut env_switch = |name: &str, safe: bool| {
            let value = env_var(name)?;
            if value.trim().is_empty() {
                return None;
            }
            Some(parse_switch(&value).unwrap_or_else(|| {
                errors.push(format!(
                    "{name} is '{value}': use true, 1, yes or on, or false, 0, no or off"
                ));
                safe
            }))
        };
        let mut config = Self::default();

        // Load top-level settings
        if let Some(name) = env_var("VAK_NAME") {
            config.name = name;
        }
        if let Some(n) = parsed(&env_var, "VAK_MAX_CONCURRENT_AGENTS") {
            config.max_concurrent_agents = n;
        }
        if let Some(secs) = parsed(&env_var, "VAK_MAX_EXECUTION_TIME_SECS") {
            config.max_execution_time = Duration::from_secs(secs);
        }

        // Load security settings
        if let Some(on) = env_switch("VAK_SECURITY__ENABLE_SANDBOXING", true) {
            config.security.enable_sandboxing = on;
        }
        if let Some(on) = env_switch("VAK_SECURITY__REQUIRE_SIGNED_REQUESTS", true) {
            config.security.require_signed_requests = on;
        }
        if let Some(on) = env_switch("VAK_SECURITY__ENABLE_RATE_LIMITING", true) {
            config.security.enable_rate_limiting = on;
        }
        if let Some(n) = parsed(&env_var, "VAK_SECURITY__MAX_REQUESTS_PER_MINUTE") {
            config.security.max_requests_per_minute = n;
        }

        // Load audit settings
        if let Some(on) = env_switch("VAK_AUDIT__ENABLED", true) {
            config.audit.enabled = on;
        }
        if let Some(on) = env_switch("VAK_AUDIT__INCLUDE_BODIES", false) {
            config.audit.include_bodies = on;
        }
        if let Some(log_path) = env_var("VAK_AUDIT__LOG_PATH") {
            config.audit.log_path = Some(PathBuf::from(log_path));
        }
        if let Some(format) = env_var("VAK_AUDIT__FORMAT") {
            config.audit.format = match format.to_lowercase().as_str() {
                "sqlite" => AuditLogFormat::Sqlite,
                _ => AuditLogFormat::Jsonl,
            };
        }

        // Load policy settings
        if let Some(on) = env_switch("VAK_POLICY__ENABLED", true) {
            config.policy.enabled = on;
        }
        if let Some(default_decision) = env_var("VAK_POLICY__DEFAULT_DECISION") {
            config.policy.default_decision = match default_decision.to_lowercase().as_str() {
                "allow" => DefaultPolicyDecision::Allow,
                _ => DefaultPolicyDecision::Deny,
            };
        }
        if let Some(format) = env_var("VAK_POLICY__FORMAT") {
            config.policy.format = match format.to_lowercase().as_str() {
                "cedar" => PolicyFormat::Cedar,
                _ => PolicyFormat::Yaml,
            };
        }
        if let Some(schema) = env_var("VAK_POLICY__CEDAR_SCHEMA") {
            config.policy.cedar_schema = Some(PathBuf::from(schema));
        }
        if let Some(on) = env_switch("VAK_POLICY__ENABLE_CACHING", true) {
            config.policy.enable_caching = on;
        }

        // Load resource limits
        if let Some(n) = parsed(&env_var, "VAK_RESOURCES__MAX_MEMORY_MB") {
            config.resources.max_memory_mb = n;
        }
        if let Some(n) = parsed(&env_var, "VAK_RESOURCES__MAX_CPU_TIME_MS") {
            config.resources.max_cpu_time_ms = n;
        }
        if let Some(n) = parsed(&env_var, "VAK_RESOURCES__MAX_CONNECTIONS") {
            config.resources.max_connections = n;
        }

        (config, errors)
    }
}

/// The environment variable `name`, if it is set to valid Unicode.
fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// What an on/off value says, or `None` if it says neither.
fn parse_switch(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// `name`'s value parsed as `T`, if it is set and parses.
fn parsed<T: std::str::FromStr>(
    env_var: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> Option<T> {
    env_var(name)?.parse().ok()
}

/// Builder for `KernelConfig`.
#[derive(Debug, Default)]
pub struct KernelConfigBuilder {
    name: Option<String>,
    max_concurrent_agents: Option<usize>,
    max_execution_time: Option<Duration>,
    security: Option<SecurityConfig>,
    audit: Option<AuditConfig>,
    policy: Option<PolicyConfig>,
    resources: Option<ResourceConfig>,
}

impl KernelConfigBuilder {
    /// Sets the kernel name.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Sets the maximum number of concurrent agents.
    #[must_use]
    pub fn max_concurrent_agents(mut self, max: usize) -> Self {
        self.max_concurrent_agents = Some(max);
        self
    }

    /// Sets the maximum execution time for tool invocations.
    #[must_use]
    pub fn max_execution_time(mut self, duration: Duration) -> Self {
        self.max_execution_time = Some(duration);
        self
    }

    /// Sets the security configuration.
    #[must_use]
    pub fn security(mut self, config: SecurityConfig) -> Self {
        self.security = Some(config);
        self
    }

    /// Sets the audit configuration.
    #[must_use]
    pub fn audit(mut self, config: AuditConfig) -> Self {
        self.audit = Some(config);
        self
    }

    /// Sets the policy configuration.
    #[must_use]
    pub fn policy(mut self, config: PolicyConfig) -> Self {
        self.policy = Some(config);
        self
    }

    /// Sets the resource limits configuration.
    #[must_use]
    pub fn resources(mut self, config: ResourceConfig) -> Self {
        self.resources = Some(config);
        self
    }

    /// Builds the `KernelConfig`.
    #[must_use]
    pub fn build(self) -> KernelConfig {
        KernelConfig {
            name: self.name.unwrap_or_else(default_name),
            max_concurrent_agents: self
                .max_concurrent_agents
                .unwrap_or_else(default_max_concurrent_agents),
            max_execution_time: self
                .max_execution_time
                .unwrap_or_else(default_max_execution_time),
            security: self.security.unwrap_or_default(),
            audit: self.audit.unwrap_or_default(),
            policy: self.policy.unwrap_or_default(),
            resources: self.resources.unwrap_or_default(),
        }
    }
}

/// Security-related configuration options.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Whether to enable sandboxing for tool execution.
    #[serde(default = "default_true")]
    pub enable_sandboxing: bool,

    /// Reserved: request signatures aren't checked yet, so turning this on
    /// fails validation rather than accept unsigned requests.
    #[serde(default)]
    pub require_signed_requests: bool,

    /// List of allowed tool names (empty means all tools are allowed).
    #[serde(default)]
    pub allowed_tools: Vec<String>,

    /// Tool names the kernel always denies, whatever decides the rest:
    /// config, YAML or Cedar policies, or an embedder's decision point
    /// (docs/adr/0017). Policies also see them as `resource.restricted`.
    #[serde(default)]
    pub blocked_tools: Vec<String>,

    /// Memory limits by tool, in bytes: a tool pattern (`*`, `prefix*`,
    /// `*suffix` or an exact name) to the most linear memory one call may
    /// use.
    ///
    /// It applies to every call a decision point allows, whatever decides
    /// policy: config, YAML or Cedar policies, or an embedder's own. Of the
    /// patterns that match a call, the smallest limit holds, and the call
    /// runs under the smallest of it and any limit a policy rule, a guard or
    /// the call itself sets. Only a WASM skill can hold a per-call limit, so
    /// a call to a built-in tool or handler that a pattern matches is
    /// refused: name skills here, not `*`.
    ///
    /// ```yaml
    /// security:
    ///   tool_memory_limit_bytes:
    ///     "scrape_*": 16777216
    /// ```
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_memory_limit_bytes: BTreeMap<String, u64>,

    /// Whether to enable rate limiting.
    #[serde(default = "default_true")]
    pub enable_rate_limiting: bool,

    /// Maximum requests per minute per agent.
    #[serde(default = "default_rate_limit")]
    pub max_requests_per_minute: u32,

    /// Whether agents must be registered before they may act.
    ///
    /// When `false`, an agent the registry doesn't know is admitted with an
    /// anonymous record (not internal, no attributes), and policy decides.
    /// When `true`, it is refused with `AgentNotFound`. Recommended for
    /// production; off by default for compatibility.
    #[serde(default)]
    pub require_registered_agents: bool,

    /// Directory of WASM skill manifests. Unset: `VAK_SKILLS_PATH`, else
    /// `.github/skills`, else `skills`.
    #[serde(default)]
    pub skills_path: Option<PathBuf>,

    /// Publishers whose skills the kernel loads: hex Ed25519 public keys.
    /// Every skill must be signed by one of them, unless
    /// `allow_unsigned_skills` is set. Empty means no signed skill loads.
    #[serde(default)]
    pub trusted_skill_keys: Vec<String>,

    /// Load skills that carry no signature. For development only: an
    /// unsigned skill is code nobody vouched for. A skill that carries a bad
    /// signature is refused either way.
    #[serde(default)]
    pub allow_unsigned_skills: bool,
}

fn default_true() -> bool {
    true
}

fn default_rate_limit() -> u32 {
    60
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enable_sandboxing: true,
            require_signed_requests: false,
            // Deny-by-default means an empty allowlist would reject every
            // request, including the kernel's own built-ins. Seed the
            // built-ins so the default config is usable; anything else
            // (notably WASM skills) must be allowed explicitly.
            allowed_tools: crate::kernel::BUILTIN_TOOLS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            blocked_tools: Vec::new(),
            tool_memory_limit_bytes: BTreeMap::new(),
            enable_rate_limiting: true,
            max_requests_per_minute: default_rate_limit(),
            require_registered_agents: false,
            skills_path: None,
            trusted_skill_keys: Vec::new(),
            allow_unsigned_skills: false,
        }
    }
}

/// Audit logging configuration.
///
/// The kernel records every decision and outcome whatever these settings say
/// (`docs/adr/0007`); they choose where the record is kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    /// Reported in the kernel's status. The kernel records every request
    /// either way: a reference monitor can't run unaudited.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Log level for audit entries.
    #[serde(default = "default_log_level")]
    pub log_level: LogLevel,

    /// Where the kernel's audit log is kept. When unset, the log is in
    /// memory and lost on exit.
    #[serde(default)]
    pub log_path: Option<PathBuf>,

    /// How the log at `log_path` is stored. Ignored when `log_path` is unset.
    #[serde(default)]
    pub format: AuditLogFormat,

    /// Whether to include request/response bodies in audit logs.
    #[serde(default)]
    pub include_bodies: bool,

    /// Not supported: the kernel's audit log is append-only, because
    /// deleting old entries would invalidate the proofs already handed out
    /// for them. Changing it from the default fails validation.
    #[serde(default = "default_max_log_size")]
    pub max_log_size_bytes: u64,

    /// Not supported; see `max_log_size_bytes`.
    #[serde(default = "default_log_retention")]
    pub retention_count: u32,
}

/// How the kernel's durable audit log is stored (`audit.format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditLogFormat {
    /// One JSON entry per line, in an append-only file
    /// ([`FileAuditLog`](super::FileAuditLog)).
    #[default]
    Jsonl,
    /// A SQLite database ([`SqliteAuditLog`](super::SqliteAuditLog)): each
    /// append is a transaction, so a crash can't leave a torn entry.
    Sqlite,
}

fn default_log_level() -> LogLevel {
    LogLevel::Info
}

fn default_max_log_size() -> u64 {
    100 * 1024 * 1024 // 100 MB
}

fn default_log_retention() -> u32 {
    10
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_level: LogLevel::Info,
            log_path: None,
            format: AuditLogFormat::default(),
            include_bodies: false,
            max_log_size_bytes: default_max_log_size(),
            retention_count: default_log_retention(),
        }
    }
}

/// Log level for audit entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum LogLevel {
    /// Trace level - most verbose.
    Trace,
    /// Debug level.
    Debug,
    /// Info level - default.
    #[default]
    Info,
    /// Warning level.
    Warn,
    /// Error level - least verbose.
    Error,
}

/// Policy engine configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Whether policy enforcement is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Default policy decision when no policy matches.
    #[serde(default)]
    pub default_decision: DefaultPolicyDecision,

    /// Paths to policy definition files. With `format: cedar`, a directory
    /// contributes every `*.cedar` file directly in it.
    #[serde(default)]
    pub policy_paths: Vec<PathBuf>,

    /// The language of the files in `policy_paths`.
    #[serde(default)]
    pub format: PolicyFormat,

    /// With `format: cedar`, the Cedar schema to validate policies and
    /// requests against. Unset means the kernel's own schema
    /// (`policies/cedar/vak.cedarschema`).
    #[serde(default)]
    pub cedar_schema: Option<PathBuf>,

    /// Whether to enable policy caching.
    #[serde(default = "default_true")]
    pub enable_caching: bool,

    /// Cache TTL in seconds.
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl_seconds: u64,

    /// The guard assurance a tool needs before it runs: tool-name pattern
    /// (`*`, `prefix*`, `*suffix` or exact) to level. A matching call runs
    /// only if a guard of that level or above *passed* it; the policy's own
    /// allow doesn't count. Where patterns overlap, the highest level
    /// applies. This holds whatever `enabled` says. See `docs/adr/0013`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min_assurance: BTreeMap<String, Assurance>,

    /// Information-flow labels: whether the kernel tracks them, the label
    /// on each tool's results, and which tools send data outside. Off by
    /// default. This holds whatever `enabled` says. See `docs/adr/0014`.
    #[serde(default, skip_serializing_if = "LabelConfig::is_default")]
    pub labels: LabelConfig,

    /// Run the default safety constitution as the first guard
    /// (`ConstitutionGuard`, assurance `enforced`). It denies what its rules
    /// forbid and otherwise abstains, so it never satisfies a
    /// `min_assurance` floor. Off by default. This holds whatever `enabled`
    /// says. See `docs/adr/0018`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub constitution: bool,

    /// Run the built-in Datalog safety rules as a guard
    /// (`reasoner::DatalogGuard`, assurance `enforced`), after the
    /// constitution. It denies what its rules forbid and otherwise abstains,
    /// so it never satisfies a `min_assurance` floor. Needs the `reasoner`
    /// feature. Off by default. This holds whatever `enabled` says. See
    /// `docs/adr/0020` and `docs/adr/0021`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub datalog: bool,

    /// A YAML or JSON file of per-tool argument limits, checked in Rust by
    /// `reasoner::ArgumentLimitGuard` (assurance `checked`) after the
    /// Datalog rules. A call to a listed tool passes only if its arguments
    /// meet every limit, which satisfies a `checked` floor in
    /// `min_assurance`; one that breaks a limit is denied; other tools are
    /// left to the other guards. A file that can't be read or checks nothing
    /// stops the kernel from building. Needs the `reasoner` feature. Unset
    /// (off) by default. This holds whatever `enabled` says. See
    /// `docs/adr/0025`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument_limits: Option<PathBuf>,

    /// Run the prompt-injection detector as a guard
    /// (`reasoner::PromptInjectionGuard`, assurance `heuristic`), after the
    /// enforced guards. It denies at block level, escalates at review level
    /// and otherwise abstains. Needs the `reasoner` feature. Unset (off) by
    /// default. This holds whatever `enabled` says. See `docs/adr/0019` and
    /// `docs/adr/0021`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_injection: Option<PromptInjectionSettings>,

    /// A YAML or JSON file of voters (agents with Ed25519 public keys) and
    /// the tools whose calls need their signed approval, checked by
    /// `swarm::QuorumGuard` (assurance `checked`) after the reasoner guards.
    /// A call to a listed tool runs only once enough of the tool's voters
    /// have approved that exact call through `Kernel::submit_quorum_vote`;
    /// the approvals are then spent. Until then the call is refused, and
    /// rejections that put the rule out of reach deny it. Other tools are
    /// left to the other guards. A file that can't be read or checks
    /// nothing stops the kernel from building. Needs the `swarm` feature.
    /// Unset (off) by default. This holds whatever `enabled` says. See
    /// `docs/adr/0026`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum: Option<PathBuf>,
}

/// `policy.prompt_injection`: how the prompt-injection guard is set up.
///
/// The core can't name the detector's own configuration type, which lives in
/// the feature-gated `reasoner` module, so this mirrors the parts of it an
/// operator should set. Patterns and heuristics are always on: a guard that
/// checks nothing only looks like a check. See `docs/adr/0021`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptInjectionSettings {
    /// Risk (0.0 to 1.0) at or over which a call is escalated, which the
    /// kernel refuses.
    #[serde(default = "default_injection_risk_threshold")]
    pub risk_threshold: f64,

    /// Risk (0.0 to 1.0) at or over which a call is denied.
    #[serde(default = "default_injection_block_threshold")]
    pub block_threshold: f64,

    /// Regexes for text that is never an injection. A span matching one
    /// exempts only the detector matches it wholly contains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowlist_patterns: Vec<String>,

    /// Extra regexes to detect, on top of the built-in ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_patterns: Vec<String>,

    /// The most argument text, in bytes, the detector reads. Arguments with
    /// more text are denied, since the rest would go unchecked.
    #[serde(default = "default_injection_max_input_length")]
    pub max_input_length: usize,
}

fn default_injection_risk_threshold() -> f64 {
    0.5
}

fn default_injection_block_threshold() -> f64 {
    0.8
}

fn default_injection_max_input_length() -> usize {
    100_000
}

impl Default for PromptInjectionSettings {
    fn default() -> Self {
        Self {
            risk_threshold: default_injection_risk_threshold(),
            block_threshold: default_injection_block_threshold(),
            allowlist_patterns: Vec::new(),
            custom_patterns: Vec::new(),
            max_input_length: default_injection_max_input_length(),
        }
    }
}

impl PromptInjectionSettings {
    /// Checks the settings, without compiling the patterns (the guard does
    /// that when the kernel is built).
    ///
    /// # Errors
    ///
    /// A message if a threshold isn't a number in `0.0..=1.0` or
    /// `max_input_length` is 0.
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("risk_threshold", self.risk_threshold),
            ("block_threshold", self.block_threshold),
        ] {
            if !(0.0..=1.0).contains(&value) {
                return Err(format!("{name} must be between 0.0 and 1.0, not {value}"));
            }
        }
        if self.max_input_length == 0 {
            return Err("max_input_length must be greater than 0".to_string());
        }
        Ok(())
    }
}

fn default_cache_ttl() -> u64 {
    300 // 5 minutes
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_decision: DefaultPolicyDecision::Deny,
            policy_paths: Vec::new(),
            format: PolicyFormat::default(),
            cedar_schema: None,
            enable_caching: true,
            cache_ttl_seconds: default_cache_ttl(),
            min_assurance: BTreeMap::new(),
            labels: LabelConfig::default(),
            constitution: false,
            datalog: false,
            argument_limits: None,
            prompt_injection: None,
            quorum: None,
        }
    }
}

/// The language of policy files (`policy.format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyFormat {
    /// Cedar-style YAML rules, decided by `CedarEnforcer` (docs/adr/0001).
    #[default]
    Yaml,
    /// Cedar, decided by the `cedar-policy` crate (docs/adr/0008). Needs the
    /// `cedar` feature.
    Cedar,
}

/// Default policy decision when no policy matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum DefaultPolicyDecision {
    /// Allow by default (open policy).
    Allow,
    /// Deny by default (closed policy - recommended).
    #[default]
    Deny,
}

/// Resource limits configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceConfig {
    /// Maximum memory usage per agent in MB.
    #[serde(default = "default_max_memory")]
    pub max_memory_mb: u64,

    /// Maximum CPU time per request in milliseconds.
    #[serde(default = "default_max_cpu_time")]
    pub max_cpu_time_ms: u64,

    /// Maximum number of concurrent connections per agent.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,

    /// Maximum request body size in bytes.
    #[serde(default = "default_max_request_size")]
    pub max_request_size_bytes: u64,

    /// Maximum response body size in bytes.
    #[serde(default = "default_max_response_size")]
    pub max_response_size_bytes: u64,
}

fn default_max_memory() -> u64 {
    256 // 256 MB
}

fn default_max_cpu_time() -> u64 {
    10000 // 10 seconds
}

fn default_max_connections() -> u32 {
    10
}

fn default_max_request_size() -> u64 {
    1024 * 1024 // 1 MB
}

fn default_max_response_size() -> u64 {
    10 * 1024 * 1024 // 10 MB
}

impl Default for ResourceConfig {
    fn default() -> Self {
        Self {
            max_memory_mb: default_max_memory(),
            max_cpu_time_ms: default_max_cpu_time(),
            max_connections: default_max_connections(),
            max_request_size_bytes: default_max_request_size(),
            max_response_size_bytes: default_max_response_size(),
        }
    }
}

#[cfg(test)]
mod tests {

    fn from_vars(vars: &[(&str, &str)]) -> (KernelConfig, Vec<String>) {
        KernelConfig::load_env(|name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string())
        })
    }

    #[test]
    fn a_switch_takes_the_usual_spellings() {
        for on in ["true", "TRUE", "1", "yes", "on", " On "] {
            let (config, errors) = from_vars(&[("VAK_AUDIT__INCLUDE_BODIES", on)]);
            assert!(config.audit.include_bodies && errors.is_empty(), "{on}");
        }
        for off in ["false", "0", "no", "OFF"] {
            let (config, errors) = from_vars(&[("VAK_SECURITY__ENABLE_RATE_LIMITING", off)]);
            assert!(
                !config.security.enable_rate_limiting && errors.is_empty(),
                "{off}"
            );
        }
        let (config, errors) = from_vars(&[("VAK_AUDIT__ENABLED", "")]);
        assert!(config.audit.enabled && errors.is_empty());
    }

    #[test]
    fn a_wrong_switch_value_is_an_error_and_stays_safe() {
        let (config, errors) = from_vars(&[
            ("VAK_SECURITY__ENABLE_SANDBOXING", "enabled"),
            ("VAK_POLICY__ENABLED", "2"),
            ("VAK_AUDIT__INCLUDE_BODIES", "ture"),
        ]);
        assert!(config.security.enable_sandboxing);
        assert!(config.policy.enabled);
        assert!(!config.audit.include_bodies);
        assert_eq!(errors.len(), 3, "{errors:?}");
    }

    #[test]
    fn prompt_injection_settings_are_checked() {
        let mut config = KernelConfig::default();
        config.policy.prompt_injection = Some(PromptInjectionSettings {
            max_input_length: 0,
            ..PromptInjectionSettings::default()
        });
        assert!(config.validate().is_err());
        config.policy.prompt_injection = Some(PromptInjectionSettings {
            risk_threshold: -0.1,
            ..PromptInjectionSettings::default()
        });
        assert!(config.validate().is_err());
    }

    #[cfg(not(feature = "reasoner"))]
    #[test]
    fn reasoner_guards_need_the_reasoner_feature() {
        let mut config = KernelConfig::default();
        config.policy.datalog = true;
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("policy.datalog"), "{err}");

        let mut config = KernelConfig::default();
        config.policy.prompt_injection = Some(PromptInjectionSettings::default());
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("reasoner"), "{err}");

        let mut config = KernelConfig::default();
        config.policy.argument_limits = Some(PathBuf::from("limits.yaml"));
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("policy.argument_limits"), "{err}");
    }

    #[cfg(not(feature = "swarm"))]
    #[test]
    fn quorum_needs_the_swarm_feature() {
        let mut config = KernelConfig::default();
        config.policy.quorum = Some(PathBuf::from("quorum.yaml"));
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("policy.quorum"), "{err}");
        assert!(err.contains("swarm"), "{err}");
    }
    use super::*;

    #[test]
    fn test_default_config() {
        let config = KernelConfig::default();
        assert_eq!(config.name, "vak-kernel");
        assert_eq!(config.max_concurrent_agents, 10);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_builder() {
        let config = KernelConfig::builder()
            .name("test-kernel")
            .max_concurrent_agents(50)
            .max_execution_time(Duration::from_secs(60))
            .build();

        assert_eq!(config.name, "test-kernel");
        assert_eq!(config.max_concurrent_agents, 50);
        assert_eq!(config.max_execution_time, Duration::from_secs(60));
    }

    #[test]
    fn test_invalid_config() {
        let config = KernelConfig {
            max_concurrent_agents: 0,
            ..KernelConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn settings_the_kernel_cannot_honour_are_refused() {
        let message = |config: &KernelConfig| config.validate().unwrap_err().to_string();

        let mut config = KernelConfig::default();
        config.security.require_signed_requests = true;
        assert!(message(&config).contains("security.require_signed_requests"));

        let mut config = KernelConfig::default();
        config.audit.max_log_size_bytes = 1024;
        assert!(message(&config).contains("audit.max_log_size_bytes"));

        let mut config = KernelConfig::default();
        config.audit.retention_count = 1;
        assert!(message(&config).contains("audit.retention_count"));

        // Writing out the defaults changes nothing, so it is accepted.
        let mut config = KernelConfig::default();
        config.audit.max_log_size_bytes = default_max_log_size();
        config.audit.retention_count = default_log_retention();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_security_config_defaults() {
        let security = SecurityConfig::default();
        assert!(security.enable_sandboxing);
        assert!(!security.require_signed_requests);
        // Under deny-by-default an empty allowlist would reject everything,
        // so the built-ins are seeded and nothing else is.
        assert_eq!(
            security.allowed_tools.len(),
            crate::kernel::BUILTIN_TOOLS.len()
        );
        assert!(security.allowed_tools.iter().any(|t| t == "echo"));
        assert!(!security.allowed_tools.iter().any(|t| t == "arbitrary_tool"));
    }

    #[test]
    fn test_config_serialization() {
        let config = KernelConfig::default();
        let json = serde_json::to_string(&config).unwrap();
        let deserialized: KernelConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(config.name, deserialized.name);
    }
}
