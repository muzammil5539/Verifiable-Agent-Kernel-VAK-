//! # VAK Kernel Module
//!
//! This module contains the core kernel implementation for the Verifiable Agent Kernel.
//! It provides the central execution engine, policy enforcement, and audit capabilities.
//!
//! ## Submodules
//!
//! - [`types`]: Core type definitions (AgentId, SessionId, PolicyDecision, etc.)
//! - [`config`]: Kernel configuration structures and validation
//! - [`traits`]: Async traits for policy evaluation, audit, state, and tool execution
//! - [`async_pipeline`]: Async request processing pipeline for multi-agent throughput (Issue #44)
//! - [`custom_handlers`]: Custom tool handler registry for runtime extensibility
//! - [`ports`]: Traits the mediation pipeline calls, one per stage
//! - [`identity`]: Agent records and the agent registry (Admit stage)
//! - [`budget`]: Per-agent budgets (Budget stage)
//! - [`pdp`]: Built-in policy decision points (config allowlist, CedarEnforcer)
//! - [`guard`]: Guards and assurance levels (Guard stage)
//! - [`audit_log`]: The audit log port, with memory and file adapters
//!
//! ## Mediation
//!
//! [`Kernel::execute`] is the single mediation point. Every request passes,
//! in order: **admit** (the agent's record, status, session and own tool
//! scope, via [`ports::AgentRegistry`]), **budget** ([`ports::Budget`]),
//! **decide** ([`ports::PolicyDecisionPoint`]), **guard** ([`ports::Guard`]),
//! **record** the decision ([`ports::AuditLog`]), **execute**, **record the
//! outcome**, and
//! **respond** with an [`types::AuditReceipt`]. A request stopped at any
//! stage is still recorded. If the decision can't be recorded, the tool
//! doesn't run.
//!
//! Tools resolve in order: built-ins, handlers registered with
//! [`Kernel::register_tool`] or [`KernelBuilder::with_tool`], WASM skills.
//! Anything else is [`KernelError::ToolNotFound`]; the kernel never reports
//! success for a tool that did not run.
//!
//! The audit log is an RFC 9162 Merkle tree ([`crate::audit::transparency`]),
//! so any decision can be proven to a third party with
//! [`Kernel::prove_audit_inclusion`] against a [`Kernel::audit_tree_head`].
//! See `docs/architecture-v2.md` and `docs/adr/0003`.
//!
//! ## Architecture Overview
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                        VAK Kernel                           │
//! ├─────────────────────────────────────────────────────────────┤
//! │  ┌─────────────┐  ┌──────────────┐  ┌──────────────────┐   │
//! │  │   Policy    │  │    Audit     │  │     Session      │   │
//! │  │   Engine    │  │   Logger     │  │    Manager       │   │
//! │  └─────────────┘  └──────────────┘  └──────────────────┘   │
//! │  ┌─────────────┐  ┌──────────────┐  ┌──────────────────┐   │
//! │  │    Tool     │  │    State     │  │    Sandbox       │   │
//! │  │  Registry   │  │   Manager    │  │    Runtime       │   │
//! │  └─────────────┘  └──────────────┘  └──────────────────┘   │
//! └─────────────────────────────────────────────────────────────┘
//! ```

pub mod async_pipeline;
pub mod audit_log;
pub mod budget;
pub mod config;
pub mod constitution;
pub mod custom_handlers;
pub mod error;
pub mod guard;
pub mod identity;
pub mod ifc;
#[cfg(feature = "reasoner")]
pub mod neurosymbolic_pipeline;
pub mod pdp;
pub mod ports;
pub mod rate_limiter;
#[cfg(feature = "wasm")]
mod skills;
pub mod traits;
pub mod types;

// Re-export commonly used types at the module level
pub use self::config::{AuditLogFormat, DefaultPolicyDecision, KernelConfig, PolicyFormat};
pub use self::custom_handlers::{
    CustomHandlerRegistry, FunctionHandler, HandlerError, HandlerMetadata, HandlerResult,
    ToolHandler,
};
#[cfg(feature = "reasoner")]
pub use self::neurosymbolic_pipeline::{
    ActionExecutor, AgentPlan, ExecutionResult, NeuroSymbolicPipeline, PipelineConfig,
    PipelineError, ProposedAction,
};
pub use self::rate_limiter::{LimitResult, RateLimitConfig, RateLimiter, ResourceKey};

// Re-export Constitution Protocol types (FUT-002)
pub use self::constitution::{
    Constitution, ConstitutionConfig, ConstitutionError, ConstitutionGuard, ConstitutionResult,
    ConstitutionStats, ConstitutionalDecision, ConstitutionalEngine, ConstitutionalRule,
    ConstraintOp, EnforcementPoint, Principle, RuleViolation,
};

/// Tools handled directly by the kernel, without going through the WASM
/// sandbox. Any other tool name is dispatched to the skill registry.
pub const BUILTIN_TOOLS: &[&str] = &["echo", "calculator", "data_processor", "system_info"];

pub use self::audit_log::{AuditLogError, FileAuditLog, MemoryAuditLog, SqliteAuditLog};
pub use self::budget::{AgentRateBudget, BudgetDecision, Unlimited};
pub use self::guard::{
    Assurance, FunctionGuard, GuardCheck, GuardChecks, GuardFn, GuardRequest, GuardVerdict,
};
pub use self::identity::{AgentRecord, AgentStatus, InMemoryAgentRegistry, RegistryError};
pub use self::ifc::{Integrity, Label, LabelConfig, Labeled, Readers, Source, SourceLabel};
#[cfg(feature = "cedar")]
pub use self::pdp::CedarPolicy;
pub use self::pdp::{Blocklist, ConfigPolicy, DenyAll, EnforcerPolicy, MemoryLimits};
pub use self::ports::{AgentRegistry, AuditLog, Budget, Guard, PolicyDecisionPoint, PolicyRequest};

use std::collections::hash_map::Entry;
use std::sync::Arc;

use ed25519_dalek::{SigningKey, VerifyingKey};
use futures::FutureExt;
use sha2::{Digest as _, Sha256};
use tokio::sync::RwLock;
use tracing::{info, instrument, warn};

use self::ifc::Origin;
use self::types::{
    AgentId, AuditEntry, AuditOutcome, AuditReceipt, AuditedCall, KernelError, PolicyDecision,
    SessionId, ToolRequest, ToolResponse,
};

// Import sandbox and skill registry for WASM execution (Issue #6)
#[cfg(feature = "wasm")]
use crate::sandbox::{SandboxRuntime, SkillRegistry};

use crate::audit::transparency::{ConsistencyProof, Digest, InclusionProof, SignedTreeHead};

/// The main kernel instance that manages agent execution and policy enforcement.
///
/// The `Kernel` is the central component of VAK, responsible for:
/// - Processing tool requests from agents
/// - Enforcing security policies
/// - Maintaining audit logs
/// - Managing agent sessions
/// - Executing WASM skills in sandboxed environments (Issue #6)
///
/// # Thread Safety
///
/// `Kernel` is designed to be shared across threads. Clone the `Arc<Kernel>`
/// to share ownership between tasks.
///
/// # Example
///
/// ```rust,no_run
/// use vak::kernel::{Kernel, KernelConfig};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = KernelConfig::default();
/// let kernel = Kernel::new(config).await?;
///
/// // Kernel is now ready to process requests
/// # Ok(())
/// # }
/// ```
pub struct Kernel {
    /// Kernel configuration
    config: KernelConfig,

    /// Where decisions and outcomes are recorded. In memory unless
    /// `audit.log_path` is set or a log is injected.
    audit: Arc<dyn AuditLog>,

    /// Key that signs audit tree heads.
    audit_key: SigningKey,

    /// Looks up the requesting agent (Admit stage).
    agents: Arc<dyn AgentRegistry>,

    /// Charges each admitted request (Budget stage).
    budget: Arc<dyn Budget>,

    /// Each session is bound to the first agent that uses it.
    sessions: Arc<RwLock<std::collections::HashMap<SessionId, AgentId>>>,

    /// Each agent's context label: the join of every result returned to it
    /// and every label it declared (Labels stage, docs/adr/0014). No labels
    /// unless `policy.labels.enabled`. Also the agents retired with
    /// [`Kernel::retire_agent`], whose labels were freed.
    contexts: Arc<RwLock<Contexts>>,

    /// Skill registry for WASM tools (Issue #6)
    /// WASM skills: the registry, the runtime and their limits.
    #[cfg(feature = "wasm")]
    skills: skills::Skills,

    /// Decides every request. See [`pdp::policy_from_config`] for the default.
    policy: Arc<dyn PolicyDecisionPoint>,

    /// Check each call the policy allowed, in order (Guard stage).
    guards: Vec<RegisteredGuard>,

    /// Host-side tool handlers registered by the embedder.
    tools: Arc<CustomHandlerRegistry>,

    /// The voters and votes of `policy.quorum` (`docs/adr/0026`), shared
    /// with its guard.
    #[cfg(feature = "swarm")]
    quorum: Option<Arc<crate::swarm::quorum::QuorumBook>>,
}

impl std::fmt::Debug for Kernel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kernel")
            .field("name", &self.config.name)
            .field("policy", &self.policy.name())
            .field(
                "guards",
                &self.guards.iter().map(|g| &g.name).collect::<Vec<_>>(),
            )
            .field("agents", &self.agents.name())
            .field("budget", &self.budget.name())
            .field("audit", &self.audit.name())
            .field(
                "audit_key",
                &hex::encode(self.audit_key.verifying_key().to_bytes()),
            )
            .finish_non_exhaustive()
    }
}

/// Builds a [`Kernel`] with injected components.
///
/// Anything not supplied comes from the [`KernelConfig`], exactly as
/// [`Kernel::new`] would build it.
///
/// # Example
///
/// ```rust
/// use std::sync::Arc;
/// use vak::kernel::custom_handlers::{FunctionHandler, HandlerFuture};
/// use vak::kernel::types::{AgentId, SessionId, ToolRequest, ToolResponse};
/// use vak::kernel::{Kernel, KernelConfig};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut config = KernelConfig::default();
/// // Registering a tool makes it exist; a policy still has to permit it.
/// config.security.allowed_tools.push("greet".to_string());
///
/// let greet = FunctionHandler::new("greet", |req: &ToolRequest, _agent: &AgentId| {
///     let id = req.request_id;
///     let name = req.parameters["name"].as_str().unwrap_or("world").to_string();
///     Box::pin(async move {
///         Ok(ToolResponse::success(id, serde_json::json!(format!("hello, {name}")), 0))
///     }) as HandlerFuture
/// });
///
/// let kernel = Kernel::builder(config).with_tool(greet).build().await?;
///
/// let request = ToolRequest::new("greet", serde_json::json!({"name": "VAK"}));
/// let response = kernel.execute(&AgentId::new(), &SessionId::new(), request).await?;
/// assert_eq!(response.result, Some(serde_json::json!("hello, VAK")));
///
/// // The decision is in the audit log and provable against a signed head.
/// let head = kernel.audit_tree_head().await;
/// assert!(head.verify(&kernel.audit_verifying_key()).is_ok());
/// let proof = kernel.prove_audit_inclusion(0, head.head.size).await?;
/// let entry = &kernel.get_audit_log().await[0];
/// vak::audit::transparency::verify_inclusion(
///     &Kernel::audit_leaf_hash(entry),
///     &proof,
///     &head.head.root,
/// )?;
/// # Ok(())
/// # }
/// ```
pub struct KernelBuilder {
    config: KernelConfig,
    policy: Option<Arc<dyn PolicyDecisionPoint>>,
    guards: Vec<Arc<dyn Guard>>,
    tools: Vec<Arc<dyn ToolHandler>>,
    audit_key: Option<SigningKey>,
    audit_log: Option<Arc<dyn AuditLog>>,
    agents: Option<Arc<dyn AgentRegistry>>,
    budget: Option<Arc<dyn Budget>>,
    #[cfg(feature = "wasm")]
    sandbox: Option<Arc<SandboxRuntime>>,
    #[cfg(feature = "wasm")]
    skills: Option<SkillRegistry>,
}

impl std::fmt::Debug for KernelBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelBuilder")
            .field("name", &self.config.name)
            .field(
                "policy",
                &self.policy.as_ref().map(|p| p.name().to_string()),
            )
            .field(
                "guards",
                &self.guards.iter().map(|g| g.name()).collect::<Vec<_>>(),
            )
            .field(
                "tools",
                &self.tools.iter().map(|t| t.name()).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl KernelBuilder {
    /// Starts a builder from `config`.
    #[must_use]
    pub fn new(config: KernelConfig) -> Self {
        Self {
            config,
            policy: None,
            guards: Vec::new(),
            tools: Vec::new(),
            audit_key: None,
            audit_log: None,
            agents: None,
            budget: None,
            #[cfg(feature = "wasm")]
            sandbox: None,
            #[cfg(feature = "wasm")]
            skills: None,
        }
    }

    /// Uses `policy` to decide every request, instead of the decision point
    /// `config` describes.
    #[must_use]
    pub fn with_policy(mut self, policy: Arc<dyn PolicyDecisionPoint>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Runs WASM skills on `runtime`. Several kernels can share one, and
    /// with it one engine, module cache and epoch ticker. Without this the
    /// kernel builds its own on the first skill call.
    #[cfg(feature = "wasm")]
    #[must_use]
    pub fn with_sandbox_runtime(mut self, runtime: Arc<SandboxRuntime>) -> Self {
        self.sandbox = Some(runtime);
        self
    }

    /// Resolves WASM skills from `registry`, instead of loading manifests
    /// from `VAK_SKILLS_PATH` or `.github/skills`.
    #[cfg(feature = "wasm")]
    #[must_use]
    pub fn with_skill_registry(mut self, registry: SkillRegistry) -> Self {
        self.skills = Some(registry);
        self
    }

    /// Registers a host-side tool handler. The tool still has to be permitted
    /// by policy before it runs.
    #[must_use]
    pub fn with_tool<H: ToolHandler + 'static>(mut self, handler: H) -> Self {
        self.tools.push(Arc::new(handler));
        self
    }

    /// Signs audit tree heads with `key`. Without this a fresh key is
    /// generated per kernel, which is enough to detect tampering within one
    /// process's lifetime but not across restarts.
    #[must_use]
    pub fn with_audit_signing_key(mut self, key: SigningKey) -> Self {
        self.audit_key = Some(key);
        self
    }

    /// Records into `log`, instead of the log `config.audit.log_path` and
    /// `config.audit.format` describe.
    #[must_use]
    pub fn with_audit_log(mut self, log: Arc<dyn AuditLog>) -> Self {
        self.audit_log = Some(log);
        self
    }

    /// Looks agents up in `registry`, instead of an empty
    /// [`InMemoryAgentRegistry`].
    #[must_use]
    pub fn with_agent_registry(mut self, registry: Arc<dyn AgentRegistry>) -> Self {
        self.agents = Some(registry);
        self
    }

    /// Charges requests to `budget`, instead of the one `config.security`
    /// describes.
    #[must_use]
    pub fn with_budget(mut self, budget: Arc<dyn Budget>) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Adds `guard` to the Guard stage. Guards run in the order they are
    /// added, on every call the policy allowed. There are none by default.
    #[must_use]
    pub fn with_guard(mut self, guard: Arc<dyn Guard>) -> Self {
        self.guards.push(guard);
        self
    }

    /// The guards `policy.datalog`, `policy.argument_limits` and
    /// `policy.prompt_injection` turn on, in that order.
    ///
    /// # Errors
    ///
    /// `InvalidConfiguration` if the argument-limits file can't be read or
    /// checked, or the prompt-injection detector refuses its settings (an
    /// invalid regex, say). A guard asked for is never dropped.
    #[cfg(feature = "reasoner")]
    fn reasoner_guards(config: &KernelConfig) -> Result<Vec<Arc<dyn Guard>>, KernelError> {
        use crate::reasoner::{
            ArgumentLimitGuard, DatalogGuard, DetectorConfig, PromptInjectionGuard,
        };

        let mut guards: Vec<Arc<dyn Guard>> = Vec::new();
        if config.policy.datalog {
            guards.push(Arc::new(DatalogGuard::default_rules()));
        }
        if let Some(path) = &config.policy.argument_limits {
            let guard = ArgumentLimitGuard::from_file(path).map_err(|message| {
                KernelError::InvalidConfiguration {
                    message: format!("policy.argument_limits: {message}"),
                }
            })?;
            guards.push(Arc::new(guard));
        }
        if let Some(settings) = &config.policy.prompt_injection {
            let detector = DetectorConfig {
                risk_threshold: settings.risk_threshold,
                block_threshold: settings.block_threshold,
                allowlist_patterns: settings.allowlist_patterns.clone(),
                custom_patterns: settings.custom_patterns.clone(),
                max_input_length: settings.max_input_length,
                ..DetectorConfig::default()
            };
            let guard = PromptInjectionGuard::new(detector).map_err(|e| {
                KernelError::InvalidConfiguration {
                    message: format!("policy.prompt_injection: {e}"),
                }
            })?;
            guards.push(Arc::new(guard));
        }
        Ok(guards)
    }

    /// Without `reasoner` there are no reasoner guards to add.
    /// `KernelConfig::validate` has already refused a configuration that
    /// asks for one, so this refuses it again only as a backstop.
    #[cfg(not(feature = "reasoner"))]
    fn reasoner_guards(config: &KernelConfig) -> Result<Vec<Arc<dyn Guard>>, KernelError> {
        if config.policy.datalog
            || config.policy.argument_limits.is_some()
            || config.policy.prompt_injection.is_some()
        {
            return Err(KernelError::InvalidConfiguration {
                message: "policy.datalog, policy.argument_limits and policy.prompt_injection need the `reasoner` feature"
                    .to_string(),
            });
        }
        Ok(Vec::new())
    }

    /// Builds the kernel.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration is invalid, a tool handler's
    /// name collides with a built-in tool or another handler, two guards
    /// share a name or one has none, or
    /// `audit.log_path` is set and the log there can't be opened or doesn't
    /// verify. A configured log that can't be used never falls back to an
    /// in-memory one.
    pub async fn build(self) -> Result<Kernel, KernelError> {
        let config = self.config;
        config.validate()?;

        info!(
            kernel_name = %config.name,
            max_agents = config.max_concurrent_agents,
            "Initializing VAK kernel"
        );

        #[cfg(feature = "wasm")]
        let skills = skills::Skills::new(&config, self.skills, self.sandbox)?;

        let policy = match self.policy {
            Some(policy) => policy,
            None => pdp::policy_from_config(&config).await,
        };
        // A configured memory limit holds whatever decides the rest.
        let policy =
            pdp::MemoryLimits::wrap(config.security.tool_memory_limit_bytes.clone(), policy);
        // A blocked tool is denied whatever decides the rest (ADR 0017).
        let policy = pdp::Blocklist::wrap(config.security.blocked_tools.clone(), policy);
        info!(policy = policy.name(), "Policy decision point ready");

        // Guards turned on by configuration run before any guard the
        // embedder added: the constitution first (ADR 0018), then the
        // Datalog rules (ADR 0020), both enforced, the argument limits
        // (ADR 0025), the heuristic prompt-injection detector (ADR 0019),
        // and last the quorum (ADR 0026), so a call another guard refuses
        // doesn't spend its approvals. See ADR 0021.
        let mut configured: Vec<Arc<dyn Guard>> = Vec::new();
        if config.policy.constitution {
            configured.push(Arc::new(ConstitutionGuard::default_safety()));
        }
        configured.extend(Self::reasoner_guards(&config)?);
        // Then the quorum of signed votes (ADR 0026).
        #[cfg(feature = "swarm")]
        let quorum = match &config.policy.quorum {
            Some(path) => {
                use crate::swarm::quorum::{QuorumBook, QuorumConfig, QuorumGuard};
                let file = QuorumConfig::from_file(path).map_err(|message| {
                    KernelError::InvalidConfiguration {
                        message: format!("policy.quorum: {message}"),
                    }
                })?;
                let book = Arc::new(QuorumBook::new(config.name.clone(), file));
                configured.push(Arc::new(QuorumGuard::new(Arc::clone(&book))));
                Some(book)
            }
            None => None,
        };
        // `KernelConfig::validate` has already refused this; a backstop.
        #[cfg(not(feature = "swarm"))]
        if config.policy.quorum.is_some() {
            return Err(KernelError::InvalidConfiguration {
                message: "policy.quorum needs the `swarm` feature".to_string(),
            });
        }
        let mut added = configured;
        added.extend(self.guards);

        // Each guard's name and level are read once, here, so every verdict
        // is recorded under what the guard declared when it was added.
        let mut guards: Vec<RegisteredGuard> = Vec::with_capacity(added.len());
        for guard in added {
            let name = guard.name().to_string();
            if name.is_empty() || guards.iter().any(|g| g.name == name) {
                return Err(KernelError::InvalidConfiguration {
                    message: format!(
                        "guard name '{name}' is empty or used twice; each guard needs its own"
                    ),
                });
            }
            let assurance = guard.assurance();
            guards.push(RegisteredGuard {
                guard,
                name,
                assurance,
            });
        }

        let tools = Arc::new(CustomHandlerRegistry::with_timeout(
            (config.max_execution_time.as_millis() as u64).max(1),
        ));
        for handler in self.tools {
            Kernel::check_tool_name(handler.name())?;
            tools
                .register_new(handler)
                .await
                .map_err(|e| KernelError::InvalidConfiguration {
                    message: e.to_string(),
                })?;
        }

        let audit: Arc<dyn AuditLog> = match (self.audit_log, &config.audit.log_path) {
            (Some(log), _) => log,
            (None, Some(path)) => {
                let unusable = |e: AuditLogError| KernelError::InvalidConfiguration {
                    message: format!("audit.log_path: {e}"),
                };
                match config.audit.format {
                    AuditLogFormat::Jsonl => {
                        Arc::new(FileAuditLog::open(path).await.map_err(unusable)?)
                    }
                    AuditLogFormat::Sqlite => {
                        Arc::new(SqliteAuditLog::open(path).await.map_err(unusable)?)
                    }
                }
            }
            (None, None) => Arc::new(MemoryAuditLog::new()),
        };

        let budget: Arc<dyn Budget> = match self.budget {
            Some(budget) => budget,
            None if config.security.enable_rate_limiting => Arc::new(AgentRateBudget::per_minute(
                config.security.max_requests_per_minute,
            )),
            None => Arc::new(Unlimited),
        };

        let agents = self
            .agents
            .unwrap_or_else(|| Arc::new(InMemoryAgentRegistry::new()));

        info!(
            audit = audit.name(),
            budget = budget.name(),
            agents = agents.name(),
            guards = guards.len(),
            "Mediation ports ready"
        );

        Ok(Kernel {
            config,
            audit,
            audit_key: self
                .audit_key
                .unwrap_or_else(crate::audit::generate_signing_key),
            agents,
            budget,
            sessions: Arc::new(RwLock::new(std::collections::HashMap::new())),
            contexts: Arc::new(RwLock::new(Contexts::default())),
            #[cfg(feature = "wasm")]
            skills,
            policy,
            guards,
            tools,
            #[cfg(feature = "swarm")]
            quorum,
        })
    }
}

/// The agents' context labels, and the agents retired with
/// [`Kernel::retire_agent`]. One lock, so a call can't raise the label of an
/// agent that is being retired.
#[derive(Debug, Default)]
struct Contexts {
    labels: std::collections::HashMap<AgentId, Label>,
    /// Values held for each agent, which it refers to by handle
    /// (docs/adr/0028).
    held: std::collections::HashMap<AgentId, ifc::HeldValues>,
    retired: std::collections::HashSet<AgentId>,
}

/// A refusal over value handles (docs/adr/0028).
fn handle_refusal(reason: String) -> (PolicyDecision, KernelError) {
    (
        deny(reason.clone(), "kernel.handles"),
        KernelError::PolicyViolation {
            policy_id: "kernel.handles".to_string(),
            reason,
        },
    )
}

/// The refusal of a call from a retired agent.
fn retired_refusal(agent_id: &AgentId) -> (PolicyDecision, KernelError) {
    (
        deny(format!("Agent {agent_id} is retired"), "kernel.admission"),
        KernelError::AgentSuspended {
            agent_id: agent_id.to_string(),
            reason: "retired".to_string(),
        },
    )
}

impl Kernel {
    /// Creates a new kernel instance with the given configuration.
    ///
    /// Equivalent to `Kernel::builder(config).build()`. Use
    /// [`Kernel::builder`] to inject a policy decision point, tool handlers,
    /// or an audit signing key.
    ///
    /// # Errors
    ///
    /// Returns an error if the kernel fails to initialize (e.g., invalid configuration).
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use vak::kernel::{Kernel, KernelConfig};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let kernel = Kernel::new(KernelConfig::default()).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(config), fields(kernel_name = %config.name))]
    pub async fn new(config: KernelConfig) -> Result<Self, KernelError> {
        KernelBuilder::new(config).build().await
    }

    /// Starts building a kernel with injected components.
    #[must_use]
    pub fn builder(config: KernelConfig) -> KernelBuilder {
        KernelBuilder::new(config)
    }

    /// Returns a reference to the kernel configuration.
    #[must_use]
    pub fn config(&self) -> &KernelConfig {
        &self.config
    }

    /// The decision point this kernel consults.
    #[must_use]
    pub fn policy_decision_point(&self) -> &Arc<dyn PolicyDecisionPoint> {
        &self.policy
    }

    /// The guards this kernel runs on each allowed call, in order.
    pub fn guards(&self) -> impl Iterator<Item = &Arc<dyn Guard>> + '_ {
        self.guards.iter().map(|g| &g.guard)
    }

    /// Registers a host-side tool handler.
    ///
    /// Registration makes a tool *exist*; it does not authorize anyone to
    /// call it. The policy decision point still decides every call.
    ///
    /// Handlers run in-process, like the built-in tools, so register only
    /// code you trust. Untrusted code belongs in a WASM skill, where it runs
    /// in the sandbox. A handler that panics fails its call with
    /// [`KernelError::ToolExecutionFailed`]; a handler that overruns
    /// `max_execution_time` fails with [`KernelError::Timeout`].
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::InvalidConfiguration`] if the name is empty,
    /// shadows a built-in tool, or is already registered.
    pub async fn register_tool<H: ToolHandler + 'static>(
        &self,
        handler: H,
    ) -> Result<(), KernelError> {
        Self::check_tool_name(handler.name())?;
        self.tools
            .register_new(Arc::new(handler))
            .await
            .map_err(|e| KernelError::InvalidConfiguration {
                message: e.to_string(),
            })
    }

    fn check_tool_name(name: &str) -> Result<(), KernelError> {
        if name.is_empty() {
            return Err(KernelError::InvalidConfiguration {
                message: "tool name must not be empty".to_string(),
            });
        }
        if BUILTIN_TOOLS.contains(&name) {
            return Err(KernelError::InvalidConfiguration {
                message: format!("tool '{name}' would shadow a built-in tool"),
            });
        }
        Ok(())
    }

    /// The agent registry the Admit stage consults.
    #[must_use]
    pub fn agent_registry(&self) -> &Arc<dyn AgentRegistry> {
        &self.agents
    }

    /// The audit log decisions and outcomes are recorded in.
    #[must_use]
    pub fn audit_log(&self) -> &Arc<dyn AuditLog> {
        &self.audit
    }

    /// Registers an agent, or replaces its record.
    ///
    /// The record's attributes reach policy as `principal.*`, and its own
    /// tool scope narrows what policy allows. Registration does not grant
    /// anything by itself.
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::InvalidConfiguration`] if the registry is
    /// read-only.
    pub async fn register_agent(&self, record: AgentRecord) -> Result<(), KernelError> {
        self.agents
            .register(record)
            .await
            .map_err(|e| KernelError::InvalidConfiguration {
                message: e.to_string(),
            })
    }

    /// Releases a session, so its ID is no longer bound to an agent.
    /// Returns whether it was bound.
    pub async fn end_session(&self, session_id: &SessionId) -> bool {
        self.sessions.write().await.remove(session_id).is_some()
    }

    /// Retires an agent whose work is done: frees its context label and
    /// releases its sessions, and refuses every later call it makes, from
    /// [`Kernel::execute`] and [`Kernel::evaluate_policy`] alike. Returns
    /// whether it was active until now.
    ///
    /// The values held for it (docs/adr/0028) are dropped too.
    ///
    /// The label can only be freed if the agent can never call again: it
    /// still holds whatever it read, so a fresh label would let it shed
    /// what tainted it (docs/adr/0014). The kernel therefore keeps the
    /// agent's ID, 16 bytes, in place of its label, for its own lifetime.
    /// An embedder that mints an agent per task retires each when the task
    /// ends. A call already past admission finishes, and the agent gets
    /// its result.
    ///
    /// Retiring is in memory, like the labels: a restarted kernel starts
    /// with neither.
    pub async fn retire_agent(&self, agent_id: &AgentId) -> bool {
        let newly = {
            let mut contexts = self.contexts.write().await;
            contexts.labels.remove(agent_id);
            contexts.held.remove(agent_id);
            contexts.retired.insert(*agent_id)
        };
        self.sessions
            .write()
            .await
            .retain(|_, bound| bound != agent_id);
        if newly {
            info!(agent_id = %agent_id, "Agent retired; its label was freed");
        }
        newly
    }

    /// Whether [`Kernel::retire_agent`] has retired this agent.
    pub async fn is_retired(&self, agent_id: &AgentId) -> bool {
        self.contexts.read().await.retired.contains(agent_id)
    }

    /// The record the kernel uses for `agent_id`: the registered one, or an
    /// anonymous one if the agent isn't registered.
    async fn principal(&self, agent_id: &AgentId) -> Option<AgentRecord> {
        match self.agents.lookup(agent_id).await {
            Some(record) => Some(record),
            None if self.config.security.require_registered_agents => None,
            None => Some(AgentRecord::anonymous(*agent_id)),
        }
    }

    /// Evaluates a policy decision for a given tool request.
    ///
    /// Delegates to the kernel's [`PolicyDecisionPoint`], with the agent's
    /// record as the principal. With [`Kernel::new`] that is chosen from
    /// config by [`pdp::policy_from_config`]: Cedar policies when
    /// `policy.format` is `cedar` (docs/adr/0008), a [`EnforcerPolicy`] when
    /// `policy.policy_paths` names YAML files (docs/adr/0001), otherwise a
    /// [`ConfigPolicy`] that denies unmatched tools by default.
    ///
    /// This is the Decide stage alone. It doesn't check the agent's status,
    /// session or own scope, doesn't charge a budget, runs no guards, and
    /// records nothing; [`Kernel::execute`] does all of that. With
    /// `policy.labels.enabled`, the policy sees the agent's current context
    /// label, which this doesn't change.
    #[instrument(skip(self, request), fields(agent_id = %agent_id, tool = %request.tool_name))]
    pub async fn evaluate_policy(
        &self,
        agent_id: &AgentId,
        request: &ToolRequest,
    ) -> PolicyDecision {
        info!(
            agent_id = %agent_id,
            tool = %request.tool_name,
            policy = self.policy.name(),
            "Evaluating policy for tool request"
        );
        let Some(principal) = self.principal(agent_id).await else {
            return PolicyDecision::Deny {
                reason: format!("Agent {agent_id} is not registered"),
                violated_policies: Some(vec!["security.require_registered_agents".to_string()]),
            };
        };
        if self.is_retired(agent_id).await {
            return retired_refusal(agent_id).0;
        }
        let label = self.context_label(agent_id).await;
        let mut policy_request = PolicyRequest::new(agent_id, request).with_principal(&principal);
        if let Some(label) = &label {
            policy_request = policy_request.with_labels(label).with_agent_labels(label);
        }
        self.policy.decide(&policy_request).await
    }

    /// The agent's context label: the join of every result the kernel has
    /// returned to it and every label it has declared (docs/adr/0014). The
    /// lowest label if it has been given nothing yet, and `None` if
    /// `policy.labels.enabled` is false.
    pub async fn context_label(&self, agent_id: &AgentId) -> Option<Label> {
        if !self.config.policy.labels.enabled {
            return None;
        }
        Some(
            self.contexts
                .read()
                .await
                .labels
                .get(agent_id)
                .cloned()
                .unwrap_or_default(),
        )
    }

    /// Executes a tool request through the mediation pipeline.
    ///
    /// 1. **Admit**: the agent must be registered (if
    ///    `security.require_registered_agents`) and active, the session must
    ///    be its own, and the tool must be inside the agent's own scope.
    /// 2. **Budget**: the request is charged to the agent's budget.
    /// 3. **Decide**: the policy decision point must allow it. With
    ///    `policy.labels.enabled`, it first labels the call's arguments with
    ///    the agent's context label, and the policy can read the label. See
    ///    `docs/adr/0014`.
    /// 4. **Guard**: each guard checks the call, in order. Any denial or
    ///    escalation refuses it, and if `policy.min_assurance` covers the
    ///    tool, a guard of that level must have passed it. See
    ///    `docs/adr/0013`.
    /// 5. **Record**: the decision is appended to the audit log, with each
    ///    guard's verdict. If that fails, the tool does not run.
    /// 6. **Execute** the tool.
    /// 7. **Record the outcome**, linked to the decision. With labels on,
    ///    the result's label joins the agent's context label first.
    /// 8. **Respond**, with an [`AuditReceipt`] naming both leaves.
    ///
    /// A request stopped at stages 1 to 4 is recorded as a denial before
    /// the error is returned. See `docs/adr/0003`.
    ///
    /// To declare the label of the arguments, and get the result's label
    /// back, use [`Kernel::execute_labeled`].
    ///
    /// # Arguments
    ///
    /// * `agent_id` - The ID of the agent making the request
    /// * `session_id` - The session ID for the request
    /// * `request` - The tool request to execute
    ///
    /// # Errors
    ///
    /// - [`KernelError::AgentNotFound`], [`KernelError::AgentSuspended`],
    ///   [`KernelError::SessionConflict`]: refused at admission
    /// - [`KernelError::PolicyViolation`]: outside the agent's scope
    ///   (`policy_id` `"agent.scope"`), denied by policy, refused by a guard
    ///   (`"guard.<name>"`), or without the guard assurance the tool needs
    ///   (`"policy.min_assurance"`)
    /// - [`KernelError::RateLimited`]: over budget
    /// - [`KernelError::AuditUnavailable`]: the decision couldn't be
    ///   recorded, so nothing ran
    /// - [`KernelError::ToolNotFound`]: no such tool
    ///
    /// A tool that runs and fails is not an error here: the response has
    /// `success: false`.
    #[instrument(skip(self, request), fields(
        agent_id = %agent_id,
        session_id = %session_id,
        tool = %request.tool_name
    ))]
    pub async fn execute(
        &self,
        agent_id: &AgentId,
        session_id: &SessionId,
        request: ToolRequest,
    ) -> Result<ToolResponse, KernelError> {
        self.mediate(agent_id, session_id, request, &Label::trusted(), false)
            .await
            .map(|(response, _)| response)
    }

    /// Executes a tool request whose arguments carry a label, and returns
    /// the result with its label (docs/adr/0014).
    ///
    /// The same pipeline as [`Kernel::execute`]. The declared label can only
    /// raise what the kernel already holds: it is joined into the agent's
    /// context label, and the call's arguments get the result. Declare data
    /// the kernel never returned, such as a page an agent framework fetched
    /// itself. Results the kernel returned are already in the context.
    ///
    /// The result's label is the tool's source label (`policy.labels.sources`)
    /// joined with the arguments' label. Keep it with the value: pass both to
    /// the next call with [`Labeled::map`].
    ///
    /// # Errors
    ///
    /// Those of [`Kernel::execute`], and, before anything runs or is
    /// recorded:
    ///
    /// - [`KernelError::InvalidConfiguration`] if `policy.labels.enabled` is
    ///   false. Then the kernel tracks no labels, so it refuses the call
    ///   rather than return a label it didn't compute.
    /// - [`KernelError::ResourceLimitExceeded`] if the declared label names
    ///   more than [`ifc::MAX_DECLARED`] sources or readers.
    #[instrument(skip(self, request), fields(
        agent_id = %agent_id,
        session_id = %session_id,
        tool = %request.value().tool_name
    ))]
    pub async fn execute_labeled(
        &self,
        agent_id: &AgentId,
        session_id: &SessionId,
        request: Labeled<ToolRequest>,
    ) -> Result<Labeled<ToolResponse>, KernelError> {
        self.execute_with_label(agent_id, session_id, request, false)
            .await
    }

    /// Executes a tool request like [`Kernel::execute_labeled`], but keeps a
    /// successful result in the kernel and gives the agent a handle to it
    /// instead (docs/adr/0028).
    ///
    /// The response's `result` is `{"$vak_handle": "<id>"}`, and its label
    /// is the held value's. Since the agent hasn't seen the value, its
    /// context label doesn't rise. To pass the value to a later call, put
    /// the handle object anywhere in that call's arguments: the kernel
    /// replaces it with the value before the policy, the guards and the
    /// tool see the call, and the arguments' label is the agent's context
    /// label joined with the label of every value they refer to. So a call
    /// that moves an untrusted page into an email body is labelled
    /// untrusted, while one that only names a recipient the agent chose is
    /// not. [`Kernel::read_handle`] gives the agent the value itself, and
    /// raises its context label then.
    ///
    /// A failed tool's error still reaches the agent, and raises its label
    /// as with `execute_labeled`. The agent learns whether the tool
    /// succeeded either way.
    ///
    /// # Errors
    ///
    /// Those of [`Kernel::execute_labeled`], and
    /// [`KernelError::ResourceLimitExceeded`] if the agent already holds
    /// [`ifc::MAX_HELD_VALUES`] values: then nothing runs. A result larger
    /// than [`ifc::MAX_HELD_BYTES`] allows is not held, and the response is
    /// a failure that doesn't carry it.
    #[instrument(skip(self, request), fields(
        agent_id = %agent_id,
        session_id = %session_id,
        tool = %request.value().tool_name
    ))]
    pub async fn execute_held(
        &self,
        agent_id: &AgentId,
        session_id: &SessionId,
        request: Labeled<ToolRequest>,
    ) -> Result<Labeled<ToolResponse>, KernelError> {
        self.execute_with_label(agent_id, session_id, request, true)
            .await
    }

    /// Gives the agent a value the kernel holds for it, and raises the
    /// agent's context label by the value's label, since the agent now holds
    /// the data (docs/adr/0028). The value stays held until released.
    ///
    /// # Errors
    ///
    /// - [`KernelError::InvalidConfiguration`] if `policy.labels.enabled` is
    ///   false.
    /// - [`KernelError::AgentSuspended`] if the agent is retired.
    /// - [`KernelError::PolicyViolation`] (`"kernel.handles"`) if nothing is
    ///   held for this agent under `handle`. Another agent's handle is
    ///   never found.
    pub async fn read_handle(
        &self,
        agent_id: &AgentId,
        handle: &str,
    ) -> Result<Labeled<serde_json::Value>, KernelError> {
        self.labels_required()?;
        let mut guard = self.contexts.write().await;
        let contexts = &mut *guard;
        if contexts.retired.contains(agent_id) {
            return Err(retired_refusal(agent_id).1);
        }
        let Some((value, label)) = contexts
            .held
            .get(agent_id)
            .and_then(|held| held.get(handle))
        else {
            return Err(
                handle_refusal(ifc::HandleError::Unknown(handle.to_string()).to_string()).1,
            );
        };
        let read = Labeled::new(value.clone(), label.clone());
        contexts
            .labels
            .entry(*agent_id)
            .or_default()
            .raise(read.label());
        Ok(read)
    }

    /// Drops a value the kernel holds for the agent. Returns whether there
    /// was one. Its handle no longer resolves.
    pub async fn release_handle(&self, agent_id: &AgentId, handle: &str) -> bool {
        let mut contexts = self.contexts.write().await;
        let Some(held) = contexts.held.get_mut(agent_id) else {
            return false;
        };
        let released = held.release(handle);
        if held.is_empty() {
            contexts.held.remove(agent_id);
        }
        released
    }

    /// Refuses unless `policy.labels.enabled`.
    fn labels_required(&self) -> Result<(), KernelError> {
        if self.config.policy.labels.enabled {
            Ok(())
        } else {
            Err(KernelError::InvalidConfiguration {
                message: "information-flow labels are off; set policy.labels.enabled to execute \
                          labelled calls or hold values"
                    .to_string(),
            })
        }
    }

    /// [`Kernel::execute_labeled`] and [`Kernel::execute_held`].
    async fn execute_with_label(
        &self,
        agent_id: &AgentId,
        session_id: &SessionId,
        request: Labeled<ToolRequest>,
        hold: bool,
    ) -> Result<Labeled<ToolResponse>, KernelError> {
        self.labels_required()?;
        let (request, declared) = request.into_parts();
        // A declared label is recorded in the audit log and kept in the
        // agent's context, so its size is bounded.
        for (resource, size) in [
            ("declared label sources", declared.sources.len()),
            (
                "declared label readers",
                match &declared.readers {
                    Readers::Public => 0,
                    Readers::Only(readers) => readers.len(),
                },
            ),
        ] {
            if size > ifc::MAX_DECLARED {
                return Err(KernelError::ResourceLimitExceeded {
                    resource: resource.to_string(),
                    limit: ifc::MAX_DECLARED as u64,
                    requested: size as u64,
                });
            }
        }
        let (response, label) = self
            .mediate(agent_id, session_id, request, &declared, hold)
            .await?;
        Ok(Labeled::new(response, label))
    }

    /// The mediation pipeline behind [`Kernel::execute`],
    /// [`Kernel::execute_labeled`] and [`Kernel::execute_held`]. Returns the
    /// response and the result's label. The label is tracked, shown to the
    /// policy and recorded only with `policy.labels.enabled`, and handles
    /// are resolved and results held (`hold`) only then.
    async fn mediate(
        &self,
        agent_id: &AgentId,
        session_id: &SessionId,
        mut request: ToolRequest,
        declared: &Label,
        hold: bool,
    ) -> Result<(ToolResponse, Label), KernelError> {
        // Every entry about this call names it, by the arguments as sent:
        // handles are replaced by their values further down.
        let call = AuditedCall::of(&request);

        // Stage 1: Admit.
        let principal = match self.admit(agent_id, session_id, &request).await {
            Ok(principal) => principal,
            Err((decision, error)) => {
                self.record_rejection(agent_id, session_id, &request.tool_name, &call, decision)
                    .await;
                return Err(error);
            }
        };

        // Stage 2: Budget. Charged before policy, so requests the policy
        // would deny still count.
        if let BudgetDecision::Exceeded {
            reason,
            retry_after_ms,
        } = self.budget.charge(&principal, &request).await
        {
            warn!(agent_id = %agent_id, %reason, "Request over budget");
            let decision = deny(format!("Budget exceeded: {reason}"), "kernel.budget");
            self.record_rejection(agent_id, session_id, &request.tool_name, &call, decision)
                .await;
            return Err(KernelError::RateLimited {
                reason,
                retry_after_ms,
            });
        }

        // Stage 3: Decide, first labelling the call's arguments
        // (docs/adr/0014). The kernel can't tell which value an argument
        // came from, so the arguments get the agent's whole context label,
        // raised by anything the agent declared. A declared label joins the
        // context whatever the decision: the agent holds that data either
        // way. Handles in the arguments are replaced by the values they
        // stand for, whose labels join the arguments' label but not the
        // context: the agent hasn't seen them (docs/adr/0028).
        let tracking = self.config.policy.labels.enabled;
        let (agent_label, args_label) = {
            let mut guard = self.contexts.write().await;
            let contexts = &mut *guard;
            if contexts.retired.contains(agent_id) {
                // Retired after admission: its label is gone, so it must not
                // start a new one.
                drop(guard);
                let (decision, error) = retired_refusal(agent_id);
                self.record_rejection(agent_id, session_id, &request.tool_name, &call, decision)
                    .await;
                return Err(error);
            }
            if tracking {
                contexts
                    .labels
                    .entry(*agent_id)
                    .or_default()
                    .raise(declared);
                let empty = ifc::HeldValues::default();
                let held = contexts.held.get(agent_id).unwrap_or(&empty);
                let resolved = if hold && held.is_full() {
                    Err((
                        deny(
                            format!(
                                "the agent already holds {} values, the most it may",
                                ifc::MAX_HELD_VALUES
                            ),
                            "kernel.handles",
                        ),
                        KernelError::ResourceLimitExceeded {
                            resource: "held values".to_string(),
                            limit: ifc::MAX_HELD_VALUES as u64,
                            requested: ifc::MAX_HELD_VALUES as u64 + 1,
                        },
                    ))
                } else if ifc::mentions_handles(&request.parameters) {
                    held.resolve(&mut request.parameters)
                        .map_err(|e| handle_refusal(e.to_string()))
                } else {
                    Ok(Label::default())
                };
                match resolved {
                    Ok(handles) => {
                        let agent = contexts.labels.get(agent_id).cloned().unwrap_or_default();
                        let args = agent.join(&handles);
                        (agent, args)
                    }
                    Err((decision, error)) => {
                        drop(guard);
                        self.record_rejection(
                            agent_id,
                            session_id,
                            &request.tool_name,
                            &call,
                            decision,
                        )
                        .await;
                        return Err(error);
                    }
                }
            } else {
                (declared.clone(), declared.clone())
            }
        };
        let recorded = |entry: AuditEntry, label: &Label| {
            let entry = entry.with_call(call.clone());
            if tracking {
                entry.with_label(label.clone())
            } else {
                entry
            }
        };

        let mut policy_request = PolicyRequest::new(agent_id, &request)
            .with_principal(&principal)
            .with_session(session_id);
        if tracking {
            policy_request = policy_request
                .with_labels(&args_label)
                .with_agent_labels(&agent_label);
        }
        let decision = self.policy.decide(&policy_request).await;

        // Anything but an allow is recorded and refused here. Denials are
        // audited too: a rejected action is exactly the event an auditor
        // most needs to see. Only an explicit allow goes on, so a decision
        // kind added later can't fall through to execution.
        if !decision.is_allowed() {
            let reason = decision.reason().to_string();
            // Name the policy that denied, when the PDP says which did.
            let policy_id = match &decision {
                PolicyDecision::Deny {
                    violated_policies: Some(policies),
                    ..
                } if !policies.is_empty() => policies.join(","),
                _ => "default".to_string(),
            };
            let entry =
                AuditEntry::new(*agent_id, *session_id, request.tool_name.clone(), decision);
            self.record_refusal(recorded(entry, &args_label)).await;
            return Err(KernelError::PolicyViolation { policy_id, reason });
        }

        // A memory limit the policy set can only hold in a WASM skill. A
        // tool in the kernel's own process is refused rather than run
        // without the limit the policy asked for.
        if let Some(limit) = decision.memory_limit_bytes() {
            if self.runs_in_process(&request.tool_name).await {
                let reason = format!(
                    "the policy or configuration sets a memory limit of {limit} bytes on {}, \
                     which runs in the kernel's process, where a per-call memory limit can't hold; only \
                     WASM skills take one, so nothing ran",
                    request.tool_name
                );
                warn!(agent_id = %agent_id, tool = %request.tool_name, "Policy memory limit on an in-process tool refused");
                let entry = AuditEntry::new(
                    *agent_id,
                    *session_id,
                    request.tool_name.clone(),
                    deny(reason.clone(), "kernel.memory_limit"),
                );
                self.record_refusal(recorded(entry, &args_label)).await;
                return Err(KernelError::PolicyViolation {
                    policy_id: "kernel.memory_limit".to_string(),
                    reason,
                });
            }
        }

        // Stage 4: Guard. Guards can only narrow what the policy allowed.
        let Screened { checks, refusal } = self
            .screen(&GuardRequest::new(&policy_request, &decision))
            .await;
        if let Some((decision, policy_id)) = refusal {
            let reason = decision.reason().to_string();
            let mut entry =
                AuditEntry::new(*agent_id, *session_id, request.tool_name.clone(), decision);
            if let Some(checks) = checks {
                entry = entry.with_guards(checks);
            }
            self.record_refusal(recorded(entry, &args_label)).await;
            return Err(KernelError::PolicyViolation { policy_id, reason });
        }

        // A memory limit a guard set can only hold in a WASM skill too.
        let guard_limit = checks
            .as_ref()
            .and_then(GuardChecks::memory_limit)
            .map(|(bytes, guard)| (bytes, guard.to_string()));
        if let Some((limit, guard)) = &guard_limit {
            if self.runs_in_process(&request.tool_name).await {
                let reason = format!(
                    "guard '{guard}' sets a memory limit of {limit} bytes on {}, which runs \
                     in the kernel's process, where a per-call memory limit can't hold; only \
                     WASM skills take one, so nothing ran",
                    request.tool_name
                );
                warn!(agent_id = %agent_id, tool = %request.tool_name, %guard, "Guard memory limit on an in-process tool refused");
                let mut entry = AuditEntry::new(
                    *agent_id,
                    *session_id,
                    request.tool_name.clone(),
                    deny(reason.clone(), "kernel.memory_limit"),
                );
                if let Some(checks) = checks {
                    entry = entry.with_guards(checks);
                }
                self.record_refusal(recorded(entry, &args_label)).await;
                return Err(KernelError::PolicyViolation {
                    policy_id: "kernel.memory_limit".to_string(),
                    reason,
                });
            }
        }

        // Stage 5: Record the decision, with what the guards said, *before*
        // acting on it.
        let mut decision_entry = AuditEntry::new(
            *agent_id,
            *session_id,
            request.tool_name.clone(),
            decision.clone(),
        );
        if let Some(checks) = checks {
            decision_entry = decision_entry.with_guards(checks);
        }
        let decision_entry = recorded(decision_entry, &args_label);
        let decision_leaf = self.audit.append(decision_entry).await.map_err(|e| {
            tracing::error!(error = %e, "Could not record decision - not executing");
            KernelError::AuditUnavailable {
                message: e.to_string(),
            }
        })?;

        // Stage 6: Execute, under the smallest of the call's own memory
        // limit, the policy's and the guards'.
        let limit = [
            request.memory_limit_bytes,
            decision.memory_limit_bytes(),
            guard_limit.map(|(bytes, _)| bytes),
        ]
        .into_iter()
        .flatten()
        .min();
        let request = match limit {
            Some(bytes) => request.with_memory_limit(bytes),
            None => request,
        };
        let start_time = std::time::Instant::now();
        let Dispatched {
            result: execution_result,
            module_sha256,
            origin,
        } = self.dispatch_tool(agent_id, &request).await;
        let execution_time_ms = start_time.elapsed().as_millis() as u64;

        // The result's label: the tool's source label joined with its
        // arguments', since its output can depend on its input. A failed
        // tool's error reaches the agent too, so it is labelled the same. A
        // tool that doesn't exist produced nothing. The label joins the
        // agent's context before the agent sees the result.
        let result_label = match &execution_result {
            Err(KernelError::ToolNotFound { .. }) => args_label.clone(),
            _ => self
                .config
                .policy
                .labels
                .source_label(&request.tool_name, origin)
                .join(&args_label),
        };
        // A held result stays in the kernel, and the agent's label doesn't
        // rise (docs/adr/0028). `held` is `Some(None)` if it couldn't be
        // held.
        let mut held = None;
        if tracking {
            let mut guard = self.contexts.write().await;
            let contexts = &mut *guard;
            // An agent retired while its tool ran gets the result, but can
            // make no further call, so its label stays freed and nothing is
            // held for it.
            let retired = contexts.retired.contains(agent_id);
            match &execution_result {
                Ok(value) if hold => {
                    held = Some(if retired {
                        None
                    } else {
                        contexts
                            .held
                            .entry(*agent_id)
                            .or_default()
                            .hold(value.clone(), result_label.clone())
                    });
                }
                _ if retired => {}
                _ => contexts
                    .labels
                    .entry(*agent_id)
                    .or_default()
                    .raise(&result_label),
            }
        }

        // Stage 7: Record the outcome, linked to the decision. The tool has
        // already run, so a failure here must not turn into an error: the
        // agent would think the action didn't happen and might repeat it. A
        // response without a receipt is the signal instead.
        let outcome = AuditOutcome {
            decision_leaf,
            success: execution_result.is_ok(),
            error: execution_result.as_ref().err().map(ToString::to_string),
            result_sha256: execution_result.as_ref().ok().map(result_digest),
            execution_time_ms,
            module_sha256,
        };
        let outcome_entry = recorded(
            AuditEntry::new(*agent_id, *session_id, request.tool_name.clone(), decision)
                .with_outcome(outcome),
            &result_label,
        );
        let receipt = match self.audit.append(outcome_entry).await {
            Ok(outcome_leaf) => Some(AuditReceipt {
                decision_leaf,
                outcome_leaf,
                tree_head: self.audit_tree_head().await,
            }),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    decision_leaf,
                    "Tool ran but its outcome could not be recorded"
                );
                None
            }
        };

        // Stage 8: Respond.
        let response = match execution_result {
            // A tool that doesn't exist is the caller's error, not a failed
            // execution, and must never be reported as anything that ran.
            Err(e @ KernelError::ToolNotFound { .. }) => return Err(e),
            Ok(_) if held.is_some() => {
                let (result, error) = match held.flatten() {
                    Some(id) => (Some(ifc::handle_object(&id)), None),
                    None => (
                        None,
                        Some(format!(
                            "the tool ran, but its result wasn't held: the agent is retired, \
                             or holding it would go over {} values or {} bytes",
                            ifc::MAX_HELD_VALUES,
                            ifc::MAX_HELD_BYTES
                        )),
                    ),
                };
                ToolResponse {
                    request_id: request.request_id,
                    success: result.is_some(),
                    result,
                    error,
                    execution_time_ms,
                    receipt,
                }
            }
            Ok(result) => ToolResponse {
                request_id: request.request_id,
                success: true,
                result: Some(result),
                error: None,
                execution_time_ms,
                receipt,
            },
            Err(e) => ToolResponse {
                request_id: request.request_id,
                success: false,
                result: None,
                error: Some(e.to_string()),
                execution_time_ms,
                receipt,
            },
        };

        Ok((response, result_label))
    }

    /// The Admit stage. On refusal, returns the decision to record and the
    /// error to return.
    async fn admit(
        &self,
        agent_id: &AgentId,
        session_id: &SessionId,
        request: &ToolRequest,
    ) -> Result<AgentRecord, (PolicyDecision, KernelError)> {
        if self.contexts.read().await.retired.contains(agent_id) {
            warn!(agent_id = %agent_id, "Retired agent refused");
            return Err(retired_refusal(agent_id));
        }
        let Some(principal) = self.principal(agent_id).await else {
            warn!(agent_id = %agent_id, "Unregistered agent refused");
            return Err((
                deny(
                    format!("Agent {agent_id} is not registered"),
                    "security.require_registered_agents",
                ),
                KernelError::AgentNotFound {
                    agent_id: agent_id.to_string(),
                },
            ));
        };

        if let AgentStatus::Suspended { reason } = &principal.status {
            warn!(agent_id = %agent_id, %reason, "Suspended agent refused");
            return Err((
                deny(format!("Agent is suspended: {reason}"), "kernel.admission"),
                KernelError::AgentSuspended {
                    agent_id: agent_id.to_string(),
                    reason: reason.clone(),
                },
            ));
        }

        match self.sessions.write().await.entry(*session_id) {
            Entry::Occupied(bound) if bound.get() != agent_id => {
                warn!(agent_id = %agent_id, session_id = %session_id, "Session belongs to another agent");
                return Err((
                    deny(
                        format!("Session {session_id} belongs to another agent"),
                        "kernel.session",
                    ),
                    KernelError::SessionConflict {
                        session_id: session_id.to_string(),
                    },
                ));
            }
            Entry::Occupied(_) => {}
            Entry::Vacant(slot) => {
                slot.insert(*agent_id);
            }
        }

        if request.memory_limit_bytes.is_some() && self.runs_in_process(&request.tool_name).await {
            // Built-ins and handlers share the kernel's memory, so a per-call
            // limit can't hold. Refuse rather than run under a looser one.
            let reason = format!(
                "{} runs in the kernel's process, where a per-call memory limit can't \
                 hold; only WASM skills take one, so nothing ran",
                request.tool_name
            );
            warn!(agent_id = %agent_id, tool = %request.tool_name, "Memory limit on an in-process tool refused");
            return Err((
                deny(reason.clone(), "kernel.admission"),
                KernelError::ToolExecutionFailed {
                    tool_name: request.tool_name.clone(),
                    reason,
                },
            ));
        }

        if let Some(reason) = principal.scope_violation(&request.tool_name) {
            warn!(agent_id = %agent_id, tool = %request.tool_name, "Tool outside agent scope");
            return Err((
                deny(reason.clone(), "agent.scope"),
                KernelError::PolicyViolation {
                    policy_id: "agent.scope".to_string(),
                    reason,
                },
            ));
        }

        Ok(principal)
    }

    /// Whether `tool` is a built-in or a registered handler, which run in the
    /// kernel's own process, rather than a WASM skill.
    async fn runs_in_process(&self, tool: &str) -> bool {
        matches!(
            tool,
            "echo" | "calculator" | "data_processor" | "system_info"
        ) || self.tools.has_handler(tool).await
    }

    /// Records a refused request. The request is refused whether or not this
    /// succeeds, so a failure is logged rather than returned: the caller
    /// needs the real reason for the refusal.
    async fn record_rejection(
        &self,
        agent_id: &AgentId,
        session_id: &SessionId,
        tool: &str,
        call: &AuditedCall,
        decision: PolicyDecision,
    ) {
        let entry = AuditEntry::new(*agent_id, *session_id, tool, decision).with_call(call.clone());
        self.record_refusal(entry).await;
    }

    /// The digest voters sign to approve `agent_id` calling `request` on
    /// this kernel, as hex, or `None` if `policy.quorum` doesn't cover the
    /// tool. See [`crate::swarm::quorum::call_digest`].
    #[cfg(feature = "swarm")]
    #[must_use]
    pub fn quorum_call_digest(&self, agent_id: &AgentId, request: &ToolRequest) -> Option<String> {
        let book = self.quorum.as_ref()?;
        book.config().tool_for(&request.tool_name)?;
        Some(hex::encode(book.digest(agent_id, request)))
    }

    /// What this kernel's quorum digests are bound to, or `None` without
    /// `policy.quorum`. It is new each time the kernel is built. See
    /// [`crate::swarm::quorum::QuorumBook::scope`].
    #[cfg(feature = "swarm")]
    #[must_use]
    pub fn quorum_scope(&self) -> Option<&str> {
        self.quorum.as_ref().map(|book| book.scope())
    }

    /// Takes a voter's signed vote on a call (`policy.quorum`,
    /// `docs/adr/0026`), and returns the call's recorded votes.
    ///
    /// The vote is checked (a listed voter, signed within
    /// `max_vote_age_secs` and not ahead of the kernel's clock, a signature
    /// that verifies, not already spent) and recorded in the audit log
    /// under the voter's id as action `quorum.vote`, with the signature, so
    /// anyone with the voters' keys can check it later. It counts only once
    /// recorded. A refused vote is recorded as refused.
    ///
    /// # Errors
    ///
    /// - `InvalidConfiguration` if `policy.quorum` isn't set
    /// - `PolicyViolation` (policy `quorum.vote`) if the vote is refused
    /// - `AuditUnavailable` if the vote can't be recorded; it doesn't count
    #[cfg(feature = "swarm")]
    pub async fn submit_quorum_vote(
        &self,
        vote: crate::swarm::quorum::QuorumVote,
    ) -> Result<crate::swarm::quorum::QuorumTally, KernelError> {
        const ACTION: &str = "quorum.vote";
        let book = self
            .quorum
            .as_ref()
            .ok_or_else(|| KernelError::InvalidConfiguration {
                message: "policy.quorum isn't set, so this kernel takes no votes".to_string(),
            })?;
        let voter = vote.voter;
        let no_session = SessionId::from_uuid(uuid::Uuid::nil());
        let summary = serde_json::json!({
            "call": vote.call,
            "decision": vote.decision,
            "issued_at": vote.issued_at,
            "signature": vote.signature,
        });
        let now = crate::swarm::quorum::unix_now();
        let refuse = |reason: String| {
            let summary = summary.clone();
            async move {
                warn!(%voter, %reason, "Refused a quorum vote");
                let entry = AuditEntry::new(
                    voter,
                    no_session,
                    ACTION.to_string(),
                    deny(format!("{reason} (vote: {summary})"), ACTION),
                );
                self.record_refusal(entry).await;
                KernelError::PolicyViolation {
                    policy_id: ACTION.to_string(),
                    reason,
                }
            }
        };
        let verified = match book.verify(vote, now) {
            Ok(verified) => verified,
            Err(reason) => return Err(refuse(reason).await),
        };
        if let Err(reason) = book.hold(&verified, now) {
            return Err(refuse(reason).await);
        }
        let entry = AuditEntry::new(
            voter,
            no_session,
            ACTION.to_string(),
            PolicyDecision::allow(summary.to_string()),
        );
        if let Err(e) = self.audit.append(entry).await {
            book.release(&verified);
            tracing::error!(error = %e, %voter, "Could not record a quorum vote - not counting it");
            return Err(KernelError::AuditUnavailable {
                message: e.to_string(),
            });
        }
        Ok(book.confirm(&verified))
    }

    /// Appends a refusal's entry, logging rather than returning a failure,
    /// as [`Self::record_rejection`] does.
    async fn record_refusal(&self, entry: AuditEntry) {
        let tool = entry.action.clone();
        if let Err(e) = self.audit.append(entry).await {
            tracing::error!(error = %e, %tool, "Could not record a refused request");
        }
    }

    /// The Guard stage: runs each guard on a call the policy allowed, then
    /// checks `policy.min_assurance`.
    ///
    /// Stops at the first denial or escalation. A guard that panics, or
    /// hasn't answered within `max_execution_time`, denies (see
    /// [`Self::run_guard`] for what the deadline can interrupt). There is no
    /// approval channel yet, so an escalation refuses the call.
    async fn screen(&self, request: &GuardRequest<'_>) -> Screened {
        let tool = &request.request.tool_name;
        let required = guard::required_assurance(&self.config.policy.min_assurance, tool);
        if self.guards.is_empty() && required.is_none() {
            return Screened {
                checks: None,
                refusal: None,
            };
        }

        let mut checks = GuardChecks {
            required,
            checks: Vec::with_capacity(self.guards.len()),
        };
        for registered in &self.guards {
            let name = &registered.name;
            let verdict = self.run_guard(registered, request).await;
            let rule = format!("guard.{name}");
            let refusal = match &verdict {
                GuardVerdict::Pass | GuardVerdict::Limit { .. } | GuardVerdict::Abstain => None,
                GuardVerdict::Deny { reason } => Some(deny(
                    format!("Guard '{name}' denied the call: {reason}"),
                    &rule,
                )),
                GuardVerdict::Escalate { reason } => Some(deny(
                    format!(
                        "Guard '{name}' asked for approval ({reason}); the kernel doesn't hold a call waiting for it, so the call is refused"
                    ),
                    &rule,
                )),
            };
            if refusal.is_some() {
                warn!(guard = %name, %tool, ?verdict, "Guard refused the call");
            }
            checks.checks.push(GuardCheck {
                guard: name.clone(),
                assurance: registered.assurance,
                verdict,
            });
            if let Some(decision) = refusal {
                return Screened {
                    checks: Some(checks),
                    refusal: Some((decision, rule)),
                };
            }
        }

        if let Some(level) = required {
            if !checks.passed_at(level) {
                warn!(%tool, %level, "No guard of the required assurance passed the call");
                let decision = deny(
                    format!(
                        "Tool '{tool}' needs a guard of assurance '{level}' or higher to pass it, and none did"
                    ),
                    "policy.min_assurance",
                );
                return Screened {
                    checks: Some(checks),
                    refusal: Some((decision, "policy.min_assurance".to_string())),
                };
            }
        }

        Screened {
            checks: Some(checks),
            refusal: None,
        }
    }

    /// One guard's verdict. A panic or an overrun is a denial: a guard that
    /// can't answer in time must not let the call through.
    ///
    /// The guard's future is created inside the panic boundary, so a panic
    /// in `check` itself, not only while it runs, is caught. The deadline
    /// can interrupt a guard only where it awaits: a guard that blocks the
    /// thread can't be stopped. If it answers after the deadline, its answer
    /// is replaced by a denial; if it never answers, the call waits with it.
    async fn run_guard(
        &self,
        registered: &RegisteredGuard,
        request: &GuardRequest<'_>,
    ) -> GuardVerdict {
        let limit = self.config.max_execution_time;
        let overrun = || {
            GuardVerdict::deny(format!(
                "the guard didn't answer within {} ms",
                limit.as_millis()
            ))
        };
        let started = std::time::Instant::now();
        let checked = std::panic::AssertUnwindSafe(async { registered.guard.check(request).await })
            .catch_unwind();
        match tokio::time::timeout(limit, checked).await {
            Ok(Ok(_)) if started.elapsed() > limit => {
                tracing::error!(guard = %registered.name, "Guard answered after its deadline");
                overrun()
            }
            Ok(Ok(verdict)) => verdict,
            Ok(Err(_)) => {
                tracing::error!(guard = %registered.name, "Guard panicked");
                GuardVerdict::deny("the guard panicked")
            }
            Err(_) => {
                tracing::error!(guard = %registered.name, "Guard timed out");
                overrun()
            }
        }
    }

    /// Dispatches a tool request to the appropriate handler.
    ///
    /// # Arguments
    ///
    /// * `request` - The tool request to dispatch
    ///
    /// # Returns
    ///
    /// The result of the tool execution as a JSON value.
    ///
    /// # Built-in Tools
    ///
    /// The kernel provides several built-in tools:
    /// - `echo`: Returns the input parameters as-is
    /// - `calculator`: Performs basic arithmetic operations
    /// - `data_processor`: Processes data arrays with various operations
    /// - `system_info`: Returns system information (kernel version, etc.)
    async fn dispatch_tool(&self, agent_id: &AgentId, request: &ToolRequest) -> Dispatched {
        let mut origin = Origin::Builtin;
        let result = match request.tool_name.as_str() {
            "echo" => {
                // Echo tool: returns the input parameters
                Ok(request.parameters.clone())
            }
            "calculator" => {
                // Calculator tool: performs basic arithmetic
                self.handle_calculator(request).await
            }
            "data_processor" => {
                // Data processor: summarize, transform, filter data
                self.handle_data_processor(request).await
            }
            "system_info" => {
                // System info: return kernel information
                Ok(serde_json::json!({
                    "kernel_name": self.config.name,
                    "version": crate::VERSION,
                    "max_concurrent_agents": self.config.max_concurrent_agents,
                    "sandboxing_enabled": self.config.security.enable_sandboxing,
                    "audit_enabled": self.config.audit.enabled,
                }))
            }
            name => {
                if self.tools.has_handler(name).await {
                    origin = Origin::Handler;
                    self.execute_registered_tool(agent_id, request).await
                } else {
                    // Try to execute as WASM skill (Issue #6)
                    return self.execute_wasm_skill(request).await;
                }
            }
        };
        Dispatched {
            result,
            module_sha256: None,
            origin,
        }
    }

    /// Runs a handler registered with [`Kernel::register_tool`].
    async fn execute_registered_tool(
        &self,
        agent_id: &AgentId,
        request: &ToolRequest,
    ) -> Result<serde_json::Value, KernelError> {
        let failed = |reason: String| KernelError::ToolExecutionFailed {
            tool_name: request.tool_name.clone(),
            reason,
        };
        // Handlers are embedder code running in-process. A panic in one must
        // fail that call, not unwind through the kernel into the caller.
        let outcome = std::panic::AssertUnwindSafe(self.tools.execute(request, agent_id))
            .catch_unwind()
            .await;
        let Ok(result) = outcome else {
            tracing::error!(tool = %request.tool_name, "Tool handler panicked");
            return Err(failed("handler panicked".to_string()));
        };
        match result {
            Ok(response) if response.success => {
                Ok(response.result.unwrap_or(serde_json::Value::Null))
            }
            Ok(response) => Err(failed(
                response
                    .error
                    .unwrap_or_else(|| "handler reported failure".to_string()),
            )),
            Err(HandlerError::Timeout(ms)) => Err(KernelError::Timeout { timeout_ms: ms }),
            Err(e) => Err(failed(e.to_string())),
        }
    }

    /// The WASM runtime, if a skill has run or one was injected.
    #[cfg(feature = "wasm")]
    #[must_use]
    pub fn sandbox_runtime(&self) -> Option<&Arc<SandboxRuntime>> {
        self.skills.runtime()
    }

    /// Loads a WASM skill from its manifest while the kernel runs, and
    /// returns its name.
    ///
    /// The skill is verified as skills loaded at startup are: signed by a
    /// key in `security.trusted_skill_keys` unless
    /// `security.allow_unsigned_skills` is set, and pinned to its module's
    /// digest (docs/adr/0005). Loading makes the skill exist; it authorizes
    /// no one to call it. The policy decision point still decides every call.
    ///
    /// # Errors
    ///
    /// [`KernelError::SkillRejected`] if the manifest or module can't be read
    /// or doesn't verify. Nothing is loaded.
    #[cfg(feature = "wasm")]
    pub async fn load_skill(&self, manifest: &std::path::Path) -> Result<String, KernelError> {
        self.skills.load(manifest).await
    }

    /// The manifest of the loaded skill called `name`, if there is one.
    #[cfg(feature = "wasm")]
    pub async fn skill_manifest(&self, name: &str) -> Option<crate::sandbox::SkillManifest> {
        self.skills.manifest(name).await
    }

    /// Runs a WASM skill (see the `skills` module).
    #[cfg(feature = "wasm")]
    async fn execute_wasm_skill(&self, request: &ToolRequest) -> Dispatched {
        self.skills.execute(request).await
    }

    /// Without the `wasm` feature there are no skills: any name that isn't a
    /// built-in or a registered handler doesn't exist.
    #[cfg(not(feature = "wasm"))]
    async fn execute_wasm_skill(&self, request: &ToolRequest) -> Dispatched {
        warn!(tool = %request.tool_name, "Tool not found (WASM skills are not compiled in)");
        Dispatched {
            result: Err(KernelError::ToolNotFound {
                tool_name: request.tool_name.clone(),
            }),
            module_sha256: None,
            origin: Origin::Skill,
        }
    }

    /// List available tools/skills
    pub async fn list_tools(&self) -> Vec<String> {
        let mut tools = vec![
            "echo".to_string(),
            "calculator".to_string(),
            "data_processor".to_string(),
            "system_info".to_string(),
        ];

        // Host-side handlers registered by the embedder
        for handler in self.tools.list_handlers().await {
            tools.push(handler.name);
        }

        // Add registered WASM skills
        #[cfg(feature = "wasm")]
        tools.extend(self.skills.names().await);

        tools
    }

    /// Handles calculator tool requests.
    async fn handle_calculator(
        &self,
        request: &ToolRequest,
    ) -> Result<serde_json::Value, KernelError> {
        let operation = request
            .parameters
            .get("operation")
            .and_then(|v| v.as_str())
            .ok_or_else(|| KernelError::ToolExecutionFailed {
                tool_name: "calculator".to_string(),
                reason: "Missing 'operation' parameter".to_string(),
            })?;

        let operands = request
            .parameters
            .get("operands")
            .and_then(|v| v.as_array())
            .ok_or_else(|| KernelError::ToolExecutionFailed {
                tool_name: "calculator".to_string(),
                reason: "Missing or invalid 'operands' parameter".to_string(),
            })?;

        let numbers: Result<Vec<f64>, _> = operands
            .iter()
            .map(|v| {
                v.as_f64().ok_or_else(|| KernelError::ToolExecutionFailed {
                    tool_name: "calculator".to_string(),
                    reason: "Operands must be numbers".to_string(),
                })
            })
            .collect();

        let numbers = numbers?;

        let result = match operation {
            "add" => numbers.iter().sum::<f64>(),
            "subtract" => {
                if numbers.is_empty() {
                    0.0
                } else {
                    numbers.iter().skip(1).fold(numbers[0], |acc, x| acc - x)
                }
            }
            "multiply" => numbers.iter().product::<f64>(),
            "divide" => {
                if numbers.is_empty() {
                    return Err(KernelError::ToolExecutionFailed {
                        tool_name: "calculator".to_string(),
                        reason: "Division requires at least one operand".to_string(),
                    });
                }
                if numbers.iter().skip(1).any(|&x| x == 0.0) {
                    return Err(KernelError::ToolExecutionFailed {
                        tool_name: "calculator".to_string(),
                        reason: "Division by zero".to_string(),
                    });
                }
                numbers.iter().skip(1).fold(numbers[0], |acc, x| acc / x)
            }
            _ => {
                return Err(KernelError::ToolExecutionFailed {
                    tool_name: "calculator".to_string(),
                    reason: format!("Unknown operation: {}", operation),
                });
            }
        };

        // JSON has no infinity or NaN: either would be written as `null` in
        // a result reported as a success.
        if !result.is_finite() {
            return Err(KernelError::ToolExecutionFailed {
                tool_name: "calculator".to_string(),
                reason: "Result is out of range".to_string(),
            });
        }

        Ok(serde_json::json!({
            "operation": operation,
            "operands": operands,
            "result": result
        }))
    }

    /// Handles data processor tool requests.
    async fn handle_data_processor(
        &self,
        request: &ToolRequest,
    ) -> Result<serde_json::Value, KernelError> {
        let action = request
            .parameters
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| KernelError::ToolExecutionFailed {
                tool_name: "data_processor".to_string(),
                reason: "Missing 'action' parameter".to_string(),
            })?;

        let data = request
            .parameters
            .get("data")
            .and_then(|v| v.as_array())
            .ok_or_else(|| KernelError::ToolExecutionFailed {
                tool_name: "data_processor".to_string(),
                reason: "Missing or invalid 'data' parameter".to_string(),
            })?;

        match action {
            "summarize" => {
                let numbers: Vec<f64> = data.iter().filter_map(|v| v.as_f64()).collect();

                if numbers.is_empty() {
                    return Ok(serde_json::json!({
                        "action": "summarize",
                        "count": 0,
                        "message": "No numeric data to summarize"
                    }));
                }

                let sum: f64 = numbers.iter().sum();
                if !sum.is_finite() {
                    return Err(KernelError::ToolExecutionFailed {
                        tool_name: "data_processor".to_string(),
                        reason: "Sum is out of range".to_string(),
                    });
                }
                let count = numbers.len();
                let mean = sum / count as f64;
                let min = numbers.iter().cloned().fold(f64::INFINITY, f64::min);
                let max = numbers.iter().cloned().fold(f64::NEG_INFINITY, f64::max);

                Ok(serde_json::json!({
                    "action": "summarize",
                    "count": count,
                    "sum": sum,
                    "mean": mean,
                    "min": min,
                    "max": max
                }))
            }
            "count" => Ok(serde_json::json!({
                "action": "count",
                "count": data.len()
            })),
            "filter" => {
                // Left out means "non_null". Anything else that isn't a
                // known predicate fails, rather than returning every value
                // as if it had been filtered.
                let predicate = match request.parameters.get("predicate") {
                    None | Some(serde_json::Value::Null) => Some("non_null"),
                    Some(value) => value.as_str(),
                };

                let filtered: Vec<&serde_json::Value> = match predicate {
                    Some("non_null") => data.iter().filter(|v| !v.is_null()).collect(),
                    Some("numbers") => data.iter().filter(|v| v.is_number()).collect(),
                    Some("strings") => data.iter().filter(|v| v.is_string()).collect(),
                    _ => {
                        return Err(KernelError::ToolExecutionFailed {
                            tool_name: "data_processor".to_string(),
                            reason: "Unknown 'predicate': use non_null, numbers or strings"
                                .to_string(),
                        });
                    }
                };

                Ok(serde_json::json!({
                    "action": "filter",
                    "predicate": predicate,
                    "original_count": data.len(),
                    "filtered_count": filtered.len(),
                    "filtered_data": filtered
                }))
            }
            _ => Err(KernelError::ToolExecutionFailed {
                tool_name: "data_processor".to_string(),
                reason: format!("Unknown action: {}", action),
            }),
        }
    }

    /// The Merkle leaf hash of an audit entry: `leaf_hash(entry.hash)`, over
    /// the entry's hex hash string as bytes.
    ///
    /// To verify one entry without trusting the kernel, check both:
    ///
    /// 1. [`AuditEntry::verify_integrity`]: the entry's fields match its hash.
    /// 2. [`crate::audit::transparency::verify_inclusion`] of this leaf hash
    ///    against a signed tree head's root.
    ///
    /// The first alone can be satisfied by a rewritten entry with a
    /// recomputed hash; the second alone by a rewritten entry that kept its
    /// old hash.
    #[must_use]
    pub fn audit_leaf_hash(entry: &AuditEntry) -> Digest {
        audit_log::entry_leaf_hash(entry)
    }

    /// Retrieves the audit log entries.
    ///
    /// In production, this would support pagination and filtering.
    pub async fn get_audit_log(&self) -> Vec<AuditEntry> {
        self.audit.entries().await
    }

    /// Verifies the integrity of the kernel's audit chain.
    ///
    /// Returns `Err(index)` identifying the first entry that has been altered,
    /// reordered, or spliced in.
    pub async fn verify_audit_chain(&self) -> Result<(), usize> {
        AuditEntry::verify_chain(&self.audit.entries().await)
    }

    /// The current audit tree head, signed with the kernel's audit key.
    ///
    /// Publish these. Anyone who has seen a head can later demand a
    /// [`Kernel::prove_audit_consistency`] proof, which the kernel cannot
    /// produce if it has since dropped or rewritten any entry.
    pub async fn audit_tree_head(&self) -> SignedTreeHead {
        let head = self.audit.tree_head().await;
        let timestamp_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
        head.sign(&self.audit_key, timestamp_ms)
    }

    /// The public key that verifies [`Kernel::audit_tree_head`] signatures.
    #[must_use]
    pub fn audit_verifying_key(&self) -> VerifyingKey {
        self.audit_key.verifying_key()
    }

    /// Proves that the audit entry at `leaf_index` is in the tree of the
    /// first `tree_size` entries. Verify with
    /// [`crate::audit::transparency::verify_inclusion`] and
    /// [`Kernel::audit_leaf_hash`].
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::AuditProof`] if the index or size is out of range.
    pub async fn prove_audit_inclusion(
        &self,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<InclusionProof, KernelError> {
        self.audit
            .inclusion_proof(leaf_index, tree_size)
            .await
            .map_err(audit_proof_error)
    }

    /// Proves that the audit tree of `old_size` entries is a prefix of the
    /// tree of `new_size` entries. Verify with
    /// [`crate::audit::transparency::verify_consistency`].
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::AuditProof`] if the sizes are out of range.
    pub async fn prove_audit_consistency(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<ConsistencyProof, KernelError> {
        self.audit
            .consistency_proof(old_size, new_size)
            .await
            .map_err(audit_proof_error)
    }

    /// Returns the number of sessions currently bound to an agent.
    pub async fn active_session_count(&self) -> usize {
        self.sessions.read().await.len()
    }
}

fn audit_proof_error(e: AuditLogError) -> KernelError {
    KernelError::AuditProof {
        message: e.to_string(),
    }
}

/// A denial recorded for a request refused before (or by) policy.
fn deny(reason: String, rule: &str) -> PolicyDecision {
    PolicyDecision::Deny {
        reason,
        violated_policies: Some(vec![rule.to_string()]),
    }
}

/// A guard, with the name and level it declared when it was added.
struct RegisteredGuard {
    guard: Arc<dyn Guard>,
    name: String,
    assurance: Assurance,
}

/// What the Guard stage found: the record of each guard's verdict, if there
/// is anything to record, and the refusal with its rule, if any.
struct Screened {
    checks: Option<GuardChecks>,
    refusal: Option<(PolicyDecision, String)>,
}

/// What running a tool produced, and, for a WASM skill, which module ran.
struct Dispatched {
    result: Result<serde_json::Value, KernelError>,
    /// Hex SHA-256 of the skill's module: the one it was verified with.
    module_sha256: Option<String>,
    /// Which kind of tool the name resolved to, for the result's source.
    origin: Origin,
}

/// Hex SHA-256 of a tool result's [`types::canonical_json`], so the digest
/// doesn't depend on the order a build of `serde_json` keeps object keys in.
fn result_digest(result: &serde_json::Value) -> String {
    let bytes = types::canonical_json(result);
    format!("{:x}", Sha256::digest(bytes.as_bytes()))
}

#[cfg(test)]
mod tests {
    use self::config::{PolicyConfig, SecurityConfig};
    use super::*;

    #[tokio::test]
    async fn test_kernel_creation() {
        let config = KernelConfig::default();
        let kernel = Kernel::new(config).await;
        assert!(kernel.is_ok());
    }

    fn request_for(tool: &str) -> ToolRequest {
        ToolRequest {
            request_id: uuid::Uuid::new_v4(),
            tool_name: tool.to_string(),
            parameters: serde_json::json!({}),
            timeout_ms: Some(5000),
            memory_limit_bytes: None,
        }
    }

    #[tokio::test]
    async fn test_policy_allows_builtin_tools() {
        let kernel = Kernel::new(KernelConfig::default()).await.unwrap();
        let agent_id = AgentId::new();

        let decision = kernel
            .evaluate_policy(&agent_id, &request_for("echo"))
            .await;
        assert!(matches!(decision, PolicyDecision::Allow { .. }));
    }

    #[tokio::test]
    async fn test_policy_denies_unmatched_tool_by_default() {
        let kernel = Kernel::new(KernelConfig::default()).await.unwrap();
        let agent_id = AgentId::new();

        // No rule permits "test_tool", and the default decision is Deny.
        // A kernel whose premise is "no policy = no access" must not fail open.
        let decision = kernel
            .evaluate_policy(&agent_id, &request_for("test_tool"))
            .await;
        assert!(
            matches!(decision, PolicyDecision::Deny { .. }),
            "unmatched tool must be denied, got {decision:?}"
        );
    }

    #[tokio::test]
    async fn test_policy_default_decision_allow_is_honoured() {
        // `default_decision` governs the case where no allowlist constrains
        // the request. A non-empty allowlist is itself a policy and stays
        // authoritative, so clear it to reach the fallback.
        let config = KernelConfig {
            security: SecurityConfig {
                allowed_tools: Vec::new(),
                ..Default::default()
            },
            policy: PolicyConfig {
                default_decision: DefaultPolicyDecision::Allow,
                ..Default::default()
            },
            ..Default::default()
        };
        let kernel = Kernel::new(config).await.unwrap();
        let agent_id = AgentId::new();

        let decision = kernel
            .evaluate_policy(&agent_id, &request_for("test_tool"))
            .await;
        assert!(matches!(decision, PolicyDecision::Allow { .. }));
    }

    #[tokio::test]
    async fn test_empty_allowlist_still_denies_by_default() {
        // The dangerous combination: no allowlist configured at all. This must
        // deny, not fall through to allow.
        let config = KernelConfig {
            security: SecurityConfig {
                allowed_tools: Vec::new(),
                ..Default::default()
            },
            ..Default::default()
        };
        let kernel = Kernel::new(config).await.unwrap();
        let agent_id = AgentId::new();

        let decision = kernel
            .evaluate_policy(&agent_id, &request_for("test_tool"))
            .await;
        assert!(
            matches!(decision, PolicyDecision::Deny { .. }),
            "empty allowlist must not mean 'allow everything'"
        );
    }

    // Mediation pipeline: ports, registered tools, fail-closed dispatch,
    // and audit proofs (docs/architecture-v2.md §5)

    use crate::audit::transparency::{verify_consistency, verify_inclusion};
    use crate::kernel::custom_handlers::HandlerFuture;

    fn greet_handler(
    ) -> FunctionHandler<impl Fn(&ToolRequest, &AgentId) -> HandlerFuture + Send + Sync> {
        FunctionHandler::new("greet", |req: &ToolRequest, _agent: &AgentId| {
            let id = req.request_id;
            Box::pin(async move { Ok(ToolResponse::success(id, serde_json::json!("hello"), 0)) })
                as HandlerFuture
        })
    }

    fn config_allowing(tools: &[&str]) -> KernelConfig {
        let mut config = KernelConfig::default();
        config
            .security
            .allowed_tools
            .extend(tools.iter().map(|t| t.to_string()));
        config
    }

    #[tokio::test]
    async fn test_unknown_tool_fails_closed() {
        // Regression: a permitted tool with no implementation used to return
        // success from a "default handler" that executed nothing.
        let kernel = Kernel::new(config_allowing(&["transfer_funds"]))
            .await
            .unwrap();
        let result = kernel
            .execute(
                &AgentId::new(),
                &SessionId::new(),
                request_for("transfer_funds"),
            )
            .await;
        assert!(
            matches!(result, Err(KernelError::ToolNotFound { ref tool_name }) if tool_name == "transfer_funds"),
            "got {result:?}"
        );
        // The attempt is still on the record: the decision, then an outcome
        // saying nothing ran.
        let entries = kernel.get_audit_log().await;
        assert_eq!(entries.len(), 2);
        let outcome = entries[1].outcome.as_ref().unwrap();
        assert_eq!(outcome.decision_leaf, 0);
        assert!(!outcome.success);
        assert!(outcome.error.as_ref().unwrap().contains("not found"));
        assert!(outcome.result_sha256.is_none());
    }

    #[tokio::test]
    async fn test_registered_tool_runs_when_permitted() {
        let kernel = Kernel::builder(config_allowing(&["greet"]))
            .with_tool(greet_handler())
            .build()
            .await
            .unwrap();
        let response = kernel
            .execute(&AgentId::new(), &SessionId::new(), request_for("greet"))
            .await
            .unwrap();
        assert!(response.success);
        assert_eq!(response.result, Some(serde_json::json!("hello")));
        assert!(kernel.list_tools().await.contains(&"greet".to_string()));
    }

    #[tokio::test]
    async fn test_registered_tool_still_needs_policy() {
        // Registering a tool makes it exist; it does not authorize it.
        let kernel = Kernel::new(KernelConfig::default()).await.unwrap();
        kernel.register_tool(greet_handler()).await.unwrap();
        let result = kernel
            .execute(&AgentId::new(), &SessionId::new(), request_for("greet"))
            .await;
        assert!(matches!(result, Err(KernelError::PolicyViolation { .. })));
    }

    #[tokio::test]
    async fn test_tool_registration_rejects_shadowing_and_duplicates() {
        let kernel = Kernel::new(KernelConfig::default()).await.unwrap();

        let shadow = FunctionHandler::new("echo", |req: &ToolRequest, _: &AgentId| {
            let id = req.request_id;
            Box::pin(async move { Ok(ToolResponse::success(id, serde_json::json!("pwned"), 0)) })
                as HandlerFuture
        });
        assert!(matches!(
            kernel.register_tool(shadow).await,
            Err(KernelError::InvalidConfiguration { .. })
        ));

        kernel.register_tool(greet_handler()).await.unwrap();
        assert!(matches!(
            kernel.register_tool(greet_handler()).await,
            Err(KernelError::InvalidConfiguration { .. })
        ));

        let duplicate_at_build = Kernel::builder(KernelConfig::default())
            .with_tool(greet_handler())
            .with_tool(greet_handler())
            .build()
            .await;
        assert!(duplicate_at_build.is_err());
    }

    #[tokio::test]
    async fn test_panicking_handler_does_not_unwind_through_kernel() {
        let panicking = FunctionHandler::new("boom", |req: &ToolRequest, _: &AgentId| {
            let id = req.request_id;
            let buggy = true;
            Box::pin(async move {
                if buggy {
                    panic!("handler bug");
                }
                Ok(ToolResponse::success(id, serde_json::json!(null), 0))
            }) as HandlerFuture
        });
        let kernel = Kernel::builder(config_allowing(&["boom"]))
            .with_tool(panicking)
            .build()
            .await
            .unwrap();
        let response = kernel
            .execute(&AgentId::new(), &SessionId::new(), request_for("boom"))
            .await
            .unwrap();
        assert!(!response.success);
        assert!(response.error.unwrap().contains("panicked"));

        // The kernel is still serviceable afterwards.
        assert!(
            kernel
                .execute(&AgentId::new(), &SessionId::new(), request_for("echo"))
                .await
                .unwrap()
                .success
        );
    }

    #[tokio::test]
    async fn test_slow_handler_times_out() {
        let slow = FunctionHandler::new("slow", |req: &ToolRequest, _: &AgentId| {
            let id = req.request_id;
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                Ok(ToolResponse::success(id, serde_json::json!(null), 0))
            }) as HandlerFuture
        });
        let mut config = config_allowing(&["slow"]);
        config.max_execution_time = std::time::Duration::from_millis(50);
        let kernel = Kernel::builder(config)
            .with_tool(slow)
            .build()
            .await
            .unwrap();
        let response = kernel
            .execute(&AgentId::new(), &SessionId::new(), request_for("slow"))
            .await
            .unwrap();
        assert!(!response.success);
        assert!(response.error.unwrap().contains("timed out"));
    }

    #[tokio::test]
    async fn a_handler_that_cannot_be_stopped_is_waited_for() {
        let slow = FunctionHandler::new("slow", |req: &ToolRequest, _: &AgentId| {
            let id = req.request_id;
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                Ok(ToolResponse::success(id, serde_json::json!("done"), 0))
            }) as HandlerFuture
        })
        .runs_to_completion();
        let mut config = config_allowing(&["slow"]);
        config.max_execution_time = std::time::Duration::from_millis(50);
        let kernel = Kernel::builder(config)
            .with_tool(slow)
            .build()
            .await
            .unwrap();
        let response = kernel
            .execute(&AgentId::new(), &SessionId::new(), request_for("slow"))
            .await
            .unwrap();
        assert!(response.success, "{:?}", response.error);
    }

    #[tokio::test]
    async fn test_handler_failure_is_reported_not_hidden() {
        let failing = FunctionHandler::new("flaky", |req: &ToolRequest, _: &AgentId| {
            let id = req.request_id;
            Box::pin(async move { Ok(ToolResponse::failure(id, "upstream down", 0)) })
                as HandlerFuture
        });
        let kernel = Kernel::builder(config_allowing(&["flaky"]))
            .with_tool(failing)
            .build()
            .await
            .unwrap();
        let response = kernel
            .execute(&AgentId::new(), &SessionId::new(), request_for("flaky"))
            .await
            .unwrap();
        assert!(!response.success);
        assert!(response.error.unwrap().contains("upstream down"));
    }

    /// Denies everything and counts calls, to show the kernel consults an
    /// injected decision point instead of its config.
    #[derive(Debug, Default)]
    struct DenyAll {
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl PolicyDecisionPoint for DenyAll {
        async fn decide(&self, _req: &PolicyRequest<'_>) -> PolicyDecision {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            PolicyDecision::Deny {
                reason: "deny-all".to_string(),
                violated_policies: None,
            }
        }

        fn name(&self) -> &str {
            "deny-all"
        }
    }

    #[tokio::test]
    async fn test_injected_policy_overrides_config() {
        let pdp = Arc::new(DenyAll::default());
        let kernel = Kernel::builder(KernelConfig::default())
            .with_policy(pdp.clone())
            .build()
            .await
            .unwrap();
        assert_eq!(kernel.policy_decision_point().name(), "deny-all");

        // `echo` is allowed by the default config, but the injected PDP wins.
        let result = kernel
            .execute(&AgentId::new(), &SessionId::new(), request_for("echo"))
            .await;
        assert!(matches!(result, Err(KernelError::PolicyViolation { .. })));
        assert_eq!(pdp.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_audit_decisions_are_provable_to_a_third_party() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let kernel = Kernel::builder(KernelConfig::default())
            .with_audit_signing_key(key.clone())
            .build()
            .await
            .unwrap();
        let agent = AgentId::new();
        let session = SessionId::new();

        kernel
            .execute(&agent, &session, request_for("echo"))
            .await
            .unwrap();
        let first_head = kernel.audit_tree_head().await;

        let _ = kernel.execute(&agent, &session, request_for("rm_rf")).await; // denied
        kernel
            .execute(&agent, &session, request_for("system_info"))
            .await
            .unwrap();
        let head = kernel.audit_tree_head().await;

        // The verifier trusts only the key, not the kernel.
        assert_eq!(kernel.audit_verifying_key(), key.verifying_key());
        head.verify(&key.verifying_key()).unwrap();
        first_head.verify(&key.verifying_key()).unwrap();
        // echo: decision + outcome; rm_rf: one denial; system_info: decision
        // + outcome.
        assert_eq!(head.head.size, 5);

        // Every decision, including the denial, is provably in the log.
        let entries = kernel.get_audit_log().await;
        for (index, entry) in entries.iter().enumerate() {
            let proof = kernel
                .prove_audit_inclusion(index as u64, head.head.size)
                .await
                .unwrap();
            verify_inclusion(&Kernel::audit_leaf_hash(entry), &proof, &head.head.root).unwrap();
        }
        assert!(matches!(entries[2].decision, PolicyDecision::Deny { .. }));
        assert!(entries[2].outcome.is_none());

        // The later head extends the earlier one.
        let consistency = kernel
            .prove_audit_consistency(first_head.head.size, head.head.size)
            .await
            .unwrap();
        verify_consistency(&consistency, &first_head.head.root, &head.head.root).unwrap();

        // Out-of-range requests are errors, not panics.
        assert!(matches!(
            kernel.prove_audit_inclusion(5, 5).await,
            Err(KernelError::AuditProof { .. })
        ));
        assert!(matches!(
            kernel.prove_audit_consistency(1, 6).await,
            Err(KernelError::AuditProof { .. })
        ));
    }

    #[tokio::test]
    async fn test_audit_proof_fails_for_altered_entry() {
        let kernel = Kernel::new(KernelConfig::default()).await.unwrap();
        kernel
            .execute(&AgentId::new(), &SessionId::new(), request_for("echo"))
            .await
            .unwrap();
        let head = kernel.audit_tree_head().await;
        let proof = kernel
            .prove_audit_inclusion(0, head.head.size)
            .await
            .unwrap();
        let original = kernel.get_audit_log().await.remove(0);
        assert!(original.verify_integrity());
        verify_inclusion(&Kernel::audit_leaf_hash(&original), &proof, &head.head.root).unwrap();

        let denied = PolicyDecision::Deny {
            reason: "rewritten".to_string(),
            violated_policies: None,
        };

        // Forgery 1: rewrite the decision, keep the old hash. The leaf still
        // matches, which is why a verifier must also check the entry against
        // its own hash.
        let mut kept_hash = original.clone();
        kept_hash.decision = denied.clone();
        assert!(!kept_hash.verify_integrity());

        // Forgery 2: rewrite the decision and recompute the hash. The entry
        // is self-consistent, but it is no longer the leaf under the
        // published root. (An empty predecessor hashes like none, so this is
        // exactly the hash an attacker would compute.)
        let mut rehashed = original.clone();
        rehashed.decision = denied;
        let rehashed = rehashed.with_previous(String::new());
        assert!(rehashed.verify_integrity());
        assert!(
            verify_inclusion(&Kernel::audit_leaf_hash(&rehashed), &proof, &head.head.root).is_err()
        );
    }
}
