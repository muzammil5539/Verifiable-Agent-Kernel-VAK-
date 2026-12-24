//! # Core Type Definitions
//!
//! This module contains the fundamental types used throughout the VAK kernel.
//! All types are designed with safety, serialization, and auditability in mind.
//!
//! ## Type Categories
//!
//! - **Identifiers**: `AgentId`, `SessionId`, `AuditId` - Unique identifiers for entities
//! - **Policy Types**: `PolicyDecision` - Represents the outcome of policy evaluation
//! - **Request/Response**: `ToolRequest`, `ToolResponse` - Communication primitives
//! - **Audit Types**: `AuditEntry` - Immutable audit log entries
//! - **Errors**: `KernelError` - Comprehensive error handling

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use super::guard::GuardChecks;
use super::ifc::Label;
use crate::audit::transparency::SignedTreeHead;

// Identifier Types

/// A unique identifier for an agent in the system.
///
/// `AgentId` uses UUIDv7 for time-ordered unique identifiers, which provides:
/// - Global uniqueness
/// - Temporal ordering (newer IDs sort after older ones)
/// - High performance generation
///
/// # Example
///
/// ```rust
/// use vak::kernel::types::AgentId;
///
/// let agent_id = AgentId::new();
/// println!("Agent ID: {}", agent_id);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AgentId(Uuid);

impl AgentId {
    /// Creates a new unique agent identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Creates an `AgentId` from an existing UUID.
    #[must_use]
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Returns the underlying UUID.
    #[must_use]
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }

    /// Parses an `AgentId` from a string representation.
    ///
    /// # Errors
    ///
    /// Returns an error if the string is not a valid UUID.
    pub fn parse(s: &str) -> Result<Self, uuid::Error> {
        Ok(Self(Uuid::parse_str(s)?))
    }
}

impl Default for AgentId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "agent-{}", self.0)
    }
}

/// A unique identifier for a session.
///
/// Sessions track a continuous interaction between an agent and the kernel.
/// Each session maintains its own state and audit trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(Uuid);

impl SessionId {
    /// Creates a new unique session identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Creates a `SessionId` from an existing UUID.
    #[must_use]
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Returns the underlying UUID.
    #[must_use]
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }

    /// Parses a `SessionId` from a string representation.
    ///
    /// # Errors
    ///
    /// Returns an error if the string is not a valid UUID.
    pub fn parse(s: &str) -> Result<Self, uuid::Error> {
        Ok(Self(Uuid::parse_str(s)?))
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session-{}", self.0)
    }
}

/// A unique identifier for an audit log entry.
///
/// `AuditId` provides a cryptographically secure, time-ordered identifier
/// for each audit entry, ensuring traceability and integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditId(Uuid);

impl AuditId {
    /// Creates a new unique audit identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Creates an `AuditId` from an existing UUID.
    #[must_use]
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Returns the underlying UUID.
    #[must_use]
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for AuditId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for AuditId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "audit-{}", self.0)
    }
}

// Policy Types

/// The result of a policy evaluation.
///
/// This enum represents the three possible outcomes when the policy engine
/// evaluates a request:
///
/// - `Allow`: The action is permitted, possibly with constraints
/// - `Deny`: The action is explicitly forbidden
/// - `Inadmissible`: The action cannot be evaluated (e.g., missing context)
///
/// # Example
///
/// ```rust
/// use vak::kernel::types::PolicyDecision;
///
/// let decision = PolicyDecision::Allow {
///     reason: "Agent has required permissions".to_string(),
///     constraints: Some(vec!["max_tokens:1000".to_string()]),
///     memory_limit_bytes: Some(16 * 1024 * 1024),
/// };
/// assert_eq!(decision, PolicyDecision::allow("Agent has required permissions")
///     .with_constraints(vec!["max_tokens:1000".to_string()])
///     .with_memory_limit(16 * 1024 * 1024));
///
/// match decision {
///     PolicyDecision::Allow { reason, .. } => println!("Allowed: {}", reason),
///     PolicyDecision::Deny { reason, .. } => println!("Denied: {}", reason),
///     PolicyDecision::Inadmissible { reason } => println!("Inadmissible: {}", reason),
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    /// The action is allowed.
    Allow {
        /// Human-readable explanation for why the action was allowed.
        reason: String,
        /// Optional constraints that must be applied during execution.
        #[serde(skip_serializing_if = "Option::is_none")]
        constraints: Option<Vec<String>>,
        /// A memory limit the policy sets for this call, in bytes. The
        /// kernel runs the call under the smallest of this, the call's own
        /// [`ToolRequest::memory_limit_bytes`], the skill's manifest and the
        /// sandbox's limit. A tool that runs in the kernel's own process
        /// can't hold a limit, so a call to one is refused instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memory_limit_bytes: Option<u64>,
    },

    /// The action is explicitly denied.
    Deny {
        /// Human-readable explanation for why the action was denied.
        reason: String,
        /// The specific policy rule(s) that caused the denial.
        #[serde(skip_serializing_if = "Option::is_none")]
        violated_policies: Option<Vec<String>>,
    },

    /// The action cannot be evaluated due to missing information or invalid state.
    Inadmissible {
        /// Human-readable explanation for why the action is inadmissible.
        reason: String,
    },
}

impl PolicyDecision {
    /// An allow with no constraints and no memory limit.
    #[must_use]
    pub fn allow(reason: impl Into<String>) -> Self {
        PolicyDecision::Allow {
            reason: reason.into(),
            constraints: None,
            memory_limit_bytes: None,
        }
    }

    /// The same decision with `constraints`, if it is an allow.
    #[must_use]
    pub fn with_constraints(mut self, list: Vec<String>) -> Self {
        if let PolicyDecision::Allow { constraints, .. } = &mut self {
            *constraints = Some(list);
        }
        self
    }

    /// The same decision with a memory limit of `bytes`, if it is an
    /// allow. A limit it already has is kept if it is smaller.
    #[must_use]
    pub fn with_memory_limit(mut self, bytes: u64) -> Self {
        if let PolicyDecision::Allow {
            memory_limit_bytes, ..
        } = &mut self
        {
            *memory_limit_bytes = Some(memory_limit_bytes.map_or(bytes, |limit| limit.min(bytes)));
        }
        self
    }

    /// The memory limit an allow sets, in bytes, if it sets one.
    #[must_use]
    pub fn memory_limit_bytes(&self) -> Option<u64> {
        match self {
            PolicyDecision::Allow {
                memory_limit_bytes, ..
            } => *memory_limit_bytes,
            _ => None,
        }
    }

    /// Returns `true` if the decision allows the action.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, PolicyDecision::Allow { .. })
    }

    /// Returns `true` if the decision denies the action.
    #[must_use]
    pub fn is_denied(&self) -> bool {
        matches!(self, PolicyDecision::Deny { .. })
    }

    /// Returns `true` if the decision is inadmissible.
    #[must_use]
    pub fn is_inadmissible(&self) -> bool {
        matches!(self, PolicyDecision::Inadmissible { .. })
    }

    /// Returns the reason for this decision.
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            PolicyDecision::Allow { reason, .. }
            | PolicyDecision::Deny { reason, .. }
            | PolicyDecision::Inadmissible { reason } => reason,
        }
    }
}

// Request/Response Types

/// A request from an agent to execute a tool.
///
/// `ToolRequest` encapsulates all the information needed to execute a tool
/// on behalf of an agent. Each request has a unique identifier for tracking
/// and auditing purposes.
///
/// # Example
///
/// ```rust
/// use vak::kernel::types::ToolRequest;
/// use serde_json::json;
///
/// let request = ToolRequest {
///     request_id: uuid::Uuid::new_v4(),
///     tool_name: "file_read".to_string(),
///     parameters: json!({
///         "path": "/data/config.json",
///         "encoding": "utf-8"
///     }),
///     timeout_ms: Some(5000),
///     memory_limit_bytes: None,
/// };
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRequest {
    /// Unique identifier for this request.
    pub request_id: Uuid,

    /// The name of the tool to execute.
    pub tool_name: String,

    /// Parameters to pass to the tool.
    pub parameters: serde_json::Value,

    /// A time limit for this call, in milliseconds, tighter than the
    /// kernel's `max_execution_time`.
    ///
    /// WASM skills and registered tool handlers stop at whichever limit
    /// comes first; this can never extend the kernel's. Built-in tools run
    /// to completion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,

    /// A memory limit for this call, in bytes, tighter than the kernel's
    /// `resources.max_memory_mb`.
    ///
    /// WASM skills run under the smallest of this, the kernel's limit and
    /// the limit the skill's manifest declares; this can never raise the
    /// kernel's. Built-in tools and registered handlers run in the kernel's
    /// own process, where no per-call limit can hold, so a call to one with
    /// this set is refused and nothing runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
}

impl ToolRequest {
    /// Creates a new tool request with the given parameters.
    #[must_use]
    pub fn new(tool_name: impl Into<String>, parameters: serde_json::Value) -> Self {
        Self {
            request_id: Uuid::new_v4(),
            tool_name: tool_name.into(),
            parameters,
            timeout_ms: None,
            memory_limit_bytes: None,
        }
    }

    /// Sets a time limit for this call ([`ToolRequest::timeout_ms`]).
    #[must_use]
    pub fn with_timeout(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    /// Sets a memory limit for this call
    /// ([`ToolRequest::memory_limit_bytes`]).
    #[must_use]
    pub fn with_memory_limit(mut self, bytes: u64) -> Self {
        self.memory_limit_bytes = Some(bytes);
        self
    }

    /// The memory limit for this call under a limit of `limit` bytes: the
    /// smaller of the two.
    #[must_use]
    pub fn memory_limit(&self, limit: usize) -> usize {
        self.memory_limit_bytes.map_or(limit, |bytes| {
            limit.min(usize::try_from(bytes).unwrap_or(usize::MAX))
        })
    }

    /// The time limit for this call under a kernel limit of `limit`: the
    /// sooner of the two.
    #[must_use]
    pub fn time_limit(&self, limit: std::time::Duration) -> std::time::Duration {
        self.timeout_ms
            .map_or(limit, |ms| limit.min(std::time::Duration::from_millis(ms)))
    }

    /// Computes a SHA-256 hash of the request for integrity verification.
    #[must_use]
    pub fn compute_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.request_id.as_bytes());
        hasher.update(self.tool_name.as_bytes());
        hasher.update(self.parameters.to_string().as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

/// JSON with object keys sorted and no whitespace, whatever order the value
/// holds them in.
#[must_use]
pub fn canonical_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String(key.clone()).to_string());
                out.push(':');
                if let Some(inner) = map.get(key) {
                    write_canonical(inner, out);
                }
            }
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Which call an audit entry is about, without holding its arguments.
///
/// Someone who has the request can show it is the one that was decided on:
/// the request id matches, and so does the digest of its arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditedCall {
    /// [`ToolRequest::request_id`].
    pub request_id: Uuid,
    /// Hex SHA-256 of the arguments' [`canonical_json`], as the agent sent
    /// them: a value handle (`docs/adr/0028`) is digested as the handle, not
    /// as the value it stands for.
    pub arguments_sha256: String,
}

impl AuditedCall {
    /// The record of `request`, taken before the kernel changes it.
    #[must_use]
    pub fn of(request: &ToolRequest) -> Self {
        Self {
            request_id: request.request_id,
            arguments_sha256: format!(
                "{:x}",
                Sha256::digest(canonical_json(&request.parameters).as_bytes())
            ),
        }
    }
}

/// The response from a tool execution.
///
/// `ToolResponse` contains the result of executing a tool request,
/// including success/failure status, any returned data, and timing information.
///
/// A response from [`crate::kernel::Kernel::execute`] also carries an
/// [`AuditReceipt`]: the audit leaves recording the decision and the outcome,
/// and a signed tree head they can be proven against.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResponse {
    /// The ID of the original request.
    pub request_id: Uuid,

    /// Whether the tool execution was successful.
    pub success: bool,

    /// The result data if successful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,

    /// Error information if the execution failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,

    /// Time taken to execute the tool in milliseconds.
    pub execution_time_ms: u64,

    /// Where this call is recorded in the kernel's audit log.
    ///
    /// Set by `Kernel::execute`. `None` on a response built elsewhere (a tool
    /// handler's own response), or if the outcome leaf could not be appended
    /// after the tool had already run; in that case the decision is still on
    /// record but the outcome is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<AuditReceipt>,
}

impl ToolResponse {
    /// Creates a successful response with the given result.
    #[must_use]
    pub fn success(request_id: Uuid, result: serde_json::Value, execution_time_ms: u64) -> Self {
        Self {
            request_id,
            success: true,
            result: Some(result),
            error: None,
            execution_time_ms,
            receipt: None,
        }
    }

    /// Creates a failure response with the given error message.
    #[must_use]
    pub fn failure(request_id: Uuid, error: impl Into<String>, execution_time_ms: u64) -> Self {
        Self {
            request_id,
            success: false,
            result: None,
            error: Some(error.into()),
            execution_time_ms,
            receipt: None,
        }
    }
}

/// Proof material for one executed call: which audit leaves record it, and a
/// signed tree head taken right after the outcome leaf was appended.
///
/// To check it without trusting the kernel, verify the tree head against the
/// kernel's public key, then verify inclusion of both leaves with
/// `Kernel::prove_audit_inclusion` (see `docs/architecture-v2.md` §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReceipt {
    /// Leaf index of the decision entry, appended before the tool ran.
    pub decision_leaf: u64,
    /// Leaf index of the outcome entry, appended after the tool ran.
    pub outcome_leaf: u64,
    /// Signed tree head covering both leaves.
    pub tree_head: SignedTreeHead,
}

// Audit Types

/// What happened when an allowed tool call ran.
///
/// Recorded in an outcome entry, appended after execution and linked to the
/// decision entry by its leaf index. The result itself is not stored, only
/// its SHA-256, so the log proves what was returned without holding the data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditOutcome {
    /// Leaf index of the decision entry this outcome belongs to.
    pub decision_leaf: u64,
    /// Whether the tool ran and reported success.
    pub success: bool,
    /// The failure, if it did not succeed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Hex SHA-256 of the result's JSON serialization, if there was a result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_sha256: Option<String>,
    /// Time the tool took, in milliseconds.
    pub execution_time_ms: u64,
    /// For a WASM skill, hex SHA-256 of the module that ran: the one its
    /// signature was verified against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_sha256: Option<String>,
}

/// An immutable audit log entry.
///
/// `AuditEntry` records all significant actions in the kernel, providing
/// a complete, tamper-evident trail of agent activity.
///
/// Each entry includes:
/// - A unique audit ID
/// - The agent and session involved
/// - The action taken and its result
/// - A cryptographic hash for integrity verification
/// - A reference to the previous entry (for chain integrity)
///
/// A *decision* entry records what the kernel decided, before acting, what
/// each guard said (`guards`), and the label of the call's arguments
/// (`label`). An *outcome* entry (`outcome` is set)
/// records what happened after an allowed call ran, and names its decision
/// entry's leaf.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unique identifier for this audit entry.
    pub audit_id: AuditId,

    /// Timestamp when the entry was created.
    pub timestamp: DateTime<Utc>,

    /// The agent that performed the action.
    pub agent_id: AgentId,

    /// The session in which the action was performed.
    pub session_id: SessionId,

    /// The action that was performed.
    pub action: String,

    /// The policy decision for this action.
    pub decision: PolicyDecision,

    /// SHA-256 hash of this entry's contents.
    pub hash: String,

    /// Hash of the previous audit entry (for chain integrity).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_hash: Option<String>,

    /// For an outcome entry, what happened when the tool ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<AuditOutcome>,

    /// What the Guard stage did, on an allowed call's decision entry or on a
    /// guard or `policy.min_assurance` refusal: the level required, and each
    /// guard that ran, in order. Absent on admit, budget and policy-denial
    /// entries, where the Guard stage never ran, even if a level covers the
    /// tool; and absent when no guard is registered and no level applies
    /// (docs/adr/0013).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guards: Option<GuardChecks>,

    /// The information-flow label, when `policy.labels.enabled`
    /// (docs/adr/0014). On a decision entry, and on a policy or guard
    /// refusal, the label of the call's arguments, as the policy saw it. On
    /// an outcome entry, the label of the result the agent was given.
    /// Absent on admit and budget refusals, which come before the Labels
    /// stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<Label>,

    /// The call this entry is about: on every entry for a mediated call,
    /// refused or allowed, and on its outcome. Absent on entries that aren't
    /// about a tool call (`quorum.vote`, retiring an agent) and on entries
    /// written before 0.5.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<AuditedCall>,
}

impl AuditEntry {
    /// Creates a new audit entry.
    #[must_use]
    pub fn new(
        agent_id: AgentId,
        session_id: SessionId,
        action: impl Into<String>,
        decision: PolicyDecision,
    ) -> Self {
        let mut entry = Self {
            audit_id: AuditId::new(),
            timestamp: Utc::now(),
            agent_id,
            session_id,
            action: action.into(),
            decision,
            hash: String::new(),
            previous_hash: None,
            outcome: None,
            guards: None,
            label: None,
            call: None,
        };
        entry.hash = entry.compute_hash();
        entry
    }

    /// Creates a new audit entry with a reference to the previous entry.
    #[must_use]
    pub fn with_previous(mut self, previous_hash: String) -> Self {
        // Recompute hash so it commits to the predecessor. Without this the
        // "chain" is inert: entries could be reordered or spliced freely.
        self.previous_hash = Some(previous_hash);
        self.hash = self.compute_hash();
        self
    }

    /// Makes this an outcome entry, recording what happened when the tool ran.
    #[must_use]
    pub fn with_outcome(mut self, outcome: AuditOutcome) -> Self {
        self.outcome = Some(outcome);
        self.hash = self.compute_hash();
        self
    }

    /// Records what the Guard stage did with the call.
    #[must_use]
    pub fn with_guards(mut self, guards: GuardChecks) -> Self {
        self.guards = Some(guards);
        self.hash = self.compute_hash();
        self
    }

    /// Records the information-flow label: of the call's arguments on a
    /// decision entry, of the result on an outcome entry.
    #[must_use]
    pub fn with_label(mut self, label: Label) -> Self {
        self.label = Some(label);
        self.hash = self.compute_hash();
        self
    }

    /// Records which call the entry is about.
    #[must_use]
    pub fn with_call(mut self, call: AuditedCall) -> Self {
        self.call = Some(call);
        self.hash = self.compute_hash();
        self
    }

    /// Computes the SHA-256 hash for an audit entry.
    ///
    /// The digest commits to *every* field that carries meaning, including the
    /// policy decision and the predecessor hash. Omitting either would let an
    /// attacker rewrite a `Deny` into an `Allow`, or reorder history, while
    /// [`Self::verify_integrity`] still reported success.
    ///
    /// Fields are length-prefixed so that no two distinct entries can produce
    /// the same pre-image by shifting bytes across field boundaries. The
    /// guard checks, the label, the outcome and the call are absorbed only
    /// when present, each behind its own tag, so an entry without them hashes
    /// exactly as entries did before they existed.
    fn compute_hash(&self) -> String {
        fn absorb(hasher: &mut Sha256, field: &[u8]) {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }

        let mut hasher = Sha256::new();
        absorb(&mut hasher, self.audit_id.0.as_bytes());
        absorb(&mut hasher, self.timestamp.to_rfc3339().as_bytes());
        absorb(&mut hasher, self.agent_id.0.as_bytes());
        absorb(&mut hasher, self.session_id.0.as_bytes());
        absorb(&mut hasher, self.action.as_bytes());

        // Decision is canonicalised via serde so the digest tracks both the
        // variant and its payload (reason, violated policies, constraints).
        let decision_bytes = serde_json::to_vec(&self.decision).unwrap_or_default();
        absorb(&mut hasher, &decision_bytes);

        absorb(
            &mut hasher,
            self.previous_hash.as_deref().unwrap_or("").as_bytes(),
        );

        if let Some(guards) = &self.guards {
            absorb(&mut hasher, b"guards");
            absorb(&mut hasher, &serde_json::to_vec(guards).unwrap_or_default());
        }

        if let Some(label) = &self.label {
            absorb(&mut hasher, b"label");
            absorb(&mut hasher, &serde_json::to_vec(label).unwrap_or_default());
        }

        if let Some(outcome) = &self.outcome {
            absorb(&mut hasher, b"outcome");
            absorb(
                &mut hasher,
                &serde_json::to_vec(outcome).unwrap_or_default(),
            );
        }

        if let Some(call) = &self.call {
            absorb(&mut hasher, b"call");
            absorb(&mut hasher, &serde_json::to_vec(call).unwrap_or_default());
        }

        format!("{:x}", hasher.finalize())
    }

    /// Verifies the integrity of this audit entry by recomputing its hash.
    ///
    /// This checks a single entry in isolation. To detect deletion or
    /// reordering you must also walk the chain and confirm each entry's
    /// `previous_hash` equals its predecessor's `hash`.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        self.compute_hash() == self.hash
    }

    /// Verifies a full audit chain: every entry's hash must be self-consistent
    /// and must commit to its predecessor.
    ///
    /// Returns the index of the first entry that fails verification.
    pub fn verify_chain(entries: &[Self]) -> Result<(), usize> {
        let mut expected_prev: Option<&str> = None;
        for (idx, entry) in entries.iter().enumerate() {
            if entry.previous_hash.as_deref() != expected_prev {
                return Err(idx);
            }
            if !entry.verify_integrity() {
                return Err(idx);
            }
            expected_prev = Some(entry.hash.as_str());
        }
        Ok(())
    }
}

// Error Types

/// Errors that can occur in the VAK kernel.
///
/// This enum provides comprehensive error handling for all kernel operations,
/// with detailed context for debugging and auditing.
#[derive(Debug, Error)]
pub enum KernelError {
    /// The kernel configuration is invalid.
    #[error("Invalid configuration: {message}")]
    InvalidConfiguration {
        /// Description of the configuration error.
        message: String,
    },

    /// A policy violation occurred.
    #[error("Policy violation [{policy_id}]: {reason}")]
    PolicyViolation {
        /// The ID of the violated policy.
        policy_id: String,
        /// The reason for the violation.
        reason: String,
    },

    /// The requested tool was not found.
    #[error("Tool not found: {tool_name}")]
    ToolNotFound {
        /// The name of the tool that was not found.
        tool_name: String,
    },

    /// Tool execution failed.
    #[error("Tool execution failed [{tool_name}]: {reason}")]
    ToolExecutionFailed {
        /// The name of the tool that failed.
        tool_name: String,
        /// The reason for the failure.
        reason: String,
    },

    /// The agent was not found.
    #[error("Agent not found: {agent_id}")]
    AgentNotFound {
        /// The ID of the agent that was not found.
        agent_id: String,
    },

    /// The session was not found or has expired.
    #[error("Session not found or expired: {session_id}")]
    SessionNotFound {
        /// The ID of the session that was not found.
        session_id: String,
    },

    /// An internal kernel error occurred.
    #[error("Internal kernel error: {message}")]
    InternalError {
        /// Description of the internal error.
        message: String,
    },

    /// Serialization or deserialization failed.
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    /// A timeout occurred during execution.
    #[error("Operation timed out after {timeout_ms}ms")]
    Timeout {
        /// The timeout duration in milliseconds.
        timeout_ms: u64,
    },

    /// Resource limit exceeded.
    #[error("Resource limit exceeded: {resource} (limit: {limit}, requested: {requested})")]
    ResourceLimitExceeded {
        /// The name of the resource.
        resource: String,
        /// The limit value.
        limit: u64,
        /// The requested value.
        requested: u64,
    },

    /// An audit inclusion or consistency proof could not be produced, for
    /// example because the requested index or tree size is out of range.
    #[error("Audit proof error: {message}")]
    AuditProof {
        /// Why the proof could not be produced.
        message: String,
    },

    /// The agent is registered but suspended.
    #[error("Agent suspended: {agent_id}: {reason}")]
    AgentSuspended {
        /// The suspended agent.
        agent_id: String,
        /// Why it was suspended.
        reason: String,
    },

    /// The session is bound to a different agent.
    #[error("Session {session_id} belongs to another agent")]
    SessionConflict {
        /// The session that was presented.
        session_id: String,
    },

    /// The agent has used up its request budget.
    #[error("Rate limited: {reason} (retry after {retry_after_ms}ms)")]
    RateLimited {
        /// Which limit was hit.
        reason: String,
        /// How long until a request would be within budget.
        retry_after_ms: u64,
    },

    /// The audit log could not record the decision, so the request was not
    /// executed.
    #[error("Audit log unavailable: {message}")]
    AuditUnavailable {
        /// Why the append failed.
        message: String,
    },

    /// A skill could not be loaded: its manifest or module couldn't be
    /// read, or didn't verify.
    #[error("Skill rejected [{manifest}]: {reason}")]
    SkillRejected {
        /// The manifest that was being loaded.
        manifest: String,
        /// Why it was rejected.
        reason: String,
    },
}

impl KernelError {
    /// Returns `true` if this error is recoverable.
    #[must_use]
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self,
            KernelError::Timeout { .. }
                | KernelError::ResourceLimitExceeded { .. }
                | KernelError::RateLimited { .. }
        )
    }

    /// Returns an error code for this error type.
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            KernelError::InvalidConfiguration { .. } => "E001",
            KernelError::PolicyViolation { .. } => "E002",
            KernelError::ToolNotFound { .. } => "E003",
            KernelError::ToolExecutionFailed { .. } => "E004",
            KernelError::AgentNotFound { .. } => "E005",
            KernelError::SessionNotFound { .. } => "E006",
            KernelError::InternalError { .. } => "E007",
            KernelError::SerializationError(_) => "E008",
            KernelError::Timeout { .. } => "E009",
            KernelError::ResourceLimitExceeded { .. } => "E010",
            KernelError::AuditProof { .. } => "E011",
            KernelError::AgentSuspended { .. } => "E012",
            KernelError::SessionConflict { .. } => "E013",
            KernelError::RateLimited { .. } => "E014",
            KernelError::AuditUnavailable { .. } => "E015",
            KernelError::SkillRejected { .. } => "E016",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_agent_id_creation() {
        let id1 = AgentId::new();
        let id2 = AgentId::new();
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_agent_id_parsing() {
        let original = AgentId::new();
        let uuid_str = original.as_uuid().to_string();
        let parsed = AgentId::parse(&uuid_str).unwrap();
        assert_eq!(original, parsed);
    }

    #[test]
    fn test_policy_decision_helpers() {
        let allow = PolicyDecision::Allow {
            reason: "test".to_string(),
            constraints: None,
            memory_limit_bytes: None,
        };
        assert!(allow.is_allowed());
        assert!(!allow.is_denied());

        let deny = PolicyDecision::Deny {
            reason: "test".to_string(),
            violated_policies: None,
        };
        assert!(deny.is_denied());
        assert!(!deny.is_allowed());
    }

    #[test]
    fn test_tool_request_hash() {
        let request = ToolRequest::new("test_tool", serde_json::json!({"key": "value"}));
        let hash1 = request.compute_hash();
        let hash2 = request.compute_hash();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_audit_entry_integrity() {
        let entry = AuditEntry::new(
            AgentId::new(),
            SessionId::new(),
            "test_action",
            PolicyDecision::Allow {
                reason: "test".to_string(),
                constraints: None,
                memory_limit_bytes: None,
            },
        );
        assert!(entry.verify_integrity());
    }

    #[test]
    fn test_kernel_error_codes() {
        let error = KernelError::PolicyViolation {
            policy_id: "test".to_string(),
            reason: "test".to_string(),
        };
        assert_eq!(error.error_code(), "E002");
    }
}
