# VAK Architecture Documentation

> **Verifiable Agent Kernel (VAK)** -- Deterministic Control Plane for Autonomous AI Agents

> **Read first:** [`docs/architecture-v2.md`](docs/architecture-v2.md) audits this
> document's claims against the code, and gives the research-grounded target architecture
> and migration plan. Where they disagree, the v2 document reflects what the code does.

---

## Table of Contents

- [VAK Architecture Documentation](#vak-architecture-documentation)
  - [Table of Contents](#table-of-contents)
  - [System Overview](#system-overview)
  - [Design Principles](#design-principles)
  - [Layered Architecture](#layered-architecture)
    - [1. Agent Interface Layer](#1-agent-interface-layer)
    - [2. Kernel Services Layer](#2-kernel-services-layer)
    - [3. Execution Layer](#3-execution-layer)
  - [Module Reference](#module-reference)
    - [Kernel Core](#kernel-core)
    - [Policy Engine (ABAC)](#policy-engine-abac)
    - [Audit Logger](#audit-logger)
    - [Memory Fabric](#memory-fabric)
    - [WASM Sandbox](#wasm-sandbox)
    - [Neuro-Symbolic Reasoner](#neuro-symbolic-reasoner)
    - [LLM Interface](#llm-interface)
    - [Swarm Coordination](#swarm-coordination)
    - [Integrations](#integrations)
    - [Dashboard \& Observability](#dashboard--observability)
    - [Secrets Management](#secrets-management)
    - [High-Level Integration Library](#high-level-integration-library)
    - [Zero-Knowledge Proofs](#zero-knowledge-proofs)
    - [Constitution Protocol](#constitution-protocol)
    - [PRM Fine-Tuning Toolkit](#prm-fine-tuning-toolkit)
    - [Verified Publisher System](#verified-publisher-system)
  - [Data Flow](#data-flow)
    - [Tool Request Lifecycle](#tool-request-lifecycle)
    - [Neuro-Symbolic Verification Flow (High-Stakes Actions)](#neuro-symbolic-verification-flow-high-stakes-actions)
  - [Security Architecture](#security-architecture)
    - [Defense in Depth](#defense-in-depth)
    - [Cryptographic Primitives](#cryptographic-primitives)
    - [Supply Chain](#supply-chain)
  - [Deployment Architecture](#deployment-architecture)
    - [Single Instance](#single-instance)
    - [Docker Deployment](#docker-deployment)
    - [Kubernetes Deployment](#kubernetes-deployment)
    - [Helm Chart Deployment](#helm-chart-deployment)
    - [Environment Variables](#environment-variables)
  - [Directory Structure](#directory-structure)
  - [Further Reading](#further-reading)

---

## System Overview

VAK is an OS-like kernel for AI agents written in Rust. It sits between the agent layer (LLMs such as GPT-4, Claude, Llama) and the external world (APIs, files, databases), intercepting every tool call to enforce policies, log decisions, and sandbox execution.

```
┌─────────────────────────────────────────────────────────────┐
│                      Agent Layer                            │
│  (LLM-based agents: GPT-4, Claude, Llama, etc.)           │
└─────────────────┬───────────────────────────────────────────┘
                  │ Tool Requests
                  ▼
┌─────────────────────────────────────────────────────────────┐
│                   VAK Kernel (Core)                         │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │   Policy     │  │    Audit     │  │    Memory    │     │
│  │   Engine     │  │   Logger     │  │   Manager    │     │
│  │   (ABAC)     │  │  (Merkle)    │  │  (3-Tier)    │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │    WASM      │  │     LLM      │  │   Reasoner   │     │
│  │   Sandbox    │  │  Interface   │  │    (PRM)     │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │   Swarm      │  │  Dashboard   │  │   Secrets    │     │
│  │  Consensus   │  │  & Metrics   │  │   Manager    │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
└─────────────────┬───────────────────────────────────────────┘
                  │ Approved Actions
                  ▼
┌─────────────────────────────────────────────────────────────┐
│                   External World                            │
│  (APIs, Files, Databases, Services)                        │
└─────────────────────────────────────────────────────────────┘
```

---

## Design Principles

| Principle | Description |
|-----------|-------------|
| **Default Deny** | No policy = no access. Every action requires an explicit allow rule. |
| **Audit First** | Actions are logged to the tamper-evident audit chain before execution. |
| **Deterministic Execution** | WASM sandbox with fuel metering ensures reproducible results. |
| **Panic Boundary** | WASM panics are caught at the host boundary; the kernel never crashes. |
| **Isolation** | Each tool invocation runs in its own WASM instance with bounded resources. |
| **Verifiability** | Cryptographic proofs (SHA-256 hashes, Ed25519 signatures, Merkle proofs) allow third parties to verify every decision. |
| **Zero Unsafe** | The crate uses `#![deny(unsafe_code)]`. All modules are implemented in safe Rust. |

---

## Layered Architecture

VAK is organized into three conceptual layers:

### 1. Agent Interface Layer

Receives `ToolRequest` messages from agents and returns `ToolResponse` results. Supports multiple integration formats:

- **Direct Rust API** -- `Kernel::execute()`
- **Python SDK** -- PyO3 bindings via `VakKernel`
- **MCP Protocol** -- JSON-RPC Model Context Protocol server
- **LangChain / AutoGPT Adapters** -- Callback-based middleware

### 2. Kernel Services Layer

The core services that process every request:

| Service | Module | Responsibility |
|---------|--------|----------------|
| Policy Engine | `src/policy/` | ABAC evaluation, Cedar enforcement, hot-reloading |
| Audit Logger | `src/audit/` | Hash-chained logging, Ed25519 signing, replay |
| Memory Fabric | `src/memory/` | Merkle DAG, episodic chain, vector store, time travel |
| WASM Sandbox | `src/sandbox/` | Fuel-metered execution, epoch preemption, pooling |
| Reasoner | `src/reasoner/` | PRM scoring, Datalog safety rules, Z3 verification, ZK proof sketch (`experimental-zk`, not sound) |
| Swarm | `src/swarm/` | A2A protocol, quadratic voting, sycophancy detection |
| LLM Interface | `src/llm/` | Provider abstraction, constrained decoding |
| Constitution | `src/kernel/constitution.rs` | Immutable safety principles, multi-point enforcement |
| Verified Publishers | `src/sandbox/verified_publisher.rs` | Publisher verification, trust levels, reputation |

### 3. Execution Layer

Where tool code actually runs -- inside WASM sandboxes with bounded memory, CPU fuel, and timeout limits.

---

## Module Reference

### Kernel Core

**Location:** `src/kernel/`

The kernel orchestrates the full request lifecycle:

1. Accept `ToolRequest` from an agent
2. Evaluate policies via the policy engine
3. Log the decision to the audit chain
4. Dispatch execution (built-in handler or WASM sandbox)
5. Return `ToolResponse`

**Key types:**

| Type | Description |
|------|-------------|
| `Kernel` | Main struct. Holds config, audit log, sessions, skill registry, and sandbox config. |
| `AgentId` | UUIDv7 identifier for agents (time-ordered). |
| `SessionId` | UUIDv7 identifier for sessions. |
| `AuditId` | UUIDv7 identifier for audit entries. |
| `ToolRequest` | Encapsulates tool name, parameters (JSON), timeout, and a unique request ID. |
| `ToolResponse` | Contains success/failure, result JSON, error string, execution time, and an `AuditReceipt` (decision and outcome leaves, signed tree head). |
| `PolicyDecision` | Enum: `Allow { reason, constraints }`, `Deny { reason, violated_policies }`, `Inadmissible { reason }`. |
| `KernelError` | Comprehensive error enum with error codes (E001-E015). |
| `KernelConfig` | Builder-based configuration with security, audit, policy, and resource sub-configs. |

**Sub-modules:**

| Sub-module | Purpose |
|------------|---------|
| `config.rs` | `KernelConfig`, `SecurityConfig`, `AuditConfig`, `PolicyConfig`, `ResourceConfig` |
| `types.rs` | Core type definitions (`AgentId`, `ToolRequest`, `PolicyDecision`, etc.) |
| `traits.rs` | Async traits: `PolicyEvaluator`, `AuditWriter`, `StateStore`, `ToolExecutor` |
| `async_pipeline.rs` | Concurrent request processing pipeline |
| `neurosymbolic_pipeline.rs` | PRM/reasoning integration pipeline |
| `rate_limiter.rs` | Token-bucket and sliding-window primitives; `TokenBucket` backs `AgentRateBudget` |
| `custom_handlers.rs` | Registry for user-defined tool handlers |
| `ports.rs` | The pipeline's ports, one per stage: `AgentRegistry`, `Budget`, `PolicyDecisionPoint`, `Guard`, `AuditLog`, `ToolHandler` |
| `identity.rs` | `AgentRecord`, `AgentRegistry`, `InMemoryAgentRegistry` (Admit stage) |
| `budget.rs` | `Budget`, `AgentRateBudget`, `Unlimited` (Budget stage) |
| `pdp.rs` | `ConfigPolicy`, `EnforcerPolicy` (Decide stage) |
| `guard.rs` | `Guard`, `Assurance`, `GuardVerdict`, `GuardRequest`, `FunctionGuard`, `GuardChecks` (Guard stage, ADR 0013) |
| `ifc.rs` | Information-flow labels: `Label` (`Integrity`, `Readers`, `Source`), `Labeled<T>`, `LabelConfig` (`policy.labels`; ADR 0014) |
| `audit_log.rs` | `AuditLog`, `MemoryAuditLog`, `FileAuditLog`, `SqliteAuditLog` (Record stages; the one audit path, ADR 0007) |

**Built-in tools:**

- `echo` -- Returns input parameters as-is
- `calculator` -- Basic arithmetic (add, subtract, multiply, divide)
- `data_processor` -- Array operations (summarize, count, filter)
- `system_info` -- Kernel metadata

Any tool name not matching a built-in is dispatched to the WASM skill registry.

---

### Policy Engine (ABAC)

**Location:** `src/policy/`

Attribute-Based Access Control. Policies are Cedar-style YAML (`CedarEnforcer`, the
default), or real Cedar evaluated by the `cedar-policy` crate (`policy.format: cedar`,
feature `cedar`, ADR 0008). The kernel reaches either one through the
`PolicyDecisionPoint` port (`kernel::pdp`).

```
┌────────────┐     ┌──────────────┐     ┌────────────────┐
│ ToolRequest│────►│ CedarEnforcer│────►│ PolicyDecision  │
└────────────┘     │  + Context   │     │ Allow/Deny/     │
                   │  + Rules     │     │ Inadmissible    │
                   └──────────────┘     └────────────────┘
```

**Key components:**

| Component | File | Description |
|-----------|------|-------------|
| `Analyzer`, `PolicyProperties` | `cedar/analysis.rs` | Feature `cedar-analysis`: SymCC proofs of ceilings, floors and never-errors over every request the schema admits; checked reloads |
| `CedarPolicySet` | `cedar/mod.rs` | Feature `cedar`: loads a Cedar schema and `.cedar` policies, validates them strictly, decides tool calls; any evaluation error denies |
| `CedarEnforcer` | `enforcer.rs` | Core policy evaluation engine. Loads YAML rules, evaluates conditions. |
| `DynamicContextCollector` | `context.rs` | Injects runtime context (timestamp, risk score) into policy evaluation. |
| `HotReloadablePolicyEngine` | `hot_reload.rs` | Live policy updates using `arc-swap` for lock-free reads. |
| `IntegratedPolicyEngine` | `context_integration.rs` | Combines risk assessment with policy decisions. |
| `PolicyAnalyzer` | `analyzer.rs` | Detects policy conflicts and coverage gaps. |

**Policy rule structure (YAML):**

```yaml
rules:
  - id: "unique-rule-id"
    effect: "forbid" | "permit"
    principal: "Agent::*"
    action: "Action::\"Tool::execute\""
    resource: "File::\"/etc/shadow\""
    conditions:
      - field: "amount"
        operator: LessThan
        value: 1000
    priority: 100
```

**Condition operators:** `Equals`, `NotEquals`, `LessThan`, `GreaterThan`, `In`, `Contains`, `StartsWith`, `EndsWith`, `Matches`

---

### Audit Logger

**Location:** `src/kernel/audit_log.rs` (the kernel's log) and `src/audit/`

Every kernel action is recorded through the `AuditLog` port, as a leaf of an RFC 9162
Merkle tree (`audit::transparency`) with a per-entry hash chain. That is the only audit
path for mediated actions (ADR 0007). The log lives in memory, or durably in a JSONL file
or a SQLite database (`audit.log_path`, `audit.format`). Durable logs are verified when
they open, refused if they don't verify, and never rotated.

**Architecture:**

```
AuditEntry[N]
  ├── audit_id (UUIDv7)
  ├── timestamp
  ├── agent_id
  ├── session_id
  ├── action
  ├── decision
  ├── hash = SHA-256(contents)
  └── previous_hash ──────► AuditEntry[N-1].hash
```

**Components:**

| Component | File | Description |
|-----------|------|-------------|
| `AuditLogger` | `mod.rs` | Standalone hash-chained event log for application events outside the kernel (not the kernel's trail) |
| `FlightRecorder` | `flight_recorder.rs` | Shadow-mode recording without execution |
| `ReplaySession` | `replay.rs` | Cryptographic replay verification |
| `AuditQueryEngine` | `graphql.rs` | GraphQL-style query API |
| `VakTracer` | `otel.rs` | OpenTelemetry integration |
| `AuditStreaming` | `streaming.rs` | Live event streaming |
| `S3AuditBackend` | `s3_backend.rs` | Buffers entries for S3; uploads aren't implemented, so flushes fail and keep the buffer (finding K12) |
| `MultiRegionS3Backend` | `multi_region.rs` | Region health and failover; uploads fail as for `S3AuditBackend` (K12) |

**Storage:** the kernel's log uses memory, JSONL or SQLite (`rusqlite`). `AuditLogger`'s
backends are file, SQLite, S3 and memory.

**Features:**
- Ed25519-signed tree heads; inclusion and consistency proofs; receipts on every response
- Chain integrity verification on open, failing closed
- `AuditLogger`: per-entry Ed25519 signatures, rotation with a verifiable chain anchor

---

### Memory Fabric

**Location:** `src/memory/`

Three-tier hierarchical memory with cryptographic integrity.

```
┌──────────────────────────────────────────────────┐
│                Working Memory (Hot)               │
│  Current context window with token estimation    │
├──────────────────────────────────────────────────┤
│              Episodic Memory (Warm)               │
│  Time-ordered Merkle chain of past episodes      │
├──────────────────────────────────────────────────┤
│              Semantic Memory (Cold)               │
│  Knowledge Graph + Vector Store                  │
└──────────────────────────────────────────────────┘
```

**Components:**

| Component | File | Description |
|-----------|------|-------------|
| `MerkleDag` | `merkle_dag.rs` | Content-addressable Merkle DAG using `rs_merkle` |
| `EpisodicMemory` | `episodic.rs` | Time-ordered episode chain |
| `VectorStore` | `vector_store.rs` | Embedding-based semantic search |
| `KnowledgeGraph` | `knowledge_graph.rs` | Entity-relationship graph (`petgraph`) |
| `ContentAddressableStore` | `content_addressable.rs` | Hash-based CAS |
| `SparseMerkleTree` | `sparse_merkle.rs` | Inclusion and exclusion proofs over a key-value map; proofs checked against the key (ADR 0015) |
| `TimeTravelDebugger` | `time_travel.rs` | Snapshot and rollback to any previous state |
| `SecretScrubber` | `secret_scrubber.rs` | Redacts secrets before storage |
| `MemorySnapshot` | `snapshot_backend.rs` | State checkpoint persistence |

**Key operations:**
- `merkle_dag.insert(key, value)` -- Cryptographically backed storage
- `merkle_dag.get_proof(key)` -- Generates Merkle inclusion proof
- `time_travel.checkout(hash)` -- Reverts to a historical snapshot
- `episodic.record_episode(...)` -- Appends to the episode chain

---

### WASM Sandbox

**Location:** `src/sandbox/`

Isolated execution environment using Wasmtime 51.x, compiled with Cranelift only (docs/adr/0010).

```
┌─────────────────────────────────────────────────────┐
│                   WasmSandbox                        │
│  ┌────────────┐  ┌──────────────┐  ┌─────────────┐ │
│  │ EpochTicker│  │PoolAllocator │  │HostFuncLink │ │
│  │ (preempt)  │  │ (memory)     │  │  (bridge)   │ │
│  └────────────┘  └──────────────┘  └─────────────┘ │
│  ┌────────────┐  ┌──────────────┐                   │
│  │ SkillReg   │  │ Marketplace  │                   │
│  │ (manifest) │  │ (discovery)  │                   │
│  └────────────┘  └──────────────┘                   │
└─────────────────────────────────────────────────────┘
```

**Components:**

| Component | File | Description |
|-----------|------|-------------|
| `SandboxRuntime` | `runtime.rs` | One engine, a module cache keyed by SHA-256, and one epoch ticker that parks while idle. The kernel runs every skill on it, on `spawn_blocking` (ADR 0004). |
| `WasmSandbox` | `mod.rs` | One skill plus its `SandboxConfig`, on a `SandboxRuntime` (its own, or shared via `with_runtime`) |
| `EpochTicker` | `epoch_ticker.rs` | Tokio-task ticker; not used by the kernel, which uses the runtime's own ticker thread |
| `PoolManager` | `pooling.rs` | Fixed-slot memory pooling allocator; `SandboxRuntimeConfig::pooling` opts in |
| `SkillRegistry` | `registry.rs` | Manifest-based skill management |
| `HostFuncLinker` | `host_funcs.rs` | WASM-to-Rust host function bridge |
| `AsyncHostFunctions` | `async_host.rs` | Async host function support |
| `ReasoningHost` | `reasoning_host.rs` | Safety-check host functions |
| `SkillMarketplace` | `marketplace.rs` | Skill discovery and distribution |

**Default resource limits:**

| Resource | Default | Description |
|----------|---------|-------------|
| Memory | `resources.max_memory_mb` | Per-instance memory cap (16 MB for a bare `SandboxConfig`) |
| Fuel | 10,000,000 in the kernel | CPU instruction quota (1,000,000 for a bare `SandboxConfig`) |
| Timeout | `max_execution_time` (30 s) | Per-call wall clock, checked every 10 ms epoch tick |

**Skill manifest fields:** `name`, `version`, `description`, `author`, `permissions`, `input_schema`, `output_schema`, `wasm_path`, and `signed_by` / `signature`: a hex Ed25519 public key and a signature over the module's SHA-256 and every other field except `wasm_path` (`sandbox::signing`, ADR 0005). The kernel loads a skill only if `signed_by` is in `security.trusted_skill_keys` and the signature verifies, unless `security.allow_unsigned_skills` is set. Each loaded skill is pinned to the digest of the module it was verified with. Sign with `cargo run --example sign_skill`.

**Included WASM skills:**

| Skill | Description |
|-------|-------------|
| `calculator` | Basic arithmetic with overflow checking |
| `crypto-hash` | SHA-256, HMAC-SHA256, digest verification |
| `json-validator` | JSON validation, pretty-print, merge, diff |
| `text-analyzer` | Word count, frequency analysis, entropy, similarity |
| `regex-matcher` | Pattern matching with ReDoS protection |

---

### Neuro-Symbolic Reasoner

**Location:** `src/reasoner/`

Combines neural (LLM) creativity with symbolic verification to validate agent reasoning.

```
      LLM Output
          │
          ▼
  ┌───────────────┐     ┌──────────────┐     ┌──────────────┐
  │ PRM Scoring   │────►│ Datalog      │────►│ Z3 Formal    │
  │ (step-level)  │     │ Safety Rules │     │ Verification │
  └───────────────┘     └──────────────┘     └──────────────┘
          │                     │                     │
          └─────────────────────┼─────────────────────┘
                                ▼
                     ┌──────────────────┐
                     │ ValidationOutcome│
                     │ (pass/fail/defer)│
                     └──────────────────┘
```

**Components:**

| Component | File | Description |
|-----------|------|-------------|
| `ProcessRewardModel` | `prm.rs` | Scores individual reasoning steps with confidence |
| `PrmGating` | `prm_gating.rs` | Threshold-based gating logic |
| `SafetyEngine` | `datalog.rs` | Datalog safety rules: an Ascent program, evaluated to a fixpoint; `DatalogGuard` runs it on the request path (ADR 0020) |
| `ConstraintVerifier` | `verifier.rs` | Generic constraint satisfaction |
| `Z3Verifier` | `z3_verifier.rs` | SMT solver for formal verification |
| `VerificationGateway` | `verification_gateway.rs` | Routes high-stakes actions through Z3 |
| `HybridReasoningLoop` | `hybrid_loop.rs` | Orchestrates neural + symbolic reasoning |
| `TreeSearch` | `tree_search.rs` | MCTS-based Tree of Thoughts exploration |
| `ConstrainedDecoder` | `constrained_decoding.rs` | Grammar/schema-constrained generation |
| `PromptInjectionDetector` | `prompt_injection.rs` | Multi-category injection detection |

---

### LLM Interface

**Location:** `src/llm/`

Provider-agnostic abstraction for language model interaction.

**Key trait:**

```rust
#[async_trait]
pub trait LlmProvider: Send + Sync {
    async fn complete(&self, request: CompletionRequest)
        -> Result<CompletionResponse, LlmError>;
}
```

**Implementations:**

| Implementation | File | Description |
|---------------|------|-------------|
| `LiteLlmClient` | `litellm.rs` | Proxy to LiteLLM (supports OpenAI, Anthropic, Ollama, etc.) |
| `MockLlmProvider` | `mock.rs` | Deterministic mock for testing |
| `ConstrainedLlm` | `constrained.rs` | Wraps any provider with output constraints |

**Types:** `CompletionRequest`, `CompletionResponse`, `Message`, `Role` (User/System/Assistant), `LlmConfig`

---

### Swarm Coordination

**Location:** `src/swarm/`

Multi-agent coordination and consensus mechanisms.

**Components:**

| Component | File | Description |
|-----------|------|-------------|
| `A2AProtocol` | `a2a.rs` | Agent-to-Agent messaging with `AgentCard` discovery |
| `QuadraticVoting` | `voting.rs` | Democratic voting with quadratic cost |
| `ConsensusMechanism` | `consensus.rs` | Majority, unanimous, and weighted consensus |
| `SycophancyDetector` | `sycophancy.rs` | Groupthink and echo-chamber detection |
| `ProtocolRouter` | `router.rs` | Topology selection based on task characteristics |
| `SwarmMessages` | `messages.rs` | Message types for inter-agent communication |

**Discovery:** Agents publish `AgentCard` JSON at `/.well-known/agent.json` (A2A standard). The `AgentCardDiscovery` service fetches, validates, and caches cards with TTL-based eviction.

---

### Integrations

**Location:** `src/integrations/`

Adapters for external agent frameworks.

| Adapter | File | Description |
|---------|------|-------------|
| `LangChainAdapter` | `langchain.rs` | Callback-based middleware for LangChain tool calls, audit logging |
| `AutoGPTAdapter` | `autogpt.rs` | PRM-scored command interception, plan tracking, verification |
| `McpServer` | `mcp.rs` | JSON-RPC Model Context Protocol server for tools |

---

### Dashboard & Observability

**Location:** `src/dashboard/`

HTTP-based observability endpoints.

| Component | File | Endpoint | Description |
|-----------|------|----------|-------------|
| `DashboardServer` | `server.rs` | `/dashboard` | Web UI |
| `MetricsCollector` | `metrics.rs` | `/metrics` | Prometheus-format metrics |
| `HealthChecker` | `health.rs` | `/health`, `/ready` | Health and readiness probes |
| `CostAccountant` | `cost_accounting.rs` | -- | Token usage, fuel consumption, billing |

---

### Secrets Management

**Location:** `src/secrets.rs`

Pluggable secrets storage with caching and rotation.

**Trait:**

```rust
pub trait SecretsProvider: Send + Sync {
    fn get_secret(&self, key: &str) -> Result<Option<Secret>, SecretsError>;
}
```

**Built-in providers:** `EnvSecretsProvider`, `FileSecretsProvider`, `InMemorySecretsProvider`

**Features:** Provider chaining, TTL-based caching, rotation tracking, expiration handling

---

### High-Level Integration Library

**Location:** `src/lib_integration.rs`

Builder-based API for embedding VAK into LLM-powered applications.

```rust
let runtime = VakRuntime::builder()
    .with_name("my-app")
    .with_audit_logging(true)
    .build().await?;

let agent = runtime.create_agent("agent-1").build().await?;
let result = agent.call_tool("calculator", json!({"operation": "add"})).await?;
let trail = agent.audit_trail();
```

**Types:** `VakRuntime`, `VakAgent`, `ToolDefinition`, `ToolCall`, `ToolResult`, `RiskLevel`

Supports OpenAI function-calling format and Anthropic tool-use format.

---

### Zero-Knowledge Proofs

**Location:** `src/reasoner/zk_proof.rs`

**Not a proof system.** Behind the `experimental-zk` feature, off by default. The
verifier checks only that a proof is well-formed (64 hex characters) and nothing binds
the response to the witness, so it accepts any 64-character hex string as a proof of
any statement. Don't rely on it for any security decision; a sound version needs a real
proving backend (arkworks, bellman). See TODO.md (P0) and `src/reasoner/zk_proof.rs`.

It is an API sketch for proofs about agent actions: hash commitments with SHA-256 and a
Fiat-Shamir style challenge.

**Statement types (none is actually proven):**

| Proof Type | Use Case |
|-----------|----------|
| Policy Compliance | Prove an action was policy-compliant without revealing full context |
| Audit Integrity | Prove audit log integrity without exposing log contents |
| State Transition | Prove valid state transitions in memory |
| Identity Attribute | Prove agent identity attributes without full disclosure |
| Range Proof | Prove a value is within bounds without revealing the value |
| Set Membership | Prove membership in a set without revealing which element |

**Key types:** `ZkProver`, `ZkVerifier`, `ZkStatement`, `ZkProof`, `ProofRegistry`, `ProofConfig`

---

### Constitution Protocol

**Location:** `src/kernel/constitution.rs`

Immutable safety governance layer that enforces fundamental principles on all agent actions. Operates alongside the policy engine as an additional enforcement layer.

**Default safety principles:**

| Principle | Description | Priority |
|-----------|-------------|----------|
| No Harm | Agent actions must not cause harm to humans or systems | 100 |
| Transparency | All agent actions must be auditable and explainable | 90 |
| Least Privilege | Agents must operate with minimum necessary permissions | 80 |
| Data Protection | Sensitive data must be protected at all times | 70 |
| Human Override | Humans must be able to override or halt agent actions | 100 |

**Enforcement points:** Pre-Policy, Pre-Execution, Post-Execution

**Key types:** `ConstitutionalEngine`, `Constitution`, `ConstitutionalRule`, `Principle`, `ConstraintOp`, `ConstitutionalDecision`

---

### PRM Fine-Tuning Toolkit

**Location:** `src/reasoner/prm_toolkit.rs`

Tools for evaluating, calibrating, and fine-tuning Process Reward Models (PRMs).

**Capabilities:**

- Dataset management (JSONL import/export, train/validation split)
- Evaluation metrics (accuracy, precision, recall, F1, AUROC, ECE)
- Calibration analysis with configurable bins
- Model A/B comparison with disagreement rate
- Optimal threshold search
- Prompt template generation based on dataset characteristics
- Fine-tuning data export for LLM training

**Key types:** `PrmToolkit`, `EvaluationDataset`, `EvaluationMetrics`, `ComparisonReport`, `TrainingExample`, `PromptTemplate`

---

### Verified Publisher System

**Location:** `src/sandbox/verified_publisher.rs`

Extends the skill marketplace with comprehensive publisher verification, reputation tracking, and malicious skill reporting.

**Verification methods:**

| Method | Mechanism |
|--------|-----------|
| GitHub Org | Verify organization membership via GitHub API |
| GPG Key | Verify key ownership via signed challenge |
| Domain | Verify DNS TXT record ownership |
| Email | Verify email address via code |

**Trust levels:** Unverified -> Basic -> Verified -> Trusted -> Official

**Key types:** `PublisherRegistry`, `PublisherProfile`, `VerificationMethod`, `TrustLevel`, `PublishedSkill`, `SkillReport`, `ScanResult`

---

## Data Flow

### Tool Request Lifecycle

`Kernel::execute` is the single mediation point. Every stage that refuses a request
records one `Deny` entry before returning the error. See `docs/adr/0003` for the
reasoning and `docs/architecture-v2.md` §5.1 for the target design.

```
1. Admit        AgentRegistry: registered (if required)? active? session its own?
       │        tool inside the agent's own allowed/blocked lists?
       │        ── refuse ──► Deny entry + AgentNotFound / AgentSuspended /
       │                      SessionConflict / PolicyViolation("agent.scope")
       ▼
2. Budget       Budget: per-agent token bucket (security.max_requests_per_minute)
       │        ── over ────► Deny entry + RateLimited
       ▼
3. Decide       with policy.labels.enabled, first label the arguments: the agent's
       │        context label, raised by any declared label (ADR 0014); then
       │        PolicyDecisionPoint (EnforcerPolicy or ConfigPolicy), with the
       │        agent's record as principal and the label as context.args_*
       │        ── deny ────► Deny entry (with the label) + PolicyViolation
       ▼
4. Guard        each Guard in order (KernelBuilder::with_guard); then the level
       │        policy.min_assurance requires must have a guard Pass (ADR 0013)
       │        ── deny / escalate / panic / overrun / floor unmet ──►
       │                      Deny entry with the verdicts + PolicyViolation
       │                      ("guard.<name>" / "policy.min_assurance")
       ▼
5. Record       AuditLog::append(decision, guard verdicts, arguments' label)
       │        ── fails ──► AuditUnavailable, nothing runs
       ▼
6. Execute      built-in ──► host handler (panic boundary, timeout) ──► WASM skill
       │        (fuel, epoch deadline) ──► otherwise ToolNotFound
       ▼
7. Outcome      result label = source label ⊔ arguments' label, joined into the
       │        agent's context; AuditLog::append(outcome { decision_leaf,
       │        success, result_sha256 }, result label)
       ▼
8. Respond      ToolResponse { ..., receipt: { decision_leaf, outcome_leaf,
                signed tree head } }
```

A WASM skill is in the registry only if its Ed25519 signature verified at load against
`security.trusted_skill_keys` (or unsigned skills are explicitly allowed). Execution runs
only the module with the digest it was verified with; a file swapped afterwards is
refused, and the outcome leaf records the module digest that ran (ADR 0005).

### Neuro-Symbolic Verification Flow (High-Stakes Actions)

```
1. Agent proposes action
       │
       ▼
2. PRM scores reasoning steps
       │ (score > threshold?)
       ├── No ──► Reject / request re-reasoning
       ▼ (Yes)
3. Datalog safety rules checked
       │ (violations?)
       ├── Yes ──► Block + report violations
       ▼ (No)
4. Z3 formal verification (if high-stakes)
       │ (satisfiable?)
       ├── No ──► Block + provide counterexample
       ▼ (Yes)
5. Action approved for execution
```

---

## Security Architecture

### Defense in Depth

```
Layer 1: Rate Limiting          Per-agent request throttling
Layer 2: Policy Engine          ABAC rules with default-deny
Layer 3: Prompt Injection       Multi-category detection
Layer 4: WASM Sandbox           Memory, CPU, timeout isolation
Layer 5: Ed25519 Signatures     Skill authenticity verification
Layer 6: Audit Chain            Tamper-evident logging
Layer 7: Formal Verification    Z3 proofs for critical actions
```

### Cryptographic Primitives

| Primitive | Usage |
|-----------|-------|
| SHA-256 | Audit entry hashing, Merkle tree nodes, request integrity |
| Ed25519 | Skill signing, audit entry signing |
| UUIDv7 | Time-ordered unique identifiers |
| Merkle DAG | Memory integrity proofs |
| HMAC-SHA256 | Skill-level authentication |

### Supply Chain

- `cargo-audit` for vulnerability scanning
- `cargo-deny` (via `deny.toml`) for license compliance
- `#![deny(unsafe_code)]` crate-wide

---

## Deployment Architecture

### Single Instance

```
┌──────────────────────────┐
│     Rust Binary (vak)    │
│  ┌────────────────────┐  │
│  │    VAK Kernel      │  │
│  │  + WASM Runtime    │  │
│  │  + SQLite Audit    │  │
│  │  + HTTP Dashboard  │  │
│  └────────────────────┘  │
└──────────────────────────┘
```

### Docker Deployment

```yaml
# docker-compose.yml provides:
# - VAK service with resource limits
# - Volume mounts for policies, audit logs, skills
# - Health check endpoint
# - Configurable via environment variables
```

### Kubernetes Deployment

VAK includes Kustomize-based Kubernetes manifests in `k8s/base/`:

```
k8s/base/
├── kustomization.yaml      # Kustomize orchestration
├── namespace.yaml           # vak-system namespace
├── configmap.yaml           # Environment variables
├── serviceaccount.yaml      # RBAC service account
├── deployment.yaml          # 2-replica deployment with probes
├── service.yaml             # ClusterIP on port 8080
├── pvc.yaml                 # 10Gi PVC for audit logs
├── hpa.yaml                 # HPA (2-10 replicas, CPU/memory targets)
├── pdb.yaml                 # PodDisruptionBudget (minAvailable: 1)
└── networkpolicy.yaml       # Ingress/egress network rules
```

**Deploy with Kustomize:**
```bash
kubectl apply -k k8s/base/
```

**Features:**
- Liveness, readiness, and startup probes on `/health`
- Resource requests/limits (512Mi-2Gi RAM, 500m-2000m CPU)
- Non-root security context (UID 1000, read-only root filesystem)
- Prometheus metric annotations
- HPA with scale-up/scale-down stabilization windows
- NetworkPolicy restricting ingress to namespace and monitoring

### Helm Chart Deployment

VAK provides a Helm chart in `helm/vak/` for templated Kubernetes deployments:

```
helm/vak/
├── Chart.yaml               # Chart metadata (v1.0.0)
├── values.yaml              # Configurable defaults
├── .helmignore              # Ignore patterns
└── templates/
    ├── _helpers.tpl          # Template helpers
    ├── deployment.yaml       # Deployment with all probes and env
    ├── service.yaml          # Service
    ├── serviceaccount.yaml   # ServiceAccount
    ├── configmap.yaml        # VAK configuration
    ├── pvc.yaml              # Persistent storage
    ├── hpa.yaml              # Autoscaling
    ├── pdb.yaml              # Pod disruption budget
    ├── networkpolicy.yaml    # Network isolation
    └── ingress.yaml          # Optional ingress with TLS
```

**Deploy with Helm:**
```bash
helm install vak helm/vak/ --namespace vak-system --create-namespace
```

**Override values:**
```bash
helm install vak helm/vak/ \
  --set replicaCount=3 \
  --set autoscaling.enabled=true \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=vak.example.com
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `VAK_NAME` | Kernel instance name | `vak-kernel` |
| `VAK_MAX_CONCURRENT_AGENTS` | Max parallel agents | `10` |
| `VAK_MAX_EXECUTION_TIME_SECS` | Tool timeout (seconds) | `30` |
| `VAK_SECURITY__ENABLE_SANDBOXING` | WASM sandbox on/off | `true` |
| `VAK_SECURITY__ENABLE_RATE_LIMITING` | Rate limiting on/off | `true` |
| `VAK_SECURITY__MAX_REQUESTS_PER_MINUTE` | Rate limit | `60` |
| `VAK_AUDIT__ENABLED` | Audit logging on/off | `true` |
| `VAK_AUDIT__LOG_PATH` | Audit log file path | (in-memory) |
| `VAK_POLICY__ENABLED` | Policy enforcement on/off | `true` |
| `VAK_POLICY__DEFAULT_DECISION` | Default when no rule matches | `deny` |
| `VAK_RESOURCES__MAX_MEMORY_MB` | Memory limit per agent | `256` |

---

## Directory Structure

```
VAK/
├── src/                          # Core Rust implementation
│   ├── lib.rs                    # Crate root, module declarations, re-exports
│   ├── prelude.rs                # Convenient imports (Kernel, VakRuntime, etc.)
│   ├── kernel/                   # Core orchestration
│   │   ├── mod.rs                # Kernel struct and request dispatch
│   │   ├── types.rs              # AgentId, ToolRequest, PolicyDecision, etc.
│   │   ├── config.rs             # KernelConfig with builder pattern
│   │   ├── traits.rs             # PolicyEvaluator, AuditWriter, StateStore, ToolExecutor
│   │   ├── async_pipeline.rs     # Concurrent request processing
│   │   ├── neurosymbolic_pipeline.rs  # PRM integration pipeline
│   │   ├── rate_limiter.rs       # Token-bucket rate limiter
│   │   └── custom_handlers.rs    # User-defined tool handler registry
│   ├── policy/                   # ABAC policy engine
│   │   ├── enforcer.rs           # Cedar-style policy evaluation
│   │   ├── context.rs            # Dynamic context injection
│   │   ├── hot_reload.rs         # Live policy updates (arc-swap)
│   │   └── analyzer.rs           # Policy conflict detection
│   ├── audit/                    # Immutable audit logging
│   │   ├── flight_recorder.rs    # Shadow-mode recording
│   │   ├── replay.rs             # Cryptographic replay
│   │   ├── graphql.rs            # Query API
│   │   ├── otel.rs               # OpenTelemetry tracing
│   │   ├── streaming.rs          # Live event streaming
│   │   ├── s3_backend.rs         # Cloud archival
│   │   └── multi_region.rs       # Cross-region replication
│   ├── memory/                   # 3-tier memory system
│   │   ├── merkle_dag.rs         # Merkle DAG with rs_merkle
│   │   ├── episodic.rs           # Episode chain
│   │   ├── vector_store.rs       # Embedding search
│   │   ├── knowledge_graph.rs    # Entity-relationship graph
│   │   ├── time_travel.rs        # Snapshot/rollback
│   │   ├── sparse_merkle.rs      # Sparse Merkle proofs
│   │   └── secret_scrubber.rs    # Secret redaction
│   ├── sandbox/                  # WASM execution
│   │   ├── epoch_ticker.rs       # Cooperative preemption
│   │   ├── pooling.rs            # Memory pool allocator
│   │   ├── registry.rs           # Skill registry
│   │   ├── host_funcs.rs         # Host function bridge
│   │   └── marketplace.rs        # Skill marketplace
│   ├── reasoner/                 # Neuro-symbolic reasoning
│   │   ├── prm.rs                # Process Reward Model
│   │   ├── datalog.rs            # Datalog safety engine
│   │   ├── z3_verifier.rs        # SMT solver
│   │   ├── hybrid_loop.rs        # Neural + symbolic orchestration
│   │   ├── tree_search.rs        # MCTS Tree of Thoughts
│   │   └── prompt_injection.rs   # Injection detection
│   ├── llm/                      # LLM provider abstraction
│   │   ├── traits.rs             # LlmProvider trait
│   │   ├── litellm.rs            # LiteLLM client
│   │   └── mock.rs               # Mock for testing
│   ├── swarm/                    # Multi-agent coordination
│   │   ├── a2a.rs                # Agent-to-Agent protocol
│   │   ├── voting.rs             # Quadratic voting
│   │   ├── consensus.rs          # Consensus mechanisms
│   │   └── sycophancy.rs         # Groupthink detection
│   ├── integrations/             # Framework adapters
│   │   ├── langchain.rs          # LangChain middleware
│   │   ├── autogpt.rs            # AutoGPT adapter
│   │   └── mcp.rs                # MCP JSON-RPC server
│   ├── dashboard/                # Observability
│   │   ├── server.rs             # HTTP server
│   │   ├── metrics.rs            # Prometheus metrics
│   │   └── health.rs             # Health/readiness probes
│   ├── lib_integration.rs        # High-level VakRuntime API
│   ├── secrets.rs                # Secrets management
│   └── python.rs                 # PyO3 bindings (feature-gated)
│
├── agents/                       # Agent definitions (YAML)
│   ├── development/              # Code generation agents
│   └── runtime/                  # Runtime enforcement agents
│
├── policies/                     # ABAC policy files (YAML)
│   ├── default_policies.yaml     # Default deny rules
│   ├── admin/                    # Administrative policies
│   ├── data/                     # Data access policies
│   └── finance/                  # Financial operation policies
│
├── .github/skills/               # WASM skill modules
│   ├── calculator/               # Arithmetic skill
│   ├── crypto-hash/              # Hashing skill
│   ├── json-validator/           # JSON validation skill
│   ├── text-analyzer/            # Text analysis skill
│   └── regex-matcher/            # Pattern matching skill
│
├── python/                       # Python SDK
│   ├── vak/                      # Package (VakKernel, types, exceptions)
│   └── tests/                    # Python test suite
│
├── examples/                     # Usage examples (Rust + Python)
├── benches/                      # Criterion benchmarks
├── docs/                         # Additional documentation
├── k8s/                          # Kubernetes manifests
│   └── base/                     # Kustomize base (deployment, service, HPA, etc.)
├── helm/                         # Helm charts
│   └── vak/                      # VAK chart (Chart.yaml, values.yaml, templates/)
├── instructions/                 # Agent instruction files (YAML)
├── prompts/                      # LLM prompt templates (YAML)
└── protocols/                    # Communication protocol definitions
```

---

## Further Reading

- [README.md](README.md) -- Project overview and quick start
- [API.md](API.md) -- API reference documentation
- [CONTRIBUTING.md](CONTRIBUTING.md) -- Development workflow
- [CHANGELOG.md](CHANGELOG.md) -- Version history
- [docs/python-sdk.md](docs/python-sdk.md) -- Python SDK guide
