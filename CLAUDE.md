# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

VAK (Verifiable Agent Kernel) is a Rust crate that acts as an OS-like "kernel" for AI agents: it sits between LLM-based agents and the external world, intercepting every tool call to enforce ABAC policy, log to a hash-chained audit trail, and (optionally) run untrusted tool code in a WASM sandbox. `#![deny(unsafe_code)]` applies crate-wide — all logic is safe Rust.

Full details: [ARCHITECTURE.md](ARCHITECTURE.md) (module reference, data flow, deployment) and [API.md](API.md) (API reference). Read these before making non-trivial changes — they are kept current and this file intentionally does not duplicate them.

[docs/architecture-v2.md](docs/architecture-v2.md) records which modules are stubs, heuristics or unsound (with file:line evidence), the research each subsystem should rest on, and the phased migration plan. Check it before extending a module under `reasoner/`, `memory/`, `swarm/` or `integrations/`, and update its findings table when you fix one.

## Common commands

```bash
# Build
cargo build --release              # release build (default features: core + wasm + memory)
cargo build --features full        # everything except the Python bindings
cargo build --no-default-features  # the trusted core alone (no Wasmtime)
make skills                        # build, package (and with SKILL_KEY=file, sign) the WASM skills into target/skills

# Test: modules outside the core are features (docs/adr/0006); use `full`
# or their tests don't compile in.
cargo test --features full                           # all Rust tests
cargo test --no-default-features                     # the core alone (make test-core)
cargo test --lib --features full                     # unit tests only (fast)
cargo test --test '*' --features full --verbose      # integration tests only
cargo test --features full <test_name>               # run a single test by name (substring match)
cargo test --package vak --lib policy                # tests in one module
cargo test --test integration_root test_stress --features full -- --test-threads=1  # stress tests
PROPTEST_CASES=512 cargo test --test property_tests --features full   # property-based tests, extended cases
python -m pytest python/tests/ -v                     # Python SDK tests

# Cedar policy proofs (docs/adr/0009) need cvc5 1.3.1: set CVC5 or put it on PATH.
# Tests that run the solver are #[ignore]d without it; CI runs them.
cargo test --features full --test cedar_properties -- --include-ignored
cargo run --example cedar_check --features cedar-analysis -- \
  --policies policies/cedar --properties policies/cedar/properties
cargo bench                                           # benchmarks (Criterion)

# Lint / format
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy -- -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic  # security-focused

# Coverage: cargo-llvm-cov (docs/adr/0012), not tarpaulin; needs
# `cargo install cargo-llvm-cov` and `rustup component add llvm-tools-preview`
make coverage         # run the tests with coverage; HTML and Cobertura reports in coverage/
make coverage-check   # the same, then fail under 80% line coverage (the CI gate)

# Security
cargo audit --deny warnings
cargo deny check

# Makefile shortcuts (mirrors the above)
make lint / make test / make test-all / make coverage-check / make security / make perf
```

Building the Python SDK locally uses `maturin` (`pip install -e ./python` or `make python`), driven by `pyproject.toml`'s `[tool.maturin]` config (feature `python`, module `vak._vak_native`).

## Architecture (essentials)

Features: the trusted core (`kernel`, `policy`, `audit`, `secrets`, `lib_integration`) is always built. `wasm` (sandbox, skills) and `memory` (with `llm`) are on by default; `reasoner`, `experimental-zk`, `swarm`, `integrations`, `dashboard`, `legacy-tools`, `cedar`, `cedar-analysis`, `registry-server` (serves a skill registry over HTTP) and `python` are off. `full` is everything but `python`. Code in the core must not import a feature-gated module; gate the importing code instead.

VAK is a Cargo workspace: the root crate (`vak`) plus WASM skill crates under `.github/skills/*` (`calculator`, `crypto-hasher`, `json-validator`, `text-analyzer`, `regex-matcher`) as workspace members. Build skills with `cargo build -p <skill> --target wasm32-unknown-unknown --release`.

Request lifecycle (`Kernel::execute`, docs/adr/0003): admit (agent registry, session, scope) → budget → labels (with `policy.labels.enabled`, the arguments get the agent's context label; docs/adr/0014) → policy decision point (default-deny) → guards (zero or more, each with an assurance level; `policy.min_assurance` can require one to pass; docs/adr/0013) → audit (decision recorded before execution) → dispatcher (built-in, host handler or WASM sandbox) → outcome recorded → `ToolResponse` with a receipt. With `policy.constitution` the constitution runs as the first guard, `ConstitutionGuard`, which denies or abstains and never passes (docs/adr/0018). `reasoner::PromptInjectionGuard` (feature `reasoner`, added with `KernelBuilder::with_guard`) runs the regex detector as a heuristic guard that never passes (docs/adr/0019). `reasoner::DatalogGuard` runs the Datalog safety rules, an Ascent program, as an enforced guard that never passes (docs/adr/0020). The rest of the reasoner (PRM, Z3) is not on this path.

Core modules under `src/`:

| Module | Responsibility |
|---|---|
| `kernel/` | Orchestration: `Kernel` struct, request dispatch, `AgentId`/`SessionId`/`AuditId` (UUIDv7), `PolicyDecision`, rate limiting, guards (`guard.rs`), information-flow labels (`ifc.rs`), constitution (immutable safety principles; on the request path as `ConstitutionGuard`, ADR 0018) |
| `policy/` | ABAC engine — Cedar-style YAML rules, hot-reload via `arc-swap`, conflict analysis; real Cedar (`policy::cedar`, feature `cedar`, `policy.format: cedar`; schema and ported policies in `policies/cedar/`, ADR 0008); SymCC proofs of policy-set properties and checked reloads (`policy::cedar::analysis`, feature `cedar-analysis`, ADR 0009) |
| `audit/` | RFC 9162 transparency log behind the kernel's `AuditLog` port (adapters in `kernel/audit_log.rs`: memory, JSONL, SQLite; the one audit path, ADR 0007); standalone hash-chained `AuditLogger`, Ed25519 signing, flight recorder (shadow mode), replay, S3/multi-region backends (uploads not implemented; they fail closed, finding K12) |
| `memory/` | Three-tier memory: working (hot) / episodic (warm, Merkle chain via `rs_merkle`) / semantic (cold, knowledge graph + vector store); time-travel rollback by hash |
| `sandbox/` | WASM execution (Wasmtime 51.x), fuel metering, epoch-based preemption, pooling allocator, skill registry/marketplace (a registry store and, with `registry-server`, its HTTP server), verified publishers |
| `reasoner/` | PRM scoring, Datalog safety rules (an Ascent program, and its enforced guard, ADR 0020), Z3 SMT verification, MCTS tree-of-thoughts, a ZK proof sketch (`experimental-zk`, not sound), prompt-injection detection (and its heuristic guard, ADR 0019), PRM fine-tuning toolkit |
| `llm/` | Provider-agnostic `LlmProvider` trait; LiteLLM client, mock provider for tests |
| `swarm/` | Multi-agent A2A protocol, quadratic voting, consensus, sycophancy detection |
| `integrations/` | LangChain / AutoGPT adapters, MCP JSON-RPC server |
| `dashboard/` | HTTP metrics/health endpoints |
| `lib_integration.rs` | High-level `VakRuntime`/`VakAgent` builder API for embedding VAK in apps |
| `secrets.rs` | Pluggable `SecretsProvider` (env/file/in-memory) with caching and rotation |
| `python.rs` | PyO3 bindings, feature-gated behind `python` |

Any tool name not matching a built-in (`echo`, `calculator`, `data_processor`, `system_info`) dispatches to the WASM skill registry.

## Key invariants (do not violate silently)

- **Default deny**: no matching policy rule = inadmissible. Never make an action fall through to allow.
- **Blocked means blocked**: a tool in `security.blocked_tools` is denied before any decision point is asked, whatever engine or embedder decides the rest (docs/adr/0017). Don't remove the `Blocklist` wrapper as redundant.
- **No fake success**: a tool that doesn't exist or didn't run is an error (`ToolNotFound`, `ToolExecutionFailed`), never a success response.
- **Policy is a port**: the kernel decides through `kernel::ports::PolicyDecisionPoint`; add policy logic in an implementation of it (see `kernel::pdp`), not inline in `Kernel`.
- **Guards only narrow**: extra checks on allowed calls are `kernel::ports::Guard` implementations, not inline in `Kernel`. A guard can refuse what the policy allowed, never allow what it denied; a guard that fails denies; only a guard's `Pass` counts toward `policy.min_assurance` (docs/adr/0013).
- **Labels only rise**: an agent's context label (docs/adr/0014) is the join of everything returned to it and everything it declared. Nothing lowers it: not a declared label, a new or ended session, nor a failed tool. Tools with no source label are untrusted unless built-in. A policy rule that reads labels must fail closed when they're absent.
- **Audit before execution**: the audit logger records the decision before the tool runs, not after.
- **WASM isolation**: untrusted/skill code must run inside the sandbox, never inline in the kernel.
- **Panic boundary**: host functions catch panics at the WASM/host boundary; the kernel must never crash from sandboxed code.
- **No `unsafe`**: crate-wide `#![deny(unsafe_code)]`. Don't introduce `unwrap()`/`expect()`/`panic!()` in production paths — this is enforced by the security-focused clippy lint set.

## Policies and configuration

Example ABAC policies live under `policies/` (`admin/`, `data/`, `finance/`, `tests/`) as YAML with `id`, `effect`, `patterns` (actions/resources with glob support), `conditions` (operators: `Equals`, `NotEquals`, `LessThan`, `GreaterThan`, `In`, `Contains`, `StartsWith`, `EndsWith`, `Matches`), and `priority`. Cedar policies (`policy.format: cedar`) live under `policies/cedar/`: the kernel's schema `vak.cedarschema`, the port of the default tool rules `default.cedar`, `properties/` (ceilings and floors SymCC proves about them; never load these as policies), and `examples/` (typed tool arguments, and a labels schema whose policies read information-flow labels, ADR 0016; each with its properties). Agent definitions (dev-time code-gen agents vs. runtime enforcement agents) live under `agents/`; system instructions under `instructions/`; prompt templates under `prompts/`; protocol schemas under `protocols/`.

## Testing conventions

Unit tests live in `#[cfg(test)] mod tests` next to the code; integration tests live in `tests/integration/`; property tests in `tests/property_tests.rs`. New code needs tests and should hold the 80% coverage floor enforced by `make coverage-check`. Rust commits should follow Conventional Commits (`feat(scope): ...`, `fix(scope): ...`, etc. — see [CONTRIBUTING.md](CONTRIBUTING.md)).

## Neon (database for VAK Cloud)

The VAK Cloud waitlist uses a Neon Postgres database named `VAK`, created through Vercel Storage. Agent tooling for it is checked in: `.mcp.json` adds Neon's hosted MCP server (`https://mcp.neon.tech/mcp`, signs in with OAuth on first use) and `.claude/skills/` holds Neon's `neon` and `neon-postgres` skills (pinned in `skills-lock.json`; refresh with `neon skills update`). The Neon CLI is the npm package `neon`.

- Auth is the maintainer's: an OAuth sign-in, or `NEON_API_KEY` set as an environment secret. Never paste keys or connection strings into chat, commits or logs.
- Connection strings live in Vercel env vars (the waitlist function in `site/waitlist/db.js` reads `VAK_DATABASE_URL`, falling back to `DATABASE_URL`/`POSTGRES_URL`) or a local `.env` (git-ignored). Don't commit them.
- The Rust crate doesn't depend on Neon; don't add `neon.ts` or Neon npm packages to the repo root.
