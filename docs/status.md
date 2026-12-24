# Status and roadmap

VAK 0.4.0 is the first public release, and it is alpha software. The request
path, policy, audit log and sandbox are built, tested through
`Kernel::execute`, and covered by CI. Several modules around that core are
research code: some are heuristics, some are stubs, and a few are known not to
deliver what their names suggest. This page says which is which.

It is kept in step with [`TODO.md`](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/TODO.md),
the working task list, and with the findings table in the
[design audit](architecture-v2.md#2-audit-claims-versus-code), which records
each problem with file and line evidence.

## How to read the labels

| Label | Meaning |
|---|---|
| **Stable** | On the request path, tested through `Kernel::execute`, and safe to rely on within an alpha release. |
| **Opt-in** | Built and tested, but off until you turn it on in configuration or with a Cargo feature. |
| **Heuristic** | Gives a useful signal, but no guarantee. Never the reason a call is allowed. |
| **Experimental** | Behind a feature flag that is off by default. Do not rely on it. |
| **Standalone** | Works as a library module, but `Kernel::execute` never calls it. |

## What ships in 0.4.0

### Core

| Component | State | Notes |
|---|---|---|
| Mediation pipeline (`Kernel::execute`) | Stable | Admit, budget, decide, guard, record, execute, record outcome, respond. [ADR 0003](adr/0003-admit-budget-record-outcome-pipeline-stages.md) |
| Agent registry, sessions, per-agent tool scope | Stable | `security.require_registered_agents` refuses unknown agents. |
| Per-agent rate limits | Stable | Token bucket, `security.max_requests_per_minute`. |
| Default-deny decisions | Stable | No matching rule means deny. A policy file that fails to load denies everything. |
| Tool blocklist | Stable | `security.blocked_tools` wins over every policy engine. [ADR 0017](adr/0017-blocked-tools-are-denied-whatever-decides-the-rest.md) |
| YAML policy rules | Stable | `permit`/`forbid` with conditions. See [Writing policies](policies.md). |
| Cedar policies | Opt-in | Feature `cedar`, `policy.format: cedar`. [ADR 0008](adr/0008-cedar-policies-through-the-cedar-policy-crate.md) |
| SymCC proofs about Cedar policy sets | Opt-in | Feature `cedar-analysis`, needs cvc5. [ADR 0009](adr/0009-symcc-proofs-about-cedar-policy-sets.md) |
| Audit log (RFC 9162 Merkle tree) | Stable | Memory, JSONL and SQLite adapters; inclusion and consistency proofs; Ed25519-signed tree heads. [ADR 0007](adr/0007-one-audit-path-for-mediated-actions.md) |
| Receipts | Stable | Every response carries both log positions and a signed head. |
| WASM sandbox | Stable | Wasmtime 51, Cranelift only, fuel and epoch limits, shared engine and module cache. [ADR 0004](adr/0004-shared-sandbox-runtime.md), [ADR 0010](adr/0010-wasmtime-49-cranelift-only.md) |
| Signed skills | Stable | Ed25519 over the module digest and manifest, checked against `security.trusted_skill_keys`. [ADR 0005](adr/0005-signed-skills-pinned-to-their-module.md) |
| Guard stage and `policy.min_assurance` | Stable | Guards can only narrow what policy allowed. [ADR 0013](adr/0013-guards-narrow-allowed-calls-and-policy-can-require-their-assurance.md) |
| Constitution guard | Opt-in | `policy.constitution: true`. A small fixed rule set; it denies or abstains, never passes. [ADR 0018](adr/0018-the-constitution-runs-as-an-enforced-guard-that-only-denies.md) |
| Datalog safety rules (Ascent) | Opt-in | Feature `reasoner`, `policy.datalog: true`. Denies or abstains; passes a call whose targets a permit covers, which meets an `enforced` floor. Refuses an agent's outbound calls after it read a sensitive file. Permits and facts are added in Rust. [ADR 0020](adr/0020-datalog-safety-rules-run-on-ascent-as-an-enforced-guard.md), [ADR 0022](adr/0022-the-datalog-guard-passes-what-a-permit-covers.md), [ADR 0023](adr/0023-datalog-rules-join-a-plans-steps-and-an-agents-earlier-reads.md) |
| Prompt-injection guard | Opt-in, heuristic | Feature `reasoner`, `policy.prompt_injection`. Regex patterns; denies or escalates, never passes. [ADR 0019](adr/0019-the-prompt-injection-detector-is-a-heuristic-guard-that-never-passes.md) |
| Information-flow labels | Opt-in | `policy.labels.enabled`. Per-agent labels that only rise; YAML and Cedar policies can read them. [ADR 0014](adr/0014-information-flow-labels-per-agent-that-only-rise.md) |

### Interfaces

| Component | State | Notes |
|---|---|---|
| Rust crate [`vak`](https://crates.io/crates/vak) | Stable | The library. |
| [`vak` command](cli.md) (crate `vak-cli`) | Stable | `run`, `check`, `audit verify`, `audit head`, `receipt verify`, `keygen`, `pubkey`, `mcp`. Prebuilt binaries on the GitHub release. |
| MCP server (`vak mcp`) | Stable | Every `execute_skill` call goes through `Kernel::execute`. Speaks MCP protocol `2024-11-05`. |
| Python SDK ([`verifiable-agent-kernel`](https://pypi.org/project/verifiable-agent-kernel/)) | Stable | abi3 wheels for Python 3.9 and up. `execute_tool` runs built-in tools and signed skills through `Kernel::execute`. |
| Docker image | Stable | Build it from the repository's `Dockerfile`. The release workflow can push it to GHCR, but no image is published yet. |

### Research modules

| Component | State | Notes |
|---|---|---|
| Process reward model scoring (PRM) | Heuristic, standalone | An LLM-as-judge prompt, not a trained model (finding R1). |
| Tree-of-thoughts search (MCTS) | Heuristic, standalone | Value-guided search, no rollouts (finding R2). |
| Z3 verification gateway | Standalone | Evaluates one concrete input; needs a `z3` binary on `PATH` (finding V2). For limits on a call's arguments, use `policy.argument_limits` instead, which needs no solver. |
| Argument limits for high-risk tools | On the call path | `policy.argument_limits` names a file of per-tool limits; `ArgumentLimitGuard` (feature `reasoner`, assurance `checked`) checks them in Rust and denies a call that breaks one or lacks a field one reads ([ADR 0025](adr/0025-high-risk-calls-are-checked-against-argument-limits-in-rust.md)). |
| Zero-knowledge proofs | Experimental | Feature `experimental-zk`. **Not a proof system**: any 64-character hex response verifies (finding V1). |
| Memory tiers (working, episodic, semantic) | Standalone | Episodic tier is Merkle-chained. Vector search is a brute-force scan; the HNSW and IVF options are not implemented (finding M1). |
| Sparse Merkle tree | Standalone | Fixed and tested ([ADR 0015](adr/0015-sparse-merkle-tree-derives-every-node-and-checks-proofs.md)), not on the request path. |
| Quorum approval for high-risk tools | On the call path, on `main` (unreleased) | `policy.quorum` lists voters' Ed25519 keys and the tools whose calls need their signed approval; `QuorumGuard` (feature `swarm`, assurance `checked`) runs a call once enough voters approved that exact call and spends their votes ([ADR 0026](adr/0026-high-risk-calls-can-wait-for-a-quorum-of-signed-votes.md)). |
| Swarm voting and consensus | Standalone | Unsigned single-round tally; not Byzantine fault tolerant (finding S1). For signed approval of calls, use `policy.quorum`. Sycophancy detection measures vote entropy only (S2). |
| A2A messaging | Standalone | An in-process message bus, not the A2A HTTP protocol; signatures are not set or checked (finding I2). |
| `SecretScrubber` | Standalone | Feature `secret-scrubbing`, off by default. Redacts correctly, but nothing in the kernel calls it: tool calls and the audit log aren't scrubbed. |
| S3 and multi-region audit archives | Works, tested against RustFS | Each flush stores one gzipped JSONL object, signed with AWS Signature V4, and keeps its buffer until every required region has it. `check_consistency` lists and reads every region back and compares entries by id and hash; it reads the whole archive, so it costs more as the archive grows. In active-passive and primary-only modes VAK writes only the primary, so the replicas show entries missing unless S3 replication copies them. Tested against AWS's signing examples, a local stand-in and RustFS in CI, not against AWS S3 itself (finding K12). |
| Skill marketplace installs | Verified | With signature checks on (the default), `install` writes only a manifest signed by a key in `trusted_keys` over the binary it downloaded, and the kernel checks it again at load ([ADR 0024](adr/0024-marketplace-installs-verify-the-publishers-signed-manifest.md)). Dependency ranges resolve to the highest version that isn't yanked. |
| Skill registry | Unreleased, tested | `vak registry` keeps a registry in a directory and serves it read-only over HTTP (feature `registry-server`); a version is published only if its named publisher signed it, and never replaced ([ADR 0027](adr/0027-a-skill-registry-accepts-only-packages-its-publishers-signed.md)). No reviews or ratings, no key rotation, and no hosted registry. |

## In development

The next work, in rough priority order. Each item is open in `TODO.md`.

1. **Information-flow labels, the rest of the design.** A model run of the
   AgentDojo harness: `benches/agentdojo/` already runs every suite through
   the kernel with a scripted agent that obeys every injection, and stops all
   of them (0% attack success, 5-70% utility), but only a real model's numbers
   compare with CaMeL and Progent. `Kernel::execute_held` holds a result and labels
   each call by the values it refers to (ADR 0028), from Rust, from Python
   with `execute_tool(..., hold=True)` and over MCP with `"hold": true`;
   policies can tell the agent's own label from its arguments' (ADR 0029);
   and `Kernel::retire_agent` frees a finished agent's label.
2. **Replace `chrono`.** It is flagged unmaintained (RUSTSEC-2026-0543).
   `cedar-policy` still depends on it, and VAK's public types use
   `chrono::DateTime`, so the switch is a breaking change for a later release.

### Further out

- A real zero-knowledge proof backend (for example arkworks or a zkVM).
- MCP protocol `2026-07-28` (stateless core, header routing, OAuth).
- Persistent tiles for the audit log, so it doesn't hold every entry in
  memory, and witness cosigning of tree heads.
- The WebAssembly Component Model for skills.
- A `vak check` mode that runs guards, and the `vak-guard` plugin that
  depends on it.
- CI checks that are required before a merge to `main`.

## Known limitations

These hold in 0.4.0 and on `main`.

- **The audit log grows without limit.** The kernel keeps every entry in
  memory as well as on disk, and reads the whole log back when it opens it, so
  memory use and start-up time grow with the log. Nothing rotates it:
  `audit.max_log_size_bytes` and `audit.retention_count` do nothing in 0.4.0
  and are refused on `main`. To start a new log, stop the kernel, keep the old
  file as evidence and point `audit.log_path` at a new one.
- **Some settings are accepted but unused.** `security.require_signed_requests`
  (refused on `main`), `audit.log_level`, `audit.include_bodies`, `policy.enable_caching`,
  `policy.cache_ttl_seconds` and the `resources` limits other than
  `max_memory_mb` change nothing yet. [Configuration](configuration.md) marks
  each one.
- **YAML rules can't read tool arguments.** They see the agent, the tool's
  name and attributes, and labels. Use Cedar for per-tool argument checks.
- **Python `calculator` and `from_config`, in 0.4.0.** `execute_tool` wraps
  every tool's arguments, so the built-in `calculator` and `data_processor`
  fail from Python. And a config file without `resources.max_memory_mb`
  refuses every call: set it to 128. Both are fixed on `main`.
- **`require_registered_agents` and the `vak` command.** The command
  registers no agents, so with this setting on it refuses every call.
- **`vak check` decides from the rules alone.** It doesn't run guards, so a
  call it allows can still be refused by a guard at `vak run`.

## On `main`, not yet released

These are merged and tested but came after 0.4.0, so the crates.io and PyPI
packages don't have them yet. They ship in the next release; the
`[Unreleased]` section of the [changelog](changelog.md) has the details.
This documentation is built from `main`, so pages that use them say so.

- `kernel.guard()` and `register_tool()` in the Python SDK, which put your own
  Python functions behind the kernel, and examples for LangGraph, the OpenAI
  Agents SDK and the Claude Agent SDK ([Agent frameworks](integrations.md)).
- The code auditor example now runs through the kernel: its file reads and
  findings are guarded tools, and the policy refuses its attempts to read
  `.env` or write files.
- `SecretScrubber` is behind a new `secret-scrubbing` feature, off by
  default, since nothing in the kernel calls it. Code that imports it from
  0.4.0 needs the feature turned on.
- Measured per-call overhead: about 30 µs for an allowed call with the log in
  memory, about 0.5 ms with the log flushed to disk
  ([details](performance-tuning.md#what-vak-costs-per-call)).
- `vak mcp --agent NAME` binds the server to one agent, so a client can't
  switch identity to reset its budget or drop its label. In 0.4.0 each call
  names its own agent.
- Two Python `execute_tool` calls at once no longer fail with "Already
  borrowed".
- Randomized tests and nightly fuzzing for everything a verifier reads:
  proofs, receipts, audit log files, MCP messages and YAML config.
- Per-call memory limits: `ToolRequest::with_memory_limit` in Rust and
  `memory_limit_bytes` in Python hold a WASM skill to a tighter limit than the
  kernel's. A skill's manifest `permissions.max_memory_mb` (64 MiB when unset)
  is now enforced too.
- Memory limits set by policy: a YAML `permit` rule's `memory_limit_bytes` or
  a Cedar policy's `@memory_limit_bytes` caps the calls it allows, and the
  smallest limit holds.
- Memory limits set by guards: a guard can answer `GuardVerdict::limit` to let
  a call through under a memory limit.
- Memory limits in configuration: `security.tool_memory_limit_bytes` (Python:
  `SecurityConfig.tool_memory_limits`) caps a skill's memory by tool pattern,
  under any policy.
- `serde_yaml` replaced with `serde-saphyr`.
- Each audit entry for a tool call names the call: its request id and a
  SHA-256 of its arguments, so you can show which call was approved without
  the log holding the arguments. In Python they are
  `entry.details["request_id"]` and `entry.details["arguments_sha256"]`.
- Refusals by argument limits and Datalog rules no longer quote argument
  values, which the log then kept.

## Reporting problems

Open an issue on [GitHub](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/issues).
Report security problems privately, as the
[security policy](security-policy.md) describes.
