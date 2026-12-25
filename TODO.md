# VAK Implementation TODO

> **Project:** Verifiable Agent Kernel (VAK) / Exo-Cortex
> **Rewritten:** 2026-08-16, replacing a tracker that marked 90/90 items "complete"
> while `tests/integration_root.rs` did not compile and the kernel's request path
> called none of the policy engine, reasoner, memory fabric, or swarm modules.

## How this list is scoped

Every item below was verified by reading the call path, not by confirming a file
exists. The completion bar is:

**A feature is not done until a test drives it through `Kernel::execute`.**

Applying that bar retroactively reclassified most of the previous roadmap. See the
audit report (linked from project memory) for the full finding-by-finding evidence.
Do not restore "100% complete" language until every item in this file is closed —
that language is exactly how the gap went unnoticed for thirteen sprints.

---

## Done (verified, not just present)

- [x] The sparse Merkle tree (`docs/adr/0015`, finding V4). Every node is
      derived from its real children, and the root matches a from-scratch
      reference. Proofs are checked against the key, not trusted, so a present
      key can't be proved absent. A shallow tree refuses a shared position, and
      an import checks its root. The tree isn't on `Kernel::execute`'s path, so
      its tests are unit tests (`src/memory/sparse_merkle.rs`).

- [x] Information-flow labels (`docs/adr/0014`), driven through `Kernel::execute`
      and `Kernel::execute_labeled` in `tests/ifc_labels.rs`. With
      `policy.labels.enabled`:
      - each agent has a context label that only rises. A new session doesn't
        clear it, and a declared label can't lower it;
      - results are labelled with their tool's source label and their arguments'
        label, and unlisted tools are untrusted;
      - YAML policies and guards read the arguments' label;
      - decision and outcome entries record the labels, and old logs still
        verify.

- [x] The Guard stage (`docs/adr/0013`), driven through `Kernel::execute` in
      `tests/guard_port.rs`. The `Guard` port has four assurance levels. Guards
      added with `KernelBuilder::with_guard` run on calls the policy allowed:
      - a deny or an escalation from any guard refuses the call, as does a guard
        that panics or overruns;
      - `policy.min_assurance` requires a guard of some level to *pass* a tool's
        calls, and the policy's own allow doesn't count;
      - the decision's audit entry records every verdict, and old logs still
        verify.
      Adapters (the constitution, the prompt-injection detector) are separate
      items below.

- [x] Audit entries commit to the decision and the predecessor hash; tampering,
      reordering and deletion are all now detected — `AuditEntry::verify_chain`
      (`src/kernel/types.rs`, `tests/audit_chain_integrity.rs`)
- [x] `Kernel::execute` denies by default when no rule matches, instead of
      always returning `Allow` (`src/kernel/mod.rs`)
- [x] Denied requests are audited, not just successful ones
- [x] WASM skill registry resolves `.github/skills/` (was hardcoded to a
      nonexistent `skills/` directory)
- [x] `CedarEnforcer` is wired into `Kernel::execute` via `policy.policy_paths`;
      a `ToolRequest` becomes a real `Principal`/`Action`/`Resource` triple
      checked against policy files — see `docs/adr/0001` (`src/kernel/mod.rs`,
      `tests/policy_enforcement.rs`)
- [x] Policy rule `conditions` are evaluated instead of parsed-and-discarded;
      the kernel supplies the attributes conditions read (`src/policy/enforcer.rs`)
- [x] `tests/integration_root.rs` compiles and its 143 tests actually run
      (was broken by a `JoinHandle<u32>`/`JoinHandle<()>` mismatch, silently
      making the whole target un-buildable)
- [x] `cargo clippy --all-targets` and `cargo test --doc` pass with zero errors
      (five pre-existing failures fixed: a bad doctest, a stale PyO3 API call,
      three `3.14`-as-π lint hits)
- [x] Dead, never-compiled `src/kernel/kernel.rs` (427 lines, not a declared
      module) removed
- [x] `CONTEXT.md` and `docs/adr/` established as the place decisions get
      recorded, so the next drift is visible in a diff instead of silent
- [x] `sandbox::async_host` denies when its enforcer can't be built, instead of
      falling back to `CedarEnforcer::new_permissive()`
      (`test_enforcer_construction_failure_denies`)
- [x] SymCC proofs (`docs/adr/0009`, feature `cedar-analysis`): properties written in
      Cedar (ceilings, floors) proven over every request the schema admits, plus
      never-errors for each policy, with confirmed counterexamples; `cedar_check` for CI;
      CI installs cvc5 and proves the shipped policies. `CedarPolicy` hot-reloads, and
      `reload_checked` refuses a set that breaks a property or widens access. It found the
      payments example letting a finance agent use a blocked tool
- [x] Real Cedar (`docs/adr/0008`, feature `cedar`): `policy.format: cedar` decides
      with the `cedar-policy` crate against a schema for VAK's agents, tools and
      per-tool actions (typed arguments). Policies are validated at load, and a call
      that doesn't match the schema, or on which any policy errors, is denied.
      `policies/cedar/default.cedar` ports the default tool rules;
      `tests/cedar_policy.rs` shows it decides like the YAML original
- [x] One audit path (`docs/adr/0007`): the `AuditLog` port records everything the
      kernel mediates; `SqliteAuditLog` (`audit.format: sqlite`) is its durable,
      queryable adapter and refuses a database that doesn't verify; durable appends
      finish even if the caller stops waiting. `AuditLogger` hashes every field
      length-prefixed, `metadata` included (K7), returns write failures as errors, and
      stays verifiable across rotation. `tests/audit_path.rs` drives it through
      `Kernel::execute`
- [x] Feature gates (`docs/adr/0006`): the trusted core builds and tests alone with
      `--no-default-features` (no Wasmtime); `reasoner`, `experimental-zk`, `swarm`,
      `integrations`, `dashboard`, `legacy-tools` and `python` are off by default;
      `--features full` is what CI tests, plus a core-only job
- [x] Signed skills (`docs/adr/0005`): Ed25519 over the module digest and manifest,
      verified against `security.trusted_skill_keys`, unsigned skills refused by default,
      each skill pinned to the module it was verified with, the module digest recorded in
      the outcome leaf. `tests/signed_skills.rs` also meets the Phase 1 exit criterion
      (sign, load, execute, prove both leaves after a restart)
- [x] Shared WASM runtime (`docs/adr/0004`): one engine and a SHA-256-keyed module
      cache per kernel (injectable, so kernels can share), one epoch ticker thread that
      parks while idle, skills run on `spawn_blocking`, skill output bounds-checked.
      `tests/wasm_skills.rs` runs a real module through `Kernel::execute`, including a
      spinning skill on a single-threaded runtime that must not stall other requests
- [x] Mediation pipeline stages from `docs/adr/0003`, all driven through
      `Kernel::execute` in `tests/mediation_pipeline.rs`: Admit (agent registry,
      suspension, session binding, per-agent tool scope moved out of `VakAgent`),
      Budget (`security.enable_rate_limiting` is now enforced), principal attributes
      from the agent record instead of a constant `internal = true`, the `AuditLog`
      port with a durable JSONL adapter (`audit.log_path`), outcome leaves, and
      receipts on `ToolResponse`

---

## P0 — Security: still fails open

- [x] **Upgrade Wasmtime past its advisories** (finding K11 in
      `docs/architecture-v2.md`, ADR 0010). Wasmtime 49.0.2 with default features
      off: Cranelift only, no Winch, component model, GC or WASI. PyO3 0.29.
      `tests/sandbox_escapes.rs` drives each advisory's escape path through
      `Kernel::execute`, tables are capped at 10,000 elements, and `cargo deny check`
      passes. MSRV 1.96. *Since:* Wasmtime 51.0.1 for RUSTSEC-2026-0633 to 0648, MSRV 1.97.

- [x] **ZK proofs are not zero-knowledge.** Option (b): `reasoner::zk_proof` is
      behind `experimental-zk`, off by default, and every document that described it
      (README, ARCHITECTURE.md, API.md, CLAUDE.md, the security-hardening and
      migration guides) now says it is not a proof system and that any 64-character
      hex string verifies. The module keeps its name. A real backend (arkworks,
      bellman) remains option (a), a project of its own; until then
      `ZkVerifier::verify` still returns `valid: true` for forged proofs, so nothing
      may rely on it.
---

## P1 — Wire the rest of the vision into the kernel

Each of these exists as a well-tested standalone module. None of them sit on the
request path. In order of leverage:

- [x] **Delegate kernel auditing to `AuditLogger`, backed by `MerkleDag`.**
      *Superseded (ADR 0002, 0003, 0007):* the kernel records through the `AuditLog`
      port over an RFC 9162 tree, with receipts, inclusion proofs for any decision,
      and memory, JSONL and SQLite adapters. `AuditLogger` stays a standalone event
      log; it was not made the kernel's.

- [x] **Guard adapters for the constitution and the reasoner.** The Guard port
      (ADR 0013) has three adapters, built in this order:
      1. [x] **`ConstitutionalEngine`, as an Enforced guard in the core**
         (ADR 0018): `ConstitutionGuard`, turned on by `policy.constitution`.
         It abstains, never passes; evaluates `PrePolicy`, `PreExecution` and
         `All` rules; always supplies `resource`. `Exists` resolves dotted
         paths, and the hash covers every rule field.
      2. [x] **`PromptInjectionDetector`, as a Heuristic guard behind
         `reasoner`** (ADR 0019): `PromptInjectionGuard`, added with
         `KernelBuilder::with_guard`. It denies at block level, escalates at
         review level, abstains otherwise, and never passes. It reads the
         decoded argument strings, keys included, and denies arguments too
         long to read. Truncation cuts at a character boundary, and an
         allowlisted span exempts only the matches it contains (finding R6).
         `policy.prompt_injection` turns it on for `Kernel::new` and
         config-file users (ADR 0021).
      3. [x] **Datalog on Ascent (V3)**, as an Enforced guard (ADR 0020):
         `DatalogGuard`. The built-in rules (ten since ADR 0023) are an Ascent program
         (recursion, stratified negation, a `max` aggregate). Endpoints match
         by host and path, and restricted tools by leading words. It denies a
         call whose target it can't read. `policy.datalog` turns it on
         from configuration (ADR 0021); mapping tools to actions still
         needs the builder.
      4. [x] **A `permitted` relation, so the Datalog guard can pass**
         (ADR 0022). `Fact::Permitted` lets an action reach a path, an
         endpoint or an exact command, for one agent or all. A call whose
         every target is permitted, and which breaks no rule, passes, so an
         `enforced` floor can be met by a shipped guard. A permit never
         overrides a rule.
      5. [x] **Rules over a plan's actions** (ADR 0023). `verify_plan` runs the
         program once over every step, and rule 10 refuses a network call
         after a step, or an earlier call through the guard, read a
         sensitive file, unless the endpoint is internal. Rule 3 honours a
         `read_sensitive` capability.

      The constitution and prompt-injection guards never pass, and the
      Datalog guard passes only what a permit covers. The Python
      SDK and `VakRuntime` build kernels with `Kernel::new`: they can turn the three
      built-in guards on from configuration (ADR 0021), but can't add their own.
      (The published 0.5.0 wheel had only the constitution guard; the others
      are in the wheel from 0.5.1.)
      Any floor in their config file therefore refuses every matching call.
- [ ] **Information-flow labels, the rest of §4.4.** Slice 2d (ADR 0014) tracks
      labels and gives them to YAML policies and guards, and Cedar policies read
      them when the schema declares them (ADR 0016). Still to do, in order:
      1. ~~**The Python binding declares and reads labels.**~~ Done:
         `execute_tool(..., label=...)` declares one and `ToolResponse.label`
         is the result's, and `PolicyConfig(labels=LabelConfig(...))` turns
         labels on from the SDK.
      2. ~~**Value handles.**~~ Done in Rust (ADR 0028): `Kernel::execute_held`
         keeps a result and returns `{"$vak_handle": id}`; a handle in a later
         call's arguments is resolved, and labels them with the agent's context
         joined with the values they refer to. `read_handle` and
         `release_handle`. In Python, `execute_tool(..., hold=True)`,
         `read_handle` and `release_handle`, and over MCP `execute_skill`
         with `"hold": true` and the `read_handle` and `release_handle`
         tools. Policies read the agent's own label apart from its arguments'
         (ADR 0029): YAML `context.agent_*`, Cedar `context.agent_labels`.
      3. ~~**The AgentDojo harness.**~~ Done: `benches/agentdojo/` runs all
         four suites with every tool call through the kernel. A scripted agent
         that obeys every injection gets 0% attack success under
         `policy.yaml`, at 5-70% utility. Still open: a model run, which
         costs API money, to check Phase 2's exit criterion against CaMeL
         and Progent.
      4. ~~**MCP agent identity.**~~ Done: the agent is bound to the server
         (`create_vak_mcp_server_for_agent`, `vak mcp --agent`), and a call
         that names another agent is refused.
      5. ~~**Labels are never forgotten.**~~ Done: `Kernel::retire_agent` frees
         an agent's label and sessions and refuses its later calls, keeping
         only its ID. The Python SDK retires an agent it unregisters or
         replaces.
- [x] **S3 archives (finding K12).** Done: `S3AuditBackend` and
      `MultiRegionS3Backend` sign each PutObject with AWS Signature V4
      (`src/audit/sigv4.rs`), keep entries buffered until a region stores
      them, and the synchronous `flush()` uploads. `check_consistency` lists
      and reads every region back and compares entries by id and hash
      (`consistency_report` says what is missing or conflicting). CI's
      `s3-compat` job runs the backend against RustFS, since MinIO no longer
      publishes images.
- [x] **Verified marketplace installs (finding K14).** Done
      (docs/adr/0024): with `verify_signatures`, `install` checks the
      publisher's signed manifest against `trusted_keys` and writes it as
      delivered, so the skill gets the permissions its publisher signed; the
      registry's `required_permissions` list grants nothing. A dependency's
      `version_req` is a Cargo-style range, resolved to the highest listed
      version that isn't yanked.
- [x] **A skill registry to install from.** Done (docs/adr/0027):
      `RegistryStore` (`src/sandbox/marketplace_registry.rs`) keeps a registry
      in a directory and publishes a version only if the publisher it names
      signed the package, never replacing one; `marketplace_server::serve`
      (feature `registry-server`) serves it read-only over the HTTP API
      `MarketplaceClient` speaks. `vak registry` keeps and serves one, and
      `vak skill package/search/install` packages and installs.
      `tests/skill_marketplace.rs` and `cli/tests/registry.rs` publish, serve,
      install and run a skill through it. Still missing: reviews and ratings,
      publisher key rotation, and a hosted registry (there is no
      default `registry_url`).
- [x] **Gate high-risk actions on the neuro-symbolic reasoner.** Done
      (docs/adr/0025): a tool is high-risk when `policy.argument_limits` lists
      it, and `ArgumentLimitGuard` checks its arguments against the listed
      limits in Rust with `ConstraintVerifier`, after the Datalog guard. A
      pass is `checked`, so `min_assurance: {tool: checked}` makes a call run
      only if its limits held. No `z3` binary is needed: the arguments are
      concrete values, so this is evaluation, not proof. The PRM (an LLM
      judge) and the Z3 gateway stay off the call path; finding V2 is still
      open for the gateway.

- [x] **Ship the WASM skills for real.** Each of the five crates under
      `.github/skills/` has a `skill.yaml.in` template. `make skills` builds them
      to `wasm32-unknown-unknown`, then `examples/package_skills.rs` (built on
      `vak::sandbox::packaging::package_skill`) writes `target/skills/<name>/`
      with the module and its manifest, signed when `SKILL_KEY` is set. Point
      `security.skills_path` there. `tests/shipped_skills.rs` packages, signs
      and runs all five through `Kernel::execute`, and CI's WASM job runs it.

- [x] **Swarm consensus is unreachable from the kernel.** Done (ADR 0026):
      `policy.quorum` names voters with Ed25519 keys and the tools whose calls
      need their signed approval. `QuorumGuard` (feature `swarm`, `checked`)
      passes a call once enough voters signed an approval of that exact call,
      spends the approvals, and refuses it until then; votes go through
      `Kernel::submit_quorum_vote` and are recorded in the audit log.
      `tests/quorum.rs`. The rest of `src/swarm/` (quadratic voting,
      `BftConsensus`, sycophancy detection) stays a standalone library.

---

## P2 — Fix the parts that mislead adopters

- [x] **`SecretScrubber` doesn't redact values under sensitive keys.**
      `scrub_json` and `scrub_map` now redact whole any value under a key in
      `SENSITIVE_KEYS`, matched as a whole key, ignoring case. "author" and
      "max_tokens" keep their values. Nothing on the kernel's path calls the
      scrubber yet.

- [x] **`SecretScrubber` is fixed but nothing calls it.** It redacts correctly
      now, but nothing in the kernel, the audit path or the memory tiers uses
      it, so it protects nothing. Not to be decided as a side effect of other
      work; two options:
      - **Wire it into the audit path.** Scrub tool parameters and results
        before they are hashed into audit entries (and receipts). This changes
        what the transparency log commits to: a redacted value can't be
        re-verified against the original, so it needs an ADR on what the log
        attests, and probably a choice per field (redact vs. commit to a
        salted hash).
      - **Gate it behind a feature flag** (e.g. `secret-scrubbing`, off by
        default), so it isn't exported as if it were active, until there is a
        caller. Cheaper, and honest about its status.
      *Decided (Dec 12): gated.* It is behind `secret-scrubbing`, off by
      default and in `full`. Wiring it into the audit path is still open and
      still needs the ADR above before anything on the kernel's path calls it.

- [x] **MCP `execute_skill` reports success without running anything** (finding I3
      in `docs/architecture-v2.md`). It now runs every call through
      `Kernel::execute` on the kernel `create_vak_mcp_server` is given; a refused,
      unknown or failed skill is an error result.

- [x] **The Python SDK's native `Kernel` is not the kernel** (finding I4, ADR
      0011). Every SDK answer about policy, tools, skills or the audit log comes
      from the Rust kernel; methods with no kernel equivalent are removed;
      without the native module those methods raise. The whole Python suite runs
      against the native module in CI.

- [x] **Per-call memory limits.** `ToolRequest::memory_limit_bytes` holds a
      WASM skill to the smallest of the call's, the kernel's and its
      manifest's limits, and the Python binding passes it. Built-ins and
      handlers run in-process, so a call to one with a limit is refused.

- [x] **Limits set by policy.** `PolicyDecision::Allow` carries a
      `memory_limit_bytes`, set by a YAML permit rule's `memory_limit_bytes`
      or a Cedar policy's `@memory_limit_bytes`; the smallest holds.
      `tests/policy_memory_limits.rs`.

- [x] **Limits set by guards.** `GuardVerdict::Limit` lets a call through
      under a memory limit; the smallest of every guard's, the policy's and
      the call's holds. `tests/guard_memory_limits.rs`.

- [x] **Limits from configuration.** `security.tool_memory_limit_bytes`
      caps a skill's memory by tool pattern under any policy.
      `tests/config_memory_limits.rs`.

- [x] **Python SDK silently substitutes a fake kernel.** `VakKernel` falls back
      to `_StubKernel` — a pure-Python in-memory imitation with no policy
      enforcement and no real audit chain — whenever the PyO3 extension isn't
      built, which is the default result of `pip install -e ./python`.
      *Fixed (ADR 0011, SDK 1.0):* the stub is deleted, not made opt-in. Without
      the native module, methods that need the kernel raise `VakError` and
      `execute_tool` raises `ToolExecutionError`.

- [x] **The flagship MVP demo doesn't use VAK.** `examples/code_auditor_python.py`
      — the Autonomous Code Auditor named in the vision as *the* MVP — used
      `hashlib` and `re` directly and imported nothing from `vak`.
      *Fixed:* rewritten against the Python SDK. Every file access and finding
      is a guarded tool that runs through `Kernel::execute`; the policy refuses
      `read_file` and `write_file`, and the demo prints the chain check, Merkle
      root and signed tree head. `python/tests/test_examples.py` runs it against
      the native module. The checks are still regular expressions, standing in
      for a model.

- [x] **README quick-start does not compile.** The example now uses the current
      API (`Kernel::new`, `get_audit_log()`), and `src/lib.rs` includes the README
      as doctests (`ReadmeDoctests`), so `cargo test --doc` compiles and runs it.
---

## P3 — Process, so this doesn't happen again

- [ ] **Replace `chrono`.** RUSTSEC-2026-0543 marks it unmaintained (no known
      vulnerability). `cedar-policy` depends on it, so dropping it from VAK's
      own code would not clear the advisory; `deny.toml` and
      `.cargo/audit.toml` ignore it until Cedar moves off it. VAK's public
      types use `chrono::DateTime`, so switching them is a breaking change
      best made in the same release.

- [x] **Replace `serde_yaml`.** Replaced with `serde-saphyr`, a maintained
      YAML parser written in safe Rust, which drops `unsafe-libyaml`
      (RUSTSEC-2024-0449) and its ignore.

- [x] **Wire `cargo test` and `cargo clippy --all-targets --all-features` into
      a CI gate that actually blocks merges.** `main` has branch protection:
      a pull request merges only when the required checks pass (Rust stable and
      1.97, Python 3.12, Clippy, cargo-audit, cargo-deny) and the branch is up
      to date.
- [x] **Coverage slice: reach the 80% line floor.** Line coverage is 83.18%
      (42,881 of 51,551 lines, measured at `0e62907`), over the floor, which
      stays at 80%; the Code Coverage job runs under cargo-llvm-cov (ADR 0012).
      Every module in the order is over 80% too, each taken there one commit
      at a time:
      1. [x] **`audit`**, TCB-critical: 71.1% to 86.8%. Writing its tests
         found seven bugs, each fixed in its own commit:
         - V6: the flight recorder never recomputed hashes, and failed every
           trace after the first;
         - K12: the S3 and multi-region backends simulated uploads and
           dropped entries;
         - I5: stream subscribers never received anything;
         - I6: traceparent wasn't validated, a refused OTLP export counted as
           sent, and the exported macros didn't compile;
         - file rotation overwrote a rotated file;
         - V7: verify_signatures passed unsigned entries.
      2. [x] **`sandbox`**, security-critical: 71.2% to 95.8%. Writing its
         tests found bugs in seven files, each fixed in its own commit:
         - K13: a guest could panic the host through a negative pointer, and
           `fs_read`/`fs_write` faked success;
         - R5: `vak.verify_plan` failed open five ways (stateless approvals,
           risk-only denials read as allowed, unclamped confidence, the
           wrong agent, a no-op risk score);
         - K14: the marketplace trusted the registry with paths, hashes,
           manifests and signatures;
         - K15: async host operations were checked as given and run as given,
           so `..`, user info and redirects escaped their policy;
         - K16: the pool could be overfilled or bricked, and execution limits
           were skipped silently;
         - K17: the publisher registry believed what publishers claimed.
      3. [x] **`memory`**: 79.5% to 86.5%. Writing its tests found bugs in
         four files, each fixed in its own commit:
         - M3: time-travel checkpoints hashed their fields unseparated and
           chained parent IDs, import trusted what it loaded, and a parent
           cycle looped for ever;
         - M4: the content-addressable store couldn't read compressed blobs
           once reopened, and never repaired a damaged one;
         - M5: snapshot backends loaded unverified files, and agents `a/b`
           and `a_b` shared a directory, `..` one outside the base;
         - M6: `StateManager` namespaces shared keys, so an agent named
           `session` read session state.
         V5's table row, fixed long ago, was also marked fixed.
      4. [x] **`reasoner`**, last: outside the TCB. 80.6% with no slice of
         its own, from the reasoning-host tests (R5).

      Tests follow the Definition of done below. `make coverage` writes the
      per-file report to `coverage/`.
- [ ] **Do not restore aggregate "N% complete" framing** in this file, the
      README, or CHANGELOG until every P0/P1 item above is closed and verified
      by a test that exercises `Kernel::execute`. Track items as done/open;
      let the reader compute the percentage if they want one.
- [x] Reconcile `docs/gap-analysis-roadmap.md` and `docs/blue-ocean-opportunity.md`
      against this file. Both, with `project-feasibility.md` and
      `todo-bindings.md`, moved to `docs/archive/` with a note that they are
      historical. `docs/status.md` is the live status page for users, and
      this file stays the work list.

---

## Definition of done (replaces the previous checklist)

A change is done when:

- [ ] A test exercises it through `Kernel::execute` (or the documented public
      entry point, for non-kernel code) — not only through a unit test inside
      the same module
- [ ] `cargo test`, `cargo clippy --all-targets --all-features -- -D warnings`,
      and `cargo fmt --all -- --check` all pass locally
- [ ] Any new fail-open path is impossible by construction, or is explicitly
      justified in an ADR under `docs/adr/`
- [ ] Documentation (README, ARCHITECTURE.md, this file) is updated in the
      same change, not deferred
