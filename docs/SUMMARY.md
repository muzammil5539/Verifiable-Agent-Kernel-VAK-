# Summary

[Introduction](introduction.md)

# Getting started

- [Installation](installation.md)
- [Quick start](quickstart.md)
- [How VAK works](concepts.md)

# Guides

- [Writing policies](policies.md)
- [Writing skills](skills.md)
- [Configuration](configuration.md)
- [The vak command](cli.md)
- [Python SDK](python-sdk.md)
- [Agent frameworks](integrations.md)
- [Deploying](production-deployment.md)
- [Security hardening](security-hardening.md)
- [Performance tuning](performance-tuning.md)
- [Troubleshooting](troubleshooting.md)
- [Upgrading](migration-guide.md)

# Design

- [Design rationale](architecture-v2.md)
- [Decision records](adr/README.md)
  - [0001 Cedar enforcer is the policy decision point](adr/0001-cedar-enforcer-is-the-kernel-policy-decision-point.md)
  - [0002 Reference monitor core, ports and transparency log](adr/0002-reference-monitor-core-with-ports-and-transparency-log.md)
  - [0003 Admit, budget, record, outcome stages](adr/0003-admit-budget-record-outcome-pipeline-stages.md)
  - [0004 Shared sandbox runtime](adr/0004-shared-sandbox-runtime.md)
  - [0005 Signed skills pinned to their module](adr/0005-signed-skills-pinned-to-their-module.md)
  - [0006 Feature gates around the trusted core](adr/0006-feature-gates-around-the-trusted-core.md)
  - [0007 One audit path for mediated actions](adr/0007-one-audit-path-for-mediated-actions.md)
  - [0008 Cedar policies through the cedar-policy crate](adr/0008-cedar-policies-through-the-cedar-policy-crate.md)
  - [0009 SymCC proofs about Cedar policy sets](adr/0009-symcc-proofs-about-cedar-policy-sets.md)
  - [0010 Wasmtime, Cranelift only](adr/0010-wasmtime-49-cranelift-only.md)
  - [0011 Python binding runs tools through the kernel](adr/0011-python-binding-runs-tools-through-the-kernel.md)
  - [0012 Coverage with cargo-llvm-cov](adr/0012-coverage-with-cargo-llvm-cov.md)
  - [0013 Guards narrow allowed calls; policy can require their assurance](adr/0013-guards-narrow-allowed-calls-and-policy-can-require-their-assurance.md)
  - [0014 Information-flow labels that only rise](adr/0014-information-flow-labels-per-agent-that-only-rise.md)
  - [0015 Sparse Merkle tree derives every node](adr/0015-sparse-merkle-tree-derives-every-node-and-checks-proofs.md)
  - [0016 Cedar policies read labels when the schema declares them](adr/0016-cedar-policies-read-labels-when-the-schema-declares-them.md)
  - [0017 Blocked tools are denied whatever decides the rest](adr/0017-blocked-tools-are-denied-whatever-decides-the-rest.md)
  - [0018 The constitution is an enforced guard that only denies](adr/0018-the-constitution-runs-as-an-enforced-guard-that-only-denies.md)
  - [0019 The prompt-injection detector is a heuristic guard](adr/0019-the-prompt-injection-detector-is-a-heuristic-guard-that-never-passes.md)
  - [0020 Datalog safety rules on Ascent](adr/0020-datalog-safety-rules-run-on-ascent-as-an-enforced-guard.md)
  - [0021 Reasoner guards are turned on by configuration](adr/0021-reasoner-guards-are-turned-on-by-configuration.md)

# Project

- [Status and roadmap](status.md)
- [Changelog](changelog.md)
- [Contributing](contributing.md)
- [Security policy](security-policy.md)
- [Releasing](releasing.md)
