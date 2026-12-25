# How VAK works

VAK is a reference monitor for AI agents: one checkpoint that every tool call
must pass, that decides by rules you wrote, and that keeps a record nobody can
quietly edit. This page explains the parts and what each one guarantees.

## The request path

An agent never calls a tool directly. It asks the kernel, and the kernel runs
every request through one function, `Kernel::execute`, in a fixed order:

| Stage | Question | If the answer is no |
|---|---|---|
| 1. Admit | Is the agent known and active, and is the tool in its own scope? | Refused, recorded. |
| 2. Budget | Is the agent within its rate limit? | Refused, recorded. |
| 3. Decide | Does policy permit this call? Default deny. | Refused, recorded. |
| 4. Guard | Does any guard object? Guards can only narrow. | Refused or escalated, recorded. |
| 5. Record | Write the decision to the audit log. | The tool does not run. |
| 6. Execute | Run the built-in, host handler or WASM skill. | The outcome is a failure. |
| 7. Record outcome | Write a hash of the result, linked to the decision. | The tool already ran, so the response comes back without a receipt. |
| 8. Respond | Return the result and a receipt. | |

```mermaid
flowchart TD
    call([Tool call]) --> admit{"Stage 1: Admit<br/>known agent, tool in its scope?"}
    admit -- yes --> budget{"Stage 2: Budget<br/>within its rate limit?"}
    budget -- yes --> decide{"Stage 3: Decide<br/>does policy permit it?"}
    decide -- yes --> guard{"Stage 4: Guard<br/>does any guard object?"}
    guard -- no --> record["Stage 5: Record the decision<br/>in the audit log"]
    record --> exec["Stage 6: Execute<br/>built-in, host handler or WASM skill"]
    exec --> outcome["Stage 7: Record the outcome<br/>a hash of the result"]
    outcome --> respond(["Stage 8: Respond<br/>result and receipt"])
    admit -- no --> refused
    budget -- no --> refused
    decide -- no --> refused
    guard -- deny or escalate --> refused
    refused["Refusal recorded<br/>in the audit log"] --> nothing([Nothing runs])
```

Every path through this function writes to the log before anything runs.
There is no other path: the Python SDK, the `vak` command and the MCP server
all call `Kernel::execute` ([ADR 0003](adr/0003-admit-budget-record-outcome-pipeline-stages.md),
[ADR 0011](adr/0011-python-binding-runs-tools-through-the-kernel.md)).

## Rules the kernel never relaxes

- **Deny by default.** A call no rule permits is refused.
- **Fail closed.** A policy file that doesn't load, a condition that can't be
  evaluated, or a guard that crashes all mean no.
- **Record before acting.** If the decision can't be written, the tool doesn't
  run.
- **No fake success.** A tool that didn't run is an error, never an empty
  success.
- **Untrusted code only in the sandbox.** Skills run in Wasmtime with memory,
  fuel and time limits.
- **No `unsafe` in the kernel.**

## Agents

An agent is identified by an `AgentId` and, optionally, a record in the agent
registry. The record holds a name, a status, an `internal` flag, attributes
that policies can read, and optional lists of tools the agent may or may not
call. A record can narrow what an agent may do, never widen it.

With `security.require_registered_agents: true`, calls from agents without a
record are refused at the first stage. Without it, they are admitted with no
attributes, and policy decides as for anyone else.

## Policy

Policy is a port: the kernel asks a `PolicyDecisionPoint` and records what it
says. Three are built in: the allowlist and blocklist from configuration, YAML
rules, and Cedar. You can also supply your own with `KernelBuilder::with_policy`.
Whatever decides, `security.blocked_tools` is applied first and can't be
overridden. See [Writing policies](policies.md).

## Guards

Guards are extra checks that run after policy allows a call. A guard can deny,
escalate, abstain or pass, and each declares its strength: experimental,
heuristic, checked or enforced. A guard can never turn a denial into an allow.

`policy.min_assurance` can require that calls to a tool are passed by a guard
of at least a given strength. The built-in constitution and prompt-injection
guards only deny or abstain; the Datalog, argument-limits and quorum guards
can also pass a call, so they, or a guard of your own, can meet a floor
([ADR 0013](adr/0013-guards-narrow-allowed-calls-and-policy-can-require-their-assurance.md)).

## The audit log

The log is an append-only Merkle tree in the format of RFC 9162, the
Certificate Transparency standard. Each call adds a **decision entry** before
the tool runs and, if it ran, an **outcome entry** after, holding a hash of
the result and the position of its decision.

```mermaid
flowchart TB
    head["Signed tree head<br/>size and root hash, Ed25519"] --- n01["hash"]
    head --- n23["hash"]
    n01 --- e0["0: decision"]
    n01 --- e1["1: outcome"]
    n23 --- e2["2: refusal"]
    n23 --- e3["3: decision"]
```

Because it is a Merkle tree:

- **The root commits to everything.** Changing, removing or reordering any
  entry changes the root.
- **Inclusion proofs** show that one entry is in the log, with a few hashes
  rather than the whole log.
- **Consistency proofs** show that a later log contains an earlier one
  unchanged, so a log can only grow.

The kernel signs the tree head (its size and root) with an Ed25519 key. A
signed head is a public commitment: once you've published one, the operator
can't later present a different history without the mismatch showing.

One allowed call, end to end:

```mermaid
sequenceDiagram
    participant A as Agent
    participant K as Kernel
    participant L as Audit log
    participant T as Tool
    A->>K: execute(tool, arguments)
    K->>K: admit, budget, decide, guard
    K->>L: append the decision entry (leaf n)
    K->>T: run
    T-->>K: result
    K->>L: append the outcome entry (leaf n+1, hash of the result)
    L-->>K: tree head, signed with the audit key
    K-->>A: result and receipt (leaves n and n+1, signed head)
```

Storage is a choice of adapter: in memory, JSONL (one entry per line, flushed
on every record), or SQLite ([ADR 0007](adr/0007-one-audit-path-for-mediated-actions.md)).

## Receipts

Every response carries a receipt:

```json
{
  "decision_leaf": 0,
  "outcome_leaf": 1,
  "tree_head": {
    "head": { "size": 2, "root": "3d5f3a4c..." },
    "timestamp_ms": 1797038355651,
    "public_key": "f9ca595b...",
    "signature": "..."
  }
}
```

It names the call's two log entries and a signed head that includes them.
Given the log and the public key, anyone can check that the head is signed by
that key and that both entries are in the tree under that head:

```bash
vak receipt verify receipt.json --log audit.jsonl --public-key <hex>
```

The verifier needs no access to the kernel and no trust in whoever runs it.

## The sandbox

Skills are WebAssembly modules run by Wasmtime with the Cranelift compiler.
Each call gets fresh memory up to a limit, a fuel budget that bounds the
instructions it may execute, and a wall-clock deadline enforced by epoch
interruption. Skills link no host functions, so they can't reach files, the
network or the environment.

A skill loads only if its manifest is signed by a key in
`security.trusted_skill_keys`. The signature covers the module's hash, so a
changed module is refused ([ADR 0005](adr/0005-signed-skills-pinned-to-their-module.md)).
See [Writing skills](skills.md).

## What VAK does not protect against

- **A compromised host.** Whoever controls the machine running the kernel can
  replace it. The log makes later tampering detectable, but only against a
  head that was published before the tampering.
- **Rules that permit too much.** VAK enforces your policy, not your intent.
  For Cedar policies, [SymCC proofs](policies.md#proving-properties-of-a-policy-set)
  can check that a policy set has the properties you meant.
- **Tools that misbehave inside their permission.** A host handler runs in
  your process. Use skills for code you don't trust.
- **What the model says.** VAK mediates actions, not text. The prompt-injection
  guard is a heuristic signal, not a defence.

[Security hardening](security-hardening.md) covers deploying with these limits
in mind.
