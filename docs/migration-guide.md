# Upgrading

VAK 0.4.0, released on 2026-12-12, is the first public release of the `vak`
crate, the `vak-cli` command and the `verifiable-agent-kernel` Python
package. The 0.1.0 to 1.0.0 headings in the
[changelog](changelog.md) were internal milestones and were never published.

## From 0.4.0 to 0.5.0

0.5.0 closes security holes, so a few things that used to run are now refused.
Check these before you upgrade; the [changelog](changelog.md) has the details.

- LangChain and AutoGPT adapters deny any action you don't list in
  `allowed_actions`.
- A second process can't open a JSONL audit log that another one is writing.
- A policy file with an unknown key, an effect other than `permit` or
  `forbid`, or a `&&` or `||` condition no longer loads, and every call is
  denied until you fix it. Wildcards inside quotes now match.
- `vak mcp` takes the agent name from `--agent`.
- `NeuroSymbolicPipeline` needs an executor.
- The kernel won't start with `security.require_signed_requests: true`, or
  with `audit.max_log_size_bytes` or `audit.retention_count` changed from
  their defaults. Remove those lines.
- You can't go back. 0.4.0 can't verify an audit log that 0.5.0 has written
  to, so keep a copy of the log before you upgrade.

## From one release to the next

1. Read the release's entry in the [changelog](changelog.md) for anything
   marked as breaking.
2. Upgrade the crate, the Python package or the `vak` binary.
3. Verify the existing audit log with the new binary before the kernel opens
   it:

   ```bash
   vak audit verify --log /var/lib/vak/audit.jsonl
   ```

   The kernel won't start on a log that doesn't verify.
4. Check a few decisions your agents depend on:

   ```bash
   vak check -c vak.yaml TOOL ARGS
   ```

## Coming in the next release

The `[Unreleased]` section of the [changelog](changelog.md) lists what is on
`main`. Nothing there changes the configuration file or the audit log format.
Three changes can affect existing code:

- **MCP clients.** `vak mcp` binds one agent to the server (`--agent NAME`,
  default `anonymous`). The tools no longer take `agent_id`, and a call that
  sends a different one is refused.
- **Rust.** `VerifyPlanToolHandler` becomes a struct with `new(agent)` and
  `Default`. `ExecuteSkillToolHandler::new(kernel)` acts for `anonymous`; use
  `for_agent(kernel, agent)` for another agent. `ToolRequest` has a new
  public field, so code that builds it as a struct literal needs
  `memory_limit_bytes: None`. So do `PolicyDecision::Allow`, the YAML
  `CedarRule` and `CedarDecision::Allow`; `PolicyDecision::allow(reason)`
  builds an allow without naming the fields. A guard verdict can now be
  `GuardVerdict::Limit`, recorded as `"verdict": "limit"` with
  `memory_limit_bytes` and `reason`, so code that reads guard verdicts from
  the audit log needs to expect it.
- **Skill memory.** A skill now runs under its manifest's
  `permissions.max_memory_mb`, which is 64 MiB when the manifest doesn't set
  it. A skill that needs more than 64 MiB needs that field in its manifest,
  and a re-signed manifest.

The Python package gains `guard` and `register_tool`, and two threads can
call one kernel at once.

## Python API changes before 0.4.0

Before its first release, the Python package went through internal versions
numbered 0.1 and 1.0 that were never published. The changes below happened
between them, and 0.4.0 has the later API. Version 1.0 removed the methods
that answered from engines the kernel never consulted, and changed what some
remaining methods answer
([ADR 0011](adr/0011-python-binding-runs-tools-through-the-kernel.md)). Each removed method has a kernel equivalent below, or there is
none. `CHANGELOG.md` says why each was removed.

#### Removed from `VakKernel` and `agent_context()`

| Removed | Use instead |
|---|---|
| `create_audit_entry` | No equivalent; no longer supported. The kernel records each call made through `execute_tool`. |
| `create_audit_entry` on the context from `kernel.agent_context(...)` | No equivalent; no longer supported. |
| `add_policy_hook` | No equivalent; no longer supported. |
| `remove_policy_hook` | No equivalent; no longer supported. |
| `load_policies(rules)` | A YAML policy file in `PolicyConfig(policy_paths=[...])`, or in a kernel config file passed to `VakKernel.from_config`. The kernel reads it when it starts. See [Policy files](python-sdk.md#policy-files) before you switch. |
| `policy_engine` | No equivalent; no longer supported. `vak.policy.PolicyEngine` remains as a standalone evaluator that the kernel doesn't consult. |
| `add_safety_rule` | A rule with action `"block"` stopped `execute_tool`. In the kernel, block the call with a forbid rule in a policy file, or a narrower `AgentConfig.allowed_tools`. Without policy files, `SecurityConfig(blocked_tools=[...])` also blocks it. A safety rule matched `tool.<action>`; the kernel matches the tool's name. |
| `add_constraint` | No equivalent; no longer supported. `ReasonerConfig.add_constraint` remains as a standalone evaluator that the kernel doesn't consult. |
| `check_constraints` | No equivalent; no longer supported. `ReasonerConfig.check_constraints` remains as a standalone evaluator that the kernel doesn't consult. |
| `configure_reasoner` | No equivalent; no longer supported. Its safety rules with action `"block"` stopped `execute_tool`: block those calls as for `add_safety_rule`. |
| `reasoner` | No equivalent; no longer supported. Safety rules added through it: as `add_safety_rule`. |
| `register_skill(manifest)` | `load_skill(manifest_path)`. It takes the path of a manifest file, and the kernel verifies the skill as it does at startup. A signed skill loads only if its key is in `security.trusted_skill_keys` in a kernel config file (`VakKernel.from_config`); `KernelConfig` can't name trusted keys. An unsigned skill loads only with `signature_verification=False`. |

#### Removed from the native module (`vak._vak_native.Kernel`)

| Removed | Use instead |
|---|---|
| `add_policy_rule` | As `load_policies`: a YAML policy file in `policy_paths`, read when the kernel starts. |
| `validate_policy_config` | No equivalent; no longer supported. |
| `has_allow_policies` | No equivalent; no longer supported. |
| `policy_rule_count` | No equivalent; no longer supported. |
| `register_skill` | `load_skill(manifest_path)` |
| `get_skill_info` | `get_skill(name)` |
| `unregister_skill` | No equivalent; no longer supported. In 0.1 it changed only the binding's own map (what `list_tools` and `get_skill_info` reported). To keep the kernel from running a skill, block it when the kernel starts. |
| `set_skill_enabled` | No equivalent; no longer supported. As `unregister_skill`. |
| `create_audit_entry` | No equivalent; no longer supported. |

#### Changed in 1.0

These methods remain, but answer differently. Code written for 0.1 can keep
running and get answers to a different question.

| Method | 0.1 | 1.0 |
|---|---|---|
| `VakKernel(config_path=...)`, `from_config(path)` | Read the file as policy rules for the binding's own engine, and ignored a file that didn't load. | Reads a kernel configuration file (YAML or JSON) and, with the native module, raises `VakError` if it can't. Policy files go in its `policy.policy_paths`. |
| `VakKernel(config=..., config_path=...)` | The file was read as policy rules. Of `config`, only the Python engine's default effect was used. | With the native module, raises `VakError` when any setting the SDK passes to the kernel is not the default: the name, the security and policy settings other than caching, or the audit log path. |
| `evaluate_policy(agent_id, action, context)` | `action` was any action string, `context` held a `"resource"`, the agent `"system"` was accepted unregistered, and the call wrote an audit entry. | `action` is a tool name and `context` the parameters it would be called with. An unregistered agent raises `AgentNotFoundError`. Nothing is recorded. |
| `register_agent` | Asked policy about `"agent.register"` and could raise `PolicyViolationError`. | Registers the agent with the kernel without a policy check. |
| `get_audit_logs`, `get_audit_entry` | The binding's own log. Native dicts had `decision` and `hash`; `get_audit_entry`'s also had `prev_hash`. | The kernel's log: a decision entry for each call and, if it ran, an outcome entry (`details["kind"]`). Native dicts have `policy_decision`, `details["hash"]` and `details["previous_hash"]`. |
| `verify_audit_chain` | Checked the binding's own log, or the stub's. | Checks the kernel's log. |
| `get_audit_root_hash` | The last entry's hash (native: `None` for an empty log). | The root of the kernel's RFC 9162 Merkle tree. |
| `export_audit_receipt` | Without the native module, the stub's `receipt_id`, `timestamp`, `root_hash`, `entry_count`, `first_entry` and `last_entry`. With it, an empty dict. | The kernel's signed tree head: `head` (`size`, `root`), `timestamp_ms`, `signature`, `public_key`. `root_hash` is now `head["root"]`, and `entry_count` is `head["size"]`. |
| `list_tools` | The binding's own map (`calculator` by default). | The tools the kernel can run: its built-ins, host handlers and loaded skills. |
| `list_skills` | The ids passed to `register_skill`. | The skills the kernel has loaded. |
| `get_skill(skill_id)` | A manifest registered with the SDK, by id. | A skill the kernel has loaded, by name. |
| `ToolRequest.memory_limit_bytes` | Defaulted to 64 MiB. | Defaults to 128 MiB, the limit the kernel enforces. |

#### Without the native module

The `vak._stub` fallback is removed. Methods that need the kernel raise
`VakError`, and `execute_tool` raises `ToolExecutionError`. In 0.1 the stub
answered in the kernel's place and allowed every policy question.
