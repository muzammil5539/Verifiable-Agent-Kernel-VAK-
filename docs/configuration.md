# Configuration

The kernel is configured with a `KernelConfig`: a YAML or JSON file for the
`vak` command and `VakKernel.from_config`, or the struct itself in Rust. Every
field has a default, so an empty file is a valid configuration: deny by
default, the four built-in tools allowed, the audit log in memory.

Keys are `snake_case`. Unknown keys in `policy.labels` are refused; elsewhere
they are ignored, so check spelling.

## A complete file

```yaml title="vak.yaml"
name: vak-kernel
max_concurrent_agents: 10
max_execution_time: { secs: 30, nanos: 0 }

security:
  allowed_tools: [echo, calculator, data_processor, system_info]
  blocked_tools: []
  enable_rate_limiting: true
  max_requests_per_minute: 60
  require_registered_agents: false
  skills_path: /opt/vak/skills
  trusted_skill_keys: []
  allow_unsigned_skills: false

audit:
  log_path: /var/lib/vak/audit.jsonl
  format: jsonl

policy:
  enabled: true
  default_decision: deny
  policy_paths: []
  format: yaml
  min_assurance: {}
  constitution: false
  datalog: false
  labels:
    enabled: false

resources:
  max_memory_mb: 256
```

## Top level

| Key | Default | Meaning |
|---|---|---|
| `name` | `vak-kernel` | A name for this kernel, used in logs. |
| `max_concurrent_agents` | `10` | Reported by `system_info`. Not enforced yet. |
| `max_execution_time` | `{secs: 30}` | Wall-clock limit for one tool call, skills and host handlers alike. |

## `security`

| Key | Default | Meaning |
|---|---|---|
| `allowed_tools` | the four built-ins | Without policy files, only these tools may be allowed. An empty list doesn't mean "all tools": it leaves every decision to `policy.default_decision`. Ignored when `policy.policy_paths` is set. |
| `blocked_tools` | `[]` | Always denied, whatever any policy says. |
| `tool_memory_limit_bytes` | `{}` | Tool patterns (`*`, `prefix*`, `*suffix` or an exact name) to the most memory, in bytes, one call may use, whatever any policy says. The smallest matching limit holds, and a policy rule, a guard or the call can only make it smaller. Only WASM skills can hold a limit, so a call to a built-in tool that a pattern matches is refused: name skills here, not `*`. A limit of 0 doesn't load. |
| `enable_rate_limiting` | `true` | Per-agent token bucket. |
| `max_requests_per_minute` | `60` | The bucket's size and refill rate. |
| `require_registered_agents` | `false` | Refuse calls from agents the registry doesn't know. Turn it on when you embed the kernel and register your agents. The `vak` command registers none, so it would refuse every call. |
| `skills_path` | unset | Directory of skill manifests. Unset: `VAK_SKILLS_PATH`, then `.github/skills`, then `skills`. |
| `trusted_skill_keys` | `[]` | Ed25519 public keys (hex) whose signatures the kernel accepts on skills. |
| `allow_unsigned_skills` | `false` | Load unsigned skills. For development only. |
| `enable_sandboxing` | `true` | Recorded as a constraint on allowed decisions. Skills always run in the sandbox; this doesn't turn it off. |
| `require_signed_requests` | `false` | Signatures aren't checked yet. `true` refuses to start. |

## `audit`

The kernel records every decision before a tool runs and every outcome after,
whatever these settings say.

| Key | Default | Meaning |
|---|---|---|
| `log_path` | unset | Where to keep the log. Unset: in memory only, lost on exit. |
| `format` | `jsonl` | `jsonl` (one entry per line, flushed on every record) or `sqlite`. |
| `enabled` | `true` | Reported in status. The kernel records either way. |
| `log_level`, `include_bodies` | | Not used yet. |
| `max_log_size_bytes`, `retention_count` | | Not supported. The log is append-only and never rotated, because rotating would break its proofs. Changing either refuses to start. |

The signing key for tree heads is passed separately: `vak run --key FILE` and
`vak mcp --key FILE`, or `KernelBuilder` in Rust. Without one, a new key is
made at every start.

## `policy`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | With `false`, policy files are not read and, without them, any tool that passes the allowlist and blocklist is allowed. |
| `default_decision` | `deny` | The decision when nothing else decides. Used only without policy files. |
| `policy_paths` | `[]` | Policy files. YAML rules files, or Cedar files with `format: cedar`. A file that fails to load makes the kernel deny everything. |
| `format` | `yaml` | `yaml` or `cedar` (needs the `cedar` feature). |
| `cedar_schema` | unset | A Cedar schema. Unset: the built-in one, the same as `policies/cedar/vak.cedarschema`. |
| `min_assurance` | `{}` | Tool pattern to the guard strength (`experimental`, `heuristic`, `checked`, `enforced`) its calls must pass. |
| `constitution` | `false` | Turn on the constitution guard. |
| `datalog` | `false` | Turn on the Datalog safety guard. Needs the `reasoner` feature. |
| `argument_limits` | unset | A YAML or JSON file of per-tool argument limits, checked by the argument-limits guard. Needs `reasoner`. A file that can't load stops the kernel from building. |
| `prompt_injection` | unset | Turn on the prompt-injection guard, with these settings. Needs `reasoner`. |
| `quorum` | unset | A YAML or JSON file of voters and the tools whose calls need their signed approval, checked by the quorum guard. Needs `swarm`. A file that can't load stops the kernel from building. |
| `labels` | off | Information-flow labels: `enabled`, `sources`, `external`. |
| `enable_caching`, `cache_ttl_seconds` | | Not used by the kernel. |

See [Writing policies](policies.md) for what each mode decides and how.

### `policy.prompt_injection`

| Key | Default | Meaning |
|---|---|---|
| `risk_threshold` | `0.5` | Score at or above which a call is escalated, which the kernel refuses. |
| `block_threshold` | `0.8` | Score at or above which a call is denied. |
| `allowlist_patterns` | `[]` | Regular expressions for text that is never flagged. |
| `custom_patterns` | `[]` | Extra regular expressions to flag. |
| `max_input_length` | `100000` | The most argument text, in bytes, the detector reads. Calls with more are denied, since the rest would go unchecked. |

### `policy.argument_limits`

The file lists tools, by name or pattern, and the limits on their arguments.
A call to a listed tool runs only if it meets every limit; one that breaks a
limit, or lacks a field a limit reads, is refused. A pass counts as `checked`,
so `min_assurance` can require it. See [ADR 0025](adr/0025-high-risk-calls-are-checked-against-argument-limits-in-rust.md).

```yaml
tools:
  - tool: transfer_funds
    constraints:
      - { name: amount_cap, type: BETWEEN, field: amount, min: 1, max: 9999 }
      - { name: known_currency, type: IN, field: currency, values: [USD, EUR] }
```

### `policy.quorum`

The file lists voters, each an agent id with a hex Ed25519 public key, and the
tools whose calls need their approval. A call to a listed tool runs only once
enough of its voters have signed an approval of that exact call (same kernel
instance, agent, tool and arguments), sent with `Kernel::submit_quorum_vote`. A
vote doesn't carry over to another copy of the kernel or survive a restart. The
approvals are then spent. Until then the call is refused, and its reason gives
the digest to sign; rejections that put the rule out of reach deny it. A pass
counts as `checked`. See [ADR 0026](adr/0026-high-risk-calls-can-wait-for-a-quorum-of-signed-votes.md).

```yaml
version: "1.0"
max_vote_age_secs: 600      # how long a vote counts; at most 86400
voters:
  0190a7c4-0000-7000-8000-000000000001: 3b6a27bc...   # hex Ed25519 public key
  0190a7c4-0000-7000-8000-000000000002: 8a88e3dd...
  0190a7c4-0000-7000-8000-000000000003: d75a9801...
tools:
  - tool: "payment:*"
    rule: majority          # supermajority, unanimous, bft, or { at_least: 2 }
  - tool: delete_database
    voters: [0190a7c4-0000-7000-8000-000000000001, 0190a7c4-0000-7000-8000-000000000002]
    rule: unanimous
```

## `resources`

| Key | Default | Meaning |
|---|---|---|
| `max_memory_mb` | `256` | Memory limit for each skill call. |
| `max_cpu_time_ms`, `max_connections`, `max_request_size_bytes`, `max_response_size_bytes` | | Not used yet. |

## Environment variables

`KernelConfig::from_env()`, and the `vak` command when it is given no `-c`
file, start from the defaults and apply these. With a file, they are ignored:
put the setting in the file.

| Variable | Setting |
|---|---|
| `VAK_NAME` | `name` |
| `VAK_MAX_CONCURRENT_AGENTS` | `max_concurrent_agents` |
| `VAK_MAX_EXECUTION_TIME_SECS` | `max_execution_time`, in seconds |
| `VAK_SECURITY__ENABLE_SANDBOXING` | `security.enable_sandboxing` |
| `VAK_SECURITY__REQUIRE_SIGNED_REQUESTS` | `security.require_signed_requests` |
| `VAK_SECURITY__ENABLE_RATE_LIMITING` | `security.enable_rate_limiting` |
| `VAK_SECURITY__MAX_REQUESTS_PER_MINUTE` | `security.max_requests_per_minute` |
| `VAK_AUDIT__ENABLED` | `audit.enabled` |
| `VAK_AUDIT__FORMAT` | `audit.format` |
| `VAK_AUDIT__INCLUDE_BODIES` | `audit.include_bodies` |
| `VAK_AUDIT__LOG_PATH` | `audit.log_path` |
| `VAK_POLICY__ENABLED` | `policy.enabled` |
| `VAK_POLICY__DEFAULT_DECISION` | `policy.default_decision` |
| `VAK_POLICY__ENABLE_CACHING` | `policy.enable_caching` |
| `VAK_POLICY__FORMAT` | `policy.format` |
| `VAK_POLICY__CEDAR_SCHEMA` | `policy.cedar_schema` |
| `VAK_RESOURCES__MAX_MEMORY_MB` | `resources.max_memory_mb` |
| `VAK_RESOURCES__MAX_CPU_TIME_MS` | `resources.max_cpu_time_ms` |
| `VAK_RESOURCES__MAX_CONNECTIONS` | `resources.max_connections` |

Lists and maps, such as `allowed_tools` and `policy_paths`, can only be set in
a file.

An on/off variable takes `true`, `1`, `yes` or `on`, or `false`, `0`, `no` or
`off`, in any case; an empty one counts as unset. With any other value `vak`
refuses to start. In Rust, `KernelConfig::try_from_env` does the same, while
`KernelConfig::from_env` logs the error and takes the safer side of that
switch.

`VAK_SKILLS_PATH` is different: it is read whenever `security.skills_path`
is unset, with or without a file.

## In Rust

```rust
use std::time::Duration;
use vak::kernel::config::KernelConfig;

let config = KernelConfig::builder()
    .name("my-kernel")
    .max_execution_time(Duration::from_secs(10))
    .build();
```

`KernelConfig::from_file(path)` reads a `.yaml`, `.yml` or `.json` file and
checks it, and
`KernelConfig::default()` gives the defaults.

## Checking a configuration

```bash
vak check -c vak.yaml echo '{}'
```

loads the file the way the kernel does. A file that doesn't parse, or a
bad `trusted_skill_keys` entry, is an error (exit code 1). A policy file that
doesn't load is not an error: the kernel starts and refuses every call, so
`check` exits 3 with the reason.
