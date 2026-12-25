# Writing policies

Policy decides whether a tool call may run. The kernel asks it about every
call, after the agent is admitted and its rate limit is checked, and before
anything runs. Whatever policy answers is written to the audit log.

VAK has three ways to decide, from simplest to most expressive:

| Mode | When it applies | Can read |
|---|---|---|
| Allowlist and blocklist | `policy.policy_paths` is empty | The tool's name |
| YAML rules | `policy.policy_paths` lists YAML files | Agent attributes, tool attributes, labels, time |
| Cedar | `policy.format: cedar` (feature `cedar`) | All of the above, plus typed tool arguments |

Two things hold in every mode:

- **Default deny.** A call nothing permits is refused.
- **The blocklist always wins.** A tool in `security.blocked_tools` is refused
  before any policy is asked, whatever the rules say
  ([ADR 0017](adr/0017-blocked-tools-are-denied-whatever-decides-the-rest.md)).

```mermaid
flowchart TD
    call([An admitted call]) --> blocked{"In security.blocked_tools?"}
    blocked -- yes --> denied([Denied])
    blocked -- no --> mode{Which mode?}
    mode -- no policy files --> lists[Allowlist and blocklist]
    mode -- YAML files --> yaml[YAML rules]
    mode -- "format: cedar" --> cedar[Cedar]
    lists --> permitted{Permitted?}
    yaml --> permitted
    cedar --> permitted
    permitted -- no --> denied
    permitted -- yes --> guards([On to the guards])
```

## Allowlist and blocklist

With no policy files, the kernel decides from configuration alone:

```yaml
security:
  allowed_tools: [echo, calculator, read_file]
  blocked_tools: [shell]
policy:
  default_decision: deny
```

In order:

1. A tool in `blocked_tools` is denied.
2. If `allowed_tools` is not empty and the tool is not in it, the call is
   denied.
3. If `policy.enabled` is `false`, the call is allowed.
4. A tool in `allowed_tools` is allowed.
5. Anything else gets `policy.default_decision`, which is `deny` by default.

The default `allowed_tools` is the four built-in tools: `echo`, `calculator`,
`data_processor` and `system_info`. Tools you add, such as host handlers or
skills, must be added to the list.

An agent's own record can narrow this further. `AgentRecord::with_allowed_tools`
and `with_blocked_tools` (Python: `AgentConfig.allowed_tools`) limit what that
one agent may call, whatever policy says. They never widen it.

## YAML rules

List one or more rule files, and the rules decide in place of `allowed_tools`:

```yaml
policy:
  policy_paths:
    - policies/tools.yaml
    - policies/team.yaml
```

Rules from every file are merged. If any file fails to load, the kernel
denies every call until the problem is fixed, so a typo can't widen access.
With rule files, `policy.default_decision` is not consulted: a call no rule
permits is always denied.

### A rules file

```yaml title="policies/tools.yaml"
version: "1.0"
rules:
  - id: "permit-calculator"
    effect: "permit"
    principal: "Agent::*"
    action: "Action::\"Tool::execute\""
    resource: "Tool::\"calculator\""

  - id: "analysts-may-read"
    effect: "permit"
    principal: "*"
    action: "Action::\"Tool::execute\""
    resource: "Tool::\"read_*"
    description: "Analysts may call any read_ tool"
    conditions:
      - "principal.role == \"analyst\""
      - "resource.restricted == false"

  - id: "forbid-shell"
    effect: "forbid"
    principal: "*"
    action: "*"
    resource: "Tool::\"shell\""
```

Each rule has:

| Field | Meaning |
|---|---|
| `id` | A name, recorded in the audit log when the rule decides. |
| `effect` | `permit` or `forbid`. |
| `principal`, `action`, `resource` | Patterns, matched against the call. |
| `conditions` | Optional. Every condition must hold for the rule to apply. |
| `description` | Optional. Used in the decision's reason. |
| `memory_limit_bytes` | Optional, on `permit` rules only. See [Memory limits](#memory-limits). |

### How a call is evaluated

1. Every `forbid` rule whose patterns match is checked. If its conditions hold,
   the call is denied.
2. Every `permit` rule whose patterns match is checked. If its conditions hold,
   the call is allowed.
3. Otherwise the call is denied.

So a `forbid` beats any `permit`, and the order of rules in a file doesn't
matter.

A file with a key VAK doesn't know, an `effect` other than `permit` or
`forbid`, or a condition it can't read doesn't load, and the kernel then
denies every call.

When a condition can't be evaluated (an attribute the call doesn't have, or a
comparison between mismatched types), the kernel fails closed: a `forbid` rule treats it as holding and denies, and a `permit` rule
treats it as not holding and doesn't grant.

### Memory limits

A `permit` rule can cap the memory a call it allows
may use:

```yaml
  - id: "untrusted-skills-get-16-mib"
    effect: "permit"
    principal: "Agent::*"
    action: "Action::\"Tool::execute\""
    resource: "Tool::\"scrape_*"
    memory_limit_bytes: 16777216
```

When several matching `permit` rules set a limit, the smallest holds,
whatever order they're in. The limit is recorded with the decision in the
audit log. A WASM skill then runs under the smallest of this limit, the
call's own `memory_limit_bytes`, its manifest's `permissions.max_memory_mb`
and `resources.max_memory_mb`. Built-in tools and registered handlers run in
the kernel's own process, where a limit can't hold, so a call to one that a
rule gives a limit is refused and recorded, and nothing runs. Keep limits on
rules whose resource patterns name skills.

A `forbid` rule with `memory_limit_bytes` doesn't load, since a forbid never
lets a call run.

Without policy files, or to cap a skill whatever the rules say, set
`security.tool_memory_limit_bytes` in the
[configuration](configuration.md#security). It adds its limit to every
allow, and a rule's smaller limit still holds.

### What a tool call looks like to a rule

| Part | Value |
|---|---|
| Principal | `Agent::"<agent id>"` |
| Action | `Action::"Tool::execute"` |
| Resource | `Tool::"<tool name>"` |

Patterns match those strings. A `*` stands for any run of characters,
wherever it is, and everything else must match exactly: `Tool::"read_*"`
matches every tool starting with `read_`, and `File::"*.ssh/*"` any path
under an `.ssh` directory. No `permit` rule grants a file path that contains
a `..` segment.

### Conditions

A condition is `<left> <op> <right>`, where `<op>` is one of `==`, `!=`, `<`,
`<=`, `>` or `>=`. Each side is one of:

| Operand | Value |
|---|---|
| `principal.<attr>` | An attribute of the calling agent. |
| `resource.<attr>` | An attribute of the tool. |
| `context.<field>` | A field of the request context. |
| `principal`, `resource` | The entity itself, as `Agent::"<id>"` or `Tool::"<name>"`. |
| `true`, `false`, `null`, numbers, `"quoted strings"` | Literals. |

A bare word that is none of these is an error, not a string, so a misspelled
attribute can't quietly match.

A condition holds one comparison. `&&` and `||` are refused: list each
comparison under `conditions`, where all must hold, and write a second rule
for "or". The two sides of a comparison have to be the same type, except
that `null` compares with anything. A list, such as `context.args_sources`,
can't be compared with a literal.

**Agent attributes** (`principal.*`):

| Attribute | Value |
|---|---|
| `id` | The agent's id. |
| `internal` | The agent record's `internal` flag. `false` for an unregistered agent. |
| anything else | Attributes from the agent's record: `AgentRecord::with_attribute` in Rust, `AgentConfig` fields such as `role` in Python. |

**Tool attributes** (`resource.*`):

| Attribute | Value |
|---|---|
| `restricted` | The tool is in `security.blocked_tools`. |
| `internal` | The tool is one of the built-ins. |
| `owner` | The calling agent, as `Agent::"<id>"`. |
| `external` | Only with labels on: the tool is in `policy.labels.external`. |

**Context** (`context.*`):

| Field | Value |
|---|---|
| `timestamp` | The time of the call, in Unix seconds. |
| `args_integrity`, `args_public`, `args_sources`, `args_readers` | Only with labels on: the label of the call's arguments. See [labels](#information-flow-labels). |
| `agent_integrity`, `agent_public`, `agent_sources`, `agent_readers` | Only with labels on: the agent's own label, without the values it passes by handle. |

YAML rules can't read a tool's arguments. To decide on them, for example to cap
a payment amount, use Cedar.

## Cedar

[Cedar](https://www.cedarpolicy.com/) policies are typed and can read tool
arguments. Build with the `cedar` feature and set:

```yaml
policy:
  format: cedar
  policy_paths: [policies/cedar/default.cedar]
  cedar_schema: policies/cedar/vak.cedarschema   # optional; this is the default
```

The kernel asks Cedar about each call as:

| Part | Value |
|---|---|
| Principal | `Vak::Agent::"<agent id>"`, with `internal`, `name` and the record's other attributes |
| Action | `Vak::Action::"<tool name>"` if the schema declares it, otherwise `Vak::Action::"call"` |
| Resource | `Vak::Tool::"<tool name>"`, with `restricted` and `builtin` |
| Context | `{ session, arguments }` |

A tool with its own action in the schema gets its arguments passed, typed.
A call whose arguments don't match the declared types is denied:

```cedar
// in the schema
action "transfer_funds" in ["call"] appliesTo {
  principal: Agent,
  resource: Tool,
  context: { session: String, arguments: { amount: Long, to: String } },
};
```

```cedar
// in a policy file
@id("finance-transfers-up-to-1000")
permit (principal, action == Vak::Action::"transfer_funds", resource)
when {
  principal has team &&
  principal.team == "finance" &&
  context.arguments.amount <= 1000
};
```

The kernel refuses to start with a schema that doesn't accept what it
supplies, and denies any request that doesn't match the schema. Agent
attributes must be declared in the schema too, or that agent's calls are
denied. The Python SDK records a `role` for every agent (`"default"` unless
given), so a schema of your own needs `role?: String` on `Agent` to serve it;
the built-in schema declares it.

A `permit` policy can set a memory limit with an
annotation, which works as [`memory_limit_bytes`](#memory-limits) does in
YAML rules. When several permitting policies set one, the smallest holds:

```cedar
@id("scrapers-get-16-mib")
@memory_limit_bytes("16777216")
permit (principal, action in Vak::Action::"call", resource == Vak::Tool::"scrape_page");
```

The value is a whole number of bytes. Policies with any other value, or with
the annotation on a `forbid`, don't load.

Examples are in `policies/cedar/`: `default.cedar`, a payments example and a
labels example ([ADR 0008](adr/0008-cedar-policies-through-the-cedar-policy-crate.md),
[ADR 0016](adr/0016-cedar-policies-read-labels-when-the-schema-declares-them.md)).

### Proving properties of a policy set

With the `cedar-analysis` feature and the cvc5 1.3.1 solver, you can prove
statements about a whole policy set, such as "no agent outside finance can
ever call `transfer_funds`", or check that a change allows nothing the
previous version didn't:

```bash
cargo run --example cedar_check --features cedar-analysis -- \
    --policies policies/cedar/examples/payments.cedar \
    --schema policies/cedar/examples/payments.cedarschema \
    --properties policies/cedar/examples/payments.properties.cedar
```

It exits 1 and prints a counterexample request when a property fails, which
makes it suitable for CI
([ADR 0009](adr/0009-symcc-proofs-about-cedar-policy-sets.md)).

## Information-flow labels

Labels track what each agent has seen. Turn them on and say what each tool's
results carry:

```yaml
policy:
  labels:
    enabled: true
    sources:                        # tool pattern -> label of its results
      "web_*": { integrity: untrusted }
      crm: { integrity: trusted, readers: [sales] }
    external: [send_email]          # tools that send data outside
```

A tool no source pattern matches is untrusted, unless it is a built-in. Each
agent carries one label that only rises: once an agent has read untrusted or
restricted data, every later call it makes carries that fact, across sessions.
Policies can then refuse, for example, an outside send from an agent that has
read web content:

```yaml
- id: "no-untrusted-email"
  effect: "forbid"
  principal: "*"
  action: "*"
  resource: "Tool::\"send_email\""
  conditions:
    - "context.args_integrity == \"untrusted\""
```

With labels off, the `args_*` fields don't exist, so a condition that reads
them can't be evaluated and fails closed. Cedar policies read labels when
their schema declares them
([ADR 0014](adr/0014-information-flow-labels-per-agent-that-only-rise.md),
[ADR 0016](adr/0016-cedar-policies-read-labels-when-the-schema-declares-them.md)).

An agent can pass a result along without reading it, by handle
([ADR 0028](adr/0028-value-handles-label-arguments-by-what-they-refer-to.md)).
The arguments' label (`args_*`) then includes the value, but the agent's own
label doesn't. `agent_*` reads the agent's own label, so a rule can refuse a
call that an agent who read untrusted data chose, while letting a clean agent
move the same data. In Cedar, declare `agent_labels: Labels` beside `labels`
in every action's context
([ADR 0029](adr/0029-policies-read-the-agents-own-label-apart-from-its-arguments.md)):

```yaml
- id: "no-crm-for-tainted-agents"
  effect: "forbid"
  principal: "*"
  action: "*"
  resource: "Tool::\"crm\""
  conditions:
    - "context.agent_integrity == \"untrusted\""
```

Labels are still being built out; [Status](status.md#in-development) lists
what's left.

## Guards

Guards run after policy allows a call, and can only narrow that decision:
deny it, ask for escalation, or let it through under
a memory limit. They never turn a denial into an allow or loosen a limit.
The built-in guards are turned on in configuration
([ADR 0021](adr/0021-reasoner-guards-are-turned-on-by-configuration.md)):

| Setting | Guard | Notes |
|---|---|---|
| `policy.constitution: true` | Constitution | A fixed set of rules, such as refusing to disable the audit log or bypass policy. |
| `policy.datalog: true` | Datalog safety rules | Needs the `reasoner` feature. |
| `policy.argument_limits: limits.yaml` | Argument limits | Per-tool limits on a call's arguments, checked in Rust ([ADR 0025](adr/0025-high-risk-calls-are-checked-against-argument-limits-in-rust.md)). Needs `reasoner`. |
| `policy.prompt_injection: {...}` | Prompt-injection detector | Needs `reasoner`. A regex heuristic, not a guarantee. |
| `policy.quorum: quorum.yaml` | Quorum of signed votes | A listed tool's call runs only once enough voters signed an approval of it ([ADR 0026](adr/0026-high-risk-calls-can-wait-for-a-quorum-of-signed-votes.md)). Needs `swarm`. |

`policy.min_assurance` can require that a tool's calls pass a guard of a
given strength
([ADR 0013](adr/0013-guards-narrow-allowed-calls-and-policy-can-require-their-assurance.md)).
Three built-in guards can pass a call: the argument-limits guard passes one that
meets every limit for its tool, and the quorum guard one that enough voters
signed an approval of
([ADR 0026](adr/0026-high-risk-calls-can-wait-for-a-quorum-of-signed-votes.md)),
both of which meet a `checked` floor; and the Datalog
guard passes one whose targets a permit covers, which meets `enforced`
([ADR 0022](adr/0022-the-datalog-guard-passes-what-a-permit-covers.md)). The
constitution and prompt-injection guards never pass. For anything else, a
floor needs a guard you write yourself and add with `KernelBuilder::with_guard`.

A guard you write can answer `GuardVerdict::limit(bytes, reason)` to let a
call through under a memory limit, say a smaller one for a call with a large
input. It counts as a pass toward `policy.min_assurance`. The call runs under
the smallest of every guard's limit, the policy's and the call's own, and the
guard's verdict, limit included, is recorded in the audit log. As with a
[policy limit](#memory-limits), a built-in or handler that a guard gives a
limit is refused and recorded as `kernel.memory_limit`, and nothing runs.

## Checking a policy without running anything

```bash
vak check -c vak.yaml read_report '{"path":"q3.pdf"}'
```

prints the rules' decision and exits 0 (allowed) or 3 (refused). It doesn't
run the tool, doesn't record anything, and doesn't run guards.
