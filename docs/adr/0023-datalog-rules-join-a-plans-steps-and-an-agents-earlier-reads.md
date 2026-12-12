# Datalog rules join a plan's steps and an agent's earlier reads

ADR 0020 noted that rules across a plan's actions, such as reading a sensitive
file and then calling out, were writable as Datalog joins, but none shipped.
`SafetyEngine::verify_plan` ran the program once per action, so no rule could
see two steps. And `DatalogGuard` checks one call at a time, so "then" spans
calls.

## Decision

### One run per plan

`verify_plan` runs the built-in program once over every step. The input
relation `step(index, action, target, agent)` replaces the single proposed
action; `proposed` is derived from it, so the existing rules read as before,
and each violation records its step. Violations come in step order, then rule
order, as they did when each step ran alone. Rules added with `add_rule` still
run on each step.

### Rule 3 honours its capability

Rule 3 was described as refusing sensitive files "without proper capability",
but no capability lifted it. Now an agent with `read_sensitive`
(`READ_SENSITIVE`) may read one. No default fact grants it, so engines decide
as before until an embedder does.

### Rule 10: no egress after a secret

`RULE_010_SECRET_EGRESS` refuses a network action (`http_request`,
`network_call`, `fetch`, `socket_connect`, `dns_lookup`, `api_call`) by an agent
that read a sensitive file, to a target not within an `InternalEndpoint`:

- **In the plan:** `secret_read(agent, i, pattern)` holds for a step `i` that
  rule 3 covers and whose target matches a sensitive pattern. A network step
  `j > i` breaks rule 10. Calling out first is fine.
- **In an earlier call:** the input `read_earlier(agent, pattern)`.
- **Internal endpoints** were a fact no rule read. Now they are the exception,
  matched by host and path as external ones are; the exemption is a stratified
  negation.

### The guard remembers reads

`DatalogGuard` keeps, per agent, the sensitive patterns read by calls it let
through, and gives them to the program as `read_earlier`. A pattern, not a
path, so the set is bounded by the knowledge base. It records a read only when
its own verdict lets the call through. A later guard or the tool may still
refuse the call, and then the agent is held to a read it didn't make: that
fails closed.

## Consequences

- **What changes for existing engines.** Rule 10 is new and on by default. It
  fires only after a sensitive read, which rule 3 refused for every agent, so
  without `read_sensitive` it changes no verdict on a single call. A plan that
  reads a secret and then calls out gains a rule 10 violation beside rule 3's.
  `rule_count()` is 10.
- **History lives as long as the guard,** like a context label (ADR 0014): it is
  never cleared, a new session doesn't clear it, and an embedder that mints an
  agent per task keeps one entry per task. Forgetting labels is open in TODO.md;
  the same answer should cover this.
- **The rule reads only what the guard reads.** A read through a tool the guard
  doesn't map to a rule 3 action (`with_tool("fs.read", "read_file", "path")`)
  isn't recorded. Information-flow labels (ADR 0014) track flows through every
  tool and are the general mechanism; rule 10 is a declarative check the
  Datalog guard can make on its own.
- **Kernel restarts forget the history.** The guard holds it in memory.
- **Tests.** `tests/datalog_guard.rs` drives `Kernel::execute`: reading a
  secret needs the capability; after a read, outbound calls by that agent are
  refused in any session, except to an internal endpoint, and other agents are
  unaffected. Unit tests cover the step order, the earlier-read input, internal
  endpoints and violation order.
