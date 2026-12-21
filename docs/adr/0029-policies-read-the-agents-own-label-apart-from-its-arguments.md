# Policies read the agent's own label apart from its arguments

ADR 0028 labels a call's arguments with the agent's context label joined with the
labels of the values its handles refer to. Policies see that one label, as
`context.args_*` in YAML and `context.labels` in Cedar. It answers one question:
*what data flows into this call*. It can't answer another: *who chose this call*.
An agent that has read an untrusted page may have been told by it which tool to
call. An agent that only passed the page along by handle hasn't read it, so its
choice of tool is its own, even though the data it moves is untrusted.

CaMeL and FIDES separate the two: the control flow (the planner's choices) and the
data flow (the values tools receive) each carry a label. With handles VAK tracks
both; policies should see both.

## Decision

### The policy request carries the agent's label too

`PolicyRequest::agent_labels` is the agent's context label at the time of the call:
every result returned to it and every label it declared, raised by the label the
call declares. It doesn't include the values the call's handles refer to. The
arguments' label (`PolicyRequest::labels`) is unchanged: the agent's label joined
with those values. With no handles in a call, the two are equal.

`Kernel::evaluate_policy` asks about a call that hasn't run and can't hold handles;
it gives both the context label.

### YAML: `context.agent_*`

Next to `args_integrity`, `args_public`, `args_sources` and `args_readers`, YAML
conditions read `agent_integrity`, `agent_public`, `agent_sources` and
`agent_readers`. As with `args_*`, they exist only with labels on, so a condition
that reads them fails closed when labels are off.

### Cedar: `context.agent_labels`, declared whole or not at all

A schema that takes labels (ADR 0016) may also declare `agent_labels`, of the same
record type as `labels`, in every action's context. The rules are ADR 0016's:

- it is required on every action that has a context, or on none;
- an optional declaration is refused, since a forbid guarded by `has` would skip
  calls without saying so;
- it is refused without `labels` and `Tool.external`.

A schema that doesn't declare it gets no `agent_labels`. One that does and gets a
call without it denies the call.

## Consequences

- **What this buys.** A policy can say "an agent that has read untrusted data may
  not choose to call the CRM", and let a clean agent forward an untrusted page by
  handle while refusing a tainted one the same call. Rules on what data flows stay
  on `args_*` and `labels`.
- **What it doesn't.** Still one label for all the arguments: a policy can't tell
  the label of `to` from that of `body`. A planner that reads a value with
  `read_handle`, or makes the call unheld, is tainted as before.
- **Compatibility.** Nothing changes for existing policies. A YAML key named
  `agent_*` in the context, or a Cedar schema that already declared an
  `agent_labels` context attribute for another purpose, now means this.
