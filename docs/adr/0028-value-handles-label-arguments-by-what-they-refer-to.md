# Value handles label arguments by what they refer to

ADR 0014 labels a call's arguments with the agent's whole context label: the join
of everything the kernel has returned to the agent. The kernel can't see which
value an argument came from, so it assumes each argument depends on all of them.
That is sound and coarse. One untrusted page fetched for a summary taints every
later call, even `send(to: "boss@example.com")`, whose recipient the agent wrote
itself. CaMeL and FIDES get precision a different way: the planning model never
sees untrusted data, only references to it, and the system resolves the references
when a tool runs.

## Decision

### The kernel can hold a result and hand back a handle

`Kernel::execute_held` runs a call through the same pipeline as
`Kernel::execute_labeled`, but keeps a successful result in the kernel. The
response's `result` is a handle object, `{"$vak_handle": "h-<id>"}`, and the
response's label is the held value's. The agent's context label does not rise: the
agent hasn't seen the value.

### A handle in the arguments stands for the value

An object whose only key is `$vak_handle`, with a string value, anywhere in a
call's arguments, is a handle. Before the Decide stage the kernel replaces each
handle with the value it stands for. The policy, the guards and the tool all see
the resolved call; the prompt-injection guard reads the page text a handle brought
in.

The arguments' label is the agent's context label (raised by any declared label, as
before) joined with the label of every value the arguments refer to. Those labels
don't join the context: the agent still hasn't seen the values. A value resolved
from a handle is not searched for handles again.

So `send(to: "boss@example.com")` after a held fetch is labelled by the context
alone and can pass a rule on `context.args_integrity`, while `send(to: ..., body:
<handle to the page>)` is untrusted and is refused.

### Reading, releasing, retiring

- `Kernel::read_handle` gives the agent the value with its label, and raises the
  agent's context label by it. The value stays held.
- `Kernel::release_handle` drops a value. Its handle stops resolving.
- `Kernel::retire_agent` (ADR 0014, revised) drops every value held for the agent.

### Refusals

- A handle belongs to the agent it was given to. Another agent's handle, a
  released one, or an object with the `$vak_handle` key and anything else beside
  it, is refused before the policy runs, recorded as `kernel.handles`.
- An agent holds at most `MAX_HELD_VALUES` (1024) values and `MAX_HELD_BYTES`
  (64 MiB, as JSON). A held call when the count is full is refused before it runs
  (`ResourceLimitExceeded`). A result that would go over the bytes has already run,
  so its outcome is recorded as it happened, but the response is a failure that
  doesn't carry the result.
- `execute_held` and `read_handle` need `policy.labels.enabled`, like
  `execute_labeled`. With labels off, handles aren't resolved: `{"$vak_handle":
  ...}` is ordinary data.

## Consequences

- **What this buys.** Labels as precise as the agent framework's discipline. A
  framework that holds every untrusted read and passes handles keeps its planning
  context clean, and only the calls that move untrusted data are labelled
  untrusted.
- **What it doesn't.** The planner still decides *which* handles to pass and to
  which tool. If the model reads the value (`read_handle`, or an unheld call), its
  context rises as before. The agent also learns whether a held call succeeded, and
  a failed tool's error reaches it and taints it as an unheld call would.
- **Reserved key.** With labels on, an argument object with the key `$vak_handle`
  is a handle or an error. Tools that take such objects as data can't get them.
- **Memory.** Held values live in the kernel's memory until released or the agent
  is retired, within the per-agent limits above. They don't survive a restart, as
  labels don't.
- **Not yet in the policy languages.** A policy sees one label for the arguments.
  It can't yet tell the agent's context label (which tool it chose) from the
  arguments' (what data flows), or one argument's label from another's. The Python
  SDK (`execute_tool(..., hold=True)`, `read_handle`, `release_handle`) and the MCP
  server (`execute_skill` with `"hold": true`, and the `read_handle` and
  `release_handle` tools) hold values too.
