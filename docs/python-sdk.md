# Python SDK

The `verifiable-agent-kernel` package puts the Rust kernel in your Python
process. Every tool call goes through the kernel's policy, is recorded in its
audit log before and after it runs, and comes back with a signed receipt.

The package version follows the crate: 0.4.0 is the current release. Features
marked **unreleased** are on `main` and will be in the next release.

## Installation

```bash
pip install verifiable-agent-kernel
```

The import name is `vak`. The name `vak` on PyPI belongs to an unrelated
project.

Wheels are built for Python 3.9 and later (one abi3 wheel per platform) on
Linux (x86_64 and aarch64, glibc 2.28 or later), macOS (Intel and Apple
silicon) and Windows (x86_64). Other platforms build from the source
distribution, which needs Rust 1.97 or later.

To build from a checkout instead:

```bash
pip install maturin
maturin develop --release --features python
```

## Quick start

```python
from vak import AgentConfig, PolicyViolationError, VakKernel

kernel = VakKernel()
kernel.initialize()
kernel.register_agent(AgentConfig(agent_id="analyst", name="Analyst"))

# Ask whether a call would be allowed. Nothing runs and nothing is recorded.
decision = kernel.evaluate_policy("analyst", "echo", {"text": "hello"})
print(decision.effect)                  # PolicyEffect.ALLOW

# Run a tool through the kernel.
response = kernel.execute_tool("analyst", "echo", "say", {"text": "hello"})
print(response.result)                  # {'action': 'say', 'params': {'text': 'hello'}}
print(response.receipt["tree_head"]["head"]["size"])   # 2: the decision and the outcome

# A refused call raises, and nothing runs.
try:
    kernel.execute_tool("analyst", "shell", "run", {"cmd": "ls"})
except PolicyViolationError as e:
    print(e.policy_id, e.reason)        # security.allowed_tools Tool 'shell' is not ...

assert kernel.verify_audit_chain()
kernel.shutdown()
```

By default the kernel allows its four built-in tools (`echo`, `calculator`,
`data_processor`, `system_info`) and refuses everything else.

## Configuring the kernel

Pass a `KernelConfig`, or load a kernel configuration file, the same YAML or
JSON file the `vak` command reads (see [Configuration](configuration.md)):

```python
kernel = VakKernel.from_config("vak.yaml")
```

In 0.4.0, a file that leaves `resources.max_memory_mb` at its default of 256
makes `execute_tool` refuse every call, because each agent's
`memory_limit_bytes` defaults to 128 MiB (fixed on `main`, unreleased, where
it defaults to no limit). With 0.4.0, add this to the file:

```yaml
resources:
  max_memory_mb: 128
```

In Python:

```python
from vak.config import KernelConfig, PolicyConfig, SecurityConfig

kernel = VakKernel(config=KernelConfig(
    security=SecurityConfig(allowed_tools=["echo"], blocked_tools=["shell"]),
    policy=PolicyConfig(policy_paths=["policies/agents.yaml"]),
))
```

`KernelConfig` can't name trusted skill keys; use a config file for skills.
On `main` (unreleased), `SecurityConfig(tool_memory_limits={"scrape_*": 16 * 1024 * 1024})`
caps the memory of the skills a pattern names, in bytes, as
`security.tool_memory_limit_bytes` does in a config file.

## Agents

`AgentConfig` takes `agent_id`, `name`, and optionally `role`, `description`,
`capabilities`, `allowed_tools`, `trusted`, `attributes` and `metadata`.
Policy rules read the role and attributes as `principal.<name>`. An agent's
own `allowed_tools` can only narrow what the kernel allows.

`session()` registers an agent for the length of a `with` block:

```python
with kernel.session(AgentConfig(agent_id="temp", name="Temp")) as k:
    print(k.execute_tool("temp", "echo", "say", {"text": "hi"}).result)
# "temp" is unregistered here
```

`agent_context(agent_id)` gives a handle for an agent that is already
registered:

```python
with kernel.agent_context("analyst") as ctx:
    ctx.evaluate_policy("echo")
    ctx.execute_tool("echo", "say", {"text": "hi"})
```

## Policy files

With `policy_paths` set, the files decide. A tool call reaches a rule as the
action `Action::"Tool::execute"` on the resource `Tool::"<tool name>"`.

```yaml
# policies/agents.yaml
rules:
  - id: "analysts-may-echo"
    effect: "permit"
    principal: "*"
    action: "Action::\"Tool::execute\""
    resource: "Tool::\"echo\""
    conditions:
      - "principal.role == \"analyst\""
```

```python
kernel = VakKernel(config=KernelConfig(
    policy=PolicyConfig(policy_paths=["policies/agents.yaml"]),
))
kernel.initialize()
kernel.register_agent(AgentConfig(agent_id="a1", name="Analyst", role="analyst"))
assert kernel.evaluate_policy("a1", "echo").is_allowed()
assert kernel.evaluate_policy("a1", "calculator").is_denied()   # no rule permits it
```

Once policy files are set:

- `SecurityConfig.allowed_tools` no longer applies. Write the allowlist as
  permit rules.
- `blocked_tools` still blocks, whatever the rules say.
- A file that doesn't load leaves the kernel refusing every call.

See [Writing policies](policies.md) for the rule language.

## Signing receipts with your own key (unreleased)

Without a key, each kernel signs its audit tree heads with a new one, so a
receipt proves nothing about who signed it. Make a key once with
`vak keygen audit.key`, keep the file secret, and give it to the kernel:

```python
kernel = VakKernel.from_config("vak.yaml", audit_signing_key_path="audit.key")
```

`vak pubkey audit.key` prints the public key to check receipts against.
In 0.4.0 the key can't be set from Python.

## How `execute_tool` runs a tool

- The tool receives `{"action": action, "params": parameters}`, the shape WASM
  skills take. On `main` (unreleased), the built-in `calculator` and
  `data_processor` get `parameters` with `action` added as their `operation`
  or `action` instead: `execute_tool("a", "calculator", "add",
  {"operands": [1, 2]})`. In 0.4.0 those two fail from Python; `echo` works.
- The kernel's policy decides, and its log records the decision before the
  tool runs and the outcome after. `response.receipt` names both entries and
  a signed tree head.
- A refused call raises `PolicyViolationError`. An unregistered agent raises
  `AgentNotFoundError`. A tool that ran and failed returns
  `success=False` with `error` set.
- `timeout_ms` (default 5000) applies when it is tighter than the kernel's
  `max_execution_time`. On `main` (unreleased), neither applies to a Python
  function registered with `register_tool` or `guard`: Python code can't be
  interrupted, so the call returns when the function does, and the log
  records what it did. In 0.4.0 such a call is reported as timed out while
  the function keeps running.
- In 0.4.0, `memory_limit_bytes` can't be below the kernel's
  `resources.max_memory_mb`; such a call is refused and nothing runs. On
  `main` (unreleased), a WASM skill runs under the smallest of
  `memory_limit_bytes`, the kernel's limit and the limit in its manifest. A
  built-in tool or a Python function runs in your process, where a per-call
  limit can't hold, so a tighter limit on one of those is still refused and
  nothing runs.
- In 0.4.0, two calls on one kernel at the same time, from different threads,
  fail with "Already borrowed". This is fixed on `main`.

## Information-flow labels (unreleased)

On `main`, `PolicyConfig(labels=LabelConfig(enabled=True))` turns on the
kernel's labels ([ADR 0014](adr/0014-information-flow-labels-per-agent-that-only-rise.md)).
Each agent then has a label that only rises, every response carries the
result's label, and policies can read the label of a call's arguments.

```python
from vak import AgentConfig, KernelConfig, VakKernel
from vak.config import LabelConfig, PolicyConfig, SecurityConfig

kernel = VakKernel(config=KernelConfig(
    security=SecurityConfig(allowed_tools=["echo"]),
    policy=PolicyConfig(labels=LabelConfig(
        enabled=True,
        sources={"crm_*": {"integrity": "trusted", "readers": ["sales"]}},
    )),
))
kernel.initialize()
kernel.register_agent(AgentConfig(agent_id="analyst", name="Analyst"))

# A page your framework fetched itself: declare it, since the kernel never saw it.
page = {"integrity": "untrusted", "sources": ["tool:browser"]}
response = kernel.execute_tool("analyst", "echo", "say", {"text": "..."}, label=page)
response.label  # {"integrity": "untrusted", "readers": "public", "sources": [...]}
```

- A label has `integrity` (`"trusted"` or `"untrusted"`), `readers`
  (`"public"` or a list) and `sources`. A part you leave out of a declared
  label is the lowest: trusted, public, no sources.
- A declared label can only raise the agent's label. Results the kernel
  returned are already in it, so declare only data from outside.
- `sources` gives each tool's results a label, by name pattern. A tool no
  pattern matches is untrusted, unless it is a built-in, so list your
  trusted Python tools there.
- With labels off, `response.label` is `None`, and declaring a label raises
  `ToolExecutionError` before anything runs.

### Value handles

Reading an untrusted page makes the agent's label untrusted, and every call
after it is labelled untrusted too. To keep the agent clean, have the kernel
hold the page and pass a handle instead
([ADR 0028](adr/0028-value-handles-label-arguments-by-what-they-refer-to.md)):

```python
page = kernel.execute_tool("analyst", "fetch", "get", {"url": url}, hold=True)
page.result   # {"$vak_handle": "h-..."}; page.handle is the id
page.label    # the page's label; the agent's label hasn't risen

# The kernel puts the page where the handle is before the tool runs, and
# labels this call by it. Calls that don't carry it stay trusted.
kernel.execute_tool("analyst", "summarize", "run", {"text": page.result})

kernel.read_handle("analyst", page.handle)    # {"value": ..., "label": ...}; raises the agent's label
kernel.release_handle("analyst", page.handle)  # True; the handle is now refused
```

A handle works only for the agent it was held for; any other handle raises
`PolicyViolationError`. Each agent holds at most 1024 values and 64 MiB.
With labels off, `hold=True` raises `ToolExecutionError`.

## Running your own functions (unreleased)

On `main`, `kernel.guard(agent_id)` wraps a Python function so every call goes
through policy, the rate limit and the audit log, and a refused call never
runs it. It keeps the function's name, docstring and signature, so framework
tool decorators see the same schema. `kernel.register_tool(name, func)` does
the registering alone.

```python
@kernel.guard("analyst")
def lookup_customer(customer_id: str) -> dict:
    """Look up a customer record."""
    ...
```

Neither is in 0.4.0. See [Agent frameworks](integrations.md) for LangGraph,
the OpenAI Agents SDK and the Claude Agent SDK.

## Skills

```python
kernel = VakKernel.from_config("vak.yaml")   # with security.trusted_skill_keys
name = kernel.load_skill("skills/my_skill/manifest.yaml")
print(kernel.list_skills(), kernel.get_skill(name))
```

The kernel verifies the skill's signature as it does at start-up. See
[Writing skills](skills.md).

## The audit log

```python
for entry in kernel.get_audit_logs(agent_id="analyst"):
    print(entry.details["kind"], entry.action, entry.policy_decision.effect.value)
# decision echo allow
# outcome echo allow
# decision shell deny

kernel.verify_audit_chain()          # True if the log is intact
kernel.get_audit_root_hash()         # the Merkle root, hex
kernel.export_audit_receipt()        # {'head': {'size', 'root'}, 'timestamp_ms', 'signature', 'public_key'}
```

On `main` (unreleased), each entry for a tool call also has
`details["request_id"]` and `details["arguments_sha256"]`, the SHA-256 of the
arguments as JSON with sorted keys and no spaces.

Only calls the kernel mediates are recorded; the SDK can't add entries of its
own. `evaluate_policy` records nothing. Set `audit.log_path` in a config file
to keep the log on disk.

## Exceptions

```
VakError
├── PolicyViolationError   refused by policy (policy_id, reason)
├── AgentNotFoundError     the agent isn't registered (agent_id)
├── ToolExecutionError     the call couldn't be made (tool_id, error)
└── AuditError             the audit log failed
```

## Not part of the kernel

These run in Python, in your process, and the kernel doesn't consult them:

- **Memory:** `store_memory`, `retrieve_memory`, `search_semantic` (a keyword
  match, not vector search), and `store_episode` and `retrieve_episodes`,
  which hash-chain episodes.
- **Voting:** `create_voting_session`, `cast_vote` (quadratic cost: weight
  squared), `tally_votes` and `detect_sycophancy`.
- **`vak.policy.PolicyEngine` and `vak.reasoner.ReasonerConfig`:** standalone
  evaluators. Both fail closed: what they can't check is not passed.

Use them as utilities. They are not covered by the audit log or by policy.

## Types and tests

The package ships type stubs and a `py.typed` marker, so mypy and pyright
check calls into it.

```bash
pytest python/tests/ -v
mypy python/vak/ --strict
cargo test --features python
```

## Upgrading from before 0.4.0

Early, unpublished versions of the Python package had methods that answered
from engines the kernel never consulted. They were removed before 0.4.0. See
[Upgrading](migration-guide.md#python-api-changes-before-040) if you have code
written against them.
