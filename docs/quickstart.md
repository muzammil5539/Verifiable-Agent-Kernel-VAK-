# Quick start

Three short walk-throughs, one per way of using VAK. Each takes a few
minutes. [Installation](installation.md) covers getting the pieces.

## From the command line

This makes an audit key, runs one allowed call and one forbidden call, then
checks the log and a receipt the way an outside auditor would.

```bash
vak keygen audit.key > audit.pub     # the key that signs the log's tree heads
printf 'audit:\n  log_path: audit.jsonl\n' > vak.yaml

# Allowed: calculator is a built-in tool, and built-ins are allowed by default.
vak run -c vak.yaml --key audit.key calculator '{"operation":"add","operands":[2,3]}' > receipt.json

# Refused: no rule allows `shell`. Exit code 3 means refused.
vak run -c vak.yaml --key audit.key shell '{"cmd":"rm -rf /"}'

vak audit verify --log audit.jsonl
vak receipt verify receipt.json --log audit.jsonl --public-key "$(cat audit.pub)"
```

`audit.jsonl` now holds three entries: the decision and outcome of the
calculator call, and the refusal of the shell call. Every decision is recorded
before anything runs, so refusals are in the log too.

`receipt.json` is the response to the calculator call. Its receipt names the
call's two log entries and carries a tree head signed with `audit.key`. Anyone
holding `audit.pub` and the log can check it.

To see tampering caught, edit the log and verify again:

```bash
sed -i 's/"shell"/"calculator"/' audit.jsonl
vak audit verify --log audit.jsonl   # fails, exit code 5
```

`examples/demo.sh` in the repository runs all of this with a policy file.

## From Rust

```rust
use vak::kernel::config::KernelConfig;
use vak::prelude::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let kernel = Kernel::new(KernelConfig::default()).await?;

    let agent_id = AgentId::new();
    let session_id = SessionId::new();

    let request = ToolRequest::new(
        "calculator",
        serde_json::json!({ "operation": "add", "operands": [42, 58] }),
    );
    let response = kernel.execute(&agent_id, &session_id, request).await?;
    println!("success: {}, result: {:?}", response.success, response.result);

    for entry in kernel.get_audit_log().await {
        println!("{} {} {:?}", entry.agent_id, entry.action, entry.decision);
    }
    Ok(())
}
```

`KernelConfig::default()` denies by default, allows the four built-in tools
(`echo`, `calculator`, `data_processor`, `system_info`), and keeps the audit
log in memory. To use your own rules, list policy files in
`policy.policy_paths`; see [Writing policies](policies.md). To keep the log,
set `audit.log_path`; see [Configuration](configuration.md).

More examples are in `examples/`: `basic_agent.rs`, `policy_demo.rs`,
`cedar_check.rs` and `sign_skill.rs`. Run one with
`cargo run --example basic_agent`.

## From Python

```python
from vak import AgentConfig, VakKernel
from vak.exceptions import PolicyViolationError

kernel = VakKernel()
kernel.initialize()
kernel.register_agent(AgentConfig(agent_id="analyst", name="Analyst"))

# Allowed: echo is a built-in tool.
response = kernel.execute_tool(
    agent_id="analyst", tool_id="echo", action="say", parameters={"text": "hello"}
)
print(response.result)    # {'action': 'say', 'params': {'text': 'hello'}}
print(response.receipt)   # decision_leaf, outcome_leaf and a signed tree_head

# Refused: no rule allows `shell`, so nothing runs.
try:
    kernel.execute_tool(agent_id="analyst", tool_id="shell", action="run", parameters={})
except PolicyViolationError as err:
    print("refused:", err)

print(kernel.verify_audit_chain())    # True
print(kernel.export_audit_receipt())  # the log's signed tree head
```

### Your own Python functions as tools

> [!WARNING] Not in 0.4.0
> `kernel.guard()` and `register_tool()` are on `main` and
> ship in the next release. Until then, build the SDK from a clone
> (`maturin develop --release --features python`).

`kernel.guard` puts an ordinary Python function behind the kernel. Every call
is decided by policy and recorded, and a refused call never runs the function.

```python
from vak import AgentConfig, KernelConfig, VakKernel
from vak.config import SecurityConfig
from vak.exceptions import PolicyViolationError

kernel = VakKernel(config=KernelConfig(security=SecurityConfig(allowed_tools=["get_weather"])))
kernel.initialize()
kernel.register_agent(AgentConfig(agent_id="weather-bot", name="Weather bot"))

@kernel.guard("weather-bot")
def get_weather(city: str) -> str:
    """Get today's weather for a city."""
    return f"Sunny in {city}"

@kernel.guard("weather-bot")
def delete_file(path: str) -> str:
    raise RuntimeError("never runs")

print(get_weather("Lahore"))          # Sunny in Lahore

try:
    delete_file("/etc/hosts")         # not in allowed_tools
except PolicyViolationError as err:
    print("refused:", err)
```

Hand the guarded functions to LangGraph, the OpenAI Agents SDK or the Claude
Agent SDK as you would any tool; [Agent frameworks](integrations.md) shows
each.

## Next steps

- [How VAK works](concepts.md): the request path, policy, the audit log and receipts.
- [Writing policies](policies.md): rules for your own tools and agents.
- [Writing skills](skills.md): sandboxed, signed WASM tools.
- [Status and roadmap](status.md): what to rely on, and what is still in development.
