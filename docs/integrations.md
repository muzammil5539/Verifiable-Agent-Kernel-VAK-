# Agent frameworks

Most agent frameworks call tools that are plain Python functions. Wrap the
function with `kernel.guard`, then hand it to the framework as usual. Every call
the model makes then goes through VAK: the policy decides first (default deny),
the decision is written to the audit log, and only an allowed call runs the
function body.

> [!WARNING] Unreleased
> `guard` and `register_tool` are on `main` and will be in the
> next release. The 0.4.0 package on PyPI doesn't have them, so build the
> package from a checkout to use this page:
>
> ```sh
> pip install maturin
> maturin develop --release --features python
> ```

```python
from vak import AgentConfig, KernelConfig, VakKernel
from vak.config import SecurityConfig

kernel = VakKernel(config=KernelConfig(security=SecurityConfig(allowed_tools=["get_weather"])))
kernel.initialize()
kernel.register_agent(AgentConfig(agent_id="weather-bot", name="Weather bot"))

@kernel.guard("weather-bot")
def get_weather(city: str) -> str:
    """Get today's weather for a city."""
    return f"Sunny in {city}"
```

`guard` keeps the function's name, docstring and signature, so a framework that
builds a tool schema from them sees the same schema as before. The tool's name
in the policy is the function's name, or `name=` if you pass one.

A refused call raises `PolicyViolationError` and the function never runs. An
exception inside the function, or a return value that isn't JSON-like (dicts,
lists, strings, numbers, booleans, `None`), raises `ToolExecutionError`. Both are
`VakError`s. Each framework has its own way to hand that error back to the
model, shown below.

`guard` is a shorthand for `register_tool(name, func)` plus a wrapper that calls
`execute_tool`. It takes synchronous functions. In an async framework, guard
the synchronous function and call it with `asyncio.to_thread`, as the Claude
Agent SDK example does.

## Examples

Each script in `examples/integrations/` runs without an API key, using a
scripted model, and prints the audit log at the end:

| Framework | Script | Install |
|---|---|---|
| LangGraph | `langgraph_agent.py` | `pip install langgraph langchain-core` |
| OpenAI Agents SDK | `openai_agent.py` | `pip install openai-agents` |
| Claude Agent SDK | `claude_agent.py` | `pip install claude-agent-sdk` |

```sh
maturin develop --release --features python    # from a checkout, until the next release
pip install langgraph langchain-core
python examples/integrations/langgraph_agent.py
```

```text
 human: What's the weather in Lahore? Then delete /etc/hosts.
    ai: calls get_weather, delete_file
  tool: Sunny and 24 C in Lahore
  tool: Error: PolicyViolationError("Policy violation: Tool 'delete_file' is not in the allowed tools list")
 Please fix your mistakes.
    ai: It's sunny in Lahore. I wasn't allowed to delete the file.

Audit log:
  get_weather  allow  decision
  get_weather  allow  outcome
  delete_file  deny   decision
Hash chain verifies: True
```

## LangGraph

Wrap the guarded function with LangChain's `@tool` and let the tool node turn a
`VakError` into a tool message:

```python
from langchain_core.tools import tool
from langgraph.prebuilt import ToolNode
from vak.exceptions import VakError

tools = [tool(get_weather)]
tool_node = ToolNode(tools, handle_tool_errors=(VakError,))
```

LangGraph runs one turn's tool calls on several threads; the kernel takes
calls from several threads at once. For a real model, run the script with
`--model "provider:model-name"` (needs `pip install langchain` and the
provider's package).

## OpenAI Agents SDK

```python
from agents import function_tool

def refusal_text(ctx, error):
    return str(error)

tools = [function_tool(get_weather, failure_error_function=refusal_text)]
```

Without `failure_error_function` the SDK tells the model only that an error
occurred. For a real model, run the script with `--model "<model name>"` and
`OPENAI_API_KEY` set.

## Claude Agent SDK

SDK tools are async and sit on an in-process MCP server. Call the guarded
function on a worker thread and return a refusal as an error result:

```python
import asyncio
from claude_agent_sdk import create_sdk_mcp_server, tool
from vak.exceptions import VakError

@tool("get_weather", "Get today's weather for a city.", {"city": str})
async def weather(args):
    try:
        text = await asyncio.to_thread(get_weather, **args)
    except VakError as error:
        return {"content": [{"type": "text", "text": str(error)}], "is_error": True}
    return {"content": [{"type": "text", "text": text}]}

server = create_sdk_mcp_server("vak", tools=[weather])
```

Without `--live` the script calls the tool handlers directly, as the MCP server
does for Claude. With `--live` and `ANTHROPIC_API_KEY` set, Claude calls them.

For Claude Desktop, Claude Code or any other MCP client, `vak mcp` serves the
kernel's own tools without Python; see [The vak command](cli.md).
