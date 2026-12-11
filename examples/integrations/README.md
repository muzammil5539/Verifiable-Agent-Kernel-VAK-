# Agent framework examples

Tools from LangGraph, the OpenAI Agents SDK and the Claude Agent SDK, each
sent through the VAK kernel with `kernel.guard`. Every script runs without an
API key and prints the audit log at the end.

```sh
pip install verifiable-agent-kernel langgraph langchain-core openai-agents claude-agent-sdk
python examples/integrations/langgraph_agent.py
python examples/integrations/openai_agent.py
python examples/integrations/claude_agent.py
```

`_shared.py` holds the kernel and the two tools: `get_weather` is allowed,
`delete_file` is refused before it runs. See
[docs/integrations.md](../../docs/integrations.md) for how each framework
hands the refusal back to the model and how to run a real model.
