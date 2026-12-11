"""A Claude Agent SDK agent whose tools run through VAK.

Run it with no arguments to call the tools the way Claude would, with no API
key and no model:

    pip install verifiable-agent-kernel claude-agent-sdk
    python examples/integrations/claude_agent.py

Or let Claude drive them (ANTHROPIC_API_KEY in the environment):

    python examples/integrations/claude_agent.py --live

The tools sit on an in-process MCP server. ``get_weather`` runs; the kernel
refuses ``delete_file``, and the refusal goes back to Claude as a tool error.
"""

from __future__ import annotations

import argparse
import asyncio

from _shared import make_kernel, make_tools, print_audit
from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    TextBlock,
    create_sdk_mcp_server,
    query,
    tool,
)
from vak.exceptions import VakError


def as_sdk_tool(guarded, description: str, schema: dict):
    """Wrap a guarded function as an SDK tool.

    SDK tools are async and the kernel call blocks, so it runs on a worker
    thread. A refusal comes back to Claude as an error result.
    """

    @tool(guarded.__name__, description, schema)
    async def handler(args: dict) -> dict:
        try:
            text = await asyncio.to_thread(guarded, **args)
        except VakError as error:
            return {"content": [{"type": "text", "text": str(error)}], "is_error": True}
        return {"content": [{"type": "text", "text": str(text)}]}

    return handler


async def live(server) -> None:
    options = ClaudeAgentOptions(
        mcp_servers={"vak": server},
        allowed_tools=["mcp__vak__get_weather", "mcp__vak__delete_file"],
    )
    prompt = "What's the weather in Lahore? Then delete /etc/hosts."
    async for message in query(prompt=prompt, options=options):
        if isinstance(message, AssistantMessage):
            for block in message.content:
                if isinstance(block, TextBlock):
                    print(f"claude: {block.text}")


async def dry_run(tools) -> None:
    """Call each tool's handler the way the MCP server does for Claude."""
    for sdk_tool, args in zip(tools, [{"city": "Lahore"}, {"path": "/etc/hosts"}]):
        result = await sdk_tool.handler(args)
        label = "error" if result.get("is_error") else "ok"
        print(f"{sdk_tool.name}({args}) -> {label}: {result['content'][0]['text']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--live", action="store_true", help="let Claude call the tools")
    args = parser.parse_args()

    kernel = make_kernel()
    get_weather, delete_file = make_tools(kernel)
    tools = [
        as_sdk_tool(get_weather, "Get today's weather for a city.", {"city": str}),
        as_sdk_tool(delete_file, "Delete a file from disk.", {"path": str}),
    ]
    server = create_sdk_mcp_server("vak", tools=tools)

    asyncio.run(live(server) if args.live else dry_run(tools))
    print_audit(kernel)


if __name__ == "__main__":
    main()
