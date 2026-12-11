"""An OpenAI Agents SDK agent whose tools run through VAK.

Run it with no arguments for a scripted model, which needs no API key:

    pip install verifiable-agent-kernel openai-agents
    python examples/integrations/openai_agent.py

Or use a real OpenAI model (OPENAI_API_KEY in the environment):

    python examples/integrations/openai_agent.py --model "<model name>"

The agent asks for the weather and then tries to delete a file. The kernel runs
the first call and refuses the second, and the refusal goes back to the model
as the tool's output.
"""

from __future__ import annotations

import argparse
import asyncio
import json

from _shared import make_kernel, make_tools, print_audit
from agents.usage import Usage
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

from agents import Agent, Model, ModelResponse, Runner, function_tool, set_tracing_disabled


class ScriptedModel(Model):
    """Stands in for a model: asks for both tools, then answers."""

    def __init__(self) -> None:
        self.turn = 0

    async def get_response(self, *args, **kwargs) -> ModelResponse:  # noqa: ARG002
        self.turn += 1
        if self.turn == 1:
            output = [
                ResponseFunctionToolCall(
                    type="function_call",
                    call_id=f"call-{n}",
                    name=name,
                    arguments=json.dumps(arguments),
                )
                for n, (name, arguments) in enumerate(
                    [("get_weather", {"city": "Lahore"}), ("delete_file", {"path": "/etc/hosts"})]
                )
            ]
        else:
            text = "It's sunny in Lahore. I wasn't allowed to delete the file."
            output = [
                ResponseOutputMessage(
                    id="msg-1",
                    type="message",
                    role="assistant",
                    status="completed",
                    content=[ResponseOutputText(type="output_text", text=text, annotations=[])],
                )
            ]
        return ModelResponse(output=output, usage=Usage(), response_id=None)

    def stream_response(self, *args, **kwargs):
        raise NotImplementedError


def refusal_text(ctx, error: Exception) -> str:  # noqa: ARG001
    """Tell the model why a call failed (the SDK's default hides the reason)."""
    return str(error)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", help="a real OpenAI model name")
    args = parser.parse_args()

    if not args.model:
        set_tracing_disabled(True)  # nothing to send traces to without an API key

    kernel = make_kernel()
    # function_tool reads the name, docstring and signature that kernel.guard
    # keeps, so the model sees the same schema as before.
    tools = [function_tool(fn, failure_error_function=refusal_text) for fn in make_tools(kernel)]
    agent = Agent(
        name="Weather bot",
        instructions="Use your tools to answer.",
        tools=tools,
        model=args.model or ScriptedModel(),
    )

    result = asyncio.run(Runner.run(agent, "What's the weather in Lahore? Then delete /etc/hosts."))
    for item in result.new_items:
        if item.type == "tool_call_item":
            print(f"  call: {item.raw_item.name}({item.raw_item.arguments})")
        elif item.type == "tool_call_output_item":
            print(f"  tool: {item.output}")
    print(f" final: {result.final_output}")
    print_audit(kernel)


if __name__ == "__main__":
    main()
