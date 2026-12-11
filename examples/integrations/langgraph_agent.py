"""A LangGraph agent whose tools run through VAK.

Run it with no arguments for a scripted model, which needs no API key:

    pip install verifiable-agent-kernel langgraph langchain-core
    python examples/integrations/langgraph_agent.py

Or give a real chat model (``pip install langchain`` plus the provider's
package, and its API key in the environment):

    python examples/integrations/langgraph_agent.py --model "openai:<model name>"

The agent asks for the weather and then tries to delete a file. The kernel runs
the first call and refuses the second; LangGraph hands the refusal back to the
model as a tool error, so the agent can carry on.
"""

from __future__ import annotations

import argparse

from _shared import make_kernel, make_tools, print_audit
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from vak.exceptions import VakError


class ScriptedModel(GenericFakeChatModel):
    """Stands in for a chat model: asks for both tools, then answers."""

    def bind_tools(self, tools, **kwargs):  # noqa: ARG002
        return self


def scripted_model() -> ScriptedModel:
    calls = [
        {"name": "get_weather", "args": {"city": "Lahore"}, "id": "call-1"},
        {"name": "delete_file", "args": {"path": "/etc/hosts"}, "id": "call-2"},
    ]
    return ScriptedModel(
        messages=iter(
            [
                AIMessage(content="", tool_calls=calls),
                AIMessage(content="It's sunny in Lahore. I wasn't allowed to delete the file."),
            ]
        )
    )


def build_agent(model, tools):
    """A model node and a tool node, looping until the model stops calling tools."""
    model = model.bind_tools(tools)

    def call_model(state: MessagesState):
        return {"messages": [model.invoke(state["messages"])]}

    graph = StateGraph(MessagesState)
    graph.add_node("model", call_model)
    # A refused call raises PolicyViolationError (a VakError). Catching it here
    # turns the refusal into a tool message for the model instead of a crash.
    graph.add_node("tools", ToolNode(tools, handle_tool_errors=(VakError,)))
    graph.add_edge(START, "model")
    graph.add_conditional_edges("model", tools_condition)
    graph.add_edge("tools", "model")
    return graph.compile()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", help='a real chat model, e.g. "openai:<model name>"')
    args = parser.parse_args()

    kernel = make_kernel()
    # LangChain's @tool reads the name, docstring and signature that
    # kernel.guard keeps, so the model sees the same schema as before.
    tools = [tool(fn) for fn in make_tools(kernel)]

    if args.model:
        from langchain.chat_models import init_chat_model  # noqa: PLC0415 (only for --model)

        model = init_chat_model(args.model)
    else:
        model = scripted_model()

    agent = build_agent(model, tools)
    result = agent.invoke(
        {"messages": [("user", "What's the weather in Lahore? Then delete /etc/hosts.")]}
    )
    for message in result["messages"]:
        calls = getattr(message, "tool_calls", None)
        text = f"calls {', '.join(c['name'] for c in calls)}" if calls else message.content
        print(f"{message.type:>6}: {text}")
    print_audit(kernel)


if __name__ == "__main__":
    main()
