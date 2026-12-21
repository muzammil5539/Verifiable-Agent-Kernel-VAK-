"""Information-flow labels and value handles through the Python SDK
(ADR 0014, ADR 0028).

``execute_tool`` declares the label of data the kernel never returned and
answers with the result's label. Skipped unless the native module is
built, except where ``VAK_REQUIRE_NATIVE`` is set.
"""

from __future__ import annotations

import pytest
from vak import AgentConfig, KernelConfig, ToolRequest, VakKernel
from vak.config import LabelConfig, PolicyConfig, SecurityConfig
from vak.exceptions import PolicyViolationError, ToolExecutionError, VakError


def labelled_kernel(**labels):
    kernel = VakKernel(
        config=KernelConfig(
            security=SecurityConfig(allowed_tools=["echo", "summarize", "lookup"]),
            policy=PolicyConfig(labels=LabelConfig(enabled=True, **labels)),
        )
    )
    kernel.initialize()
    kernel.register_agent(AgentConfig(agent_id="bot", name="Bot"))
    return kernel


def test_a_call_returns_its_results_label(native):
    kernel = labelled_kernel()
    response = kernel.execute_tool("bot", "echo", "say", {"text": "hi"})
    assert response.success
    assert response.label == {
        "integrity": "trusted",
        "readers": "public",
        "sources": ["tool:echo"],
    }


def test_a_declared_label_reaches_the_result_and_stays(native):
    kernel = labelled_kernel()
    page = {"integrity": "untrusted", "sources": ["tool:browser"]}
    first = kernel.execute_tool("bot", "echo", "say", {"text": "fetched"}, label=page)
    assert first.label["integrity"] == "untrusted"
    assert first.label["sources"] == ["tool:browser", "tool:echo"]

    # The agent's label only rises, so a later call is untrusted too.
    later = kernel.execute_tool("bot", "echo", "say", {"text": "later"})
    assert later.label["integrity"] == "untrusted"


def test_a_request_object_carries_its_label(native):
    kernel = labelled_kernel()
    request = ToolRequest(
        tool_id="echo",
        agent_id="bot",
        action="say",
        parameters={"text": "x"},
        label={"readers": ["sales"]},
    )
    assert kernel.execute_tool_request(request).label["readers"] == ["sales"]


def test_source_labels_come_from_the_config(native):
    kernel = labelled_kernel(sources={"lookup": {"integrity": "trusted", "readers": ["ops"]}})
    kernel.register_tool("lookup", lambda key="": {"key": key})
    response = kernel.execute_tool("bot", "lookup", "run", {"key": "a"})
    assert response.success, response.error
    assert response.label == {
        "integrity": "trusted",
        "readers": ["ops"],
        "sources": ["tool:lookup"],
    }


def test_an_unlisted_python_tool_is_untrusted(native):
    kernel = labelled_kernel()
    kernel.register_tool("summarize", lambda text="": text[:3])
    response = kernel.execute_tool("bot", "summarize", "run", {"text": "hello"})
    assert response.label["integrity"] == "untrusted"


@pytest.mark.parametrize(
    "label",
    [
        {"integrity": "maybe"},
        {"readers": "everyone"},
        {"integrity": "trusted", "colour": "blue"},
    ],
)
def test_a_malformed_label_is_refused_and_nothing_runs(native, label):
    kernel = labelled_kernel()
    with pytest.raises(ToolExecutionError):
        kernel.execute_tool("bot", "echo", "say", {}, label=label)
    assert kernel.get_audit_logs() == []


def test_with_labels_off_there_is_no_label_and_declaring_one_is_refused(native):
    kernel = VakKernel(config=KernelConfig(security=SecurityConfig(allowed_tools=["echo"])))
    kernel.initialize()
    kernel.register_agent(AgentConfig(agent_id="bot", name="Bot"))
    assert kernel.execute_tool("bot", "echo", "say", {}).label is None
    with pytest.raises(ToolExecutionError, match="labels are off"):
        kernel.execute_tool("bot", "echo", "say", {}, label={"integrity": "untrusted"})


def test_a_held_result_is_a_handle_and_the_agent_stays_clean(native):
    kernel = labelled_kernel(sources={"lookup": {"integrity": "untrusted"}})
    kernel.register_tool("lookup", lambda key="": {"page": key})

    held = kernel.execute_tool("bot", "lookup", "run", {"key": "a"}, hold=True)
    assert held.success, held.error
    assert held.result == {"$vak_handle": held.handle}
    assert held.label["integrity"] == "untrusted"

    # Holding didn't raise the agent's label: a plain call is still trusted.
    assert kernel.execute_tool("bot", "echo", "say", {}).label["integrity"] == "trusted"

    # The handle in parameters reaches the tool as the value, and the call
    # is labelled by it.
    used = kernel.execute_tool("bot", "echo", "say", {"quote": held.result})
    assert used.result["params"]["quote"] == {"page": "a"}
    assert used.label["integrity"] == "untrusted"


def test_reading_and_releasing_a_handle(native):
    kernel = labelled_kernel(sources={"lookup": {"integrity": "untrusted"}})
    kernel.register_tool("lookup", lambda key="": {"page": key})
    held = kernel.execute_tool("bot", "lookup", "run", {"key": "b"}, hold=True)

    read = kernel.read_handle("bot", held.handle)
    assert read["value"] == {"page": "b"}
    assert read["label"]["integrity"] == "untrusted"
    assert kernel.read_handle("bot", held.result)["value"] == {"page": "b"}

    assert kernel.release_handle("bot", held.result) is True
    assert kernel.release_handle("bot", held.handle) is False
    with pytest.raises(PolicyViolationError):
        kernel.read_handle("bot", held.handle)
    with pytest.raises(PolicyViolationError):
        kernel.execute_tool("bot", "echo", "say", {"quote": held.result})
    with pytest.raises(VakError):
        kernel.read_handle("bot", {"id": held.handle})


def test_a_handle_belongs_to_its_agent(native):
    kernel = labelled_kernel()
    kernel.register_agent(AgentConfig(agent_id="other", name="Other"))
    held = kernel.execute_tool("bot", "echo", "say", {"text": "mine"}, hold=True)
    with pytest.raises(PolicyViolationError):
        kernel.read_handle("other", held.handle)


def test_with_labels_off_nothing_is_held(native):
    kernel = VakKernel(config=KernelConfig(security=SecurityConfig(allowed_tools=["echo"])))
    kernel.initialize()
    kernel.register_agent(AgentConfig(agent_id="bot", name="Bot"))
    with pytest.raises(ToolExecutionError, match="labels are off"):
        kernel.execute_tool("bot", "echo", "say", {}, hold=True)
    assert kernel.execute_tool("bot", "echo", "say", {}).handle is None
