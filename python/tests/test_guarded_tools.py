"""Python functions as kernel tools (``register_tool`` and ``guard``).

A guarded function runs only when the kernel's policy allows it, and every
call, allowed or refused, is in the kernel's audit log. Skipped unless the
native module is built, except where ``VAK_REQUIRE_NATIVE`` is set.
"""

from __future__ import annotations

import inspect
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from vak import AgentConfig, KernelConfig, VakKernel
from vak.config import SecurityConfig
from vak.exceptions import AgentNotFoundError, PolicyViolationError, ToolExecutionError


@pytest.fixture
def kernel(native):
    kernel = VakKernel(
        config=KernelConfig(security=SecurityConfig(allowed_tools=["add", "explode", "opaque"]))
    )
    kernel.initialize()
    kernel.register_agent(AgentConfig(agent_id="bot", name="Bot"))
    return kernel


def test_a_guarded_function_runs_through_the_kernel(kernel):
    calls = []

    @kernel.guard("bot")
    def add(a: int, b: int = 1) -> int:
        """Add two numbers."""
        calls.append((a, b))
        return a + b

    assert add(2, b=3) == 5
    assert add(4) == 5
    assert calls == [(2, 3), (4, 1)]

    # Frameworks read the name, docstring and signature.
    assert add.__name__ == "add"
    assert add.__doc__ == "Add two numbers."
    assert list(inspect.signature(add).parameters) == ["a", "b"]

    log = kernel.get_audit_logs()
    assert len(log) == 4, "a decision and an outcome for each call"
    assert kernel.verify_audit_chain()


def test_a_tool_the_policy_does_not_allow_never_runs(kernel):
    calls = []

    @kernel.guard("bot")
    def delete_everything() -> str:
        calls.append(True)
        return "gone"

    with pytest.raises(PolicyViolationError):
        delete_everything()
    assert calls == []
    assert len(kernel.get_audit_logs()) == 1, "the refusal is recorded"


def test_guarded_calls_can_run_at_the_same_time(kernel):
    # Agent frameworks run a turn's tool calls on several threads at once.
    @kernel.guard("bot")
    def add(a: int, b: int) -> int:
        time.sleep(0.05)
        return a + b

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda n: add(n, n), range(8)))

    assert results == [n + n for n in range(8)]
    assert kernel.verify_audit_chain()


def test_an_exception_in_the_tool_fails_the_call(kernel):
    @kernel.guard("bot")
    def explode() -> None:
        raise RuntimeError("boom")

    with pytest.raises(ToolExecutionError, match="boom"):
        explode()


def test_a_result_that_is_not_json_like_fails_the_call(kernel):
    @kernel.guard("bot")
    def opaque() -> object:
        return object()

    with pytest.raises(ToolExecutionError, match="JSON"):
        opaque()


def test_an_unregistered_agent_is_refused(kernel):
    guarded = kernel.guard("stranger", lambda: 1, name="add")
    with pytest.raises(AgentNotFoundError):
        guarded()


def test_registering_needs_a_callable_and_a_free_name(kernel):
    with pytest.raises(TypeError):
        kernel.register_tool("add", 42)
    kernel.register_tool("add", lambda: 1)
    with pytest.raises(ValueError, match="already registered"):
        kernel.register_tool("add", lambda: 2)
    with pytest.raises(ValueError, match="built-in"):
        kernel.register_tool("echo", lambda: 3)
