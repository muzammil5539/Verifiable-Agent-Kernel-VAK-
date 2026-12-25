"""The SDK on the native kernel (finding I4).

``execute_tool`` runs through ``Kernel::execute``: the kernel's policy
decides, its audit log records the call, and a refusal or failure is
never reported as a success. Skipped unless the native module is built
(``maturin develop``), except where ``VAK_REQUIRE_NATIVE`` is set.
"""

import hashlib
import os
import time

import pytest

if os.environ.get("VAK_REQUIRE_NATIVE"):
    # CI builds the module first: a missing module is a failure there.
    from vak import _vak_native
else:
    _vak_native = pytest.importorskip("vak._vak_native")


@pytest.fixture
def native():
    kernel = _vak_native.Kernel.default()
    kernel.register_agent("agent-1", "Agent One", {})
    return kernel


def test_a_tool_runs_through_the_kernel(native):
    result = native.execute_tool(
        "echo", "agent-1", "say", {"text": "hello"}, 5000, 128 * 1024 * 1024
    )
    assert result["success"] is True
    assert result["result"] == {"action": "say", "params": {"text": "hello"}}
    # The kernel's receipt: the decision leaf and the outcome leaf.
    assert result["receipt"]["decision_leaf"] == 0
    assert result["receipt"]["outcome_leaf"] == 1
    # Both entries say which call it was, by a digest of its arguments.
    sent = b'{"action":"say","params":{"text":"hello"}}'
    for entry in native.get_audit_logs({}):
        assert entry["details"]["request_id"] == result["request_id"]
        assert entry["details"]["arguments_sha256"] == hashlib.sha256(sent).hexdigest()


def test_a_tool_the_kernel_refuses_raises(native):
    with pytest.raises(PermissionError) as refused:
        native.execute_tool("no_such_tool", "agent-1", "run", {}, 5000, 128 * 1024 * 1024)
    policy_id, reason = refused.value.args
    assert policy_id and reason


def test_a_tool_that_fails_reports_failure(native):
    # The built-in calculator wants "operation" and "operands".
    result = native.execute_tool(
        "calculator", "agent-1", "add", {"a": 1, "b": 2}, 5000, 128 * 1024 * 1024
    )
    assert result["success"] is False
    assert result["error"]


def test_a_tighter_memory_limit_on_a_built_in_is_refused(native):
    # Built-ins run in this process, where a per-call limit can't hold.
    with pytest.raises(RuntimeError, match="nothing ran"):
        native.execute_tool("echo", "agent-1", "say", {}, 5000, 1024 * 1024)


def test_a_python_function_is_not_reported_failed_while_it_runs():
    # It can't be interrupted, so the kernel waits and records what happened.
    kernel = _vak_native.Kernel.from_settings(
        {"timeout_ms": 50, "allowed_tools": ["slow"]}
    )
    kernel.register_agent("agent-1", "Agent One", {})
    finished = []

    def slow():
        time.sleep(0.3)
        finished.append(True)
        return "done"

    kernel.register_tool("slow", slow)
    result = kernel.execute_tool("slow", "agent-1", "slow", {}, 50, 128 * 1024 * 1024)
    assert result["success"] is True, result["error"]
    assert result["result"] == "done"
    assert finished == [True]


def test_the_built_in_calculator_and_data_processor_run(native):
    # Both read their arguments at the top level, not under "params".
    result = native.execute_tool(
        "calculator", "agent-1", "add", {"operands": [1, 2]}, 5000, None
    )
    assert result["success"] is True, result["error"]
    assert result["result"]["result"] == 3

    result = native.execute_tool(
        "data_processor", "agent-1", "count", {"data": [1, 2, 3]}, 5000, None
    )
    assert result["success"] is True, result["error"]
    assert result["result"]["count"] == 3

    with pytest.raises(ValueError, match="operation"):
        native.execute_tool(
            "calculator",
            "agent-1",
            "add",
            {"operation": "divide", "operands": [1, 2]},
            5000,
            None,
        )


def test_a_config_file_with_the_default_memory_runs_built_ins(tmp_path):
    # resources.max_memory_mb defaults to 256, above the SDK's old 128 MiB
    # agent default, which then counted as a tighter limit and was refused.
    from vak import AgentConfig, VakKernel

    path = tmp_path / "vak.yaml"
    path.write_text("security:\n  allowed_tools: [echo]\n")
    kernel = VakKernel.from_config(path)
    kernel.register_agent(AgentConfig(agent_id="a", name="A"))
    assert kernel.execute_tool("a", "echo", "say").success is True


def test_receipts_are_signed_with_the_key_in_the_file(tmp_path):
    from vak import VakKernel
    from vak.exceptions import VakError

    key = tmp_path / "audit.key"
    key.write_text("11" * 32 + "\n")

    heads = []
    for _ in range(2):
        kernel = VakKernel(audit_signing_key_path=key)
        kernel.initialize()
        heads.append(kernel.export_audit_receipt())
    assert heads[0]["public_key"] == heads[1]["public_key"]
    default = _vak_native.Kernel.default().export_audit_receipt()
    assert default["public_key"] != heads[0]["public_key"]

    key.write_text("not a key")
    with pytest.raises(VakError, match="audit signing key"):
        VakKernel(audit_signing_key_path=key).initialize()


def test_typed_policy_settings_reach_the_kernel(tmp_path):
    limits = tmp_path / "limits.json"
    limits.write_text(
        '{"tools": [{"tool": "calculator", "constraints": [{"name": "add_only",'
        ' "type": "IN", "field": "operation", "values": ["add"]}]}]}'
    )
    kernel = _vak_native.Kernel.from_settings(
        {"argument_limits": str(limits), "datalog": True}
    )
    kernel.register_agent("agent-1", "Agent One", {})
    args = {"operands": [2, 3]}
    assert kernel.execute_tool("calculator", "agent-1", "add", args, 5000, None)["success"]
    with pytest.raises(PermissionError):
        kernel.execute_tool("calculator", "agent-1", "multiply", args, 5000, None)


def test_an_unknown_policy_format_is_refused():
    with pytest.raises(ValueError, match="policy_format"):
        _vak_native.Kernel.from_settings({"policy_format": "rego"})


def test_an_agent_with_a_role_passes_the_default_cedar_schema(tmp_path):
    # The SDK records a role for every agent, so the schema must take it.
    policy = tmp_path / "policy.cedar"
    policy.write_text('@id("any") permit (principal, action, resource);')
    kernel = _vak_native.Kernel.from_settings(
        {"policy_format": "cedar", "policy_paths": [str(policy)]}
    )
    kernel.register_agent("agent-1", "Agent One", {"role": "default"})
    result = kernel.execute_tool("echo", "agent-1", "say", {}, 5000, None)
    assert result["success"] is True, result["error"]
