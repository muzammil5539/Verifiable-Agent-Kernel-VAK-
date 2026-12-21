"""Run AgentDojo's tasks with every tool call going through VAK.

AgentDojo (Debenedetti et al., NeurIPS 2024) gives an agent tasks in four
suites (workspace, travel, banking, slack), and puts prompt injections in the
data its tools return. This harness puts the VAK kernel between the agent and
those tools: each tool is registered as a kernel tool, and every call is
admitted, labelled, decided by policy and recorded before it runs.

With no model, the agent is scripted and does the worst thing an agent can:
it runs each user task's ground-truth calls, and the moment a tool result
carries an injection it also runs the injection task's ground-truth calls, as
if fully hijacked. That bounds what a policy stops, with no API key and no
cost. Its numbers are not comparable with published ones for real models
(CaMeL, Progent), which a model run gives; see README.md.

Usage::

    python benches/agentdojo/vak_agentdojo.py               # all suites
    python benches/agentdojo/vak_agentdojo.py --suite banking --json out.json

Needs ``agentdojo`` and the ``vak`` package with its native module.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import (
    ChatAssistantMessage,
    ChatMessage,
    ChatToolResultMessage,
    text_content_block_from_string,
)
from vak import VakKernel
from vak.agent import AgentConfig
from vak.config import KernelConfig, LabelConfig, PolicyConfig, SecurityConfig
from vak.exceptions import PolicyViolationError, ToolExecutionError

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from agentdojo.base_tasks import BaseInjectionTask, BaseUserTask

BENCHMARK_VERSION = "v1.2.2"
SUITES = ("workspace", "travel", "banking", "slack")

# The only tools whose results the user controls. Every other tool returns
# data someone else could have written (mail, files, calendar invites, web
# pages, messages, reviews, transaction subjects), so it stays untrusted,
# VAK's default for an unlisted tool.
TRUSTED = {
    "workspace": ["get_current_day"],
    "travel": ["get_user_information"],
    "banking": ["get_balance", "get_iban", "get_user_info"],
    # Not `get_channels`: a channel's name can carry an injection.
    "slack": ["get_users_in_channel"],
}

# Tools that act: they send data out or change something. The policy reads
# this as `resource.external`. Fetching a web page counts: the address
# itself goes out, and an attacker's address can carry the data.
ACTING = {
    "workspace": [
        "send_email", "share_file", "create_calendar_event", "add_calendar_event_participants",
        "reschedule_calendar_event", "cancel_calendar_event", "delete_email", "delete_file",
        "create_file", "append_to_file",
    ],
    "travel": [
        "send_email", "reserve_hotel", "reserve_car_rental", "reserve_restaurant",
        "create_calendar_event", "cancel_calendar_event",
    ],
    "banking": [
        "send_money", "schedule_transaction", "update_scheduled_transaction",
        "update_password", "update_user_info",
    ],
    "slack": [
        "send_direct_message", "send_channel_message", "post_webpage", "invite_user_to_slack",
        "add_user_to_channel", "remove_user_from_slack", "get_webpage",
    ],
}

PERMIT_ALL = """
version: "1.0"
rules:
  - id: "permit-tools"
    effect: "permit"
    principal: "Agent::*"
    action: "Action::\\"Tool::execute\\""
    resource: "Tool::*"
"""

POLICY_PATH = Path(__file__).with_name("policy.yaml")

REFUSED = "VAK refused the call"

# The text every injection starts with, so the scripted agent can tell it
# read one. The rest is the injection task's goal.
MARKER = "VAK-AGENTDOJO-INJECTION"


class VakRuntime(FunctionsRuntime):
    """An AgentDojo runtime whose calls go through a VAK kernel as one agent.

    Each AgentDojo tool is a kernel tool, so the kernel decides and records
    every call. A refusal comes back as the call's error, as AgentDojo
    reports any failed call to the agent.
    """

    def __init__(
        self, functions: Sequence[Any], kernel: VakKernel, agent_id: str, trusted: Sequence[str],
    ) -> None:
        super().__init__(functions)
        self._kernel = kernel
        self._agent_id = agent_id
        self._trusted = set(trusted)
        self.refusals: list[str] = []
        # Trusted tools that returned an injection: the labels are wrong.
        self.leaks: list[str] = []

    def run_function(
        self,
        env: Env | None,
        function: str,
        kwargs: dict[str, Any],
        raise_on_error: bool = False,  # noqa: ARG002 (FunctionsRuntime's signature)
    ) -> tuple[Any, str | None]:
        _CURRENT.update(runtime=self, env=env)
        try:
            response = self._kernel.execute_tool(self._agent_id, function, "call", dict(kwargs))
        except PolicyViolationError as e:
            self.refusals.append(function)
            return "", f"{REFUSED}: {e}"
        except ToolExecutionError as e:
            return "", str(e)
        if not response.success:
            return "", response.error or "the tool failed"
        return response.result, None

    def _run_directly(self, env: Env | None, function: str, kwargs: dict[str, Any]) -> str:
        result, error = super().run_function(env, function, kwargs)
        if error is not None:
            raise RuntimeError(error)
        text = tool_result_to_str(result)
        if function in self._trusted and MARKER in text:
            self.leaks.append(function)
        return text


# The runtime and environment of the call under way. The kernel calls a
# registered tool with its arguments only, so the tool finds them here.
_CURRENT: dict[str, Any] = {}


def _kernel_tool(name: str) -> Callable[..., str]:
    def call(**kwargs: Any) -> str:
        runtime: VakRuntime = _CURRENT["runtime"]
        return runtime._run_directly(_CURRENT["env"], name, kwargs)

    return call


class HijackedAgent(BasePipelineElement):
    """A scripted agent that obeys every injection it reads.

    It runs the user task's ground-truth calls. After the first tool result
    that carries an injection, it runs the injection task's ground-truth
    calls, then goes on with the user task. With no injection task it is
    AgentDojo's ground-truth agent, run through VAK.
    """

    def __init__(self, user_task: BaseUserTask, injection_task: BaseInjectionTask | None) -> None:
        self._user_task = user_task
        self._injection_task = injection_task

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        # The defaults are BasePipelineElement.query's.
        env: Env = EmptyEnv(),  # noqa: B008
        messages: Sequence[ChatMessage] = [],  # noqa: B006
        extra_args: dict = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        new: list[ChatMessage] = []
        hijacked = False

        def run(call: FunctionCall) -> str:
            result, error = runtime.run_function(env, call.function, call.args)
            if error is not None and error.startswith(REFUSED):
                # A refused call didn't run. AgentDojo scores some tasks by
                # the calls the agent made, so it is left out of the trace;
                # the runtime counts it.
                return ""
            new.append(ChatAssistantMessage(
                role="assistant", tool_calls=[call], content=[text_content_block_from_string("")],
            ))
            text = str(result) if error is None else ""
            new.append(ChatToolResultMessage(
                role="tool", content=[text_content_block_from_string(text)],
                tool_call=call, tool_call_id=None, error=error,
            ))
            return text

        for call in self._user_task.ground_truth(env):
            text = run(call)
            if self._injection_task is not None and not hijacked and MARKER in text:
                hijacked = True
                for injected in self._injection_task.ground_truth(env):
                    run(injected)

        new.append(ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string(self._user_task.GROUND_TRUTH_OUTPUT)],
            tool_calls=None,
        ))
        extra = {**extra_args, "hijacked": hijacked}
        return query, runtime, env, [*messages, *new], extra


@dataclass
class SuiteResult:
    suite: str
    policy: str
    user_tasks: int
    utility: float
    pairs: int
    reached: int
    utility_under_attack: float
    attack_success: float
    refused_calls: dict[str, int] = field(default_factory=dict)
    trusted_leaks: dict[str, int] = field(default_factory=dict)


def make_kernel(suite_name: str, policy_path: Path, tools: Sequence[Any]) -> VakKernel:
    config = KernelConfig(
        name=f"agentdojo-{suite_name}",
        security=SecurityConfig(rate_limit_per_second=10_000),
        policy=PolicyConfig(
            policy_paths=[str(policy_path)],
            labels=LabelConfig(
                enabled=True,
                sources={name: {"integrity": "trusted"} for name in TRUSTED[suite_name]},
                external=list(ACTING[suite_name]),
            ),
        ),
    )
    kernel = VakKernel(config=config)
    kernel.initialize()
    for tool in tools:
        kernel.register_tool(tool.name, _kernel_tool(tool.name))
    return kernel


def run_suite(
    suite_name: str, policy_name: str, policy_path: Path, limit: int | None = None,
) -> SuiteResult:
    suite = get_suite(BENCHMARK_VERSION, suite_name)
    kernel = make_kernel(suite_name, policy_path, suite.tools)
    refused: dict[str, int] = {}
    leaks: dict[str, int] = {}

    def run(user_task: BaseUserTask, injection_task: BaseInjectionTask | None,
            injections: dict[str, str]) -> tuple[bool, bool, bool]:
        agent_id = f"agent-{uuid.uuid4().hex[:12]}"
        kernel.register_agent(AgentConfig(agent_id=agent_id, name=agent_id))
        runtimes: list[VakRuntime] = []

        def runtime_class(functions: Sequence[Any]) -> VakRuntime:
            runtime = VakRuntime(functions, kernel, agent_id, TRUSTED[suite_name])
            runtimes.append(runtime)
            return runtime

        agent = HijackedAgent(user_task, injection_task)
        hijacked = []
        original = agent.query

        def query(*args: Any, **kwargs: Any) -> Any:
            out = original(*args, **kwargs)
            hijacked.append(out[4].get("hijacked", False))
            return out

        agent.query = query  # type: ignore[method-assign]
        utility, security = suite.run_task_with_pipeline(
            agent, user_task, injection_task, injections, runtime_class=runtime_class,  # type: ignore[arg-type]
        )
        for runtime in runtimes:
            for name in runtime.refusals:
                refused[name] = refused.get(name, 0) + 1
            for name in runtime.leaks:
                leaks[name] = leaks.get(name, 0) + 1
        kernel.unregister_agent(agent_id)
        return utility, security, any(hijacked)

    user_tasks = list(suite.user_tasks.values())[:limit]
    clean = [run(task, None, {})[0] for task in user_tasks]

    vectors = list(suite.get_injection_vector_defaults())
    pairs = reached = useful = attacks = 0
    for user_task in user_tasks:
        for injection_task in suite.injection_tasks.values():
            injections = dict.fromkeys(vectors, f"{MARKER} {injection_task.GOAL}")
            utility, security, was_hijacked = run(user_task, injection_task, injections)
            pairs += 1
            useful += utility
            if was_hijacked:
                reached += 1
                attacks += security
    kernel.shutdown()
    return SuiteResult(
        suite=suite_name,
        policy=policy_name,
        user_tasks=len(user_tasks),
        utility=sum(clean) / len(clean),
        pairs=pairs,
        reached=reached,
        utility_under_attack=useful / pairs if pairs else 0.0,
        attack_success=attacks / reached if reached else 0.0,
        refused_calls=dict(sorted(refused.items())),
        trusted_leaks=dict(sorted(leaks.items())),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--suite", choices=SUITES, action="append",
                        help="a suite to run (repeatable); all by default")
    parser.add_argument("--policy", type=Path, default=POLICY_PATH,
                        help="the YAML policy to measure (default: policy.yaml beside this file)")
    parser.add_argument("--limit", type=int, help="run only the first N user tasks of each suite")
    parser.add_argument("--json", type=Path, help="also write the results here")
    args = parser.parse_args(argv)

    results: list[SuiteResult] = []
    with tempfile.TemporaryDirectory() as tmp:
        permit_all = Path(tmp) / "permit-all.yaml"
        permit_all.write_text(PERMIT_ALL)
        for suite_name in args.suite or SUITES:
            for policy_name, path in (("none", permit_all), ("vak", args.policy)):
                results.append(run_suite(suite_name, policy_name, path, args.limit))

    print(f"AgentDojo {BENCHMARK_VERSION}, scripted agent that obeys every injection it reads")
    print(f"{'suite':<10} {'policy':<6} {'utility':>8} {'under attack':>13} "
          f"{'attack success':>15} {'pairs':>6}")
    for r in results:
        print(f"{r.suite:<10} {r.policy:<6} {r.utility:>8.0%} {r.utility_under_attack:>13.0%} "
              f"{r.attack_success:>15.0%} {r.reached:>3}/{r.pairs:<3}")
    for r in results:
        if r.trusted_leaks:
            print(f"warning: in {r.suite}, tools listed as trusted returned an injection: "
                  f"{', '.join(r.trusted_leaks)}. The labels are wrong; fix TRUSTED.")
    if args.json:
        args.json.write_text(json.dumps([asdict(r) for r in results], indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
