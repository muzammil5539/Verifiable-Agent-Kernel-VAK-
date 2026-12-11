"""The kernel and the two tools every integration example uses.

``get_weather`` is in the policy's allow list, so it runs. ``delete_file`` is
not, so the kernel refuses it before the function body runs. Both calls, the
allowed one and the refused one, land in the kernel's hash-chained audit log.
"""

from __future__ import annotations

from vak import AgentConfig, KernelConfig, VakKernel
from vak.config import SecurityConfig

AGENT_ID = "weather-bot"


def make_kernel() -> VakKernel:
    """A kernel that lets ``weather-bot`` call ``get_weather`` and nothing else."""
    kernel = VakKernel(config=KernelConfig(security=SecurityConfig(allowed_tools=["get_weather"])))
    kernel.initialize()
    kernel.register_agent(AgentConfig(agent_id=AGENT_ID, name="Weather bot"))
    return kernel


def make_tools(kernel: VakKernel):
    """Two plain functions, each sent through the kernel on every call."""

    @kernel.guard(AGENT_ID)
    def get_weather(city: str) -> str:
        """Get today's weather for a city."""
        return f"Sunny and 24 C in {city}"

    @kernel.guard(AGENT_ID)
    def delete_file(path: str) -> str:  # noqa: ARG001
        """Delete a file from disk."""
        raise AssertionError("the kernel should have refused this call")

    return get_weather, delete_file


def print_audit(kernel: VakKernel) -> None:
    """What the kernel recorded, and whether the log still verifies."""
    print("\nAudit log:")
    for entry in kernel.get_audit_logs(agent_id=AGENT_ID):
        decision = entry.policy_decision
        effect = decision.effect.value if decision else "-"
        print(f"  {entry.action:<12} {effect:<6} {entry.details.get('kind', '')}")
    print(f"Hash chain verifies: {kernel.verify_audit_chain()}")
