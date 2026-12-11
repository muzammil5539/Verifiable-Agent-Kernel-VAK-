"""What ``kernel.guard`` adds to one Python tool call.

The tool returns a short string and does nothing else, so the difference
between the two timings is the kernel's: policy, the audit records and the
trip from Python into the kernel and back. The audit log is in memory.

    maturin develop --release --features python
    python benches/python_overhead.py
"""

from __future__ import annotations

import statistics
import timeit

from vak import AgentConfig, KernelConfig, VakKernel
from vak.config import SecurityConfig

CALLS = 2_000
ROUNDS = 5


def get_weather(city: str) -> str:
    return f"Sunny in {city}"


def per_call_us(fn) -> float:
    """Median over ROUNDS of the mean time per call, in microseconds."""
    times = timeit.repeat(lambda: fn("Lahore"), number=CALLS, repeat=ROUNDS)
    return statistics.median(times) / CALLS * 1e6


def main() -> None:
    kernel = VakKernel(
        config=KernelConfig(
            security=SecurityConfig(allowed_tools=["get_weather"], rate_limit_per_second=1_000_000)
        )
    )
    kernel.initialize()
    kernel.register_agent(AgentConfig(agent_id="bench", name="Bench"))
    guarded = kernel.guard("bench", get_weather)

    direct = per_call_us(get_weather)
    through_kernel = per_call_us(guarded)
    print(f"direct call:       {direct:8.2f} us")
    print(f"through the kernel: {through_kernel:8.2f} us")
    print(f"kernel adds:        {through_kernel - direct:8.2f} us per call")


if __name__ == "__main__":
    main()
