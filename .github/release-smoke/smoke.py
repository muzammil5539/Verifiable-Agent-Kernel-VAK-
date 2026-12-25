"""Check a built release file: its rules must block a call by its arguments.

One rule per optional part of the kernel that the released files carry:
a Cedar policy, an argument limit (reasoner) and a quorum (swarm). Each
must refuse the call, so a file built without that part fails here.

    python smoke.py --cli path/to/vak     # a built binary
    python smoke.py --wheel               # the installed `vak` package
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = Path(__file__).resolve().parents[2] / "policies" / "cedar" / "vak.cedarschema"

CALCULATOR_ACTION = """
  action "calculator" in ["call"] appliesTo {
    principal: Agent,
    resource: Tool,
    context: { session: String, arguments: { operation: String, operands: Set<Long> } },
  };
}
"""

POLICY = """
@id("calculator-add-only")
permit (principal, action == Vak::Action::"calculator", resource)
when { context.arguments.operation == "add" };
"""

LIMITS = {
    "tools": [
        {
            "tool": "calculator",
            "constraints": [
                {"name": "add_only", "type": "IN", "field": "operation", "values": ["add"]}
            ],
        }
    ]
}

# RFC 8032's test public keys: nobody here holds a vote, so the call waits.
QUORUM = {
    "version": "1.0",
    "max_vote_age_secs": 600,
    "voters": {
        "0190a7c4-0000-7000-8000-000000000001": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "0190a7c4-0000-7000-8000-000000000002": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "0190a7c4-0000-7000-8000-000000000003": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    },
    "tools": [{"tool": "calculator", "rule": "majority"}],
}


def write_configs(folder: Path) -> dict[str, Path]:
    """Writes the three kernel configs and the files they name."""
    schema = SCHEMA.read_text(encoding="utf-8").rstrip()
    if not schema.endswith("}"):
        raise SystemExit(f"{SCHEMA} no longer ends with its namespace's brace")
    (folder / "schema.cedarschema").write_text(schema[:-1] + CALCULATOR_ACTION, encoding="utf-8")
    (folder / "policy.cedar").write_text(POLICY, encoding="utf-8")
    # JSON is what the kernel reads for both, so no YAML escaping of paths.
    (folder / "limits.json").write_text(json.dumps(LIMITS), encoding="utf-8")
    (folder / "quorum.json").write_text(json.dumps(QUORUM), encoding="utf-8")

    configs = {
        "cedar": {
            "format": "cedar",
            "policy_paths": [str(folder / "policy.cedar")],
            "cedar_schema": str(folder / "schema.cedarschema"),
        },
        "argument limits": {"argument_limits": str(folder / "limits.json")},
        "quorum": {"quorum": str(folder / "quorum.json")},
    }
    paths = {}
    for name, policy in configs.items():
        path = folder / f"config-{name.split()[0]}.json"
        path.write_text(json.dumps({"policy": policy}), encoding="utf-8")
        paths[name] = path
    return paths


def run_cli(binary: str, config: Path, operation: str) -> bool:
    """Runs one calculator call; True if it ran, False if it was refused."""
    args = json.dumps({"operation": operation, "operands": [2, 3]})
    done = subprocess.run(
        [binary, "run", "calculator", args, "--config", str(config)],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode not in (0, 3):
        raise SystemExit(f"vak exited {done.returncode}: {done.stderr or done.stdout}")
    return done.returncode == 0


def run_wheel(config: Path, operation: str) -> bool:
    """The same call through the installed Python package."""
    from vak import AgentConfig, PolicyViolationError, VakKernel

    kernel = VakKernel.from_config(config)
    if not kernel.has_native_kernel:
        raise SystemExit("the installed package has no native module")
    kernel.register_agent(AgentConfig(agent_id="smoke", name="smoke"))
    try:
        response = kernel.execute_tool("smoke", "calculator", operation, {"operands": [2, 3]})
    except PolicyViolationError:
        return False
    if not response.success:
        raise SystemExit(f"the call ran but failed: {response.error}")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--cli", help="path to a built vak binary")
    target.add_argument("--wheel", action="store_true", help="test the installed vak package")
    options = parser.parse_args()

    with tempfile.TemporaryDirectory() as folder:
        configs = write_configs(Path(folder))
        # (config, operation, should it run)
        cases = [
            ("cedar", "add", True),
            ("cedar", "multiply", False),
            ("argument limits", "add", True),
            ("argument limits", "multiply", False),
            ("quorum", "add", False),
        ]
        failed = 0
        for name, operation, expected in cases:
            if options.cli:
                ran = run_cli(options.cli, configs[name], operation)
            else:
                ran = run_wheel(configs[name], operation)
            ok = ran == expected
            failed += not ok
            print(
                f"{'ok  ' if ok else 'FAIL'} {name}: calculator {operation} "
                f"{'ran' if ran else 'was refused'}"
            )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
