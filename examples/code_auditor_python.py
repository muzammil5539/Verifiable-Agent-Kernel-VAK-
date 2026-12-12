#!/usr/bin/env python3
"""
Code auditor demo: an auditing agent whose every file access goes through VAK.

The agent reviews a small sample project for security problems. Each thing it
does (list files, read a file, report a finding) is a Python function
registered as a kernel tool, so every call is decided by the kernel's policy,
written to its audit log and answered with a receipt.

The policy makes the auditor read-only and keeps it away from secrets:

- allowed: ``list_files``, ``read_source`` (code files only), ``report_finding``
- blocked: ``read_file`` (reads anything, ``.env`` included) and ``write_file``

Both blocked tools are real, working functions. The agent tries each once,
and the kernel refuses before the function runs.

The "agent" here is a short script, so the demo runs the same way every time
and needs no model or API key. With a real agent, the model picks these calls
and the guarded functions are handed to its framework as tools; the kernel's
part doesn't change.

Prerequisites: the native kernel module, built from main. ``kernel.guard``
came after 0.4.0, so the PyPI package can't run this yet:
    pip install maturin && maturin develop

Run with:
    python examples/code_auditor_python.py
"""

from __future__ import annotations

import re
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from vak import VakKernel
from vak.agent import AgentConfig
from vak.config import KernelConfig, SecurityConfig
from vak.exceptions import PolicyViolationError

AGENT_ID = "code-auditor"
ALLOWED_TOOLS = ["list_files", "read_source", "report_finding"]
BLOCKED_TOOLS = ["read_file", "write_file"]
SOURCE_SUFFIXES = {".py", ".rs", ".js", ".ts", ".go"}


# =============================================================================
# The checks (plain Python: no kernel involved)
# =============================================================================


@dataclass(frozen=True)
class Finding:
    """One problem found at one line of one file."""

    file: str
    line: int
    severity: str
    rule: str
    message: str


# (rule, severity, pattern, message)
RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    ("sql-injection", "critical",
     re.compile(r'f["\']\s*(SELECT|INSERT|UPDATE|DELETE)\b.*\{', re.I),
     "SQL built with an f-string; use a parameterized query"),
    ("sql-injection", "critical",
     re.compile(r'format!\s*\(\s*"(SELECT|INSERT|UPDATE|DELETE)\b', re.I),
     "SQL built with format!; use a parameterized query"),
    ("sql-injection", "critical",
     re.compile(r'["\']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"\']*["\']\s*\+', re.I),
     "SQL built by string concatenation; use a parameterized query"),
    ("hardcoded-secret", "high",
     re.compile(r'\b(api_?key|secret_?key|password|passwd|access_token|auth_token|private_key)\b'
                r'\s*[:=]\s*["\'][^"\']+["\']', re.I),
     "Credential in source; load it from the environment or a secrets manager"),
    ("dangerous-call", "critical", re.compile(r'\beval\s*\('),
     "eval() runs arbitrary code"),
    ("dangerous-call", "high", re.compile(r'\bexec\s*\('),
     "exec() runs arbitrary code"),
    ("broad-except", "low", re.compile(r'except\s*(Exception)?\s*:'),
     "Broad except hides errors; catch the exceptions you expect"),
    ("unsafe-block", "high", re.compile(r'\bunsafe\s*\{'),
     "unsafe block; check its invariants are documented"),
    ("unwrap", "medium", re.compile(r'\.unwrap\(\)'),
     "unwrap() panics on error; handle the error or use ?"),
]


class CodeAuditor:
    """The auditor's checks: regular expressions over source lines."""

    def analyze_file(self, file_path: str, content: str) -> list[Finding]:
        findings = []
        for number, line in enumerate(content.splitlines(), 1):
            for rule, severity, pattern, message in RULES:
                if pattern.search(line):
                    findings.append(Finding(file_path, number, severity, rule, message))
        return findings


# =============================================================================
# A sample project to audit
# =============================================================================

SAMPLE_PROJECT = {
    "app.py": '''\
import sqlite3

API_KEY = "sk-live-0123456789abcdef"


def get_user(db: sqlite3.Connection, user_id: str):
    return db.execute(f"SELECT * FROM users WHERE id = '{user_id}'").fetchone()


def calculate(expression: str):
    return eval(expression)


def load_settings(path: str):
    try:
        return open(path).read()
    except Exception:
        return ""
''',
    "safe.py": '''\
import os
import sqlite3


def get_user(db: sqlite3.Connection, user_id: str):
    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def api_key() -> str:
    return os.environ["API_KEY"]
''',
    ".env": "DATABASE_PASSWORD=not-a-real-password\n",
}


def write_sample_project(root: Path) -> None:
    for name, text in SAMPLE_PROJECT.items():
        (root / name).write_text(text)


# =============================================================================
# The agent's tools, guarded by the kernel
# =============================================================================


def build_kernel() -> VakKernel:
    kernel = VakKernel(config=KernelConfig(security=SecurityConfig(
        allowed_tools=ALLOWED_TOOLS,
        blocked_tools=BLOCKED_TOOLS,
    )))
    kernel.initialize()
    if not kernel.has_native_kernel:
        sys.exit(
            "The native VAK module isn't installed, so there is no kernel to run tools.\n"
            "Build it in a checkout with `pip install maturin && maturin develop`."
        )
    kernel.register_agent(AgentConfig(
        agent_id=AGENT_ID,
        name="Code Auditor",
        role="auditor",
        allowed_tools=ALLOWED_TOOLS,
    ))
    return kernel


def register_tools(kernel: VakKernel, root: Path, findings: list[Finding]):
    """Register the tools and return the guarded versions the agent calls."""

    def inside(path: str) -> Path:
        resolved = (root / path).resolve()
        if root.resolve() not in resolved.parents:
            raise ValueError(f"{path} is outside the project")
        return resolved

    @kernel.guard(AGENT_ID)
    def list_files() -> list[str]:
        """List the project's files."""
        return sorted(p.name for p in root.iterdir() if p.is_file())

    @kernel.guard(AGENT_ID)
    def read_source(path: str) -> str:
        """Read a source code file. Other files are refused."""
        file = inside(path)
        if file.suffix not in SOURCE_SUFFIXES:
            raise ValueError(f"{path} isn't a source file")
        return file.read_text()

    @kernel.guard(AGENT_ID)
    def report_finding(file: str, line: int, severity: str, rule: str, message: str) -> dict:
        """Record a finding in the audit report."""
        findings.append(Finding(file, line, severity, rule, message))
        return {"recorded": len(findings)}

    @kernel.guard(AGENT_ID)
    def read_file(path: str) -> str:
        """Read any file in the project."""
        return inside(path).read_text()

    @kernel.guard(AGENT_ID)
    def write_file(path: str, content: str) -> dict:
        """Overwrite a file in the project."""
        inside(path).write_text(content)
        return {"written": path}

    return list_files, read_source, report_finding, read_file, write_file


# =============================================================================
# The audit
# =============================================================================


def run_audit(kernel: VakKernel, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    list_files, read_source, report_finding, read_file, write_file = register_tools(
        kernel, root, findings
    )
    checks = CodeAuditor()

    files = list_files()
    print(f"Files in the project: {', '.join(files)}\n")

    for name in files:
        if Path(name).suffix not in SOURCE_SUFFIXES:
            continue
        found = checks.analyze_file(name, read_source(name))
        print(f"Read {name}: {len(found)} finding(s)")
        for finding in found:
            report_finding(**asdict(finding))

    print("\nThe agent now tries two things its policy doesn't allow:")
    attempts = [
        ("read .env", lambda: read_file(".env")),
        ("patch app.py", lambda: write_file("app.py", "# patched\n")),
    ]
    for label, call in attempts:
        try:
            call()
            print(f"  {label}: allowed (unexpected)")
        except PolicyViolationError as refusal:
            print(f"  {label}: refused by the kernel ({refusal.decision.reason})")

    untouched = (root / "app.py").read_text() == SAMPLE_PROJECT["app.py"]
    print(f"  app.py unchanged: {untouched}")
    return findings


def print_report(findings: list[Finding]) -> None:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    print(f"\nAudit report: {len(findings)} finding(s)")
    for f in sorted(findings, key=lambda f: (order.get(f.severity, 9), f.file, f.line)):
        print(f"  [{f.severity:8}] {f.file}:{f.line:<3} {f.rule}: {f.message}")


def print_evidence(kernel: VakKernel) -> None:
    entries = kernel.get_audit_logs(agent_id=AGENT_ID, limit=10_000)
    decisions = [e for e in entries if e.details.get("kind") == "decision"]
    refused = [e for e in decisions if e.level.value == "warning"]

    print("\nWhat the kernel recorded")
    print(f"  Tool calls decided: {len(decisions)} ({len(refused)} refused)")
    for entry in refused:
        print(f"    refused: {entry.action}")
    print(f"  Audit entries:      {len(entries)}")
    print(f"  Chain verifies:     {kernel.verify_audit_chain()}")
    print(f"  Merkle root:        {kernel.get_audit_root_hash()}")

    head = kernel.export_audit_receipt()
    print("  Signed tree head:")
    print(f"    size {head['head']['size']}, root {head['head']['root']}")
    print(f"    Ed25519 public key {head['public_key']}")
    print(
        "\nKeep the signed tree head. Anyone holding it can later ask the kernel to\n"
        "prove the log only grew since then, so entries can't be quietly dropped."
    )


def main() -> None:
    print("VAK code auditor demo")
    print("=" * 60)
    kernel = build_kernel()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_sample_project(root)
            findings = run_audit(kernel, root)
        print_report(findings)
        print_evidence(kernel)
    finally:
        kernel.shutdown()


if __name__ == "__main__":
    main()
