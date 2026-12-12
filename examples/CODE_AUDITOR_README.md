# Code auditor examples

Two examples of a security-reviewing agent built on VAK. Both are
deterministic scripts, so they need no model or API key.

| Example | Language | What it shows |
|---|---|---|
| `code_auditor_python.py` | Python | Every file access goes through the kernel: policy, audit log, signed tree head |
| `code_auditor_demo.rs` | Rust | VAK's modules used directly: audit logger, episodic memory, constraints, a mock reward model |

## The Python demo

```bash
pip install maturin && maturin develop
python examples/code_auditor_python.py
```

It needs the SDK from `main`: `kernel.guard` came after 0.4.0, so the PyPI
package can't run it until the next release.

The agent audits a small sample project written to a temporary directory:
`app.py` with planted problems, a clean `safe.py`, and a `.env` with a fake
secret.

Each thing the agent does is a Python function registered with
`kernel.guard`, so every call runs through `Kernel::execute`. The kernel
decides it by policy, records the decision, runs the function, records the
outcome and returns a receipt.

```mermaid
sequenceDiagram
    participant A as Auditor script
    participant K as VAK kernel
    participant T as Tool function
    A->>K: read_source("app.py")
    K->>K: policy: allowed, decision recorded
    K->>T: run
    T-->>K: file text
    K->>K: outcome recorded
    K-->>A: result and receipt
    A->>K: read_file(".env")
    K->>K: policy: refused, decision recorded
    K-->>A: PolicyViolationError (tool never ran)
```

The policy makes the auditor read-only and keeps it away from secrets:

| Tool | Policy | What it does |
|---|---|---|
| `list_files` | allowed | Lists the project's files |
| `read_source` | allowed | Reads code files only |
| `report_finding` | allowed | Adds a finding to the report |
| `read_file` | blocked | Reads any file, `.env` included |
| `write_file` | blocked | Overwrites a file |

The two blocked tools are real, working functions. The agent tries each
once, and the kernel refuses before the function runs.

The policy is set in code:

```python title="examples/code_auditor_python.py"
kernel = VakKernel(config=KernelConfig(security=SecurityConfig(
    allowed_tools=["list_files", "read_source", "report_finding"],
    blocked_tools=["read_file", "write_file"],
)))
```

### Output

```text
Read app.py: 4 finding(s)
Read safe.py: 0 finding(s)

The agent now tries two things its policy doesn't allow:
  read .env: refused by the kernel (Tool 'read_file' is not in the allowed tools list for agent 'Code Auditor')
  patch app.py: refused by the kernel (Tool 'write_file' is not in the allowed tools list for agent 'Code Auditor')
  app.py unchanged: True

Audit report: 4 finding(s)
  [critical] app.py:7   sql-injection: SQL built with an f-string; use a parameterized query
  [critical] app.py:11  dangerous-call: eval() runs arbitrary code
  [high    ] app.py:3   hardcoded-secret: Credential in source; load it from the environment or a secrets manager
  [low     ] app.py:17  broad-except: Broad except hides errors; catch the exceptions you expect

What the kernel recorded
  Tool calls decided: 9 (2 refused)
  Audit entries:      16
  Chain verifies:     True
  Merkle root:        8ce3556d…
  Signed tree head:
    size 16, root 8ce3556d…
```

Hashes and keys differ on every run, because each kernel signs with a new key.

### What the checks find

The checks are regular expressions over source lines, kept simple on purpose.
They are the part a model would replace.

| Rule | Severity | Example |
|---|---|---|
| `sql-injection` | critical | `f"SELECT * FROM users WHERE id = '{user_id}'"` |
| `dangerous-call` | critical / high | `eval(data)`, `exec(data)` |
| `hardcoded-secret` | high | `API_KEY = "sk-live-…"` |
| `unsafe-block` | high | `unsafe { … }` |
| `unwrap` | medium | `value.parse().unwrap()` |
| `broad-except` | low | `except Exception:` |

### Using it with a real agent

The guarded functions keep their names, signatures and docstrings, so they
can be handed to an agent framework (LangGraph, the OpenAI Agents SDK, the
Claude Agent SDK) as its tools. The model then picks the calls instead of the
script, and the kernel's part stays the same.

### Limits

- Policy here is by tool name. The Python build doesn't include Cedar, so a
  rule can't look at a tool's arguments, such as which path `read_file` was
  given. That's why reading code and reading anything are separate tools.
- `read_source` checks the file type itself. That check is the tool's, not
  the kernel's.

## The Rust demo

```bash
cargo run --example code_auditor_demo --features reasoner,memory,wasm
```

It builds the auditor from VAK's modules directly: `AuditLogger`,
`EpisodicMemory`, `ConstraintVerifier` and `MockPrm`, a stand-in for a
process reward model that scores each reasoning step. It checks a forbidden
file list itself rather than through the kernel's policy, so it shows the
building blocks, not the kernel's enforcement. Its tests run with:

```bash
cargo test --example code_auditor_demo --features reasoner,memory,wasm
```

The policy and constraint files in `policies/code_auditor/` describe the
same rules in VAK's YAML formats.

## Tests

`python/tests/test_examples.py` runs the Python demo against the native
module and checks the findings, the two refusals and the audit chain. CI
runs it after building the module.

## License

MIT OR Apache-2.0
