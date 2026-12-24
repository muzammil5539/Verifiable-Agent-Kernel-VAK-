# Deploying VAK

VAK is a library. It has no network server of its own: nothing listens on a port, and there is no `/health` or `/metrics` endpoint. You deploy it in one of three ways.

| Way | What runs | When to use it |
|---|---|---|
| Embedded | Your Rust program calls `Kernel::execute` | Your agent runtime is in Rust |
| Python | Your Python program uses `vak.VakKernel` | Your agent runtime is in Python |
| `vak mcp` | The `vak` binary serves the kernel's MCP server over stdio | An MCP client (an IDE, a desktop app, an agent framework) starts it |

Whichever you pick, the same `KernelConfig` decides what is allowed and where the audit log goes.

## Before production

- **Policy.** The default decision is deny. Allow what your agents need with policy files listed in `policy.policy_paths` (YAML rules, or Cedar with `policy.format: cedar`), or with `security.allowed_tools`. Check a decision without running anything with `vak check`.
- **A durable audit log.** Set `audit.log_path`. Without it the log is in memory and lost on exit. `audit.format` is `jsonl` (default) or `sqlite`. The kernel verifies an existing log when it opens it and refuses to start on one that doesn't verify. A JSONL log has one writer: the kernel locks the file, and a second process pointed at the same `audit.log_path` refuses to start. Give each process its own. (A SQLite log detects a second writer instead: it refuses further calls from whichever writes second.)
- **A stable audit key.** Without one, the key that signs tree heads is new on every start, so nobody can check receipts against a key they already trust. Make one with `vak keygen audit.key`, keep the secret file private, and publish the public key it prints. Pass it with `--key` (CLI) or `KernelBuilder::with_audit_signing_key` (Rust).
- **Signed skills.** The kernel loads only WASM skills signed by a key in `security.trusted_skill_keys`.
- **Registered agents**, if anonymous agents shouldn't act: register them and set `security.require_registered_agents: true`. This is for the Rust and Python APIs; the `vak` command registers no agents, so it would refuse every call.

A minimal config, `vak.yaml`:

```yaml
audit:
  log_path: /var/lib/vak/audit.jsonl
policy:
  default_decision: deny
  policy_paths: [/etc/vak/rules.yaml]
```

and the rules file it names, which lets any agent use the calculator and nothing else:

```yaml
version: "1.0"
rules:
  - id: "permit-calculator"
    effect: "permit"
    principal: "Agent::*"
    action: "Action::\"Tool::execute\""
    resource: "Tool::\"calculator\""
```

A `forbid` rule wins over any `permit`, `security.blocked_tools` wins over both, and a rules file that fails to load makes the kernel deny everything.

The common settings can also come from the environment, `VAK_` plus the path with `__` between parts: `VAK_AUDIT__LOG_PATH`, `VAK_POLICY__DEFAULT_DECISION`, `VAK_SECURITY__MAX_REQUESTS_PER_MINUTE`. The `vak` command applies them when it's given no config file.

## Running `vak mcp`

Install the binary ([Installation](installation.md)), then point your MCP client at it:

```json
{
  "mcpServers": {
    "vak": { "command": "vak", "args": ["mcp", "-c", "/etc/vak/vak.yaml", "--key", "/etc/vak/audit.key", "--agent", "claude-desktop"] }
  }
}
```

The client starts one `vak mcp` process per session and talks to it over stdin and stdout. Every `execute_skill` call goes through `Kernel::execute`, so it is decided by policy and recorded before it runs.

The process acts for the agent named by `--agent` (default `anonymous`). `--agent` is on `main` and ships in the next release; in 0.4.0 each call names its own agent, so leave the flag out. Tool calls can't choose another agent: a call that sends a different `agent_id` is refused before policy sees it, so a client can't rename itself to get a fresh budget or drop its label. Give each client its own `--agent`. With a durable log, give each process its own config file and `audit.log_path` too: a JSONL log is locked by the process writing it.

## Docker

The image holds the `vak` binary, runs as a non-root user in `/data`, and starts `vak mcp` by default.

```bash
docker build -t vak .
docker run -i --rm vak                         # MCP server on stdio
docker run -i --rm -v "$PWD/vak:/data" vak mcp -c /data/vak.yaml --key /data/audit.key
docker run --rm vak check calculator '{"operation":"add","operands":[1,2]}'
```

Use `-i` and no `-p`: the server speaks over stdio. Mount a directory at `/data` for the config, the audit key and the log, so the log outlives the container.

## Checking the audit log

Run these on a schedule, or after a restore:

```bash
vak audit verify --log /var/lib/vak/audit.jsonl                     # every entry, size and Merkle root
vak audit head --log /var/lib/vak/audit.jsonl --key audit.key       # a signed head to publish
vak receipt verify receipt.json --log /var/lib/vak/audit.jsonl --public-key "$(cat audit.pub)"
```

`vak audit verify` exits 5 if an entry was changed or reordered, or one in the middle was removed. Entries cut off the end leave the rest intact, so save signed heads somewhere the machine writing the log can't change them, and check the log against one (on `main`, unreleased):

```bash
vak audit verify --log /var/lib/vak/audit.jsonl --head head.json --public-key "$(cat audit.pub)"
```

It exits 5 if the log no longer holds every entry that head covers. Anyone you give heads to can check later that the log only grew.

## Backup and recovery

The audit log is the data to keep. A JSONL log is one file: entries are only ever appended, so on Linux and macOS you can copy it, or run `vak audit verify` on it, while the kernel runs. On Windows the writer's lock blocks other readers, so stop the kernel first. Copy a SQLite log with `sqlite3 audit.db ".backup backup.db"`. After restoring, run `vak audit verify` before starting the kernel on it.

Back up the audit secret key separately, and keep it as private as any signing key. Losing it doesn't lose the log, but heads signed afterwards come from a new key that verifiers must be told about.

## Upgrading

Read [CHANGELOG.md](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/CHANGELOG.md) for the version you're moving to, then rebuild against the new crate, wheel or image. Run `vak audit verify` on the existing log with the new binary before you put it back into service.

## Further reading

- [The vak command](cli.md): every command and its exit codes
- [Configuration](configuration.md): every setting and its default
- [Security hardening](security-hardening.md), [Performance tuning](performance-tuning.md), [Troubleshooting](troubleshooting.md)
- [ARCHITECTURE.md](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/ARCHITECTURE.md), [API.md](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/API.md)
