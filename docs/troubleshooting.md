# Troubleshooting

Start with the exit code and the message. The cases below show what the
`vak` command prints. The same errors reach Rust as `KernelError` and Python
as exceptions.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Allowed and ran, or verified. |
| 1 | An error: a bad config file, an unknown agent, a rate limit, a bad key. |
| 2 | A bad command line. |
| 3 | Refused by policy. Nothing ran. |
| 4 | Allowed, but the tool failed. |
| 5 | Verification failed: the log or receipt doesn't match. |

## Seeing what the kernel does

```bash
RUST_LOG=vak=debug vak run echo '{"message":"hi"}'
```

Logs go to stderr, so stdout keeps carrying JSON and, for `vak mcp`, the
protocol. To see a decision without running anything:

```bash
vak check -c vak.yaml shell '{}'
```

## A call is refused

The response names what refused it:

```json
"refused": {
  "policy_id": "security.allowed_tools",
  "reason": "Tool 'shell' is not in the allowed tools list"
}
```

| `policy_id` | Why | Fix |
|---|---|---|
| `security.allowed_tools` | No policy files, and the tool isn't in `security.allowed_tools`. Unknown tools land here too. | Add the tool to the list, or write policy files. |
| `security.blocked_tools` | The tool is blocked. Nothing overrides this. | Remove it from the list, if that's really meant. |
| `default` | Policy files are set, and no rule permits the call (`No matching permit rule (default-deny)`). | Add a permit rule. A permit whose condition can't be evaluated grants nothing. |
| a rule's `id` | That forbid rule matched (`Forbidden by rule: <id>`). | Check the rule and its conditions. |

### Every call is refused

```
No valid policies loaded - system operating in fail-closed mode.
```

A file in `policy.policy_paths` is missing or doesn't parse, so the kernel
refuses everything. `vak check` shows this with exit code 3. Fix the path or
the file. With `RUST_LOG=vak=debug` the log says which file failed and why.

### A condition never matches

YAML conditions compare `principal.<attr>`, `resource.<attr>` or
`context.<field>` with a literal, as in `principal.role == "analyst"`.
Strings need quotes. A bare word, or an attribute the agent doesn't have,
makes the condition unevaluable: a permit then grants nothing, and a forbid
denies. YAML rules can't read a call's arguments; Cedar can. See
[Writing policies](policies.md).

## Errors before a decision

```
vak: Agent not found: agent-...
```

`security.require_registered_agents` is on and the agent isn't registered.
The `vak` command registers no agents, so with this setting it refuses every
call. Leave it off for the CLI, or register agents through the Rust or Python
API.

```
vak: Rate limited: more than 60 requests per minute (retry after 812ms)
```

The agent used up its token bucket. Wait, or raise
`security.max_requests_per_minute`.

## Configuration errors

```
vak: Invalid configuration: TOML configuration is not yet supported. Use YAML or JSON.
```

Config files must be `.yaml`, `.yml` or `.json`.

```
vak: Invalid configuration: security.trusted_skill_keys: Invalid signature format: 'zz' is not a hex Ed25519 public key (64 hex characters)
```

A trusted key is 64 hex characters, as `vak keygen` and `vak pubkey` print.

**A setting has no effect.** Unknown keys are ignored (except under
`policy.labels`), so check the spelling. Keys are `snake_case`. Environment
variables apply only when no `-c` file is given. Some settings exist but
aren't used yet; [Configuration](configuration.md) marks them.

## Tool failures

```json
"error": "Tool execution failed [calculator]: Missing 'operation' parameter"
```

The tool ran and failed, so the exit code is 4. The call is still in the log,
with its receipt. Check the arguments: `calculator` takes
`{"operation":"add","operands":[1,2]}`.

From Python 0.4.0, `execute_tool` wraps the arguments as
`{"action": ..., "params": ...}`, so built-in tools that read top-level
arguments, like `calculator`, fail this way. `echo` works. See
[Status](status.md#known-limitations).

## Skills

**A skill isn't found.** The kernel loads manifests from
`security.skills_path`, else `VAK_SKILLS_PATH`, `.github/skills`, then
`skills`, relative to the working directory. A skill that fails to load is
skipped with a warning; run with `RUST_LOG=vak=debug` to see why. The skill's
name must also be allowed, in `security.allowed_tools` or by a permit rule.

**A skill is rejected for its signature.** Every skill must be signed by a
key in `security.trusted_skill_keys`. The signature covers the module's hash,
so a rebuilt module must be signed again. `make skills SKILL_KEY=<file>`
builds and signs the shipped skills and prints the key to trust.

**A skill stops early.**

| Message | Limit | Setting |
|---|---|---|
| `Fuel exhausted: CPU limit exceeded` | 10 million fuel units per call | Fixed for now |
| `Memory limit exceeded` | `resources.max_memory_mb` | Raise the limit, or use less memory |
| `Execution timeout after ...` | `max_execution_time` | Raise it, or do less per call |

**`Failed to instantiate module`.** Skills may import nothing, because no
host functions are linked. Build for `wasm32-unknown-unknown` without WASI.
See [Writing skills](skills.md).

## The audit log

```
vak: Invalid configuration: audit.log_path: audit log is corrupt at entry 1: entry does not match its hash or its predecessor
```

The kernel checks an existing log when it opens it, and won't start on one
that doesn't verify: something changed the file. `vak audit verify --log FILE`
names the first bad entry. Don't edit the file to repair it. Restore it from a
backup, or move it aside and start a new log, keeping the old one as
evidence.

**`vak receipt verify` fails.** Pass the public key of the key that signed
the receipt. Without `--key`, the kernel makes a new key at every start, so a
receipt from one run won't verify against another run's key.

**The log grows without limit.** It is append-only by design, since rotating
it would break its proofs. Every entry is also kept in memory while the
process runs. Archive old logs and start new ones on a schedule.

## Python

**`execute_tool` raises "Already borrowed".** Two threads called the same
kernel at once. 0.4.0 doesn't allow this; it is fixed on `main`. Until the
next release, call the kernel from one thread.

**`AttributeError` on `guard` or `register_tool`.** Both are on `main`, not in
0.4.0. Build from source to use them, or wait for the next release.

**`ModuleNotFoundError: No module named 'vak'`.** Install the package with
`pip install verifiable-agent-kernel`. The import name is `vak`.

## Building from source

**The Rust version is too old.** The minimum is 1.97, which Wasmtime 51
needs. Run `rustup update`.

**The build fills the disk.** A `--features full` debug build with debug info
is very large. Build without it:

```bash
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --features full
```

**The `wasm32-unknown-unknown` target is missing.** Skills need it:
`rustup target add wasm32-unknown-unknown`.

**The Python extension won't build.** It needs `maturin` and the `python`
feature: `maturin develop --release --features python`.

**`cedar_check` fails.** SymCC proofs need the `cvc5` solver (1.3.1) on your
`PATH`, and the `cedar-analysis` feature.

## Docker

**The container exits at once.** `vak mcp` reads requests from stdin, so run
the container with `-i`.

**The audit log is gone after the container stops.** Set `audit.log_path` to
a path on a mounted volume.

## Getting help

- Search or open an issue on
  [GitHub](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/issues),
  with the command, the config and the full message.
- Report security problems privately, as the
  [security policy](security-policy.md) says.
