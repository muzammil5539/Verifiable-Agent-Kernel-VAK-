# Verifiable Agent Kernel

VAK sits between an AI agent and the tools it calls. Every call the agent
proposes is checked against your policy, written to a tamper-evident log
before it runs, and answered with a receipt that anyone can check without
trusting whoever runs the kernel.

Think of it as the checkpoint at a building's door: the agent can ask for
anything, but every request is checked against the list, written in a ledger
that can't be quietly edited, and only then let through.

```mermaid
flowchart LR
    subgraph callers [Ways in]
        py[Python SDK]
        cli[vak command]
        mcp[MCP server]
        rs[Your Rust program]
    end
    py --> ex
    cli --> ex
    mcp --> ex
    rs --> ex
    ex[["Kernel::execute"]] --> pol[Policy and guards]
    ex --> log[(Audit log)]
    ex --> tools["Built-in tools<br/>host handlers<br/>WASM skills"]
```

Every way in reaches the same function, so the same rules and the same log
apply whichever you use.

## What you get

- **Deny by default.** Policies in Cedar or YAML rules decide each call, and
  anything they don't permit is refused. A policy that fails to load refuses
  everything.
- **A log that proves itself.** An RFC 9162 Merkle tree with Ed25519-signed
  tree heads. Anyone with the public key can check that a call was recorded
  and that nothing was removed or rewritten later.
- **A sandbox for code you don't trust.** Skills are signed WebAssembly
  modules with memory, fuel and time limits, and no access to files, network
  or environment.
- **Rate limits, guards and information-flow labels** for narrower rules.

## Ways to use it

| You want | Use |
|---|---|
| To embed it in a Rust program | The [`vak` crate](https://crates.io/crates/vak) ([API docs](https://docs.rs/vak)) |
| To put it in front of Python tools | The [Python SDK](python-sdk.md): `pip install verifiable-agent-kernel` |
| A command line, or an MCP server for an MCP client | The [`vak` command](cli.md) |

The current release is **0.4.0**. [Installation](installation.md) lists every
way to get it, and the [quick start](quickstart.md) walks through an allowed call, a refused
one and a log check, from the command line, Rust and Python.

## Try the demo

```bash
git clone https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-.git
cd Verifiable-Agent-Kernel-VAK-
examples/demo.sh
```

It builds the `vak` command, allows one call and refuses another, verifies
the log and a receipt with only the public key, then edits one word in the
log and shows verification fail.

## Where it stands

VAK is young. The request path, policy, audit log, receipts and sandbox are
built and tested; some research modules around them are heuristic,
experimental or not yet sound. The [status page](status.md) says which, and
lists what is in development.

## Where to go next

- [How VAK works](concepts.md): the request path and what each part
  guarantees.
- [Writing policies](policies.md), [Writing skills](skills.md),
  [Configuration](configuration.md).
- [Security hardening](security-hardening.md) before you rely on it.

Report security problems privately, as the [security policy](security-policy.md)
describes. VAK is dual-licensed under MIT or Apache-2.0.
