# Verifiable Agent Kernel

VAK is a Rust library that sits between an LLM-driven agent and the outside
world. For every tool call an agent proposes, VAK checks it against policy,
writes the decision to a tamper-evident log before the call runs, and returns
a receipt that anyone can verify without trusting the kernel.

Think of it as the checkpoint at a building's door. The agent can ask for
anything, but every request is checked against the guest list, written in a
ledger that can't be edited, and only then let through.

## What happens to a tool call

Every request passes through one function, `Kernel::execute`:

1. **Admit**: is the agent known and active, and is the tool in its scope?
2. **Budget**: has the agent used up its rate limit?
3. **Decide**: does policy (Cedar or YAML rules, default deny) permit the call?
4. **Guard**: do any extra checks object?
5. **Record**: append the decision to the audit log. If this fails, the tool
   does not run.
6. **Execute**: run a built-in tool, a host handler, or a signed WASM skill in
   the sandbox.
7. **Record outcome**: append the result's hash, linked to the decision.
8. **Respond**: return the result with a receipt.

The audit log is an RFC 9162 Merkle tree with Ed25519-signed tree heads, so a
third party holding only the public key can check that a decision was made
and that nothing was removed or rewritten afterwards.

## Try it

```bash
git clone https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-.git
cd Verifiable-Agent-Kernel-VAK-
examples/demo.sh
```

The demo builds the [`vak` command](cli.md), allows one call and refuses
another, verifies the log and a receipt with only the public key, then edits
one word in the log and shows verification fail.

## Use it

- **From Rust:** add the `vak` crate and call `Kernel::execute`. The
  [API reference](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/API.md)
  covers the types.
- **From the command line or an MCP client:** [the `vak` command](cli.md).
- **From Python:** the [Python SDK](python-sdk.md).
- **In production:** [Deploying](production-deployment.md) and
  [Security hardening](security-hardening.md).

## Status

VAK is alpha software with no tagged release yet. The core request path is
built and tested; some research modules around it are heuristic or known
unsound, and the [architecture document](architecture-v2.md) says which,
with each claim checked against the code.

Report security problems privately, as described in the
[security policy](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/blob/main/SECURITY.md).
VAK is dual-licensed under MIT or Apache-2.0.
