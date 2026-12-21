# Verifiable Agent Kernel (VAK)

[![crates.io](https://img.shields.io/crates/v/vak.svg)](https://crates.io/crates/vak)
[![PyPI](https://img.shields.io/pypi/v/verifiable-agent-kernel.svg)](https://pypi.org/project/verifiable-agent-kernel/)
[![Docs](https://img.shields.io/badge/docs-vak--docs-blue.svg)](https://vak-docs-muzammil-ff21.vercel.app)
[![CI](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/actions/workflows/ci.yml/badge.svg)](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

VAK sits between an AI agent and the tools it calls. Every call the agent proposes is checked against your policy, written to a tamper-evident log before it runs, and answered with a receipt that anyone can verify without trusting whoever runs the kernel.

Think of it as the checkpoint at a building's door: the agent can ask for anything, but every request is checked against the list, written in a ledger that can't be quietly edited, and only then let through.

**[Documentation](https://vak-docs-muzammil-ff21.vercel.app)** · [Quick start](https://vak-docs-muzammil-ff21.vercel.app/quickstart/) · [Status and roadmap](https://vak-docs-muzammil-ff21.vercel.app/status/) · [Changelog](CHANGELOG.md)

## Install

| | |
|---|---|
| Rust library | `cargo add vak` |
| Command line and MCP server | `cargo install vak-cli`, or a prebuilt binary from the [releases page](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/releases) |
| Python | `pip install verifiable-agent-kernel` (import `vak`) |

The current release is 0.4.0. Building from source needs Rust 1.97 or later. See [Installation](https://vak-docs-muzammil-ff21.vercel.app/installation/) for features and platforms.

## What it does

Every request passes through one function, `Kernel::execute`, in this order:

1. **Admit**: is the agent known and active, and is the tool inside its own scope?
2. **Budget**: has the agent used up its rate limit?
3. **Decide**: does policy (Cedar or YAML rules, default deny) permit the call?
4. **Guard**: do any extra checks object?
5. **Record**: append the decision to the audit log. If this fails, the tool does not run.
6. **Execute**: run a built-in tool, a host handler, or a signed WASM skill in the sandbox.
7. **Record outcome**: append the result's hash, linked to the decision.
8. **Respond**: return the result with a receipt (both log positions and a signed tree head).

The audit log is an RFC 9162 Merkle tree with Ed25519-signed heads, so a third party can check that a decision was made and that nothing was removed or rewritten afterwards.

All of that adds about 30 µs to an allowed call with the audit log in memory, and about 0.5 ms with the log flushed to disk on every record ([measurements](docs/performance-tuning.md#what-vak-costs-per-call)).

The rules the kernel never relaxes: deny by default, fail closed, record before acting, no fake success (a tool that didn't run is an error), untrusted code only in the sandbox, no `unsafe`.

## Try it

```bash
git clone https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-.git
cd Verifiable-Agent-Kernel-VAK-
examples/demo.sh
```

It builds the `vak` command, then shows the whole promise in about a second: an allowed call runs and returns a signed receipt, a forbidden call is refused and still recorded, anyone with the public key can verify the log and the receipt, and editing one entry of the log is caught.

## Quick start

From the command line:

```bash
vak keygen audit.key > audit.pub
printf 'audit:\n  log_path: audit.jsonl\n' > vak.yaml

vak run -c vak.yaml --key audit.key calculator '{"operation":"add","operands":[2,3]}' > receipt.json
vak run -c vak.yaml --key audit.key shell '{"cmd":"rm -rf /"}'      # refused, exit code 3

vak audit verify --log audit.jsonl
vak receipt verify receipt.json --log audit.jsonl --public-key "$(cat audit.pub)"
```

From Rust:

```rust
use vak::kernel::config::KernelConfig;
use vak::prelude::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let kernel = Kernel::new(KernelConfig::default()).await?;

    let agent_id = AgentId::new();
    let session_id = SessionId::new();

    let request = ToolRequest::new(
        "calculator",
        serde_json::json!({ "operation": "add", "operands": [42, 58] }),
    );
    let response = kernel.execute(&agent_id, &session_id, request).await?;
    println!("success: {}, result: {:?}", response.success, response.result);

    for entry in kernel.get_audit_log().await {
        println!("{} {} {:?}", entry.agent_id, entry.action, entry.decision);
    }
    Ok(())
}
```

From Python:

```python
from vak import AgentConfig, VakKernel

kernel = VakKernel()
kernel.initialize()
kernel.register_agent(AgentConfig(agent_id="analyst", name="Analyst"))

response = kernel.execute_tool("analyst", "echo", "say", {"text": "hello"})
print(response.result, response.receipt["tree_head"]["head"])
assert kernel.verify_audit_chain()
```

Policies are YAML rules or Cedar. A call no rule permits is refused, and a `forbid` beats any `permit`:

```yaml
rules:
  - id: "permit-calculator"
    effect: "permit"
    principal: "*"
    action: "Action::\"Tool::execute\""
    resource: "Tool::\"calculator\""
  - id: "forbid-shell"
    effect: "forbid"
    principal: "*"
    action: "*"
    resource: "Tool::\"shell\""
```

List the file in `policy.policy_paths`. See [Writing policies](https://vak-docs-muzammil-ff21.vercel.app/policies/) and [Writing skills](https://vak-docs-muzammil-ff21.vercel.app/skills/).

## Status

VAK is young. What ships in 0.4.0:

| Area | State |
|---|---|
| Mediation pipeline, agent registry, rate limits, tool blocklist | Stable |
| Policy: YAML rules; Cedar with SymCC property proofs | Stable; Cedar is opt-in |
| Audit log: memory, JSONL and SQLite, receipts, inclusion and consistency proofs | Stable |
| WASM sandbox: Wasmtime 51, fuel and epoch limits, Ed25519-signed skills | Stable |
| `vak` command, MCP server, Python SDK | Stable, all through `Kernel::execute` |
| Guards: constitution, Datalog safety rules, prompt injection | Opt-in; they deny or abstain, and the Datalog guard passes calls a permit covers |
| Information-flow labels | Opt-in |
| PRM scoring, tree search, Z3 gateway | Heuristic or standalone: signals, not guarantees |
| Zero-knowledge proofs | Experimental, behind `experimental-zk`. Not a sound proof system |
| Swarm voting | Standalone, not Byzantine fault tolerant; signed quorum approval of calls is opt-in on `main` (`policy.quorum`) |

The [status page](https://vak-docs-muzammil-ff21.vercel.app/status/) has the full list, the known limitations, what is on `main` but not released, and what is in development.

## Documentation

The [documentation site](https://vak-docs-muzammil-ff21.vercel.app) covers:

- **Getting started:** [Installation](https://vak-docs-muzammil-ff21.vercel.app/installation/), [Quick start](https://vak-docs-muzammil-ff21.vercel.app/quickstart/), [How VAK works](https://vak-docs-muzammil-ff21.vercel.app/concepts/)
- **Guides:** [Policies](https://vak-docs-muzammil-ff21.vercel.app/policies/), [Skills](https://vak-docs-muzammil-ff21.vercel.app/skills/), [Configuration](https://vak-docs-muzammil-ff21.vercel.app/configuration/), [The `vak` command](https://vak-docs-muzammil-ff21.vercel.app/cli/), [Python SDK](https://vak-docs-muzammil-ff21.vercel.app/python-sdk/), [Deploying](https://vak-docs-muzammil-ff21.vercel.app/production-deployment/), [Security hardening](https://vak-docs-muzammil-ff21.vercel.app/security-hardening/), [Troubleshooting](https://vak-docs-muzammil-ff21.vercel.app/troubleshooting/)
- **Design:** [decision records](docs/adr/), [design rationale](docs/architecture-v2.md)
- **API reference:** [docs.rs/vak](https://docs.rs/vak)

The site is built from `docs/` with [Starlight](https://starlight.astro.build): `cd site && npm ci && npm run dev` previews it locally, and Vercel rebuilds it on every push to `main`.

## Repository layout

| Path | Contents |
|---|---|
| `src/kernel`, `policy`, `audit`, `secrets` | The trusted core |
| `src/sandbox` | Wasmtime sandbox and skill registry |
| `src/memory`, `reasoner`, `swarm`, `integrations`, `llm` | Modules outside the core |
| `cli/` | The `vak` command |
| `python/` | Python SDK over the native module |
| `policies/` | Example YAML and Cedar policies |
| `examples/` | Rust and Python examples, and agent framework integrations |
| `docs/` | The documentation, published as a site by `site/` |
| `.github/skills/` | WASM skill crates |

## Development

```bash
cargo test --features full            # all Rust tests
cargo test --no-default-features      # the core alone
python -m pytest python/tests/ -v     # Python SDK tests
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
make coverage-check                   # fails under 80% line coverage
make security                         # cargo audit and cargo deny
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Commit messages follow Conventional Commits. Report security problems privately, as [SECURITY.md](SECURITY.md) describes.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in VAK, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

## Prior work

VAK draws on CoALA (cognitive architectures for language agents), Imran Siddique's Agent Control Plane, David Mc's Sovereign Kernel, process reward models, and Yao et al.'s Tree of Thoughts.
