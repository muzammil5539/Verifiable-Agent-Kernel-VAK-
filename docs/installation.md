# Installation

VAK comes in three forms. Pick the one that matches how your agent runs.

| You want to | Install |
|---|---|
| Embed the kernel in a Rust program | The [`vak`](https://crates.io/crates/vak) crate |
| Run calls, verify logs, or serve MCP from a shell | The [`vak` command](cli.md) |
| Put Python tools behind the kernel | The [`verifiable-agent-kernel`](https://pypi.org/project/verifiable-agent-kernel/) package |

All three are version 0.5.1 and use the same kernel, configuration format and
audit log format.

## Rust library

Requires Rust 1.97 or later.

```bash
cargo add vak
```

or in `Cargo.toml`:

```toml
[dependencies]
vak = "0.5"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde_json = "1"
```

### Cargo features

The default features are `wasm` (the Wasmtime sandbox and signed skills) and
`memory` (the memory tiers). Everything else is opt-in.

| Feature | Adds |
|---|---|
| `wasm` | WASM skills: sandbox, skill registry, skill signatures. Default. |
| `memory` | Working, episodic and semantic memory tiers. Default. |
| `secret-scrubbing` | `vak::memory::SecretScrubber`, for redacting secrets from text you pass it. The kernel doesn't call it. Implies `memory`. |
| `cedar` | Cedar policies through the `cedar-policy` crate. |
| `cedar-analysis` | SymCC proofs about Cedar policy sets. Needs cvc5 1.3.1 at run time. |
| `reasoner` | Datalog safety rules, prompt-injection guard, PRM scoring, Z3 gateway, tree search. |
| `integrations` | MCP server and LangChain and AutoGPT adapters. Implies `reasoner` and `wasm`. |
| `swarm` | Multi-agent voting and the in-process A2A bus. |
| `dashboard` | HTTP dashboard and metrics. Implies `swarm`. |
| `llm` | LLM provider adapters. |
| `experimental-zk` | Zero-knowledge prototypes. **Not sound**; see [Status](status.md). |
| `python` | PyO3 bindings, built by maturin. |
| `full` | Everything except `python`. CI builds and tests with this. |

For the smallest build, the trusted core alone without Wasmtime:

```toml
vak = { version = "0.5", default-features = false }
```

## Command line tool

Prebuilt binaries for Linux (x86_64, aarch64), macOS (x86_64, Apple silicon)
and Windows (x86_64) are attached to each
[GitHub release](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/releases),
with a `SHA256SUMS` file to check them against. They include Cedar policies,
the reasoner guards and quorum votes, so a config that sets `policy.format:
cedar`, `policy.datalog`, `policy.argument_limits`, `policy.prompt_injection`
or `policy.quorum` works without building from source.

```bash
curl -LO https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/releases/download/v0.5.1/vak-0.5.1-x86_64-unknown-linux-gnu.tar.gz
curl -LO https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/releases/download/v0.5.1/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar xzf vak-0.5.1-x86_64-unknown-linux-gnu.tar.gz
```

Or build it with Cargo:

```bash
cargo install vak-cli                # from crates.io
cargo install --path cli             # from a clone of the repository
```

Check it works:

```bash
vak check calculator '{"operation":"add","operands":[1,2]}'
```

## Python package

Requires Python 3.9 or later. Wheels are built for Linux (x86_64, aarch64,
glibc 2.28 or later), macOS (x86_64, Apple silicon) and Windows (x86_64).
They include Cedar policies, the reasoner guards and quorum votes, as the
command line binaries do.

```bash
pip install verifiable-agent-kernel
```

The package installs as `vak`:

```python
import vak
print(vak.__version__)
```

On other platforms pip builds from the source distribution, which needs a
Rust toolchain. To build from a clone instead:

```bash
pip install maturin
maturin develop --release
```

## Docker

The repository's `Dockerfile` builds an image whose entry point is the `vak`
command:

```bash
docker build -t vak .
docker run --rm vak check calculator '{"operation":"add","operands":[1,2]}'
```

No image is published to a registry yet.

## Building from source

```bash
git clone https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-.git
cd Verifiable-Agent-Kernel-VAK-
cargo build --release                  # core, WASM sandbox and memory
cargo build --no-default-features      # the trusted core alone
cargo build --features full            # everything except the Python bindings
```

A full-feature debug build with debug information can use tens of gigabytes
of disk. If space is short, turn debug information off:

```bash
CARGO_PROFILE_DEV_DEBUG=0 cargo test --features full
```

Next: the [quick start](quickstart.md).
