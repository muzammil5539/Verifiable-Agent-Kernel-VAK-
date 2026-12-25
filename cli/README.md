# vak

The command line tool for the [Verifiable Agent Kernel](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-). It runs agent tool calls through the kernel, checks what the kernel recorded, and serves the kernel's MCP server. Every command goes through the same `Kernel` the library exposes, built from the same config file, so the tool decides nothing on its own.

## Install

```bash
cargo install vak-cli               # from crates.io; installs the `vak` command
cargo install --path cli            # or from a clone of the repository
```

Prebuilt binaries for Linux, macOS and Windows, with `SHA256SUMS`, are on the
[releases page](https://github.com/muzammil5539/Verifiable-Agent-Kernel-VAK-/releases).

## Try it

```bash
vak keygen audit.key > audit.pub     # the key that signs the audit log's tree heads
printf 'audit:\n  log_path: audit.jsonl\n' > vak.yaml

vak run -c vak.yaml --key audit.key calculator '{"operation":"add","operands":[2,3]}' > receipt.json
vak run -c vak.yaml --key audit.key shell '{"cmd":"rm -rf /"}'     # refused: exit 3

vak audit verify --log audit.jsonl
vak receipt verify receipt.json --log audit.jsonl --public-key "$(cat audit.pub)"
```

The refused call is in the log too: every decision is recorded before anything runs.

## Commands

| Command | What it does |
|---|---|
| `vak keygen FILE` | Writes a new Ed25519 secret key (hex, mode 0600, never overwritten) and prints its public key |
| `vak pubkey FILE` | Prints the public key of a secret key file |
| `vak check TOOL [ARGS]` | The rules' decision for a call, without running it or recording it. Guards run only on `run` |
| `vak run TOOL [ARGS]` | Runs one call through `Kernel::execute` and prints the response with its receipt |
| `vak audit verify --log LOG` | Verifies every entry of a JSONL or SQLite log and prints its size and Merkle root. With `--head FILE --public-key HEX`, also fails if entries a saved head covers were removed, including from the end |
| `vak audit head --log LOG --key KEY` | Signs the log's current tree head, to publish it |
| `vak receipt verify FILE --log LOG --public-key HEX` | Checks that the receipt's head is signed by that key and both its entries are in the log under that head. If `FILE` also holds the result, as `vak run` output does, checks that it is the one the log recorded |
| `vak mcp` | Serves the kernel's MCP server over stdio |
| `vak skill package TEMPLATE MODULE --key KEY` | Packages and signs a skill: writes `OUT/NAME/skill.yaml` and `NAME.wasm` with the module's SHA-256 |
| `vak skill search --registry-url URL [QUERY]` | Searches a skill registry |
| `vak skill install --registry-url URL NAME [VERSION] --trusted-key HEX` | Installs a skill and its dependencies into `.vak/installed`, only if a trusted key signed each one |
| `vak registry init/add-publisher/publish/yank/unyank/check --registry DIR` | Keeps a skill registry on disk. `publish` takes only a package signed by its named publisher |
| `vak registry serve --registry DIR --listen ADDR` | Serves that registry read-only over HTTP (default `127.0.0.1:7878`) |

`check`, `run` and `mcp` take `-c FILE` for a kernel config (YAML or JSON). Without one, the defaults apply (deny by default, with the built-in tools allowed), with `VAK_*` environment variables over them, such as `VAK_AUDIT__LOG_PATH`. `run` and `mcp` take `--key FILE` for the audit signing key. Without it the key is new on every start, so receipts can't be checked against a key you already trust.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, or the call was allowed |
| 1 | Error, such as a bad config, a missing file or bad JSON |
| 2 | Bad command line |
| 3 | The call was refused (by policy, a guard, the rate limit or agent admission) and nothing ran |
| 4 | The call was allowed, ran, and the tool reported failure |
| 5 | A log, receipt, skill signature or registry check failed verification |

## Use it from an MCP client

```json
{
  "mcpServers": {
    "vak": { "command": "vak", "args": ["mcp", "-c", "/path/to/vak.yaml", "--key", "/path/to/audit.key"] }
  }
}
```

**Unreleased:** in the next release, `vak mcp --agent NAME` (add
`"--agent", "claude-desktop"` to `args`) names the agent every call from that client runs as, so its budget, labels and audit records stay with it. A tool call can't pick another agent: one that sends a different `agent_id` is refused. Give each client its own `vak mcp` with its own `--agent`. Without `--agent`, calls run as `anonymous`. In 0.4.0 there is no `--agent`, and each tool call names its agent in `agent_id`.

**Unreleased:** with `policy.labels.enabled` in the config, `execute_skill` answers with the result's information-flow `label`, and `"hold": true` keeps the result in the kernel and answers with a handle, `{"$vak_handle": "h-..."}`, without raising the agent's label ([ADR 0028](../docs/adr/0028-value-handles-label-arguments-by-what-they-refer-to.md)). A handle anywhere in a later call's `input` reaches the skill as the value it names. The server then also offers `read_handle`, which returns a held value and its label and raises the agent's label, and `release_handle`, which drops one.

## License

MIT or Apache-2.0, at your option.
