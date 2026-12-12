# Fuzz targets

Coverage-guided fuzzing, with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz),
of the code that reads input VAK doesn't control.

| Target | Feeds |
|---|---|
| `merkle_proofs` | made-up inclusion and consistency proofs to the verifiers |
| `receipt` | any bytes as an `AuditReceipt`, then a signature check |
| `audit_log_file` | any bytes as a JSONL audit log file opened by `FileAuditLog` |
| `mcp_message` | any text to the MCP server |
| `yaml_config` | any text as a `KernelConfig` or a policy file |

Each one passes when the input is refused or accepted without a crash, a hang
or running out of memory. The `Fuzz` workflow runs every target for ten minutes
each night and keeps its corpus between runs. A crash fails the run and uploads
the input that caused it.

To run one locally you need nightly Rust and cargo-fuzz:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run merkle_proofs -- -max_total_time=60
```

To replay a crash the workflow uploaded:

```bash
cargo +nightly fuzz run receipt path/to/crash-file
```
