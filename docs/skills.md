# Writing skills

A skill is a tool written as a WebAssembly module. The kernel runs it in a
Wasmtime sandbox with memory, fuel and time limits, and loads it only if a
publisher you trust has signed it. Use a skill when the tool's code is not
yours to trust, or when you want its effects contained.

The alternative is a host handler: a Rust or Python function registered with
the kernel. Host handlers go through the same policy and audit log, but run
in your process with its permissions.

```mermaid
flowchart LR
    build["Build the module<br/>for wasm32"] --> sign["Sign the manifest<br/>with a publisher key"]
    sign --> load{"Kernel starts:<br/>is the key trusted?"}
    load -- no --> skipped([Not loaded])
    load -- yes --> call{"A call: does<br/>policy permit it?"}
    call -- no --> refused([Refused])
    call -- yes --> run["Run in Wasmtime<br/>memory, fuel and time limits"]
```

## What the sandbox gives a skill

- **Memory:** up to `resources.max_memory_mb` (default 256 MB). On `main`
  (unreleased), a skill also gets no more than its manifest's
  `permissions.max_memory_mb`, which is 64 MB when the manifest doesn't set
  it, or a smaller limit the call asks for, the
  [policy sets](policies.md#memory-limits), a [guard](policies.md#guards)
  sets or the [configuration](configuration.md#security) sets in
  `security.tool_memory_limit_bytes`.
- **Fuel:** 10 million units, roughly that many instructions, per call.
- **Time:** `max_execution_time` (default 30 seconds) of wall-clock time.
- **No host access.** The kernel links no host functions into skills: no
  files, network, clock or environment. A skill gets its input and returns
  its output, nothing else. The manifest's `permissions` fields (`network`,
  `filesystem`, `env_vars`) are checked when the skill loads but grant nothing
  at run time yet (finding K13 in the [status page](status.md)).

A skill that runs out of memory, fuel or time stops, and the call is recorded
as failed. So does a skill whose output has a `success` field that isn't
`true`: the caller gets its `error` text, not a successful result.

## The module's interface

The module must export:

| Export | Signature | Purpose |
|---|---|---|
| `memory` | linear memory | Where input and output live. |
| `alloc` | `(len: usize) -> *mut u8` | The host calls it to get space for the input. |
| `execute` | `(ptr: *const u8, len: usize) -> *const u8` | Runs the skill. |

The host writes the input, as UTF-8 JSON, into the space `alloc` returned,
then calls `execute`. `execute` returns a pointer to its output: a 4-byte
little-endian length, followed by that many bytes of UTF-8 JSON.

The input is the call's arguments. Skills in this repository take
`{"action": "...", "params": {...}}`, the shape the Python SDK's
`execute_tool` sends, and return `{"success": true, "result": ...}` or
`{"success": false, "error": "..."}`.

A minimal skill in Rust. Build it as a `cdylib` for `wasm32-unknown-unknown`;
the code is edition 2021 (in edition 2024, write `#[unsafe(no_mangle)]`):

```rust
use core::slice;

#[no_mangle]
pub extern "C" fn alloc(size: usize) -> *mut u8 {
    let mut buf = Vec::with_capacity(size);
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn execute(ptr: *const u8, len: usize) -> *const u8 {
    let input = unsafe { slice::from_raw_parts(ptr, len) };
    let output = match core::str::from_utf8(input) {
        Ok(text) => format!(r#"{{"success":true,"result":{{"length":{}}}}}"#, text.len()),
        Err(_) => r#"{"success":false,"error":"input is not UTF-8"}"#.to_string(),
    };

    let mut buffer = (output.len() as u32).to_le_bytes().to_vec();
    buffer.extend_from_slice(output.as_bytes());
    let out = buffer.as_ptr();
    core::mem::forget(buffer);
    out
}
```

`.github/skills/calculator/src/lib.rs` is a complete example, with input
validation and a `dealloc` export.

## The manifest

Each skill has a YAML manifest next to its module:

```yaml title="skill.yaml"
name: skill_calculator          # the tool name agents call
version: "1.0.0"
description: "Arithmetic on two numbers, in the WASM sandbox"
author: VAK
wasm_path: calculator.wasm      # relative to the manifest
input_schema:
  type: object
  required: [action, params]
  properties:
    action: { type: string }
    params: { type: object }
output_schema:
  type: object
  required: [success]
  properties:
    success: { type: boolean }
signed_by: "<publisher public key, hex>"
signature: "<signature, hex>"
```

The signature covers the module's SHA-256 and every manifest field except
`wasm_path`, so the kernel refuses a skill whose module or manifest changed
after signing ([ADR 0005](adr/0005-signed-skills-pinned-to-their-module.md)).

## Signing

Make a publisher key once, then sign each manifest:

```bash
cargo run --example sign_skill -- keygen publisher.key       # prints the public key
cargo run --example sign_skill -- sign skill.yaml publisher.key
```

`sign` prints the `signed_by` and `signature` lines to put in the manifest.
Re-sign after changing the module or the manifest. Keep `publisher.key`
secret; it is written readable only by you.

## Loading

The kernel loads every `*.yaml` manifest in its skills directory, and in its
subdirectories, when it starts. The directory is `security.skills_path`, or if that is unset, the
`VAK_SKILLS_PATH` environment variable, then `.github/skills`, then `skills`.

```yaml
security:
  skills_path: /opt/vak/skills
  trusted_skill_keys:
    - "<publisher public key, hex>"
  allowed_tools: [echo, skill_calculator]
```

A skill is loaded only if `trusted_skill_keys` holds the key that signed it.
`security.allow_unsigned_skills: true` lets unsigned skills load, for
development only.

Loading a skill doesn't let anyone call it. Policy still decides: add its name
to `allowed_tools`, or permit `Tool::"skill_calculator"` in your rules.

From Python, `kernel.load_skill("path/to/skill.yaml")` loads one more skill at
run time, verified the same way.

## Installing from a registry

`vak::sandbox::marketplace::MarketplaceClient` installs skills from a remote
registry. With `verify_signatures`, the default, it installs a
version only if the registry serves its signed manifest at
`/skills/{name}/versions/{version}/manifest`, as `make skills` packages it, and
a key in `trusted_keys` signed it over the binary it downloaded. List the same
keys as `security.trusted_skill_keys`, since the kernel checks the signature
again when it loads the skill:

```rust
use vak::sandbox::marketplace::{MarketplaceClient, MarketplaceConfig};

let config = MarketplaceConfig {
    registry_url: "https://registry.example/v1".into(),
    ..MarketplaceConfig::default()
}
.with_cache_dir("/opt/vak/cache")
.with_trusted_key("<publisher public key, hex>");
MarketplaceClient::new(config).await?.install("calculator", "1.0.0").await?;
```

Skills land in `installed/<name>/` beside the cache directory (here
`/opt/vak/installed`), so point `security.skills_path` there. A verified skill
gets the permissions its publisher signed; the registry's own permission list
grants nothing.

From the command line, `vak skill install` does the same:

```bash
vak skill install --registry-url http://127.0.0.1:7878 calculator \
  --trusted-key <publisher public key, hex>     # or -c vak.yaml for its trusted_skill_keys
```

It installs the latest version unless you name one, with the skills it depends
on, into `.vak/installed` (change it with `--dir`). A skill whose signature
doesn't check out against a key you trust is refused with exit 5.

## Running a registry

**Unreleased.** A registry is a directory, kept with `vak registry` and served
read-only with `vak registry serve` (Cargo feature `registry-server`, on in the
`vak` command). It takes a version only if the publisher it's published under
signed it, and never replaces one. See ADR 0027.

```bash
vak keygen publisher.key > publisher.pub
vak skill package skill.yaml.in calculator.wasm --key publisher.key   # target/skills/calculator/

vak registry init ./registry
vak registry add-publisher --registry ./registry acme "$(cat publisher.pub)"
vak registry publish --registry ./registry --publisher acme \
  --tag math --license MIT --depends textlib@^1.2 target/skills/calculator
vak registry serve --registry ./registry          # http://127.0.0.1:7878
```

`vak registry yank` takes a version out of installs and dependency ranges
without deleting it (`unyank` puts it back), and `vak registry check` re-checks
every stored module against its hash and signature (exit 5 on a problem).

The server speaks plain HTTP. To serve beyond your machine, put it behind a TLS
proxy. It has no accounts: publishing happens on the machine that holds the
directory. Reviews and ratings aren't kept, so search sorts by relevance, downloads, name
or date, never by rating.

## Calling a skill

```bash
vak run -c vak.yaml skill_calculator '{"action":"add","params":{"a":2,"b":3}}'
```

## The bundled skills

The repository has five skills, in `.github/skills/`: `calculator`,
`crypto-hasher`, `json-validator`, `text-analyzer` and `regex-matcher`.
Build and package them all with:

```bash
rustup target add wasm32-unknown-unknown
make skills                          # unsigned
make skills SKILL_KEY=publisher.key  # signed with your key
```

The packaged manifests and modules are in `target/skills`; point
`security.skills_path` at it. With `SKILL_KEY`, the last line printed is the
public key to put in `security.trusted_skill_keys`. A key made by
`vak keygen` works too.

## Writing a safe skill

A skill's input comes from an agent, so treat it as hostile:

- Parse the input as JSON and check every field before using it.
- Cap input sizes, collection lengths and nesting depth.
- Return an error instead of panicking. A panic ends the call as a failure.
- Watch for inputs that make work grow fast, such as regular expressions with
  nested quantifiers.
- Return only what the caller needs. Don't put internal details in errors.

`.github/skills/README.md` has worked examples of each.
