# The reasoner guards are turned on by configuration

`DatalogGuard` (ADR 0020) and `PromptInjectionGuard` (ADR 0019) could only be added with
`KernelBuilder::with_guard`. Kernels built with `Kernel::new` or from a config file,
which is how the Python SDK and `VakRuntime` build them, had no way to run either. ADR
0019 named the missing piece: a core-side configuration type, and an error when the
kernel is built without `reasoner`.

## Decision

**Two policy keys add the guards,** the way `policy.constitution` adds the
constitution (ADR 0018):

```yaml
policy:
  constitution: true
  datalog: true
  prompt_injection:
    risk_threshold: 0.5      # escalate (refused) at or over this risk
    block_threshold: 0.8     # deny at or over this risk
    allowlist_patterns: []   # spans that are never an injection
    custom_patterns: []      # extra regexes; each match adds 0.2
    max_input_length: 100000 # longer argument text is denied
```

- **`policy.datalog`** (a bool) adds `DatalogGuard::default_rules()`: the nine built-in
  rules and default facts, assurance `enforced`.
- **`policy.prompt_injection`** (a table, every field optional) adds a
  `PromptInjectionGuard`, assurance `heuristic`.
  - **A core-side type.** The core can't name `reasoner::DetectorConfig`, so
    `kernel::config::PromptInjectionSettings` mirrors the fields an operator should
    set. Patterns and heuristics are always on: a guard that checks nothing only looks
    like a check.
  - **Unknown fields are refused,** so a misspelt `block_treshold` is an error, not a
    silently default threshold.
- **Order.** Configured guards run before any the embedder added: the constitution,
  then Datalog (both enforced), then the prompt-injection detector. Guards after a
  refusal don't run, so the stronger checks are recorded first.
- **Fail closed.** A guard asked for is never dropped.
  - **Without `reasoner`,** either key is an `InvalidConfiguration` error from
    `KernelConfig::validate`, and the builder refuses it again as a backstop.
  - **Settings** with a threshold outside `0.0..=1.0` (NaN included) or a
    `max_input_length` of 0 are refused at validation. A pattern that doesn't compile is
    refused when the kernel is built; the detector's `new` would only warn and drop it.
  - **Name clashes.** Adding the same guard by hand as well is an error: two guards may
    not share a name, or the audit couldn't tell their verdicts apart.

## Consequences

- **Off by default,** so no existing kernel changes.
- **Python SDK and `VakRuntime` users can run both guards** from their config file.
  Neither guard passes, so a `min_assurance` floor still needs an embedder's guard that
  checks positively, which these kernels still can't add.
- **Datalog's tool mapping is not configurable yet.** A configured `DatalogGuard`
  checks a tool under its own name, on its `path`, `target`, `file`, `url`, `tool` and
  `command` arguments. Mapping a tool to a rule's action (`with_tool`) still needs the
  builder.
- **Tests.** `tests/configured_guards.rs` drives `Kernel::execute`:
  - a kernel from `Kernel::new` refuses an injection and runs a clean call;
  - the settings (custom patterns, thresholds, input limit) reach the detector;
  - `policy.datalog` refuses a critical delete and runs a safe one;
  - configured guards run in order, before the embedder's;
  - a YAML config file turns them on, with defaults for unset fields;
  - bad settings, an uncompilable pattern, an unknown key and a name clash refuse to
    build.

  A unit test in `kernel::config` checks that a build without `reasoner` refuses both
  keys.
