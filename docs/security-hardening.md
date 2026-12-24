# Security hardening

This page lists what to set, check and watch when VAK guards real agents. It
assumes you have read [How VAK works](concepts.md), in particular what VAK
does not protect against.

## Checklist

- Policy files are set, and every file loads (`vak check` exits 0 or 3 for the
  reason you expect, never because a file failed to load).
- `security.require_registered_agents: true`, when you embed the kernel in
  Rust or Python and register your agents.
- `security.blocked_tools` lists every tool that must never run.
- `audit.log_path` is set, on storage the agent can't write to.
- The audit key comes from `vak keygen`, is passed with `--key`, and its
  public key is published somewhere the operator can't change.
- Signed tree heads are published on a schedule, and receipts are checked
  against them.
- `security.trusted_skill_keys` holds only your publishers' keys, and
  `security.allow_unsigned_skills` is `false`.
- The host process runs as an unprivileged user with no more network or file
  access than its tools need.
- Dependencies are audited (`cargo audit`, `cargo deny check`) when you
  upgrade.

## Policy

**Deny by default.** With policy files, anything no rule permits is refused,
and that can't be turned off. Without policy files, keep
`policy.default_decision: deny` and list the tools in
`security.allowed_tools`.

**Block what must never run.** `security.blocked_tools` is applied after
every other decision, whatever the policy engine says
([ADR 0017](adr/0017-blocked-tools-are-denied-whatever-decides-the-rest.md)).
Use it for tools that are dangerous for every agent, like a shell.

**Prefer forbid rules for limits.** Forbid rules are checked before permits,
and a forbid whose condition can't be evaluated still denies. A permit whose
condition can't be evaluated does not grant. So a mistake in a forbid errs
towards refusing, and a mistake in a permit does too.

**Check that every file loads.** A policy file that fails to load makes the
kernel refuse every call. That is safe, but it looks like an outage. Run
`vak check -c vak.yaml <tool> '{}'` in CI for each config you ship.

**Prove what matters.** For Cedar policy sets, SymCC can prove properties
such as "no agent without the `payments` role can call `transfer`", and check
that a change doesn't allow anything the old set refused. See
[Proving properties of a policy set](policies.md#proving-properties-of-a-policy-set).

**Keep policy files read-only to the agent.** The kernel reads them at start.
An agent that can write them can change its own permissions at the next
restart.

YAML rules match on the tool name and on agent and resource attributes. They
can't read a call's arguments. If a decision depends on arguments, use Cedar,
which sees them as `context.arguments`, or a guard.

## Agents

When you embed the kernel in Rust or Python, register each agent
(`register_agent`) and turn on `security.require_registered_agents`.
Otherwise an agent the registry doesn't know is admitted with an anonymous
record and policy decides, which is easy to get wrong. The `vak` command
registers no agents, so with this setting `vak run` and `vak mcp` refuse
every call; leave it off there and grant by tool.

Give each agent its own identity, and grant by attributes such as role
rather than by agent id, so that a new agent starts with nothing.

`security.enable_rate_limiting` (on by default) gives each agent a token
bucket of `max_requests_per_minute`. It is charged before policy runs, so an
agent that probes the policy with refused calls is throttled too. Refusals
for rate are recorded in the log like any other refusal.

## The audit log

Set `audit.log_path`. Without it the log is in memory and lost when the
process exits.

**Keep it out of the agent's reach.** Put the file where tools can't write
it, and back it up. The log is append-only and never rotated, because
rotation would break its proofs. Plan for its growth: every entry is also
kept in memory for the life of the process.

**Use a fixed key.** Without `--key`, the kernel makes a new signing key at
every start, and receipts can't be checked against a key you already trust.

```bash
vak keygen /etc/vak/audit.key      # prints the public key; publish it
vak mcp -c /etc/vak/vak.yaml --key /etc/vak/audit.key
```

The key file is never overwritten. Keep it readable only by the user that
runs VAK.

**Publish heads.** A signed tree head commits the operator to the log's
history up to that size. Tampering is detectable only against a head that
was published before it, so publish heads regularly, somewhere the operator
can't rewrite:

```bash
vak audit head --log /var/lib/vak/audit.jsonl --key /etc/vak/audit.key
```

Cutting entries off the end of a log leaves the rest verifiable. To catch
that, pass a saved head back (on `main`, unreleased):
`vak audit verify --log LOG --head head.json --public-key HEX` fails unless
every entry the head covers is still there.

**Verify.** `vak audit verify` checks the whole log, and
`vak receipt verify` checks one call's receipt against a public key you
trust. Both exit non-zero on any mismatch, so they can run in monitoring.

The log records the tool, the agent, the decision and its reason, and a hash
of the result. It does not record arguments or results in full.

## Skills

Skills run in Wasmtime with a memory limit (`resources.max_memory_mb`), a
fuel budget, and a wall-clock deadline (`max_execution_time`). They link no
host functions, so they can't reach files, the network or the environment.

- Sign every skill. A skill loads only if its manifest is signed by a key in
  `security.trusted_skill_keys`, and the signature covers the module's hash.
- Keep `allow_unsigned_skills: false` outside development.
- Keep publisher secret keys off the machine that runs the kernel.
- Set `security.skills_path` explicitly, so the kernel doesn't pick up
  `VAK_SKILLS_PATH`, `.github/skills` or `skills` from its working directory.

Host tools, registered in Rust or with Python `register_tool`, run in your
process with your process's rights. Use them only for code you trust, and
use skills for code you don't.

## Guards

Guards run after policy allows a call. They can only deny or abstain, and a
guard that panics or times out counts as a denial.

| Guard | Setting | Assurance |
|---|---|---|
| Constitution | `policy.constitution: true` | enforced |
| Datalog safety rules | `policy.datalog: true` (`reasoner` feature) | enforced |
| Prompt injection | `policy.prompt_injection: {...}` (`reasoner` feature) | heuristic |

The prompt-injection guard scores argument text against patterns. Treat it as
a signal that catches obvious attempts, not as a defence: text it doesn't
recognise passes. Calls with more than `max_input_length` bytes of argument
text are denied, so the rest can't slip past unread. See
[Configuration](configuration.md#policyprompt_injection) for its settings.

## Information-flow labels

With `policy.labels.enabled`, each agent carries labels that only rise:
once it has read untrusted data, or data with a limited set of readers, every
later call carries that too. Mark your sources and the tools that send data
out:

```yaml
policy:
  labels:
    enabled: true
    sources:
      "web_*": { integrity: untrusted }
      "hr_*": { integrity: trusted, readers: [hr] }
    external: [send_email, http_post]
```

Policy can then refuse, for example, an external send by an agent that has
read untrusted input ([ADR 0014](adr/0014-information-flow-labels-per-agent-that-only-rise.md),
[ADR 0016](adr/0016-cedar-policies-read-labels-when-the-schema-declares-them.md)).
See [Writing policies](policies.md) for the context fields.

## Secrets

- Keep the audit key and skill publisher keys in a secret store, and mount
  them as files at run time. Never put them in an image or a repository.
- Don't pass secrets to tools as arguments. Arguments are visible to guards
  and to Cedar policies, and to anything your host tools log.
- With the `secret-scrubbing` feature, `vak::memory::SecretScrubber` redacts
  secrets from text you store in agent memory. You call it yourself: the
  kernel doesn't apply it to tool calls or the audit log.

## The host

VAK opens no ports: `vak mcp` speaks over stdio, and the library runs in your
process. Limit the process with your platform's own controls:

- run as an unprivileged user;
- allow outbound network only to what your host tools need;
- mount policy files, skills and keys read-only;
- set CPU and memory limits.

No image is published. The repository's `Dockerfile` builds one that runs as
the user `vak`:

```bash
docker build -t vak .
docker run -i --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/vak:/data:ro" -v vak-audit:/var/lib/vak \
  vak mcp -c /data/vak.yaml --key /data/audit.key
```

## Supply chain

- Released binaries come with `SHA256SUMS`. Check them before installing.
- The `Dockerfile` and release builds use `--locked`, so they use the
  versions in `Cargo.lock`.
- The Security workflow runs `cargo audit --deny warnings`, `cargo deny check`
  and `cargo geiger` on every push to `main` and weekly. Run the first two
  yourself when you upgrade. One advisory is ignored, with its reason in
  `deny.toml`: `chrono` is unmaintained, and `cedar-policy` still depends on
  it.
- The crate forbids `unsafe` code in its own source
  (`#![deny(unsafe_code)]`).

## What not to rely on

These exist but don't protect you yet. See [Status](status.md) for the full
list.

- **Zero-knowledge proofs** (`experimental-zk`): not a sound proof system.
- **`security.require_signed_requests`**: signatures aren't checked. 0.4.0
  ignores it; `main` refuses to start with it on.
- `resources.max_cpu_time_ms`, `max_connections` and the request and response
  size limits: not used yet.
- **`max_concurrent_agents`**: reported, not enforced.

## Reporting a vulnerability

See the [security policy](security-policy.md). Report privately through
GitHub, not in a public issue.
