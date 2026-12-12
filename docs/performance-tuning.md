# Performance tuning

## What VAK costs per call

What the kernel adds to one tool call. The tool itself does nothing, so these
times are the kernel's own: the policy decision, the guards, the audit record
written before the call, the outcome record and the signed receipt.

| Call | Time per call |
|------|---------------|
| Refused call, audit log in memory | 3.7 µs |
| Allowed call, audit log in memory | 30 µs |
| Allowed call, JSONL audit log on disk | 0.46 ms |
| Allowed call, SQLite audit log on disk | 0.60 ms |
| Allowed Python call through `kernel.guard`, log in memory | 0.12 ms |

Measured on 2026-12-11 on a 4-core Intel Xeon at 2.1 GHz (a cloud VM), Rust
1.97 release build. An agent's model call takes hundreds of milliseconds or
more, so the kernel's share of a turn is small.

The disk logs are slower because each record is flushed to disk (`sync_data`
for JSONL, `synchronous = FULL` for SQLite) before the call goes on, and an
allowed call writes two records. That flush is what makes a crash unable to
lose a record of a call that ran; how long it takes depends on the disk.

The Python figure includes the trip from Python into the kernel and back to
run the Python function on a kernel worker thread. A built-in tool called from
Python takes about 42 µs.

Reproduce them with:

```bash
cargo bench --bench overhead
maturin develop --release --features python && python benches/python_overhead.py
```

`kernel.guard` is on `main` and not yet in the 0.4.0 release on PyPI; see
[Status](status.md#on-main-not-yet-released).

## What changes the cost

**Where the audit log is kept.** This is the largest factor. In memory is
fastest and loses the log on exit. JSONL and SQLite flush every record before
the call goes on, so their cost is mostly your disk's sync time. A local SSD
is much faster than a network volume. There is no setting that skips the
flush, because a log that can lose a record of a call that ran can't be
trusted.

**How many policy rules there are.** YAML rules are checked in order, forbid
rules first, so cost grows with the number of rules. Keep the rule set small
and split it by tool pattern rather than writing one rule per agent. Cedar
policy sets are evaluated by the `cedar-policy` crate.

**Which guards are on.** The constitution and Datalog guards are cheap. The
prompt-injection guard runs regular expressions over the argument text, so
its cost grows with argument size, up to `max_input_length`.

**Skills.** A skill's module is compiled on its first call and the
compilation is cached by the module's hash, so only the first call pays for
it. Each call gets fresh memory and a fuel budget of
10 million units, and stops at `max_execution_time`. Skills that do real work
spend most of their time in their own code.

**Rate limiting.** The per-agent token bucket costs little, but it refuses
calls once an agent passes `security.max_requests_per_minute`. Raise the
limit for agents that legitimately make many calls.

## Limits to set

| Setting | Default | Effect |
|---|---|---|
| `max_execution_time` | 30 s | Wall-clock limit for one tool call. |
| `resources.max_memory_mb` | 256 | Memory limit for one skill call. In 0.4.0 the manifest's `permissions.max_memory_mb` is not applied; on `main` a skill gets the smaller of the two. |
| `security.max_requests_per_minute` | 60 | Per-agent request rate. |
| `policy.prompt_injection.max_input_length` | 100000 | Argument bytes the injection guard reads; longer calls are denied. |

## Memory use

Every audit entry is kept in memory for the life of the process, as well as
in the log file, so a long-running kernel grows with the number of calls.
Restart long-running processes on a schedule that suits your call volume.
This is a known limitation ([Status](status.md#known-limitations)).

## Python

In 0.4.0, two `execute_tool` calls on the same kernel at the same time, from
different threads, fail with "Already borrowed". Frameworks that run a turn's
tool calls in parallel, such as LangGraph, hit this. It is fixed on `main`.
Until the next release, call the kernel from one thread at a time.

## Measuring

```bash
cargo bench --bench overhead            # the numbers above
cargo bench --bench kernel_benchmarks   # policy, audit, memory and tool-definition micro-benchmarks
cargo bench --bench audit_benchmarks    # audit logger start-up
```

Save a baseline before a change and compare after:

```bash
cargo bench --bench overhead -- --save-baseline before
cargo bench --bench overhead -- --baseline before
```

`scripts/perf-profile.sh` wraps these and adds a flamegraph, compile times and
binary size: run it with `bench`, `compare`, `save-baseline`, `flamegraph`,
`compile-times`, `binary-size`, `coverage` or `all`. The flamegraph needs
`cargo-flamegraph`; `make perf-flamegraph` runs it too.
