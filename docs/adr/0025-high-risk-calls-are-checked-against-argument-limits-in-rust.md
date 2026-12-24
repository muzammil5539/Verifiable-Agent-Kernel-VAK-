# High-risk calls are checked against argument limits in Rust

The vision puts a symbolic check between a model's proposal and its execution:
"`transfer_funds` moves less than 10 000", "`shell_execute` runs only these
commands". VAK has the pieces but none of them is on `Kernel::execute`'s path for
this. The verification gateway (`reasoner::VerificationGateway`) holds limits like
these but is called by nothing, and its verifier, `Z3FormalVerifier`, shells out to
a `z3` binary that is rarely installed. It also answers the wrong question (finding
V2): it pins every variable to the call's concrete value and asks the solver
whether that is satisfiable, which is evaluating one input. Its default actions use
`FORBIDDEN` preconditions, which it can't translate, so they error.

A call's arguments are concrete values. Checking a limit against them needs no
solver, and the constraint language already has a pure-Rust evaluator,
`reasoner::ConstraintVerifier`.

## Decision

### A file of limits, checked by a guard

`policy.argument_limits` names a YAML or JSON file. Each entry names a tool pattern
(as in `policy.min_assurance`) and the constraints its arguments must all meet, in
the constraint language of `reasoner::verifier` (`LESS_THAN`, `BETWEEN`, `IN`,
`NOT_IN`, `MATCHES`, `FORBIDDEN`, `AND`, `OR`, `NOT`, `IMPLIES`, and the rest):

```yaml
tools:
  - tool: transfer_funds
    constraints:
      - { name: amount_cap, type: BETWEEN, field: amount, min: 1, max: 9999 }
      - { name: known_currency, type: IN, field: currency, values: [USD, EUR] }
```

A field is a key of the arguments object; `to.amount` reads key `amount` of the
object at `to`. `ArgumentLimitGuard` checks every call to a listed tool with
`ConstraintVerifier`. It runs after the Datalog rules and before the
prompt-injection detector. It needs the `reasoner` feature, like the other
configured guards (ADR 0021).

### "High-risk" is what the operator lists

A tool is high-risk when the file lists it. A tag on the tool, or a policy
attribute, would add a second place to say the same thing. An operator who wants a
call to run *only* if its limits were checked adds a floor:

```yaml
policy:
  argument_limits: limits.yaml
  min_assurance:
    transfer_funds: checked
```

### What the guard decides

- **Pass**, assurance `checked`, when the call meets every limit listed for its
  tool. That meets a `checked` floor. It doesn't meet `enforced`: the limits are
  only as good as the operator wrote them, and they read arguments, not what the
  tool then does.
- **Deny** when a limit isn't met. It also denies, so it fails closed, when the
  arguments aren't an object, when a field a limit reads is missing or `null`,
  holds an object or the wrong type, or when two keys spell the same field
  (`{"a.b": 1, "a": {"b": 2}}`). The verifier counts `FORBIDDEN` as met when there
  is no `resource` field; the guard requires it.
  `resource` may be a string or a list of strings, and every one is checked; a
  path with a `..` segment is refused. A value of a different kind from the
  literals of `EQUALS`, `IN` and their negations is the wrong type, so `["rm"]`
  or `"0"` can't slip past `NOT_IN [rm]` or `NOT_EQUALS 0`.
- **Abstain** for a tool the file doesn't list.

### Limits that check nothing don't load

The kernel doesn't build if the file can't be read, is over 1 MiB, doesn't parse,
has an unknown key at the top or in a tool entry, lists no tools, lists a tool with no enabled constraint, has a
malformed tool pattern, a non-numeric bound or an invalid regex, an `AND` or `OR`
with nothing in it, or `enabled: false` inside another constraint (the verifier
counts a disabled inner constraint as met, so `NOT` of one always fails and `OR`
with one always passes). Whole-number floats are read as integers, in the file and
in arguments, so an argument of `0.0` can't slip past `NOT_EQUALS 0`.

## Consequences

- High-risk calls can be held to limits with no external binary, so the question
  "what happens when `z3` isn't installed" no longer applies to the call path.
- Z3 stays off the path. The gateway and `Z3FormalVerifier` remain standalone, with
  finding V2 open; a solver belongs where it answers a question about *all* inputs,
  such as checking policies offline (§4.1 of the architecture document).
- The PRM, an LLM judge, stays off the path too. A score is a signal, not a check.
- Numbers are compared as `f64`, so integer bounds beyond 2^53 lose precision.
- The guard passes or refuses. It sets no memory limit, though a guard can now let a
  call through under one.
