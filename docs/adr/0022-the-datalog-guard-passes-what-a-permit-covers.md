# The Datalog guard passes what a permit covers

ADR 0020 put the Datalog safety rules on the request path as `DatalogGuard`, an
enforced guard that denies, escalates or abstains, and never passes. Its rules
forbid: none of them firing doesn't show that a call is right. So no shipped
guard could meet a `policy.min_assurance` floor, and a floor refused every
matching call unless the embedder wrote a guard that checks positively. ADR
0020 named the way out: a `permitted` relation.

## Decision

### Permits are facts

`Fact::Permitted { agent_id, action, scope }` says that `action` may reach
`scope`, for one agent (`Fact::permitted_for`) or every agent
(`Fact::permitted`). A `PermitScope` is one of three kinds, each compared in
its canonical form, like the facts the rules read:

- **`Path`:** the path and everything under it, by whole components, after
  `canonical_path`. `/srv/data` covers `/srv/data/a.csv` and
  `/srv/./data/../data/x`, not `/srv/database` or `/srv/data/../secret`. It
  covers no URL.
- **`Endpoint`:** a URL with a host, at its path or under it, on any scheme or
  port, as `ExternalEndpoint` matches. A scope that isn't a URL with a host
  covers nothing, and an endpoint scope covers no path.
- **`Command`:** exactly this command, with whitespace collapsed. Unlike a
  restricted tool, which matches by leading words, a permit doesn't cover
  longer commands: `ls` must not permit `ls; rm -rf /`.

The Ascent program gets three input relations, one per kind, and derives
`permitted(action, target, agent)`. A permit for an action also makes the
engine cover it (`SafetyEngine::covers`), so a tool no rule applies to is
checked once a permit names it.

### What the guard answers

In order:

1. **A violation** denies, as before. **A permit never overrides a rule:** a
   permit over `/` doesn't let anyone delete `/etc/shadow`.
2. **A warning** (the agent's risk over `warning_threshold`) escalates, as
   before.
3. **No target to check** denies, as before. This now also holds for a tool
   covered only by a permit.
4. **Every target permitted:** **pass.** The check is positive: the embedder
   said this action may reach this scope, and the call reaches nothing else.
   An enforced pass meets any floor.
5. **Otherwise** abstain. One target outside every permit is enough.

`SafetyEngine::permits(action, target, agent)` answers the permit question
alone, for embedders who use the engine without the guard.

## Consequences

- **No change without permits.** Engines with no `Permitted` fact decide as
  before, and `policy.datalog` adds none.
- **A floor can now be met by a shipped guard.** `min_assurance: {"fs.delete":
  enforced}` with a permit for `delete_file` under `/srv/scratch` runs the
  calls inside it and refuses the rest.
- **The assurance is still `Enforced`.** The permit relation is deterministic
  and total over what it covers, and fails closed: an unreadable target is
  denied, an uncovered one abstains.
- **The limits of ADR 0020 hold for permits.** Paths are compared lexically, so
  a symlink inside a permitted directory can point outside it. A permit is only
  as precise as the target argument the guard reads: map a tool to the argument
  that names what it touches (`with_tool`).
- **A public enum grew.** `Fact` has a new variant. Code that matches it
  exhaustively needs an arm.
- **Tests.** `tests/datalog_guard.rs` drives `Kernel::execute`: a permitted
  call passes and meets an enforced floor; another agent, a target outside the
  scope, or one of two targets outside it abstains and the floor refuses; a
  permitted call that breaks a rule is denied; a permit makes an uncovered tool
  checked. Unit tests cover canonical scopes, every kind, agent permits,
  non-override, plans and fact handling.
