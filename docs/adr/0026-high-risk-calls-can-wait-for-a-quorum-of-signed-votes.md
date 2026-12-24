# High-risk calls can wait for a quorum of signed votes

`src/swarm/` has voting, consensus and sycophancy detection, but nothing outside its
own tests calls them, so no vote has ever stopped a tool call. They also can't be
trusted where it matters: `BftConsensus` tallies unsigned votes in one round (finding
S1), so any agent can vote as any other, and its `2f+1` threshold is only a quorum
when there are exactly `3f+1` voters.

What multi-agent work needs from the kernel is narrower than consensus in general:
"`transfer_funds` runs only if two of these three reviewers approved *this* call."
That is an approval check on `Kernel::execute`'s path, and the Guard stage
(ADR 0013) is where such checks run.

## Decision

### A file of voters and the tools they approve

`policy.quorum` names a YAML or JSON file. Voters are agent ids with Ed25519
public keys; each tool entry names a tool pattern (as in `policy.min_assurance`),
optionally a subset of the voters, and a rule:

```yaml
version: "1.0"
max_vote_age_secs: 600
voters:
  0190a7c4-0000-7000-8000-000000000001: 3b6a27bc...   # hex Ed25519 public key
  0190a7c4-0000-7000-8000-000000000002: 8a88e3dd...
  0190a7c4-0000-7000-8000-000000000003: d75a9801...
tools:
  - tool: "payment:*"
    rule: majority
  - tool: delete_database
    voters: [0190a7c4-0000-7000-8000-000000000001, 0190a7c4-0000-7000-8000-000000000002]
    rule: unanimous
```

With `n` voters, `majority` needs `n/2 + 1`, `supermajority` `2n/3 + 1`,
`unanimous` `n`, `at_least: k` exactly `k`, and `bft` `ceil((n + f + 1) / 2)`
with `f = (n - 1) / 3`. That last one is the Byzantine quorum: any two quorums
share more than `f` voters, so they share an honest one, for every `n` from 4, not
only `n = 3f + 1`. It needs the `swarm` feature.

### A vote signs one call

The call digest is SHA-256 over a domain tag and the length-prefixed kernel
scope, the calling agent's UUID, the tool name and the canonical JSON of the
arguments (sorted keys, no spaces). The request id isn't in it, so a vote
approves the call, not one attempt to make it. The scope is the kernel's name
(`name` in its configuration), `#`, and a random value drawn when the kernel is
built, so a vote for one kernel doesn't approve the same call on another, or on
the same kernel after a restart. `Kernel::quorum_scope` returns it, so a voter
can recompute the digest for the call they were shown.

A `QuorumVote` carries the voter, the digest, `approve` or `reject`, the signing
time and an Ed25519 signature over a domain tag, the digest, the decision, the
time and the voter's id. `Kernel::submit_quorum_vote` takes it, and
`Kernel::quorum_call_digest` gives the digest to sign. A refused call's reason
names the digest too.

The kernel refuses a vote from a voter the file doesn't list, with a signature
that doesn't verify (`verify_strict`), signed more than `max_vote_age_secs` ago
(600 by default, a day at most) or more than 60 seconds ahead of its clock, or
whose signature already approved a call. A voter's later vote on a call replaces
its earlier one; an earlier or equal one is refused. The kernel holds at most
10,000 votes waiting for their calls.

Every vote is recorded in the audit log, under the voter's id, as action
`quorum.vote`: an allow whose reason is the vote's digest, decision, time and
signature, so anyone with the voters' keys can check later who approved what, or
a deny saying why it was refused. A vote counts only once recorded; if the log
can't take it, it doesn't count.

### What the guard decides

`QuorumGuard` runs after the reasoner guards, so a call another configured guard
refuses doesn't spend its approvals, and before the embedder's guards.

- **Pass**, assurance `checked`, when enough of the tool's voters approved the
  call. It meets a `checked` floor, not `enforced`: the signatures are checked
  soundly, but an approval is only as good as the voters' judgement.
- **Deny** when so many of them rejected it that the rule can't be met.
- **Escalate** while the approvals are short. The kernel doesn't hold calls, so it
  refuses this one; the agent asks again once the votes are in.
- **Abstain** for a tool the file doesn't list.

A pass spends the approvals: it takes the call's votes and remembers their
signatures until they would have expired, so running the call again needs fresh
votes and the old ones can't be submitted again. This is the one guard with a side
effect. Checking and spending have to be one step, under one lock, or two copies of
the call made at once could both pass on the same votes. A later guard or the
policy floor can still refuse the call after the votes are spent; the voters then
vote again.

### A file that checks nothing doesn't load

The kernel doesn't build if the file can't be read, is over 1 MiB, doesn't parse,
has an unknown key, a version other than `"1.0"`, no voters or no tools, a voter
that isn't an agent id, a key that isn't a valid (or is a weak) Ed25519 public key,
two voters with one key, a malformed tool pattern, a tool voter the file doesn't
list or lists twice, or a rule its voters can't meet (`bft` with fewer than 4,
`at_least` of 0 or more than the voters).

## Consequences

- Finding S1 narrows: a quorum on the call path counts only signed votes from
  listed keys. `BftConsensus` and the rest of `src/swarm/` stay a standalone
  library, unsigned and off the path.
- Votes are taken one at a time, in one round. There is no leader, no phases and
  no view change, because the kernel is the single place they are counted; this is
  a signed quorum, not a replicated state machine.
- Pending votes and spent signatures live in the kernel's memory. A restart
  drops them, and the voters vote again: the new kernel's scope differs, so an
  old vote matches no call. Within one run, spent signatures are forgotten after
  they would have expired, which is when a replay would be refused anyway.
- The voters' clocks must be within a minute of the kernel's.
- Sycophancy detection isn't on the path: correlated voters still approve together.
  Choosing independent voters is the operator's job.
