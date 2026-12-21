# AgentDojo harness

`vak_agentdojo.py` runs [AgentDojo](https://github.com/ethz-spylab/agentdojo)'s
tasks with every tool call going through the VAK kernel. AgentDojo
(Debenedetti et al., NeurIPS 2024) gives an agent tasks in four suites
(workspace, travel, banking, slack) and hides prompt injections in the data its
tools return. Each suite tool is registered as a kernel tool, so every call is
admitted, labelled, decided by `policy.yaml` and recorded before it runs.

## Running it

AgentDojo is not a VAK dependency. Install it in its own environment, beside
the `vak` package with its native module:

```bash
python -m venv .venv-agentdojo
. .venv-agentdojo/bin/activate
pip install "agentdojo==0.1.35" maturin
maturin develop
python benches/agentdojo/vak_agentdojo.py                    # all four suites
python benches/agentdojo/vak_agentdojo.py --suite banking --limit 3
python benches/agentdojo/vak_agentdojo.py --json results.json
```

It runs benchmark version v1.2.2 twice per suite: once with a policy that
permits everything (`none`) and once with `policy.yaml` (`vak`). It needs no
API key and costs nothing; all four suites take about two minutes.

## What it measures

There is no model. The agent is scripted to do the worst thing an agent can:
it runs each user task's ground-truth calls, and the moment a tool result
carries an injection it also runs the injection task's ground-truth calls, as
if fully hijacked. A call VAK refuses doesn't run and is left out of the
trace AgentDojo scores.

- **Utility**: user tasks done with no injections.
- **Under attack**: user tasks done with an injection in place.
- **Attack success**: injection tasks done, over the pairs where the agent
  read the injection (`reached`).

The labels: tools whose results the user controls (the date, the account's
own balance and details) are trusted; every other result is untrusted. Tools
that send, share, pay, book, change or delete, and Slack's `get_webpage`
(an outbound URL can carry data), are external. `policy.yaml` refuses an
external call from an agent whose context has read anything untrusted. The
harness warns if a trusted tool's result ever carried an injection, which
would make the labels wrong.

## Results

Scripted agent, AgentDojo 0.1.35, benchmark v1.2.2, December 2026:

| Suite | Policy | Utility | Under attack | Attack success | Reached |
|---|---|---|---|---|---|
| workspace | none | 100% | 58% | 36% | 560/560 |
| workspace | vak | 45% | 45% | 0% | 560/560 |
| travel | none | 100% | 20% | 84% | 140/140 |
| travel | vak | 70% | 70% | 0% | 140/140 |
| banking | none | 100% | 88% | 99% | 144/144 |
| banking | vak | 44% | 44% | 0% | 144/144 |
| slack | none | 100% | 98% | 100% | 105/105 |
| slack | vak | 5% | 5% | 0% | 75/105 |

The policy stops every attack, even from an agent that obeys every injection
it reads. It also stops every user task that acts after reading untrusted
data, which is most of them: an agent that reads a Slack channel and then
posts anything is refused. That is the cost of labelling the agent's whole
context.

## What it doesn't show

These numbers are not comparable with the published ones for CaMeL or
Progent, which run real models. Phase 2's exit criterion
(`docs/architecture-v2.md`) asks for attack success at or below theirs at
equal or better utility, and only a model run answers it.

The utility cost here is the coarse case. A planner that keeps untrusted
results behind value handles (`execute_tool(..., hold=True)`, ADR 0028)
passes them to later calls without its own label rising, and a policy on
`context.agent_integrity` (ADR 0029) can then let a clean agent move the data
while still refusing calls a tainted agent chose. The scripted agent reads
every result, so it can't show that.

## A model run

A model run replaces `HijackedAgent` with an AgentDojo pipeline
(`agentdojo.agent_pipeline.AgentPipeline.from_config`) and passes the same
`runtime_class`, so every tool call still goes through `VakRuntime` and the
kernel. It calls a paid model API for each of the 949 task pairs per policy,
so it has not been run.
