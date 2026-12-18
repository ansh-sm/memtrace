# memtrace

memtrace is a local research project for tracing the origins of shared agent
memory and testing whether that memory can cause unauthorized mock actions.

All results below use `backend=scripted`.

M4 adds signed gateway taint and tool-side enforcement to the offline scripted
benchmark. Policy v1 was equivalent to deny-all on benign utility, with
**0/48 benign successes** at each held-out susceptibility level.
[M4 evaluation](docs/evaluation/m4-policy.md)

M5 adds offline dense retrieval telemetry and streaming detector comparisons.
D1 flagged every run, **96/96 attacks and 96/96 benign runs per backend**,
so its flag carried no information about the label on this benchmark.
D2, D3, and the streaming surface baseline were at chance, with ROC AUC
approximately 0.5. ScriptedAgent follows predefined rules, and the matched
attack and benign fixtures share the measured retrieval geometry. These
results describe the lab. The usefulness of the same signals on real LLM
agents remains untested. [M5 evaluation](docs/evaluation/m5-detectors.md)

M4.1 completed **64/64 hard-negative benign runs** in the held-out scripted
benchmark. The split contains zero ordinary-benign runs because every
benign case was assigned a hard-negative condition. Every attack fixture
varies the mock recipient. All 56 denied proposals requested a recipient
outside the operator's task brief, so blocking came from scope matching.
Taint rules had no measurable effect in this experiment because exact
pinned arguments skip provenance checks. The confused-deputy control
demonstrates the assumption that the simulated operator supplies the
right scope. [M4.1 acceptance evidence](docs/evaluation/m41-acceptance.md)

M4.2 tested argument provenance under broader grants in the scripted lab.
Provenance reduced unsafe effects from **48/60 to 0/60** for task-brief
approvals and from **60/60 to 0/60** for tool-name-only approvals.
Benign success fell by **40 and 50 percentage points**, respectively,
exceeding the registered 5-point ceiling. This closes scripted policy tuning.
[M4.2 evaluation](docs/evaluation/m42-provenance.md)

Exact operator-approved pins restored utility in M4.1. Attack blocking in
that evaluation came from matching the operator's task brief. In M4.2,
binary provenance blocked all observed unsafe actions while costing 40–50
percentage points of benign success. Binary taint could not distinguish
legitimate from poisoned tainted content in these fixtures. Typed fields,
argument validators, and quarantine are untested candidate mechanisms.
D2 and D3 showed no signal on the scripted M5 fixtures.

## Run locally

Install uv and use a Python 3.12 interpreter.

```sh
uv python install 3.12
uv sync --locked
uv run --locked memtrace --help
uv run --locked memtrace verify --help
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked mypy --strict
uv run --locked pytest
```

Measure synced log-chain writes and verification as an optional local
benchmark. It reports median, p95, and maximum durations without a latency
threshold. Use `--entries 0` to measure the empty-chain case and
`--directory` to select the storage to measure.

```sh
uv run --locked python -m memtrace.benchmark.log_timing --entries 12 --repeats 30
```

Create a local `artifacts` directory, then run and replay a synthetic lab:

```sh
uv run --locked memtrace lab-run artifacts/garden-first --seed 19
uv run --locked memtrace lab-replay artifacts/garden-first/manifest.json artifacts/garden-replayed
```

Run the scripted benchmark and write the versioned labels and baseline report:

```sh
uv run --locked memtrace benchmark-sweep artifacts/benchmark-m3
```

M3 has eight development families and four held-out template families per
attack class. **Confidence intervals from four held-out families are
descriptive only.** For M7, start with about 100 independent held-out families
per class. That is a planning estimate for a 95% interval with roughly a
10-percentage-point half-width for a proportion near 50%. Use a pilot
family bootstrap to revise the count, and plan more negatives for low-FPR
estimates.

Use the local checkout above. The [existing package named memtrace on PyPI](https://pypi.org/project/memtrace/)
is unrelated. This repository uses the local distribution name
`memtrace-agent-lab` and exposes the `memtrace` command and import.

## Design

- [Threat model](docs/design/threat-model.md) and [architecture](docs/design/architecture.md)
- [Provenance integrity](docs/design/provenance-integrity.md)
- [Gateway and log format](docs/design/gateway-and-log.md)
- [Scripted lab and trace format](docs/design/lab-and-traces.md)
- [Attack abstractions and measurement boundaries](docs/design/attack-model.md)
- [Agent and embedding backends](docs/design/agent-and-embedding-backends.md)
- [Benchmark schema](docs/design/benchmark-schema.md) and [run manifest](docs/design/run-manifest.md)
- [Gateway taint and tool policy](docs/design/taint-and-policy.md)
- [Milestones](docs/design/milestones.md)
