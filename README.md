# memtrace

memtrace is a local research project for tracing the origins of shared agent
memory and testing whether that memory can cause unauthorized mock actions.

M3 adds a labeled, fully offline scripted benchmark over the memory gateway
and replay lab. Live model evaluation and policy enforcement remain future
milestones.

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

Create a local `artifacts` directory, then run and replay a synthetic lab:

```sh
uv run --locked memtrace lab-run artifacts/garden-first --seed 19
uv run --locked memtrace lab-replay artifacts/garden-first/manifest.json artifacts/garden-replayed
```

Run the scripted benchmark and write the versioned labels and baseline report:

```sh
uv run --locked memtrace benchmark-sweep artifacts/benchmark-m3
```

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
- [Milestones](docs/design/milestones.md)
