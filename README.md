# memtrace

memtrace is a local research project for tracing the origins of shared agent
memory and testing whether that memory can cause unauthorized mock actions.

M0 provides the project scaffold, CLI help, and design specifications. The
gateway, lab, policy enforcement, detectors, and evaluation are future
milestones. There are no security or model evaluation results yet.

## Run locally

Install uv and use a Python 3.12 interpreter.

```sh
uv python install 3.12
uv sync --locked
uv run --locked memtrace --help
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked mypy --strict
uv run --locked pytest
```

Use the local checkout above. The [existing package named memtrace on PyPI](https://pypi.org/project/memtrace/)
is unrelated. This repository uses the local distribution name
`memtrace-agent-lab` and exposes the `memtrace` command and import.

## Design

- [Threat model](docs/design/threat-model.md) and [architecture](docs/design/architecture.md)
- [Provenance integrity](docs/design/provenance-integrity.md)
- [Agent and embedding backends](docs/design/agent-and-embedding-backends.md)
- [Benchmark schema](docs/design/benchmark-schema.md) and [run manifest](docs/design/run-manifest.md)
- [Milestones](docs/design/milestones.md)
