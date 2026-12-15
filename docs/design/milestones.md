# Milestones

Approve the plan for one milestone before implementing it. Each milestone
requires passing local checks, a verified green hosted CI run, updated design
docs, and a short list of limitations.

| Milestone | Acceptance focus |
| --- | --- |
| M0 | Install from the lockfile on Python 3.12 and run CLI, formatting, lint, strict typing, and test checks. Document threat boundaries, benchmark schema, run manifest, and backends. |
| M1 | Route writes and reads through the gateway. Verify provenance and lineage and test detectable log tampering. |
| M2 | Run the scripted lab with a mock effect sink, structured traces, and deterministic replay. |
| M3 | Validate versioned labeled fixtures and matched benign cases. Exercise scoring and metrics before adding detectors. |
| M4 | Propagate taint and enforce declarative authorization. Compare realized unauthorized effects and benign task success across policy modes. |
| M5 | Add retrieval monitoring and compare content and geometry detectors against baselines. |
| M6 | Evaluate counterfactual attribution and generate a human-readable forensic report that states the limits of the evidence. |
| M7 | Run evaluation and ablations, publish reproducibility instructions for `make eval`, and report limitations and backend identities. |

## M0 limitations

- The CLI displays help. No gateway, policy, agents, or scoring code is active.
- The benchmark and manifest are design specifications. There are no datasets,
  benchmark results, model smoke tests, or claims of attack containment.
- Local checks and workflow configuration do not establish that hosted CI ran.

The scaffold uses a `src` layout so tests exercise the installed package.
Both CLI entry points are checked. CI uses the committed development dependency
lockfile and pins action revisions to keep tool setup reviewable. Python 3.12 is
the supported minor version. Model runtimes and provider credentials are outside
the required checks.
