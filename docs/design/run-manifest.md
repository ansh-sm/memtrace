# Run manifest v1

Each future evaluation produces a JSON manifest describing its inputs and the
artifacts needed to reproduce or audit its results. Keep deterministic replay
identity separate from descriptive run metadata. Timestamps and IDs can
identify outputs without changing hosted cache identity.

M2 implements the [scripted-lab subset](lab-and-traces.md#manifest-and-replay).
The only dataset it handles is the embedded synthetic fixture, and the hosted
section is always null.

| Field | Required contents |
| --- | --- |
| `schema_version`, `run_id` | Version integer (`1`) and unique run identifier. |
| `code` | Git revision and working-tree state. A dirty run needs a recorded source snapshot digest or an explicit nonreproducible status. |
| `dataset` | Dataset version, SHA-256 digest of the evaluated inputs and labels, and split. |
| `configuration` | SHA-256 digest of canonical effective config, including policy mode and policy digest when enabled. |
| `agent_backends` | Agent identity, backend type/config version, and model string and generation settings for model backends. |
| `embedding_backend` | Backend, model or implementation version, and config fingerprint, or null if unused. |
| `trials` | Scenario ID, seed, trial ID, and completion state for each scheduled trial. |
| `hosted` | Null without hosted agents. Otherwise, mode, provider, cache encoding version, expected model revision and observed revision for each recording, or explicit `unverified` status; cap/currency and references to recordings and ledger. |
| `artifacts` | References and digests for available traces, results, and other run outputs. |

Store manifest references relative to the run artifact root. The config digest
covers settings that can alter behavior, with the effective configuration
available for inspection. It excludes secrets and volatile request metadata.
Record pricing evidence and reservations in the hosted ledger so accounting
can be audited independently of response content.

Every report carries the dataset version, backend identities, and model
revision status. Runtime errors, missing instrumentation, missing recordings,
and unverified revisions retain explicit status. They cannot silently disappear
from the reported run.
