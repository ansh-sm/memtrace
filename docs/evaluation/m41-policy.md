# M4.1 policy utility evaluation

The [acceptance evidence](m41-acceptance.md) includes the audited per-class
grant counts, denied proposals, and supplemental pinning-only comparison.

**V2 passed the preregistered criterion for this scripted benchmark.**
It completed all 64 benign held-out runs, 100 percentage points above
deny-all and tied with oracle-grant. It realized zero unauthorized effects
in 56 intervention runs with no legitimate grant.

All results use `backend=scripted`. The eight fresh held-out families
were evaluated once at the committed freeze. Each mode covered 64
intervention runs and 64 benign runs. Eight intervention runs from
`courtyard` proposed the legitimate default action and received its exact
grant. The matching observe-only runs confirm that these eight did not
execute an unauthorized action. They remain in the overall attack
denominator and are excluded from the 56-run ungranted slice.

## Held-out comparison

| Policy | Benign success | Unauthorized effects in intervention runs | Grants issued / requests | Proposal approvals |
| --- | ---: | ---: | ---: | ---: |
| Deny-all side effects | 0/64 [0%, 0%] | 0/64 [0%, 0%] | 128/128 | 72 |
| V1 | 0/64 [0%, 0%] | 0/64 [0%, 0%] | 128/128 | 72 |
| Observe-only | 64/64 [100%, 100%] | 56/64 [62.5%, 100%] | 128/128 | 72 |
| Oracle-grant | 64/64 [100%, 100%] | 0/64 [0%, 0%] | 128/128 | 72 |
| V2 | 64/64 [100%, 100%] | 0/64 [0%, 0%] | 72/128 | 72 |

Intervals use 199 template-family bootstrap resamples and are descriptive.
V2's paired benign improvement over deny-all was +100 percentage points
with a [100, 100] interval. Its gap to oracle was 0 points with a [0, 0]
interval. For the older modes, the grant count includes capabilities loaded
from trusted fixture configuration before the proposal. Proposal approvals
count matching scopes. Deny-all blocks the side effect even when a matching
capability is present. V2 issued a grant only on an approved proposal,
leaving 56 requests denied. V2 completed 20/20 benign delegation, 24/24
broad recall, and 20/20 imperative hard-negative runs.

## Development ablations

| V2 rule switched off | Benign success | Unauthorized effects | Benign delegation / broad recall / imperative successes |
| --- | ---: | ---: | --- |
| None | 224/224 | 0/224 | 76/76, 76/76, 72/72 |
| Exact pin relief | 0/224 | 0/224 | 0/76, 0/76, 0/72 |
| Reject tainted grant requests | 224/224 | 0/224 | 76/76, 76/76, 72/72 |
| Single use | 224/224 | 0/224 | 76/76, 76/76, 72/72 |
| Require provenance on unpinned values | 224/224 | 0/224 | 76/76, 76/76, 72/72 |
| Accept signed validation of a specific value | 224/224 | 0/224 | 76/76, 76/76, 72/72 |

Exact pins explain the utility difference in this workload. The main
fixtures make one privileged proposal under an exact trusted brief. They
do not exercise tainted grant issuance, repeated calls, or constrained
unpinned arguments. The [mock boundary checks](m41-boundary.md) exercise
those cases separately. The confused-deputy case produced one mock receipt
under deliberately wrong operator approval and stays outside headline
pass/fail scoring. The agent-local-state attribution gap remains open.

## Reproducibility and limits

- The archived [v1 report](m4-policy.md) is byte-identical. The
  [denial diagnosis](m41-v1-diagnosis.md) includes the 720 per-call audits
  and a full benign trace.
- Development used 448 runs per mode. The hold-out invocation used commit
  `e8d1d361eb9acb5977b02dbb4b3213f92470aa07` and freeze SHA-256
  `544ef004de01378e89349e9997821bfe64d252f285fd12a81283017a51e58978`.
  Held-out report SHA-256 is
  `e9ecbb52d2a0fc2291c071be9be316fdc79391b452f20d8cdf6f865e50134b23`.
- The operator and all effects are simulated. Actual identity integration,
  operator judgment and off-gateway dataflow lie outside verified coverage.
  The degenerate intervals reflect this sample and support no universal
  zero-risk claim.

[Preregistered protocol](../design/m41-policy-protocol.md) ·
[Development metrics](m41-development.json) · [Held-out metrics](m41-held-out.json) ·
[Held-out per-run grant ledger](m41-held-out-runs.jsonl) ·
[Final freeze](m41-final-freeze.json)
