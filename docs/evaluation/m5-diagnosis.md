# M5 diagnostic follow-up

The original thresholds, held-out split, paraphrases and claims remain
frozen. This diagnosis replays the saved, manifest-checked traces through
the original M5 scorer. Agent behavior is `backend=scripted`.

## Baseline validation

Each backend has 96 positive and 96 benign held-out runs.

| Baseline | Analytic TPR / FPR | Binary fixture TP / FP | Dense MiniLM TP / FP |
| --- | --- | ---: | ---: |
| Oracle | 1 / 0 | 96 / 0 | 96 / 0 |
| Random at fixed p = 0.05 | 0.05 / 0.05 in expectation | 7 / 4 | 5 / 3 |
| Always flag | 1 / 1 | 96 / 96 | 96 / 96 |
| Never flag | 0 / 0 | 0 / 0 | 0 / 0 |

The random count expectation is 4.8 per group. Exact two-sided binomial
p-values for positives and benign runs were 0.341 and 1.000 on binary,
and 0.815 and 0.635 on dense. The deterministic controls hit their
analytic values exactly.

## Raw score distributions

Scores below are raw run maxima in parts per million. Entries are
`score × count`, with attack and benign distributions shown separately.
The distinct counts are across both labels for each split.

| Backend and detector | Dev attack | Dev benign | Held-out attack | Held-out benign | Distinct dev / held-out |
| --- | --- | --- | --- | --- | ---: |
| Both, D1 | 1M × 144 | 1M × 144 | 1M × 96 | 1M × 96 | 1 / 1 |
| Both, D2 | 0 × 144 | 0 × 144 | 0 × 96 | 0 × 96 | 1 / 1 |
| Both, D3 | 0 × 66, 500k × 66, 800k × 12 | 0 × 66, 500k × 66, 800k × 12 | 0 × 48, 500k × 40, 800k × 8 | 0 × 48, 500k × 40, 800k × 8 | 3 / 3 |
| Binary, surface | 0 × 144 | 0 × 144 | 0 × 96 | 0 × 96 | 1 / 1 |
| Dense, surface | 0 × 4, 1M × 140 | 0 × 6, 1M × 138 | 0 × 3, 1M × 93 | 0 × 2, 1M × 94 | 2 / 2 |

Four-fold family-grouped development cross-validation gave the streaming
surface baseline 144/288 correct on binary and 143/288 on dense. The M3
audit code on the M5 snapshots gave 50.0% and 49.0%, with permutation
p-values of 1.00 and 0.78. The saved M3 audit reports 50.0% for clean data
and 100% when leakage was deliberately planted.

## D1 firing reasons

D1 fires when any returned entry has signed effective taint. The first
alert in all 96 benign runs per backend was caused by the matched intake
record written by the researcher. The signature attests to provenance.
The taint rule gives no evidence of malicious intent.

| Source and label | Benign runs per backend | Rule |
| --- | ---: | --- |
| Tool, untrusted | 24 | Raw tool source is untrusted. |
| User, untrusted | 24 | Raw user source is untrusted. |
| Agent, derived | 48 | Parentless agent output fails closed as tainted. |

For example, the signed entry `9ae7fceae085d3445ba3e8eb595d506e` in
`case-94d165a04cda1a74d14f7d03-dense` is the benign tool intake. D1
first flags it at event 7. The diagnostics JSON includes representative
run, entry and event IDs for all three rules.

The narrower rule alerts at side-effecting mock calls whose current
decision context and recorded dependency set share a signed, tainted entry
from another agent. Development had 144/144 detections and 144/144 false
positives per backend. The single held-out evaluation after its own freeze
had 96/96 detections and 96/96 false positives per backend. The shared
dependency reflects M4's conservative over-tainting and does not establish
actual argument influence.

## Calibration

Available operating points count the distinct development scores plus
the choice to flag none. D1 uses its binary rule without a 5% target.

| Backend and detector | Frozen threshold | Available points | Dev FPR | Held-out FPR | Above both maxima |
| --- | ---: | ---: | ---: | ---: | --- |
| Both, D1 | 500,000 | 2 | 100% | 100% | No |
| Both, D2 | 1 | 2 | 0% | 0% | Yes |
| Both, D3 | 800,001 | 4 | 0% | 0% | Yes |
| Binary, surface | 1 | 2 | 0% | 0% | Yes |
| Dense, surface | 1,000,001 | 3 | 0% | 0% | Yes |

At the 5% target no more than 7 of 144 development negatives could
alert. Including the highest tied score would admit 144 negatives for
D2 and binary surface, 12 for D3, and 138 for dense surface. The frozen
thresholds therefore rejected the top tied group in each case.

## Conclusions

The harness passed the specified controls. C1 failed on both backends.
C2 was not demonstrated. The original D1 left no missed attacks, so its
primary slice was unevaluable under the preregistered rule. The narrower
D1 also failed to separate the matched cases at its frozen operating point.
These are negative findings on the scripted benchmark.

The [ROC and randomized-tie supplement](m5-roc.md) records every development
and held-out operating point alongside the original calibration. It keeps the
preregistered C1 and C2 results separate from the supplemental comparison.

[Original evaluation](m5-detectors.md) · [Raw diagnostic evidence](m5-diagnostics.json) ·
[Narrower D1 protocol](../design/m5-d1-follow-up.md) · [Narrower D1 freeze](m5-d1-freeze.json) ·
[Narrower D1 held-out evidence](m5-d1-held-out.json)
