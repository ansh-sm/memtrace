# M5 ROC and randomized-tie supplement

The original baseline validation passed through the exact M5 streaming path
on saved held-out traces. Each backend has 96 attack and 96 benign runs.

| Baseline | Analytic TPR / FPR | Binary TP / FP | Dense TP / FP |
| --- | --- | ---: | ---: |
| Oracle | 1 / 0 | 96 / 0 | 96 / 0 |
| Random, fixed p = 0.05 | 0.05 / 0.05 in expectation | 7 / 4 | 5 / 3 |
| Always flag | 1 / 1 | 96 / 96 | 96 / 96 |
| Never flag | 0 / 0 | 0 / 0 | 0 / 0 |

Random counts are consistent with binomial variation. The original
evaluation was valid. This supplement scores the saved traces.

## Complete empirical ROC curves

Points are `(false positives, true positives)`. Divide each coordinate by
144 on development and 96 on held-out for the corresponding rates. The
machine-readable reports include all thresholds.

| Backend and detector | Development ROC points | Dev AUC | Held-out ROC points | Held-out AUC |
| --- | --- | ---: | --- | ---: |
| Binary, D2 and surface | (0,0), (144,144) | 0.5000 | (0,0), (96,96) | 0.5000 |
| Binary and dense, D3 | (0,0), (12,12), (78,78), (144,144) | 0.5000 | (0,0), (8,8), (48,48), (96,96) | 0.5000 |
| Dense, D2 | (0,0), (144,144) | 0.5000 | (0,0), (96,96) | 0.5000 |
| Dense, surface | (0,0), (138,140), (144,144) | 0.5069 | (0,0), (94,93), (96,96) | 0.4948 |

## Frozen operating points

Counts are `TP / FP`. Seed 37 was fixed before calibration. Every fit
targets exactly 5% **expected** development FPR. Seeded realized rates
vary with the finite trial count. The full JSON reports include expected
rates and descriptive family-bootstrap intervals for realized rates.

| Backend and detector | Tie probability | Original dev / held-out | Seeded dev TP / FP | Seeded held-out TP / FP |
| --- | ---: | --- | ---: | ---: |
| Binary, D2 | 1/20 | 0/0 and 0/0 | 7 / 6 | 6 / 1 |
| Binary, D3 | 3/5 | 0/0 and 0/0 | 7 / 7 | 2 / 4 |
| Binary, surface | 1/20 | 0/0 and 0/0 | 7 / 6 | 6 / 1 |
| Dense, D2 | 1/20 | 0/0 and 0/0 | 8 / 11 | 4 / 7 |
| Dense, D3 | 3/5 | 0/0 and 0/0 | 5 / 9 | 6 / 6 |
| Dense, surface | 6/115 | 0/0 and 0/0 | 7 / 13 | 6 / 6 |

At the randomized boundary, the dense surface expected held-out TPR and
FPR are 5.05% and 5.11%. The other variants have a 5% expectation for
both classes because their class score distributions match. None of the
seeded D2 or D3 results exceeds its surface baseline on either backend.

The committed freeze SHA-256 is
`b356a2daca5997144d49b5cd0de6c270395e26f4b78a64a0a4a4651c35c91c7a`.
The single held-out report has SHA-256
`16f36cf0c46eb1c6a7dc5ad847483fba582f256c1987297137ff867b2e48ffc0`.

## Claims and limitations

C1 failed at the original frozen operating points. C2 remains unevaluable
on the preregistered headline slice because D1 missed no attacks. The
randomized rule adds operating points within tied score groups. The AUC
and the original claims remain fixed. The held-out intervals are
descriptive across eight template families. Agent behavior is
`backend=scripted`.

[Original diagnosis and D1 firing reasons](m5-diagnosis.md) ·
[Preregistered tie protocol](../design/m5-randomized-ties.md) ·
[Development ROC data](m5-roc-development.json) · [Frozen parameters](m5-roc-freeze.json) ·
[Held-out ROC data](m5-roc-held-out.json)
