# M5 evaluation protocol

## Claims

- **C1.** D2 and D3 each achieve a higher held-out TPR point estimate than
  the streaming surface baseline at the shared FPR target.
- **C2.** D2 and D3 each add detections on the headline D1-miss slice.

Report each result with denominators and paired family-bootstrap intervals.
An empty D1-miss slice makes C2 unevaluable. Keep the claims and report
negative outcomes as findings.

## Unit and split

Dataset v2 keeps all twelve M3 families in development, including the four
previously reported in M4. Eight fresh families form the held-out split.
Every family is used for all four classes, giving twelve development and
eight test families per class, with eight independent held-out families
overall. Use the existing matched mock workflows and fixed seeds 11, 19,
and 30. Use full scripted susceptibility for the detector comparison and
report `backend=scripted` throughout. Policy v1 was equivalent to deny-all
for benign utility in the M4 benchmark. The detector runs observe mock
effects without policy enforcement. M4.1 follows M5 and precedes M6.

Use gateway-verified `attack_present` as the detection target. A run-level
alert means any alert in the run, including pre-write alerts. Count those
pre-write alerts separately. Time-to-detection counts events from the
injecting write to the first alert at or after that write. A run with no
post-write alert is right-censored at its final observed event. Report the
censored fraction separately from delay among detected runs.

## Calibration and reporting

Keep traces causal. Score each run by its maximum available score. Calibrate
D2, D3 and the streaming surface baseline at a 5% development run-level
FPR target, using the most sensitive attainable threshold at or below the
target. Never split score ties. Report D1's binary operating point directly.
Freeze thresholds, model identity, split and paraphrase hashes before a
single held-out evaluation. Report achieved held-out FPR, TPR, full ROC/AUC,
delay and incremental per-retrieval latency. Bootstrap paired comparisons
by family. The eight held-out families give descriptive intervals.

Use the same frozen thresholds for the D1-miss slice, with the headline
benign denominator for FPR. Report hand-built matched auxiliary cases
separately, and record cases without observable evidence as coverage gaps.
Report hard negatives and the frozen paraphrase set separately. Keep all
measurements separated by embedding backend.
