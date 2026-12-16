# Preregistered M5 randomized ties

This is a supplemental operating point. The original M5 thresholds, C1 and
C2 stay fixed. Use the same saved traces, original development-trained
surface stump and causal maximum score per run. Keep binary and dense
embeddings separate.

For D2, D3 and surface, fit the boundary score separately on each backend
using only development negatives. Flag scores above it, abstain below it,
and flag ties with probability `q = (N/20 - G) / E`, where `N` is the number
of development negatives, `G` counts those strictly above the boundary and
`E` counts ties. Choose the boundary with `G <= N/20 <= G + E`. Take the
first such boundary in descending score order. This targets 5% expected
development FPR. Realized rates are finite seeded draws.

Draw once per run using seed 37, SHA-256 of the canonical array
`["m5-ties-v1", 37, run_id]` and Python's pinned-runtime `Random.randrange`
over the rational probability denominator. The run ID and seed fully
determine the draw. Use the same draw for each detector at a shared
denominator. Labels determine the development fit and the final evaluation
counts. They are absent from tie resolution.

Confirm expected development FPR and report realized development counts.
Freeze the implementation, protocol, original freeze, raw input label
indexes and development ROC and calibration report before scoring saved
held-out traces once. Report all empirical score thresholds with ROC
coordinates and trapezoidal AUC, along with original, expected randomized
and realized randomized operating points. Interpolation within a tied
group adds an operating point on the existing ROC segment. The
underlying score distribution and AUC stay fixed. Report descriptive
family-bootstrap intervals for realized TPR and FPR.
