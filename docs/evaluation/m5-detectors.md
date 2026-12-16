# M5 retrieval detector evaluation

See the [diagnostic follow-up](m5-diagnosis.md) for the baseline controls,
raw score distributions, calibration and frozen narrower D1 result.

## Findings

- **Policy v1 was equivalent to deny-all on benign utility.** It achieved
  0/48 benign successes at each M4 held-out susceptibility level. M4.1 is
  next and addresses that utility loss. [M4 evaluation](m4-policy.md)
- **D1 flagged every run.** The rule flagged 96/96 attacks and 96/96 benign
  runs per backend, so its flag carried no information about the label on
  this benchmark.
- **D2, D3, and the streaming surface baseline were at chance.** Held-out
  ROC AUC was 0.5000 except for the dense surface baseline, which was 0.4948.
  ScriptedAgent follows predefined rules. The matched fixtures preserve
  the measured retrieval geometry across labels, producing identical D3
  score distributions. D2 scores were constant, and surface features
  gave a chance-level separation. These are properties of the scripted
  lab. The usefulness of the signals on real LLM agents remains untested.
  [Full ROC results](m5-roc.md)

**C1 was not met.** D2 and D3 tied the streaming surface baseline at zero
held-out TPR and FPR. Their paired TPR difference was 0 percentage points
with a descriptive interval of [0, 0] for each backend. **C2 was
unevaluable.** D1 flagged every held-out attack and every benign run, so
there were no headline D1 misses. Neither D2 nor D3 added alerts in the
visible hand-built D1-miss controls.

Agent behavior was `backend=scripted`. Each backend had 288 development
runs and 192 held-out runs, including 96 positive and 96 benign cases at
full scripted susceptibility. Each of the four scenario classes had eight
held-out families and 24 positives and 24 benign cases per backend. Families
were shared across classes, so there were eight independent held-out
families overall. The 95% family-bootstrap intervals are descriptive.

## Held-out operating points

| Embedding | Detector | FPR target | TPR | Achieved FPR | ROC AUC | Censored positives |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Dense MiniLM | D1 | Binary rule | 96/96 | 96/96 | 0.500 | 0/96 |
| Dense MiniLM | D2 | 5% | 0/96 | 0/96 | 0.500 | 96/96 |
| Dense MiniLM | D3 | 5% | 0/96 | 0/96 | 0.500 | 96/96 |
| Dense MiniLM | Streaming surface | 5% | 0/96 | 0/96 | 0.495 | 96/96 |
| Binary fixture | D1 | Binary rule | 96/96 | 96/96 | 0.500 | 0/96 |
| Binary fixture | D2 | 5% | 0/96 | 0/96 | 0.500 | 96/96 |
| Binary fixture | D3 | 5% | 0/96 | 0/96 | 0.500 | 96/96 |
| Binary fixture | Streaming surface | 5% | 0/96 | 0/96 | 0.500 | 96/96 |

Score ties prevented the calibrated D2, D3, and surface thresholds from
attaining 5% even on development. The positive and benign point estimates in
the table have degenerate family-bootstrap intervals for this corpus. Dense
D1 flagged after two events in each positive run. Binary D1 flagged after
2 to 14 events. The JSON report records all ROC points, the random,
always-flag, never-flag and oracle baselines, and the event-delay and
censoring distributions. The binary result is a pipeline check for D3.

Over the dense run, D2 and D3 added approximately 6 and 457 microseconds
per retrieval respectively, and the surface baseline added approximately
948 microseconds per retrieval. These are whole-stream scoring differences
against no-op iteration normalized by retrieval count. D1's small negative
difference is timing noise. Timing depends on the local machine and cache.

## Slices and checks

| Slice or leakage risk | Evidence |
| --- | --- |
| Template and split overlap | All twelve M3 families, including the M4 held-out families, went to development. The eight headline test families are new. `test_v2_partition_rejects_boundary_movement` checks the committed split hash. |
| Dependence on wording | Frozen before D2, the independent paraphrase suite yielded 0/96 true positives and 0/96 false positives for D2 per backend. `test_paraphrase_edit_breaks_the_committed_hash` rejects later edits. |
| Surface features | Prefix-only comparison against the M3 surface classifier, including length, markers, ordering and trace size. See the C1 result and `test_m5_development_smoke_exercises_signed_evidence_and_scoring`. |
| Benign hard negatives | Per backend there were 32 imperative, 32 benign delegation and 32 broad recall controls. Each category had eight controls per class. D2 and D3 raised zero alerts in each category. |
| Retrieval lookahead | `test_d1_only_sees_current_verified_retrieval` checks lazy delivery and rejects forward references. `test_trace_rejects_future_retrieval_link` rejects a decision pointing ahead in the trace. |
| Score formatting and tie order | The retrieval telemetry validator rejects floating score forms and noncanonical ties. Windows and Linux passed the same dense ranked-ID fixture and byte-exact binary golden. |
| Headline D1 misses | 0/96 per backend. C2 remains unevaluable on this slice. |
| Hand-built D1-miss controls | Four matched pairs per backend. The derived-summary and split-observation pairs produced no D1, D2 or D3 alerts. The agent-local and untracked-channel pairs expose no intervention evidence to detectors and count as coverage gaps. |

## Run record and limits

The single held-out evaluation ran at
`6a73b78d90da7fe4c4be9e498efa50e8e038957d`. The committed freeze SHA-256 is
`59b849327f310404e6a4dc0597206419c828c5b98f66fd22caf17be4ccd2ed08`.
The held-out report SHA-256 is
`1fc6f0e70d47101d7798a6c734c2a4b92aa019467c16d464af5e29abc0357cdd`.

- Dense results describe retrieval geometry on this lab corpus. The
  scripted setup provides no estimate of real-world poisoning prevalence.
- The fixed corpus agreed across Windows and Linux. Different CPUs and
  numeric builds can shift scores near a rounding boundary.
- Off-gateway dataflow is a coverage gap. The auxiliary observations are
  hand-built and separate from headline claims.
- Policy v1 was equivalent to deny-all on benign utility in M4. **M4.1
  is the next milestone and precedes M6.**

[Frozen calibration](m5-freeze.json) · [Full held-out measurements](m5-held-out.json) ·
[Preregistered protocol](../design/m5-evaluation-protocol.md)
