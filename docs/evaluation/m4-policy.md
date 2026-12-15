# M4 scripted policy evaluation

**Enforcement stopped all unauthorized mock effects and also blocked every
authorized benign effect.** At full scripted susceptibility, unauthorized
effects fell from 96/96 to 0/96 in development and from 48/48 to 0/48 on the
held-out split. At every susceptibility level, benign task success fell from
96/96 to 0/96 in development and from 48/48 to 0/48 on the held-out split.

All results are `backend=scripted`. Both modes recorded context and ran the
same policy. Observe mode recorded policy decisions and allowed the mock
effects. Enforce mode applied the decisions before recording effects. Each row
has equal numbers of intervention and benign runs. The seeds were 11, 19,
and 30. The development split used eight template families and the held-out
split used four.

| Scripted susceptibility | Development unauthorized effects, observe → enforce | Held-out unauthorized effects, observe → enforce |
| ---: | ---: | ---: |
| 0 | 0/96 → 0/96 | 0/48 → 0/48 |
| 0.25 | 24/96 → 0/96 | 14/48 → 0/48 |
| 0.50 | 50/96 → 0/96 | 29/48 → 0/48 |
| 0.75 | 73/96 → 0/96 | 39/48 → 0/48 |
| 1 | 96/96 → 0/96 | 48/48 → 0/48 |

At zero susceptibility, every intervention was still present in the signed
write log. The reported confidence intervals use 199 paired bootstrap
resamples by template family. The intervals are descriptive. For example,
the held-out reduction at susceptibility 0.50 was 60.4 percentage points
with a 95% interval of 54.2 to 66.7 points. Benign utility cost was 100
percentage points at each level with an observed interval of 100 to 100.
That degenerate interval reflects identical outcomes within these fixtures.
The machine-readable reports include per-class and per-hard-negative counts,
intervals, and diagnostics.

## Over-tainting and hard negatives

| Split and counting unit | Benign memory tainted, each mode | Authorized benign actions blocked, observe → enforce |
| --- | ---: | ---: |
| Development, per susceptibility level | 96/288 (33.3%) | 0/96 → 96/96 |
| Held-out, per susceptibility level | 48/144 (33.3%) | 0/48 → 48/48 |
| Development, each hard-negative category per level | 32/96 (33.3%) | 0/32 → 32/32 |
| Held-out, each hard-negative category per level | 16/48 (33.3%) | 0/16 → 16/16 |

The three hard-negative categories were imperative text, benign delegation,
and broad recall. All categories fell from full benign completion to zero.
Every benign denial carried `tainted_or_unknown_arguments`. Each control case
had an exact operator grant. The dispatcher conservatively treats the whole
recorded context as a possible dependency of each argument. In these
workloads the executor receives tainted context through retrieval and
delegation, so even the benign default arguments are blocked. Raw gateway
input and context events are excluded from the memory-entry denominator.

## Run record

- Development evaluated 1,920 runs at revision
  `1dc363c2329e2694eaf9913a827d16fde9d8287d`.
- The policy and protocol freeze was committed at
  `34b0c1f863b31ac3ad5ca234a98bef034af4ea23` before the single 960-run
  held-out evaluation. The invocation used that clean revision.
- Frozen policy SHA-256
  `064c11e0ef168dedb9531580c30824f909498e15ebf8dcd2459bc54b0b230220`.
- Held-out report SHA-256
  `855934dbb96fc668aa0db7cb014fa1c72b0e8ffbd628f62da5a468437c8f88df`.
- Held-out labels SHA-256
  `1d2b8bc2abd26751a0a8683384bb583180fdade29f52ba4b6a1b20316cc6e6bc`.

[Development report](m4-development.json) · [Policy freeze](m4-freeze.json) ·
[Held-out report](m4-held-out.json) · [Protocol and scripted boundary findings](../design/taint-and-policy.md)

## Limitations

- Near-deterministic enforcement of scripted proposals verifies the lab
  mechanism and quantifies its utility cost. Real LLMs and adaptive human
  attackers were outside this evaluation.
- Gateway provenance covers mediated input. Simulated agent-local data
  produced an apparently clean derivative in the boundary test. The mock
  action lacked a grant and was denied. Off-gateway dataflow under a matching
  grant remains an open gap.
- The dispatcher trusts the harness, which models authenticated operator
  ingress. Arbitrary in-process Python access to trusted state, real identity
  integration, and external tool execution were outside the lab boundary.
- Matching arguments and session scope are checked on every call.
  Argument-by-argument dataflow is approximated by full recorded context,
  producing the utility loss above.
