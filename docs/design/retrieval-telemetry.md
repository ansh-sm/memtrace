# Retrieval telemetry

Opt-in retrieval telemetry version 1 extends the existing trace envelope.
The retrieval event names the agent, query, ordered entry IDs, embedding
identity and an equally sized array of scores in integer millionths. Scores
use nearest-integer rounding with ties to even. Order by decreasing
quantized score and increasing entry ID, including ties at the cutoff.
Legacy traces retain their original framing.

A decision references the earlier retrieval sequence for the same agent and
step. A terminated turn can have a retrieval without a decision. Retrieval
events and backward links are included in the trace digest recorded by the
completed manifest. A separate committed binary-fixture golden checks these
bytes, including links and scores.
