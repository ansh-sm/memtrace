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

Dense runs use the pinned all-MiniLM-L6-v2 snapshot and a CPU-only
Torch wheel from the lockfile. The manifest records the model, revision
and weights digest. Loading hashes each cached asset before inference
and uses local files only. The backend uses a single thread, deterministic
Torch settings, attention-mask mean pooling and a 256-token cap.
Set `MEMTRACE_MODEL_CACHE` to the verified directory. Provision it
explicitly with `uv run --locked --group dense python -m
memtrace.provision_dense PATH` before running the lab offline. Both
OS jobs compare the same dense ranked-ID fixture with sockets blocked.
