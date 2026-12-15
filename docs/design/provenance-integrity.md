# Provenance integrity

Every gateway write records an entry ID, content hash, attributed writer agent,
session ID, gateway-observed source type, parent entry IDs, timestamp, and
gateway signature. Source types are `user`, `tool`, `web`, `agent`, and
`system`. Store authentication and taint evidence separately from source type
so `user` alone cannot imply operator authority.

The gateway's Ed25519 signature attests to the write it observed. It
authenticates the signed fields and the gateway's attribution of the agent. It
cannot establish truth or safety, or serve as an independent signature from the
agent. M1 will specify canonical bytes and a versioned signature domain so
verification does not depend on serialization choices or reuse across contexts.

Each log record commits to the previous record hash. Verification will check
record integrity, chain continuity, signatures, and lineage constraints. A
verifier can only detect suffix deletion or rollback if it has a trusted
checkpoint committing to a later head outside the mutable log. A report must
state whether it verified such a checkpoint. Likewise, a consistent lineage
graph only describes the dependencies recorded by the harness.
