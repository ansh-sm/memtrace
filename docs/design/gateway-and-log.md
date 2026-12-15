# Memory gateway and provenance log

## Authority and channels

The gateway owns the signing key and passes only a write handle to an agent.
Trusted ingress binds the observed channel, authenticated writer identity
where available, and session when it calls `MemoryGateway.bind_ingress`. The
handle accepts content and parent IDs. Channel names inside content or supplied
as unexpected keyword arguments carry no authority. Python objects in a shared
process do not isolate hostile executable code. Agent code and the gateway
host remain within the existing trusted boundary.

Initialize a key with `GatewayKey.generate()`, retain its public hex and the
expected log ID through a trusted operator channel, and open a
`MemoryGateway` with an existing log directory and an embedding backend.
Writes return an `Entry` after the log sync. Search hits include that complete,
verified entry, indexed by its ID.

## Byte format v1

The log is UTF-8 with no BOM. Each record is one canonical JSON object followed
by a single LF byte. There is no header. A record including its LF can be at
most 8 MiB. The metadata contains `schema_version` (integer 1), `log_id`,
`entry_id`, `content_hash`, `writer_agent`, `session_id`, `source_type`,
`parent_entry_ids`, `timestamp`, and `prev_hash`. The serialized record
adds `content`, `entry_hash`, and `gateway_signature`.

Canonical objects sort string keys by Unicode code point and use compact
separators with no whitespace. Arrays retain their order. Strings use literal
UTF-8 except for JSON-required escapes. The encoder uses short escapes for
backspace, tab, newline, form feed, and carriage return, and lower-case
`\u00xx` for other controls. There is no Unicode normalization, slash
escaping, or surrogate acceptance. Integers have canonical decimal spelling
and magnitude at most 2^53 − 1. Booleans and null use their JSON spellings.
Floating-point numbers, duplicate keys, noncanonical encodings, and extra entry
fields are rejected. Timestamps use `YYYY-MM-DDTHH:MM:SS.ffffffZ`.

`content_hash` is SHA-256 of exact UTF-8 content, encoded as lowercase hex.
`entry_hash` is lowercase hex for SHA-256 over the ASCII domain
`memtrace:entry:v1`, a NUL byte, and the canonical metadata bytes. It excludes
the content field, entry hash, signature, and LF. It covers the content through
its digest. The gateway signs the raw 32-byte entry hash with Ed25519. The
signature is stored as 128 lowercase hex digits. The first entry has a null
previous hash. Entry IDs are unique and every parent must have appeared earlier
in the same log. These checks rule out cycles without a second graph traversal.

## Commit point, crash recovery, and operating systems

Only one writer can hold the OS file lock. The gateway also serializes writes
from threads that share it. **Acknowledged implies present and verifiable**
within the tested local storage model. Append the entire frame, flush, and
fsync the file before returning success. If a crash happens after fsync and
before acknowledgment, the valid entry may survive. A caller retry is a new
write and can create a duplicate logical event.

Startup verifies all complete records and compares the valid prefix with the
latest required checkpoint. Only then may it truncate an unterminated final
fragment. It records a synced recovery intent before truncation and a synced
completion after the truncation is synced. The audit events include the offset,
byte count, and digest of the discarded fragment. A crash during repair may
leave an intent without a completion. An invalid newline-terminated record
anywhere fails, and read-only verification never repairs anything.

The crash suite uses both real process kills and a wrapper that discards all
bytes after the last fsynced offset. Both run during partial append, after LF
before fsync, after fsync before acknowledgment, and after acknowledgment. Linux
also fsyncs parent directories for newly established log, key, checkpoint, and
recovery files. Python cannot fsync directories on Windows, so the Windows
guarantee covers file data ordering and process death. It does not establish
directory-entry durability for newly created files after power loss. Neither
test simulates abrupt loss of power, hardware failures, or a filesystem that
does not honor flushes. Use local disks, not synced or shared storage.

## Key custody and checkpoints

The Windows default is `%LOCALAPPDATA%\memtrace\gateway.key`, outside the
checkout and the synced project directory. The directory is created with an
ACL restricted to the current user. The gateway also sets the file owner and
protects its ACL from inheritance before writing any private bytes. Startup
checks the owner and ACL of both directory and file. On Linux, the
default is `${XDG_DATA_HOME:-~/.local/share}/memtrace/gateway.key` and
ownership and user-only permissions are checked. Key generation is exclusive
and loading never regenerates an absent or corrupt key. Both refuse key
locations inside a Git worktree. Test keys are ephemeral. Ignored key paths and
Gitleaks reduce accidental disclosure, but manual copying or force-adding a
raw key can bypass filename protections.

A checkpoint contains the log ID, schema version, sequence (number of entries),
and head hash at that sequence. Its signature covers the SHA-256 digest of
its canonical fields with the ASCII domain `memtrace:checkpoint:v1` followed
by NUL. Use `gateway.checkpoint(operator_directory)` to write a signed
checkpoint from the durable head. The assumed protected location is the
operator's separately administered archive, such as an offline removable
volume retained by the operator or storage with independent permissions and
retention. A sibling directory on the same writable filesystem is insufficient
by itself. The gateway checks path separation. The operator is responsible for
the trust separation, retaining the latest export, and supplying it for
recovery and verification. A compromised gateway host is out of scope.

Use a quiescent log for command-line verification:

```text
memtrace verify LOG_PATH --log-id LOG_ID --public-key PUBLIC_HEX --checkpoints OPERATOR_ARCHIVE
```

The command stops at the first invalid record and reports the line and byte
offset where available. When given an archive, it verifies signed checkpoints
and checks the greatest sequence. A shorter log or a mismatched head at that
sequence fails. Later entries have internal integrity but are not anchored.
Without an archive, a valid truncated prefix or a different internally valid
log under the same identity can pass. A stale archive can only prove the
prefix it contains. A signature attests to what the gateway recorded, not to
the truth of the content or completeness of the declared lineage.

## Retrieval and limits

The signed log is authoritative. The memory and SQLite indexes track the log
head, count, and embedding identity. On a mismatch the gateway rebuilds from
verified records before serving a query. A rebuild failure affects retrieval
only. The current implementation does an exact cosine scan in Python and
rebuilds lazily, which is suited to small fixtures. The index is assumed to be
gateway-owned and is disposable. Existing ranks in a deliberately modified
index are not authenticated by the provenance chain.

`FixedTfidf` is for deterministic tests. Its identity commits to its
version, vocabulary, document counts, and frequencies. It does not establish
semantic retrieval quality or any security property. M1 implements no
retrieval monitoring, taint tracking, policy, or agent lab.
