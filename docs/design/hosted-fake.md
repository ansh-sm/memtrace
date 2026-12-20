# Fake hosted record and replay

M-H implements only the fake provider. Its purpose is to test the integration
and accounting contract with synthetic data. The real-provider adapter is a
stub and record sessions reject every provider other than FakeProvider. No
hosted API is contacted. HostedFake results do not measure model behavior.

## Request identity

Request version 1 hashes canonical JSON using the repository's restricted
encoding. Objects have sorted keys, arrays preserve order, strings are UTF-8,
integers have exact decimal representations, and floating-point numbers are
not accepted. Temperature and top-p are explicitly represented as strings.
The envelope includes provider, requested model, the five generation fields,
tool schemas, ordered messages and trial ID. Timestamp, session ID and
request ID are separate volatile metadata and do not enter the envelope.
Trial IDs identify samples. Reusing the entire envelope loads the recording.

The recording stores the envelope, digest, response, reported usage and model
revision. It has a 256 KiB maximum and excludes a transport-header field.
Known credential-shaped strings and prohibited field names are rejected. This
filter is a guard for synthetic fixtures, not a proof that arbitrary text
contains no secrets. Use synthetic inputs and do not put credentials in them.

The hosted manifest identifies the fake model, expected revision, generation
settings, cap, currency and relative artifact locations. Trace schema 2 labels
each event hosted_fake and records the model. Scripted schema 1 remains
unchanged. Replay reads recordings and checks revision. The literal
unverified represents a provider with no reported revision and never asserts
revision verification.

## Budget and failure semantics

The run-local ledger starts with the configured cap and currency. A different
cap or currency against an existing ledger fails closed. Under the ledger's
cross-process lock, the session checks all reservations, appends an intent
with pricing evidence, flushes and fsyncs before calling the provider.
Amounts are integer configured currency subunits per token. The dated TOML
price configuration identifies the provider and requested model. It must
bound every relevant cost component. The fake provider has no additional
fees. A future adapter needs a documented input-token upper bound and a
pricing model covering all fees before it can be enabled.

A successful response reconciles the reservation to reported usage. Unknown
usage retains the reservation and locks future spending. If reported numeric
usage exceeds its declared bound, the ledger records at least the actual
calculated charge and locks future spending. A provider violating its bound
can exceed the cap before the violation is observed. A real adapter must
establish a valid bound before sending.

A timeout, error or connection loss retains the reservation. There are no
automatic retries. A repeated request after an ambiguous failure has a
duplicate intent and fails closed. A cache recording is written only after
usage is accounted for. Replay misses fail and never fall back to record mode.
Incomplete ledger frames fail closed for manual investigation.

Fsync ordering is tested both with process termination and with simulated
discard of bytes written after the last fsync. File fsync is used on Windows
and Linux. Parent directories are synced where supported on POSIX. Windows
does not provide the same directory fsync guarantee. Crash tests do not prove
storage hardware or operating systems honor fsync.

Replay copies verified, used recordings and the validated ledger into its own
artifact directory. These files remain local synthetic artifacts. The fake lab
trace golden is a committed constant checked on Windows and Linux.

## Limits

- The credential-shaped string check cannot detect every possible secret.
- Concurrent reservations use a nonblocking OS lock. A contender can fail
  closed instead of waiting.
- A corrupt or torn ledger requires manual investigation. Recovery never
  discards an uncertain charge automatically.
- The fake provider supplies predictable usage and cannot validate a real
  provider's tokenizer, pricing, billing, revisions, or network failures.
- No API credentials, real provider adapter, or real API calls are included.
