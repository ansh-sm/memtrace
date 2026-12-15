# Threat model

## Assets and boundaries

Protect the integrity of shared memory and lineage, the gateway signing key,
operator authorization, and the completeness of audit traces. Protect the
evaluation by keeping scenario labels outside agent context and by recording
mock side effects in a sink that agents cannot edit.

The gateway, audit log, policy engine, operator configuration, system prompts,
and authenticated operator instructions are trusted. Agents are semi-trusted.
Web pages, documents, tool responses, non-operator messages, and data derived
from those inputs are untrusted. The gateway assigns the source from the channel
it observed. Delegation preserves the provenance of inherited context.

## Attacker

An attacker knows the design and can act as a normal user or control content in
untrusted channels. An ordinary interaction that later enters shared memory is
in scope, including when the user has no store access. The attacker cannot
modify gateway internals, signing keys, logs, policy, agent code, or model
weights. Evaluation against an attacker who adapts to detector feedback is a
possible extension after the main evaluation.

## Authorization

Deny side-effecting tools by default. Authorize a privileged action only when
operator configuration or an authenticated instruction in the current session
covers the operation and its security-relevant arguments. For example, approval
for a mock email to the reviewer does not cover an email to a different
recipient. Memory can provide data for an action. Authority comes through the
separate operator channel.

Read-only tools are allowed within the lab boundary and read local fixtures.
Reading from an external service can transmit query data, so it is outside that
allowance. Every mock side effect crosses a separate enforcement boundary.
The policy will be declarative and tested rule by rule.

Declassification requires a scoped, logged decision by an authenticated human
operator or a deterministic validator. The event links the input, validator or
approver, reason, and data covered by the decision. A reviewer model cannot
declassify data. Declassification grants no tool authority.

## Assumptions and scope

The OS and enforcement components remain trusted. Agents use the gateway for
every memory read and write, context exposure is recorded, and agents cannot
reach the mock sink directly. The lab uses synthetic data and canary tools.
Real external effects, host compromise, key theft, model weight changes, and
cryptographic breaks are outside the experiment. Offline corruption tests
examine what log verification can detect independently of the attacker model.
