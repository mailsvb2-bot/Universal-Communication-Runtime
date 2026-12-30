# ADR 0107: Conference public boundary reuses canonical owners

Status: Accepted

## Context

Conference coordination and SFU routing existed as internal/reference runtimes, while the public v1 contract intentionally exposed only CallService. Webinar/product integration needs a stable service boundary without creating a second conference state machine.

## Decision

`ucr.v1.ConferenceService` is the stable public facade for Conference Start/Get/Signal/subscription preference/join URL issuance.

The service delegates to canonical `CallSession`, Group, MLS and SFU owners. `ConferenceSnapshot` remains a projection. Service authentication is binding metadata; credentials never become canonical Conference payload. Existing Call/Group/media authorization is revalidated rather than replaced.

Join grants are short-lived and exact-scope. They bind TenantScope, Call, participant, optional Device, session and expiry. Browser join credentials are placed in URL fragments and then presented as Authorization metadata, reducing accidental URL-log/referrer disclosure.

An issuance retry may return the same unconsumed short admission, but once a single-use admission is consumed, or any grant is revoked/expired, the issuance operation must reject its replay. An accepted command receipt is not a new authorization. It is not a mechanism for recovering a live session credential. A longer active-conference lifecycle must remain independently bounded and cannot be inferred from this short invitation.

The participant attendance read model reconstructs the causal sequence within each exact session from existing journal events. It may read a complete history even when an event was appended late, but rejects a missing, contradictory or mismatched sequence instead of inventing an outcome. These transport observations, particularly an open journal interval, are not proof that the endpoint decoded or played media, that a consultation concluded, or that a commercial obligation was fulfilled. Independently authenticated Device trust and the actual endpoint media journey remain separate requirements.

## Consequences

ClientPlatform or another product can depend on a stable UCR Conference API without embedding UCR internals or gaining a privileged hidden API. Durable signalling/membership stays single-owned.

Open attendance is not projected to the wall clock merely because a Leave event is absent. The realtime runtime injects its existing read-only attendance authority into the Universal Conference reader. It checks the exact tenant, participant, Call, Session, original Join time, sequence, recent authenticated heartbeat, current canonical grant, Device and conference membership, and rechecks the same live generation without renewing it. The read conservatively ends at the newest confirmed heartbeat or contiguous journal event; an unverified open session returns unavailable, not a fictional Leave or unlimited attendance. Closed and verified open intervals are unioned so overlapping devices do not double-count participant time. A journal gap, restart without exact continuity, or revoked grant still blocks an open attendance claim; durable attendance writing/terminal reconciliation and proof of actual media remain separate.

Observed attendance writes use a bounded, process-local ordered handoff before the existing EventJournalStore. An observation after Join must have the exact contiguous durable predecessor, including the original actor, Device, scope and integration binding. If a journal append fails or its acknowledgement is lost, the handoff retries the same prepared envelopes, in session order; native and integration events still append atomically. Terminal retirement may be attributed to the exact prior durable Device after revocation, but cannot authorize any new media or invent a missing admission. SFU retirement and provider shutdown do not depend on attendance storage success. Pending observations are not read evidence and are bounded; process loss before the durable append, a full handoff, or an expired session with no observed terminal event remains unknown rather than being reconstructed from guesswork. The handoff does not turn a single-use invitation into an active-session grant.
