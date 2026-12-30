//! Bounded, process-local write handoff for actual observed attendance.
//! The existing durable `EventJournalStore` remains the sole evidence owner.
//! No journal or media authorization is inferred from a pending observation.
use std::{
    collections::BTreeMap,
    hash::{Hash, Hasher},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use ucr_model::{CallId, EventEnvelope, NamespaceId, SessionId, TenantId, TenantScope};
use ucr_protocol::{CanonicalError, CanonicalErrorCode};
use ucr_realtime::{AttendanceTransition, AttendanceTransitionKind, MAX_REALTIME_SESSIONS};

const MAX_PENDING_PER_SESSION: usize = 16;
const MAX_PENDING_OBSERVATIONS: usize = MAX_REALTIME_SESSIONS * 2;
const STRIPES: usize = 64;
const RETRY_BATCH: usize = 32;

type AttendanceKey = (TenantId, Option<NamespaceId>, SessionId);

#[derive(Clone, Debug)]
pub(crate) struct PendingAttendance {
    pub(crate) transition: AttendanceTransition,
    pub(crate) events: Option<Vec<EventEnvelope>>,
}

#[derive(Clone, Debug)]
pub(crate) struct AttendanceTarget {
    pub(crate) scope: TenantScope,
    pub(crate) call_id: CallId,
    pub(crate) session_id: SessionId,
}

impl AttendanceTarget {
    pub(crate) fn for_transition(transition: &AttendanceTransition) -> Self {
        Self {
            scope: transition.claims.scope.clone(),
            call_id: transition.claims.call_id.clone(),
            session_id: transition.claims.session_id.clone(),
        }
    }

    fn key(&self) -> AttendanceKey {
        (
            self.scope.tenant_id.clone(),
            self.scope.namespace_id.clone(),
            self.session_id.clone(),
        )
    }
}

#[derive(Debug)]
pub(crate) struct AttendanceHandoff {
    pending: Mutex<BTreeMap<AttendanceKey, Vec<PendingAttendance>>>,
    // Mutated only while holding pending. Reserve half the global budget for terminal observations.
    pending_count: AtomicUsize,
    // No DB work holds the pending map lock. Same-session drains serialize
    // under one bounded stripe; unrelated sessions need not wait for storage.
    gates: Box<[Mutex<()>]>,
    retry_cursor: Mutex<Option<AttendanceKey>>,
}

impl AttendanceHandoff {
    pub(crate) fn new() -> Self {
        Self {
            pending: Mutex::new(BTreeMap::new()),
            pending_count: AtomicUsize::new(0),
            gates: (0..STRIPES).map(|_| Mutex::new(())).collect(),
            retry_cursor: Mutex::new(None),
        }
    }

    pub(crate) fn submit(&self, transition: &AttendanceTransition) -> Result<(), CanonicalError> {
        let key = AttendanceTarget::for_transition(transition).key();
        let mut pending = self.pending.lock().map_err(|_| unavailable())?;
        let total_limit = if transition.kind == AttendanceTransitionKind::Left {
            MAX_PENDING_OBSERVATIONS
        } else {
            MAX_REALTIME_SESSIONS
        };
        let count = self.pending_count.load(Ordering::Relaxed);
        if !pending.contains_key(&key)
            && (pending.len() >= MAX_REALTIME_SESSIONS || count >= total_limit)
        {
            return Err(CanonicalError::new(CanonicalErrorCode::ResourceExhausted));
        }
        let records = pending.entry(key).or_default();
        if records.first().is_some_and(|record| {
            let old = &record.transition.claims;
            old.call_id != transition.claims.call_id
                || old.participant != transition.claims.participant
                || old.device_id != transition.claims.device_id
        }) {
            return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
        }
        match records.binary_search_by_key(&transition.session_sequence, |value| {
            value.transition.session_sequence
        }) {
            Ok(index) if records[index].transition == *transition => return Ok(()),
            Ok(_) => return Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
            Err(index) => {
                // Keep one slot for the actual terminal retirement even
                // under a burst of failed nonterminal journal writes.
                let limit = if transition.kind == AttendanceTransitionKind::Left {
                    MAX_PENDING_PER_SESSION
                } else {
                    MAX_PENDING_PER_SESSION - 1
                };
                if records.len() >= limit || count >= total_limit {
                    return Err(CanonicalError::new(CanonicalErrorCode::ResourceExhausted));
                }
                records.insert(
                    index,
                    PendingAttendance {
                        transition: transition.clone(),
                        events: None,
                    },
                );
                self.pending_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    pub(crate) fn targets(&self) -> Result<Vec<AttendanceTarget>, CanonicalError> {
        use std::ops::Bound::{Excluded, Unbounded};
        let pending = self.pending.lock().map_err(|_| unavailable())?;
        let mut cursor = self.retry_cursor.lock().map_err(|_| unavailable())?;
        let entries = if let Some(after) = cursor.as_ref() {
            pending
                .range::<AttendanceKey, _>((Excluded(after), Unbounded))
                .chain(pending.range::<AttendanceKey, _>(..=after))
                .take(RETRY_BATCH)
                .collect::<Vec<_>>()
        } else {
            pending.iter().take(RETRY_BATCH).collect::<Vec<_>>()
        };
        *cursor = entries.last().map(|(key, _)| (*key).clone());
        Ok(entries
            .into_iter()
            .filter_map(|(_, records)| records.first())
            .map(|record| AttendanceTarget::for_transition(&record.transition))
            .collect())
    }

    #[cfg(test)]
    pub(crate) fn has_pending(&self, target: &AttendanceTarget) -> Result<bool, CanonicalError> {
        Ok(self
            .pending
            .lock()
            .map_err(|_| unavailable())?
            .contains_key(&target.key()))
    }

    /// Persists exact observations in causal order; a blocked predecessor
    /// leaves later transitions pending. Prepared envelopes are frozen BEFORE
    /// the first append so a lost acknowledgement cannot reinterpret a fact.
    /// Crash before a durable append leaves evidence unknown, never fabricated.
    pub(crate) fn drain(
        &self,
        target: &AttendanceTarget,
        prepare: impl Fn(&AttendanceTransition) -> Result<Vec<EventEnvelope>, CanonicalError>,
        persist: impl Fn(&[EventEnvelope]) -> Result<(), CanonicalError>,
    ) -> Result<(), CanonicalError> {
        let key = target.key();
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut hash);
        #[allow(clippy::cast_possible_truncation)]
        let stripe = hash.finish() as usize % STRIPES;
        let _guard = self.gates[stripe].lock().map_err(|_| unavailable())?;
        for _ in 0..MAX_PENDING_PER_SESSION {
            let Some(mut item) = self
                .pending
                .lock()
                .map_err(|_| unavailable())?
                .get(&key)
                .and_then(|records| records.first())
                .cloned()
            else {
                return Ok(());
            };
            if item.transition.claims.call_id != target.call_id {
                return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
            }
            if item.events.is_none() {
                let events = prepare(&item.transition)?;
                let mut pending = self.pending.lock().map_err(|_| unavailable())?;
                let record = pending
                    .get_mut(&key)
                    .and_then(|records| {
                        records
                            .iter_mut()
                            .find(|record| record.transition == item.transition)
                    })
                    .ok_or_else(unavailable)?;
                record.events = Some(events.clone());
                item.events = Some(events);
            }
            persist(item.events.as_deref().ok_or_else(unavailable)?)?;
            let mut pending = self.pending.lock().map_err(|_| unavailable())?;
            let records = pending.get_mut(&key).ok_or_else(unavailable)?;
            let index = records
                .iter()
                .position(|record| record.transition == item.transition)
                .ok_or_else(unavailable)?;
            records.remove(index);
            self.pending_count.fetch_sub(1, Ordering::Relaxed);
            if records.is_empty() {
                pending.remove(&key);
                return Ok(());
            }
        }
        Err(unavailable())
    }
}

fn unavailable() -> CanonicalError {
    CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ucr_model::{DeviceId, OpaqueId, PrincipalId, PrincipalKind, PrincipalRef};
    use ucr_realtime::{JoinGrantUsePolicy, RealtimeSessionClaims};

    fn transition(session: usize, sequence: u64) -> AttendanceTransition {
        let id = |value: &str| OpaqueId::new(value).expect("fixture identifier");
        AttendanceTransition {
            kind: if sequence == 1 {
                AttendanceTransitionKind::Joined
            } else {
                AttendanceTransitionKind::Reconnected
            },
            claims: RealtimeSessionClaims {
                scope: TenantScope {
                    tenant_id: TenantId::from_opaque(id("tenant")),
                    namespace_id: Some(NamespaceId::from_opaque(id("namespace"))),
                },
                call_id: CallId::from_opaque(id("call")),
                session_id: SessionId::from_opaque(id(&format!("session-{session:05}"))),
                participant: PrincipalRef {
                    principal_id: PrincipalId::from_opaque(id("participant")),
                    kind: PrincipalKind::Person,
                },
                device_id: Some(DeviceId::from_opaque(id("device"))),
                issued_at_unix_ms: 1000,
                not_before_unix_ms: 1000,
                expires_at_unix_ms: 60000,
                use_policy: JoinGrantUsePolicy::Reusable,
            },
            session_sequence: sequence,
            occurred_at_unix_ms: 1001,
        }
    }

    #[test]
    fn exact_tenant_scope_and_session_form_the_handoff_key() {
        let mut first = transition(1, 1);
        let mut second = first.clone();
        first.claims.scope.tenant_id = TenantId::from_opaque(OpaqueId::new("one").unwrap());
        first.claims.scope.namespace_id =
            Some(NamespaceId::from_opaque(OpaqueId::new("two").unwrap()));
        second.claims.scope.tenant_id = TenantId::from_opaque(OpaqueId::new("one-two").unwrap());
        second.claims.scope.namespace_id = None;
        let handoff = AttendanceHandoff::new();
        handoff.submit(&first).unwrap();
        handoff.submit(&second).unwrap();
        assert_eq!(handoff.targets().unwrap().len(), 2);
    }

    #[test]
    fn retry_budget_reserves_terminal_space_and_visits_later_sessions() {
        let handoff = AttendanceHandoff::new();
        let limit = MAX_PENDING_PER_SESSION - 1;
        for seq in 1..=limit {
            handoff.submit(&transition(0, seq as u64)).unwrap();
        }
        let mut terminal = transition(0, (limit + 1) as u64);
        assert!(handoff.submit(&terminal).is_err());
        terminal.kind = AttendanceTransitionKind::Left;
        handoff.submit(&terminal).unwrap();
        assert!(handoff.submit(&transition(0, (limit + 2) as u64)).is_err());

        for session in 1..=(MAX_REALTIME_SESSIONS - MAX_PENDING_PER_SESSION) {
            handoff.submit(&transition(session, 1)).unwrap();
        }
        assert_eq!(
            handoff.pending_count.load(Ordering::Relaxed),
            MAX_REALTIME_SESSIONS
        );
        assert!(handoff.submit(&transition(1, 2)).is_err());
        assert!(
            handoff
                .submit(&transition(MAX_REALTIME_SESSIONS, 1))
                .is_err()
        );
        // A replay at capacity coalesces, but a distinct terminal observation
        // still has a reserved slot.
        handoff.submit(&transition(1, 1)).unwrap();
        let mut terminal = transition(1, 2);
        terminal.kind = AttendanceTransitionKind::Left;
        handoff.submit(&terminal).unwrap();

        let first = handoff.targets().unwrap();
        let second = handoff.targets().unwrap();
        assert_eq!(first.len(), RETRY_BATCH);
        assert_eq!(second.len(), RETRY_BATCH);
        assert!(
            first
                .iter()
                .all(|a| second.iter().all(|b| a.key() != b.key()))
        );
    }
}
