//! Physical-leg ingress authorization; no call, key or route registry here.
use std::{
    fmt,
    sync::{Arc, Mutex},
};
use ucr_model::SessionId;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TransportIngressPhase {
    #[default]
    Prepared,
    Admitted,
    Retired,
}

/// Read-only identity of the physical leg that admitted an encrypted frame.
/// Only the provider's transport owner may activate or retire it.
#[derive(Clone)]
pub struct TransportIngressAuthority {
    session_id: SessionId,
    phase: Arc<Mutex<TransportIngressPhase>>,
}

impl fmt::Debug for TransportIngressAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportIngressAuthority")
            .field("current", &self.is_current())
            .finish_non_exhaustive()
    }
}

impl PartialEq for TransportIngressAuthority {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.phase, &other.phase)
    }
}
impl Eq for TransportIngressAuthority {}

impl TransportIngressAuthority {
    pub(crate) fn prepared(session_id: &SessionId) -> Self {
        Self {
            session_id: session_id.clone(),
            phase: Arc::new(Mutex::new(TransportIngressPhase::Prepared)),
        }
    }

    pub(crate) fn matches_session(&self, session_id: &SessionId) -> bool {
        &self.session_id == session_id
    }

    pub(crate) fn matches_key(&self, session_key: &str) -> bool {
        self.session_id.as_opaque().as_str() == session_key
    }

    pub(crate) fn admit(&self, session_key: &str) -> bool {
        if self.session_id.as_opaque().as_str() != session_key {
            return false;
        }
        let Ok(mut phase) = self.phase.lock() else {
            return false;
        };
        if *phase != TransportIngressPhase::Prepared {
            return false;
        }
        *phase = TransportIngressPhase::Admitted;
        true
    }

    // Called only by the current logical registry's physical replacement
    // transaction. Hold both independent leg gates in stable pointer order;
    // there is no intermediate state with two admitted legs for one session.
    pub(crate) fn promote_from(&self, active: &Self, session_key: &str) -> bool {
        self.promote_exact(active, session_key, TransportIngressPhase::Admitted)
    }

    // Only the native HUB may use this after verifying the exact selected
    // physical peer is Closed and no successor endpoint is registered.
    pub(crate) fn promote_from_closed(&self, active: &Self, session_key: &str) -> bool {
        self.promote_exact(active, session_key, TransportIngressPhase::Retired)
    }

    fn promote_exact(
        &self,
        active: &Self,
        session_key: &str,
        required_prior: TransportIngressPhase,
    ) -> bool {
        if self == active
            || self.session_id != active.session_id
            || self.session_id.as_opaque().as_str() != session_key
        {
            return false;
        }
        let (mut prior, mut next) = if Arc::as_ptr(&active.phase) < Arc::as_ptr(&self.phase) {
            let Ok(prior) = active.phase.lock() else {
                return false;
            };
            let Ok(next) = self.phase.lock() else {
                return false;
            };
            (prior, next)
        } else {
            let Ok(next) = self.phase.lock() else {
                return false;
            };
            let Ok(prior) = active.phase.lock() else {
                return false;
            };
            (prior, next)
        };
        if *prior != required_prior || *next != TransportIngressPhase::Prepared {
            return false;
        }
        *prior = TransportIngressPhase::Retired;
        *next = TransportIngressPhase::Admitted;
        true
    }

    pub(crate) fn retire(&self) {
        if let Ok(mut phase) = self.phase.lock() {
            *phase = TransportIngressPhase::Retired;
        }
    }

    // A poisoned gate is terminal; a prepared leg may keep protocol readers
    // alive but is never admitted to media forwarding.
    pub(crate) fn phase(&self) -> TransportIngressPhase {
        self.phase
            .lock()
            .map_or(TransportIngressPhase::Retired, |phase| *phase)
    }

    /// An admitted frame remains usable only while its exact physical leg is current.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.phase
            .lock()
            .is_ok_and(|phase| *phase == TransportIngressPhase::Admitted)
    }

    // Synchronize only bounded queue/acceptance actions with revocation.
    // Never hold the gate across an asynchronous transport write.
    pub(crate) fn with_current<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        let phase = self.phase.lock().ok()?;
        (*phase == TransportIngressPhase::Admitted).then(action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promotion_is_exact_same_session_one_way_and_never_admits_two_legs() {
        let session =
            SessionId::from_opaque(ucr_model::OpaqueId::new("logical-promotion").unwrap());
        let other = SessionId::from_opaque(ucr_model::OpaqueId::new("other-promotion").unwrap());
        let old = TransportIngressAuthority::prepared(&session);
        let standby = TransportIngressAuthority::prepared(&session);
        let foreign = TransportIngressAuthority::prepared(&other);
        assert!(!standby.promote_from(&old, "logical-promotion"));
        assert!(old.admit("logical-promotion"));
        assert!(!foreign.promote_from(&old, "logical-promotion"));
        assert!(!standby.promote_from(&old, "other-promotion"));
        assert!(!old.promote_from(&old, "logical-promotion"));
        assert!(old.is_current());
        assert!(!standby.is_current());
        assert!(standby.promote_from(&old, "logical-promotion"));
        assert!(!old.is_current());
        assert_eq!(old.with_current(|| 17), None);
        assert!(standby.is_current());
        assert!(!old.promote_from(&standby, "logical-promotion"));
        assert!(!standby.promote_from(&old, "logical-promotion"));
    }

    #[test]
    fn physical_authority_is_unadmitted_by_default_and_retirement_is_terminal() {
        let session = SessionId::from_opaque(ucr_model::OpaqueId::new("logical-session").unwrap());
        let a = TransportIngressAuthority::prepared(&session);
        let b = TransportIngressAuthority::prepared(&session);
        assert_eq!(a.with_current(|| 1), None);
        assert!(!a.admit("wrong-session"));
        assert!(a.admit("logical-session"));
        assert_eq!(a.with_current(|| 1), Some(1));
        assert!(!b.is_current());
        a.retire();
        assert!(!a.is_current());
        assert!(!a.admit("logical-session"));
        assert!(b.admit("logical-session"));
        assert!(b.is_current());
        assert_ne!(a, b);
    }
}
