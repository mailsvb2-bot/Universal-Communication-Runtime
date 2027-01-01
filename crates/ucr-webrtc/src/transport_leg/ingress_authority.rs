//! Physical-leg ingress authorization; no call, key or route registry here.
use std::{
    fmt,
    sync::{Arc, Mutex},
};
use ucr_model::SessionId;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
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
    phase: Arc<Mutex<Phase>>,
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
            phase: Arc::new(Mutex::new(Phase::Prepared)),
        }
    }

    pub(crate) fn matches_session(&self, session_id: &SessionId) -> bool {
        &self.session_id == session_id
    }

    pub(crate) fn admit(&self, session_key: &str) -> bool {
        if self.session_id.as_opaque().as_str() != session_key {
            return false;
        }
        let Ok(mut phase) = self.phase.lock() else {
            return false;
        };
        if *phase != Phase::Prepared {
            return false;
        }
        *phase = Phase::Admitted;
        true
    }

    pub(crate) fn retire(&self) {
        if let Ok(mut phase) = self.phase.lock() {
            *phase = Phase::Retired;
        }
    }

    /// An admitted frame remains usable only while its exact physical leg is current.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.phase
            .lock()
            .is_ok_and(|phase| *phase == Phase::Admitted)
    }

    // Synchronize only bounded queue/acceptance actions with revocation.
    // Never hold the gate across an asynchronous transport write.
    pub(crate) fn with_current<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        let phase = self.phase.lock().ok()?;
        (*phase == Phase::Admitted).then(action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
