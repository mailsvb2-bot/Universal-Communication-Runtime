//! Canonical forwarding endpoint admission and revocation for the RTP hub.
//! No second transport may replace an admitted peer by implicit insertion.
use super::{ROUTES, RTP_MAX_SESSIONS, RtpEndpoint};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
};
use webrtc::peer_connection::RTCPeerConnection;

pub(super) static HUB: LazyLock<Mutex<HashMap<String, Arc<RtpEndpoint>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A fully configured physical RTP endpoint, not yet admitted to the logical
/// forwarding registry. Only the provider's existing offer completion owns
/// activation; this handle may be dropped without publishing a route.
pub(crate) struct PreparedRtpEndpoint {
    session_key: String,
    endpoint: Arc<RtpEndpoint>,
}

impl PreparedRtpEndpoint {
    pub(super) fn new(session_key: String, endpoint: Arc<RtpEndpoint>) -> Self {
        Self {
            session_key,
            endpoint,
        }
    }

    pub(crate) fn activate(
        &self,
        session_key: &str,
        peer: &RTCPeerConnection,
    ) -> Result<(), webrtc::Error> {
        if self.session_key != session_key || !std::ptr::eq(self.endpoint.peer.as_ptr(), peer) {
            return Err(webrtc::Error::ErrConnectionClosed);
        }
        admit_endpoint(session_key, &self.endpoint)
    }
}

pub(super) fn admit_endpoint(id: &str, endpoint: &Arc<RtpEndpoint>) -> Result<(), webrtc::Error> {
    let mut hub = HUB.lock().map_err(|_| webrtc::Error::ErrConnectionClosed)?;
    if hub
        .get(id)
        .is_some_and(|entry| entry.peer.strong_count() > 0)
    {
        return Err(webrtc::Error::ErrConnectionClosed);
    }
    // Any dead predecessor must lose both directions of routing before a
    // new physical endpoint can own the same logical session.
    if hub.remove(id).is_some() {
        invalidate_routes(id);
    }
    if hub.len() >= RTP_MAX_SESSIONS {
        hub.retain(|id, entry| {
            if entry.peer.strong_count() == 0 {
                invalidate_routes(id);
                false
            } else {
                true
            }
        });
    }
    if hub.len() >= RTP_MAX_SESSIONS {
        return Err(webrtc::Error::ErrConnectionClosed);
    }
    hub.insert(id.to_owned(), Arc::clone(endpoint));
    Ok(())
}

// A provider Close or abandoned negotiation is terminal even if draining
// SCTP or closing DTLS takes time. Revoke this exact peer's routes first.
pub(crate) fn retire_rtp_peer(id: &str, peer: &RTCPeerConnection) {
    if let Ok(mut hub) = HUB.lock()
        && hub
            .get(id)
            .is_some_and(|entry| std::ptr::eq(entry.peer.as_ptr(), peer))
    {
        hub.remove(id);
        invalidate_routes(id);
    }
}

// Called with HUB locked, in the same lock order as set_rtp_routes.
pub(super) fn invalidate_routes(id: &str) {
    if let Ok(mut routes) = ROUTES.lock() {
        routes.remove(id);
        for snapshot in routes.values_mut() {
            snapshot.audio.retain(|(target, _)| target != id);
            snapshot.video.retain(|(target, _)| target != id);
            snapshot.screen.retain(|(target, _)| target != id);
        }
    }
}

pub(super) fn endpoint_is_current(id: &str, endpoint: &Arc<RtpEndpoint>) -> bool {
    HUB.lock().is_ok_and(|hub| {
        hub.get(id)
            .is_some_and(|entry| Arc::ptr_eq(entry, endpoint))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtp_forward::{RtpRouteKind, key, resolve_routes, set_rtp_routes};
    use ucr_model::{OpaqueId, SessionId};
    use webrtc::{api::APIBuilder, peer_connection::configuration::RTCConfiguration};

    #[tokio::test]
    async fn duplicate_endpoint_cannot_replace_the_active_route_and_retired_callbacks_are_fenced() {
        let api = APIBuilder::new().build();
        let peer = || api.new_peer_connection(RTCConfiguration::default());
        let old = Arc::new(peer().await.unwrap());
        let new = Arc::new(peer().await.unwrap());
        let recipient = Arc::new(peer().await.unwrap());
        let source = SessionId::from_opaque(OpaqueId::new("rtp-owner-physical-source").unwrap());
        let target = SessionId::from_opaque(OpaqueId::new("rtp-owner-physical-target").unwrap());
        let a = Arc::new(RtpEndpoint::new(Arc::downgrade(&old)));
        let b = Arc::new(RtpEndpoint::new(Arc::downgrade(&new)));
        let dst = Arc::new(RtpEndpoint::new(Arc::downgrade(&recipient)));
        admit_endpoint(&key(&source), &a).unwrap();
        admit_endpoint(&key(&target), &dst).unwrap();
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
        assert_eq!(resolve_routes(&source, RtpRouteKind::Audio).len(), 1);
        assert!(admit_endpoint(&key(&source), &b).is_err());
        assert!(endpoint_is_current(&key(&source), &a));
        assert_eq!(resolve_routes(&source, RtpRouteKind::Audio).len(), 1);
        retire_rtp_peer(&key(&source), &old);
        assert!(resolve_routes(&source, RtpRouteKind::Audio).is_empty());
        admit_endpoint(&key(&source), &b).unwrap();
        retire_rtp_peer(&key(&source), &old);
        assert!(endpoint_is_current(&key(&source), &b));
        assert!(resolve_routes(&source, RtpRouteKind::Audio).is_empty());
        retire_rtp_peer(&key(&source), &new);
        retire_rtp_peer(&key(&target), &recipient);
        old.close().await.unwrap();
        new.close().await.unwrap();
        recipient.close().await.unwrap();
    }
}
