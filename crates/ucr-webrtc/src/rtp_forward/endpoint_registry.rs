//! Canonical forwarding endpoint admission and revocation for the RTP hub.
//! No second transport may replace an admitted peer by implicit insertion.
use super::{
    ROUTES, RTP_MAX_SESSIONS, RouteSnapshot, RtpEndpoint, RtpRouteKind, now_ms, request_keyframe,
    route_allowed,
};
use crate::transport_leg::{TransportIngressAuthority, TransportIngressPhase};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex, Weak, atomic::Ordering},
};
use webrtc::{
    dtls_transport::dtls_transport_state::RTCDtlsTransportState,
    peer_connection::{RTCPeerConnection, peer_connection_state::RTCPeerConnectionState},
};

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
        authority: &TransportIngressAuthority,
    ) -> Result<(), webrtc::Error> {
        if self.session_key != session_key
            || !std::ptr::eq(self.endpoint.peer.as_ptr(), peer)
            || self.endpoint.ingress_authority.get() != Some(authority)
        {
            return Err(webrtc::Error::ErrConnectionClosed);
        }
        admit_endpoint(session_key, &self.endpoint)
    }

    /// Promote a preflighted physical peer only against the exact currently
    /// selected RTP endpoint. This does not independently authorize a Call.
    pub(crate) fn promote_from(
        &self,
        id: &str,
        standby_peer: &RTCPeerConnection,
        standby_authority: &TransportIngressAuthority,
        active_peer: &RTCPeerConnection,
        active_authority: &TransportIngressAuthority,
    ) -> Result<(), webrtc::Error> {
        if self.session_key != id
            || !std::ptr::eq(self.endpoint.peer.as_ptr(), standby_peer)
            || self.endpoint.ingress_authority.get() != Some(standby_authority)
            || standby_peer.connection_state() != RTCPeerConnectionState::Connected
            || standby_peer.dtls_transport().state() != RTCDtlsTransportState::Connected
        {
            return Err(webrtc::Error::ErrConnectionClosed);
        }
        replace_admitted_endpoint(
            id,
            active_peer,
            active_authority,
            &self.endpoint,
            standby_authority,
        )
    }
}

pub(super) fn admit_endpoint(id: &str, endpoint: &Arc<RtpEndpoint>) -> Result<(), webrtc::Error> {
    let mut hub = HUB.lock().map_err(|_| webrtc::Error::ErrConnectionClosed)?;
    if !endpoint
        .ingress_authority
        .get()
        .map_or(cfg!(test), |authority| {
            authority.phase() == TransportIngressPhase::Prepared
        })
    {
        return Err(webrtc::Error::ErrConnectionClosed);
    }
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
    // The provider and native callbacks share the exact same physical gate.
    // Commit it while holding HUB, before publishing the endpoint; no
    // prepared or retired transport is visible as a route.
    if let Some(authority) = endpoint.ingress_authority.get()
        && !authority.admit(id)
    {
        return Err(webrtc::Error::ErrConnectionClosed);
    }
    hub.insert(id.to_owned(), Arc::clone(endpoint));
    Ok(())
}

// The exact physical owner and both publication gates change under the
// existing native routing registry lock. Old route snapshots are revoked;
// the canonical runtime must publish fresh routes for the new endpoint.
fn replace_admitted_endpoint(
    id: &str,
    active_peer: &RTCPeerConnection,
    active_authority: &TransportIngressAuthority,
    replacement: &Arc<RtpEndpoint>,
    standby_authority: &TransportIngressAuthority,
) -> Result<(), webrtc::Error> {
    let mut hub = HUB.lock().map_err(|_| webrtc::Error::ErrConnectionClosed)?;
    if replacement.ingress_authority.get() != Some(standby_authority) {
        return Err(webrtc::Error::ErrConnectionClosed);
    }
    let admitted = match hub.get(id) {
        Some(active)
            if std::ptr::eq(active.peer.as_ptr(), active_peer)
                && active.ingress_authority.get() == Some(active_authority)
                && !Arc::ptr_eq(active, replacement) =>
        {
            standby_authority.promote_from(active_authority, id)
        }
        // A physical Close callback removes the previous HUB endpoint before
        // the logical worker chooses a successor. Only that worker-selected
        // exact, already retired peer can be replaced; an occupied HUB entry
        // is never overwritten via the absent-endpoint path.
        None if active_peer.connection_state() == RTCPeerConnectionState::Closed
            && hub.len() < RTP_MAX_SESSIONS =>
        {
            standby_authority.promote_from_closed(active_authority, id)
        }
        _ => false,
    };
    if !admitted {
        return Err(webrtc::Error::ErrConnectionClosed);
    }
    invalidate_routes(id);
    replacement
        .promoted_standby_at_ms
        .store(now_ms().max(1), Ordering::Relaxed);
    hub.insert(id.to_owned(), Arc::clone(replacement));
    Ok(())
}

/// The physical decoder or encoder has changed, but neither a preflight nor
/// a route-refresh notification is proof of authorization. Only the exact
/// first newly published visual route containing a promoted endpoint is
/// eligible for this early reference hint. Ordinary unchanged refreshes and
/// all non-standby paths retain their existing keyframe behavior.
#[derive(Debug)]
pub(super) struct PromotedVisualRoute {
    kind: RtpRouteKind,
    target_id: String,
    target: Weak<RtpEndpoint>,
}

pub(super) fn promoted_visual_routes(
    old: Option<&RouteSnapshot>,
    next: &RouteSnapshot,
) -> Vec<PromotedVisualRoute> {
    if next.charge.is_none() {
        return Vec::new();
    }
    let Some(publisher) = next.publisher.upgrade() else {
        return Vec::new();
    };
    let promoted_publisher = publisher.promoted_standby_at_ms.load(Ordering::Relaxed) != 0;
    let previous = old.filter(|old| old.publisher.ptr_eq(&next.publisher) && old.charge.is_some());
    let mut references = Vec::new();
    for (kind, targets) in [
        (RtpRouteKind::Video, &next.video),
        (RtpRouteKind::Screen, &next.screen),
    ] {
        if next.denied[kind.index()] {
            continue;
        }
        let old_targets = previous.filter(|old| !old.denied[kind.index()]).map(|old| {
            if kind == RtpRouteKind::Video {
                &old.video
            } else {
                &old.screen
            }
        });
        for (target_id, target) in targets {
            let Some(recipient) = target.upgrade() else {
                continue;
            };
            if !promoted_publisher && recipient.promoted_standby_at_ms.load(Ordering::Relaxed) == 0
            {
                continue;
            }
            if old_targets.is_some_and(|targets| {
                targets
                    .iter()
                    .any(|(id, endpoint)| id == target_id && endpoint.ptr_eq(target))
            }) {
                continue;
            }
            references.push(PromotedVisualRoute {
                kind,
                target_id: target_id.clone(),
                target: target.clone(),
            });
        }
    }
    references
}

/// No locks are held across I/O. Recheck exact live authorization immediately
/// before invoking the existing publisher PLI owner and its shared 250ms
/// throttle. If a hint cannot be sent, ordinary egress/RTCP repair remains.
pub(super) fn request_promoted_visual_references(
    source: String,
    publisher: Weak<RtpEndpoint>,
    references: Vec<PromotedVisualRoute>,
) {
    if references.is_empty() {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(async move {
        for reference in references {
            let (Some(owner), Some(recipient)) = (publisher.upgrade(), reference.target.upgrade())
            else {
                continue;
            };
            if route_allowed(
                &source,
                &owner,
                &reference.target_id,
                &recipient,
                reference.kind,
            ) {
                request_keyframe(&owner, reference.kind).await;
            }
        }
    });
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
        if let Some(snapshot) = routes.remove(id) {
            snapshot.announce_membership_change();
        }
        for snapshot in routes.values_mut() {
            snapshot.invalidate_target(id);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallbackAdmission {
    Drain,
    Current,
    Retired,
}

// The RTP/RTCP loop must not terminate because an already prepared peer
// receives protocol traffic before admission. Only a genuinely retired or
// replaced leg exits. A prepared packet is discarded, never metered/routed.
pub(super) fn callback_admission(id: &str, endpoint: &Arc<RtpEndpoint>) -> CallbackAdmission {
    match endpoint
        .ingress_authority
        .get()
        .map(TransportIngressAuthority::phase)
    {
        Some(TransportIngressPhase::Prepared) => CallbackAdmission::Drain,
        Some(TransportIngressPhase::Admitted) if endpoint_is_current(id, endpoint) => {
            CallbackAdmission::Current
        }
        _ => CallbackAdmission::Retired,
    }
}

// Bare endpoints exist only in isolated unit fixtures that directly populate
// HUB; every actual endpoint is required to carry its physical gate.
pub(super) fn endpoint_admitted(endpoint: &RtpEndpoint) -> bool {
    endpoint
        .ingress_authority
        .get()
        .map_or(cfg!(test), TransportIngressAuthority::is_current)
}

pub(super) fn endpoint_is_current(id: &str, endpoint: &Arc<RtpEndpoint>) -> bool {
    HUB.lock().is_ok_and(|hub| {
        endpoint_admitted(endpoint)
            && hub
                .get(id)
                .is_some_and(|entry| Arc::ptr_eq(entry, endpoint))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtp_forward::{RtpRouteKind, key, resolve_routes, set_rtp_routes};
    use ucr_model::{OpaqueId, SessionId};
    use webrtc::{api::APIBuilder, peer_connection::configuration::RTCConfiguration};

    #[test]
    fn first_reference_is_requested_only_for_new_authorized_promoted_visual_route() {
        let source = Arc::new(RtpEndpoint::new(Weak::new()));
        let target = Arc::new(RtpEndpoint::new(Weak::new()));
        let replacement = Arc::new(RtpEndpoint::new(Weak::new()));
        let publish = |publisher: &Arc<RtpEndpoint>,
                       recipient: &Arc<RtpEndpoint>,
                       video: bool,
                       screen: bool,
                       charge: bool| {
            RouteSnapshot {
                at: std::time::Instant::now(),
                publisher: Arc::downgrade(publisher),
                charge: if charge {
                    Some(Arc::new(|_| true))
                } else {
                    None
                },
                denied: [false, !video, !screen],
                audio: vec![("target".into(), Arc::downgrade(recipient))],
                video: if video {
                    vec![("target".into(), Arc::downgrade(recipient))]
                } else {
                    Vec::new()
                },
                screen: if screen {
                    vec![("target".into(), Arc::downgrade(recipient))]
                } else {
                    Vec::new()
                },
            }
        };
        let original = publish(&source, &target, true, false, true);
        assert!(
            promoted_visual_routes(None, &original).is_empty(),
            "ordinary initial route unchanged"
        );
        replacement
            .promoted_standby_at_ms
            .store(1, Ordering::Relaxed);
        let next = publish(&source, &replacement, true, false, true);
        let hints = promoted_visual_routes(Some(&original), &next);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].kind, RtpRouteKind::Video);
        assert!(hints[0].target.ptr_eq(&Arc::downgrade(&replacement)));
        assert!(
            promoted_visual_routes(Some(&next), &next).is_empty(),
            "refresh must not request again"
        );
        let denied = publish(&source, &replacement, false, false, true);
        assert!(promoted_visual_routes(Some(&next), &denied).is_empty());
        let no_quota = publish(&source, &replacement, true, true, false);
        assert!(promoted_visual_routes(None, &no_quota).is_empty());
        let outbound = publish(&replacement, &target, true, true, true);
        let hints = promoted_visual_routes(Some(&original), &outbound);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].kind, RtpRouteKind::Video);
        assert_eq!(hints[1].kind, RtpRouteKind::Screen);
        assert!(promoted_visual_routes(Some(&outbound), &outbound).is_empty());
    }

    #[tokio::test]
    async fn replacement_revokes_old_publisher_and_recipient_snapshots_atomically() {
        let api = APIBuilder::new().build();
        let old = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let standby = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let other = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let session = SessionId::from_opaque(OpaqueId::new("rtp-promotion-source").unwrap());
        let recipient = SessionId::from_opaque(OpaqueId::new("rtp-promotion-recipient").unwrap());
        let id = key(&session);
        let other_id = key(&recipient);
        let active_auth = TransportIngressAuthority::prepared(&session);
        let standby_auth = TransportIngressAuthority::prepared(&session);
        let old_endpoint = Arc::new(RtpEndpoint::new(Arc::downgrade(&old)));
        old_endpoint
            .ingress_authority
            .set(active_auth.clone())
            .unwrap();
        let standby_endpoint = Arc::new(RtpEndpoint::new(Arc::downgrade(&standby)));
        standby_endpoint
            .ingress_authority
            .set(standby_auth.clone())
            .unwrap();
        let other_endpoint = Arc::new(RtpEndpoint::new(Arc::downgrade(&other)));
        admit_endpoint(&id, &old_endpoint).unwrap();
        admit_endpoint(&other_id, &other_endpoint).unwrap();
        let publish = |from: &SessionId, to: &SessionId| {
            set_rtp_routes(
                from,
                Some(vec![to.clone()]),
                None,
                None,
                Some(Arc::new(|_| true)),
            )
        };
        publish(&session, &recipient);
        publish(&recipient, &session);
        assert_eq!(resolve_routes(&session, RtpRouteKind::Audio).len(), 1);
        assert_eq!(resolve_routes(&recipient, RtpRouteKind::Audio).len(), 1);
        let prepared = PreparedRtpEndpoint::new(id.clone(), Arc::clone(&standby_endpoint));
        // Real peer handles but no negotiated DTLS: never mistake preparation
        // for a warm connected leg, and preserve the original source routes.
        assert!(
            prepared
                .promote_from(&id, &standby, &standby_auth, &old, &active_auth)
                .is_err()
        );
        assert!(active_auth.is_current());
        assert_eq!(resolve_routes(&recipient, RtpRouteKind::Audio).len(), 1);
        // Exercise the registry transaction alone, after a caller's physical
        // readiness proof. Actual connected-peer acceptance is a separate test.
        assert!(
            replace_admitted_endpoint(&id, &other, &active_auth, &standby_endpoint, &standby_auth)
                .is_err()
        );
        replace_admitted_endpoint(&id, &old, &active_auth, &standby_endpoint, &standby_auth)
            .unwrap();
        assert!(!active_auth.is_current());
        assert!(standby_auth.is_current());
        assert!(!endpoint_is_current(&id, &old_endpoint));
        assert!(endpoint_is_current(&id, &standby_endpoint));
        assert!(resolve_routes(&session, RtpRouteKind::Audio).is_empty());
        assert!(resolve_routes(&recipient, RtpRouteKind::Audio).is_empty());
        publish(&session, &recipient);
        publish(&recipient, &session);
        assert_eq!(resolve_routes(&session, RtpRouteKind::Audio).len(), 1);
        assert!(Arc::ptr_eq(
            &resolve_routes(&recipient, RtpRouteKind::Audio)[0].1,
            &standby_endpoint
        ));
        retire_rtp_peer(&id, &old);
        assert!(endpoint_is_current(&id, &standby_endpoint));
        standby_auth.retire();
        retire_rtp_peer(&id, &standby);
        retire_rtp_peer(&other_id, &other);
        old.close().await.unwrap();
        standby.close().await.unwrap();
        other.close().await.unwrap();
    }

    #[tokio::test]
    async fn prepared_callback_drains_until_exact_physical_admission_and_retires_terminally() {
        let api = APIBuilder::new().build();
        let peer = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let session = SessionId::from_opaque(OpaqueId::new("rtp-preflight-callback").unwrap());
        let id = key(&session);
        let exact = TransportIngressAuthority::prepared(&session);
        let foreign_same_session = TransportIngressAuthority::prepared(&session);
        let endpoint = Arc::new(RtpEndpoint::new(Arc::downgrade(&peer)));
        endpoint.ingress_authority.set(exact.clone()).unwrap();
        let prepared = PreparedRtpEndpoint::new(id.clone(), Arc::clone(&endpoint));
        // Both real protocol readers use this disposition: drain only, never
        // end the callback or publish a receipt on the unadmitted route.
        for _ in 0..3 {
            assert_eq!(callback_admission(&id, &endpoint), CallbackAdmission::Drain);
            assert!(!endpoint_is_current(&id, &endpoint));
        }
        assert!(
            prepared
                .activate(&id, &peer, &foreign_same_session)
                .is_err()
        );
        assert!(!foreign_same_session.is_current());
        assert_eq!(callback_admission(&id, &endpoint), CallbackAdmission::Drain);
        prepared.activate(&id, &peer, &exact).unwrap();
        assert!(exact.is_current());
        assert_eq!(
            callback_admission(&id, &endpoint),
            CallbackAdmission::Current
        );
        exact.retire();
        assert!(
            !endpoint_is_current(&id, &endpoint),
            "revoked gate must deny before HUB cleanup"
        );
        assert!(!crate::rtp_forward::rtp_publisher_sessions().contains(&session));
        assert_eq!(
            callback_admission(&id, &endpoint),
            CallbackAdmission::Retired
        );
        retire_rtp_peer(&id, &peer);
        assert!(prepared.activate(&id, &peer, &exact).is_err());
        assert!(!endpoint_is_current(&id, &endpoint));
        peer.close().await.unwrap();
    }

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
