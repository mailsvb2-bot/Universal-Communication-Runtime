//! One additional physical slot per logical session, owned by the registry
//! worker. The active leg stays in the existing worker map during preflight.
//! No call/participant/grant/key registry is introduced here.
use super::{
    LiveTransportLeg, TransportIngressAuthority, TransportIngressPhase, WebRtcProviderError,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use webrtc::peer_connection::{RTCPeerConnection, peer_connection_state::RTCPeerConnectionState};

#[derive(Clone)]
pub(crate) struct StandbyReservation {
    identity: Arc<()>,
    active: TransportIngressAuthority,
    offer: String,
    deadline: Instant,
    negotiation_deadline: Instant,
}

impl StandbyReservation {
    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.identity, &other.identity)
    }

    fn matches_active(&self, active: &LiveTransportLeg) -> bool {
        self.active == active.ingress_authority
            && self.offer == active.offer_id
            && !active.shutdown_pending
            && (active.permits_signaling_and_media()
                || active.peer_connection.connection_state() == RTCPeerConnectionState::Closed
                    && active.ingress_authority.phase() == TransportIngressPhase::Retired)
    }
}

#[derive(Clone)]
pub(crate) struct StandbySignalling {
    identity: Arc<()>,
    peer: TransportIngressAuthority,
    offer: String,
    deadline: Instant,
}

#[derive(Default)]
pub(crate) enum LiveStandbySlot {
    #[default]
    Vacant,
    Preparing {
        reservation: StandbyReservation,
        revoked: bool,
    },
    Prepared {
        reservation: StandbyReservation,
        peer: Box<LiveTransportLeg>,
    },
    Signalling {
        reservation: StandbyReservation,
        operation: StandbySignalling,
        revoked: bool,
    },
    // Never lose a failed-to-close physical peer or allocate a third leg.
    Retiring(Box<LiveTransportLeg>),
}

impl LiveStandbySlot {
    pub(crate) fn is_vacant(&self) -> bool {
        matches!(self, Self::Vacant)
    }
    pub(crate) fn is_preparing(&self) -> bool {
        matches!(self, Self::Preparing { .. })
    }
    pub(crate) fn matches_standby(
        &self,
        active: &LiveTransportLeg,
        old_offer: &str,
        new_offer: &str,
    ) -> bool {
        match self {
            Self::Prepared { reservation, peer } => {
                reservation.offer == old_offer
                    && reservation.matches_active(active)
                    && peer.offer_id == new_offer
            }
            Self::Signalling {
                reservation,
                operation,
                ..
            } => {
                reservation.offer == old_offer
                    && reservation.matches_active(active)
                    && operation.offer == new_offer
            }
            _ => false,
        }
    }

    pub(crate) fn can_prepare(&self, active: &LiveTransportLeg, active_offer: &str) -> bool {
        matches!(self, Self::Vacant)
            && active.offer_id == active_offer
            && active.permits_signaling_and_media()
            && active.media_transport.is_native_rtp()
    }

    // Reserve BEFORE starting ICE; a second prepare cannot allocate while the
    // first is in flight. An expired operation still owns its physical slot.
    pub(crate) fn reserve_prepare(
        &mut self,
        active: &LiveTransportLeg,
        active_offer: &str,
        deadline: Instant,
    ) -> Result<StandbyReservation, WebRtcProviderError> {
        if !self.can_prepare(active, active_offer) || Instant::now() >= deadline {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        let reservation = StandbyReservation {
            identity: Arc::new(()),
            active: active.ingress_authority.clone(),
            offer: active_offer.to_owned(),
            deadline,
            // Two existing bounded request windows after the offer deadline
            // cover answer + trickle/DTLS readiness without indefinite orphan
            // retention if the browser never receives the offer.
            negotiation_deadline: deadline
                + Duration::from_secs(crate::LIVE_WEBRTC_REQUEST_TIMEOUT_SECONDS * 2),
        };
        *self = Self::Preparing {
            reservation: reservation.clone(),
            revoked: false,
        };
        Ok(reservation)
    }

    // Only the exact outstanding operation can complete this slot. A stale
    // operation never mutates the current reservation; its caller retains the
    // unmatched peer for cleanup. A rejected matched operation keeps the peer
    // in the retiring slot until a real close acknowledgement.
    pub(crate) fn install_prepared(
        &mut self,
        key: &str,
        active: &LiveTransportLeg,
        reservation: &StandbyReservation,
        candidate: LiveTransportLeg,
    ) -> Result<(), (WebRtcProviderError, Option<Box<LiveTransportLeg>>)> {
        let Self::Preparing {
            reservation: current,
            revoked,
        } = self
        else {
            return Err((
                WebRtcProviderError::SessionUnavailable,
                Some(Box::new(candidate)),
            ));
        };
        if !current.same(reservation) {
            return Err((
                WebRtcProviderError::SessionUnavailable,
                Some(Box::new(candidate)),
            ));
        }
        let mut candidate = Box::new(candidate);
        if *revoked
            || Instant::now() >= current.deadline
            || !current.matches_active(active)
            || !active.ingress_authority.matches_key(key)
            || !candidate.ingress_authority.matches_key(key)
            || candidate.shutdown_pending
            || candidate.media_transport != active.media_transport
            || candidate.offer_id.is_empty()
            || candidate.offer_id == active.offer_id
            || candidate.acknowledged_answer.is_some()
            || candidate.pending_rtp.is_none()
            || candidate.ingress_authority.phase() != TransportIngressPhase::Prepared
            || candidate.ingress_authority == active.ingress_authority
        {
            candidate.mark_retiring(key);
            *self = Self::Retiring(candidate);
            return Err((WebRtcProviderError::SessionUnavailable, None));
        }
        *self = Self::Prepared {
            reservation: current.clone(),
            peer: candidate,
        };
        Ok(())
    }

    pub(crate) fn finish_failed_prepare(
        &mut self,
        key: &str,
        reservation: &StandbyReservation,
        retained: Option<LiveTransportLeg>,
    ) -> Result<(), Option<Box<LiveTransportLeg>>> {
        if !matches!(self, Self::Preparing { reservation: current, .. } if current.same(reservation))
        {
            return Err(retained.map(Box::new));
        }
        if let Some(mut peer) = retained {
            peer.mark_retiring(key);
            *self = Self::Retiring(Box::new(peer));
        } else {
            // Exact preparation proved that no physical peer was created.
            *self = Self::Vacant;
        }
        Ok(())
    }

    // The slow SDP/ICE operation owns only the standby handle, not the
    // active registry entry. The slot stays reserved until its exact receipt.
    pub(crate) fn begin_signalling(
        &mut self,
        active: &LiveTransportLeg,
        active_offer: &str,
        standby_offer: &str,
        deadline: Instant,
    ) -> Result<(StandbySignalling, Box<LiveTransportLeg>), WebRtcProviderError> {
        if !matches!(self, Self::Prepared { reservation, peer }
            if reservation.offer == active_offer && reservation.matches_active(active)
            && peer.offer_id == standby_offer && !peer.shutdown_pending
            && peer.ingress_authority.phase() == TransportIngressPhase::Prepared)
            || Instant::now() >= deadline
        {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        let Self::Prepared { reservation, peer } = std::mem::take(self) else {
            unreachable!()
        };
        let operation = StandbySignalling {
            identity: Arc::new(()),
            peer: peer.ingress_authority.clone(),
            offer: standby_offer.to_owned(),
            deadline,
        };
        *self = Self::Signalling {
            reservation,
            operation: operation.clone(),
            revoked: false,
        };
        Ok((operation, peer))
    }

    pub(crate) fn finish_signalling(
        &mut self,
        key: &str,
        active: Option<&LiveTransportLeg>,
        operation: &StandbySignalling,
        mut peer: Box<LiveTransportLeg>,
        result: Result<(), WebRtcProviderError>,
    ) -> Result<(), (WebRtcProviderError, Option<Box<LiveTransportLeg>>)> {
        let Self::Signalling {
            reservation,
            operation: current,
            revoked,
        } = self
        else {
            return Err((WebRtcProviderError::SessionUnavailable, Some(peer)));
        };
        if !Arc::ptr_eq(&current.identity, &operation.identity)
            || current.peer != peer.ingress_authority
        {
            return Err((WebRtcProviderError::SessionUnavailable, Some(peer)));
        }
        if *revoked
            || Instant::now() >= current.deadline
            || !active.is_some_and(|active| reservation.matches_active(active))
            || current.offer != peer.offer_id
            || peer.shutdown_pending
            || peer.ingress_authority.phase() != TransportIngressPhase::Prepared
            || result.is_err()
        {
            peer.mark_retiring(key);
            *self = Self::Retiring(peer);
            return Err((
                result
                    .err()
                    .unwrap_or(WebRtcProviderError::SessionUnavailable),
                None,
            ));
        }
        *self = Self::Prepared {
            reservation: reservation.clone(),
            peer,
        };
        Ok(())
    }

    // Non-awaiting commit after independently verified transport and canonical
    // logical lease. The old leg remains owned for exact asynchronous cleanup.
    pub(crate) fn promote(
        &mut self,
        key: &str,
        active: &mut LiveTransportLeg,
        active_offer: &str,
        standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        let Self::Prepared {
            reservation,
            peer: candidate,
        } = self
        else {
            return Err(WebRtcProviderError::SessionUnavailable);
        };
        if reservation.offer != active_offer
            || !reservation.matches_active(active)
            || candidate.offer_id != standby_offer
            || candidate.shutdown_pending
            || candidate.acknowledged_answer.is_none()
            || !candidate.preserves_preflight_control_from(active)
            || candidate.ingress_authority.phase() != TransportIngressPhase::Prepared
        {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        let prepared = candidate
            .pending_rtp
            .as_ref()
            .ok_or(WebRtcProviderError::SessionUnavailable)?;
        prepared
            .promote_from(
                key,
                &candidate.peer_connection,
                &candidate.ingress_authority,
                &active.peer_connection,
                &active.ingress_authority,
            )
            .map_err(|_| WebRtcProviderError::SessionUnavailable)?;
        // No fallible operation may occur between HUB and physical slot commit.
        let Self::Prepared { peer: mut next, .. } = std::mem::take(self) else {
            unreachable!("validated standby retained")
        };
        next.pending_rtp = None;
        let mut old = std::mem::replace(active, *next);
        old.mark_retiring(key);
        *self = Self::Retiring(Box::new(old));
        Ok(())
    }

    pub(crate) fn expire_unusable(&mut self, key: &str, now: Instant) {
        let expired = match self {
            Self::Preparing {
                reservation,
                revoked,
            } => !*revoked && now >= reservation.deadline,
            Self::Signalling {
                operation, revoked, ..
            } => !*revoked && now >= operation.deadline,
            Self::Prepared { reservation, peer } => {
                let state = peer.peer_connection.connection_state();
                matches!(
                    state,
                    RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed
                ) || now >= reservation.negotiation_deadline
                    && (peer.acknowledged_answer.is_none()
                        || state != RTCPeerConnectionState::Connected)
            }
            _ => false,
        };
        if expired {
            self.revoke(key);
        }
    }

    pub(crate) fn revoke(&mut self, key: &str) {
        match self {
            Self::Preparing { revoked, .. } | Self::Signalling { revoked, .. } => *revoked = true,
            Self::Prepared { .. } => {
                let Self::Prepared { mut peer, .. } = std::mem::take(self) else {
                    unreachable!()
                };
                peer.mark_retiring(key);
                *self = Self::Retiring(peer);
            }
            _ => (),
        }
    }

    pub(crate) fn retiring_peer(&self) -> Option<Arc<RTCPeerConnection>> {
        match self {
            Self::Retiring(old) => Some(Arc::clone(&old.peer_connection)),
            _ => None,
        }
    }

    // Close runs outside the registry worker; only its exact receipt can
    // release the slot. Neither a stale nor failed close frees capacity.
    pub(crate) fn complete_retirement(
        &mut self,
        peer: &Arc<RTCPeerConnection>,
        result: Result<(), WebRtcProviderError>,
    ) -> Result<(), WebRtcProviderError> {
        if !matches!(self, Self::Retiring(old) if Arc::ptr_eq(&old.peer_connection, peer)) {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        result?;
        if peer.connection_state() != RTCPeerConnectionState::Closed {
            return Err(WebRtcProviderError::TemporarilyUnavailable);
        }
        *self = Self::Vacant;
        Ok(())
    }
}

#[cfg(all(test, feature = "experimental-native-rtp"))]
pub(crate) mod tests;
