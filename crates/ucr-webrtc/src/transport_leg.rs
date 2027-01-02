//! Physical WebRTC transport leg and its local send lanes.
//!
//! The provider registry still owns the admitted logical session and control
//! serialization. A leg is not a new Call, Participant, grant or crypto owner.
use super::{LiveAudioChannel, LiveWebRtcE2eeChannel, WebRtcMediaTransport, WebRtcProviderError};
use std::sync::Arc;
use ucr_model::{MediaKind, WebRtcSessionDescription};
use webrtc::peer_connection::{RTCPeerConnection, peer_connection_state::RTCPeerConnectionState};

mod ingress_authority;
pub use ingress_authority::TransportIngressAuthority;
pub(crate) use ingress_authority::TransportIngressPhase;

pub(super) enum MediaSendLane {
    Shared(tokio::sync::OwnedMutexGuard<LiveWebRtcE2eeChannel>),
    Audio(Arc<LiveAudioChannel>, tokio::sync::OwnedMutexGuard<()>),
}

pub(super) struct LiveTransportLeg {
    pub(super) media_transport: WebRtcMediaTransport,
    pub(super) offer_id: String,
    // Only the last successful, exact offer-bound answer may be acknowledged again.
    pub(super) acknowledged_answer: Option<WebRtcSessionDescription>,
    pub(super) peer_connection: Arc<RTCPeerConnection>,
    pub(super) e2ee_channel: Option<Arc<tokio::sync::Mutex<LiveWebRtcE2eeChannel>>>,
    pub(super) audio_channel: Option<Arc<LiveAudioChannel>>,
    pub(super) ingress_authority: TransportIngressAuthority,
    pub(super) pending_rtp: Option<super::rtp_forward::PreparedRtpEndpoint>,
    // Failed close retains the peer for retry, not for further media/signaling.
    pub(super) shutdown_pending: bool,
}

impl LiveTransportLeg {
    /// Revoke this leg's signaling/media admission before fallible retirement.
    pub(super) fn mark_retiring(&mut self, session_key: &str) {
        self.shutdown_pending = true;
        self.ingress_authority.retire();
        self.pending_rtp = None;
        super::rtp_forward::retire_rtp_peer(session_key, &self.peer_connection);
    }

    /// Publish forwarding only once the admitted session's offer is committed.
    /// A failed or abandoned preparation never becomes a routable endpoint.
    pub(super) fn activate_prepared_rtp(
        &mut self,
        session_key: &str,
    ) -> Result<(), WebRtcProviderError> {
        if self.shutdown_pending {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        // Observe the actual peer state rather than relying on the timing
        // of an asynchronous Closed/Failed callback from a prepared leg.
        if matches!(
            self.peer_connection.connection_state(),
            RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed
        ) {
            self.mark_retiring(session_key);
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        match self.pending_rtp.take() {
            Some(prepared) => prepared
                .activate(session_key, &self.peer_connection, &self.ingress_authority)
                .map_err(|_| WebRtcProviderError::Internal),
            None if self.media_transport.is_native_rtp() => {
                Err(WebRtcProviderError::SessionUnavailable)
            }
            None if self.ingress_authority.admit(session_key) => Ok(()),
            None => Err(WebRtcProviderError::SessionUnavailable),
        }
    }

    /// The caller commits this fence only at the existing offer ACK boundary.
    /// A physical transport leg remains the same across an ICE restart.
    pub(super) fn replace_offer(&mut self, offer_id: String) {
        self.offer_id = offer_id;
        self.acknowledged_answer = None;
    }

    pub(super) fn permits_signaling_and_media(&self) -> bool {
        !self.shutdown_pending && self.ingress_authority.is_current()
    }

    // Only the registry worker admits sends. While it processes a control
    // command, no new send can acquire this session's lane.
    pub(super) async fn wait_for_media_idle(&self) {
        if let Some(channel) = &self.e2ee_channel {
            drop(channel.lock().await);
        }
        if let Some(audio) = &self.audio_channel {
            drop(audio.send_lane.lock().await);
        }
    }

    pub(super) fn try_begin_media_send(
        &self,
        offer_id: &str,
        kind: MediaKind,
    ) -> Result<MediaSendLane, WebRtcProviderError> {
        if !self.permits_signaling_and_media() || self.offer_id != offer_id {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        if kind == MediaKind::Audio
            && let Some(audio) = &self.audio_channel
            && audio.negotiated()
        {
            let lane = Arc::clone(&audio.send_lane)
                .try_lock_owned()
                .map_err(|_| WebRtcProviderError::CapacityExceeded)?;
            return Ok(MediaSendLane::Audio(Arc::clone(audio), lane));
        }
        let channel = self
            .e2ee_channel
            .as_ref()
            .ok_or(WebRtcProviderError::SessionUnavailable)?;
        Arc::clone(channel)
            .try_lock_owned()
            .map(MediaSendLane::Shared)
            .map_err(|_| WebRtcProviderError::CapacityExceeded)
    }
}

#[cfg(all(test, feature = "experimental-native-rtp"))]
mod tests;
