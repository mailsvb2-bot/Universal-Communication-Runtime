//! Exact commands and asynchronous physical completion ownership.
use crate::transport_leg::standby::{StandbyReservation, StandbySignalling};
use crate::{
    Arc, Instant, LiveCreateOutcome, LiveTransportLeg, RTCPeerConnection, SessionId,
    WebRtcIceCandidate, WebRtcProviderError, WebRtcSessionConfig, WebRtcSessionDescription,
    bounded_peer_close, std_mpsc,
};

pub(super) type Reply<T> = std_mpsc::Sender<Result<T, WebRtcProviderError>>;

pub(crate) enum StandbyCommand {
    Prepare {
        config: WebRtcSessionConfig,
        active_offer: String,
        deadline: Instant,
        reply: Reply<WebRtcSessionDescription>,
    },
    Answer {
        description: WebRtcSessionDescription,
        active_offer: String,
        standby_offer: String,
        deadline: Instant,
        reply: Reply<()>,
    },
    Candidate {
        candidate: WebRtcIceCandidate,
        active_offer: String,
        standby_offer: String,
        deadline: Instant,
        reply: Reply<()>,
    },
    Promote {
        session_id: SessionId,
        active_offer: String,
        standby_offer: String,
        deadline: Instant,
        reply: Reply<()>,
    },
    Abort {
        session_id: SessionId,
        active_offer: String,
        standby_offer: String,
        reply: Reply<()>,
    },
}

impl StandbyCommand {
    pub(crate) fn reject(self, error: WebRtcProviderError) {
        match self {
            Self::Prepare { reply, .. } => {
                let _ = reply.send(Err(error));
            }
            Self::Answer { reply, .. }
            | Self::Candidate { reply, .. }
            | Self::Promote { reply, .. }
            | Self::Abort { reply, .. } => {
                let _ = reply.send(Err(error));
            }
        }
    }
}

pub(crate) enum Completion {
    Prepare {
        key: String,
        reservation: StandbyReservation,
        outcome: Box<LiveCreateOutcome>,
        reply: Reply<WebRtcSessionDescription>,
    },
    Signal {
        key: String,
        operation: StandbySignalling,
        peer: Box<LiveTransportLeg>,
        result: Result<(), WebRtcProviderError>,
        reply: Reply<()>,
    },
    Retired {
        key: String,
        peer: Arc<RTCPeerConnection>,
        result: Result<(), WebRtcProviderError>,
    },
}

pub(super) async fn discard_unmatched(key: String, mut peer: Box<LiveTransportLeg>) {
    peer.mark_retiring(&key);
    let _ = bounded_peer_close(&peer.peer_connection).await;
}

pub(super) async fn send_completion(
    tx: tokio::sync::mpsc::Sender<Completion>,
    completion: Completion,
) {
    if let Err(error) = tx.send(completion).await {
        match error.0 {
            Completion::Prepare {
                key,
                outcome,
                reply,
                ..
            } => {
                let peer = match *outcome {
                    Ok((peer, _)) => Some(peer),
                    Err(failure) => failure.retained_peer,
                };
                if let Some(peer) = peer {
                    discard_unmatched(key, Box::new(peer)).await;
                }
                let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
            }
            Completion::Signal {
                key, peer, reply, ..
            } => {
                discard_unmatched(key, peer).await;
                let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
            }
            Completion::Retired { .. } => (),
        }
    }
}
