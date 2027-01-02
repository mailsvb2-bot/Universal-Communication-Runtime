//! Admission and nonblocking dispatch of standby-only control.
use super::{
    AbortReceipt, Completion, PromotionReceipt, StandbyCommand, StandbyWorker, send_completion,
};
#[cfg(test)]
use crate::LiveWebRtcCreateFailure;
use crate::transport_leg::standby::StandbySignalling;
use crate::{
    HashMap, Instant, LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY, LIVE_WEBRTC_MAX_PENDING_CREATES,
    LIVE_WEBRTC_MAX_SESSIONS, LiveTransportLeg, WebRtcE2eeIngressFrame, WebRtcProviderError,
    add_engine_remote_candidate, command_expired, create_live_peer_connection, session_key,
    set_engine_remote_description,
};

impl StandbyWorker {
    // Only the exact existing logical entry can start, and reserve before
    // launching a physical creation future. Caller accounts for all other
    // physical/pending slots against the original provider bounds.
    pub(crate) fn dispatch(
        &mut self,
        command: StandbyCommand,
        sessions: &mut HashMap<String, LiveTransportLeg>,
        physical_count: usize,
        pending_count: usize,
        ingress: Option<&tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>>,
    ) {
        match command {
            command @ StandbyCommand::Prepare { .. } => {
                self.start_prepare(command, sessions, physical_count, pending_count, ingress);
            }
            command @ (StandbyCommand::Answer { .. } | StandbyCommand::Candidate { .. }) => {
                self.start_signal(command, sessions);
            }
            command @ StandbyCommand::Promote { .. } => self.promote(command, sessions),
            command @ StandbyCommand::Abort { .. } => self.abort(command, sessions),
        }
    }

    fn start_prepare(
        &mut self,
        command: StandbyCommand,
        sessions: &HashMap<String, LiveTransportLeg>,
        physical_count: usize,
        pending_count: usize,
        ingress: Option<&tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>>,
    ) {
        let StandbyCommand::Prepare {
            config,
            active_offer,
            deadline,
            reply,
        } = command
        else {
            unreachable!()
        };
        let key = session_key(&config.session_id);
        let Some(active) = sessions.get(&key) else {
            let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
            return;
        };
        if physical_count >= LIVE_WEBRTC_MAX_SESSIONS
            || pending_count >= LIVE_WEBRTC_MAX_PENDING_CREATES
        {
            let _ = reply.send(Err(WebRtcProviderError::CapacityExceeded));
            return;
        }
        if config.media_transport != active.media_transport {
            let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
            return;
        }
        let record = self.entries.entry(key.clone()).or_default();
        let reservation = match record.slot.reserve_prepare(active, &active_offer, deadline) {
            Ok(reservation) => reservation,
            Err(error) => {
                let _ = reply.send(Err(error));
                self.cleanup(&key);
                return;
            }
        };
        let tx = self.tx.clone();
        let ingress = ingress.cloned();
        #[cfg(test)]
        let fixture_prepare = self.fixture_prepare.take();
        tokio::spawn(async move {
            #[cfg(not(test))]
            let outcome = create_live_peer_connection(&config, ingress).await;
            #[cfg(test)]
            let outcome = if let Some(result) = fixture_prepare {
                result.await.unwrap_or(Err(LiveWebRtcCreateFailure {
                    error: WebRtcProviderError::SessionUnavailable,
                    retained_peer: None,
                }))
            } else {
                create_live_peer_connection(&config, ingress).await
            };
            send_completion(
                tx,
                Completion::Prepare {
                    key,
                    reservation,
                    outcome: Box::new(outcome),
                    reply,
                },
            )
            .await;
        });
    }

    fn start_signal(
        &mut self,
        command: StandbyCommand,
        sessions: &HashMap<String, LiveTransportLeg>,
    ) {
        match command {
            StandbyCommand::Answer {
                description,
                active_offer,
                standby_offer,
                deadline,
                reply,
            } => {
                let key = session_key(&description.session_id);
                let Some((operation, mut peer)) =
                    self.take_signal(sessions, &key, &active_offer, &standby_offer, deadline)
                else {
                    let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
                    return;
                };
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    let result = if peer.acknowledged_answer.as_ref() == Some(&description) {
                        Ok(())
                    } else {
                        peer.acknowledged_answer = None;
                        let result = tokio::time::timeout(
                            deadline.saturating_duration_since(Instant::now()),
                            set_engine_remote_description(&peer.peer_connection, &description),
                        )
                        .await
                        .unwrap_or(Err(WebRtcProviderError::TemporarilyUnavailable));
                        if result.is_ok() {
                            peer.acknowledged_answer = Some(description);
                        }
                        result
                    };
                    send_completion(
                        tx,
                        Completion::Signal {
                            key,
                            operation,
                            peer,
                            result,
                            reply,
                        },
                    )
                    .await;
                });
            }
            StandbyCommand::Candidate {
                candidate,
                active_offer,
                standby_offer,
                deadline,
                reply,
            } => {
                let key = session_key(&candidate.session_id);
                let Some((operation, peer)) =
                    self.take_signal(sessions, &key, &active_offer, &standby_offer, deadline)
                else {
                    let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
                    return;
                };
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    let result = tokio::time::timeout(
                        deadline.saturating_duration_since(Instant::now()),
                        add_engine_remote_candidate(&peer.peer_connection, &candidate),
                    )
                    .await
                    .unwrap_or(Err(WebRtcProviderError::TemporarilyUnavailable));
                    send_completion(
                        tx,
                        Completion::Signal {
                            key,
                            operation,
                            peer,
                            result,
                            reply,
                        },
                    )
                    .await;
                });
            }
            _ => unreachable!(),
        }
    }

    fn promote(
        &mut self,
        command: StandbyCommand,
        sessions: &mut HashMap<String, LiveTransportLeg>,
    ) {
        let StandbyCommand::Promote {
            session_id,
            active_offer,
            standby_offer,
            deadline,
            reply,
        } = command
        else {
            unreachable!()
        };
        let key = session_key(&session_id);
        let result = if command_expired(deadline) {
            Err(WebRtcProviderError::TemporarilyUnavailable)
        } else if let (Some(active), Some(record)) =
            (sessions.get_mut(&key), self.entries.get_mut(&key))
        {
            if record.last_promotion.as_ref().is_some_and(|receipt| {
                receipt.previous == active_offer
                    && receipt.current == standby_offer
                    && receipt.current == active.offer_id
                    && receipt.authority == active.ingress_authority
                    && active.permits_signaling_and_media()
            }) {
                Ok(())
            } else {
                record
                    .slot
                    .promote(&key, active, &active_offer, &standby_offer)
                    .map(|()| {
                        record.last_promotion = Some(PromotionReceipt {
                            previous: active_offer,
                            current: standby_offer,
                            authority: active.ingress_authority.clone(),
                        });
                        // Wake only after an actual exact physical swap, not
                        // a replay, failed prepare, or stale request. Runtime
                        // remains sole owner of canonical route evaluation.
                        self.route_refresh_notify.notify_one();
                    })
            }
        } else {
            Err(WebRtcProviderError::SessionUnavailable)
        };
        let _ = reply.send(result);
        self.cleanup(&key);
    }

    fn abort(&mut self, command: StandbyCommand, sessions: &HashMap<String, LiveTransportLeg>) {
        let StandbyCommand::Abort {
            session_id,
            active_offer,
            standby_offer,
            reply,
        } = command
        else {
            unreachable!()
        };
        let key = session_key(&session_id);
        let Some(active) = sessions.get(&key) else {
            let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
            return;
        };
        // A bounded preflight may already have expired and closed before its
        // browser sends Abort. Confirm absence only against the exact current
        // active leg, and only when no supplemental physical slot is owned.
        // This is an absence acknowledgement, not a claim that the requested
        // standby previously existed. An occupied different slot is untouched.
        let empty = self
            .entries
            .get(&key)
            .is_none_or(|record| record.slot.is_vacant());
        if empty && active.offer_id == active_offer && active.permits_signaling_and_media() {
            let _ = reply.send(Ok(()));
            return;
        }
        let Some(record) = self.entries.get_mut(&key) else {
            let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
            return;
        };
        let replay = record.last_abort.as_ref().filter(|receipt| {
            receipt.active_offer == active_offer
                && receipt.standby_offer == standby_offer
                && receipt.authority == active.ingress_authority
                && active.offer_id == active_offer
                && !active.shutdown_pending
        });
        if replay.is_some_and(|receipt| receipt.closed) {
            let _ = reply.send(Ok(()));
            return;
        }
        if replay.is_none()
            && !record
                .slot
                .matches_standby(active, &active_offer, &standby_offer)
        {
            let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
            return;
        }
        if record.abort_replies.len() >= LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY {
            let _ = reply.send(Err(WebRtcProviderError::CapacityExceeded));
            return;
        }
        if replay.is_none() {
            record.last_abort = Some(AbortReceipt {
                active_offer,
                standby_offer,
                authority: active.ingress_authority.clone(),
                closed: false,
            });
        }
        record.abort_replies.push(reply);
        record.slot.revoke(&key);
        self.cleanup(&key);
    }

    fn take_signal(
        &mut self,
        sessions: &HashMap<String, LiveTransportLeg>,
        key: &str,
        active_offer: &str,
        standby_offer: &str,
        deadline: Instant,
    ) -> Option<(StandbySignalling, Box<LiveTransportLeg>)> {
        self.entries
            .get_mut(key)?
            .slot
            .begin_signalling(sessions.get(key)?, active_offer, standby_offer, deadline)
            .ok()
    }
}
