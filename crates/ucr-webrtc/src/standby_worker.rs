//! Supplemental physical transport commands owned by the existing live worker.
//! Slow ICE/SDP and retired-peer close never remove the active session map entry.
#[cfg(test)]
use super::LiveCreateOutcome;
use super::{
    Arc, Duration, HashMap, LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY, LiveTransportLeg,
    LiveWebRtcCommand, TransportIngressAuthority, WebRtcProviderError, bounded_peer_close,
    reject_live_control, session_key, webrtc_offer_id,
};
use crate::transport_leg::standby::LiveStandbySlot;
mod command;
mod dispatch;
pub(super) use command::{Completion, StandbyCommand};
use command::{Reply, discard_unmatched, send_completion};
use std::collections::VecDeque;

struct PromotionReceipt {
    previous: String,
    current: String,
    authority: TransportIngressAuthority,
}

struct AbortReceipt {
    active_offer: String,
    standby_offer: String,
    authority: TransportIngressAuthority,
    closed: bool,
}

#[derive(Default)]
struct SlotRecord {
    slot: LiveStandbySlot,
    close_in_flight: bool,
    close_retry_after: Option<std::time::Instant>,
    pending_close: VecDeque<LiveWebRtcCommand>,
    abort_replies: Vec<Reply<()>>,
    last_promotion: Option<PromotionReceipt>,
    last_abort: Option<AbortReceipt>,
}

pub(super) struct StandbyWorker {
    entries: HashMap<String, SlotRecord>,
    tx: tokio::sync::mpsc::Sender<Completion>,
    route_refresh_notify: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    fixture_prepare: Option<tokio::sync::oneshot::Receiver<LiveCreateOutcome>>,
}

impl StandbyWorker {
    pub(super) fn new(
        tx: tokio::sync::mpsc::Sender<Completion>,
        route_refresh_notify: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            tx,
            route_refresh_notify,
            #[cfg(test)]
            fixture_prepare: None,
        }
    }
    pub(super) fn occupied(&self) -> usize {
        self.entries
            .values()
            .filter(|r| !r.slot.is_vacant())
            .count()
    }
    pub(super) fn preparing(&self) -> usize {
        self.entries
            .values()
            .filter(|r| r.slot.is_preparing())
            .count()
    }

    fn cleanup(&mut self, key: &str) {
        let Some(record) = self.entries.get_mut(key) else {
            return;
        };
        if record.close_in_flight
            || record
                .close_retry_after
                .is_some_and(|at| std::time::Instant::now() < at)
        {
            return;
        }
        if let Some(peer) = record.slot.retiring_peer() {
            record.close_retry_after = None;
            record.close_in_flight = true;
            let tx = self.tx.clone();
            let key = key.to_owned();
            tokio::spawn(async move {
                let result = bounded_peer_close(&peer).await;
                send_completion(tx, Completion::Retired { key, peer, result }).await;
            });
        }
    }

    pub(super) fn route_command(
        &mut self,
        command: LiveWebRtcCommand,
        sessions: &mut HashMap<String, LiveTransportLeg>,
        physical_count: usize,
        pending_count: usize,
        ingress: Option<&tokio::sync::mpsc::Sender<crate::WebRtcE2eeIngressFrame>>,
    ) -> Option<LiveWebRtcCommand> {
        match command {
            LiveWebRtcCommand::Standby(command) => {
                self.dispatch(command, sessions, physical_count, pending_count, ingress);
                None
            }
            other => self.before_control(other, sessions),
        }
    }

    // Legacy exact Close remains authoritative: revoke both physical paths,
    // defer its existing handler until the supplemental peer has closed. A
    // stale old-offer Close never affects the successor. Restart invalidates
    // any preflight against the previous SDP fence without removing its slot.
    pub(super) fn before_control(
        &mut self,
        command: LiveWebRtcCommand,
        sessions: &mut HashMap<String, LiveTransportLeg>,
    ) -> Option<LiveWebRtcCommand> {
        let (key, expected, close) = match &command {
            LiveWebRtcCommand::Close {
                session_id,
                offer_id,
                ..
            } => (session_key(session_id), offer_id.as_deref(), true),
            LiveWebRtcCommand::Restart {
                config, offer_id, ..
            } => (session_key(&config.session_id), offer_id.as_deref(), false),
            _ => return Some(command),
        };
        let Some(active) = sessions.get_mut(&key) else {
            return Some(command);
        };
        if expected.is_some_and(|id| id != active.offer_id) {
            return Some(command);
        }
        let Some(record) = self.entries.get_mut(&key) else {
            return Some(command);
        };
        record.last_promotion = None;
        record.last_abort = None;
        if record.slot.is_vacant() {
            self.entries.remove(&key);
            return Some(command);
        }
        record.slot.revoke(&key);
        if close {
            active.mark_retiring(&key);
            if record.pending_close.len() < LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY {
                record.pending_close.push_back(command);
            } else {
                reject_live_control(command);
            }
            self.cleanup(&key);
            None
        } else {
            self.cleanup(&key);
            Some(command)
        }
    }

    pub(super) fn complete(
        &mut self,
        completion: Completion,
        sessions: &HashMap<String, LiveTransportLeg>,
        deferred: &mut VecDeque<LiveWebRtcCommand>,
    ) {
        let key = match completion {
            command @ Completion::Prepare { .. } => self.complete_prepare(command, sessions),
            command @ Completion::Signal { .. } => self.complete_signal(command, sessions),
            command @ Completion::Retired { .. } => match self.complete_retired(command) {
                Some(key) => key,
                None => return,
            },
        };
        if let Some(record) = self.entries.get_mut(&key)
            && record.slot.is_vacant()
        {
            for reply in record.abort_replies.drain(..) {
                let _ = reply.send(Ok(()));
            }
            deferred.append(&mut record.pending_close);
            if let Some(aborted) = &mut record.last_abort {
                aborted.closed = true;
            }
            if record.last_promotion.is_none() && record.last_abort.is_none() {
                self.entries.remove(&key);
            }
        } else {
            self.cleanup(&key);
        }
    }

    fn complete_prepare(
        &mut self,
        completion: Completion,
        sessions: &HashMap<String, LiveTransportLeg>,
    ) -> String {
        let Completion::Prepare {
            key,
            reservation,
            outcome,
            reply,
        } = completion
        else {
            unreachable!()
        };

        if let Some(record) = self.entries.get_mut(&key) {
            let result = match *outcome {
                Ok((mut peer, description)) => {
                    peer.replace_offer(webrtc_offer_id(&description.sdp));
                    if let Some(active) = sessions.get(&key) {
                        match record
                            .slot
                            .install_prepared(&key, active, &reservation, peer)
                        {
                            Ok(()) => Ok(description),
                            Err((error, unmatched)) => {
                                if let Some(peer) = unmatched {
                                    tokio::spawn(discard_unmatched(key.clone(), peer));
                                }
                                Err(error)
                            }
                        }
                    } else {
                        if let Err(Some(peer)) =
                            record
                                .slot
                                .finish_failed_prepare(&key, &reservation, Some(peer))
                        {
                            tokio::spawn(discard_unmatched(key.clone(), peer));
                        }
                        Err(WebRtcProviderError::SessionUnavailable)
                    }
                }
                Err(failure) => {
                    if let Err(Some(peer)) =
                        record
                            .slot
                            .finish_failed_prepare(&key, &reservation, failure.retained_peer)
                    {
                        tokio::spawn(discard_unmatched(key.clone(), peer));
                    }
                    Err(failure.error)
                }
            };
            let succeeded = result.is_ok();
            if reply.send(result).is_err() && succeeded {
                record.slot.revoke(&key);
            }
        } else {
            let peer = match *outcome {
                Ok((peer, _)) => Some(peer),
                Err(failure) => failure.retained_peer,
            };
            if let Some(peer) = peer {
                tokio::spawn(discard_unmatched(key.clone(), Box::new(peer)));
            }
            let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
        }

        key
    }

    fn complete_signal(
        &mut self,
        completion: Completion,
        sessions: &HashMap<String, LiveTransportLeg>,
    ) -> String {
        let Completion::Signal {
            key,
            operation,
            peer,
            result,
            reply,
        } = completion
        else {
            unreachable!()
        };

        if let Some(record) = self.entries.get_mut(&key) {
            let result = record
                .slot
                .finish_signalling(&key, sessions.get(&key), &operation, peer, result)
                .map_err(|(error, unmatched)| {
                    if let Some(peer) = unmatched {
                        tokio::spawn(discard_unmatched(key.clone(), peer));
                    }
                    error
                });
            let _ = reply.send(result);
        } else {
            tokio::spawn(discard_unmatched(key.clone(), peer));
            let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
        }

        key
    }

    fn complete_retired(&mut self, completion: Completion) -> Option<String> {
        let Completion::Retired { key, peer, result } = completion else {
            unreachable!()
        };

        if let Some(record) = self.entries.get_mut(&key) {
            if !record
                .slot
                .retiring_peer()
                .is_some_and(|expected| Arc::ptr_eq(&expected, &peer))
            {
                return None;
            }
            record.close_in_flight = false;
            let result = record.slot.complete_retirement(&peer, result);
            for reply in record.abort_replies.drain(..) {
                let _ = reply.send(result);
            }
            if result.is_err() {
                // No overlapping retries and no slot release on failure.
                record.close_retry_after =
                    Some(std::time::Instant::now() + crate::LIVE_WEBRTC_CLOSE_WAIT);
                for command in record.pending_close.drain(..) {
                    reject_live_control(command);
                }
                return None;
            }
        }

        Some(key)
    }

    pub(super) fn expire_unusable(&mut self, now: std::time::Instant) {
        let keys: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, r)| !r.slot.is_vacant())
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            if let Some(record) = self.entries.get_mut(&key) {
                record.slot.expire_unusable(&key, now);
            }
            self.cleanup(&key);
        }
    }

    pub(super) async fn drain_shutdown(
        &mut self,
        rx: &mut tokio::sync::mpsc::Receiver<Completion>,
        sessions: &mut HashMap<String, LiveTransportLeg>,
        deferred: &mut VecDeque<LiveWebRtcCommand>,
        wait: Duration,
    ) {
        for (key, active) in sessions.iter_mut() {
            active.mark_retiring(key);
        }
        self.revoke_all();
        let _ = tokio::time::timeout(wait, async {
            while self.occupied() > 0 {
                let Some(completion) = rx.recv().await else {
                    break;
                };
                self.complete(completion, sessions, deferred);
            }
        })
        .await;
        rx.close();
    }

    pub(super) fn revoke_all(&mut self) {
        let keys: Vec<_> = self.entries.keys().cloned().collect();
        for key in keys {
            if let Some(record) = self.entries.get_mut(&key) {
                record.slot.revoke(&key);
            }
            self.cleanup(&key);
        }
    }
}

#[cfg(all(test, feature = "experimental-native-rtp"))]
mod tests;
