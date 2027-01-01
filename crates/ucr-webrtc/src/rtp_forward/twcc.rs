use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Weak, atomic::Ordering},
};

use webrtc::{
    rtcp::{
        self,
        transport_feedbacks::{
            transport_layer_cc::{PacketStatusChunk, SymbolTypeTcc, TransportLayerCc},
            transport_layer_nack::TransportLayerNack,
        },
    },
    rtp::extension::{HeaderExtension, transport_cc_extension::TransportCcExtension},
    track::track_local::{TrackLocalWriter, track_local_static_rtp::TrackLocalStaticRTP},
};

use super::{
    EgressAdmission, LegStamp, RTP_SPEECH_REPAIR_BATCH_TIMEOUT, RTP_SPEECH_REPAIR_MAX_AGE_MS,
    RTP_TWCC_AUDIO_LOST, RTP_TWCC_AUDIO_RECEIVED, RTP_TWCC_AUDIO_REPAIR_SELECTED,
    RTP_TWCC_AUDIO_REPAIR_WRITTEN, RTP_TWCC_REPORTS, RTP_TWCC_STALE,
    RTP_TWCC_VIDEO_REPAIR_SELECTED, RTP_TWCC_VIDEO_REPAIR_WRITTEN, RTP_TWCC_VIDEO_UNPROVEN,
    RTP_TWCC_WRITTEN, RTP_VIDEO_TWCC_REPAIR_MAX_AGE_MS, RTP_VIDEO_TWCC_REPAIR_MAX_PER_REPORT,
    RTP_VISUAL_REPAIR_BATCH_TIMEOUT, RtpEndpoint, RtpRepairCounters, RtpRouteKind, RtpWriteOutcome,
    SubscriberWritePolicy,
    feedback::{AudioDownlinkFeedback, BoxedFuture, InterceptorResult, RtpWriterArc},
    history::{valid_history_leg, write_subscriber_repair},
    now_ms, now_us, subscriber_media_write,
};

// Trial-only diagnostics: no new receiver-loss authority. Transport-wide
// sequence IDs belong to one subscriber DTLS association, never the source.
pub(super) const TWCC_URI: &str =
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";
pub(super) const TWCC_TICKET: usize = usize::MAX - 73;
pub(super) const TWCC_SLOTS: usize = 1024;
pub(super) const TWCC_TTL_MS: u64 = 1500;
// Canonical subscriber-leg TWCC transport feedback (matching publisher-leg
// configure_twcc_receiver_only). Trial repairs remain opt-in below.
pub(super) fn twcc_enabled() -> bool {
    true
}
pub(super) fn twcc_video_repair_enabled() -> bool {
    std::env::var("UCR_NATIVE_TWCC_DIAGNOSTICS").as_deref() == Ok("1")
}
pub(super) fn twcc_audio_repair_enabled() -> bool {
    twcc_video_repair_enabled()
        && std::env::var("UCR_NATIVE_TWCC_AUDIO_REPAIR").as_deref() == Ok("1")
}

#[derive(Default)]
pub(super) struct TwccLedger {
    pub(super) next: usize,
    pub(super) entries: HashMap<u16, TwccEntry>,
    pub(super) feedback_watermark: Option<(u8, u32)>,
    pub(super) clean_audio: Option<TwccCleanRun>,
    pub(super) congestion: DownlinkCongestionEstimator,
}

#[derive(Clone, Copy)]
struct TwccAckSample {
    rx_us: i64,
    wire_bytes: u16,
    is_audio: bool,
    received: bool,
    queue_delay_ms: u16,
    at_ms: u64,
}

/// Physics-based subscriber-leg congestion estimator driven by TWCC arrival
/// timestamps and loss. A bottleneck is declared when queue delay builds
/// (`median queue_delay_ms >= 45`) or when TWCC loss stays at least 10% over a
/// window long enough that one random drop cannot look like congestion. The
/// measured receive rate (`acked_bps`) equals the bottleneck drain capacity
/// only while that queue is non-empty.
pub(super) type TransportLegKey = ((u64, u64), (u64, u64));

#[derive(Default)]
pub(super) struct DownlinkCongestionEstimator {
    leg: Option<TransportLegKey>,
    last_ref_us: Option<i64>,
    unwrapped_ref_us: i64,
    min_owd_rel_us: Option<i64>,
    min_owd_at_ms: u64,
    samples: VecDeque<TwccAckSample>,
    loss_samples: VecDeque<(u64, bool)>,
    cap_bps: Option<u32>,
    queue_delay_ms: u16,
    loss_fraction: u8,
    last_congested_ms: u64,
    last_observed_ms: u64,
    last_ramp_ms: u64,
    last_notify_ms: u64,
}

const TWCC_REF_WRAP_US: i64 = (1_i64 << 24) * 64_000;
const TWCC_CONGESTION_WINDOW_MS: u64 = 600;
/// Loss is measured over a longer span than queue delay. A 600 ms / 60 ms
/// voice window holds about ten packets, so one random drop already exceeds
/// 5% and the handover 1/3/5% profiles ratchet the cap to the floor.
const TWCC_LOSS_WINDOW_MS: u64 = 2_500;
const TWCC_LOSS_MIN_SAMPLES: usize = 40;
/// ~10.2% of the loss window. The handover matrix tops out at 5% spaced loss.
const TWCC_LOSS_CONGESTION_U8: u8 = 26;
const TWCC_MIN_ACK_SPAN_US: i64 = 120_000;
const TWCC_MIN_CAP_BPS: u32 = 16_000;
const TWCC_CLEAR_CAP_BPS: u32 = 500_000;
/// Minimum viable base camera layer wire cost: 12 kbps VP8 payload + 5 fps
/// framing/E2EE/RTP/UDP overhead (~200 B/frame = 8 kbps) = 20 kbps. Combined
/// with the leg's measured audio wire rate, this derives the SFU downlink
/// video-pause threshold directly from live wire cost instead of a constant.
const MIN_VIDEO_LAYER_WIRE_BPS: u32 = 20_000;
/// Fallback audio wire rate if no 120 ms audio span has been observed yet:
/// 24 kbps Opus at 60 ms + (160 B E2EE + 40 B transport) * 16.67 pkt/s.
const FALLBACK_AUDIO_WIRE_60MS_BPS: u32 = 50_667;
/// Rate limit for event-driven UCRRTP09 notifications on congestion onset or
/// cap decreases (matches Chrome's ~45 ms TWCC report cadence).
const TWCC_NOTIFY_MIN_INTERVAL_MS: u64 = 50;

impl DownlinkCongestionEstimator {
    fn reset_for(&mut self, leg: TransportLegKey) {
        *self = Self {
            leg: Some(leg),
            ..Self::default()
        };
    }

    fn unwrap_ref_us(&mut self, reference_time: u32) -> i64 {
        let ref_us = i64::from(reference_time) * 64_000;
        match self.last_ref_us {
            None => {
                self.last_ref_us = Some(ref_us);
                self.unwrapped_ref_us = ref_us;
                ref_us
            }
            Some(prev) => {
                let mut diff = ref_us - prev;
                if diff < -(TWCC_REF_WRAP_US / 2) {
                    diff += TWCC_REF_WRAP_US;
                } else if diff > TWCC_REF_WRAP_US / 2 {
                    diff -= TWCC_REF_WRAP_US;
                }
                self.last_ref_us = Some(ref_us);
                self.unwrapped_ref_us = self.unwrapped_ref_us.saturating_add(diff);
                self.unwrapped_ref_us
            }
        }
    }

    fn record_sample(
        &mut self,
        unwrapped_ref: i64,
        tx_us: u64,
        wire_bytes: u16,
        is_audio: bool,
        event: Option<i64>,
        now: u64,
    ) {
        let Some(delta_us) = event else {
            self.samples.push_back(TwccAckSample {
                rx_us: 0,
                wire_bytes,
                is_audio,
                received: false,
                queue_delay_ms: 0,
                at_ms: now,
            });
            self.loss_samples.push_back((now, false));
            return;
        };
        let rx_us = unwrapped_ref.saturating_add(delta_us);
        let owd_rel = rx_us.saturating_sub(i64::try_from(tx_us).unwrap_or(i64::MAX));
        let min_owd = match self.min_owd_rel_us {
            None => {
                self.min_owd_rel_us = Some(owd_rel);
                self.min_owd_at_ms = now;
                owd_rel
            }
            Some(prev_min) if owd_rel <= prev_min => {
                self.min_owd_rel_us = Some(owd_rel);
                self.min_owd_at_ms = now;
                owd_rel
            }
            Some(prev_min) => {
                let drift_ms = now.saturating_sub(self.min_owd_at_ms);
                if drift_ms > 15_000 {
                    let step = i64::try_from((drift_ms - 15_000).min(1_000)).unwrap_or(0) * 1_000;
                    let adjusted = prev_min.saturating_add(step).min(owd_rel);
                    self.min_owd_rel_us = Some(adjusted);
                    self.min_owd_at_ms = now.saturating_sub(15_000);
                    adjusted
                } else {
                    prev_min
                }
            }
        };
        let q_ms = u16::try_from(
            owd_rel
                .saturating_sub(min_owd)
                .max(0)
                .saturating_div(1_000)
                .min(60_000),
        )
        .unwrap_or(u16::MAX);
        self.samples.push_back(TwccAckSample {
            rx_us,
            wire_bytes,
            is_audio,
            received: true,
            queue_delay_ms: q_ms,
            at_ms: now,
        });
        self.loss_samples.push_back((now, true));
    }

    fn update_congestion(&mut self, now: u64) {
        while self.loss_samples.len() > 128
            || self
                .loss_samples
                .front()
                .is_some_and(|(at_ms, _)| now.saturating_sub(*at_ms) > TWCC_LOSS_WINDOW_MS)
        {
            self.loss_samples.pop_front();
        }
        let total = self.loss_samples.len();
        let lost = self
            .loss_samples
            .iter()
            .filter(|(_, received)| !*received)
            .count();
        // Ignore loss until the window is long enough that one random drop
        // cannot exceed the congestion threshold by itself.
        let loss_u8 = if total >= TWCC_LOSS_MIN_SAMPLES {
            u8::try_from((lost.saturating_mul(256) / total).min(255)).unwrap_or(255)
        } else {
            0
        };
        let mut recent_q: Vec<u16> = self
            .samples
            .iter()
            .rev()
            .filter(|s| s.received)
            .take(5)
            .map(|s| s.queue_delay_ms)
            .collect();
        let median_q = if recent_q.is_empty() {
            0
        } else {
            recent_q.sort_unstable();
            recent_q[recent_q.len() / 2]
        };
        self.queue_delay_ms = median_q;
        self.loss_fraction = loss_u8;

        let acked_bps = self.acked_wire_bps();
        if median_q >= 45 || loss_u8 >= TWCC_LOSS_CONGESTION_U8 {
            self.last_congested_ms = now;
            // Only when the queue is non-empty (median_q >= 40 ms) does acked_bps
            // equal the physical bottleneck drain rate; when the queue is empty,
            // acked_bps is merely the sender's current rate (never ratchet cap down
            // to a low speech rate).
            let base = if median_q >= 40 {
                acked_bps
            } else {
                self.cap_bps.or(acked_bps)
            };
            if let Some(rate) = base {
                let factor: u64 = if median_q >= 120 || loss_u8 >= 26 {
                    85
                } else {
                    92
                };
                let target = u32::try_from((u64::from(rate) * factor) / 100)
                    .unwrap_or(u32::MAX)
                    .max(TWCC_MIN_CAP_BPS);
                match self.cap_bps {
                    None => {
                        self.cap_bps = Some(target);
                        self.last_ramp_ms = now;
                    }
                    Some(prev) if now.saturating_sub(self.last_ramp_ms) >= 500 => {
                        self.cap_bps = Some(prev.midpoint(target).max(TWCC_MIN_CAP_BPS));
                        self.last_ramp_ms = now;
                    }
                    Some(_) => {}
                }
            }
        } else if let Some(prev) = self.cap_bps
            && median_q < 30
            && loss_u8 < TWCC_LOSS_CONGESTION_U8
        {
            // True AIMD recovery: never abruptly clear cap_bps to unlimited while
            // a bottleneck may still be active. Residual random loss below the
            // congestion threshold must not freeze a cap after the queue clears.
            // Ramp +20%/s (or jump to clean acked_bps if the link is already
            // carrying more cleanly) until reaching TWCC_CLEAR_CAP_BPS.
            let clean_ms = now.saturating_sub(self.last_congested_ms);
            if prev >= TWCC_CLEAR_CAP_BPS {
                self.cap_bps = None;
            } else if clean_ms >= 1_500 && now.saturating_sub(self.last_ramp_ms) >= 1_000 {
                // Mirrors libwebrtc AimdRateControl (modules/congestion_controller/
                // goog_cc/aimd_rate_control.cc): clamp to 1.5 * acked + 10 kbps
                // when the sender is NOT application-limited. When the leg is in
                // ALR (acked < 85% of current cap, e.g. audio-only sender
                // throttled by the cap itself), do not let the app-limited acked
                // rate freeze recovery — let AIMD ramp so the client's existing
                // probe lifecycle can test the recovered path.
                let ramped = u32::try_from((u64::from(prev) * 120) / 100).unwrap_or(u32::MAX);
                let next = match acked_bps {
                    Some(a) if u64::from(a) * 100 >= u64::from(prev) * 85 => {
                        let ceiling = u32::try_from((u64::from(a) * 150) / 100 + 10_000)
                            .unwrap_or(u32::MAX)
                            .max(prev);
                        ramped.max(a).min(ceiling)
                    }
                    Some(a) => ramped.max(a),
                    None => ramped,
                };
                self.cap_bps = (next < TWCC_CLEAR_CAP_BPS).then_some(next);
                self.last_ramp_ms = now;
            }
        }
    }

    /// Returns true when an immediate event-driven UCRRTP09 should be sent
    /// (congestion onset or cap decrease), rate-limited to once per 50 ms.
    pub(super) fn observe_report(
        &mut self,
        leg: TransportLegKey,
        reference_time: u32,
        events: &[(u64, u16, bool, Option<i64>)],
        now: u64,
    ) -> bool {
        if events.is_empty() {
            return false;
        }
        if self.leg != Some(leg) {
            self.reset_for(leg);
        }
        let prev_cap = self.cap_bps;
        let unwrapped_ref = self.unwrap_ref_us(reference_time);
        for &(tx_us, wire_bytes, is_audio, event) in events {
            self.record_sample(unwrapped_ref, tx_us, wire_bytes, is_audio, event, now);
        }
        while self.samples.len() > 128
            || self
                .samples
                .front()
                .is_some_and(|s| now.saturating_sub(s.at_ms) > TWCC_CONGESTION_WINDOW_MS)
        {
            self.samples.pop_front();
        }
        self.last_observed_ms = now;
        self.update_congestion(now);
        let urgent = match (prev_cap, self.cap_bps) {
            (None, Some(_)) => true,
            (Some(old), Some(new)) if new < old => true,
            _ => false,
        };
        if urgent && now.saturating_sub(self.last_notify_ms) >= TWCC_NOTIFY_MIN_INTERVAL_MS {
            self.last_notify_ms = now;
            true
        } else {
            false
        }
    }

    fn acked_wire_bps(&self) -> Option<u32> {
        // Measure the active receive burst from the newest packet backwards
        // (up to 350 ms), breaking on >150 ms silence/DTX gaps so idle time
        // never underestimates physical bottleneck drain capacity.
        let mut newest_rx: Option<i64> = None;
        let mut prev_rx: i64 = 0;
        let mut oldest_rx: i64 = 0;
        let mut count: usize = 0;
        let mut bytes: u64 = 0;
        for s in self.samples.iter().rev() {
            if !s.received {
                continue;
            }
            match newest_rx {
                None => {
                    newest_rx = Some(s.rx_us);
                    prev_rx = s.rx_us;
                    oldest_rx = s.rx_us;
                    bytes = bytes.saturating_add(u64::from(s.wire_bytes));
                    count = 1;
                }
                Some(newest) => {
                    if prev_rx.saturating_sub(s.rx_us) > 150_000
                        || newest.saturating_sub(s.rx_us) > 350_000
                    {
                        break;
                    }
                    // Exclude the oldest boundary packet's bytes (N-1 intervals).
                    prev_rx = s.rx_us;
                    oldest_rx = s.rx_us;
                    if count > 0 {
                        bytes = bytes.saturating_add(u64::from(s.wire_bytes));
                    }
                    count += 1;
                }
            }
        }
        // Subtract the oldest packet's bytes so bytes matches the span between
        // oldest_rx and newest_rx.
        if let Some(oldest_sample) = self
            .samples
            .iter()
            .rev()
            .filter(|s| s.received)
            .nth(count.saturating_sub(1))
        {
            bytes = bytes.saturating_sub(u64::from(oldest_sample.wire_bytes));
        }
        let span_us = newest_rx?.saturating_sub(oldest_rx);
        if count < 4 || span_us < TWCC_MIN_ACK_SPAN_US {
            return None;
        }
        let bps = u128::from(bytes)
            .saturating_mul(8_000_000)
            .checked_div(u128::try_from(span_us).ok()?)?;
        Some(u32::try_from(bps.min(u128::from(u32::MAX))).unwrap_or(u32::MAX))
    }

    fn measured_audio_wire_bps(&self) -> Option<u32> {
        let mut first_rx: Option<i64> = None;
        let mut last_rx: Option<i64> = None;
        let mut bytes: u64 = 0;
        let mut count: usize = 0;
        for s in self.samples.iter().filter(|s| s.received && s.is_audio) {
            if first_rx.is_none() {
                first_rx = Some(s.rx_us);
            } else {
                bytes = bytes.saturating_add(u64::from(s.wire_bytes));
            }
            last_rx = Some(s.rx_us);
            count += 1;
        }
        if count < 3 {
            return None;
        }
        let span_us = last_rx?.saturating_sub(first_rx?);
        if span_us < TWCC_MIN_ACK_SPAN_US {
            return None;
        }
        let bps = bytes.saturating_mul(8_000_000) / u64::try_from(span_us).ok()?;
        u32::try_from(bps.min(u64::from(u32::MAX))).ok()
    }

    /// Pause forwarding video to this subscriber leg while actively congested
    /// and the estimated capacity cannot fit the leg's live audio wire rate
    /// plus the minimum base camera layer wire cost.
    pub(super) fn should_pause_video(&self, leg: TransportLegKey, now: u64) -> bool {
        if self.leg != Some(leg) || now.saturating_sub(self.last_congested_ms) > 1_500 {
            return false;
        }
        let required_bps = self
            .measured_audio_wire_bps()
            .unwrap_or(FALLBACK_AUDIO_WIRE_60MS_BPS)
            .saturating_add(MIN_VIDEO_LAYER_WIRE_BPS);
        self.cap_bps.is_some_and(|cap| cap < required_bps)
    }

    pub(super) fn snapshot(
        &self,
        leg: TransportLegKey,
        now: u64,
    ) -> Option<crate::e2ee_bridge::DownlinkCongestionEstimate> {
        if self.leg != Some(leg) || now.saturating_sub(self.last_observed_ms) > 8_000 {
            return None;
        }
        let cap_bps = self.cap_bps?;
        Some(crate::e2ee_bridge::DownlinkCongestionEstimate {
            cap_bps,
            queue_delay_ms: self.queue_delay_ms,
            loss_fraction: self.loss_fraction,
        })
    }
}

pub(super) struct TwccEntry {
    pub(super) ticket: usize,
    pub(super) at: u64,
    pub(super) tx_us: u64,
    pub(super) wire_bytes: u16,
    pub(super) kind: RtpRouteKind,
    source: Weak<RtpEndpoint>,
    pub(super) stamp: LegStamp,
    pub(super) rtp_seq: u16,
    pub(super) nonempty: bool,
    pub(super) wire: bool,
    pub(super) accepted: bool,
    // Only the original advancing forward-track path can prove current
    // speech; retransmissions remain transport diagnostics, never new speech.
    pub(super) primary_revision: Option<u64>,
}

#[derive(Clone)]
pub(super) struct TwccCleanPacket {
    pub(super) ticket: usize,
    seq: u16,
    pub(super) at: u64,
    nonempty: bool,
}

pub(super) struct TwccCleanRun {
    pub(super) source: Weak<RtpEndpoint>,
    pub(super) stamp: LegStamp,
    pub(super) revision: u64,
    pub(super) samples: VecDeque<TwccCleanPacket>,
}

#[derive(Clone)]
pub(super) struct TwccCleanProof {
    pub(super) source: Weak<RtpEndpoint>,
    pub(super) stamp: LegStamp,
    pub(super) revision: u64,
    pub(super) last: TwccCleanPacket,
    pub(super) expected: u16,
}

impl TwccCleanRun {
    pub(super) fn proof(&self, now: u64) -> Option<TwccCleanProof> {
        let last = self.samples.back()?;
        // Observe at the actual last egress write, not time a delayed RTCP
        // report happened to arrive. No report can extend past this clock.
        if !last.nonempty || now.checked_sub(last.at)? > 450 {
            return None;
        }
        let recent = self
            .samples
            .iter()
            .skip(self.samples.len().saturating_sub(32))
            .filter(|row| row.nonempty && last.at.saturating_sub(row.at) <= 450);
        let first = recent.clone().next()?;
        let expected = u16::try_from(recent.count()).ok()?;
        (expected >= 8 && last.at.checked_sub(first.at)? >= 120).then_some(TwccCleanProof {
            source: self.source.clone(),
            stamp: self.stamp,
            revision: self.revision,
            last: last.clone(),
            expected,
        })
    }

    // Stronger recovery uses only unique nonempty primary packets written
    // strictly after the original adverse RR was received, including an
    // actual arrival acknowledged after the merged publisher RR was sent.
    // The existing 450ms V6 proof above still sees exactly its old suffix.
    pub(super) fn recovery_after(
        &self,
        held_serial: u32,
        held_at: u64,
        merged_at: u64,
        now: u64,
    ) -> Option<crate::e2ee_bridge::DownlinkRecoveryInterval> {
        let last = self.samples.back()?;
        let age_ms = u16::try_from(now.checked_sub(last.at)?).ok()?;
        if !last.nonempty || last.at <= merged_at || age_ms > 250 {
            return None;
        }
        let recent = self
            .samples
            .iter()
            .filter(|row| row.nonempty && row.at > held_at);
        let first = recent.clone().next()?;
        let mut previous = first.at;
        for row in recent.clone() {
            if row.at.checked_sub(previous)? > 100 {
                return None; // a transport stall or DTX cannot certify continuous speech
            }
            previous = row.at;
        }
        let expected = u16::try_from(recent.count()).ok()?;
        let duration_ms = u16::try_from(last.at.checked_sub(first.at)?).ok()?;
        (held_serial != 0 && expected >= 24 && (450..=800).contains(&duration_ms)).then_some(
            crate::e2ee_bridge::DownlinkRecoveryInterval {
                held_serial,
                expected,
                duration_ms,
                age_ms,
            },
        )
    }
}

impl TwccLedger {
    pub(super) fn reserve(
        &mut self,
        kind: RtpRouteKind,
        source: &Arc<RtpEndpoint>,
        stamp: LegStamp,
        packet: &webrtc::rtp::packet::Packet,
        at: u64,
    ) -> usize {
        self.next = self.next.wrapping_add(1);
        let ticket = self.next;
        let seq = twcc_seq(ticket);
        // Bounded one-peer ring. Remove old slots with deterministic replacement.
        self.entries
            .remove(&twcc_seq(ticket.wrapping_sub(TWCC_SLOTS)));
        let wire_bytes = u16::try_from(packet.payload.len().saturating_add(40)).unwrap_or(u16::MAX);
        self.entries.insert(
            seq,
            TwccEntry {
                ticket,
                at,
                tx_us: now_us(),
                wire_bytes,
                kind,
                source: Arc::downgrade(source),
                stamp,
                rtp_seq: packet.header.sequence_number,
                nonempty: !packet.payload.is_empty(),
                wire: false,
                accepted: false,
                primary_revision: None,
            },
        );
        ticket
    }

    pub(super) fn mark_primary(&mut self, ticket: usize, revision: Option<u64>) {
        if let Some(row) = self.entries.get_mut(&twcc_seq(ticket))
            && row.ticket == ticket
        {
            row.primary_revision = revision;
        }
    }

    pub(super) fn observe_clean_audio(&mut self, row: &TwccEntry, received: bool) {
        if row.kind != RtpRouteKind::Audio {
            return;
        }
        // A duplicate/repair can demonstrate transport only; it is not a
        // new independently received media sample. Fail closed on loss.
        let Some(revision) = row.primary_revision.filter(|_| received) else {
            self.clean_audio = None;
            return;
        };
        let step = |run: &TwccCleanRun| {
            run.source.ptr_eq(&row.source)
                && run.stamp == row.stamp
                && run.revision == revision
                && run.samples.back().is_some_and(|last| {
                    last.seq.wrapping_add(1) == row.rtp_seq
                        && row.at >= last.at
                        && row.at - last.at <= 450
                        && row.ticket.wrapping_sub(last.ticket) < usize::MAX / 2
                        && row.ticket != last.ticket
                })
        };
        if !self.clean_audio.as_ref().is_some_and(step) {
            self.clean_audio = Some(TwccCleanRun {
                source: row.source.clone(),
                stamp: row.stamp,
                revision,
                samples: VecDeque::new(),
            });
        }
        let run = self.clean_audio.as_mut().expect("run just allocated");
        run.samples.push_back(TwccCleanPacket {
            ticket: row.ticket,
            seq: row.rtp_seq,
            at: row.at,
            nonempty: row.nonempty,
        });
        while run.samples.len() > 64
            || run
                .samples
                .front()
                .is_some_and(|first| row.at.saturating_sub(first.at) > 800)
        {
            run.samples.pop_front();
        }
    }

    #[cfg(test)]
    pub(super) fn mark_wire(&mut self, ticket: usize, seq: u16) {
        if let Some(row) = self.entries.get_mut(&twcc_seq(ticket))
            && row.ticket == ticket
            && row.rtp_seq == seq
        {
            row.wire = true;
        }
    }

    pub(super) fn mark_wire_timed(&mut self, ticket: usize, seq: u16, tx_us: u64, wire_bytes: u16) {
        if let Some(row) = self.entries.get_mut(&twcc_seq(ticket))
            && row.ticket == ticket
            && row.rtp_seq == seq
        {
            row.wire = true;
            row.tx_us = tx_us;
            row.wire_bytes = wire_bytes;
        }
    }

    pub(super) fn complete(&mut self, ticket: usize, accepted: bool) {
        if let Some(row) = self.entries.get_mut(&twcc_seq(ticket))
            && row.ticket == ticket
        {
            row.accepted = accepted;
        }
    }

    pub(super) fn accept_report(&mut self, report: &TransportLayerCc, at: u64) -> bool {
        // Reject repeated/out-of-order report identity independently of slot reuse.
        if report.reference_time > 0xFF_FFFF {
            return false;
        }
        if self.feedback_watermark.is_some_and(|(count, time)| {
            let step = report.fb_pkt_count.wrapping_sub(count);
            let clock = report.reference_time.wrapping_sub(time) & 0xFF_FFFF;
            step == 0 || step >= 128 || clock >= 0x80_0000
        }) {
            return false;
        }
        let has_current = (0..report.packet_status_count).any(|i| {
            self.entries
                .get(&report.base_sequence_number.wrapping_add(i))
                .is_some_and(|row| {
                    row.wire
                        && row.accepted
                        && at.checked_sub(row.at).is_some_and(|age| age <= TWCC_TTL_MS)
                })
        });
        if !has_current && self.feedback_watermark.is_some() {
            self.clean_audio = None;
        }
        if has_current {
            if self
                .feedback_watermark
                .is_some_and(|(count, _)| report.fb_pkt_count.wrapping_sub(count) != 1)
            {
                self.clean_audio = None;
            }
            self.feedback_watermark = Some((report.fb_pkt_count, report.reference_time));
        }
        has_current
    }

    pub(super) fn take(&mut self, seq: u16, at: u64) -> Option<TwccEntry> {
        let row = self.entries.remove(&seq)?;
        (row.wire && row.accepted && at.checked_sub(row.at).is_some_and(|age| age <= TWCC_TTL_MS))
            .then_some(row)
    }
}

pub(super) fn twcc_seq(ticket: usize) -> u16 {
    u16::try_from(ticket & usize::from(u16::MAX)).unwrap_or_default()
}

pub(super) fn twcc_packet_events(report: &TransportLayerCc) -> Option<Vec<Option<i64>>> {
    let count = usize::from(report.packet_status_count);
    if count == 0 || count > TWCC_SLOTS {
        return None;
    }
    let mut events = Vec::with_capacity(count);
    let mut deltas = report.recv_deltas.iter();
    let mut cum_delta_us: i64 = 0;
    for chunk in &report.packet_chunks {
        let symbols = match chunk {
            PacketStatusChunk::RunLengthChunk(row) => {
                let size = usize::from(row.run_length);
                if size == 0 || size > count - events.len() {
                    return None;
                }
                vec![row.packet_status_symbol; size]
            }
            PacketStatusChunk::StatusVectorChunk(row) => {
                use rtcp::transport_feedbacks::transport_layer_cc::SymbolSizeTypeTcc;
                let maximum = if row.symbol_size == SymbolSizeTypeTcc::OneBit {
                    14
                } else {
                    7
                };
                if row.symbol_list.len() != maximum {
                    return None;
                }
                let size = (count - events.len()).min(row.symbol_list.len());
                if size == 0 {
                    return None;
                }
                row.symbol_list[..size].to_vec()
            }
        };
        for symbol in symbols {
            let event = match symbol {
                SymbolTypeTcc::PacketNotReceived => None,
                SymbolTypeTcc::PacketReceivedSmallDelta
                | SymbolTypeTcc::PacketReceivedLargeDelta => {
                    let delta = deltas.next()?;
                    if delta.type_tcc_packet != symbol {
                        return None;
                    }
                    cum_delta_us = cum_delta_us.saturating_add(delta.delta);
                    Some(cum_delta_us)
                }
                SymbolTypeTcc::PacketReceivedWithoutDelta => return None,
            };
            events.push(event);
        }
    }
    (events.len() == count && deltas.next().is_none()).then_some(events)
}

#[cfg(test)]
pub(super) fn twcc_statuses(report: &TransportLayerCc) -> Option<Vec<bool>> {
    twcc_packet_events(report).map(|ev| ev.into_iter().map(|e| e.is_some()).collect())
}

#[derive(Default)]
pub(super) struct CompoundNackEvidence {
    pub(super) sequences: HashSet<u16>,
    pub(super) truncated: bool,
}

impl CompoundNackEvidence {
    pub(super) fn from_packets(packets: &[Box<dyn rtcp::packet::Packet + Send + Sync>]) -> Self {
        let mut evidence = Self::default();
        for (i, seq) in packets
            .iter()
            .filter_map(|packet| packet.as_any().downcast_ref::<TransportLayerNack>())
            .flat_map(|nack| {
                nack.nacks.iter().flat_map(
                    webrtc::rtcp::transport_feedbacks::transport_layer_nack::NackPair::packet_list,
                )
            })
            .enumerate()
        {
            if i >= TWCC_SLOTS {
                evidence.truncated = true;
                break;
            }
            evidence.sequences.insert(seq);
        }
        evidence
    }
    pub(super) fn overlaps(&self, seq: u16) -> bool {
        self.truncated || self.sequences.contains(&seq)
    }
}

#[derive(Default)]
pub(super) struct TwccObservation {
    pub(super) audio_repair: Option<TwccEntry>,
    pub(super) video_repairs: Vec<TwccEntry>,
}

pub(super) fn observe_subscriber_twcc(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    report: &TransportLayerCc,
    arrived_at: u64,
    compound_nacks: &CompoundNackEvidence,
) -> TwccObservation {
    observe_subscriber_twcc_with_context(
        subscriber,
        endpoint,
        report,
        now_ms(),
        arrived_at,
        compound_nacks,
    )
}
#[cfg(test)]
pub(super) fn observe_subscriber_twcc_at(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    report: &TransportLayerCc,
    now: u64,
) -> Option<TwccEntry> {
    observe_subscriber_twcc_with_context(
        subscriber,
        endpoint,
        report,
        now,
        now,
        &CompoundNackEvidence::default(),
    )
    .audio_repair
}
fn record_current_camera_twcc_timing(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    row: &TwccEntry,
    received: bool,
    arrived_at: u64,
    compound_nacks: &CompoundNackEvidence,
) -> bool {
    let current = row.source.upgrade().is_some_and(|source| {
        endpoint
            .video_history
            .lock()
            .ok()
            .is_some_and(|mut history| {
                let authorized = history.publisher(endpoint).is_some_and(|(id, owner)| {
                    Arc::ptr_eq(&source, &owner)
                        && valid_history_leg(
                            &history,
                            (&id, &owner),
                            (subscriber, endpoint),
                            row.kind,
                            row.stamp,
                        )
                });
                authorized
                    && history.observe_video_twcc_timing(
                        row,
                        received,
                        arrived_at,
                        compound_nacks.overlaps(row.rtp_seq),
                    )
            })
    });
    if !current {
        RTP_TWCC_VIDEO_UNPROVEN.fetch_add(1, Ordering::Relaxed);
    }
    current
}

fn take_report_entries(
    ledger: &mut TwccLedger,
    report: &TransportLayerCc,
    events: Vec<Option<i64>>,
    now: u64,
) -> Vec<(TwccEntry, bool, Option<i64>)> {
    if !ledger.accept_report(report, now) {
        return Vec::new();
    }
    events
        .into_iter()
        .enumerate()
        .filter_map(|(i, event)| {
            let offset = u16::try_from(i).ok()?;
            let Some(entry) = ledger.take(report.base_sequence_number.wrapping_add(offset), now)
            else {
                ledger.clean_audio = None;
                return None;
            };
            let received = event.is_some();
            ledger.observe_clean_audio(&entry, received);
            Some((entry, received, event))
        })
        .collect()
}

struct ProvenCongestionSample {
    source: Weak<RtpEndpoint>,
    leg: TransportLegKey,
    tx_us: u64,
    wire_bytes: u16,
    is_audio: bool,
    event: Option<i64>,
}

fn proven_congestion_sample(entry: &TwccEntry, event: Option<i64>) -> ProvenCongestionSample {
    ProvenCongestionSample {
        source: entry.source.clone(),
        leg: (entry.stamp.generations, entry.stamp.epoch),
        tx_us: entry.tx_us,
        wire_bytes: entry.wire_bytes,
        is_audio: entry.kind == RtpRouteKind::Audio,
        event,
    }
}

/// Feed the downlink estimator only packets whose current history leg could
/// be proven. A TWCC miss that history marks unproven is not downlink loss:
/// the handover matrix showed those misses outnumber the relay's real drops
/// and trip the loss gate while the queue is empty.
fn observe_proven_congestion(
    ledger: &mut TwccLedger,
    report: &TransportLayerCc,
    proven: &[ProvenCongestionSample],
    now: u64,
) {
    let mut congestion_events: Vec<(u64, u16, bool, Option<i64>)> = Vec::new();
    let mut congestion_leg: Option<TransportLegKey> = None;
    let mut congestion_source: Option<Weak<RtpEndpoint>> = None;
    for sample in proven {
        if congestion_leg.is_none() {
            congestion_leg = Some(sample.leg);
        }
        if congestion_leg == Some(sample.leg) {
            if congestion_source.is_none() {
                congestion_source = Some(sample.source.clone());
            }
            congestion_events.push((
                sample.tx_us,
                sample.wire_bytes,
                sample.is_audio,
                sample.event,
            ));
        }
    }
    if let Some(leg) = congestion_leg
        && !congestion_events.is_empty()
        && ledger
            .congestion
            .observe_report(leg, report.reference_time, &congestion_events, now)
        && let Some(publisher) = congestion_source.and_then(|w| w.upgrade())
    {
        publisher.audio_report_ready.notify_one();
    }
}

pub(super) fn observe_subscriber_twcc_with_context(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    report: &TransportLayerCc,
    now: u64,
    arrived_at: u64,
    compound_nacks: &CompoundNackEvidence,
) -> TwccObservation {
    let Some(ledger) = endpoint.twcc.as_ref() else {
        return TwccObservation::default();
    };
    let Some(events) = twcc_packet_events(report) else {
        if let Ok(mut ledger) = ledger.lock() {
            ledger.clean_audio = None;
        }
        return TwccObservation::default();
    };
    RTP_TWCC_REPORTS.fetch_add(1, Ordering::Relaxed);
    let entries = ledger
        .lock()
        .ok()
        .map(|mut ledger| take_report_entries(&mut ledger, report, events, now))
        .unwrap_or_default();
    let mut candidate: Option<TwccEntry> = None;
    let mut video_repairs: Vec<TwccEntry> = Vec::new();
    let mut proven_congestion: Vec<ProvenCongestionSample> = Vec::new();
    for (row, received, event) in entries {
        if row.kind == RtpRouteKind::Video && row.nonempty {
            let current = record_current_camera_twcc_timing(
                subscriber,
                endpoint,
                &row,
                received,
                arrived_at,
                compound_nacks,
            );
            if current {
                proven_congestion.push(proven_congestion_sample(&row, event));
            }
            if current
                && !received
                && !compound_nacks.overlaps(row.rtp_seq)
                && video_repairs.len() < RTP_VIDEO_TWCC_REPAIR_MAX_PER_REPORT
                && now
                    .checked_sub(row.at)
                    .is_some_and(|age| age <= RTP_VIDEO_TWCC_REPAIR_MAX_AGE_MS)
            {
                video_repairs.push(row);
            }
            continue;
        }
        if row.kind != RtpRouteKind::Audio || !row.nonempty {
            continue;
        }
        let Some(source) = row.source.upgrade() else {
            continue;
        };
        let current = endpoint.audio_history.lock().ok().is_some_and(|history| {
            history.publisher(endpoint).is_some_and(|(id, owner)| {
                Arc::ptr_eq(&source, &owner)
                    && valid_history_leg(
                        &history,
                        (&id, &owner),
                        (subscriber, endpoint),
                        row.kind,
                        row.stamp,
                    )
            })
        });
        if current {
            proven_congestion.push(proven_congestion_sample(&row, event));
        }
        let metric = if !current {
            &RTP_TWCC_STALE
        } else if received {
            &RTP_TWCC_AUDIO_RECEIVED
        } else {
            &RTP_TWCC_AUDIO_LOST
        };
        metric.fetch_add(1, Ordering::Relaxed);
        if current
            && !received
            && row.primary_revision.is_some()
            && now
                .checked_sub(row.at)
                .is_some_and(|age| age <= RTP_SPEECH_REPAIR_MAX_AGE_MS)
            && candidate.as_ref().is_none_or(|prior| row.at >= prior.at)
        {
            candidate = Some(row);
        }
    }
    if !proven_congestion.is_empty()
        && let Ok(mut ledger) = ledger.lock()
    {
        observe_proven_congestion(&mut ledger, report, &proven_congestion, now);
    }
    TwccObservation {
        audio_repair: candidate,
        video_repairs,
    }
}

pub(super) async fn write_subscriber_rtp(
    kind: RtpRouteKind,
    policy: SubscriberWritePolicy,
    local: &TrackLocalStaticRTP,
    packet: &webrtc::rtp::packet::Packet,
    source: Option<(&Arc<RtpEndpoint>, Option<u64>)>,
    endpoint: &Arc<RtpEndpoint>,
    stamp: LegStamp,
) -> RtpWriteOutcome {
    let now = now_ms();
    if kind == RtpRouteKind::Video
        && let Some(ledger) = endpoint.twcc.as_ref()
        && ledger.lock().ok().is_some_and(|l| {
            l.congestion
                .should_pause_video((stamp.generations, stamp.epoch), now)
        })
    {
        return RtpWriteOutcome {
            accepted: true,
            transmitted: false,
            timed_out: false,
            twcc_ticket: None,
        };
    }
    let ticket = source
        .zip(endpoint.twcc.as_ref())
        .and_then(|((source, revision), ledger)| {
            ledger.lock().ok().map(|mut ledger| {
                let ticket = ledger.reserve(kind, source, stamp, packet, now);
                ledger.mark_primary(ticket, revision);
                ticket
            })
        });
    if let Some(ticket) = ticket {
        let attributes = webrtc::interceptor::Attributes::from([(TWCC_TICKET, ticket)]);
        let extension = HeaderExtension::TransportCc(TransportCcExtension {
            transport_sequence: twcc_seq(ticket),
        });
        let mut outcome = subscriber_media_write(
            kind,
            policy,
            local.write_rtp_with_extensions_attributes(packet, &[extension], &attributes),
        )
        .await;
        if let Some(ledger) = &endpoint.twcc
            && let Ok(mut ledger) = ledger.lock()
        {
            ledger.complete(ticket, outcome.transmitted);
        }
        if outcome.transmitted {
            outcome.twcc_ticket = Some(ticket);
        }
        outcome
    } else {
        subscriber_media_write(kind, policy, local.write_rtp(packet)).await
    }
}

pub(super) struct TwccWireWriter {
    pub(super) inner: RtpWriterArc,
    pub(super) feedback: AudioDownlinkFeedback,
    pub(super) ext: u8,
}

impl webrtc::interceptor::RTPWriter for TwccWireWriter {
    fn write<'a, 'b, 'c, 'async_trait>(
        &'a self,
        packet: &'b webrtc::rtp::packet::Packet,
        attributes: &'c webrtc::interceptor::Attributes,
    ) -> BoxedFuture<'async_trait, InterceptorResult<usize>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let result = self.inner.write(packet, attributes).await;
            if let Ok(bytes) = &result
                && *bytes > 0
                && let Some(ticket) = attributes.get(&TWCC_TICKET).copied()
                && packet
                    .header
                    .get_extension(self.ext)
                    .is_some_and(|ext_bytes| ext_bytes.as_ref() == twcc_seq(ticket).to_be_bytes())
                && let Some((_, weak)) = self.feedback.0.get()
                && let Some(endpoint) = weak.upgrade()
                && let Some(ledger) = &endpoint.twcc
                && let Ok(mut ledger) = ledger.lock()
            {
                let wire_bytes = u16::try_from(bytes.saturating_add(28)).unwrap_or(u16::MAX);
                ledger.mark_wire_timed(ticket, packet.header.sequence_number, now_us(), wire_bytes);
                RTP_TWCC_WRITTEN.fetch_add(1, Ordering::Relaxed);
            }
            result
        })
    }
}

/// The exact actual TWCC loss is only a request to retransmit existing
/// authorized ciphertext, not a new loss/clean/playout authority. Ordinary
/// NACK/PLI has already had its turn on this RTCP read.
pub(super) fn select_current_twcc_audio_repair(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    row: &TwccEntry,
    now: u64,
) -> Option<(String, Arc<RtpEndpoint>, webrtc::rtp::packet::Packet)> {
    let source = row.source.upgrade()?;
    let kind = RtpRouteKind::Audio;
    let (id, owner) = {
        let history = endpoint.audio_history.lock().ok()?;
        let (id, owner) = history.publisher(endpoint)?;
        if !Arc::ptr_eq(&source, &owner)
            || row.primary_revision
                != Some(
                    source
                        .audio_feedback
                        .binding_revision
                        .load(Ordering::Acquire),
                )
            || !valid_history_leg(
                &history,
                (&id, &owner),
                (subscriber, endpoint),
                kind,
                row.stamp,
            )
        {
            return None;
        }
        (id, owner)
    };
    // Read publisher loss only after the subscriber history lock is released.
    // `transmitted_audio_provenance` takes those mutexes in the opposite order.
    let downlink_congested = super::feedback::subscriber_loss_at_least_for_stamp(
        (&id, &owner),
        (subscriber, endpoint),
        kind,
        row.stamp,
        super::history::RTP_AUDIO_REPAIR_CONGESTED_LOSS_FRACTION,
        now,
    );
    let mut history = endpoint.audio_history.lock().ok()?;
    let (current_id, current_owner) = history.publisher(endpoint)?;
    if current_id != id
        || !Arc::ptr_eq(&current_owner, &owner)
        || !Arc::ptr_eq(&source, &current_owner)
        || row.primary_revision
            != Some(
                source
                    .audio_feedback
                    .binding_revision
                    .load(Ordering::Acquire),
            )
        || !valid_history_leg(
            &history,
            (&current_id, &current_owner),
            (subscriber, endpoint),
            kind,
            row.stamp,
        )
    {
        return None;
    }
    let packet = history.select_twcc_audio_repair(row, now, downlink_congested)?;
    Some((id, source, packet))
}

pub(super) async fn serve_twcc_audio_repair(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    row: &TwccEntry,
) {
    let kind = RtpRouteKind::Audio;
    if endpoint.egress_admission(kind) != EgressAdmission::Ready {
        return;
    }
    let deadline = tokio::time::Instant::now() + RTP_SPEECH_REPAIR_BATCH_TIMEOUT;
    let Some((id, source, packet)) =
        select_current_twcc_audio_repair(subscriber, endpoint, row, now_ms())
    else {
        return;
    };
    let flow = &endpoint.flow[kind.index()].repair;
    flow.record_selection(RtpRepairCounters {
        selected: 1,
        ..Default::default()
    });
    RTP_TWCC_AUDIO_REPAIR_SELECTED.fetch_add(1, Ordering::Relaxed);
    if write_subscriber_repair(
        (&id, &source),
        (subscriber, endpoint),
        kind,
        row.stamp,
        &packet,
        Some(deadline),
        Some(row),
    )
    .await
        == Some(true)
    {
        RTP_TWCC_AUDIO_REPAIR_WRITTEN.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) fn select_current_twcc_video_repair(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    row: &TwccEntry,
    now: u64,
) -> Option<(String, Arc<RtpEndpoint>, webrtc::rtp::packet::Packet)> {
    let source = row.source.upgrade()?;
    let kind = RtpRouteKind::Video;
    let mut history = endpoint.video_history.lock().ok()?;
    let (id, owner) = history.publisher(endpoint)?;
    if !Arc::ptr_eq(&source, &owner)
        || !valid_history_leg(
            &history,
            (&id, &owner),
            (subscriber, endpoint),
            kind,
            row.stamp,
        )
    {
        return None;
    }
    let restart = endpoint.last_ice_restart_ms.load(Ordering::Relaxed);
    let packet = history.select_twcc_video_repair(row, now, restart)?;
    Some((id, source, packet))
}

pub(super) async fn serve_twcc_video_repair(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    rows: &[TwccEntry],
) {
    let kind = RtpRouteKind::Video;
    if endpoint.egress_admission(kind) != EgressAdmission::Ready {
        return;
    }
    let deadline = tokio::time::Instant::now() + RTP_VISUAL_REPAIR_BATCH_TIMEOUT;
    let flow = &endpoint.flow[kind.index()].repair;
    for row in rows.iter().take(RTP_VIDEO_TWCC_REPAIR_MAX_PER_REPORT) {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        let Some((id, source, packet)) =
            select_current_twcc_video_repair(subscriber, endpoint, row, now_ms())
        else {
            continue;
        };
        flow.record_selection(RtpRepairCounters {
            selected: 1,
            ..Default::default()
        });
        RTP_TWCC_VIDEO_REPAIR_SELECTED.fetch_add(1, Ordering::Relaxed);
        if write_subscriber_repair(
            (&id, &source),
            (subscriber, endpoint),
            kind,
            row.stamp,
            &packet,
            Some(deadline),
            Some(row),
        )
        .await
            == Some(true)
        {
            RTP_TWCC_VIDEO_REPAIR_WRITTEN.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod congestion_tests {
    use super::*;

    fn stamp(generation: u64) -> TransportLegKey {
        ((generation, 1), (1, 1))
    }

    #[test]
    fn downlink_congestion_estimates_bottleneck_capacity_and_recovers() {
        let mut est = DownlinkCongestionEstimator::default();
        let leg = stamp(1);
        let base_events: Vec<_> = (0..5_u64)
            .map(|i| {
                (
                    1_000_000 + i * 20_000,
                    200_u16,
                    true,
                    Some((i * 20_000).cast_signed()),
                )
            })
            .collect();
        assert!(!est.observe_report(leg, 16, &base_events, 1_000));
        assert!(est.snapshot(leg, 1_000).is_none());

        let mut q_events = Vec::new();
        for i in 0..10_u64 {
            let tx_us = 1_200_000 + i * 20_000;
            let rx_delta = (200_000 + 80_000 + i * 25_000).cast_signed();
            q_events.push((tx_us, 200_u16, true, Some(rx_delta)));
        }
        assert!(est.observe_report(leg, 16, &q_events, 1_450));
        let snap = est.snapshot(leg, 1_450).expect("congestion cap expected");
        assert!(snap.queue_delay_ms >= 80, "queue={}", snap.queue_delay_ms);
        assert!(
            (45_000..=66_000).contains(&snap.cap_bps),
            "cap_bps={} should track ~64k drain rate",
            snap.cap_bps
        );

        let new_leg = stamp(2);
        assert!(est.snapshot(new_leg, 1_450).is_none());

        for step in 1..=14_u64 {
            let t = 1_450 + step * 1_000;
            let clean: Vec<_> = (0..5_u64)
                .map(|i| {
                    let tx_us = t * 1_000 + i * 20_000;
                    let rx_delta = ((t - 1_000) * 1_000 + i * 20_000).cast_signed();
                    (tx_us, 200_u16, true, Some(rx_delta))
                })
                .collect();
            est.observe_report(leg, 16, &clean, t);
        }
        assert!(
            est.snapshot(leg, 15_450).is_none(),
            "cap should clear after clean recovery"
        );
    }

    #[test]
    fn alr_leg_recovers_without_deadlock_and_pauses_video_from_audio_wire() {
        let mut est = DownlinkCongestionEstimator::default();
        let leg = ((1, 2), (3, 4));
        let base: Vec<_> = (0..6_u64)
            .map(|i| (i * 20_000, 220_u16, true, Some((i * 20_000).cast_signed())))
            .collect();
        assert!(!est.observe_report(leg, 10, &base, 1_000));

        let cong: Vec<_> = (0..8_u64)
            .map(|i| {
                (
                    200_000 + i * 20_000,
                    200_u16,
                    true,
                    Some((300_000 + i * 25_000).cast_signed()),
                )
            })
            .collect();
        assert!(est.observe_report(leg, 10, &cong, 1_400));
        let snap = est.snapshot(leg, 1_450).expect("cap expected");
        assert!(snap.cap_bps < 64_000);
        // Live audio wire (~64 kbps) + MIN_VIDEO_LAYER_WIRE_BPS (20k) = 84k > cap -> video paused
        assert!(est.should_pause_video(leg, 1_450));

        // App-limited clean 60 ms audio (~32 kbps = 240 B / 60 ms) for 8 s -> must NOT deadlock
        for step in 0..8_u64 {
            let t = 2_000 + step * 1_000;
            let clean: Vec<_> = (0..5_u64)
                .map(|i| {
                    let tx = 1_000_000 + step * 1_000_000 + i * 60_000;
                    (tx, 240_u16, true, Some(tx.cast_signed()))
                })
                .collect();
            est.observe_report(leg, 10, &clean, t);
        }
        let recovered = est.snapshot(leg, 9_100).map(|r| r.cap_bps);
        assert!(
            recovered.is_none() || recovered.unwrap() > 80_000,
            "ALR leg must recover past 80k: {recovered:?}"
        );
    }

    fn spaced_loss_events(
        start_tx_us: u64,
        count: u64,
        loss_pct: u64,
        delay_us: i64,
        seen: &mut u64,
        dropped: &mut u64,
    ) -> Vec<(u64, u16, bool, Option<i64>)> {
        (0..count)
            .map(|i| {
                *seen += 1;
                let wanted = (*seen * loss_pct + 50) / 100;
                let drop = wanted > *dropped;
                *dropped += u64::from(drop);
                let tx = start_tx_us + i * 60_000;
                let event = if drop {
                    None
                } else {
                    Some(i64::try_from(tx).unwrap() + delay_us)
                };
                (tx, 240_u16, true, event)
            })
            .collect()
    }

    #[test]
    fn handover_random_loss_does_not_collapse_cap_or_pause_video() {
        let mut est = DownlinkCongestionEstimator::default();
        let leg = stamp(7);
        let mut seen = 0_u64;
        let mut dropped = 0_u64;
        // 5% spaced loss and a flat 90 ms one-way delay, the udp-5-180 shape.
        // The delay is present from the first packet, so queue delay stays near 0.
        for step in 0..40_u64 {
            let now = 1_000 + step * 300;
            let events = spaced_loss_events(step * 300_000, 5, 5, 90_000, &mut seen, &mut dropped);
            est.observe_report(leg, 16, &events, now);
            assert!(
                est.snapshot(leg, now).is_none(),
                "5% random loss collapsed the cap at step {step}: {:?}",
                est.snapshot(leg, now)
            );
            assert!(
                !est.should_pause_video(leg, now),
                "5% random loss paused video at step {step}"
            );
        }
        assert!(
            dropped * 100 / seen >= 4,
            "loss schedule produced too few drops"
        );
    }

    #[test]
    fn sustained_high_twcc_loss_still_caps_the_leg() {
        let mut est = DownlinkCongestionEstimator::default();
        let leg = stamp(8);
        let mut seen = 0_u64;
        let mut dropped = 0_u64;
        let mut capped = false;
        for step in 0..30_u64 {
            let now = 1_000 + step * 300;
            let events = spaced_loss_events(step * 300_000, 5, 20, 10_000, &mut seen, &mut dropped);
            est.observe_report(leg, 16, &events, now);
            if est.snapshot(leg, now).is_some() {
                capped = true;
                break;
            }
        }
        assert!(capped, "20% TWCC loss never set a downlink cap");
    }
}
