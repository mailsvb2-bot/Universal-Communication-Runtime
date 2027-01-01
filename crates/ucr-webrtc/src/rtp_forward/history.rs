use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, Weak, atomic::Ordering},
    time::{Duration, Instant},
};

use webrtc::rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack;
use webrtc::util::MarshalSize as _;

use super::{
    LegStamp, RTP_AUDIO_RR_PADDING_END, RTP_AUDIO_RR_PADDING_PROVED, RTP_RESENT_PACKETS,
    RTP_SPEECH_REPAIR_INTERVAL_MS, RTP_SPEECH_REPAIR_MAX_AGE_MS, RTP_SUBSCRIBER_NACKED,
    RTP_TWCC_VIDEO_LOSS_COMPOUND_NACK, RTP_TWCC_VIDEO_LOSS_PENDING_AGE_MAX_MS,
    RTP_TWCC_VIDEO_LOSS_PENDING_NACK, RTP_TWCC_VIDEO_LOSS_PRIOR_NACK, RTP_TWCC_VIDEO_LOST,
    RTP_TWCC_VIDEO_NACK_AFTER_TWCC, RTP_TWCC_VIDEO_NACK_LEAD_GE50_MS,
    RTP_TWCC_VIDEO_NACK_LEAD_MAX_MS, RTP_TWCC_VIDEO_RECEIVED, RTP_UNRECOVERABLE_GAPS,
    RTP_VIDEO_GAP_SEQS, RTP_VIDEO_LATE_PACKETS, RTP_VIDEO_TWCC_REPAIR_MAX_AGE_MS,
    RTP_VISUAL_REPAIR_BATCH_TIMEOUT, RtpEndpoint, RtpRepairCounters, RtpRouteKind, RtpWriteOutcome,
    SubscriberWritePolicy, authorize_packet_egress, charge_route, endpoint_is_current,
    feedback::{extend_sequence, subscriber_loss_at_least, subscriber_loss_at_least_for_stamp},
    now_ms, request_keyframe, route_allowed,
    twcc::{TWCC_TTL_MS, TwccEntry, write_subscriber_rtp},
};

/// RFC 7741 TID and Y (layer-sync). The Y bit proves a frame only
/// depends on the base layer; a custom TID extension alone cannot prove this.
fn vp8_temporal_descriptor(payload: &[u8]) -> Option<(u8, bool)> {
    let ext = *payload.get(1)?;
    if payload[0] & 0x80 == 0 || ext & 0x20 == 0 {
        return None;
    }
    let mut at = 2;
    if ext & 0x80 != 0 {
        at += if payload.get(at)? & 0x80 == 0 { 1 } else { 2 };
    }
    at += usize::from(ext & 0x40 != 0);
    let layer = *payload.get(at)?;
    let tid = layer >> 6;
    (tid <= 2).then_some((tid, layer & 0x20 != 0))
}

pub(super) fn vp8_temporal_layer(payload: &[u8]) -> Option<u8> {
    vp8_temporal_descriptor(payload).map(|(tid, _)| tid)
}

pub(super) fn temporal_layer(packet: &webrtc::rtp::packet::Packet, id: Option<u8>) -> Option<u8> {
    if let Some(value) = id.and_then(|id| packet.header.get_extension(id)) {
        return match value.as_ref() {
            [tid @ 0..=2] => Some(*tid),
            _ => None,
        };
    }
    vp8_temporal_layer(&packet.payload)
}

fn subscriber_max_temporal_layer(
    publisher: (&str, &Arc<RtpEndpoint>),
    viewer: (&str, &Arc<RtpEndpoint>),
    now: u64,
) -> u8 {
    // The RTCP fraction is in 1/256 units. Decisions are per current,
    // authorized leg. A viewer cannot reduce another viewer's frame rate.
    if subscriber_loss_at_least(publisher, viewer, RtpRouteKind::Video, 13, now) {
        0
    } else if subscriber_loss_at_least(publisher, viewer, RtpRouteKind::Video, 6, now) {
        1
    } else {
        2
    }
}

fn keyframe_packet_pacing_delay(
    kind: RtpRouteKind,
    packet_index_in_frame: usize,
    total_packets_in_frame: usize,
) -> Option<Duration> {
    if !kind.is_video() || total_packets_in_frame <= 8 || packet_index_in_frame < 2 {
        return None;
    }
    Some(Duration::from_millis(
        (packet_index_in_frame / 2).min(25) as u64
    ))
}

#[derive(Default)]
pub(super) struct KeyframePacer {
    pub(super) frame: Option<(u32, u16, Instant)>,
}

impl KeyframePacer {
    // No lookahead or payload buffering. The ninth packet proves this is a
    // large frame. Deadlines are relative to the first arrival, never additive.
    pub(super) fn deadline(
        &mut self,
        kind: RtpRouteKind,
        packet: &webrtc::rtp::packet::Packet,
        now: Instant,
    ) -> Option<Instant> {
        if !kind.is_video() || packet.payload.is_empty() {
            return None;
        }
        let header = &packet.header;
        if let Some(offset) = vp8_frame_start_payload_offset(&packet.payload) {
            self.frame = (packet.payload[offset] & 1 == 0).then_some((
                header.timestamp,
                header.sequence_number,
                now,
            ));
        }
        let (timestamp, first, start) = self.frame?;
        if timestamp != header.timestamp {
            return None;
        }
        let index = usize::from(header.sequence_number.wrapping_sub(first));
        if header.marker {
            self.frame = None;
        }
        if index >= 0x8000 {
            return None;
        }
        let due = start + keyframe_packet_pacing_delay(kind, index, index + 1)?;
        (due > now).then_some(due)
    }
}

pub(super) const TEMPORAL_OFFSET_HISTORY_CAP: usize = 128;

#[derive(Default)]
pub(super) struct TemporalSelection {
    stream: Option<u32>,
    // Keep an admitted/omitted frame decision across delayed packet repairs.
    // The recent ring is per publisher stream, never shared across epochs.
    frames: VecDeque<(u32, bool)>,
    // The target may rise immediately, but the decodable ceiling may only
    // rise at a verified forward switching point, never from a delayed repair.
    active_ceiling: Option<u8>,
    newest_frame: Option<u32>,
}

impl TemporalSelection {
    pub(super) fn admit(
        &mut self,
        packet: &webrtc::rtp::packet::Packet,
        tid: Option<u8>,
        ceiling: u8,
        numbering: &mut LegNumbering,
    ) -> bool {
        let header = &packet.header;
        let seq = header.sequence_number;
        if self.stream != Some(header.ssrc) {
            self.stream = Some(header.ssrc);
            self.frames.clear();
            self.active_ceiling = None;
            self.newest_frame = None;
        }
        let current_stream = numbering.stream == Some(header.ssrc);
        // A compressed packet has no subscriber sequence of its own.
        // Retired offset history is likewise not safe to map speculatively.
        if current_stream && numbering.map_seq(seq).is_none() {
            return false;
        }
        let keep = if let Some((_, keep)) = self
            .frames
            .iter()
            .rev()
            .find(|(ts, _)| *ts == header.timestamp)
        {
            *keep
        } else {
            let is_new = self
                .newest_frame
                .is_none_or(|last| header.timestamp.wrapping_sub(last).cast_signed() > 0);
            let keep = if is_new {
                self.newest_frame = Some(header.timestamp);
                // A new route/SSRC has not received any enhancement
                // dependencies. Start base-only until a real switch point.
                let active = self.active_ceiling.get_or_insert(0);
                if let Some(layer) = tid {
                    *active = (*active).min(ceiling);
                    // Parse only the already clear first packet header. A
                    // missing/contradictory Y flag or non-start fragment is
                    // never a switching proof. A keyframe refreshes all layers.
                    if let Some(offset) = vp8_frame_start_payload_offset(&packet.payload) {
                        if packet.payload[offset] & 1 == 0 && layer == 0 {
                            *active = ceiling;
                        } else if layer <= ceiling
                            && layer == active.saturating_add(1)
                            && vp8_temporal_descriptor(&packet.payload) == Some((layer, true))
                        {
                            *active = layer;
                        }
                    }
                    layer <= *active
                } else {
                    // A non-scalable VP8 keyframe is also a complete reference.
                    // No TID means no filtering decision for this payload.
                    if vp8_frame_start_payload_offset(&packet.payload)
                        .is_some_and(|offset| packet.payload[offset] & 1 == 0)
                    {
                        *active = ceiling;
                    }
                    true
                }
            } else {
                // A late base repair retains its original packet mapping. An
                // uncached enhancement repair cannot raise the current layer.
                tid.is_none_or(|layer| layer <= self.active_ceiling.unwrap_or(ceiling).min(ceiling))
            };
            if self.frames.len() == TEMPORAL_OFFSET_HISTORY_CAP {
                self.frames.pop_front();
            }
            self.frames.push_back((header.timestamp, keep));
            keep
        };
        if !keep && current_stream {
            numbering.record_omission(seq);
        }
        keep
    }
}

/// VP8 `PictureID` from the RFC 7741 payload descriptor (7 or 15 bit).
pub(super) fn vp8_picture_id(payload: &[u8]) -> Option<u16> {
    let first = *payload.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let ext = *payload.get(1)?;
    if ext & 0x80 == 0 {
        return None;
    }
    let high = *payload.get(2)?;
    if high & 0x80 == 0 {
        return Some(u16::from(high));
    }
    Some((u16::from(high & 0x7f) << 8) | u16::from(*payload.get(3)?))
}

/// Offset of the VP8 payload in the first packet of a frame, else `None`.
pub(super) fn vp8_frame_start_payload_offset(payload: &[u8]) -> Option<usize> {
    let first = *payload.first()?;
    if first & 0x10 == 0 || first & 0x0f != 0 {
        return None;
    }
    let mut offset = 1;
    if first & 0x80 != 0 {
        let ext = *payload.get(offset)?;
        offset += 1;
        if ext & 0x80 != 0 {
            let picture = *payload.get(offset)?;
            offset += if picture & 0x80 != 0 { 2 } else { 1 };
        }
        if ext & 0x40 != 0 {
            offset += 1;
        }
        if ext & 0x30 != 0 {
            offset += 1;
        }
    }
    (offset < payload.len()).then_some(offset)
}

/// Packets already forwarded on one subscriber leg, keyed by sequence number.
///
/// The SFU answers subscriber NACKs itself instead of webrtc-rs' generic
/// responder: forwarding a publisher retransmission (an OLDER sequence number)
/// through that responder rewinds its ring and erases every newer packet, so
/// later subscriber NACKs for them could never be served (measured: a few
/// unrecoverable packets per 20 s at 1 % loss, each freezing Chrome ~3 s until
/// its no-decodable-frame keyframe timeout). Here insertion order is
/// irrelevant: a slot is valid only for the exact sequence number it holds.
pub(super) struct PacketHistory {
    pub(super) slots: Vec<Option<SentPacket>>,
    expired_repair_at: u64,
    /// Requested by the subscriber but never forwarded: seq -> first request ms.
    pub(super) missing: HashMap<u16, u64>,
    /// A gap escalated to a fresh reference must not trigger repeated PLI
    /// merely because the same subscriber retransmits an old NACK.
    escalated_missing: HashMap<u16, u64>,
    /// Timer-only repair requires actual media egress and feedback from the
    /// same continuous transport epoch, not just a logically bound track.
    pub(super) media_egress_epoch: Option<(u64, u64)>,
    missing_epoch: Option<(u64, u64)>,
    /// Sequence numbers proven to carry no media (lost padding probes).
    padding_gaps: Vec<Option<u16>>,
    pub(super) owner: Option<(String, Weak<RtpEndpoint>)>,
    pub(super) generations: (u64, u64),
    /// Fence reports captured before a positively known no-write interval.
    pub(super) binding_revision: u64,
    /// A re-bound video leg must request a fresh reference frame once it can actually send.
    pub(super) reference_pending: bool,
    /// Subscriber-leg numbering, see [`LegNumbering`]. Survives `bind`.
    pub(super) numbering: LegNumbering,
    temporal: TemporalSelection,
    /// Highest independently observed RTCP report for this continuous leg.
    /// The receiver's sequence space does not reset on ICE or publisher rebind.
    pub(super) receiver_report_highest: Option<u32>,
    // Subscriber's own cumulative loss baseline, not the publisher's RR
    // counter. A retained boundary can identify a crossing, but it can
    // prove an interval only within the same egress epoch AND binding.
    receiver_interval_baseline: Option<ReceiverIntervalBaseline>,
    // Last actually attempted slot on the retired binding. An RR spanning
    // this boundary is positive evidence of mixed-route accounting.
    retired_receiver_end: Option<u32>,
    // Keep the subscriber's extended transmitted/attempted sequence space
    // across a leg reset, just as numbering survives. A low 16-bit slot
    // alone must never certify a padding interval from a different cycle.
    recorded_highest: Option<u32>,
    last_twcc_audio_repair_at: Option<u64>,
    live_bytes_window: VecDeque<(u64, usize)>,
    live_bytes_total: usize,
    repair_bytes_window: VecDeque<(u64, usize)>,
    repair_bytes_total: usize,
}

#[derive(Clone, Copy)]
struct ReceiverIntervalBaseline {
    highest: u32,
    total: i32,
    epoch: (u64, u64),
    binding_revision: u64,
    media_end: bool,
}

pub(super) enum ReceiverLossObservation {
    Media(u16, u16),
    PaddingOnly,
    CrossEpoch,
}

pub(super) struct SentPacket {
    pub(super) extended_sequence: u32,
    twcc_ticket: Option<usize>,
    // Same exact media slot only; do not extend history or retain a new
    // packet for diagnostics. A rebase/overwrite retires these observations.
    video_nack_seen: bool,
    video_twcc_loss_at: Option<u64>,
    pub(super) packet: webrtc::rtp::packet::Packet,
    pub(super) sent_at: u64,
    resent_at: u64,
    resent_count: u8,
    /// The logical feedback epoch in which these media bytes actually left
    /// the subscriber leg. Merely accepted/unbound writes prove no epoch.
    pub(super) transmitted_epoch: Option<(u64, u64)>,
}

/// The subscriber leg owns its RTP sequence-number and timestamp space.
///
/// A publisher that re-joins (WebRTC recovery, new peer, browser restart)
/// starts a fresh random sequence number and timestamp base on the SAME
/// subscriber SSRC. Forwarded verbatim, that is a jump of up to 32767 packets
/// backwards or forwards: the subscriber's SRTP replay window / ROC estimate
/// and jitter buffer then drop everything until the numbers catch up
/// (measured: subscriber video stayed black after a publisher recovery).
/// Every new publisher stream (owner or SSRC change) therefore continues the
/// leg at `last + 1` / `last + elapsed`. Intentional temporal omissions shift
/// only subsequent publisher positions, keeping earlier repairs and NACKs exact.
#[derive(Default)]
pub(super) struct LegNumbering {
    stream: Option<u32>,
    // Extended coordinates are local to one stream. RTP numbers on the wire
    // are modulo 65536; keeping boundaries extended prevents stale omissions
    // from a previous cycle from shadowing a newly arrived packet.
    pub(super) seq_offset: i64,
    ts_offset: u32,
    pub(super) last: Option<(u16, u32, u64)>,
    /// Distance from the first packet of a rebased stream. An older
    /// retransmission would reuse the preceding stream's SRTP index.
    span: u16,
    publisher_highest: Option<i64>,
    subscriber_highest: Option<i64>,
    /// (omitted publisher position, offset immediately after that omission).
    /// The omitted position itself has no subscriber sequence.
    pub(super) omissions: VecDeque<(i64, i64)>,
    /// Positions below the retained mapping floor cannot be reconstructed.
    mapping_floor: Option<i64>,
}

impl LegNumbering {
    fn wire_sequence(position: i64) -> u16 {
        let bytes = position.to_le_bytes();
        u16::from_le_bytes([bytes[0], bytes[1]])
    }

    fn clear_mapping_epoch(&mut self) {
        self.publisher_highest = None;
        self.subscriber_highest = None;
        self.omissions.clear();
        self.mapping_floor = None;
    }

    /// Forget the current publisher stream; the next packet starts a new
    /// epoch that continues this leg's numbering.
    fn restart(&mut self) {
        self.stream = None;
        self.clear_mapping_epoch();
    }

    fn publisher_position(&self, sequence: u16) -> i64 {
        self.publisher_highest.map_or(i64::from(sequence), |high| {
            high + i64::from(
                sequence
                    .wrapping_sub(Self::wire_sequence(high))
                    .cast_signed(),
            )
        })
    }

    fn offset_for_position(&self, position: i64) -> Option<i64> {
        if self.mapping_floor.is_some_and(|floor| position < floor) {
            return None;
        }
        let mut active = self.seq_offset;
        for &(omitted, after) in self.omissions.iter().rev() {
            if position == omitted {
                return None;
            }
            if position > omitted {
                return Some(after);
            }
            active = after + 1;
        }
        Some(active)
    }

    fn record_omission(&mut self, sequence: u16) {
        let position = self.publisher_position(sequence);
        let Some(last) = self.subscriber_highest else {
            return;
        };
        // Only a new forward omission may move the boundary. An old unused
        // enhancement packet does not retroactively close an allocated gap.
        if self.publisher_highest.is_none_or(|high| position <= high)
            || !(1..=i64::from(i16::MAX)).contains(&(position + self.seq_offset - last))
        {
            return;
        }
        self.seq_offset -= 1;
        if self.omissions.len() == TEMPORAL_OFFSET_HISTORY_CAP
            && let Some((retired, _)) = self.omissions.pop_front()
        {
            self.mapping_floor = Some(retired + 1);
        }
        self.omissions.push_back((position, self.seq_offset));
        self.publisher_highest = Some(position);
    }

    pub(super) fn unmap_seq(&self, subscriber_seq: u16) -> Option<u16> {
        let high = self.subscriber_highest?;
        let delta = subscriber_seq
            .wrapping_sub(Self::wire_sequence(high))
            .cast_signed();
        if delta > 0 || delta.unsigned_abs() > self.span {
            return None;
        }
        let position = high + i64::from(delta);
        let mut offset = self.seq_offset;
        // The first position after each omitted packet is the subscriber
        // interval boundary. Consecutive omissions share a boundary.
        for &(omitted, after) in self.omissions.iter().rev() {
            if position > omitted + after {
                offset = after;
                break;
            }
            offset = after + 1;
        }
        let publisher = position - offset;
        if publisher > self.publisher_highest?
            || self.offset_for_position(publisher) != Some(offset)
        {
            return None;
        }
        Some(Self::wire_sequence(publisher))
    }

    pub(super) fn map(
        &mut self,
        packet: &mut webrtc::rtp::packet::Packet,
        clock_hz: u32,
        now: u64,
    ) -> bool {
        let ssrc = packet.header.ssrc;
        let pub_seq = packet.header.sequence_number;
        let changed = self.stream != Some(ssrc);
        if changed {
            self.stream = Some(ssrc);
            self.clear_mapping_epoch();
            if let Some((seq, ts, at)) = self.last {
                self.span = 0;
                let elapsed = now.saturating_sub(at).saturating_mul(u64::from(clock_hz)) / 1_000;
                let advance =
                    u32::try_from(elapsed.clamp(1, u64::from(u32::MAX >> 2))).unwrap_or(1);
                self.seq_offset = i64::from(seq.wrapping_add(1)) - i64::from(pub_seq);
                self.ts_offset = ts
                    .wrapping_add(advance)
                    .wrapping_sub(packet.header.timestamp);
            } else {
                self.span = u16::MAX;
                self.seq_offset = 0;
                self.ts_offset = 0;
            }
        }
        let position = self.publisher_position(pub_seq);
        let Some(offset) = self.offset_for_position(position) else {
            return false;
        };
        let subscriber_position = position + offset;
        packet.header.sequence_number = Self::wire_sequence(subscriber_position);
        packet.header.timestamp = packet.header.timestamp.wrapping_add(self.ts_offset);
        let seq = packet.header.sequence_number;
        if let Some((last, _, _)) = self.last {
            let delta = seq.wrapping_sub(last).cast_signed();
            if !changed
                && self
                    .subscriber_highest
                    .is_some_and(|high| subscriber_position - high != i64::from(delta))
            {
                return false;
            }
            if delta <= 0 {
                return delta.unsigned_abs() <= self.span;
            }
            if !changed {
                self.span = self.span.saturating_add(delta.unsigned_abs());
            }
        }
        self.publisher_highest = Some(
            self.publisher_highest
                .map_or(position, |high| high.max(position)),
        );
        self.subscriber_highest = Some(subscriber_position);
        self.last = Some((seq, packet.header.timestamp, now));
        true
    }

    pub(super) fn map_seq(&self, publisher_seq: u16) -> Option<u16> {
        let position = self.publisher_position(publisher_seq);
        self.offset_for_position(position)
            .map(|offset| Self::wire_sequence(position + offset))
    }
}

pub(super) const RTP_HISTORY_SLOTS: usize = 1_024;

const RTP_MISSING_TRACKED: usize = 256;
/// A `NACKed` packet the SFU never received is given this long to arrive from
/// the publisher (its own NACK/retransmission) before the subscriber gets a
/// fresh keyframe instead of waiting for Chrome's 3 s decodable-frame timeout.
pub(super) const RTP_UNRECOVERABLE_AFTER_MS: u64 = 350;
/// Never resend the same packet more often than this (duplicate NACKs).
pub(super) const RTP_RESEND_GAP_MS: u64 = 20;
/// Audio packets older than this are past the receiver playout horizon;
/// resending them cannot be played out and only starves live speech.
pub(super) const RTP_AUDIO_REPAIR_MAX_AGE_MS: u64 = 350;
/// Bound per-packet audio retransmissions to prevent NACK amplification storms
/// during severe bandwidth collapse while still repairing single-RTT bursts.
pub(super) const RTP_AUDIO_MAX_RESENDS: u8 = 1;
/// Rolling window for per-subscriber audio repair byte budgeting.
pub(super) const RTP_AUDIO_REPAIR_WINDOW_MS: u64 = 1_000;
/// Subscriber-reported audio loss threshold (38/256 ≈ 14.8%) indicating a
/// saturated downlink where resending old audio evicts fresh live speech.
pub(super) const RTP_AUDIO_REPAIR_CONGESTED_LOSS_FRACTION: u8 = 38;
/// Minimum uncongested audio repair budget so a single dropped packet during
/// low-rate speech (e.g. 60 ms ptime) remains repairable when not congested.
pub(super) const RTP_AUDIO_REPAIR_MIN_BUDGET_BYTES: usize = 300;

impl PacketHistory {
    pub(super) fn new() -> Self {
        Self {
            slots: (0..RTP_HISTORY_SLOTS).map(|_| None).collect(),
            expired_repair_at: 0,
            missing: HashMap::new(),
            escalated_missing: HashMap::new(),
            media_egress_epoch: None,
            missing_epoch: None,
            padding_gaps: vec![None; RTP_HISTORY_SLOTS],
            owner: None,
            generations: (0, 0),
            binding_revision: 0,
            reference_pending: false,
            numbering: LegNumbering::default(),
            temporal: TemporalSelection::default(),
            receiver_report_highest: None,
            receiver_interval_baseline: None,
            retired_receiver_end: None,
            recorded_highest: None,
            last_twcc_audio_repair_at: None,
            live_bytes_window: VecDeque::new(),
            live_bytes_total: 0,
            repair_bytes_window: VecDeque::new(),
            repair_bytes_total: 0,
        }
    }

    /// Drop history and missing-state but keep the leg's numbering: a reset
    /// (revoked route, new publisher) must never rewind the subscriber leg.
    pub(super) fn reset_keep_numbering(&mut self) {
        let mut numbering = std::mem::take(&mut self.numbering);
        numbering.restart();
        let receiver_report_highest = self.receiver_report_highest;
        // RR sequence and cumulative loss belong to the continuous subscriber
        // sequence space, which is not reset when a leg is rebound. Retain
        // only the boundary, not the retired packets or their authorization.
        let receiver_interval_baseline = self.receiver_interval_baseline;
        let recorded_highest = self.recorded_highest;
        let last_twcc_audio_repair_at = self.last_twcc_audio_repair_at;
        let binding_revision = self.binding_revision.wrapping_add(1);
        *self = Self::new();
        self.numbering = numbering;
        self.receiver_report_highest = receiver_report_highest;
        self.receiver_interval_baseline = receiver_interval_baseline;
        self.retired_receiver_end = recorded_highest;
        self.recorded_highest = recorded_highest;
        self.last_twcc_audio_repair_at = last_twcc_audio_repair_at;
        self.binding_revision = binding_revision;
    }

    pub(super) fn accept_receiver_report(&mut self, sequence: u32) -> bool {
        if self
            .receiver_report_highest
            .is_some_and(|prior| sequence.wrapping_sub(prior).cast_signed() <= 0)
        {
            return false;
        }
        self.receiver_report_highest = Some(sequence);
        true
    }

    /// RFC3550 fraction is computed from a *subscriber* sequence interval.
    /// A sparse camera can lose one packet yet report 20% loss. Never
    /// derive the denominator from a publisher SSRC or a synthetic RR.
    pub(super) fn receiver_loss_interval(
        &mut self,
        highest: u32,
        total_lost: Option<u32>,
        fraction: u8,
        epoch: (u64, u64),
        kind: RtpRouteKind,
    ) -> Option<ReceiverLossObservation> {
        let baseline = self.receiver_interval_baseline.take();
        let media_end = self.report_egress_epoch(highest) == Some(epoch);
        // RR highest sequence is the transport sequence, not a decoded
        // frame counter. A successfully transmitted audio padding endpoint
        // may close a transport interval. It is not speech proof itself.
        let padding_end = matches!(kind, RtpRouteKind::Audio | RtpRouteKind::Video)
            && !media_end
            && self.report_transport_epoch(highest) == Some(epoch);
        if !media_end && !padding_end {
            return None;
        }
        if padding_end && kind == RtpRouteKind::Audio {
            RTP_AUDIO_RR_PADDING_END.fetch_add(1, Ordering::Relaxed);
        }
        let raw = total_lost?;
        if raw > 0x00ff_ffff {
            return None;
        }
        // RTCP cumulative loss is signed 24-bit. Negative values may
        // arise after duplicates/reordering; they are not damage evidence.
        let total = (raw << 8).cast_signed() >> 8;
        self.receiver_interval_baseline = Some(ReceiverIntervalBaseline {
            highest,
            total,
            epoch,
            binding_revision: self.binding_revision,
            media_end,
        });
        let old = baseline?;
        let expected = highest.wrapping_sub(old.highest);
        // A reset is not itself evidence that this loss is historical. If the
        // previous RR already covered the retired binding, a new contiguous
        // interval may be entirely current. Never discard such genuine loss.
        if old.binding_revision != self.binding_revision {
            if self.retired_receiver_end.is_some_and(|end| {
                end.wrapping_sub(old.highest).cast_signed() > 0
                    && highest.wrapping_sub(end).cast_signed() > 0
            }) {
                return Some(ReceiverLossObservation::CrossEpoch);
            }
            // No positive crossing evidence. Keep the conservative legacy
            // fraction, including a real adverse first report. The retired
            // baseline can never confer a new affirmative interval proof.
            return None;
        } else if old.epoch != epoch {
            return Some(ReceiverLossObservation::CrossEpoch);
        }
        let lost = u32::try_from(total.checked_sub(old.total)?).ok()?;
        if !(1..=512).contains(&expected) || lost >= expected {
            return None;
        }
        // RFC3550 uses truncation. Accept an exact fraction or one unit of
        // rounding variance, not a held/contradictory counter.
        let calculated = u8::try_from(lost * 256 / expected).ok()?;
        if calculated.abs_diff(fraction) > 1 {
            return None;
        }
        if kind == RtpRouteKind::Video {
            // Padding probes have real transport loss, but a report wholly
            // covering confirmed current-leg empty RTP is not a picture-loss
            // observation. It must neither renew the prior visual hold nor
            // clear a genuine media observation with a synthetic clean RR.
            if padding_end {
                return self
                    .confirmed_video_padding_span(old.highest, expected, epoch)
                    .then_some(ReceiverLossObservation::PaddingOnly);
            }
            // Retain legacy positive interval semantics: a prior padding
            // endpoint is a boundary only for classifying padding, never
            // new evidence for a sparse video frame or camera admission.
            if !old.media_end {
                return None;
            }
        }
        if padding_end {
            // Legacy adverse fractions remain conservative loss evidence,
            // but an empty endpoint is affirmative current downlink proof
            // only with a real zero interval. Every slot in the bounded
            // interval must be a successful current-leg write, including
            // at least eight actual non-empty audio packets. A merely
            // accepted, missing, retired or padding-only span grants none.
            if fraction != 0
                || lost != 0
                || !self.confirmed_audio_span(old.highest, expected, epoch)
            {
                return None;
            }
            RTP_AUDIO_RR_PADDING_PROVED.fetch_add(1, Ordering::Relaxed);
        }
        Some(ReceiverLossObservation::Media(
            u16::try_from(expected).ok()?,
            u16::try_from(lost).ok()?,
        ))
    }

    fn confirmed_video_padding_span(
        &self,
        previous: u32,
        expected: u32,
        epoch: (u64, u64),
    ) -> bool {
        (1..=512).contains(&expected)
            && (1..=expected).all(|offset| {
                let seq = previous.wrapping_add(offset);
                self.reported_packet(seq).is_some_and(|sent| {
                    sent.extended_sequence == seq
                        && sent.transmitted_epoch == Some(epoch)
                        && sent.packet.payload.is_empty()
                })
            })
    }

    fn confirmed_audio_span(&self, previous: u32, expected: u32, epoch: (u64, u64)) -> bool {
        if !(8..=512).contains(&expected) {
            return false;
        }
        let mut media = 0;
        for offset in 1..=expected {
            let Some(sent) = self.reported_packet(previous.wrapping_add(offset)) else {
                return false;
            };
            if sent.transmitted_epoch != Some(epoch) {
                return false;
            }
            if !sent.packet.payload.is_empty() {
                media += 1;
            }
        }
        media >= 8
    }

    /// An RR's extended highest received sequence may advance *after* ICE
    /// restart while referring exclusively to media from the retired path.
    /// Only reject positively identified historical egress. An unknown
    /// packet or a mixed interval reaching current media remains
    /// conservative loss evidence; this is not a new loss threshold.
    pub(super) fn reported_packet(&self, highest: u32) -> Option<&SentPacket> {
        let seq = (highest & 0xFFFF) as u16;
        self.slots[usize::from(seq) % RTP_HISTORY_SLOTS]
            .as_ref()
            .filter(|sent| sent.packet.header.sequence_number == seq)
    }

    pub(super) fn report_transport_epoch(&self, highest: u32) -> Option<(u64, u64)> {
        self.reported_packet(highest)
            .and_then(|sent| sent.transmitted_epoch)
    }

    pub(super) fn report_egress_epoch(&self, highest: u32) -> Option<(u64, u64)> {
        self.reported_packet(highest)
            .filter(|sent| !sent.packet.payload.is_empty())
            .and_then(|sent| sent.transmitted_epoch)
    }

    pub(super) fn report_ends_on_retired_egress(&self, highest: u32, epoch: (u64, u64)) -> bool {
        self.report_egress_epoch(highest)
            .is_some_and(|old| old != epoch)
    }

    pub(super) fn publisher(&self, subscriber: &RtpEndpoint) -> Option<(String, Arc<RtpEndpoint>)> {
        let (id, weak) = self.owner.as_ref()?;
        let owner = weak.upgrade()?;
        (self.generations == owner.leg_generations(subscriber)).then(|| (id.clone(), owner))
    }

    pub(super) fn bound_to(
        &self,
        source: &str,
        owner: &Arc<RtpEndpoint>,
        generations: (u64, u64),
    ) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|(id, old)| id == source && old.ptr_eq(&Arc::downgrade(owner)))
            && self.generations == generations
    }

    pub(super) fn bind(
        &mut self,
        source: &str,
        owner: &Arc<RtpEndpoint>,
        subscriber: &RtpEndpoint,
        publisher_seq: u16,
        now: u64,
    ) -> bool {
        let generations = owner.leg_generations(subscriber);
        if self.bound_to(source, owner, generations) {
            // A one-way outage can keep ICE "Connected" throughout the
            // restart. Collapse only a large publisher hole straddling a
            // confirmed restart and at least a second of missing media.
            // Ordinary loss and uninterrupted migrations retain exact NACKs.
            let restart = owner.last_ice_restart_ms.load(Ordering::Relaxed);
            let gap = self.numbering.last.is_some_and(|(seq, _, sent)| {
                restart > sent
                    && now.saturating_sub(sent) >= 1_000
                    && self
                        .numbering
                        .map_seq(publisher_seq)
                        .is_some_and(|mapped| mapped.wrapping_sub(seq).cast_signed() > 8)
            });
            if !gap {
                return false;
            }
        }
        self.reset_keep_numbering();
        self.owner = Some((source.to_owned(), Arc::downgrade(owner)));
        self.generations = generations;
        self.reference_pending = true;
        true
    }

    /// The caller has not attempted a write: no SRTP index was consumed for
    /// the skipped packet. Before the next authorized send, rebase from the
    /// last allocated index (including uncertain writes), never from the
    /// last successful write. The paused leg must not bank old repairs.
    pub(super) fn suspend_before_write(
        &mut self,
        source: &str,
        owner: &Arc<RtpEndpoint>,
        subscriber: &RtpEndpoint,
    ) -> bool {
        if self.bound_to(source, owner, owner.leg_generations(subscriber)) {
            // The receiver's previous extended sequence anchors the allocated
            // end of this leg, including a write whose result is still unknown.
            // A delayed RR ending before the next allocation is retired even
            // if it arrives after the same route has been admitted again.
            if let (Some(prior), Some((last, _, _))) =
                (self.receiver_report_highest, self.numbering.last)
            {
                self.receiver_report_highest = Some(extend_sequence(prior, last));
            }
            self.reset_keep_numbering();
            return true;
        }
        false
    }

    pub(super) fn mark_padding_gap(&mut self, first: u16, count: u16) {
        for offset in 0..count {
            let seq = first.wrapping_add(offset);
            self.padding_gaps[usize::from(seq) % RTP_HISTORY_SLOTS] = Some(seq);
            self.missing.remove(&seq);
            self.escalated_missing.remove(&seq);
        }
    }

    pub(super) fn record(
        &mut self,
        packet: &webrtc::rtp::packet::Packet,
        now: u64,
        transmitted_epoch: Option<(u64, u64)>,
    ) {
        let seq = packet.header.sequence_number;
        let extended_sequence = self.recorded_highest.map_or(u32::from(seq), |high| {
            high.wrapping_add_signed(i32::from(
                seq.wrapping_sub((high & 0xFFFF) as u16).cast_signed(),
            ))
        });
        if self
            .recorded_highest
            .is_none_or(|high| extended_sequence.wrapping_sub(high).cast_signed() > 0)
        {
            self.recorded_highest = Some(extended_sequence);
        }
        let slot = &mut self.slots[usize::from(seq) % RTP_HISTORY_SLOTS];
        let previous_epoch = slot.as_ref().and_then(|sent| {
            (sent.extended_sequence == extended_sequence
                && sent.packet.header == packet.header
                && sent.packet.payload == packet.payload)
                .then_some(sent.transmitted_epoch)
                .flatten()
        });
        *slot = Some(SentPacket {
            extended_sequence,
            twcc_ticket: None,
            video_nack_seen: false,
            video_twcc_loss_at: None,
            packet: packet.clone(),
            sent_at: now,
            resent_at: 0,
            resent_count: 0,
            transmitted_epoch: transmitted_epoch.or(previous_epoch),
        });
        if !packet.payload.is_empty() {
            self.record_live_bytes(now, packet.marshal_size());
        }
        self.missing.remove(&seq);
        self.escalated_missing.remove(&seq);
    }

    fn prune_byte_windows(&mut self, now: u64) {
        while let Some(&(at, bytes)) = self.live_bytes_window.front() {
            if now.saturating_sub(at) > RTP_AUDIO_REPAIR_WINDOW_MS {
                self.live_bytes_window.pop_front();
                self.live_bytes_total = self.live_bytes_total.saturating_sub(bytes);
            } else {
                break;
            }
        }
        while let Some(&(at, bytes)) = self.repair_bytes_window.front() {
            if now.saturating_sub(at) > RTP_AUDIO_REPAIR_WINDOW_MS {
                self.repair_bytes_window.pop_front();
                self.repair_bytes_total = self.repair_bytes_total.saturating_sub(bytes);
            } else {
                break;
            }
        }
    }

    fn record_live_bytes(&mut self, now: u64, bytes: usize) {
        self.prune_byte_windows(now);
        self.live_bytes_window.push_back((now, bytes));
        self.live_bytes_total = self.live_bytes_total.saturating_add(bytes);
    }

    fn audio_repair_budget_allows(
        &mut self,
        now: u64,
        packet_bytes: usize,
        downlink_congested: bool,
    ) -> bool {
        if downlink_congested {
            return false;
        }
        self.prune_byte_windows(now);
        // Cap audio repair to at most 20% of trailing 1s live audio bytes on
        // this subscriber leg (with a single-packet floor when uncongested).
        let cap = (self.live_bytes_total / 5).max(RTP_AUDIO_REPAIR_MIN_BUDGET_BYTES);
        self.repair_bytes_total.saturating_add(packet_bytes) <= cap
    }

    fn charge_audio_repair_bytes(&mut self, now: u64, packet_bytes: usize) {
        self.prune_byte_windows(now);
        self.repair_bytes_window.push_back((now, packet_bytes));
        self.repair_bytes_total = self.repair_bytes_total.saturating_add(packet_bytes);
    }

    fn proactive_slot(
        &mut self,
        packet: &webrtc::rtp::packet::Packet,
        stamp: LegStamp,
    ) -> Option<&mut SentPacket> {
        let index = usize::from(packet.header.sequence_number) % RTP_HISTORY_SLOTS;
        self.slots[index].as_mut().filter(|sent| {
            sent.packet.header == packet.header
                && sent.packet.payload == packet.payload
                && sent.transmitted_epoch == Some(stamp.epoch)
        })
    }

    // Claim the same slot as NACK/TWCC before yielding to the transport.
    // A failed attempt ages out normally, even if the future is cancelled.
    pub(super) fn reserve_proactive_copy(
        &mut self,
        packet: &webrtc::rtp::packet::Packet,
        stamp: LegStamp,
        now: u64,
    ) -> bool {
        let Some(sent) = self.proactive_slot(packet, stamp) else {
            return false;
        };
        if sent.resent_at != 0 && now.saturating_sub(sent.resent_at) < RTP_RESEND_GAP_MS {
            return false;
        }
        sent.resent_at = now.max(1);
        true
    }

    pub(super) fn note_proactive_repair_transmitted(
        &mut self,
        packet: &webrtc::rtp::packet::Packet,
        now: u64,
        epoch: (u64, u64),
    ) {
        let seq = packet.header.sequence_number;
        if let Some(sent) = self.slots[usize::from(seq) % RTP_HISTORY_SLOTS].as_mut()
            && sent.packet.header == packet.header
            && sent.packet.payload == packet.payload
        {
            sent.resent_at = sent.resent_at.max(now);
            sent.transmitted_epoch = Some(epoch);
        }
    }

    /// A genuine repair write on the current leg may make an old sequence
    /// valid feedback evidence again. Never renew the media's original age.
    pub(super) fn note_repair_transmitted(
        &mut self,
        packet: &webrtc::rtp::packet::Packet,
        epoch: (u64, u64),
    ) {
        let seq = packet.header.sequence_number;
        if let Some(sent) = self.slots[usize::from(seq) % RTP_HISTORY_SLOTS].as_mut()
            && sent.packet.header == packet.header
            && sent.packet.payload == packet.payload
        {
            sent.transmitted_epoch = Some(epoch);
        }
    }

    /// A valid packet accepted by the local track remains repairable, but
    /// reference recovery is eligible only after bytes actually leave it.
    pub(super) fn observe_write(
        &mut self,
        packet: &webrtc::rtp::packet::Packet,
        now: u64,
        outcome: &RtpWriteOutcome,
        kind: RtpRouteKind,
        epoch: (u64, u64),
    ) -> bool {
        if outcome.accepted {
            self.record(packet, now, outcome.transmitted.then_some(epoch));
            if outcome.transmitted {
                let slot =
                    &mut self.slots[usize::from(packet.header.sequence_number) % RTP_HISTORY_SLOTS];
                if let Some(sent) = slot.as_mut() {
                    sent.twcc_ticket = outcome.twcc_ticket;
                }
            }
        }
        // An unrepaired gap must also mature on the next genuine media
        // write, not wait indefinitely for Chrome to send another NACK.
        // Recording the late original above cancels its request first.
        if kind.is_video() && outcome.transmitted && !packet.payload.is_empty() {
            if self.expire_missing(now) {
                RTP_UNRECOVERABLE_GAPS.fetch_add(1, Ordering::Relaxed);
                self.reference_pending = true;
            }
            self.reference_pending
        } else {
            false
        }
    }

    pub(super) fn note_nack_epoch(&mut self, epoch: (u64, u64)) {
        if self.missing_epoch != Some(epoch) {
            self.missing.clear();
            self.escalated_missing.clear();
            self.missing_epoch = Some(epoch);
        }
    }

    /// The deadline is set by actual subscriber feedback, never route
    /// admission. A late packet or proven padding cancels a tracked gap.
    pub(super) fn repair_deadline(&self, epoch: (u64, u64)) -> Option<u64> {
        if self.media_egress_epoch != Some(epoch) || self.missing_epoch != Some(epoch) {
            return None;
        }
        self.missing
            .values()
            .min()
            .map(|first| first.saturating_add(RTP_UNRECOVERABLE_AFTER_MS))
    }

    /// The subscriber's NACK is the authority for a missing packet, but
    /// the SFU may already have forwarded media on both sides of that gap.
    /// The first actual successor egress is the earliest proven instant
    /// the gap existed. Start the existing 350 ms budget there rather than
    /// adding the subscriber's whole round trip to every upstream loss.
    /// Both bracketing packets must be recent real media on the exact epoch.
    fn gap_observed_at(&self, sequence: u16, now: u64) -> Option<u64> {
        let epoch = self.missing_epoch?;
        if self.media_egress_epoch != Some(epoch) {
            return None;
        }
        let sent_at = |seq: u16| {
            self.slots[usize::from(seq) % RTP_HISTORY_SLOTS]
                .as_ref()
                .filter(|packet| {
                    packet.packet.header.sequence_number == seq
                        && !packet.packet.payload.is_empty()
                        && packet.transmitted_epoch == Some(epoch)
                        && now
                            .checked_sub(packet.sent_at)
                            .is_some_and(|age| age <= 1000)
                })
                .map(|packet| packet.sent_at)
        };
        let before = (1..=8).find_map(|delta| sent_at(sequence.wrapping_sub(delta)))?;
        let after = (1..=8).find_map(|delta| sent_at(sequence.wrapping_add(delta)))?;
        (before <= after).then_some(after)
    }

    fn expire_missing(&mut self, now: u64) -> bool {
        self.escalated_missing
            .retain(|_, at| now.saturating_sub(*at) < 1000);
        let before = self.missing.len();
        self.missing.retain(|seq, first| {
            if now.saturating_sub(*first) < RTP_UNRECOVERABLE_AFTER_MS {
                return true;
            }
            if self.escalated_missing.len() < RTP_MISSING_TRACKED {
                self.escalated_missing.insert(*seq, now);
            }
            false
        });
        self.missing.len() != before
    }

    /// Observe the ordinary NACK's actual SFU read time for the same
    /// successful, current camera packet, once. This never selects a repair
    /// or touches the NACK cooldown. A same-compound TWCC is not early proof.
    pub(super) fn note_video_nack_timing(
        &mut self,
        seqs: &[u16],
        epoch: (u64, u64),
        arrived_at: u64,
    ) {
        for &seq in seqs {
            let Some(sent) = self.slots[usize::from(seq) % RTP_HISTORY_SLOTS].as_mut() else {
                continue;
            };
            if sent.packet.header.sequence_number != seq
                || sent.packet.payload.is_empty()
                || sent.transmitted_epoch != Some(epoch)
                || sent.twcc_ticket.is_none()
                || sent.video_nack_seen
                || arrived_at
                    .checked_sub(sent.sent_at)
                    .is_none_or(|age| age > TWCC_TTL_MS)
            {
                continue;
            }
            sent.video_nack_seen = true;
            if let Some(lead) = sent
                .video_twcc_loss_at
                .and_then(|at| arrived_at.checked_sub(at))
                .filter(|&lead| lead > 0)
            {
                RTP_TWCC_VIDEO_NACK_AFTER_TWCC.fetch_add(1, Ordering::Relaxed);
                RTP_TWCC_VIDEO_NACK_LEAD_MAX_MS.fetch_max(lead, Ordering::Relaxed);
                // Diagnostic bucket, not a new quality or repair threshold.
                if lead >= 50 {
                    RTP_TWCC_VIDEO_NACK_LEAD_GE50_MS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub(super) fn observe_video_twcc_timing(
        &mut self,
        row: &TwccEntry,
        received: bool,
        arrived_at: u64,
        compound_overlap: bool,
    ) -> bool {
        let Some(sent) = self.slots[usize::from(row.rtp_seq) % RTP_HISTORY_SLOTS].as_mut() else {
            return false;
        };
        let Some(age) = arrived_at.checked_sub(sent.sent_at) else {
            return false;
        };
        if row.kind != RtpRouteKind::Video
            || !row.nonempty
            || !row.wire
            || !row.accepted
            || sent.packet.header.sequence_number != row.rtp_seq
            || sent.packet.payload.is_empty()
            || sent.twcc_ticket != Some(row.ticket)
            || sent.transmitted_epoch != Some(row.stamp.epoch)
            || sent.sent_at < row.at
            || age > TWCC_TTL_MS
        {
            return false;
        }
        if received {
            RTP_TWCC_VIDEO_RECEIVED.fetch_add(1, Ordering::Relaxed);
        } else {
            RTP_TWCC_VIDEO_LOST.fetch_add(1, Ordering::Relaxed);
            if sent.video_nack_seen || sent.resent_at != 0 {
                RTP_TWCC_VIDEO_LOSS_PRIOR_NACK.fetch_add(1, Ordering::Relaxed);
            } else if compound_overlap {
                RTP_TWCC_VIDEO_LOSS_COMPOUND_NACK.fetch_add(1, Ordering::Relaxed);
            } else {
                sent.video_twcc_loss_at = Some(arrived_at);
                RTP_TWCC_VIDEO_LOSS_PENDING_NACK.fetch_add(1, Ordering::Relaxed);
                RTP_TWCC_VIDEO_LOSS_PENDING_AGE_MAX_MS.fetch_max(age, Ordering::Relaxed);
            }
        }
        true
    }

    /// Optional early speech repair is selected from the same history and
    /// cooldown as NACK. The opaque ticket binds the original wire write to
    /// this exact slot (no payload copy or second sequence owner). Never
    /// repair padding, a retransmission, stale or old-epoch ciphertext.
    pub(super) fn select_twcc_audio_repair(
        &mut self,
        row: &TwccEntry,
        now: u64,
        downlink_congested: bool,
    ) -> Option<webrtc::rtp::packet::Packet> {
        if row.kind != RtpRouteKind::Audio
            || !row.nonempty
            || row.primary_revision.is_none()
            || !row.wire
            || !row.accepted
            || now.checked_sub(row.at)? > RTP_SPEECH_REPAIR_MAX_AGE_MS
            || self.last_twcc_audio_repair_at.is_some_and(|at| {
                now.checked_sub(at)
                    .is_none_or(|age| age < RTP_SPEECH_REPAIR_INTERVAL_MS)
            })
        {
            return None;
        }
        let sent = self.slots[usize::from(row.rtp_seq) % RTP_HISTORY_SLOTS].as_mut()?;
        if sent.packet.header.sequence_number != row.rtp_seq
            || sent.packet.payload.is_empty()
            || sent.twcc_ticket != Some(row.ticket)
            || sent.transmitted_epoch != Some(row.stamp.epoch)
            || sent.sent_at < row.at
            || now.checked_sub(sent.sent_at)? > RTP_SPEECH_REPAIR_MAX_AGE_MS
            || (sent.resent_at != 0
                && now
                    .checked_sub(sent.resent_at)
                    .is_none_or(|age| age < RTP_RESEND_GAP_MS))
        {
            return None;
        }
        let wire_bytes = sent.packet.marshal_size();
        let cloned = sent.packet.clone();
        if !self.audio_repair_budget_allows(now, wire_bytes, downlink_congested) {
            return None;
        }
        if let Some(sent) = self.slots[usize::from(row.rtp_seq) % RTP_HISTORY_SLOTS].as_mut() {
            sent.resent_at = now.max(1); // shared ordinary NACK cooldown
            sent.resent_count = sent.resent_count.saturating_add(1);
        }
        self.charge_audio_repair_bytes(now, wire_bytes);
        self.last_twcc_audio_repair_at = Some(now);
        Some(cloned)
    }

    /// Bounded early video repair selected from the exact same history slot and
    /// `RTP_RESEND_GAP_MS` cooldown as ordinary subscriber NACK. Never resends
    /// padding, stale or old-epoch ciphertext, expired pre-restart packets, or
    /// packets already handled by NACK.
    pub(super) fn select_twcc_video_repair(
        &mut self,
        row: &TwccEntry,
        now: u64,
        subscriber_restart: u64,
    ) -> Option<webrtc::rtp::packet::Packet> {
        if row.kind != RtpRouteKind::Video
            || !row.nonempty
            || !row.wire
            || !row.accepted
            || now.checked_sub(row.at)? > RTP_VIDEO_TWCC_REPAIR_MAX_AGE_MS
        {
            return None;
        }
        let sent = self.slots[usize::from(row.rtp_seq) % RTP_HISTORY_SLOTS].as_mut()?;
        if sent.packet.header.sequence_number != row.rtp_seq
            || sent.packet.payload.is_empty()
            || sent.twcc_ticket != Some(row.ticket)
            || sent.transmitted_epoch != Some(row.stamp.epoch)
            || sent.sent_at < row.at
            || sent.video_nack_seen
            || (sent.sent_at < subscriber_restart && now.saturating_sub(sent.sent_at) >= 1_000)
            || now.checked_sub(sent.sent_at)? > RTP_VIDEO_TWCC_REPAIR_MAX_AGE_MS
            || (sent.resent_at != 0
                && now
                    .checked_sub(sent.resent_at)
                    .is_none_or(|age| age < RTP_RESEND_GAP_MS))
        {
            return None;
        }
        sent.resent_at = now.max(1); // shared ordinary NACK cooldown
        Some(sent.packet.clone())
    }

    /// Packets to resend now, and whether an unrecoverable gap needs a keyframe.
    #[cfg(test)]
    pub(super) fn answer_nack(
        &mut self,
        seqs: &[u16],
        now: u64,
        subscriber_restart: u64,
    ) -> (Vec<webrtc::rtp::packet::Packet>, bool, RtpRepairCounters) {
        self.answer_nack_for_kind(RtpRouteKind::Video, seqs, now, subscriber_restart)
    }

    /// Kind-aware NACK selection. Audio repair is bounded by playout horizon
    /// and per-packet resend limit so severe bandwidth collapse cannot trigger
    /// an unbounded audio NACK amplification storm that starves live speech.
    #[cfg(test)]
    pub(super) fn answer_nack_for_kind(
        &mut self,
        kind: RtpRouteKind,
        seqs: &[u16],
        now: u64,
        subscriber_restart: u64,
    ) -> (Vec<webrtc::rtp::packet::Packet>, bool, RtpRepairCounters) {
        self.answer_nack_for_kind_with_congestion(kind, seqs, now, subscriber_restart, false)
    }

    pub(super) fn answer_nack_for_kind_with_congestion(
        &mut self,
        kind: RtpRouteKind,
        seqs: &[u16],
        now: u64,
        subscriber_restart: u64,
        downlink_congested: bool,
    ) -> (Vec<webrtc::rtp::packet::Packet>, bool, RtpRepairCounters) {
        enum Action {
            Expired,
            DeferredBudget,
            Cooldown,
            ResendAudio(webrtc::rtp::packet::Packet, usize),
            ResendVideo(webrtc::rtp::packet::Packet),
            Padding,
            Missing,
        }
        let mut resend = Vec::new();
        let mut refresh = false;
        let mut counts = RtpRepairCounters::default();
        for &seq in seqs {
            let slot_idx = usize::from(seq) % RTP_HISTORY_SLOTS;
            let action = match &mut self.slots[slot_idx] {
                Some(sent) if sent.packet.header.sequence_number == seq => {
                    // When only the subscriber lost its route, the SFU kept
                    // sending. Do not rewind its SRTP index or flood the new
                    // path with seconds of obsolete media. Request one fresh
                    // video reference frame per restart. Recent packets and
                    // ordinary losses on the current path stay repairable.
                    if sent.sent_at < subscriber_restart
                        && now.saturating_sub(sent.sent_at) >= 1_000
                    {
                        Action::Expired
                    } else if kind == RtpRouteKind::Audio
                        && (now.saturating_sub(sent.sent_at) > RTP_AUDIO_REPAIR_MAX_AGE_MS
                            || sent.resent_count >= RTP_AUDIO_MAX_RESENDS)
                    {
                        Action::DeferredBudget
                    } else if now.saturating_sub(sent.resent_at) >= RTP_RESEND_GAP_MS {
                        if kind == RtpRouteKind::Audio {
                            Action::ResendAudio(sent.packet.clone(), sent.packet.marshal_size())
                        } else {
                            sent.resent_at = now;
                            sent.resent_count = sent.resent_count.saturating_add(1);
                            Action::ResendVideo(sent.packet.clone())
                        }
                    } else {
                        Action::Cooldown
                    }
                }
                _ if self.padding_gaps[slot_idx] == Some(seq) => Action::Padding,
                _ => Action::Missing,
            };
            match action {
                Action::Expired => {
                    counts.expired_previous_path += 1;
                    if self.expired_repair_at != subscriber_restart {
                        self.expired_repair_at = subscriber_restart;
                        refresh = true;
                    }
                }
                Action::DeferredBudget => {
                    counts.deferred_budget += 1;
                }
                Action::Cooldown => {
                    counts.cooldown += 1;
                }
                Action::ResendAudio(packet, wire_bytes) => {
                    if self.audio_repair_budget_allows(now, wire_bytes, downlink_congested) {
                        if let Some(sent) = self.slots[slot_idx].as_mut() {
                            sent.resent_at = now;
                            sent.resent_count = sent.resent_count.saturating_add(1);
                        }
                        self.charge_audio_repair_bytes(now, wire_bytes);
                        resend.push(packet);
                        counts.selected += 1;
                    } else {
                        counts.deferred_budget += 1;
                    }
                }
                Action::ResendVideo(packet) => {
                    resend.push(packet);
                    counts.selected += 1;
                }
                Action::Padding => {
                    // Lost padding probe: nothing to decode, never a keyframe.
                    counts.padding += 1;
                }
                Action::Missing => {
                    counts.history_miss += 1;
                    if self.missing.len() < RTP_MISSING_TRACKED
                        && self
                            .escalated_missing
                            .get(&seq)
                            .is_none_or(|at| now.saturating_sub(*at) >= 1000)
                    {
                        let observed = self.gap_observed_at(seq, now).unwrap_or(now);
                        self.missing.entry(seq).or_insert(observed);
                    }
                }
            }
        }
        let expired = self.expire_missing(now);
        (resend, refresh || expired, counts)
    }
}

/// Keep the same RTCP read alive across deadline handling. Cancelling a
/// read inside an interceptor might discard a compound packet.
pub(super) async fn receive_with_video_repair<T>(
    read: impl std::future::Future<Output = T>,
    subscriber: &str,
    weak: &Weak<RtpEndpoint>,
    kind: RtpRouteKind,
) -> Option<T> {
    tokio::pin!(read);
    loop {
        let deadline = weak
            .upgrade()
            .and_then(|endpoint| video_repair_deadline(subscriber, &endpoint, kind));
        let wait = async {
            match deadline {
                Some(at) => {
                    tokio::time::sleep(Duration::from_millis(at.saturating_sub(now_ms()))).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            result = &mut read => return Some(result),
            () = wait => {
                let endpoint = weak.upgrade()?;
                service_video_repair_deadline(subscriber, &endpoint, kind).await;
            }
        }
    }
}

fn audio_downlink_congested(
    kind: RtpRouteKind,
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    stamp: LegStamp,
    now: u64,
) -> bool {
    kind == RtpRouteKind::Audio
        && subscriber_loss_at_least_for_stamp(
            source,
            recipient,
            kind,
            stamp,
            RTP_AUDIO_REPAIR_CONGESTED_LOSS_FRACTION,
            now,
        )
}

type AudioNackLeg = (String, Arc<RtpEndpoint>, LegStamp);

enum AudioNackSnapshot {
    Poisoned,
    Leg(Option<AudioNackLeg>),
}

/// Snapshot the audio publisher and stamp, then drop the history lock before
/// reading publisher loss. `Poisoned` means the history mutex was poisoned.
fn snapshot_audio_nack_leg(
    kind: RtpRouteKind,
    history: &Mutex<PacketHistory>,
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
) -> AudioNackSnapshot {
    if kind != RtpRouteKind::Audio {
        return AudioNackSnapshot::Leg(None);
    }
    let Ok(history) = history.lock() else {
        return AudioNackSnapshot::Poisoned;
    };
    AudioNackSnapshot::Leg(history.publisher(endpoint).and_then(|(id, owner)| {
        route_allowed(&id, &owner, subscriber, endpoint, kind).then(|| {
            let stamp = history.stamp(&owner, endpoint);
            (id, owner, stamp)
        })
    }))
}

fn collect_uplink_video_nack_misses(history: &PacketHistory, seqs: &[u16]) -> Vec<u16> {
    let mut uplink_misses = Vec::new();
    for &seq in seqs {
        let slot = usize::from(seq) % RTP_HISTORY_SLOTS;
        let stored =
            matches!(&history.slots[slot], Some(sent) if sent.packet.header.sequence_number == seq);
        let padding = history.padding_gaps[slot] == Some(seq);
        if !stored
            && !padding
            && let Some(publisher_seq) = history.numbering.unmap_seq(seq)
        {
            uplink_misses.push(publisher_seq);
        }
    }
    uplink_misses
}

async fn write_selected_nack_repairs(
    kind: RtpRouteKind,
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    source: Option<&(String, Arc<RtpEndpoint>)>,
    stamp: LegStamp,
    resend: Vec<webrtc::rtp::packet::Packet>,
    flow: &super::RepairFlow,
) {
    let deadline = kind
        .is_video()
        .then(|| tokio::time::Instant::now() + RTP_VISUAL_REPAIR_BATCH_TIMEOUT);
    let mut resend = resend.into_iter();
    while let Some(packet) = resend.next() {
        // Deferred packets were selected from bounded history but never
        // submitted to the writer or quota meter, so they are not write failures.
        // Their existing short cooldown has elapsed by the next batch.
        if deadline.is_some_and(|at| tokio::time::Instant::now() >= at) {
            flow.deferred_budget
                .fetch_add(1 + resend.len() as u64, Ordering::Relaxed);
            break;
        }
        let Some((id, owner)) = source else {
            break;
        };
        if write_subscriber_repair(
            (id, owner),
            (subscriber, endpoint),
            kind,
            stamp,
            &packet,
            deadline,
            None,
        )
        .await
        .is_none()
        {
            break;
        }
    }
}

fn audio_nack_repair_congested(
    kind: RtpRouteKind,
    snapshot: Option<&AudioNackLeg>,
    congested_snapshot: bool,
    id: &str,
    owner: &Arc<RtpEndpoint>,
    stamp: LegStamp,
) -> bool {
    kind == RtpRouteKind::Audio
        && snapshot.is_none_or(|(pid, powner, pstamp)| {
            pid != id || !Arc::ptr_eq(powner, owner) || *pstamp != stamp || congested_snapshot
        })
}

/// NACK selection, charging and repair stay within one continuous feedback epoch.
pub(super) async fn serve_subscriber_nack(
    kind: RtpRouteKind,
    nack: &TransportLayerNack,
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    rtcp_arrived_at: u64,
) {
    let seqs: Vec<u16> = nack
        .nacks
        .iter()
        .flat_map(webrtc::rtcp::transport_feedbacks::transport_layer_nack::NackPair::packet_list)
        .collect();
    RTP_SUBSCRIBER_NACKED.fetch_add(seqs.len() as u64, Ordering::Relaxed);
    let (history, _) = endpoint.outbound(kind);
    // Publisher loss and subscriber history are also taken by
    // `transmitted_audio_provenance`, in loss-then-history order. Snapshot the
    // audio leg, drop the history lock, then read congestion so NACK handling
    // cannot invert that order.
    let AudioNackSnapshot::Leg(audio_congestion) =
        snapshot_audio_nack_leg(kind, history, subscriber, endpoint)
    else {
        return;
    };
    let congested_snapshot = audio_congestion.as_ref().is_some_and(|(id, owner, stamp)| {
        audio_downlink_congested(kind, (id, owner), (subscriber, endpoint), *stamp, now_ms())
    });
    let mut uplink_misses: Vec<u16> = Vec::new();
    let ((resend, unrecoverable, counts), source, stamp) = match history.lock() {
        Ok(mut history) => {
            let source = history.publisher(endpoint);
            if let Some((id, owner)) = source.as_ref()
                && route_allowed(id, owner, subscriber, endpoint, kind)
            {
                let stamp = history.stamp(owner, endpoint);
                let restart = endpoint.last_ice_restart_ms.load(Ordering::Relaxed);
                if kind.is_video() {
                    history.note_nack_epoch(stamp.epoch);
                }
                if kind == RtpRouteKind::Video && endpoint.twcc.is_some() {
                    history.note_video_nack_timing(&seqs, stamp.epoch, rtcp_arrived_at);
                }
                let now = now_ms();
                // A stamp or publisher change between the snapshot and this
                // lock means the congestion read is stale. Fail closed so
                // audio repair cannot outrun a congested subscriber.
                let congested = audio_nack_repair_congested(
                    kind,
                    audio_congestion.as_ref(),
                    congested_snapshot,
                    id,
                    owner,
                    stamp,
                );
                let repair = history
                    .answer_nack_for_kind_with_congestion(kind, &seqs, now, restart, congested);
                // Subscriber video NACKs the SFU cannot answer because the
                // packet never arrived from the publisher: translate the
                // subscriber-leg sequence back into the current publisher
                // stream numbering. Padding gaps are excluded.
                if kind == RtpRouteKind::Video && repair.2.history_miss > 0 {
                    uplink_misses = collect_uplink_video_nack_misses(&history, &seqs);
                }
                if repair.1 && kind.is_video() {
                    // Keep this evidence pending if the PLI is
                    // throttled or fails while the route recovers.
                    history.reference_pending = true;
                }
                (repair, source, stamp)
            } else {
                history.reset_keep_numbering();
                return;
            }
        }
        Err(_) => return,
    };
    let flow = &endpoint.flow[kind.index()].repair;
    flow.record_selection(counts);
    write_selected_nack_repairs(
        kind,
        subscriber,
        endpoint,
        source.as_ref(),
        stamp,
        resend,
        flow,
    )
    .await;
    if !uplink_misses.is_empty()
        && let Some((_, owner)) = source.as_ref()
        && endpoint_is_current(subscriber, endpoint)
    {
        owner.retry_uplink_video_nack(&uplink_misses);
    }
    if unrecoverable && kind.is_video() {
        RTP_UNRECOVERABLE_GAPS.fetch_add(1, Ordering::Relaxed);
        if let Some((id, owner)) = source.as_ref() {
            request_pending_reference((id, owner), (subscriber, endpoint), kind, stamp).await;
        }
    }
}

/// Both ordinary NACK and optional TWCC use the same charged subscriber
/// history writer. `None` means no attempt; `Some(false)` is an actual
/// attempted but unsuccessful write. Only successful bytes count as repair.
pub(super) async fn write_subscriber_repair(
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    stamp: LegStamp,
    packet: &webrtc::rtp::packet::Packet,
    deadline: Option<tokio::time::Instant>,
    twcc_guard: Option<&TwccEntry>,
) -> Option<bool> {
    let (history, local) = recipient.1.outbound(kind);
    let current = || {
        history.lock().ok().is_some_and(|history| {
            valid_history_leg(&history, source, recipient, kind, stamp)
                && twcc_guard.is_none_or(|row| {
                    let kind_ok = match kind {
                        RtpRouteKind::Audio => {
                            row.primary_revision
                                == Some(
                                    source
                                        .1
                                        .audio_feedback
                                        .binding_revision
                                        .load(Ordering::Acquire),
                                )
                                && now_ms()
                                    .checked_sub(row.at)
                                    .is_some_and(|age| age <= RTP_SPEECH_REPAIR_MAX_AGE_MS)
                        }
                        RtpRouteKind::Video => now_ms()
                            .checked_sub(row.at)
                            .is_some_and(|age| age <= RTP_VIDEO_TWCC_REPAIR_MAX_AGE_MS),
                        RtpRouteKind::Screen => false,
                    };
                    kind_ok
                        && history.slots[usize::from(row.rtp_seq) % RTP_HISTORY_SLOTS]
                            .as_ref()
                            .is_some_and(|sent| {
                                sent.twcc_ticket == Some(row.ticket)
                                    && sent.transmitted_epoch == Some(stamp.epoch)
                                    && sent.packet.header == packet.header
                                    && sent.packet.payload == packet.payload
                            })
                })
        })
    };
    // The existing visual batch budget is not an audio write deadline.
    // Only the authorized, opt-in TWCC speech retransmit receives a speech
    // repair deadline; TWCC video repair shares the ordinary visual batch
    // deadline with subscriber NACK.
    let policy = if twcc_guard.is_some() {
        match kind {
            RtpRouteKind::Audio => SubscriberWritePolicy::OptionalSpeechRepair(deadline?),
            RtpRouteKind::Video => SubscriberWritePolicy::Ordinary(deadline),
            RtpRouteKind::Screen => return None,
        }
    } else {
        SubscriberWritePolicy::Ordinary(deadline)
    };
    let bytes = packet.marshal_size();
    if policy
        .deadline(kind)
        .is_some_and(|at| tokio::time::Instant::now() >= at)
        || !current()
        || charge_route(source.0, source.1, recipient.0, recipient.1, kind, bytes).is_err()
        || (twcc_guard.is_some() && !current())
    {
        return None;
    }
    let write = write_subscriber_rtp(
        kind,
        policy,
        local,
        packet,
        Some((source.1, None)),
        recipient.1,
        stamp,
    )
    .await;
    let flow = &recipient.1.flow[kind.index()].repair;
    if write.timed_out {
        flow.write_timeouts.fetch_add(1, Ordering::Relaxed);
    }
    flow.record_write(write.transmitted, bytes);
    #[cfg(feature = "field-trace")]
    crate::field_trace::record_route(
        crate::field_trace::Event::RepairWrite,
        (file!(), line!(), column!()),
        [
            kind.index() as u64,
            u64::from(write.transmitted),
            u64::from(write.timed_out),
        ],
        [source.1.trace_ordinal, recipient.1.trace_ordinal],
    );
    if write.transmitted {
        RTP_RESENT_PACKETS.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut history) = history.lock()
            && valid_history_leg(&history, source, recipient, kind, stamp)
        {
            history.note_repair_transmitted(packet, stamp.epoch);
        }
    }
    Some(write.transmitted)
}

/// Publisher-leg sequence accounting, independent of subscriber routing.
#[derive(Default)]
pub(super) struct PublisherSequence {
    highest_seq: Option<u16>,
    last_media: Option<(u16, bool, Option<u16>)>,
}

impl PublisherSequence {
    pub(super) fn advances(&self, seq: u16) -> bool {
        self.highest_seq
            .is_none_or(|high| seq.wrapping_sub(high).cast_signed() > 0)
    }

    /// One publisher ingress boundary for receipt freshness, ingress counters,
    /// and subscriber padding metadata. Check freshness before advancing the
    /// sequence window, so duplicates cannot masquerade as fresh media.
    pub(super) fn observe_forwarded_packet(
        &mut self,
        endpoint: &RtpEndpoint,
        kind: RtpRouteKind,
        packet: &webrtc::rtp::packet::Packet,
    ) -> Option<(u16, u16)> {
        endpoint.observe_ingress(kind, packet, self.advances(packet.header.sequence_number));
        endpoint.flow[kind.index()]
            .ingress
            .fetch_add(1, Ordering::Relaxed);
        self.observe(kind, packet)
    }

    fn observe(
        &mut self,
        kind: RtpRouteKind,
        packet: &webrtc::rtp::packet::Packet,
    ) -> Option<(u16, u16)> {
        let mut padding_gap = None;
        let seq = packet.header.sequence_number;
        let in_order = self.advances(seq);
        if !in_order && kind.is_video() {
            // Publisher retransmission (NACK) or reordering.
            RTP_VIDEO_LATE_PACKETS.fetch_add(1, Ordering::Relaxed);
        }
        if in_order && kind.is_video() {
            // Publisher-leg loss (media and padding alike); `video_late`
            // counts what NACK/retransmission later recovered.
            if let Some(high) = self.highest_seq {
                let missing = seq.wrapping_sub(high).wrapping_sub(1);
                if missing < 512 {
                    RTP_VIDEO_GAP_SEQS.fetch_add(u64::from(missing), Ordering::Relaxed);
                }
            }
        }
        if in_order {
            self.highest_seq = Some(seq);
        }
        if in_order && kind.is_video() && !packet.payload.is_empty() {
            // A gap since the last media packet is harmless (padding probes
            // only) iff that frame had ended and this packet starts the very
            // next VP8 picture. Such gaps must never trigger keyframes.
            if let Some((prev_seq, prev_marker, prev_pid)) = self.last_media {
                let missing = seq.wrapping_sub(prev_seq).wrapping_sub(1);
                if missing > 0 && missing < 512 {
                    let pid = vp8_picture_id(&packet.payload);
                    let next_picture = matches!((prev_pid, pid), (Some(a), Some(b))
                        if b == a.wrapping_add(1) & 0x7fff || (a < 0x80 && b == (a + 1) & 0x7f));
                    if prev_marker
                        && vp8_frame_start_payload_offset(&packet.payload).is_some()
                        && next_picture
                    {
                        padding_gap = Some((prev_seq.wrapping_add(1), missing));
                    }
                }
            }
            self.last_media = Some((seq, packet.header.marker, vp8_picture_id(&packet.payload)));
        }
        padding_gap
    }
}

pub(super) fn prepare_subscriber_packet(
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    packet: &webrtc::rtp::packet::Packet,
    tid: Option<u8>,
    padding_gap: Option<(u16, u16)>,
    ingress_bytes: usize,
) -> Option<(webrtc::rtp::packet::Packet, LegStamp)> {
    let (source_id, own) = source;
    let (target_id, target) = recipient;
    if !authorize_packet_egress(
        source,
        recipient,
        kind,
        ingress_bytes.saturating_add(packet.marshal_size()),
        &own.flow[kind.index()],
    ) {
        return None;
    }
    let ceiling = if tid.is_some() {
        subscriber_max_temporal_layer(source, recipient, now_ms())
    } else {
        2
    };
    let (history, _) = target.outbound(kind);
    // Subscriber-leg numbering (see `LegNumbering`); padding gaps are
    // recorded in the same leg space the subscriber NACKs in.
    let mut out = packet.clone();
    let (rebound, stamp);
    if let Ok(mut history) = history.lock() {
        if !route_allowed(source_id, own, target_id, target, kind) {
            return None;
        }
        // ICE may recover on the same SSRC after a complete outage.
        // Packets lost while no route existed must not turn into a
        // burst of subscriber NACKs for the entire missing interval.
        let now = now_ms();
        rebound = history.bind(source_id, own, target, out.header.sequence_number, now);
        stamp = history.stamp(own, target);
        if kind == RtpRouteKind::Video {
            let PacketHistory {
                temporal,
                numbering,
                ..
            } = &mut *history;
            if !temporal.admit(&out, tid, ceiling, numbering) {
                return None;
            }
        }
        if !history.numbering.map(&mut out, kind.clock_hz(), now) {
            return None;
        }
        if !rebound
            && let Some((first, count)) = padding_gap
            && route_allowed(source_id, own, target_id, target, kind)
            && let Some(first) = history.numbering.map_seq(first)
        {
            history.mark_padding_gap(first, count);
        }
    } else {
        return None;
    }
    Some((out, stamp))
}

impl PacketHistory {
    pub(super) fn stamp(&self, owner: &RtpEndpoint, recipient: &RtpEndpoint) -> LegStamp {
        LegStamp {
            generations: self.generations,
            epoch: owner.feedback_epochs(recipient),
            revision: self.binding_revision,
        }
    }
}

/// In-place ICE restart preserves route generations but invalidates selected
/// asynchronous feedback. Recheck before each charged repair and after writes.
pub(super) fn repair_epoch_current(
    owner: &Arc<RtpEndpoint>,
    recipient: &Arc<RtpEndpoint>,
    generations: (u64, u64),
    epoch: (u64, u64),
) -> bool {
    generations == owner.leg_generations(recipient) && epoch == owner.feedback_epochs(recipient)
}

pub(super) fn valid_history_leg(
    history: &PacketHistory,
    (source_id, owner): (&str, &Arc<RtpEndpoint>),
    (target_id, target): (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    stamp: LegStamp,
) -> bool {
    history.binding_revision == stamp.revision
        && history.bound_to(source_id, owner, stamp.generations)
        && repair_epoch_current(owner, target, stamp.generations, stamp.epoch)
        && route_allowed(source_id, owner, target_id, target, kind)
}

/// Look up the next deadline only for the current authorized video leg.
pub(super) fn video_repair_deadline(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
) -> Option<u64> {
    if !kind.is_video() {
        return None;
    }
    let history = endpoint.outbound(kind).0.lock().ok()?;
    let (source, owner) = history.publisher(endpoint)?;
    if !route_allowed(&source, &owner, subscriber, endpoint, kind) {
        return None;
    }
    history.repair_deadline(owner.feedback_epochs(endpoint))
}

pub(super) struct DueVideoRepair {
    pub(super) source: String,
    pub(super) owner: Arc<RtpEndpoint>,
    pub(super) stamp: LegStamp,
}

/// Recheck at the deadline, since egress can cancel the gap or either peer
/// can restart or leave while the original RTCP receive remains pending.
pub(super) fn take_due_video_repair(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
    now: u64,
) -> Option<DueVideoRepair> {
    if !kind.is_video() {
        return None;
    }
    let mut history = endpoint.outbound(kind).0.lock().ok()?;
    let (source, owner) = history.publisher(endpoint)?;
    let epoch = owner.feedback_epochs(endpoint);
    if !route_allowed(&source, &owner, subscriber, endpoint, kind)
        || history.repair_deadline(epoch).is_none_or(|at| at > now)
        || !history.expire_missing(now)
    {
        return None;
    }
    history.reference_pending = true;
    RTP_UNRECOVERABLE_GAPS.fetch_add(1, Ordering::Relaxed);
    Some(DueVideoRepair {
        source,
        stamp: history.stamp(&owner, endpoint),
        owner,
    })
}

async fn service_video_repair_deadline(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
) {
    if let Some(repair) = take_due_video_repair(subscriber, endpoint, kind, now_ms()) {
        request_pending_reference(
            (&repair.source, &repair.owner),
            (subscriber, endpoint),
            kind,
            repair.stamp,
        )
        .await;
    }
}

/// Retry a missing reference only on the exact live leg. Failed and
/// throttled PLI writes leave the request pending for later real egress.
async fn request_pending_reference(
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    stamp: LegStamp,
) {
    let history = recipient.1.outbound(kind).0;
    let pending = history.lock().ok().is_some_and(|history| {
        history.reference_pending
            && history.media_egress_epoch == Some(stamp.epoch)
            && valid_history_leg(&history, source, recipient, kind, stamp)
    });
    if pending
        && request_keyframe(source.1, kind).await
        && let Ok(mut history) = history.lock()
        && history.media_egress_epoch == Some(stamp.epoch)
        && valid_history_leg(&history, source, recipient, kind, stamp)
    {
        history.reference_pending = false;
    }
}

/// Complete a write only on the exact authorized leg that started it.
/// No lock is held across RTCP I/O.
pub(super) async fn record_subscriber_egress(
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    stamp: LegStamp,
    packet: &webrtc::rtp::packet::Packet,
    write: &RtpWriteOutcome,
) {
    let history = recipient.1.outbound(kind).0;
    let reference_pending = if let Ok(mut history) = history.lock()
        && valid_history_leg(&history, source, recipient, kind, stamp)
    {
        if kind.is_video() && write.transmitted && !packet.payload.is_empty() {
            // A new route's media must not mature a missing packet from an
            // earlier feedback epoch before its first NACK arrives.
            history.note_nack_epoch(stamp.epoch);
            history.media_egress_epoch = Some(stamp.epoch);
        }
        history.observe_write(packet, now_ms(), write, kind, stamp.epoch)
    } else {
        false
    };
    if reference_pending {
        request_pending_reference(source, recipient, kind, stamp).await;
    }
}
