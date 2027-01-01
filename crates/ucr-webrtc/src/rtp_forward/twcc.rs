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
    now_ms, subscriber_media_write,
};

// Trial-only diagnostics: no new receiver-loss authority. Transport-wide
// sequence IDs belong to one subscriber DTLS association, never the source.
pub(super) const TWCC_URI: &str =
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";
pub(super) const TWCC_TICKET: usize = usize::MAX - 73;
pub(super) const TWCC_SLOTS: usize = 1024;
pub(super) const TWCC_TTL_MS: u64 = 1500;
pub(super) fn twcc_enabled() -> bool {
    std::env::var("UCR_NATIVE_TWCC_DIAGNOSTICS").as_deref() == Ok("1")
}
pub(super) fn twcc_audio_repair_enabled() -> bool {
    twcc_enabled() && std::env::var("UCR_NATIVE_TWCC_AUDIO_REPAIR").as_deref() == Ok("1")
}

#[derive(Default)]
pub(super) struct TwccLedger {
    pub(super) next: usize,
    pub(super) entries: HashMap<u16, TwccEntry>,
    pub(super) feedback_watermark: Option<(u8, u32)>,
    pub(super) clean_audio: Option<TwccCleanRun>,
}

pub(super) struct TwccEntry {
    pub(super) ticket: usize,
    pub(super) at: u64,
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
        self.entries.insert(
            seq,
            TwccEntry {
                ticket,
                at,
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

    pub(super) fn mark_wire(&mut self, ticket: usize, seq: u16) {
        if let Some(row) = self.entries.get_mut(&twcc_seq(ticket))
            && row.ticket == ticket
            && row.rtp_seq == seq
        {
            row.wire = true;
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

pub(super) fn twcc_statuses(report: &TransportLayerCc) -> Option<Vec<bool>> {
    let count = usize::from(report.packet_status_count);
    if count == 0 || count > TWCC_SLOTS {
        return None;
    }
    let mut statuses = Vec::with_capacity(count);
    let mut deltas = report.recv_deltas.iter();
    for chunk in &report.packet_chunks {
        let symbols = match chunk {
            PacketStatusChunk::RunLengthChunk(row) => {
                let size = usize::from(row.run_length);
                if size == 0 || size > count - statuses.len() {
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
                let size = (count - statuses.len()).min(row.symbol_list.len());
                if size == 0 {
                    return None;
                }
                row.symbol_list[..size].to_vec()
            }
        };
        for symbol in symbols {
            let received = match symbol {
                SymbolTypeTcc::PacketNotReceived => false,
                SymbolTypeTcc::PacketReceivedSmallDelta
                | SymbolTypeTcc::PacketReceivedLargeDelta => {
                    if deltas.next()?.type_tcc_packet != symbol {
                        return None;
                    }
                    true
                }
                // No timestamp is not sufficient for this diagnostic.
                SymbolTypeTcc::PacketReceivedWithoutDelta => return None,
            };
            statuses.push(received);
        }
    }
    (statuses.len() == count && deltas.next().is_none()).then_some(statuses)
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
    let Some(statuses) = twcc_statuses(report) else {
        if let Ok(mut ledger) = ledger.lock() {
            ledger.clean_audio = None;
        }
        return TwccObservation::default();
    };
    RTP_TWCC_REPORTS.fetch_add(1, Ordering::Relaxed);
    let entries = ledger
        .lock()
        .ok()
        .map(|mut ledger| {
            if !ledger.accept_report(report, now) {
                return Vec::new();
            }
            statuses
                .into_iter()
                .enumerate()
                .filter_map(|(i, received)| {
                    let offset = u16::try_from(i).ok()?;
                    let Some(entry) =
                        ledger.take(report.base_sequence_number.wrapping_add(offset), now)
                    else {
                        ledger.clean_audio = None;
                        return None;
                    };
                    ledger.observe_clean_audio(&entry, received);
                    Some((entry, received))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut candidate: Option<TwccEntry> = None;
    let mut video_repairs: Vec<TwccEntry> = Vec::new();
    for (row, received) in entries {
        if row.kind == RtpRouteKind::Video && row.nonempty {
            let current = record_current_camera_twcc_timing(
                subscriber,
                endpoint,
                &row,
                received,
                arrived_at,
                compound_nacks,
            );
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
    let ticket = source
        .zip(endpoint.twcc.as_ref())
        .and_then(|((source, revision), ledger)| {
            ledger.lock().ok().map(|mut ledger| {
                let ticket = ledger.reserve(kind, source, stamp, packet, now_ms());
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
            if result.as_ref().is_ok_and(|bytes| *bytes > 0)
                && let Some(ticket) = attributes.get(&TWCC_TICKET).copied()
                && packet
                    .header
                    .get_extension(self.ext)
                    .is_some_and(|bytes| bytes.as_ref() == twcc_seq(ticket).to_be_bytes())
                && let Some((_, weak)) = self.feedback.0.get()
                && let Some(endpoint) = weak.upgrade()
                && let Some(ledger) = &endpoint.twcc
                && let Ok(mut ledger) = ledger.lock()
            {
                ledger.mark_wire(ticket, packet.header.sequence_number);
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
