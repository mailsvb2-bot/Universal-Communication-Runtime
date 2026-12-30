use std::{
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex, OnceLock, Weak,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use webrtc::rtcp::{
    self, receiver_report::ReceiverReport, reception_report::ReceptionReport,
    sender_report::SenderReport, transport_feedbacks::transport_layer_nack::TransportLayerNack,
};

use super::{
    LegStamp, ROUTES, RTP_AUDIO_LOSS_HOLD_MAX, RTP_AUDIO_LOSS_HOLD_MS, RTP_LOSS_FEEDBACK_INTERVAL,
    RTP_LOSS_RELAY_TIMEOUTS, RTP_LOSS_RELAY_WRITE_TIMEOUT, RTP_LOSS_REPORT_TTL_MS,
    RTP_MAX_SESSIONS, RTP_MIXED_DOWNLINK_ADVERSE, RTP_MIXED_DOWNLINK_BINDING,
    RTP_MIXED_DOWNLINK_EXPIRED, RTP_MIXED_DOWNLINK_NO_INTERVAL, RTP_MIXED_DOWNLINK_NO_REPORT,
    RTP_MIXED_DOWNLINK_PROVED, RTP_MIXED_DOWNLINK_ROUTE, RTP_MIXED_DOWNLINK_UNCONFIRMED_ZERO,
    RTP_RECEIPT_ACCEPTED, RTP_RECEIPT_BACKLOG, RTP_RECEIPT_FAILED, RTP_RECEIPT_RECOVERY_PROBES,
    RTP_RECEIPT_ROUTE_UNAVAILABLE, RTP_RECEIPT_TIMEOUTS, RTP_RELAYED_LOSS_REPORTS,
    RTP_STALE_LOSS_REPORTS, RTP_SUBSCRIBER_LOSS_REPORTS, RTP_TWCC_MIXED_PROOF,
    RTP_VIDEO_RR_PADDING_ONLY, RtpEndpoint, RtpRouteKind,
    history::{ReceiverLossObservation, valid_history_leg},
    now_ms, route_allowed,
    twcc::{TWCC_URI, TwccWireWriter, twcc_enabled},
};

/// Handle to the per-SSRC publisher NACK state owned by the interceptor of
/// the publisher's peer connection.
#[derive(Clone)]
pub(super) struct PublisherVideoNackHandle {
    pub(super) ssrc: u32,
    pub(super) stream: Arc<Mutex<PublisherNackStream>>,
    pub(super) immediate_tx: tokio::sync::mpsc::Sender<ImmediateNackBatch>,
}

/// Live publisher video NACK streams by uplink SSRC. An SSRC shared by more
/// than one live stream is ambiguous and never used for a subscriber-driven
/// retry (fail closed; the paced 60 ms retry still applies).
pub(super) static PUBLISHER_VIDEO_NACK_STREAMS: LazyLock<
    Mutex<HashMap<u32, Vec<PublisherVideoNackHandle>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn unique_publisher_video_nack(ssrc: u32) -> Option<PublisherVideoNackHandle> {
    let guard = PUBLISHER_VIDEO_NACK_STREAMS.lock().ok()?;
    match guard.get(&ssrc).map(Vec::as_slice) {
        Some([only]) => Some(only.clone()),
        _ => None,
    }
}

/// Receiver reports live on the publisher, keyed by subscriber. Reading an
/// observation here must not consume the regular RTCP relay's one-shot report.
pub(super) fn subscriber_loss_at_least(
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    threshold: u8,
    now: u64,
) -> bool {
    let stamp = {
        let Ok(loss) = source.1.feedback(kind).loss.lock() else {
            return false;
        };
        let Some(report) = loss.reports.get(recipient.0) else {
            return false;
        };
        if report.fraction < threshold
            || !report.current_egress
            || !report.owner.ptr_eq(&Arc::downgrade(recipient.1))
            || !matches!(now.checked_sub(report.at), Some(age) if age < RTP_LOSS_REPORT_TTL_MS)
        {
            return false;
        }
        report.stamp
    };
    recipient
        .1
        .outbound(kind)
        .0
        .lock()
        .is_ok_and(|history| valid_history_leg(&history, source, recipient, kind, stamp))
}

/// The publisher has separate RTP sequence spaces and downstream loss
/// samples for Opus and VP8. A new track cannot inherit queued feedback.
#[derive(Default)]
pub(super) struct StreamFeedback {
    pub(super) ssrc: AtomicU32,
    pub(super) ext_seq: AtomicU32,
    pub(super) binding_revision: AtomicU64,
    pub(super) loss: Mutex<SubscriberLoss>,
    pub(super) audio_ingress: Mutex<PublisherIngressInterval>,
}

/// The SFU-generated RR reports a publisher sequence *interval*, not the
/// route that happens to be active when its asynchronous writer completes.
/// Preserve its real fraction in the legacy RTCP path. Directional proof is
/// available only when both ends of the reported interval belong to the
/// current publisher feedback epoch, with actual advancing RTP ingress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PublisherReportInterval {
    Current,
    /// The actual written RR starts at a confirmed prior epoch and ends
    /// on exact observed current ingress. Only counts from the current
    /// suffix are reported; the raw mixed fraction stays untouched.
    Mixed {
        expected: u16,
        received: u16,
    },
    Unknown,
}

#[derive(Default)]
pub(super) struct PublisherIngressInterval {
    pub(super) ingress: Option<((u64, u64), u32, u32)>,
    pub(super) prior_ingress: Option<((u64, u64), u32, u32)>,
    // The existing advancing ingress owner records exact unique positions.
    // Reordered/duplicate or uncertain reads are not added; the resulting
    // suffix count is conservative, not an extrapolation from endpoints.
    pub(super) observed: std::collections::VecDeque<(u32, bool, u64)>,
    pub(super) prior_observed: std::collections::VecDeque<(u32, bool, u64)>,
    pub(super) report_highest: Option<u32>,
    pub(super) report_epoch: Option<(u64, u64)>,
    pub(super) sequence_highest: Option<u32>,
    pub(super) initial_binding: bool,
}

impl PublisherIngressInterval {
    #[cfg(test)]
    pub(super) fn observe(&mut self, epoch: (u64, u64), sequence: u32) {
        self.observe_packet(epoch, sequence, true, now_ms());
    }

    // RTCP highest sequence acknowledges RTP transport packets, including
    // empty padding. Retain the transport watermark as in V1-V5, but count
    // only non-empty media for the mixed current speech suffix. Otherwise
    // an RR ending on padding is rejected even on a wholly current route.
    pub(super) fn observe_packet(
        &mut self,
        epoch: (u64, u64),
        sequence: u32,
        media: bool,
        at: u64,
    ) {
        match self.ingress {
            Some((old_epoch, first, last)) if old_epoch == epoch => {
                if sequence.wrapping_sub(last).cast_signed() <= 0 {
                    return;
                }
                self.ingress = Some((epoch, first, sequence));
            }
            Some((_, _, last)) if sequence.wrapping_sub(last).cast_signed() <= 0 => return,
            _ => {
                self.prior_ingress = self.ingress;
                self.ingress = Some((epoch, sequence, sequence));
                self.prior_observed = std::mem::take(&mut self.observed);
            }
        }
        self.observed.push_back((sequence, media, at));
        if self.observed.len() > 512 {
            self.observed.pop_front();
        }
    }

    /// Current publisher-leg flow on its own monotonic arrival clock.
    /// A browser's packets-sealed counter and an SFU receipt's arrival in
    /// that browser do not delimit the same RTP interval. Do not compare
    /// those clocks here. Count only advancing, non-empty packets from the
    /// same epoch. Known padding is excluded from expected speech; every
    /// unknown sequence position is conservatively counted as missing.
    #[cfg(test)]
    pub(super) fn motion_window(
        &self,
        epoch: (u64, u64),
        now: u64,
    ) -> Option<crate::e2ee_bridge::PublisherMotionInterval> {
        self.motion_window_checked(epoch, now).ok()
    }

    fn motion_window_checked(
        &self,
        epoch: (u64, u64),
        now: u64,
    ) -> Result<crate::e2ee_bridge::PublisherMotionInterval, MotionUnavailable> {
        if self.ingress.ok_or(MotionUnavailable::NoIngress)?.0 != epoch {
            return Err(MotionUnavailable::IngressEpoch);
        }
        let (_, _, last) = *self
            .observed
            .iter()
            .rev()
            .find(|row| row.1)
            .ok_or(MotionUnavailable::NoMedia)?;
        let age = now
            .checked_sub(last)
            .ok_or(MotionUnavailable::ClockBackwards)?;
        if age > 120 {
            return Err(MotionUnavailable::Stale);
        }
        let from = last.saturating_sub(750);
        let mut rows = self.observed.iter().filter(|row| row.2 >= from);
        let &(first_seq, _, first_at) = rows
            .by_ref()
            .find(|row| row.1)
            .ok_or(MotionUnavailable::NoFirstMedia)?;
        let mut previous_at = first_at;
        let mut last_seq = first_seq;
        let mut previous_seq = first_seq;
        let mut media = 1_u32;
        let mut padding = 0_u32;
        let mut between_padding = 0_u32;
        for &(seq, is_media, at) in rows {
            if at < previous_at || at > now {
                return Err(MotionUnavailable::RowClock);
            }
            if seq.wrapping_sub(previous_seq).cast_signed() <= 0 {
                return Err(MotionUnavailable::Sequence);
            }
            previous_seq = seq;
            if !is_media {
                between_padding += 1;
                continue;
            }
            if at
                .checked_sub(previous_at)
                .ok_or(MotionUnavailable::RowClock)?
                > 120
            {
                return Err(MotionUnavailable::Gap);
            }
            previous_at = at;
            last_seq = seq;
            media += 1;
            padding += between_padding;
            between_padding = 0;
        }
        let duration = last
            .checked_sub(first_at)
            .ok_or(MotionUnavailable::DurationClock)?;
        let expected = last_seq
            .wrapping_sub(first_seq)
            .checked_add(1)
            .and_then(|value| value.checked_sub(padding))
            .ok_or(MotionUnavailable::ExpectedCount)?;
        if !(400..=750).contains(&duration) {
            return Err(MotionUnavailable::Duration);
        }
        if !(12..=512).contains(&expected) {
            return Err(MotionUnavailable::ExpectedRange);
        }
        if media < 12 {
            return Err(MotionUnavailable::TooLittleMedia);
        }
        if media > expected {
            return Err(MotionUnavailable::ExcessMedia);
        }
        Ok(crate::e2ee_bridge::PublisherMotionInterval {
            expected: u16::try_from(expected).map_err(|_| MotionUnavailable::Conversion)?,
            received: u16::try_from(media).map_err(|_| MotionUnavailable::Conversion)?,
            duration_ms: u16::try_from(duration).map_err(|_| MotionUnavailable::Conversion)?,
            age_ms: u16::try_from(age).map_err(|_| MotionUnavailable::Conversion)?,
        })
    }

    /// Read-only inspection of an outgoing SFU `ReceiverReport` before it is
    /// written to the wire. Returns the interval classification and, for a
    /// `Mixed` interval spanning a path switch, the exact RFC3550 transport
    /// loss fraction computed strictly over the current-epoch suffix.
    fn inspect_outgoing_report(
        &self,
        epoch: (u64, u64),
        highest: u32,
    ) -> (PublisherReportInterval, Option<u8>) {
        let Some((observed_epoch, first, last)) = self.ingress else {
            return (PublisherReportInterval::Unknown, None);
        };
        if observed_epoch != epoch
            || highest.wrapping_sub(last).cast_signed() > 0
            || self
                .report_highest
                .is_some_and(|prior| highest.wrapping_sub(prior).cast_signed() <= 0)
            || highest.wrapping_sub(first).cast_signed() < 0
        {
            return (PublisherReportInterval::Unknown, None);
        }
        if self
            .report_highest
            .map_or(self.initial_binding && epoch == (0, 0), |previous| {
                previous.wrapping_sub(first).cast_signed() >= 0
            })
        {
            return (PublisherReportInterval::Current, None);
        }
        let (Some(previous), Some(previous_epoch), Some((old_epoch, old_first, old_last))) =
            (self.report_highest, self.report_epoch, self.prior_ingress)
        else {
            return (PublisherReportInterval::Unknown, None);
        };
        if previous_epoch != old_epoch
            || previous.wrapping_sub(old_first).cast_signed() < 0
            || old_last.wrapping_sub(previous).cast_signed() < 0
            || !self
                .prior_observed
                .iter()
                .any(|&(seq, _, _)| seq == previous)
            || !self.observed.iter().any(|&(seq, _, _)| seq == highest)
            || self.observed.front().map(|&(seq, _, _)| seq) != Some(first)
        {
            return (PublisherReportInterval::Unknown, None);
        }
        let expected = highest.wrapping_sub(first).saturating_add(1);
        if !(1..=512).contains(&expected) {
            return (PublisherReportInterval::Unknown, None);
        }
        let received = self
            .observed
            .iter()
            .filter(|&&(seq, media, _)| media && seq.wrapping_sub(first) < expected)
            .count();
        let (Ok(expected_u16), Ok(received_u16)) =
            (u16::try_from(expected), u16::try_from(received))
        else {
            return (PublisherReportInterval::Unknown, None);
        };
        if received_u16 == 0 {
            return (PublisherReportInterval::Unknown, None);
        }
        let transport_received = self
            .observed
            .iter()
            .filter(|&&(seq, _, _)| seq.wrapping_sub(first) < expected)
            .count();
        let transport_lost =
            expected.saturating_sub(u32::try_from(transport_received).unwrap_or(expected));
        let fraction = u8::try_from(transport_lost.saturating_mul(256) / expected).unwrap_or(255);
        (
            PublisherReportInterval::Mixed {
                expected: expected_u16,
                received: received_u16,
            },
            Some(fraction),
        )
    }

    pub(super) fn classify_written_report(
        &mut self,
        epoch: (u64, u64),
        highest: u32,
    ) -> PublisherReportInterval {
        let Some((observed_epoch, first, last)) = self.ingress else {
            return PublisherReportInterval::Unknown;
        };
        if observed_epoch != epoch
            || highest.wrapping_sub(last).cast_signed() > 0
            || self
                .report_highest
                .is_some_and(|prior| highest.wrapping_sub(prior).cast_signed() <= 0)
        {
            return PublisherReportInterval::Unknown;
        }
        let prior = self.report_highest.replace(highest);
        let prior_epoch = self.report_epoch.take();
        if highest.wrapping_sub(first).cast_signed() < 0 {
            // A delayed RR can advance the watermark, but may be
            // attributed to the old epoch only inside its known range.
            self.report_epoch = self
                .prior_ingress
                .and_then(|(old_epoch, old_first, old_last)| {
                    (highest.wrapping_sub(old_first).cast_signed() >= 0
                        && old_last.wrapping_sub(highest).cast_signed() >= 0
                        && self
                            .prior_observed
                            .iter()
                            .any(|&(seq, _, _)| seq == highest))
                    .then_some(old_epoch)
                });
            return PublisherReportInterval::Unknown;
        }
        self.report_epoch = Some(epoch);
        if prior.map_or(self.initial_binding && epoch == (0, 0), |previous| {
            previous.wrapping_sub(first).cast_signed() >= 0
        }) {
            return PublisherReportInterval::Current;
        }
        // A missing baseline or unobserved endpoint can never establish
        // a mixed interval. A first RR on a new binding is still unknown.
        let (Some(previous), Some(previous_epoch), Some((old_epoch, old_first, old_last))) =
            (prior, prior_epoch, self.prior_ingress)
        else {
            return PublisherReportInterval::Unknown;
        };
        if previous_epoch != old_epoch
            || previous.wrapping_sub(old_first).cast_signed() < 0
            || old_last.wrapping_sub(previous).cast_signed() < 0
            || !self
                .prior_observed
                .iter()
                .any(|&(seq, _, _)| seq == previous)
            || !self.observed.iter().any(|&(seq, _, _)| seq == highest)
            || self.observed.front().map(|&(seq, _, _)| seq) != Some(first)
        {
            return PublisherReportInterval::Unknown;
        }
        let expected = highest.wrapping_sub(first).saturating_add(1);
        if !(1..=512).contains(&expected) {
            return PublisherReportInterval::Unknown;
        }
        let received = self
            .observed
            .iter()
            .filter(|&&(seq, media, _)| media && seq.wrapping_sub(first) < expected)
            .count();
        let (Ok(expected), Ok(received)) = (u16::try_from(expected), u16::try_from(received))
        else {
            return PublisherReportInterval::Unknown;
        };
        if received == 0 {
            return PublisherReportInterval::Unknown;
        }
        PublisherReportInterval::Mixed { expected, received }
    }

    #[cfg(test)]
    pub(super) fn accepts_written_report(&mut self, epoch: (u64, u64), highest: u32) -> bool {
        self.classify_written_report(epoch, highest) == PublisherReportInterval::Current
    }
}

impl StreamFeedback {
    pub(super) fn bind(&self, ssrc: u32) -> u64 {
        if let Ok(mut loss) = self.loss.lock()
            && let Ok(mut ingress) = self.audio_ingress.lock()
        {
            loss.reports.clear();
            loss.transmitted_audio = None;
            loss.twcc_published = None;
            let revision = self
                .binding_revision
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            *ingress = PublisherIngressInterval {
                initial_binding: revision == 1,
                ..Default::default()
            };
            self.ext_seq.store(0, Ordering::Relaxed);
            self.ssrc.store(ssrc, Ordering::Relaxed);
            return revision;
        }
        self.binding_revision.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn observe_sequence(&self, seq: u16) {
        self.observe_bound_sequence(self.binding_revision.load(Ordering::Acquire), seq, None);
    }

    #[cfg(test)]
    pub(super) fn observe_bound_sequence(
        &self,
        revision: u64,
        seq: u16,
        audio_epoch: Option<(u64, u64)>,
    ) -> bool {
        self.observe_bound_sequence_with_payload(revision, seq, audio_epoch, true)
    }

    pub(super) fn observe_bound_sequence_with_payload(
        &self,
        revision: u64,
        seq: u16,
        audio_epoch: Option<(u64, u64)>,
        media: bool,
    ) -> bool {
        let Ok(mut ingress) = self.audio_ingress.lock() else {
            return false;
        };
        if self.binding_revision.load(Ordering::Acquire) != revision {
            return false;
        }
        // Zero is a valid extended RTP sequence, including after rollover.
        // Unlike the legacy atomic counter, this owner has an explicit initial state.
        let next = ingress.sequence_highest.map_or(u32::from(seq), |previous| {
            extend_known_sequence(previous, seq)
        });
        ingress.sequence_highest = Some(next);
        self.ext_seq.store(next, Ordering::Relaxed);
        if let Some(epoch) = audio_epoch {
            ingress.observe_packet(epoch, next, media, now_ms());
        }
        true
    }
}

/// The SFU terminates RTCP per leg. Relay only loss fractions, never
/// subscriber identifiers, media, keys or the subscriber's sequence space.
pub(super) struct LossObservation {
    /// Opaque per-publisher observation ID; never an RTP sequence number.
    serial: u32,
    fraction: u8,
    // Only a receiver report ending on confirmed current-path RTP can
    // make an independent zero into affirmative directional evidence.
    current_egress: bool,
    interval: Option<(u16, u16)>,
    relayed: bool,
    at: u64,
    owner: Weak<RtpEndpoint>,
    // The existing egress binding is independent of transport/feedback
    // epochs. A same-epoch numbering rebase must retire this observation.
    stamp: LegStamp,
}

#[derive(Default)]
pub(super) struct SubscriberLoss {
    pub(super) reports: HashMap<String, LossObservation>,
    next_serial: u32,
    transmitted_audio: Option<TransmittedAudioReport>,
    next_report_serial: u32,
    // Independent transport receipt is never inserted into RR reports or held
    // speech pressure. This caches only the opaque identity in the same owner.
    twcc_published: Option<TwccPublished>,
}

struct TwccPublished {
    receiver: Weak<RtpEndpoint>,
    stamp: LegStamp,
    revision: u64,
    ticket: usize,
    serial: u32,
}

struct TransmittedAudioReport {
    interval: PublisherReportInterval,
    serial: u32,
    raw: u8,
    merged: u8,
    held_serial: u32,
    at: u64,
    highest: u32,
    ssrc: u32,
    receiver: Weak<RtpEndpoint>,
    generations: (u64, u64),
    feedback_epochs: (u64, u64),
    leg_revision: u64,
}

impl SubscriberLoss {
    #[cfg(test)]
    pub(super) fn record(
        &mut self,
        id: &str,
        observation: (u8, bool),
        now: u64,
        owner: Weak<RtpEndpoint>,
        stamp: LegStamp,
    ) {
        self.record_interval(id, observation, now, owner, stamp, None);
    }

    pub(super) fn record_interval(
        &mut self,
        id: &str,
        observation: (u8, bool),
        now: u64,
        owner: Weak<RtpEndpoint>,
        stamp: LegStamp,
        interval: Option<(u16, u16)>,
    ) {
        self.reports
            .retain(|_, report| now.saturating_sub(report.at) < RTP_LOSS_REPORT_TTL_MS);
        if self.reports.len() < RTP_MAX_SESSIONS || self.reports.contains_key(id) {
            self.next_serial = self.next_serial.wrapping_add(1).max(1);
            self.reports.insert(
                id.to_owned(),
                LossObservation {
                    serial: self.next_serial,
                    fraction: observation.0,
                    current_egress: observation.1,
                    interval,
                    relayed: false,
                    at: now,
                    owner,
                    stamp,
                },
            );
        }
    }

    /// Cleanup can follow a re-admission on another task. Retire only
    /// the binding that was actually suspended, not a new report which
    /// arrived after the history lock was released.
    pub(super) fn retire_leg(
        &mut self,
        subscriber: &str,
        target: &Arc<RtpEndpoint>,
        stamp: LegStamp,
    ) {
        let target = Arc::downgrade(target);
        if self.reports.get(subscriber).is_some_and(|report| {
            report.owner.ptr_eq(&target)
                && report.stamp.revision == stamp.revision
                && report.stamp.generations == stamp.generations
        }) {
            self.reports.remove(subscriber);
        }
        if self.transmitted_audio.as_ref().is_some_and(|row| {
            row.receiver.ptr_eq(&target)
                && row.leg_revision == stamp.revision
                && row.generations == stamp.generations
        }) {
            self.transmitted_audio = None;
        }
    }

    /// Re-admission after Failed ICE, or an in-place restart that never
    /// reports Failed, must not reissue observations queued on an earlier
    /// path. Only feedback is invalidated on in-place restarts; do not
    /// revoke canonical routes or reset packet numbering as a side effect.
    fn retain_current(&mut self, id: &str, publisher: &Arc<RtpEndpoint>, kind: RtpRouteKind) {
        self.reports.retain(|subscriber, report| {
            report.owner.upgrade().is_some_and(|target| {
                target.outbound(kind).0.lock().ok().is_some_and(|history| {
                    valid_history_leg(
                        &history,
                        (id, publisher),
                        (subscriber, &target),
                        kind,
                        report.stamp,
                    )
                })
            })
        });
    }

    /// r14, audio only: the latest report of each subscriber remains the
    /// current estimate of its downlink until that subscriber reports again
    /// (a 0 % report clears it) or `hold_ms` passes. Never drains.
    fn held_observation(&mut self, now: u64, hold_ms: u64) -> Option<&LossObservation> {
        self.reports
            .retain(|_, report| now.saturating_sub(report.at) < hold_ms);
        self.reports
            .values()
            .filter(|report| report.fraction > 0)
            .max_by_key(|report| (report.fraction, report.at))
    }

    #[cfg(test)]
    pub(super) fn worst_held(&mut self, now: u64, hold_ms: u64) -> Option<u8> {
        self.held_observation(now, hold_ms)
            .map(|report| report.fraction)
    }

    /// Coalesce one batch per tick. Replaying a single lossy RR at 4 Hz
    /// makes the publisher count it as a series of independent observations.
    pub(super) fn take_worst(&mut self, now: u64) -> Option<u8> {
        self.reports
            .retain(|_, report| now.saturating_sub(report.at) < RTP_LOSS_REPORT_TTL_MS);
        self.reports
            .values_mut()
            .filter_map(|report| {
                if std::mem::replace(&mut report.relayed, true) {
                    None
                } else {
                    Some(report.fraction)
                }
            })
            .max()
            .filter(|fraction| *fraction > 0)
    }
}

/// The newest extended sequence of the matching subscriber RTCP report.
/// For duplicate blocks at the same sequence, preserve the worst fraction.
pub(super) fn stream_loss_report(
    packets: &[Box<dyn rtcp::packet::Packet + Send + Sync>],
    ssrc: u32,
) -> Option<(u8, u32, u32)> {
    packets
        .iter()
        .flat_map(|packet| {
            let any = packet.as_any();
            any.downcast_ref::<ReceiverReport>()
                .map(|rr| rr.reports.as_slice())
                .or_else(|| {
                    any.downcast_ref::<SenderReport>()
                        .map(|sr| sr.reports.as_slice())
                })
                .unwrap_or_default()
        })
        .filter(|report| ssrc != 0 && report.ssrc == ssrc)
        .map(|report| {
            (
                report.fraction_lost,
                report.last_sequence_number,
                report.total_lost,
            )
        })
        .reduce(
            |prior, next| match next.1.wrapping_sub(prior.1).cast_signed().cmp(&0) {
                std::cmp::Ordering::Greater => next,
                std::cmp::Ordering::Equal if next.0 > prior.0 => next,
                _ => prior,
            },
        )
}

/// Extend a 16-bit RTP sequence number with the wrap count of `previous`.
pub(super) fn extend_sequence(previous: u32, seq: u16) -> u32 {
    if previous == 0 {
        return u32::from(seq);
    }
    extend_known_sequence(previous, seq)
}

fn extend_known_sequence(previous: u32, seq: u16) -> u32 {
    let cycles = previous & 0xFFFF_0000;
    let last = (previous & 0xFFFF) as u16;
    let delta = seq.wrapping_sub(last).cast_signed();
    if delta <= 0 {
        return previous;
    }
    if seq < last {
        cycles.wrapping_add(0x1_0000) | u32::from(seq)
    } else {
        cycles | u32::from(seq)
    }
}

#[cfg(test)]
pub(super) fn record_subscriber_loss(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
    fraction_lost: u8,
    highest: u32,
) {
    record_subscriber_loss_with_total(subscriber, endpoint, kind, fraction_lost, highest, None);
}

pub(super) fn record_subscriber_loss_with_total(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
    fraction_lost: u8,
    highest: u32,
    total_lost: Option<u32>,
) {
    RTP_SUBSCRIBER_LOSS_REPORTS.fetch_add(1, Ordering::Relaxed);
    let history = match kind {
        RtpRouteKind::Audio => &endpoint.audio_history,
        RtpRouteKind::Video => &endpoint.video_history,
        RtpRouteKind::Screen => &endpoint.screen_history,
    };
    let source = history.lock().ok().and_then(|mut history| {
        let (id, owner) = history.publisher(endpoint)?;
        let epochs = owner.feedback_epochs(endpoint);
        // Reject repeated/out-of-order RRs even after a route recovery:
        // the cached fraction is not evidence about the new transport.
        // Do not turn a repeated zero into proof of good speech either.
        if !route_allowed(&id, &owner, subscriber, endpoint, kind) {
            return None;
        }
        if !history.accept_receiver_report(highest)
            || history.report_ends_on_retired_egress(highest, epochs)
            || (matches!(kind, RtpRouteKind::Audio | RtpRouteKind::Video)
                && history
                    .report_transport_epoch(highest)
                    .is_some_and(|epoch| epoch != epochs))
        {
            RTP_STALE_LOSS_REPORTS.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let media_egress = history.report_egress_epoch(highest) == Some(epochs);
        let interval = match kind {
            RtpRouteKind::Audio | RtpRouteKind::Video => match history.receiver_loss_interval(
                highest,
                total_lost,
                fraction_lost,
                epochs,
                kind,
            ) {
                Some(ReceiverLossObservation::Media(expected, lost)) => Some((expected, lost)),
                Some(ReceiverLossObservation::PaddingOnly) => {
                    RTP_VIDEO_RR_PADDING_ONLY.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                Some(ReceiverLossObservation::CrossEpoch) => {
                    RTP_STALE_LOSS_REPORTS.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                None => None,
            },
            RtpRouteKind::Screen => None,
        };
        let current_egress = media_egress || (kind == RtpRouteKind::Audio && interval.is_some());
        let stamp = LegStamp {
            generations: history.generations,
            epoch: epochs,
            revision: history.binding_revision,
        };
        Some((id, owner, stamp, current_egress, interval))
    });
    // Only a publisher currently routed to this subscriber receives it.
    if let Some((id, publisher, stamp, current_egress, interval)) = source
        && route_allowed(&id, &publisher, subscriber, endpoint, kind)
        && let Ok(mut loss) = publisher.feedback(kind).loss.lock()
    {
        let owner = Arc::downgrade(endpoint);
        if history.lock().ok().is_some_and(|current| {
            valid_history_leg(
                &current,
                (&id, &publisher),
                (subscriber, endpoint),
                kind,
                stamp,
            ) && current.receiver_report_highest == Some(highest)
        }) {
            // Another RTCP task may have advanced the report while this
            // observation waited for the publisher's loss lock.
            loss.record_interval(
                subscriber,
                (fraction_lost, current_egress),
                now_ms(),
                owner,
                stamp,
                interval,
            );
        }
    }
}

/// Address feedback to the publisher's matching media SSRC.
pub(super) fn loss_feedback_report(
    media_ssrc: u32,
    ext_seq: u32,
    fraction_lost: u8,
) -> ReceiverReport {
    ReceiverReport {
        ssrc: 0,
        reports: vec![ReceptionReport {
            ssrc: media_ssrc,
            fraction_lost,
            total_lost: 0,
            last_sequence_number: ext_seq,
            jitter: 0,
            last_sender_report: 0,
            delay: 0,
        }],
        profile_extensions: bytes::Bytes::new(),
    }
}

pub(super) fn take_feedback(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
) -> Option<ReceiverReport> {
    let stream = publisher.feedback(kind);
    let mut loss = stream.loss.lock().ok()?;
    if loss.reports.is_empty() {
        return None;
    }
    // A subscription can be withdrawn or replaced between RR and flush.
    loss.retain_current(id, publisher, kind);
    let fraction = loss.take_worst(now_ms())?;
    let ssrc = stream.ssrc.load(Ordering::Relaxed);
    let seq = stream.ext_seq.load(Ordering::Relaxed);
    (ssrc != 0).then(|| loss_feedback_report(ssrc, seq, fraction))
}

/// A peer-local handle to the canonical forwarding endpoint. SSRCs are
/// unique only inside one RTP session, never across peer connections. A
/// weak reference prevents a retired peer or its interceptor from owning
/// the endpoint; no second loss cache or periodic replay is needed.
#[derive(Clone, Default)]
pub(crate) struct AudioDownlinkFeedback(pub(super) Arc<OnceLock<(String, Weak<RtpEndpoint>)>>);

pub(super) struct AudioLossSnapshot {
    id: String,
    publisher: Arc<RtpEndpoint>,
    ssrc: u32,
    stream_revision: u64,
    pub(super) held: Option<(u8, u32)>,
    direct: Option<AudioReportLeg>,
}

struct AudioReportLeg {
    subscriber: String,
    target: Arc<RtpEndpoint>,
    generations: (u64, u64),
    feedback_epochs: (u64, u64),
    revision: u64,
}

impl AudioReportLeg {
    fn current(&self, id: &str, publisher: &Arc<RtpEndpoint>) -> bool {
        direct_audio_route(id, publisher).is_some_and(|(subscriber, target)| {
            subscriber == self.subscriber && Arc::ptr_eq(&target, &self.target)
        }) && self.generations == publisher.leg_generations(&self.target)
            && self.feedback_epochs == publisher.feedback_epochs(&self.target)
            && self
                .target
                .audio_history
                .lock()
                .ok()
                .is_some_and(|history| {
                    history.binding_revision == self.revision
                        && history.bound_to(id, publisher, self.generations)
                })
    }
}

impl AudioLossSnapshot {
    pub(super) fn record_confirmed_write(&self, raw: u8, merged: u8, highest: u32, now: u64) {
        self.record_report(raw, merged, highest, now, true);
    }

    #[cfg(test)]
    pub(super) fn record_write(&self, raw: u8, merged: u8, highest: u32, now: u64) {
        self.record_report(raw, merged, highest, now, false);
    }

    fn record_report(&self, raw: u8, merged: u8, highest: u32, now: u64, check_ingress: bool) {
        #[cfg(feature = "field-trace")]
        crate::field_trace::record(
            crate::field_trace::Event::ReceiverReport,
            file!(),
            line!(),
            column!(),
            u64::from(raw),
            u64::from(merged),
            u64::from(check_ingress),
        );
        let Some(leg) = self.direct.as_ref() else {
            return;
        };
        let stream = self.publisher.feedback(RtpRouteKind::Audio);
        if !leg.current(&self.id, &self.publisher) {
            return;
        }
        let Ok(mut loss) = stream.loss.lock() else {
            return;
        };
        if stream.ssrc.load(Ordering::Relaxed) != self.ssrc
            || stream.binding_revision.load(Ordering::Acquire) != self.stream_revision
            || !leg.current(&self.id, &self.publisher)
            || loss.transmitted_audio.as_ref().is_some_and(|prior| {
                prior.ssrc == self.ssrc
                    && prior.generations == leg.generations
                    && prior.feedback_epochs == leg.feedback_epochs
                    && prior.leg_revision == leg.revision
                    && highest.wrapping_sub(prior.highest).cast_signed() <= 0
            })
        {
            return;
        }
        // Commit the ingress interval and its proof under the same loss lock.
        // Otherwise a delayed writer can restore proof after a newer mixed
        // interval withdrew it. The lock order matches stream replacement.
        let interval = if check_ingress {
            stream.audio_ingress.lock().ok().map_or(
                PublisherReportInterval::Unknown,
                |mut ingress| {
                    ingress.classify_written_report(
                        (leg.generations.0, leg.feedback_epochs.0),
                        highest,
                    )
                },
            )
        } else {
            PublisherReportInterval::Current
        };
        if interval == PublisherReportInterval::Unknown {
            if loss
                .transmitted_audio
                .as_ref()
                .is_some_and(|previous| highest.wrapping_sub(previous.highest).cast_signed() > 0)
            {
                loss.transmitted_audio = None;
                drop(loss);
                self.publisher.audio_report_ready.notify_one();
            }
            return;
        }
        loss.next_report_serial = loss.next_report_serial.wrapping_add(1).max(1);
        loss.transmitted_audio = Some(TransmittedAudioReport {
            interval,
            serial: loss.next_report_serial,
            raw,
            merged,
            held_serial: if merged > raw {
                self.held.map_or(0, |row| row.1)
            } else {
                0
            },
            at: now,
            highest,
            ssrc: self.ssrc,
            receiver: Arc::downgrade(&leg.target),
            generations: leg.generations,
            feedback_epochs: leg.feedback_epochs,
            leg_revision: leg.revision,
        });
        drop(loss);
        // Wake the existing receipt owner only after an actual successful RR write.
        self.publisher.audio_report_ready.notify_one();
    }
}

impl AudioDownlinkFeedback {
    fn publisher(&self) -> Option<Arc<RtpEndpoint>> {
        self.0.get()?.1.upgrade()
    }

    pub(super) fn bind(
        &self,
        id: String,
        endpoint: &Arc<RtpEndpoint>,
    ) -> Result<(), webrtc::Error> {
        self.0
            .set((id, Arc::downgrade(endpoint)))
            .map_err(|_| webrtc::Error::ErrConnectionClosed)
    }

    pub(super) fn snapshot(&self, now: u64) -> Option<AudioLossSnapshot> {
        let (id, weak) = self.0.get()?;
        let publisher = weak.upgrade()?;
        let stream = publisher.feedback(RtpRouteKind::Audio);
        let mut direct = direct_audio_route(id, &publisher).and_then(|(subscriber, target)| {
            let generations = publisher.leg_generations(&target);
            let feedback_epochs = publisher.feedback_epochs(&target);
            let revision = {
                let history = target.audio_history.lock().ok()?;
                if !history.bound_to(id, &publisher, generations) {
                    return None;
                }
                history.binding_revision
            };
            Some(AudioReportLeg {
                subscriber,
                target,
                generations,
                feedback_epochs,
                revision,
            })
        });
        // Bind/track replacement clears both loss and report evidence under this lock.
        let mut loss = stream.loss.lock().ok()?;
        let ssrc = stream.ssrc.load(Ordering::Relaxed);
        let stream_revision = stream.binding_revision.load(Ordering::Acquire);
        if ssrc == 0 {
            return None;
        }
        loss.retain_current(id, &publisher, RtpRouteKind::Audio);
        let held = loss
            .held_observation(now, RTP_AUDIO_LOSS_HOLD_MS)
            .map(|row| {
                if direct.as_ref().is_some_and(|leg| {
                    !row.owner.ptr_eq(&Arc::downgrade(&leg.target))
                        || row.stamp.generations != leg.generations
                        || row.stamp.epoch != leg.feedback_epochs
                        || row.stamp.revision != leg.revision
                }) {
                    direct = None; // group/changed route can still use legacy pressure, never direct proof.
                }
                (row.fraction.min(RTP_AUDIO_LOSS_HOLD_MAX), row.serial)
            });
        drop(loss);
        Some(AudioLossSnapshot {
            id: id.clone(),
            publisher,
            ssrc,
            stream_revision,
            held,
            direct,
        })
    }

    #[cfg(test)]
    pub(super) fn held(&self, now: u64) -> Option<(u32, u8)> {
        let snapshot = self.snapshot(now)?;
        Some((snapshot.ssrc, snapshot.held?.0))
    }
}

pub(super) type RtcpBatch = [Box<dyn rtcp::packet::Packet + Send + Sync>];

/// Rewrite `fraction_lost` of outgoing SFU RR blocks whose interval spans
/// a path switch / retired epoch so handover blackout packets never leak to
/// the publisher as raw uplink loss. `isolate(ssrc, highest)` returns
/// `Some(fraction)` when the report must be rewritten, or `None` to leave
/// genuine current-epoch loss untouched.
fn isolate_uplink_loss(
    packets: &RtcpBatch,
    isolate: impl Fn(u32, u32) -> Option<u8>,
) -> Option<Vec<Box<dyn rtcp::packet::Packet + Send + Sync>>> {
    let mut changed = false;
    let rewritten: Vec<Box<dyn rtcp::packet::Packet + Send + Sync>> = packets
        .iter()
        .map(|packet| {
            if let Some(rr) = packet.as_any().downcast_ref::<ReceiverReport>() {
                let mut copy = rr.clone();
                let mut touched = false;
                for report in &mut copy.reports {
                    if let Some(fraction) = isolate(report.ssrc, report.last_sequence_number)
                        && report.fraction_lost != fraction
                    {
                        report.fraction_lost = fraction;
                        touched = true;
                    }
                }
                if touched {
                    changed = true;
                    let boxed: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(copy);
                    return boxed;
                }
            }
            packet.cloned()
        })
        .collect();
    changed.then_some(rewritten)
}

/// Raise `fraction_lost` of RR blocks about a publisher audio SSRC to the
/// held downlink loss. Everything else (sequence, cumulative loss, jitter,
/// LSR/DLSR for RTT) stays the SFU's own measurement. None = unchanged.
pub(super) fn merge_downlink_loss(
    packets: &RtcpBatch,
    held: impl Fn(u32) -> Option<u8>,
) -> Option<Vec<Box<dyn rtcp::packet::Packet + Send + Sync>>> {
    let mut changed = false;
    let merged = packets
        .iter()
        .map(|packet| {
            if let Some(rr) = packet.as_any().downcast_ref::<ReceiverReport>() {
                let mut copy = rr.clone();
                let mut touched = false;
                for report in &mut copy.reports {
                    if let Some(fraction) = held(report.ssrc)
                        && fraction > report.fraction_lost
                    {
                        report.fraction_lost = fraction;
                        touched = true;
                    }
                }
                if touched {
                    changed = true;
                    let boxed: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(copy);
                    return boxed;
                }
            }
            packet.cloned()
        })
        .collect();
    changed.then_some(merged)
}

pub(super) type BoxedFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
pub(super) type InterceptorResult<T> = Result<T, webrtc::interceptor::Error>;
pub(super) type RtcpWriterArc = Arc<dyn webrtc::interceptor::RTCPWriter + Send + Sync>;
type RtcpReaderArc = Arc<dyn webrtc::interceptor::RTCPReader + Send + Sync>;
pub(super) type RtpWriterArc = Arc<dyn webrtc::interceptor::RTPWriter + Send + Sync>;
pub(super) type RtpReaderArc = Arc<dyn webrtc::interceptor::RTPReader + Send + Sync>;
pub(super) type StreamInfo = webrtc::interceptor::stream_info::StreamInfo;

/// Publisher-leg NACK retry cooldown: fast enough to recover a lost NACK on
/// 40 ms paths while cutting 180 ms RTT duplicate NACKs from 9 down to 2-3.
pub(super) const PUBLISHER_NACK_RETRY_MS: u64 = 60;
/// Periodic check interval for paced retries and bounded expiry.
const PUBLISHER_NACK_TICK_MS: u64 = 20;
/// Maximum lifetime of an unrecovered publisher-leg gap before expiring so
/// unrecoverable or padding-only gaps never cause an infinite NACK storm.
pub(super) const PUBLISHER_NACK_MAX_AGE_MS: u64 = 450;
pub(super) const PUBLISHER_NACK_MAX_ATTEMPTS: u8 = 6;
pub(super) const PUBLISHER_NACK_MAX_GAP: u16 = 64;
const PUBLISHER_NACK_MAX_TRACKED: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PendingPublisherNack {
    pub(super) generation: u64,
    pub(super) first_seen: u64,
    pub(super) last_nacked: u64,
    pub(super) attempts: u8,
}

/// Canonical per-SSRC state for publisher-leg NACK generation: immediate
/// first NACK on gap detection, paced retries, late-packet cancellation, and
/// bounded expiry.
#[derive(Default)]
pub(super) struct PublisherNackStream {
    next_gap_generation: u64,
    pub(super) highest_seq: Option<u16>,
    pub(super) missing: HashMap<u16, PendingPublisherNack>,
}

impl PublisherNackStream {
    /// Observes an incoming publisher RTP sequence number. Returns newly
    /// detected missing sequences that should be requested via NACK immediately (0 ms).
    pub(super) fn observe_rtp(&mut self, seq: u16, now: u64) -> Vec<u16> {
        let Some(high) = self.highest_seq else {
            self.highest_seq = Some(seq);
            return Vec::new();
        };
        let delta = seq.wrapping_sub(high).cast_signed();
        if delta > 0 {
            let gap = seq.wrapping_sub(high).wrapping_sub(1);
            self.highest_seq = Some(seq);
            if gap == 0 {
                return Vec::new();
            }
            if gap > PUBLISHER_NACK_MAX_GAP {
                self.missing.retain(|_, entry| {
                    now.saturating_sub(entry.first_seen) <= PUBLISHER_NACK_MAX_AGE_MS
                });
                return Vec::new();
            }
            let mut immediate = Vec::with_capacity(usize::from(gap));
            let mut cur = high.wrapping_add(1);
            while cur != seq {
                if self.missing.len() < PUBLISHER_NACK_MAX_TRACKED {
                    self.next_gap_generation = self.next_gap_generation.wrapping_add(1);
                    self.missing.insert(
                        cur,
                        PendingPublisherNack {
                            generation: self.next_gap_generation,
                            first_seen: now,
                            last_nacked: now,
                            attempts: 1,
                        },
                    );
                    immediate.push(cur);
                }
                cur = cur.wrapping_add(1);
            }
            immediate
        } else {
            self.missing.remove(&seq);
            Vec::new()
        }
    }

    /// Subscriber-driven retry of a tracked uplink gap. Returns true only
    /// when the sequence is a currently tracked gap inside the 450 ms TTL,
    /// below the 6-attempt budget, and past the 60 ms retry cooldown. The
    /// attempt is charged to the same budget as the paced retries.
    pub(super) fn retry_tracked_now(&mut self, seq: u16, now: u64) -> bool {
        let Some(entry) = self.missing.get_mut(&seq) else {
            return false;
        };
        if now.saturating_sub(entry.first_seen) > PUBLISHER_NACK_MAX_AGE_MS
            || entry.attempts >= PUBLISHER_NACK_MAX_ATTEMPTS
        {
            self.missing.remove(&seq);
            return false;
        }
        if now.saturating_sub(entry.last_nacked) < PUBLISHER_NACK_RETRY_MS {
            return false;
        }
        entry.last_nacked = now;
        entry.attempts = entry.attempts.saturating_add(1);
        true
    }

    /// Expires old/exhausted gaps and returns sequences due for a paced retry.
    pub(super) fn poll_retries(&mut self, now: u64) -> Vec<u16> {
        self.missing.retain(|_, entry| {
            now.saturating_sub(entry.first_seen) <= PUBLISHER_NACK_MAX_AGE_MS
                && entry.attempts < PUBLISHER_NACK_MAX_ATTEMPTS
        });
        let mut due = Vec::new();
        for (&seq, entry) in &mut self.missing {
            if now.saturating_sub(entry.last_nacked) >= PUBLISHER_NACK_RETRY_MS {
                entry.last_nacked = now;
                entry.attempts = entry.attempts.saturating_add(1);
                due.push(seq);
            }
        }
        due.sort_unstable();
        due
    }
}

fn stream_supports_nack(info: &StreamInfo) -> bool {
    info.rtcp_feedback
        .iter()
        .any(|fb| fb.typ.eq_ignore_ascii_case("nack") && fb.parameter.is_empty())
}

/// A charged retry belongs to exactly one binding and gap generation.
pub(super) struct ImmediateNackBatch {
    pub(super) ssrc: u32,
    stream: Weak<Mutex<PublisherNackStream>>,
    pub(super) entries: Vec<(u16, PendingPublisherNack)>,
}

impl ImmediateNackBatch {
    pub(super) fn from_selected(
        ssrc: u32,
        stream: &Arc<Mutex<PublisherNackStream>>,
        state: &PublisherNackStream,
        sequences: Vec<u16>,
    ) -> Option<Self> {
        let entries: Vec<_> = sequences
            .into_iter()
            .filter_map(|seq| Some((seq, *state.missing.get(&seq)?)))
            .collect();
        (!entries.is_empty()).then(|| Self {
            ssrc,
            stream: Arc::downgrade(stream),
            entries,
        })
    }

    fn live_sequences(&self, streams: &PublisherNackStreams, now: u64) -> Vec<u16> {
        let Ok(bindings) = streams.lock() else {
            return Vec::new();
        };
        let Some(stream) = bindings.get(&self.ssrc) else {
            return Vec::new();
        };
        if !self.stream.ptr_eq(&Arc::downgrade(stream)) {
            return Vec::new();
        }
        let Ok(state) = stream.lock() else {
            return Vec::new();
        };
        self.entries
            .iter()
            .filter_map(|&(seq, stamp)| {
                (state.missing.get(&seq) == Some(&stamp)
                    && now >= stamp.last_nacked
                    && now
                        .checked_sub(stamp.first_seen)
                        .is_some_and(|age| age <= PUBLISHER_NACK_MAX_AGE_MS)
                    && (1..=PUBLISHER_NACK_MAX_ATTEMPTS).contains(&stamp.attempts))
                .then_some(seq)
            })
            .collect()
    }
}
type ImmediateNackRx = tokio::sync::mpsc::Receiver<ImmediateNackBatch>;
type PublisherNackStreams = Arc<Mutex<HashMap<u32, Arc<Mutex<PublisherNackStream>>>>>;

pub(super) struct PublisherNackBuilder;

impl webrtc::interceptor::InterceptorBuilder for PublisherNackBuilder {
    fn build(
        &self,
        _id: &str,
    ) -> InterceptorResult<Arc<dyn webrtc::interceptor::Interceptor + Send + Sync>> {
        let (immediate_tx, immediate_rx) = tokio::sync::mpsc::channel(128);
        let (close_tx, close_rx) = tokio::sync::mpsc::channel(1);
        Ok(Arc::new(PublisherNackInterceptor {
            streams: Arc::new(Mutex::new(HashMap::new())),
            immediate_tx,
            immediate_rx: Mutex::new(Some(immediate_rx)),
            close_tx: Mutex::new(Some(close_tx)),
            close_rx: Mutex::new(Some(close_rx)),
        }))
    }
}

/// One canonical owner of SFU -> publisher NACKs: sends the first NACK
/// immediately on gap arrival, paces retries, and expires stale gaps.
struct PublisherNackInterceptor {
    streams: PublisherNackStreams,
    immediate_tx: tokio::sync::mpsc::Sender<ImmediateNackBatch>,
    immediate_rx: Mutex<Option<ImmediateNackRx>>,
    close_tx: Mutex<Option<tokio::sync::mpsc::Sender<()>>>,
    close_rx: Mutex<Option<tokio::sync::mpsc::Receiver<()>>>,
}

impl PublisherNackInterceptor {
    async fn write_nack(
        rtcp_writer: &RtcpWriterArc,
        sender_ssrc: u32,
        batch: ImmediateNackBatch,
        streams: &PublisherNackStreams,
    ) {
        // Revalidate after queueing/backpressure; never hold a lock across I/O.
        let seqs = batch.live_sequences(streams, now_ms());
        super::RTP_PUBLISHER_NACK_STALE
            .fetch_add((batch.entries.len() - seqs.len()) as u64, Ordering::Relaxed);
        if seqs.is_empty() {
            return;
        }
        let nack = TransportLayerNack {
            sender_ssrc,
            media_ssrc: batch.ssrc,
            nacks: webrtc::rtcp::transport_feedbacks::transport_layer_nack::nack_pairs_from_sequence_numbers(&seqs),
        };
        let attrs = webrtc::interceptor::Attributes::new();
        if tokio::time::timeout(
            RTP_LOSS_RELAY_WRITE_TIMEOUT,
            rtcp_writer.write(&[Box::new(nack)], &attrs),
        )
        .await
        .is_err()
        {
            super::RTP_PUBLISHER_NACK_WRITE_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn run(
        rtcp_writer: RtcpWriterArc,
        streams: PublisherNackStreams,
        mut immediate_rx: ImmediateNackRx,
        mut close_rx: tokio::sync::mpsc::Receiver<()>,
    ) {
        let sender_ssrc = u32::try_from(now_ms() & 0xFFFF_FFFF)
            .unwrap_or(1)
            .wrapping_mul(0x9E37_79B1)
            .max(1);
        let mut ticker = tokio::time::interval(Duration::from_millis(PUBLISHER_NACK_TICK_MS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate initial tick so retries start after one interval.
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = close_rx.recv() => {
                    return;
                }
                maybe = immediate_rx.recv() => {
                    let Some(batch) = maybe else {
                        return;
                    };
                    Self::write_nack(&rtcp_writer, sender_ssrc, batch, &streams).await;
                }
                _ = ticker.tick() => {
                    let now = now_ms();
                    let due: Vec<ImmediateNackBatch> = streams
                        .lock()
                        .ok()
                        .map(|guard| {
                            guard
                                .iter()
                                .filter_map(|(&ssrc, stream)| {
                                    let mut state = stream.lock().ok()?;
                                    let seqs = state.poll_retries(now);
                                    ImmediateNackBatch::from_selected(ssrc, stream, &state, seqs)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    for batch in due {
                        Self::write_nack(&rtcp_writer, sender_ssrc, batch, &streams).await;
                    }
                }
            }
        }
    }
}

impl webrtc::interceptor::Interceptor for PublisherNackInterceptor {
    fn bind_rtcp_reader<'a, 'async_trait>(
        &'a self,
        reader: RtcpReaderArc,
    ) -> BoxedFuture<'async_trait, RtcpReaderArc>
    where
        'a: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { reader })
    }

    fn bind_rtcp_writer<'a, 'async_trait>(
        &'a self,
        writer: RtcpWriterArc,
    ) -> BoxedFuture<'async_trait, RtcpWriterArc>
    where
        'a: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let immediate_rx = self.immediate_rx.lock().ok().and_then(|mut g| g.take());
            let close_rx = self.close_rx.lock().ok().and_then(|mut g| g.take());
            if let (Some(immediate_rx), Some(close_rx)) = (immediate_rx, close_rx) {
                let writer_clone = Arc::clone(&writer);
                let streams = Arc::clone(&self.streams);
                tokio::spawn(Self::run(writer_clone, streams, immediate_rx, close_rx));
            }
            writer
        })
    }

    fn bind_local_stream<'a, 'b, 'async_trait>(
        &'a self,
        _info: &'b StreamInfo,
        writer: RtpWriterArc,
    ) -> BoxedFuture<'async_trait, RtpWriterArc>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { writer })
    }

    fn unbind_local_stream<'a, 'b, 'async_trait>(
        &'a self,
        _info: &'b StreamInfo,
    ) -> BoxedFuture<'async_trait, ()>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {})
    }

    fn bind_remote_stream<'a, 'b, 'async_trait>(
        &'a self,
        info: &'b StreamInfo,
        reader: RtpReaderArc,
    ) -> BoxedFuture<'async_trait, RtpReaderArc>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        Self: 'async_trait,
    {
        let supports = stream_supports_nack(info);
        let ssrc = info.ssrc;
        Box::pin(async move {
            if !supports {
                return reader;
            }
            let stream = Arc::new(Mutex::new(PublisherNackStream::default()));
            if let Ok(mut guard) = self.streams.lock() {
                guard.insert(ssrc, Arc::clone(&stream));
            }
            if info.mime_type.to_ascii_lowercase().starts_with("video/")
                && let Ok(mut registry) = PUBLISHER_VIDEO_NACK_STREAMS.lock()
            {
                registry
                    .entry(ssrc)
                    .or_default()
                    .push(PublisherVideoNackHandle {
                        ssrc,
                        stream: Arc::clone(&stream),
                        immediate_tx: self.immediate_tx.clone(),
                    });
            }
            let wrapped: RtpReaderArc = Arc::new(PublisherNackReader {
                inner: reader,
                ssrc,
                stream,
                immediate_tx: self.immediate_tx.clone(),
            });
            wrapped
        })
    }

    fn unbind_remote_stream<'a, 'b, 'async_trait>(
        &'a self,
        info: &'b StreamInfo,
    ) -> BoxedFuture<'async_trait, ()>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        Self: 'async_trait,
    {
        let ssrc = info.ssrc;
        let streams = Arc::clone(&self.streams);
        Box::pin(async move {
            let removed = streams
                .lock()
                .ok()
                .and_then(|mut guard| guard.remove(&ssrc));
            if let Some(removed) = removed
                && let Ok(mut registry) = PUBLISHER_VIDEO_NACK_STREAMS.lock()
                && let Some(list) = registry.get_mut(&ssrc)
            {
                list.retain(|handle| !Arc::ptr_eq(&handle.stream, &removed));
                if list.is_empty() {
                    registry.remove(&ssrc);
                }
            }
        })
    }

    fn close<'a, 'async_trait>(&'a self) -> BoxedFuture<'async_trait, InterceptorResult<()>>
    where
        'a: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let tx = self.close_tx.lock().ok().and_then(|mut g| g.take());
            if let Some(tx) = tx {
                let _ = tx.try_send(());
            }
            Ok(())
        })
    }
}

struct PublisherNackReader {
    inner: RtpReaderArc,
    ssrc: u32,
    stream: Arc<Mutex<PublisherNackStream>>,
    immediate_tx: tokio::sync::mpsc::Sender<ImmediateNackBatch>,
}

impl webrtc::interceptor::RTPReader for PublisherNackReader {
    fn read<'a, 'b, 'c, 'async_trait>(
        &'a self,
        buf: &'b mut [u8],
        attributes: &'c webrtc::interceptor::Attributes,
    ) -> BoxedFuture<
        'async_trait,
        InterceptorResult<(webrtc::rtp::packet::Packet, webrtc::interceptor::Attributes)>,
    >
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let (pkt, attrs) = self.inner.read(buf, attributes).await?;
            let immediate = self.stream.lock().ok().and_then(|mut s| {
                let seqs = s.observe_rtp(pkt.header.sequence_number, now_ms());
                ImmediateNackBatch::from_selected(self.ssrc, &self.stream, &s, seqs)
            });
            if let Some(batch) = immediate {
                let _ = self.immediate_tx.try_send(batch);
            }
            Ok((pkt, attrs))
        })
    }
}

pub(super) struct DownlinkLossMergeBuilder(pub(super) AudioDownlinkFeedback);

impl webrtc::interceptor::InterceptorBuilder for DownlinkLossMergeBuilder {
    fn build(
        &self,
        _id: &str,
    ) -> InterceptorResult<Arc<dyn webrtc::interceptor::Interceptor + Send + Sync>> {
        Ok(Arc::new(DownlinkLossMerge(self.0.clone())))
    }
}

/// Wraps only the RTCP writer; RTP and incoming RTCP pass through untouched.
struct DownlinkLossMerge(AudioDownlinkFeedback);

impl webrtc::interceptor::Interceptor for DownlinkLossMerge {
    fn bind_rtcp_reader<'a, 'async_trait>(
        &'a self,
        reader: RtcpReaderArc,
    ) -> BoxedFuture<'async_trait, RtcpReaderArc>
    where
        'a: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { reader })
    }

    fn bind_rtcp_writer<'a, 'async_trait>(
        &'a self,
        writer: RtcpWriterArc,
    ) -> BoxedFuture<'async_trait, RtcpWriterArc>
    where
        'a: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let merged: RtcpWriterArc = Arc::new(DownlinkLossWriter {
                inner: writer,
                feedback: self.0.clone(),
            });
            merged
        })
    }

    fn bind_local_stream<'a, 'b, 'async_trait>(
        &'a self,
        info: &'b StreamInfo,
        writer: RtpWriterArc,
    ) -> BoxedFuture<'async_trait, RtpWriterArc>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            if twcc_enabled()
                && let Some(ext) = info
                    .rtp_header_extensions
                    .iter()
                    .find(|ext| ext.uri == TWCC_URI)
                    .and_then(|ext| u8::try_from(ext.id).ok())
                    .filter(|id| *id != 0)
            {
                let wrapped: RtpWriterArc = Arc::new(TwccWireWriter {
                    inner: writer,
                    feedback: self.0.clone(),
                    ext,
                });
                wrapped
            } else {
                writer
            }
        })
    }

    fn unbind_local_stream<'a, 'b, 'async_trait>(
        &'a self,
        _info: &'b StreamInfo,
    ) -> BoxedFuture<'async_trait, ()>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {})
    }

    fn bind_remote_stream<'a, 'b, 'async_trait>(
        &'a self,
        _info: &'b StreamInfo,
        reader: RtpReaderArc,
    ) -> BoxedFuture<'async_trait, RtpReaderArc>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { reader })
    }

    fn unbind_remote_stream<'a, 'b, 'async_trait>(
        &'a self,
        _info: &'b StreamInfo,
    ) -> BoxedFuture<'async_trait, ()>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {})
    }

    fn close<'a, 'async_trait>(&'a self) -> BoxedFuture<'async_trait, InterceptorResult<()>>
    where
        'a: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(()) })
    }
}

pub(super) struct DownlinkLossWriter {
    pub(super) inner: RtcpWriterArc,
    pub(super) feedback: AudioDownlinkFeedback,
}

impl webrtc::interceptor::RTCPWriter for DownlinkLossWriter {
    fn write<'a, 'b, 'c, 'async_trait>(
        &'a self,
        pkts: &'b RtcpBatch,
        attributes: &'c webrtc::interceptor::Attributes,
    ) -> BoxedFuture<'async_trait, InterceptorResult<usize>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let Some(publisher) = self.feedback.publisher() else {
                return self.inner.write(pkts, attributes).await;
            };
            let publisher_epoch = publisher.ingress_epoch();
            let isolated = isolate_uplink_loss(pkts, |ssrc, highest| {
                if ssrc == 0 {
                    return None;
                }
                let stream = [
                    RtpRouteKind::Audio,
                    RtpRouteKind::Video,
                    RtpRouteKind::Screen,
                ]
                .into_iter()
                .map(|kind| publisher.feedback(kind))
                .find(|stream| stream.ssrc.load(Ordering::Relaxed) == ssrc)?;
                let ingress = stream.audio_ingress.lock().ok()?;
                match ingress.inspect_outgoing_report(publisher_epoch, highest) {
                    (PublisherReportInterval::Current, _) => None,
                    (PublisherReportInterval::Mixed { .. }, Some(current_fraction)) => {
                        Some(current_fraction)
                    }
                    _ => Some(0),
                }
            });
            let uplink_batch = isolated.as_deref().unwrap_or(pkts);
            let receiver_fraction = |batch: &RtcpBatch, target_ssrc: u32| {
                batch
                    .iter()
                    .filter_map(|packet| packet.as_any().downcast_ref::<ReceiverReport>())
                    .flat_map(|rr| &rr.reports)
                    .filter(|r| r.ssrc == target_ssrc)
                    .map(|r| (r.fraction_lost, r.last_sequence_number))
                    .reduce(|old, new| {
                        if new.1.wrapping_sub(old.1).cast_signed() > 0
                            || (new.1 == old.1 && new.0 > old.0)
                        {
                            new
                        } else {
                            old
                        }
                    })
            };
            let snapshot = self.feedback.snapshot(now_ms());
            let raw = snapshot
                .as_ref()
                .and_then(|snap| receiver_fraction(uplink_batch, snap.ssrc));
            let merged = snapshot.as_ref().and_then(|snap| {
                snap.held.and_then(|(fraction, _)| {
                    merge_downlink_loss(uplink_batch, |ssrc| {
                        (ssrc == snap.ssrc).then_some(fraction)
                    })
                })
            });
            let batch = merged.as_deref().unwrap_or(uplink_batch);
            if merged.is_some() {
                RTP_RELAYED_LOSS_REPORTS.fetch_add(1, Ordering::Relaxed);
            }
            let actual = snapshot
                .as_ref()
                .and_then(|snap| receiver_fraction(batch, snap.ssrc));
            let result = self.inner.write(batch, attributes).await;
            if result.as_ref().is_ok_and(|bytes| *bytes > 0) {
                let mut audio_classified = false;
                if let (Some(snap), Some((raw, highest)), Some((merged, same_highest))) =
                    (snapshot.as_ref(), raw, actual)
                    && highest == same_highest
                    && snap.direct.is_some()
                {
                    snap.record_confirmed_write(raw, merged, highest, now_ms());
                    audio_classified = true;
                }
                for kind in [
                    RtpRouteKind::Audio,
                    RtpRouteKind::Video,
                    RtpRouteKind::Screen,
                ] {
                    if kind == RtpRouteKind::Audio && audio_classified {
                        continue;
                    }
                    let stream = publisher.feedback(kind);
                    let ssrc = stream.ssrc.load(Ordering::Relaxed);
                    if ssrc != 0
                        && let Some((_, highest)) = receiver_fraction(batch, ssrc)
                        && let Ok(mut ingress) = stream.audio_ingress.lock()
                    {
                        let _ = ingress.classify_written_report(publisher_epoch, highest);
                    }
                }
            }
            result
        })
    }
}

// An advancing browser packetsSent counter can describe a dead uplink.
// Return the actual ingress count, only to the same publisher on a live,
// authorized audio route. Missing reports carry no failure information.
pub(super) fn receipt_allowed(id: &str, publisher: &Arc<RtpEndpoint>) -> bool {
    let target = ROUTES
        .lock()
        .ok()
        .and_then(|routes| routes.get(id)?.audio.first().cloned());
    target.is_some_and(|(subscriber, recipient)| {
        recipient.upgrade().is_some_and(|target| {
            route_allowed(id, publisher, &subscriber, &target, RtpRouteKind::Audio)
        })
    })
}

/// A distinct downstream report must belong to the exact current direct
/// subscriber and both route epochs. An absent or stale observation and
/// a group call cannot be treated as evidence of good remote speech.
fn direct_audio_route(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
) -> Option<(String, Arc<RtpEndpoint>)> {
    let (subscriber, receiver) = {
        let routes = ROUTES.lock().ok()?;
        let snapshot = routes.get(id)?;
        if snapshot.audio.len() != 1
            || !snapshot
                .publisher
                .upgrade()
                .is_some_and(|p| Arc::ptr_eq(&p, publisher))
        {
            return None;
        }
        snapshot.audio.first()?.clone()
    };
    let receiver = receiver.upgrade()?;
    if !route_allowed(id, publisher, &subscriber, &receiver, RtpRouteKind::Audio) {
        return None;
    }
    Some((subscriber, receiver))
}

/// A direct numeric receipt must not combine observations that were taken on
/// different live subscriber legs. Capture the canonical route before reading
/// any individual observation, then revalidate after all independent reads.
/// This fence does not create routing authority or renew report clocks.
pub(super) struct AudioReceiptScope {
    subscriber: String,
    receiver: Arc<RtpEndpoint>,
    stamp: LegStamp,
    stream_revision: u64,
}

impl AudioReceiptScope {
    pub(super) fn capture(id: &str, publisher: &Arc<RtpEndpoint>) -> Option<Self> {
        let (subscriber, receiver) = direct_audio_route(id, publisher)?;
        let stream = publisher.feedback(RtpRouteKind::Audio);
        let stream_revision = stream.binding_revision.load(Ordering::Acquire);
        let stamp = {
            let history = receiver.audio_history.lock().ok()?;
            let stamp = history.stamp(publisher, &receiver);
            valid_history_leg(
                &history,
                (id, publisher),
                (&subscriber, &receiver),
                RtpRouteKind::Audio,
                stamp,
            )
            .then_some(stamp)?
        };
        let scope = Self {
            subscriber,
            receiver,
            stamp,
            stream_revision,
        };
        scope.current(id, publisher).then_some(scope)
    }

    pub(super) fn current(&self, id: &str, publisher: &Arc<RtpEndpoint>) -> bool {
        let stream = publisher.feedback(RtpRouteKind::Audio);
        stream.ssrc.load(Ordering::Acquire) != 0
            && stream.binding_revision.load(Ordering::Acquire) == self.stream_revision
            && direct_audio_route(id, publisher).is_some_and(|(subscriber, receiver)| {
                subscriber == self.subscriber && Arc::ptr_eq(&receiver, &self.receiver)
            })
            && self
                .receiver
                .audio_history
                .lock()
                .ok()
                .is_some_and(|history| {
                    valid_history_leg(
                        &history,
                        (id, publisher),
                        (&self.subscriber, &self.receiver),
                        RtpRouteKind::Audio,
                        self.stamp,
                    )
                })
    }

    fn matches(&self, receiver: &Arc<RtpEndpoint>, stamp: LegStamp) -> bool {
        Arc::ptr_eq(&self.receiver, receiver) && self.stamp == stamp
    }
}

#[derive(Clone)]
pub(super) struct AudioDownlinkObservation {
    pub(super) receiver: Arc<RtpEndpoint>,
    pub(super) stamp: LegStamp,
    pub(super) fraction: u8,
    pub(super) age_ms: u16,
    pub(super) serial: u32,
    pub(super) interval: Option<(u16, u16)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AudioDownlinkUnavailable {
    Route,
    NoReport,
    Binding,
    UnconfirmedZero,
    Expired,
}

impl AudioDownlinkUnavailable {
    fn mixed_counter(self) -> &'static AtomicU64 {
        match self {
            Self::Route => &RTP_MIXED_DOWNLINK_ROUTE,
            Self::NoReport => &RTP_MIXED_DOWNLINK_NO_REPORT,
            Self::Binding => &RTP_MIXED_DOWNLINK_BINDING,
            Self::UnconfirmedZero => &RTP_MIXED_DOWNLINK_UNCONFIRMED_ZERO,
            Self::Expired => &RTP_MIXED_DOWNLINK_EXPIRED,
        }
    }
}

pub(super) fn direct_audio_observation_checked(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
) -> Result<AudioDownlinkObservation, AudioDownlinkUnavailable> {
    let (subscriber, receiver) =
        direct_audio_route(id, publisher).ok_or(AudioDownlinkUnavailable::Route)?;
    let stream = publisher.feedback(RtpRouteKind::Audio);
    let mut loss = stream
        .loss
        .lock()
        .map_err(|_| AudioDownlinkUnavailable::Route)?;
    if stream.ssrc.load(Ordering::Relaxed) == 0 {
        return Err(AudioDownlinkUnavailable::Route);
    }
    let had_report = loss.reports.contains_key(&subscriber);
    loss.retain_current(id, publisher, RtpRouteKind::Audio);
    let report = loss.reports.get(&subscriber).ok_or(if had_report {
        AudioDownlinkUnavailable::Binding
    } else {
        AudioDownlinkUnavailable::NoReport
    })?;
    if !report
        .owner
        .upgrade()
        .is_some_and(|p| Arc::ptr_eq(&p, &receiver))
        || !receiver.audio_history.lock().ok().is_some_and(|history| {
            valid_history_leg(
                &history,
                (id, publisher),
                (&subscriber, &receiver),
                RtpRouteKind::Audio,
                report.stamp,
            )
        })
    {
        return Err(AudioDownlinkUnavailable::Binding);
    }
    // A report beyond the retained history or during a known-unsent
    // interval may still be useful as conservative loss. It cannot certify
    // a clean remote direction. The standard held RR semantics stay intact.
    if report.fraction == 0 && !report.current_egress {
        return Err(AudioDownlinkUnavailable::UnconfirmedZero);
    }
    let age = u16::try_from(
        now.checked_sub(report.at)
            .ok_or(AudioDownlinkUnavailable::Expired)?,
    )
    .map_err(|_| AudioDownlinkUnavailable::Expired)?;
    if u64::from(age) >= RTP_AUDIO_LOSS_HOLD_MS {
        return Err(AudioDownlinkUnavailable::Expired);
    }
    Ok(AudioDownlinkObservation {
        receiver,
        stamp: report.stamp,
        fraction: report.fraction,
        age_ms: age,
        serial: report.serial,
        interval: if report.current_egress && age <= 1500 {
            report.interval
        } else {
            None
        },
    })
}

// Only V6 mixed publisher evidence can use the current independent zero.
// A real subscriber RR, especially an adverse/held one, always wins. The
// existing RR writer and voice loss hold never see this transport observation.
pub(super) fn direct_audio_twcc_observation(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
) -> Option<AudioDownlinkObservation> {
    let (subscriber, receiver) = direct_audio_route(id, publisher)?;
    let stream = publisher.feedback(RtpRouteKind::Audio);
    let mut loss = stream.loss.lock().ok()?;
    loss.retain_current(id, publisher, RtpRouteKind::Audio);
    if stream.ssrc.load(Ordering::Relaxed) == 0 || loss.reports.contains_key(&subscriber) {
        return None;
    }
    let ledger = receiver.twcc.as_ref()?.lock().ok()?;
    let proof = ledger.clean_audio.as_ref()?.proof(now)?;
    if !proof.source.ptr_eq(&Arc::downgrade(publisher))
        || proof.revision != stream.binding_revision.load(Ordering::Acquire)
        || !receiver.audio_history.lock().ok().is_some_and(|history| {
            valid_history_leg(
                &history,
                (id, publisher),
                (&subscriber, &receiver),
                RtpRouteKind::Audio,
                proof.stamp,
            )
        })
    {
        return None;
    }
    let age = u16::try_from(now.checked_sub(proof.last.at)?).ok()?;
    let identity = Arc::downgrade(&receiver);
    let serial = if let Some(prior) = loss.twcc_published.as_ref()
        && prior.receiver.ptr_eq(&identity)
        && prior.stamp == proof.stamp
        && prior.revision == proof.revision
        && prior.ticket == proof.last.ticket
    {
        prior.serial
    } else {
        loss.next_serial = loss.next_serial.wrapping_add(1).max(1);
        let serial = loss.next_serial;
        loss.twcc_published = Some(TwccPublished {
            receiver: identity,
            stamp: proof.stamp,
            revision: proof.revision,
            ticket: proof.last.ticket,
            serial,
        });
        serial
    };
    drop(ledger);
    Some(AudioDownlinkObservation {
        receiver,
        stamp: proof.stamp,
        fraction: 0,
        age_ms: age,
        serial,
        interval: Some((proof.expected, 0)),
    })
}

/// A held adverse RR is preserved unchanged. Return newer same-direction
/// transport evidence only when the exact confirmed upstream write identifies
/// that exact original subscriber observation, on the same live leg.
fn direct_audio_recovery_observation(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    scope: &AudioReceiptScope,
    actual: &AudioReportObservation,
    downlink: &AudioDownlinkObservation,
    now: u64,
) -> Option<crate::e2ee_bridge::DownlinkRecoveryInterval> {
    if actual.interval != PublisherReportInterval::Current
        || actual.report.raw != 0
        || !(21..64).contains(&actual.report.merged)
        || downlink.age_ms > 1500
        || actual.report.merged != downlink.fraction
        || actual.report.held_serial == 0
        || actual.report.held_serial != downlink.serial
        || !scope.matches(&actual.receiver, actual.stamp)
        || !scope.matches(&downlink.receiver, downlink.stamp)
        || !scope.current(id, publisher)
    {
        return None;
    }
    let stream = publisher.feedback(RtpRouteKind::Audio);
    let loss = stream.loss.lock().ok()?;
    let held = loss.reports.get(&scope.subscriber)?;
    let write = loss.transmitted_audio.as_ref()?;
    if held.serial != downlink.serial
        || held.fraction != downlink.fraction
        || !held.owner.ptr_eq(&Arc::downgrade(&scope.receiver))
        || held.stamp != scope.stamp
        || write.serial != actual.report.report_serial
        || write.raw != 0
        || write.held_serial != held.serial
        || write.merged != held.fraction
        || write.at < held.at
    {
        return None;
    }
    let ledger = scope.receiver.twcc.as_ref()?.lock().ok()?;
    let run = ledger.clean_audio.as_ref()?;
    if !run.source.ptr_eq(&Arc::downgrade(publisher))
        || run.stamp != scope.stamp
        || run.revision != scope.stream_revision
    {
        return None;
    }
    run.recovery_after(held.serial, held.at, write.at, now)
}

#[cfg(test)]
pub(super) fn direct_audio_observation(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
) -> Option<AudioDownlinkObservation> {
    direct_audio_observation_checked(id, publisher, now).ok()
}

/// A video interval belongs to the exact same authorized direct subscriber,
/// same receipt owner and current leg. It is not a relayed synthetic RR.
pub(super) fn direct_video_observation(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
) -> Option<crate::e2ee_bridge::VideoLossInterval> {
    let (subscriber, receiver) = direct_audio_route(id, publisher)?;
    let kind = RtpRouteKind::Video;
    // The browser's aggregate fraction must not include another video
    // subscriber. Group routes get conservative legacy feedback only.
    let exact_video = ROUTES.lock().ok().is_some_and(|routes| {
        routes.get(id).is_some_and(|snapshot| {
            snapshot.video.len() == 1
                && snapshot.video[0].0 == subscriber
                && snapshot.video[0].1.ptr_eq(&Arc::downgrade(&receiver))
        })
    });
    if !exact_video || !route_allowed(id, publisher, &subscriber, &receiver, kind) {
        return None;
    }
    let stream = publisher.feedback(kind);
    let mut observations = stream.loss.lock().ok()?;
    if stream.ssrc.load(Ordering::Relaxed) == 0 {
        return None;
    }
    observations.retain_current(id, publisher, kind);
    let report = observations.reports.get(&subscriber)?;
    if !report.current_egress || !report.owner.ptr_eq(&Arc::downgrade(&receiver)) {
        return None;
    }
    let (expected, lost) = report.interval?;
    let age = u16::try_from(now.checked_sub(report.at)?).ok()?;
    (age <= 1500).then_some(crate::e2ee_bridge::VideoLossInterval {
        serial: report.serial,
        fraction: report.fraction,
        expected,
        lost,
        age_ms: age,
    })
}

#[cfg(test)]
pub(super) fn direct_audio_downlink(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
) -> Option<(u8, u16)> {
    direct_audio_observation(id, publisher, now).map(|row| (row.fraction, row.age_ms))
}

pub(super) struct AudioReportObservation {
    pub(super) report: crate::e2ee_bridge::AudioMergeProvenance,
    pub(super) interval: PublisherReportInterval,
    receiver: Arc<RtpEndpoint>,
    stamp: LegStamp,
}

impl AudioReportObservation {
    pub(super) fn same_downlink(&self, downlink: &AudioDownlinkObservation) -> bool {
        Arc::ptr_eq(&self.receiver, &downlink.receiver) && self.stamp == downlink.stamp
    }
}

pub(super) fn transmitted_audio_provenance(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
) -> Option<AudioReportObservation> {
    let (subscriber, receiver) = direct_audio_route(id, publisher)?;
    let stream = publisher.feedback(RtpRouteKind::Audio);
    let loss = stream.loss.lock().ok()?;
    let row = loss.transmitted_audio.as_ref()?;
    if row.ssrc != stream.ssrc.load(Ordering::Relaxed)
        || !row.receiver.ptr_eq(&Arc::downgrade(&receiver))
        || row.generations != publisher.leg_generations(&receiver)
        || row.feedback_epochs != publisher.feedback_epochs(&receiver)
        || !receiver.audio_history.lock().ok().is_some_and(|history| {
            history.binding_revision == row.leg_revision
                && history.bound_to(id, publisher, row.generations)
        })
        || !route_allowed(id, publisher, &subscriber, &receiver, RtpRouteKind::Audio)
    {
        return None;
    }
    let age = u16::try_from(now.checked_sub(row.at)?).ok()?;
    (age <= 1500).then_some(AudioReportObservation {
        report: crate::e2ee_bridge::AudioMergeProvenance {
            raw: row.raw,
            merged: row.merged,
            age_ms: age,
            report_serial: row.serial,
            held_serial: row.held_serial,
        },
        interval: row.interval,
        receiver,
        stamp: LegStamp {
            generations: row.generations,
            epoch: row.feedback_epochs,
            revision: row.leg_revision,
        },
    })
}

#[cfg(test)]
pub(super) fn transmitted_audio_report(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
) -> Option<crate::e2ee_bridge::AudioMergeProvenance> {
    let actual = transmitted_audio_provenance(id, publisher, now)?;
    (actual.interval == PublisherReportInterval::Current).then_some(actual.report)
}

/// A stuck optional camera/screen RTCP write must not stall the same owner's
/// fast audio ingress evidence. Take fresh reports once, count success only on
/// a confirmed write, and never retry an uncertain observation as new feedback.
pub(super) async fn bounded_loss_relay<E>(
    write: impl std::future::Future<Output = Result<usize, E>>,
) -> bool {
    if let Ok(result) = tokio::time::timeout(RTP_LOSS_RELAY_WRITE_TIMEOUT, write).await {
        result.is_ok_and(|bytes| bytes > 0)
    } else {
        RTP_LOSS_RELAY_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
        false
    }
}

fn record_receipt_dispatch(dispatch: crate::e2ee_bridge::ReceiptDispatch) {
    use crate::e2ee_bridge::ReceiptDispatch;
    #[cfg(feature = "field-trace")]
    crate::field_trace::record(
        crate::field_trace::Event::ReceiptDispatch,
        file!(),
        line!(),
        column!(),
        match dispatch {
            ReceiptDispatch::Accepted { .. } => 1,
            ReceiptDispatch::Failed { .. } => 2,
            ReceiptDispatch::Backlog => 3,
            ReceiptDispatch::TimedOut => 4,
            ReceiptDispatch::Retired => 5,
        },
        0,
        0,
    );
    match dispatch {
        ReceiptDispatch::Accepted { recovery } => {
            RTP_RECEIPT_ACCEPTED.fetch_add(1, Ordering::Relaxed);
            if recovery {
                RTP_RECEIPT_RECOVERY_PROBES.fetch_add(1, Ordering::Relaxed);
            }
        }
        ReceiptDispatch::Failed { recovery } => {
            RTP_RECEIPT_FAILED.fetch_add(1, Ordering::Relaxed);
            if recovery {
                RTP_RECEIPT_RECOVERY_PROBES.fetch_add(1, Ordering::Relaxed);
            }
        }
        ReceiptDispatch::Backlog => {
            RTP_RECEIPT_BACKLOG.fetch_add(1, Ordering::Relaxed);
        }
        ReceiptDispatch::TimedOut => {
            RTP_RECEIPT_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
        }
        ReceiptDispatch::Retired => {}
    }
}

pub(super) fn audio_receipt_provenance(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    mode: u8,
    generation: u64,
    epoch: u64,
    now: u64,
) -> crate::e2ee_bridge::AudioReceiptProvenance {
    audio_receipt_provenance_with_twcc(
        id,
        publisher,
        mode,
        generation,
        epoch,
        now,
        std::env::var("UCR_NATIVE_TWCC_CURRENT_PROOF").as_deref() == Ok("1"),
    )
}

// A typed outcome of the exact publisher check, not an additional
// observation or a receipt. Diagnostic codes are append-only and bounded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum MotionUnavailable {
    Mode = 1,
    IngressLock = 2,
    NoBinding = 3,
    Revision = 4,
    PublisherEpoch = 5,
    NoIngress = 6,
    IngressEpoch = 7,
    NoMedia = 8,
    ClockBackwards = 9,
    Stale = 10,
    NoFirstMedia = 11,
    RowClock = 12,
    Sequence = 13,
    Gap = 14,
    DurationClock = 15,
    ExpectedCount = 16,
    Duration = 17,
    ExpectedRange = 18,
    TooLittleMedia = 19,
    ExcessMedia = 20,
    Conversion = 21,
}

fn current_publisher_motion(
    publisher: &RtpEndpoint,
    revision: u64,
    epoch: (u64, u64),
    now: u64,
) -> Result<crate::e2ee_bridge::PublisherMotionInterval, MotionUnavailable> {
    let stream = publisher.feedback(RtpRouteKind::Audio);
    let ingress = stream
        .audio_ingress
        .lock()
        .map_err(|_| MotionUnavailable::IngressLock)?;
    if stream.ssrc.load(Ordering::Acquire) == 0 {
        return Err(MotionUnavailable::NoBinding);
    }
    if stream.binding_revision.load(Ordering::Acquire) != revision {
        return Err(MotionUnavailable::Revision);
    }
    if publisher.ingress_epoch() != epoch {
        return Err(MotionUnavailable::PublisherEpoch);
    }
    ingress.motion_window_checked(epoch, now)
}

fn publisher_motion_for_receipt(
    publisher: &RtpEndpoint,
    mode: u8,
    revision: u64,
    epoch: (u64, u64),
    now: u64,
) -> Option<crate::e2ee_bridge::PublisherMotionInterval> {
    let result = if mode >= 7 {
        current_publisher_motion(publisher, revision, epoch, now)
    } else {
        Err(MotionUnavailable::Mode)
    };
    #[cfg(feature = "field-trace")]
    trace_publisher_motion_evidence(publisher, mode, &result);
    result.ok()
}

#[cfg(feature = "field-trace")]
fn trace_publisher_motion_evidence(
    publisher: &RtpEndpoint,
    mode: u8,
    result: &Result<crate::e2ee_bridge::PublisherMotionInterval, MotionUnavailable>,
) {
    let (reason, age) = match result {
        Ok(interval) => (0, u64::from(interval.age_ms)),
        Err(reason) => (u64::from(*reason as u8), u64::from(u16::MAX)),
    };
    crate::field_trace::record_route(
        crate::field_trace::Event::PublisherMotionEvidence,
        (file!(), line!(), column!()),
        [u64::from(mode), reason, age],
        [publisher.trace_ordinal, 0],
    );
}

#[cfg(feature = "field-trace")]
fn trace_receipt_mode(publisher: &RtpEndpoint, mode: u8) {
    crate::field_trace::record_route(
        crate::field_trace::Event::ReceiptMode,
        (file!(), line!(), column!()),
        [u64::from(mode), 0, 0],
        [publisher.trace_ordinal, 0],
    );
}

fn record_mixed_downlink_diagnostics(
    downstream: &Result<AudioDownlinkObservation, AudioDownlinkUnavailable>,
    same_leg: bool,
) {
    // Aggregate only, for actual mixed-report opportunities; ordinary
    // receipt reads cannot inflate these absence-reason counters.
    let counter = match downstream {
        Err(reason) => reason.mixed_counter(),
        Ok(_) if !same_leg => &RTP_MIXED_DOWNLINK_BINDING,
        Ok(row) if row.fraction > 0 => &RTP_MIXED_DOWNLINK_ADVERSE,
        Ok(row) if row.interval.is_none() => &RTP_MIXED_DOWNLINK_NO_INTERVAL,
        Ok(_) => &RTP_MIXED_DOWNLINK_PROVED,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

pub(super) fn audio_receipt_provenance_with_twcc(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    mode: u8,
    generation: u64,
    epoch: u64,
    now: u64,
    allow_twcc: bool,
) -> crate::e2ee_bridge::AudioReceiptProvenance {
    let stream = publisher.feedback(RtpRouteKind::Audio);
    let motion_revision = stream.binding_revision.load(Ordering::Acquire);
    let scope = AudioReceiptScope::capture(id, publisher);
    let transmitted = (mode >= 4)
        .then(|| transmitted_audio_provenance(id, publisher, now))
        .flatten();
    let downstream = receipt_downstream(id, publisher, now, mode, allow_twcc, transmitted.as_ref());
    let downlink = downstream.as_ref().ok();
    // Two individually valid reads can straddle a subscriber/transport
    // replacement. Never certify a mixed write with downstream counts
    // from another recipient, feedback epoch or binding revision.
    let same_leg = transmitted
        .as_ref()
        .zip(downlink)
        .is_some_and(|(actual, downstream)| actual.same_downlink(downstream));
    let (merge, mixed) = match transmitted.as_ref() {
        Some(actual) => match actual.interval {
            PublisherReportInterval::Current => (Some(actual.report), None),
            PublisherReportInterval::Mixed { expected, received } if mode >= 6 => (
                None,
                Some(crate::e2ee_bridge::MixedAudioReport {
                    report: actual.report,
                    expected_current: expected,
                    received_current: received,
                }),
            ),
            _ => (None, None),
        },
        None => (None, None),
    };
    if mixed.is_some() {
        record_mixed_downlink_diagnostics(&downstream, same_leg);
    }
    let exact_audio_interval = if mode >= 6 && (transmitted.is_none() || same_leg) {
        downlink.and_then(|row| row.interval)
    } else {
        None
    };
    let recovery = (mode >= 8 && allow_twcc)
        .then(|| {
            direct_audio_recovery_observation(
                id,
                publisher,
                scope.as_ref()?,
                transmitted.as_ref()?,
                downlink?,
                now,
            )
        })
        .flatten();
    let video = (mode >= 5)
        .then(|| direct_video_observation(id, publisher, now))
        .flatten();
    let publisher_motion =
        publisher_motion_for_receipt(publisher, mode, motion_revision, (generation, epoch), now);
    let coherent = scope.as_ref().is_some_and(|scope| {
        scope.stream_revision == motion_revision
            && scope.stamp.generations.0 == generation
            && scope.stamp.epoch.0 == epoch
            && scope.current(id, publisher)
            && transmitted
                .as_ref()
                .is_none_or(|row| scope.matches(&row.receiver, row.stamp))
            && downlink.is_none_or(|row| scope.matches(&row.receiver, row.stamp))
    });
    let provenance = crate::e2ee_bridge::AudioReceiptProvenance {
        generation,
        epoch,
        downlink: if coherent {
            downlink.map(|row| (row.fraction, row.age_ms))
        } else {
            None
        },
        downlink_serial: if coherent {
            downlink.map_or(0, |row| row.serial)
        } else {
            0
        },
        merge: if coherent { merge } else { None },
        mixed: if coherent { mixed } else { None },
        audio_interval: if coherent { exact_audio_interval } else { None },
        publisher_motion,
        downlink_recovery: if coherent { recovery } else { None },
        video: if coherent { video } else { None },
    };
    #[cfg(feature = "field-trace")]
    trace_receipt_evidence(
        publisher,
        scope.as_ref(),
        &downstream,
        coherent,
        &provenance,
    );
    provenance
}

fn receipt_downstream(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
    mode: u8,
    allow_twcc: bool,
    transmitted: Option<&AudioReportObservation>,
) -> Result<AudioDownlinkObservation, AudioDownlinkUnavailable> {
    let mut downstream = direct_audio_observation_checked(id, publisher, now);
    if mode >= 6
        && allow_twcc
        && matches!(
            downstream,
            Err(AudioDownlinkUnavailable::NoReport | AudioDownlinkUnavailable::Binding)
        )
        && transmitted.is_some_and(|row| {
            matches!(row.interval, PublisherReportInterval::Mixed { .. })
                && row.report.held_serial == 0
                && row.report.raw == row.report.merged
        })
        && let Some(proof) = direct_audio_twcc_observation(id, publisher, now)
    {
        RTP_TWCC_MIXED_PROOF.fetch_add(1, Ordering::Relaxed);
        downstream = Ok(proof);
    }
    downstream
}

// The test sidecar records why this exact scoped receipt did or did not
// contain downstream evidence. No RR, TWCC or admission state is changed;
// no identifiers or packet contents enter the trace.
#[cfg(feature = "field-trace")]
fn trace_receipt_evidence(
    publisher: &RtpEndpoint,
    scope: Option<&AudioReceiptScope>,
    downstream: &Result<AudioDownlinkObservation, AudioDownlinkUnavailable>,
    coherent: bool,
    provenance: &crate::e2ee_bridge::AudioReceiptProvenance,
) {
    crate::field_trace::record_route(
        crate::field_trace::Event::ReceiptEvidence,
        (file!(), line!(), column!()),
        [
            match downstream {
                Ok(_) => 0,
                Err(AudioDownlinkUnavailable::Route) => 1,
                Err(AudioDownlinkUnavailable::NoReport) => 2,
                Err(AudioDownlinkUnavailable::Binding) => 3,
                Err(AudioDownlinkUnavailable::UnconfirmedZero) => 4,
                Err(AudioDownlinkUnavailable::Expired) => 5,
            },
            downstream
                .as_ref()
                .map_or(u64::from(u16::MAX), |row| u64::from(row.age_ms)),
            u64::from(coherent)
                | (u64::from(provenance.merge.is_some()) << 1)
                | (u64::from(provenance.mixed.is_some()) << 2)
                | (u64::from(provenance.audio_interval.is_some()) << 3)
                | (u64::from(provenance.downlink_recovery.is_some()) << 4)
                | (u64::from(provenance.publisher_motion.is_some()) << 5),
        ],
        [
            publisher.trace_ordinal,
            scope.map_or(0, |row| row.receiver.trace_ordinal),
        ],
    );
}

pub(super) async fn relay_subscriber_loss(
    id: String,
    weak: Weak<RtpEndpoint>,
    report_ready: Arc<tokio::sync::Notify>,
    mut receipts: Option<crate::e2ee_bridge::AudioReceipts>,
) {
    use crate::e2ee_bridge::ReceiptDispatchContext;
    let mut tick = tokio::time::interval(RTP_LOSS_FEEDBACK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ticks = 0_u8;
    let mut sample = 0_u32;
    loop {
        let periodic = tokio::select! {
            _ = tick.tick() => true,
            () = report_ready.notified() => false,
        };
        let Some(publisher) = weak.upgrade() else {
            break;
        };
        let Some(peer) = publisher.peer.upgrade() else {
            break;
        };
        // A fresh numeric speech receipt must be sampled first, before optional
        // video/screen feedback can stall on a changing local transport. Legacy
        // one-second cadence and every existing route/authority check stay intact.
        if periodic {
            ticks = (ticks + 1) % 4;
        }
        if let Some(ref mut receipts) = receipts {
            let mode = receipts.mode();
            #[cfg(feature = "field-trace")]
            if periodic {
                trace_receipt_mode(&publisher, mode);
            }
            let proof_only = !periodic && mode >= 4;
            if proof_only || (periodic && ((2..=8).contains(&mode) || (mode == 1 && ticks == 0))) {
                if periodic {
                    sample = sample.wrapping_add(1);
                }
                if receipt_allowed(&id, &publisher) {
                    let generation = publisher.transport_generation.load(Ordering::Acquire);
                    let epoch = publisher.feedback_epoch.load(Ordering::Acquire);
                    let (count, last) = if mode >= 2 {
                        (
                            publisher.audio_unique_received.load(Ordering::Acquire),
                            publisher.last_unique_audio_ms.load(Ordering::Relaxed),
                        )
                    } else {
                        (
                            publisher.audio_received.load(Ordering::Acquire),
                            publisher.last_audio_ms.load(Ordering::Relaxed),
                        )
                    };
                    let now = now_ms();
                    let quiet_ms = u16::try_from(now.saturating_sub(last)).unwrap_or(u16::MAX);
                    let provenance = (mode >= 3).then(|| {
                        audio_receipt_provenance(&id, &publisher, mode, generation, epoch, now)
                    });
                    if receipt_allowed(&id, &publisher)
                        && (mode < 3
                            || (generation
                                == publisher.transport_generation.load(Ordering::Acquire)
                                && epoch == publisher.feedback_epoch.load(Ordering::Acquire)))
                    {
                        let dispatch = receipts
                            .report(
                                mode,
                                sample,
                                count,
                                quiet_ms,
                                provenance,
                                ReceiptDispatchContext {
                                    now,
                                    ice_restart: publisher
                                        .last_ice_restart_ms
                                        .load(Ordering::Relaxed),
                                    proof_only,
                                },
                            )
                            .await;
                        record_receipt_dispatch(dispatch);
                    }
                } else if periodic {
                    RTP_RECEIPT_ROUTE_UNAVAILABLE.fetch_add(1, Ordering::Relaxed);
                }
            }
        } else {
            // 9 is a test-only sentinel for absence, never a negotiated mode.
            #[cfg(feature = "field-trace")]
            if periodic {
                trace_receipt_mode(&publisher, 9);
            }
        }
        if !periodic {
            continue;
        } // the event cannot advance cadence or optional loss relays
        // r14: audio loss is merged into the SFU's own RR (see
        // RTP_AUDIO_LOSS_HOLD_MS); video and screen keep one-shot relays.
        for kind in [RtpRouteKind::Video, RtpRouteKind::Screen] {
            if let Some(report) = take_feedback(&id, &publisher, kind)
                && bounded_loss_relay(peer.write_rtcp(&[Box::new(report)])).await
            {
                RTP_RELAYED_LOSS_REPORTS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod publisher_motion_outcome_tests {
    use super::*;

    #[test]
    fn exact_window_reports_rejection_without_crediting_unavailable_media() {
        let epoch = (3, 7);
        let mut ledger = PublisherIngressInterval::default();
        assert_eq!(
            ledger.motion_window_checked(epoch, 1000),
            Err(MotionUnavailable::NoIngress)
        );
        for n in 0..38_u32 {
            ledger.observe_packet(epoch, 100 + n, true, 1000 + u64::from(n) * 20);
        }
        let good = ledger.motion_window_checked(epoch, 1760).unwrap();
        assert_eq!(ledger.motion_window(epoch, 1760), Some(good));
        assert_eq!(
            ledger.motion_window_checked(epoch, 1861),
            Err(MotionUnavailable::Stale)
        );
        assert_eq!(
            ledger.motion_window_checked((3, 8), 1760),
            Err(MotionUnavailable::IngressEpoch)
        );
        let mut padding = PublisherIngressInterval::default();
        padding.observe_packet(epoch, 1, false, 1000);
        assert_eq!(
            padding.motion_window_checked(epoch, 1010),
            Err(MotionUnavailable::NoMedia)
        );
        let mut short = PublisherIngressInterval::default();
        for n in 0..12_u32 {
            short.observe_packet(epoch, 100 + n, true, 1000 + u64::from(n) * 20);
        }
        assert_eq!(
            short.motion_window_checked(epoch, 1230),
            Err(MotionUnavailable::Duration)
        );
        let mut gap = PublisherIngressInterval::default();
        gap.observe_packet(epoch, 1, true, 1000);
        gap.observe_packet(epoch, 2, true, 1200);
        assert_eq!(
            gap.motion_window_checked(epoch, 1210),
            Err(MotionUnavailable::Gap)
        );
    }
}

#[cfg(test)]
mod publisher_dispatch_tests {
    use super::*;

    #[test]
    fn publisher_dispatch_has_exact_binding_gap_generation_attempt_and_deadline() {
        let ssrc = 77;
        let stream = Arc::new(Mutex::new(PublisherNackStream::default()));
        let streams = Arc::new(Mutex::new(HashMap::from([(ssrc, Arc::clone(&stream))])));
        let batch = {
            let mut s = stream.lock().unwrap();
            s.observe_rtp(10, 1000);
            let seqs = s.observe_rtp(12, 1000);
            ImmediateNackBatch::from_selected(ssrc, &stream, &s, seqs).unwrap()
        };
        assert_eq!(batch.live_sequences(&streams, 1000), vec![11]);
        assert!(batch.live_sequences(&streams, 999).is_empty());
        assert!(batch.live_sequences(&streams, 1451).is_empty());
        // A newly charged attempt supersedes the queued earlier attempt.
        let retry = {
            let mut s = stream.lock().unwrap();
            s.missing.get_mut(&11).unwrap().attempts = PUBLISHER_NACK_MAX_ATTEMPTS - 1;
            assert!(s.retry_tracked_now(11, 1060));
            ImmediateNackBatch::from_selected(ssrc, &stream, &s, vec![11]).unwrap()
        };
        assert!(batch.live_sequences(&streams, 1060).is_empty());
        assert_eq!(retry.live_sequences(&streams, 1060), vec![11]);
        // Even identical timing and sequence after reuse is a different gap.
        stream
            .lock()
            .unwrap()
            .missing
            .get_mut(&11)
            .unwrap()
            .generation += 1;
        assert!(retry.live_sequences(&streams, 1060).is_empty());
        let current = {
            let s = stream.lock().unwrap();
            ImmediateNackBatch::from_selected(ssrc, &stream, &s, vec![11]).unwrap()
        };
        assert_eq!(current.live_sequences(&streams, 1060), vec![11]);
        // Identical state on a new stream cannot inherit feedback.
        let replacement = Arc::new(Mutex::new(PublisherNackStream::default()));
        replacement.lock().unwrap().missing = stream.lock().unwrap().missing.clone();
        streams.lock().unwrap().insert(ssrc, replacement);
        assert!(current.live_sequences(&streams, 1060).is_empty());
        streams.lock().unwrap().remove(&ssrc);
        assert!(current.live_sequences(&streams, 1060).is_empty());
    }
}
