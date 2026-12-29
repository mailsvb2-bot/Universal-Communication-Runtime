//! PROTOTYPE (flag `UCR_MEDIA_TRANSPORT=rtp`, default OFF): encrypted RTP/SRTP
//! media forwarding.
//!
//! Browsers apply the canonical UCR endpoint E2EE (MLS-derived key, per-frame
//! device signature, anti-replay) to every *encoded frame* before
//! packetization (encoded transforms). This module only relays the resulting
//! SRTP-protected ciphertext packets between authorized sessions of one Call:
//! it never sees plaintext media, keys or signatures, and it never
//! decrypts. Hop-by-hop SRTP/DTLS stays in place underneath.
//!
//! Routing authority stays canonical and server-side: a runtime task evaluates
//! the registry + durable Join/Device/Call/publish checks every
//! [`RTP_ROUTE_REFRESH`] and pushes route snapshots here. A missing or stale
//! (> [`RTP_ROUTE_MAX_AGE`]) snapshot forwards nothing (fail closed).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc, LazyLock, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ucr_model::SessionId;
use webrtc::util::MarshalSize as _;
use webrtc::{
    api::media_engine::{MIME_TYPE_OPUS, MIME_TYPE_VP8, MediaEngine},
    dtls_transport::dtls_transport_state::RTCDtlsTransportState,
    peer_connection::{RTCPeerConnection, peer_connection_state::RTCPeerConnectionState},
    rtcp::{
        self,
        payload_feedbacks::full_intra_request::FullIntraRequest,
        payload_feedbacks::picture_loss_indication::PictureLossIndication,
        receiver_report::ReceiverReport,
        reception_report::ReceptionReport,
        sender_report::SenderReport,
        transport_feedbacks::{
            transport_layer_cc::{PacketStatusChunk, SymbolTypeTcc, TransportLayerCc},
            transport_layer_nack::TransportLayerNack,
        },
    },
    rtp::extension::{HeaderExtension, transport_cc_extension::TransportCcExtension},
    rtp_transceiver::{
        RTCPFeedback, RTCRtpTransceiver, RTCRtpTransceiverInit,
        rtp_codec::{
            RTCRtpCodecCapability, RTCRtpCodecParameters, RTCRtpHeaderExtensionCapability,
            RTPCodecType,
        },
        rtp_transceiver_direction::RTCRtpTransceiverDirection,
    },
    track::{
        track_local::{TrackLocal, TrackLocalWriter, track_local_static_rtp::TrackLocalStaticRTP},
        track_remote::TrackRemote,
    },
};

/// Re-check canonical routing authority this often per publisher track.
pub const RTP_ROUTE_REFRESH: Duration = Duration::from_millis(250);
/// One keyframe request per publisher at most every 250 ms (same bound as the
/// `DataChannel` `UCRKFRQ1` relay): many receivers cannot cause a keyframe storm.
const RTP_PLI_INTERVAL_MS: u64 = 250;
// A confirmed zero-byte write may retry earlier, but never in a tight loop.
const RTP_PLI_RETRY_MS: u64 = 50;
const RTP_MAX_SESSIONS: usize = 4096;
/// Subscriber-leg media loss is relayed to the publisher at most this often.
const RTP_LOSS_FEEDBACK_INTERVAL: Duration = Duration::from_millis(250);
/// Local RTCP write budget, not network RTT. The ingress receipt has a separate
/// 40 ms send budget; two optional loss relays must not consume the next tick.
const RTP_LOSS_RELAY_WRITE_TIMEOUT: Duration = Duration::from_millis(50);
/// Local visual I/O budgets. They bound waiting on the SFU's own writer,
/// not path RTT or the age of an already delivered frame. Speech keeps its
/// existing independent write path. A repair batch must yield before the
/// next ordinary RTCP/repair-deadline observation.
// Ordinary speech has its own local I/O limit, independent of the much
// shorter optional repair deadline. Do not pin all later recipients.
const RTP_SPEECH_WRITE_TIMEOUT: Duration = Duration::from_millis(100);
const RTP_VISUAL_WRITE_TIMEOUT: Duration = Duration::from_millis(50);
const RTP_VISUAL_REPAIR_BATCH_TIMEOUT: Duration = Duration::from_millis(100);
/// A trial TWCC repair is optional traffic. At most five packets/s and
/// one 20ms local write; never spend on voice already 200ms old.
const RTP_SPEECH_REPAIR_MAX_AGE_MS: u64 = 200;
const RTP_SPEECH_REPAIR_INTERVAL_MS: u64 = 200;
const RTP_SPEECH_REPAIR_BATCH_TIMEOUT: Duration = Duration::from_millis(20);
/// Bounded early video repair triggered by subscriber TWCC before NACK arrives.
/// Reuses the exact same `video_history` slot, `RTP_RESEND_GAP_MS` cooldown,
/// and visual repair write budget as `serve_subscriber_nack`.
const RTP_VIDEO_TWCC_REPAIR_MAX_AGE_MS: u64 = 1_000;
const RTP_VIDEO_TWCC_REPAIR_MAX_PER_REPORT: usize = 4;
/// Drop old observations if a feedback tick was delayed. This is a maximum
/// age, not a license to resend one observation on every relay tick.
const RTP_LOSS_REPORT_TTL_MS: u64 = 11_000;
/// r14 (field dumps r13b: the phone received 27 Opus FEC packets, the PC
/// 501): Chrome reports receive-side audio loss only every few seconds, and
/// the SFU's own 1 s RR for the publisher leg says 0 %. A relayed one-shot
/// sample is smoothed away by the publisher's Opus encoder, so in-band FEC
/// never protected a lossy subscriber DOWNLINK. Audio keeps each
/// subscriber's latest loss until that subscriber reports again (0 % clears
/// it) or this hold passes, and merges it into the SFU's regular RR.
const RTP_AUDIO_LOSS_HOLD_MS: u64 = 5_000;
/// 20 %: Opus FEC gains nothing above this; a hole-counting report after an
/// outage must not look like a lasting outage to the publisher.
const RTP_AUDIO_LOSS_HOLD_MAX: u8 = 51;

/// Which encrypted media kind a publisher wants to forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtpRouteKind {
    Audio,
    Video,
    /// r11: screen share as its own E2EE-transformed VP8 sender (own SSRC,
    /// track, history, feedback and canonical screen-share authorization).
    /// The camera track is never replaced.
    Screen,
}

impl RtpRouteKind {
    const fn clock_hz(self) -> u32 {
        match self {
            Self::Audio => 48_000,
            Self::Video | Self::Screen => 90_000,
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Audio => 0,
            Self::Video => 1,
            Self::Screen => 2,
        }
    }

    const fn is_video(self) -> bool {
        matches!(self, Self::Video | Self::Screen)
    }
}

/// Route snapshot older than this is treated as revoked (fail closed).
pub const RTP_ROUTE_MAX_AGE: Duration = Duration::from_secs(1);

/// Earlier warning threshold for diagnostics only. It never authorizes forwarding.
pub const RTP_ROUTE_WARN_AGE: Duration = Duration::from_millis(750);

fn route_snapshot_expired(age: Duration) -> bool {
    age >= RTP_ROUTE_MAX_AGE
}

/// Admission supplies the canonical shared quota meter; the transport owns no budget.
pub type RtpBandwidthCharge = Arc<dyn Fn(usize) -> bool + Send + Sync>;

struct RouteSnapshot {
    at: Instant,
    publisher: Weak<RtpEndpoint>,
    charge: Option<RtpBandwidthCharge>,
    denied: [bool; 3],
    audio: Vec<(String, Weak<RtpEndpoint>)>,
    video: Vec<(String, Weak<RtpEndpoint>)>,
    screen: Vec<(String, Weak<RtpEndpoint>)>,
}

/// Canonical routing decisions pushed by the runtime authority task. The
/// media path never calls back into Call/Device/store code (no lock or
/// blocking database access on the peer-engine runtime).
static ROUTES: LazyLock<Mutex<HashMap<String, RouteSnapshot>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Publisher sessions that currently have an RTP forwarding endpoint.
#[must_use]
pub fn rtp_publisher_sessions() -> Vec<SessionId> {
    let Ok(hub) = HUB.lock() else {
        return Vec::new();
    };
    hub.iter()
        .filter(|(_, entry)| entry.peer.strong_count() > 0 && !entry.failed.load(Ordering::Relaxed))
        .filter_map(|(id, _)| ucr_model::OpaqueId::new(id.clone()).ok())
        .map(SessionId::from_opaque)
        .collect()
}

/// Publishes the canonical decision for one publisher: `None` = not
/// authorized to publish that kind; `Some(targets)` = exact recipients.
pub fn set_rtp_routes(
    publisher: &SessionId,
    audio: Option<Vec<SessionId>>,
    video: Option<Vec<SessionId>>,
    screen: Option<Vec<SessionId>>,
    charge: Option<RtpBandwidthCharge>,
) {
    let publisher_key = key(publisher);
    let Ok(hub) = HUB.lock() else { return };
    let Some(owner) = hub
        .get(&publisher_key)
        .filter(|p| !p.failed.load(Ordering::Relaxed))
    else {
        return;
    };
    let convert = |targets: Option<Vec<SessionId>>| {
        targets
            .filter(|list| list.len() == 1)
            .into_iter()
            .flatten()
            .map(|id| key(&id))
            .filter_map(|id| {
                hub.get(&id)
                    .filter(|p| !p.failed.load(Ordering::Relaxed))
                    .map(|target| (id, Arc::downgrade(target)))
            })
            .collect::<Vec<_>>()
    };
    let snapshot = RouteSnapshot {
        at: Instant::now(),
        publisher: Arc::downgrade(owner),
        charge,
        denied: [audio.is_none(), video.is_none(), screen.is_none()],
        audio: convert(audio),
        video: convert(video),
        screen: convert(screen),
    };
    if let Ok(mut routes) = ROUTES.lock() {
        if routes.len() >= RTP_MAX_SESSIONS {
            routes.retain(|_, snapshot| snapshot.at.elapsed() < RTP_ROUTE_MAX_AGE);
        }
        if routes.len() < RTP_MAX_SESSIONS || routes.contains_key(&publisher_key) {
            if let Some(previous) = routes.get(&publisher_key)
                && previous.publisher.ptr_eq(&snapshot.publisher)
            {
                let elapsed = snapshot.at.saturating_duration_since(previous.at);
                let millis = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
                RTP_ROUTE_PUBLISH_MAX_MS.fetch_max(millis, Ordering::Relaxed);
                if elapsed >= RTP_ROUTE_WARN_AGE {
                    RTP_ROUTE_PUBLISH_LATE.fetch_add(1, Ordering::Relaxed);
                }
                if route_snapshot_expired(elapsed) {
                    RTP_ROUTE_PUBLISH_EXPIRED.fetch_add(1, Ordering::Relaxed);
                }
            }
            routes.insert(publisher_key, snapshot);
        }
    }
}

/// `UCR_MEDIA_TRANSPORT=rtp` opts in. Anything else (including unset) keeps
/// the canonical E2EE `DataChannel` media path.
#[must_use]
pub fn rtp_media_transport_enabled_from_env() -> bool {
    cfg!(feature = "experimental-native-rtp")
        && std::env::var("UCR_MEDIA_TRANSPORT")
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("rtp"))
}

static RTP_ROUTE_PUBLISH_MAX_MS: AtomicU64 = AtomicU64::new(0);
static RTP_ROUTE_PUBLISH_LATE: AtomicU64 = AtomicU64::new(0);
static RTP_ROUTE_PUBLISH_EXPIRED: AtomicU64 = AtomicU64::new(0);
static RTP_FORWARDED_PACKETS: AtomicU64 = AtomicU64::new(0);
static RTP_UNROUTED_PACKETS: AtomicU64 = AtomicU64::new(0);
static RTP_RELAYED_KEYFRAME_REQUESTS: AtomicU64 = AtomicU64::new(0);
static RTP_KEYFRAME_WRITE_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static RTP_AUDIO_PACKETS: AtomicU64 = AtomicU64::new(0);
static RTP_AUDIO_SEALED: AtomicU64 = AtomicU64::new(0);
static RTP_AUDIO_UNSEALED_LOGGED: AtomicU64 = AtomicU64::new(0);
static RTP_EMPTY_PAYLOADS: AtomicU64 = AtomicU64::new(0);
static RTP_VIDEO_LATE_PACKETS: AtomicU64 = AtomicU64::new(0);
static RTP_VIDEO_GAP_SEQS: AtomicU64 = AtomicU64::new(0);
static RTP_SUBSCRIBER_NACKED: AtomicU64 = AtomicU64::new(0);
static RTP_RESENT_PACKETS: AtomicU64 = AtomicU64::new(0);
static RTP_UNRECOVERABLE_GAPS: AtomicU64 = AtomicU64::new(0);
static RTP_SUBSCRIBER_LOSS_REPORTS: AtomicU64 = AtomicU64::new(0);
static RTP_STALE_LOSS_REPORTS: AtomicU64 = AtomicU64::new(0);
// Diagnostic counters contain no participant IDs or RTP sequence numbers.
static RTP_AUDIO_RR_PADDING_END: AtomicU64 = AtomicU64::new(0);
static RTP_AUDIO_RR_PADDING_PROVED: AtomicU64 = AtomicU64::new(0);
static RTP_VIDEO_RR_PADDING_ONLY: AtomicU64 = AtomicU64::new(0);
static RTP_MIXED_DOWNLINK_ROUTE: AtomicU64 = AtomicU64::new(0);
static RTP_MIXED_DOWNLINK_NO_REPORT: AtomicU64 = AtomicU64::new(0);
static RTP_MIXED_DOWNLINK_BINDING: AtomicU64 = AtomicU64::new(0);
static RTP_MIXED_DOWNLINK_UNCONFIRMED_ZERO: AtomicU64 = AtomicU64::new(0);
static RTP_MIXED_DOWNLINK_EXPIRED: AtomicU64 = AtomicU64::new(0);
static RTP_MIXED_DOWNLINK_ADVERSE: AtomicU64 = AtomicU64::new(0);
static RTP_MIXED_DOWNLINK_NO_INTERVAL: AtomicU64 = AtomicU64::new(0);
static RTP_MIXED_DOWNLINK_PROVED: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_WRITTEN: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_REPORTS: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_AUDIO_RECEIVED: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_AUDIO_LOST: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_AUDIO_REPAIR_SELECTED: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_AUDIO_REPAIR_WRITTEN: AtomicU64 = AtomicU64::new(0);
// Camera-only diagnostic: determine whether actual transport feedback
// offers an earlier loss signal than the existing subscriber NACK owner.
// These are aggregate durations/counts, never media IDs or new repair rules.
static RTP_TWCC_VIDEO_RECEIVED: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_LOST: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_UNPROVEN: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_REPAIR_SELECTED: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_REPAIR_WRITTEN: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_LOSS_PRIOR_NACK: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_LOSS_COMPOUND_NACK: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_LOSS_PENDING_NACK: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_LOSS_PENDING_AGE_MAX_MS: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_NACK_AFTER_TWCC: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_NACK_LEAD_MAX_MS: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_VIDEO_NACK_LEAD_GE50_MS: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_STALE: AtomicU64 = AtomicU64::new(0);
static RTP_TWCC_MIXED_PROOF: AtomicU64 = AtomicU64::new(0);
static RTP_RELAYED_LOSS_REPORTS: AtomicU64 = AtomicU64::new(0);
static RTP_LOSS_RELAY_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
// Dispatch counts are not peer-delivery counts. No identities or payloads.
static RTP_RECEIPT_ACCEPTED: AtomicU64 = AtomicU64::new(0);
static RTP_RECEIPT_BACKLOG: AtomicU64 = AtomicU64::new(0);
static RTP_RECEIPT_FAILED: AtomicU64 = AtomicU64::new(0);
static RTP_RECEIPT_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static RTP_RECEIPT_ROUTE_UNAVAILABLE: AtomicU64 = AtomicU64::new(0);
static RTP_RECEIPT_RECOVERY_PROBES: AtomicU64 = AtomicU64::new(0);
static RTP_VIDEO_FRAME_STARTS: AtomicU64 = AtomicU64::new(0);
static RTP_VIDEO_FRAME_STARTS_SEALED: AtomicU64 = AtomicU64::new(0);

/// Magic of the canonical UCR sealed frame (`ucr_protocol::SFU_FORWARD_WIRE_MAGIC`).
const UCR_SEALED_FRAME_MAGIC: &[u8; 8] = b"UCRE2EE1";
/// Compact native-RTP E2EE frame: marker, 8 B context, 3+ B varints, 24 B
/// nonce, 16 B AEAD tag, 64 B signature (see `native_rtp_e2ee.ts`).
const UCR_COMPACT_FRAME_MARKER: u8 = 0xa0;
const UCR_COMPACT_FRAME_MIN_LEN: usize = 1 + 8 + 3 + 24 + 16 + 64;

/// Diagnostic only (the SFU never decides on content): does this frame body
/// have the shape of a canonical or compact UCR sealed frame?
fn looks_sealed(body: &[u8]) -> bool {
    body.starts_with(UCR_SEALED_FRAME_MAGIC)
        || (body.len() >= UCR_COMPACT_FRAME_MIN_LEN
            && body
                .first()
                .is_some_and(|b| b & 0xfe == UCR_COMPACT_FRAME_MARKER))
}

/// Content-free observation of what the SFU relays: does the RTP payload
/// carry a UCR sealed frame where plaintext codec data would otherwise be?
/// Audio: payload starts with the magic. VP8: first packet of a frame, after
/// the RFC 7741 descriptor and the 10/3 clear header bytes.
fn observe_sealed_payload(kind: RtpRouteKind, payload: &[u8]) {
    match kind {
        RtpRouteKind::Audio => {
            if payload.is_empty() {
                // RTP padding-only packets (bandwidth probing) carry no media.
                RTP_EMPTY_PAYLOADS.fetch_add(1, Ordering::Relaxed);
                return;
            }
            RTP_AUDIO_PACKETS.fetch_add(1, Ordering::Relaxed);
            if looks_sealed(payload) {
                RTP_AUDIO_SEALED.fetch_add(1, Ordering::Relaxed);
            } else if RTP_AUDIO_UNSEALED_LOGGED.fetch_add(1, Ordering::Relaxed) < 8 {
                // Content-free: only the size of the unexpected payload.
                eprintln!("UCR_RTP_PROTO unsealed_audio_payload_len={}", payload.len());
            }
        }
        RtpRouteKind::Video | RtpRouteKind::Screen => {
            if payload.is_empty() {
                RTP_EMPTY_PAYLOADS.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let Some(offset) = vp8_frame_start_payload_offset(payload) else {
                return;
            };
            RTP_VIDEO_FRAME_STARTS.fetch_add(1, Ordering::Relaxed);
            let body = &payload[offset..];
            let Some(first) = body.first() else { return };
            let clear = if first & 1 == 0 { 10 } else { 3 };
            if body.get(clear..).is_some_and(looks_sealed) {
                RTP_VIDEO_FRAME_STARTS_SEALED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Negotiated independently on each hop. Only the two-bit temporal ID is
/// exposed. Browsers without custom extension support use RFC 7741's T field.
const TEMPORAL_LAYER_URI: &str = "urn:ucr:rtp-hdrext:temporal-layer-id";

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

fn vp8_temporal_layer(payload: &[u8]) -> Option<u8> {
    vp8_temporal_descriptor(payload).map(|(tid, _)| tid)
}

fn temporal_layer(packet: &webrtc::rtp::packet::Packet, id: Option<u8>) -> Option<u8> {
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
struct KeyframePacer {
    frame: Option<(u32, u16, Instant)>,
}

impl KeyframePacer {
    // No lookahead or payload buffering. The ninth packet proves this is a
    // large frame. Deadlines are relative to the first arrival, never additive.
    fn deadline(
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

const TEMPORAL_OFFSET_HISTORY_CAP: usize = 128;

#[derive(Default)]
struct TemporalSelection {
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
    fn admit(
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
fn vp8_picture_id(payload: &[u8]) -> Option<u16> {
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
fn vp8_frame_start_payload_offset(payload: &[u8]) -> Option<usize> {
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

/// Content-free retransmission observations for an active subscriber leg.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RtpRepairCounters {
    pub selected: u64,
    pub cooldown: u64,
    pub expired_previous_path: u64,
    pub padding: u64,
    pub history_miss: u64,
    pub written: u64,
    pub written_rtp_bytes: u64,
    pub write_failures: u64,
    pub write_timeouts: u64,
    pub deferred_budget: u64,
}

impl RtpRepairCounters {
    fn accumulate(&mut self, other: Self) {
        self.selected += other.selected;
        self.cooldown += other.cooldown;
        self.expired_previous_path += other.expired_previous_path;
        self.padding += other.padding;
        self.history_miss += other.history_miss;
        self.written += other.written;
        self.written_rtp_bytes += other.written_rtp_bytes;
        self.write_failures += other.write_failures;
        self.write_timeouts += other.write_timeouts;
        self.deferred_budget += other.deferred_budget;
    }
}

#[derive(Default)]
struct RepairFlow {
    selected: AtomicU64,
    cooldown: AtomicU64,
    expired_previous_path: AtomicU64,
    padding: AtomicU64,
    history_miss: AtomicU64,
    written: AtomicU64,
    written_rtp_bytes: AtomicU64,
    write_failures: AtomicU64,
    write_timeouts: AtomicU64,
    deferred_budget: AtomicU64,
}

impl RepairFlow {
    fn record_selection(&self, counts: RtpRepairCounters) {
        self.selected.fetch_add(counts.selected, Ordering::Relaxed);
        self.cooldown.fetch_add(counts.cooldown, Ordering::Relaxed);
        self.expired_previous_path
            .fetch_add(counts.expired_previous_path, Ordering::Relaxed);
        self.padding.fetch_add(counts.padding, Ordering::Relaxed);
        self.history_miss
            .fetch_add(counts.history_miss, Ordering::Relaxed);
    }

    fn record_write(&self, written: bool, bytes: usize) {
        if written {
            self.written.fetch_add(1, Ordering::Relaxed);
            self.written_rtp_bytes
                .fetch_add(bytes as u64, Ordering::Relaxed);
        } else {
            self.write_failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> RtpRepairCounters {
        RtpRepairCounters {
            selected: self.selected.load(Ordering::Relaxed),
            cooldown: self.cooldown.load(Ordering::Relaxed),
            expired_previous_path: self.expired_previous_path.load(Ordering::Relaxed),
            padding: self.padding.load(Ordering::Relaxed),
            history_miss: self.history_miss.load(Ordering::Relaxed),
            written: self.written.load(Ordering::Relaxed),
            written_rtp_bytes: self.written_rtp_bytes.load(Ordering::Relaxed),
            write_failures: self.write_failures.load(Ordering::Relaxed),
            write_timeouts: self.write_timeouts.load(Ordering::Relaxed),
            deferred_budget: self.deferred_budget.load(Ordering::Relaxed),
        }
    }
}

/// Content-free packet counters. An accepted SFU write is not playout.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RtpStreamFlowCounters {
    pub ingress_packets: u64,
    pub authorized_packets: u64,
    pub egress_packets: u64,
    pub write_failures: u64,
    pub write_timeouts: u64,
    pub transport_not_ready: u64,
    pub direction_not_ready: u64,
    pub stale_routes: u64,
    pub missing_recipients: u64,
    pub replaced_endpoints: u64,
    pub denied_routes: u64,
    pub quota_drops: u64,
    pub repair: RtpRepairCounters,
}

#[derive(Default)]
struct StreamFlow {
    ingress: AtomicU64,
    authorized: AtomicU64,
    egress: AtomicU64,
    write_failures: AtomicU64,
    write_timeouts: AtomicU64,
    transport_not_ready: AtomicU64,
    direction_not_ready: AtomicU64,
    stale: AtomicU64,
    missing: AtomicU64,
    replaced: AtomicU64,
    denied: AtomicU64,
    quota: AtomicU64,
    repair: RepairFlow,
}

impl StreamFlow {
    fn record_drop(&self, reason: RouteDrop) {
        let count = match reason {
            RouteDrop::Stale => &self.stale,
            RouteDrop::NoRecipient => &self.missing,
            RouteDrop::PeerReplaced => &self.replaced,
            RouteDrop::Denied => &self.denied,
            RouteDrop::Quota => &self.quota,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> RtpStreamFlowCounters {
        RtpStreamFlowCounters {
            ingress_packets: self.ingress.load(Ordering::Relaxed),
            authorized_packets: self.authorized.load(Ordering::Relaxed),
            egress_packets: self.egress.load(Ordering::Relaxed),
            write_failures: self.write_failures.load(Ordering::Relaxed),
            write_timeouts: self.write_timeouts.load(Ordering::Relaxed),
            transport_not_ready: self.transport_not_ready.load(Ordering::Relaxed),
            direction_not_ready: self.direction_not_ready.load(Ordering::Relaxed),
            stale_routes: self.stale.load(Ordering::Relaxed),
            missing_recipients: self.missing.load(Ordering::Relaxed),
            replaced_endpoints: self.replaced.load(Ordering::Relaxed),
            denied_routes: self.denied.load(Ordering::Relaxed),
            quota_drops: self.quota.load(Ordering::Relaxed),
            repair: self.repair.snapshot(),
        }
    }
}

/// Content-free aggregate for live endpoints. Order: audio, camera, screen.
fn active_stream_flows() -> [RtpStreamFlowCounters; 3] {
    let mut flows = [RtpStreamFlowCounters::default(); 3];
    let Ok(hub) = HUB.lock() else { return flows };
    for endpoint in hub
        .values()
        .filter(|e| !e.failed.load(Ordering::Relaxed) && e.peer.strong_count() > 0)
    {
        for (total, stream) in flows.iter_mut().zip(&endpoint.flow) {
            let item = stream.snapshot();
            total.ingress_packets += item.ingress_packets;
            total.authorized_packets += item.authorized_packets;
            total.egress_packets += item.egress_packets;
            total.write_failures += item.write_failures;
            total.write_timeouts += item.write_timeouts;
            total.transport_not_ready += item.transport_not_ready;
            total.direction_not_ready += item.direction_not_ready;
            total.stale_routes += item.stale_routes;
            total.missing_recipients += item.missing_recipients;
            total.replaced_endpoints += item.replaced_endpoints;
            total.denied_routes += item.denied_routes;
            total.quota_drops += item.quota_drops;
            total.repair.accumulate(item.repair);
        }
    }
    flows
}

/// Content-free counters for diagnostics/tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpForwardCounters {
    pub forwarded_packets: u64,
    pub active_stream_flows: [RtpStreamFlowCounters; 3],
    pub route_publish_max_ms: u64,
    pub route_publish_late: u64,
    pub route_publish_expired: u64,
    pub unrouted_packets: u64,
    pub relayed_keyframe_requests: u64,
    pub keyframe_write_timeouts: u64,
    pub audio_packets: u64,
    pub audio_packets_sealed: u64,
    pub video_frame_starts: u64,
    pub video_frame_starts_sealed: u64,
    pub empty_payloads: u64,
    pub video_late_packets: u64,
    pub video_gap_seqs: u64,
    pub subscriber_nacked_packets: u64,
    pub resent_packets: u64,
    pub unrecoverable_gaps: u64,
    pub subscriber_loss_reports: u64,
    pub stale_loss_reports: u64,
    pub audio_rr_padding_end: u64,
    pub audio_rr_padding_proved: u64,
    pub video_rr_padding_only_ignored: u64,
    pub mixed_downlink_route: u64,
    pub mixed_downlink_no_report: u64,
    pub mixed_downlink_binding: u64,
    pub mixed_downlink_unconfirmed_zero: u64,
    pub mixed_downlink_expired: u64,
    pub mixed_downlink_adverse: u64,
    pub mixed_downlink_no_interval: u64,
    pub mixed_downlink_proved: u64,
    pub twcc_written: u64,
    pub twcc_reports: u64,
    pub twcc_audio_received: u64,
    pub twcc_audio_lost: u64,
    pub twcc_audio_repair_selected: u64,
    pub twcc_audio_repair_written: u64,
    pub twcc_video_received: u64,
    pub twcc_video_lost: u64,
    pub twcc_video_unproven: u64,
    pub twcc_video_repair_selected: u64,
    pub twcc_video_repair_written: u64,
    pub twcc_video_loss_prior_nack: u64,
    pub twcc_video_loss_compound_nack: u64,
    pub twcc_video_loss_pending_nack: u64,
    pub twcc_video_loss_pending_age_max_ms: u64,
    pub twcc_video_nack_after_twcc: u64,
    pub twcc_video_nack_lead_max_ms: u64,
    pub twcc_video_nack_lead_ge50_ms: u64,
    pub twcc_stale: u64,
    pub twcc_mixed_proof: u64,
    pub relayed_loss_reports: u64,
    pub loss_relay_timeouts: u64,
    pub receipt_accepted: u64,
    pub receipt_backlog: u64,
    pub receipt_failed: u64,
    pub receipt_timeouts: u64,
    pub receipt_route_unavailable: u64,
    pub receipt_recovery_probes: u64,
}

#[must_use]
pub fn rtp_forward_counters() -> RtpForwardCounters {
    RtpForwardCounters {
        forwarded_packets: RTP_FORWARDED_PACKETS.load(Ordering::Relaxed),
        active_stream_flows: active_stream_flows(),
        route_publish_max_ms: RTP_ROUTE_PUBLISH_MAX_MS.load(Ordering::Relaxed),
        route_publish_late: RTP_ROUTE_PUBLISH_LATE.load(Ordering::Relaxed),
        route_publish_expired: RTP_ROUTE_PUBLISH_EXPIRED.load(Ordering::Relaxed),
        unrouted_packets: RTP_UNROUTED_PACKETS.load(Ordering::Relaxed),
        relayed_keyframe_requests: RTP_RELAYED_KEYFRAME_REQUESTS.load(Ordering::Relaxed),
        keyframe_write_timeouts: RTP_KEYFRAME_WRITE_TIMEOUTS.load(Ordering::Relaxed),
        audio_packets: RTP_AUDIO_PACKETS.load(Ordering::Relaxed),
        audio_packets_sealed: RTP_AUDIO_SEALED.load(Ordering::Relaxed),
        video_frame_starts: RTP_VIDEO_FRAME_STARTS.load(Ordering::Relaxed),
        video_frame_starts_sealed: RTP_VIDEO_FRAME_STARTS_SEALED.load(Ordering::Relaxed),
        empty_payloads: RTP_EMPTY_PAYLOADS.load(Ordering::Relaxed),
        video_late_packets: RTP_VIDEO_LATE_PACKETS.load(Ordering::Relaxed),
        video_gap_seqs: RTP_VIDEO_GAP_SEQS.load(Ordering::Relaxed),
        subscriber_nacked_packets: RTP_SUBSCRIBER_NACKED.load(Ordering::Relaxed),
        resent_packets: RTP_RESENT_PACKETS.load(Ordering::Relaxed),
        unrecoverable_gaps: RTP_UNRECOVERABLE_GAPS.load(Ordering::Relaxed),
        subscriber_loss_reports: RTP_SUBSCRIBER_LOSS_REPORTS.load(Ordering::Relaxed),
        stale_loss_reports: RTP_STALE_LOSS_REPORTS.load(Ordering::Relaxed),
        audio_rr_padding_end: RTP_AUDIO_RR_PADDING_END.load(Ordering::Relaxed),
        audio_rr_padding_proved: RTP_AUDIO_RR_PADDING_PROVED.load(Ordering::Relaxed),
        video_rr_padding_only_ignored: RTP_VIDEO_RR_PADDING_ONLY.load(Ordering::Relaxed),
        mixed_downlink_route: RTP_MIXED_DOWNLINK_ROUTE.load(Ordering::Relaxed),
        mixed_downlink_no_report: RTP_MIXED_DOWNLINK_NO_REPORT.load(Ordering::Relaxed),
        mixed_downlink_binding: RTP_MIXED_DOWNLINK_BINDING.load(Ordering::Relaxed),
        mixed_downlink_unconfirmed_zero: RTP_MIXED_DOWNLINK_UNCONFIRMED_ZERO
            .load(Ordering::Relaxed),
        mixed_downlink_expired: RTP_MIXED_DOWNLINK_EXPIRED.load(Ordering::Relaxed),
        mixed_downlink_adverse: RTP_MIXED_DOWNLINK_ADVERSE.load(Ordering::Relaxed),
        mixed_downlink_no_interval: RTP_MIXED_DOWNLINK_NO_INTERVAL.load(Ordering::Relaxed),
        mixed_downlink_proved: RTP_MIXED_DOWNLINK_PROVED.load(Ordering::Relaxed),
        twcc_written: RTP_TWCC_WRITTEN.load(Ordering::Relaxed),
        twcc_reports: RTP_TWCC_REPORTS.load(Ordering::Relaxed),
        twcc_audio_received: RTP_TWCC_AUDIO_RECEIVED.load(Ordering::Relaxed),
        twcc_audio_lost: RTP_TWCC_AUDIO_LOST.load(Ordering::Relaxed),
        twcc_audio_repair_selected: RTP_TWCC_AUDIO_REPAIR_SELECTED.load(Ordering::Relaxed),
        twcc_audio_repair_written: RTP_TWCC_AUDIO_REPAIR_WRITTEN.load(Ordering::Relaxed),
        twcc_video_received: RTP_TWCC_VIDEO_RECEIVED.load(Ordering::Relaxed),
        twcc_video_lost: RTP_TWCC_VIDEO_LOST.load(Ordering::Relaxed),
        twcc_video_unproven: RTP_TWCC_VIDEO_UNPROVEN.load(Ordering::Relaxed),
        twcc_video_repair_selected: RTP_TWCC_VIDEO_REPAIR_SELECTED.load(Ordering::Relaxed),
        twcc_video_repair_written: RTP_TWCC_VIDEO_REPAIR_WRITTEN.load(Ordering::Relaxed),
        twcc_video_loss_prior_nack: RTP_TWCC_VIDEO_LOSS_PRIOR_NACK.load(Ordering::Relaxed),
        twcc_video_loss_compound_nack: RTP_TWCC_VIDEO_LOSS_COMPOUND_NACK.load(Ordering::Relaxed),
        twcc_video_loss_pending_nack: RTP_TWCC_VIDEO_LOSS_PENDING_NACK.load(Ordering::Relaxed),
        twcc_video_loss_pending_age_max_ms: RTP_TWCC_VIDEO_LOSS_PENDING_AGE_MAX_MS
            .load(Ordering::Relaxed),
        twcc_video_nack_after_twcc: RTP_TWCC_VIDEO_NACK_AFTER_TWCC.load(Ordering::Relaxed),
        twcc_video_nack_lead_max_ms: RTP_TWCC_VIDEO_NACK_LEAD_MAX_MS.load(Ordering::Relaxed),
        twcc_video_nack_lead_ge50_ms: RTP_TWCC_VIDEO_NACK_LEAD_GE50_MS.load(Ordering::Relaxed),
        twcc_stale: RTP_TWCC_STALE.load(Ordering::Relaxed),
        twcc_mixed_proof: RTP_TWCC_MIXED_PROOF.load(Ordering::Relaxed),
        relayed_loss_reports: RTP_RELAYED_LOSS_REPORTS.load(Ordering::Relaxed),
        loss_relay_timeouts: RTP_LOSS_RELAY_TIMEOUTS.load(Ordering::Relaxed),
        receipt_accepted: RTP_RECEIPT_ACCEPTED.load(Ordering::Relaxed),
        receipt_backlog: RTP_RECEIPT_BACKLOG.load(Ordering::Relaxed),
        receipt_failed: RTP_RECEIPT_FAILED.load(Ordering::Relaxed),
        receipt_timeouts: RTP_RECEIPT_TIMEOUTS.load(Ordering::Relaxed),
        receipt_route_unavailable: RTP_RECEIPT_ROUTE_UNAVAILABLE.load(Ordering::Relaxed),
        receipt_recovery_probes: RTP_RECEIPT_RECOVERY_PROBES.load(Ordering::Relaxed),
    }
}

struct RtpEndpoint {
    peer: Weak<RTCPeerConnection>,
    send_transceivers: OnceLock<[Weak<RTCRtpTransceiver>; 3]>,
    dtls_ready: AtomicBool,
    audio_direction_ready: AtomicBool,
    // Accessed under HUB alongside the identity and current route snapshot.
    failed: AtomicBool,
    transport_generation: AtomicU64,
    last_ice_restart_ms: AtomicU64,
    // Feedback evidence expires on every successful ICE restart, even if
    // Connected never transitioned through Failed. RTP route numbering is unchanged.
    feedback_epoch: AtomicU64,
    audio_received: AtomicU32,
    audio_unique_received: AtomicU32,
    last_unique_audio_ms: AtomicU64,
    flow: [StreamFlow; 3],
    last_audio_ms: AtomicU64,
    audio: Arc<TrackLocalStaticRTP>,
    video: Arc<TrackLocalStaticRTP>,
    screen: Arc<TrackLocalStaticRTP>,
    audio_feedback: StreamFeedback,
    audio_report_ready: Arc<tokio::sync::Notify>,
    video_feedback: StreamFeedback,
    screen_feedback: StreamFeedback,
    next_pli_ms: AtomicU64,
    next_screen_pli_ms: AtomicU64,
    /// Subscriber-leg retransmission history (SFU-owned NACK responder).
    twcc: Option<Mutex<TwccLedger>>,
    audio_history: Mutex<PacketHistory>,
    video_history: Mutex<PacketHistory>,
    screen_history: Mutex<PacketHistory>,
    /// Publisher-leg video NACK generator of this endpoint's own peer
    /// connection, attached once its uplink video SSRC is observed.
    publisher_video_nack: Mutex<Option<PublisherVideoNackHandle>>,
}

/// Handle to the per-SSRC publisher NACK state owned by the interceptor of
/// the publisher's peer connection.
#[derive(Clone)]
struct PublisherVideoNackHandle {
    ssrc: u32,
    stream: Arc<Mutex<PublisherNackStream>>,
    immediate_tx: tokio::sync::mpsc::Sender<ImmediateNackBatch>,
}

/// Live publisher video NACK streams by uplink SSRC. An SSRC shared by more
/// than one live stream is ambiguous and never used for a subscriber-driven
/// retry (fail closed; the paced 60 ms retry still applies).
static PUBLISHER_VIDEO_NACK_STREAMS: LazyLock<Mutex<HashMap<u32, Vec<PublisherVideoNackHandle>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn unique_publisher_video_nack(ssrc: u32) -> Option<PublisherVideoNackHandle> {
    let guard = PUBLISHER_VIDEO_NACK_STREAMS.lock().ok()?;
    match guard.get(&ssrc).map(Vec::as_slice) {
        Some([only]) => Some(only.clone()),
        _ => None,
    }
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
struct PacketHistory {
    slots: Vec<Option<SentPacket>>,
    expired_repair_at: u64,
    /// Requested by the subscriber but never forwarded: seq -> first request ms.
    missing: HashMap<u16, u64>,
    /// A gap escalated to a fresh reference must not trigger repeated PLI
    /// merely because the same subscriber retransmits an old NACK.
    escalated_missing: HashMap<u16, u64>,
    /// Timer-only repair requires actual media egress and feedback from the
    /// same continuous transport epoch, not just a logically bound track.
    media_egress_epoch: Option<(u64, u64)>,
    missing_epoch: Option<(u64, u64)>,
    /// Sequence numbers proven to carry no media (lost padding probes).
    padding_gaps: Vec<Option<u16>>,
    owner: Option<(String, Weak<RtpEndpoint>)>,
    generations: (u64, u64),
    /// Fence reports captured before a positively known no-write interval.
    binding_revision: u64,
    /// A re-bound video leg must request a fresh reference frame once it can actually send.
    reference_pending: bool,
    /// Subscriber-leg numbering, see [`LegNumbering`]. Survives `bind`.
    numbering: LegNumbering,
    temporal: TemporalSelection,
    /// Highest independently observed RTCP report for this continuous leg.
    /// The receiver's sequence space does not reset on ICE or publisher rebind.
    receiver_report_highest: Option<u32>,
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
}

#[derive(Clone, Copy)]
struct ReceiverIntervalBaseline {
    highest: u32,
    total: i32,
    epoch: (u64, u64),
    binding_revision: u64,
    media_end: bool,
}

enum ReceiverLossObservation {
    Media(u16, u16),
    PaddingOnly,
    CrossEpoch,
}

struct SentPacket {
    extended_sequence: u32,
    twcc_ticket: Option<usize>,
    // Same exact media slot only; do not extend history or retain a new
    // packet for diagnostics. A rebase/overwrite retires these observations.
    video_nack_seen: bool,
    video_twcc_loss_at: Option<u64>,
    packet: webrtc::rtp::packet::Packet,
    sent_at: u64,
    resent_at: u64,
    /// The logical feedback epoch in which these media bytes actually left
    /// the subscriber leg. Merely accepted/unbound writes prove no epoch.
    transmitted_epoch: Option<(u64, u64)>,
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
struct LegNumbering {
    stream: Option<u32>,
    // Extended coordinates are local to one stream. RTP numbers on the wire
    // are modulo 65536; keeping boundaries extended prevents stale omissions
    // from a previous cycle from shadowing a newly arrived packet.
    seq_offset: i64,
    ts_offset: u32,
    last: Option<(u16, u32, u64)>,
    /// Distance from the first packet of a rebased stream. An older
    /// retransmission would reuse the preceding stream's SRTP index.
    span: u16,
    publisher_highest: Option<i64>,
    subscriber_highest: Option<i64>,
    /// (omitted publisher position, offset immediately after that omission).
    /// The omitted position itself has no subscriber sequence.
    omissions: VecDeque<(i64, i64)>,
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

    fn unmap_seq(&self, subscriber_seq: u16) -> Option<u16> {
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

    fn map(&mut self, packet: &mut webrtc::rtp::packet::Packet, clock_hz: u32, now: u64) -> bool {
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

    fn map_seq(&self, publisher_seq: u16) -> Option<u16> {
        let position = self.publisher_position(publisher_seq);
        self.offset_for_position(position)
            .map(|offset| Self::wire_sequence(position + offset))
    }
}

const RTP_HISTORY_SLOTS: usize = 1_024;
/// SRTP replay window on the RTP path (libwebrtc uses 1024 as well).
pub(crate) const RTP_SRTP_REPLAY_WINDOW: usize = 1_024;
const RTP_MISSING_TRACKED: usize = 256;
/// A `NACKed` packet the SFU never received is given this long to arrive from
/// the publisher (its own NACK/retransmission) before the subscriber gets a
/// fresh keyframe instead of waiting for Chrome's 3 s decodable-frame timeout.
const RTP_UNRECOVERABLE_AFTER_MS: u64 = 350;
/// Never resend the same packet more often than this (duplicate NACKs).
const RTP_RESEND_GAP_MS: u64 = 20;

impl PacketHistory {
    fn new() -> Self {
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
        }
    }

    /// Drop history and missing-state but keep the leg's numbering: a reset
    /// (revoked route, new publisher) must never rewind the subscriber leg.
    fn reset_keep_numbering(&mut self) {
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

    fn accept_receiver_report(&mut self, sequence: u32) -> bool {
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
    fn receiver_loss_interval(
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
    fn reported_packet(&self, highest: u32) -> Option<&SentPacket> {
        let seq = (highest & 0xFFFF) as u16;
        self.slots[usize::from(seq) % RTP_HISTORY_SLOTS]
            .as_ref()
            .filter(|sent| sent.packet.header.sequence_number == seq)
    }

    fn report_transport_epoch(&self, highest: u32) -> Option<(u64, u64)> {
        self.reported_packet(highest)
            .and_then(|sent| sent.transmitted_epoch)
    }

    fn report_egress_epoch(&self, highest: u32) -> Option<(u64, u64)> {
        self.reported_packet(highest)
            .filter(|sent| !sent.packet.payload.is_empty())
            .and_then(|sent| sent.transmitted_epoch)
    }

    fn report_ends_on_retired_egress(&self, highest: u32, epoch: (u64, u64)) -> bool {
        self.report_egress_epoch(highest)
            .is_some_and(|old| old != epoch)
    }

    fn publisher(&self, subscriber: &RtpEndpoint) -> Option<(String, Arc<RtpEndpoint>)> {
        let (id, weak) = self.owner.as_ref()?;
        let owner = weak.upgrade()?;
        (self.generations == owner.leg_generations(subscriber)).then(|| (id.clone(), owner))
    }

    fn bound_to(&self, source: &str, owner: &Arc<RtpEndpoint>, generations: (u64, u64)) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|(id, old)| id == source && old.ptr_eq(&Arc::downgrade(owner)))
            && self.generations == generations
    }

    fn bind(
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
    fn suspend_before_write(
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

    fn mark_padding_gap(&mut self, first: u16, count: u16) {
        for offset in 0..count {
            let seq = first.wrapping_add(offset);
            self.padding_gaps[usize::from(seq) % RTP_HISTORY_SLOTS] = Some(seq);
            self.missing.remove(&seq);
            self.escalated_missing.remove(&seq);
        }
    }

    fn record(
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
            transmitted_epoch: transmitted_epoch.or(previous_epoch),
        });
        self.missing.remove(&seq);
        self.escalated_missing.remove(&seq);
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
    fn reserve_proactive_copy(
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

    fn note_proactive_repair_transmitted(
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
    fn note_repair_transmitted(&mut self, packet: &webrtc::rtp::packet::Packet, epoch: (u64, u64)) {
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
    fn observe_write(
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

    fn note_nack_epoch(&mut self, epoch: (u64, u64)) {
        if self.missing_epoch != Some(epoch) {
            self.missing.clear();
            self.escalated_missing.clear();
            self.missing_epoch = Some(epoch);
        }
    }

    /// The deadline is set by actual subscriber feedback, never route
    /// admission. A late packet or proven padding cancels a tracked gap.
    fn repair_deadline(&self, epoch: (u64, u64)) -> Option<u64> {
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
    fn note_video_nack_timing(&mut self, seqs: &[u16], epoch: (u64, u64), arrived_at: u64) {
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

    fn observe_video_twcc_timing(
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
    fn select_twcc_audio_repair(
        &mut self,
        row: &TwccEntry,
        now: u64,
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
        sent.resent_at = now.max(1); // shared ordinary NACK cooldown
        self.last_twcc_audio_repair_at = Some(now);
        Some(sent.packet.clone())
    }

    /// Bounded early video repair selected from the exact same history slot and
    /// `RTP_RESEND_GAP_MS` cooldown as ordinary subscriber NACK. Never resends
    /// padding, stale or old-epoch ciphertext, expired pre-restart packets, or
    /// packets already handled by NACK.
    fn select_twcc_video_repair(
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
    fn answer_nack(
        &mut self,
        seqs: &[u16],
        now: u64,
        subscriber_restart: u64,
    ) -> (Vec<webrtc::rtp::packet::Packet>, bool, RtpRepairCounters) {
        let mut resend = Vec::new();
        let mut refresh = false;
        let mut counts = RtpRepairCounters::default();
        for &seq in seqs {
            match &mut self.slots[usize::from(seq) % RTP_HISTORY_SLOTS] {
                Some(sent) if sent.packet.header.sequence_number == seq => {
                    // When only the subscriber lost its route, the SFU kept
                    // sending. Do not rewind its SRTP index or flood the new
                    // path with seconds of obsolete media. Request one fresh
                    // video reference frame per restart. Recent packets and
                    // ordinary losses on the current path stay repairable.
                    if sent.sent_at < subscriber_restart
                        && now.saturating_sub(sent.sent_at) >= 1_000
                    {
                        counts.expired_previous_path += 1;
                        if self.expired_repair_at != subscriber_restart {
                            self.expired_repair_at = subscriber_restart;
                            refresh = true;
                        }
                    } else if now.saturating_sub(sent.resent_at) >= RTP_RESEND_GAP_MS {
                        sent.resent_at = now;
                        resend.push(sent.packet.clone());
                        counts.selected += 1;
                    } else {
                        counts.cooldown += 1;
                    }
                }
                _ if self.padding_gaps[usize::from(seq) % RTP_HISTORY_SLOTS] == Some(seq) => {
                    // Lost padding probe: nothing to decode, never a keyframe.
                    counts.padding += 1;
                }
                _ => {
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

static HUB: LazyLock<Mutex<HashMap<String, Arc<RtpEndpoint>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn now_ms() -> u64 {
    u64::try_from(EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn key(session_id: &SessionId) -> String {
    session_id.as_opaque().as_str().to_owned()
}

fn feedback(typ: &str, parameter: &str) -> RTCPFeedback {
    RTCPFeedback {
        typ: typ.to_owned(),
        parameter: parameter.to_owned(),
    }
}

fn opus_capability() -> RTCRtpCodecCapability {
    RTCRtpCodecCapability {
        mime_type: MIME_TYPE_OPUS.to_owned(),
        clock_rate: RtpRouteKind::Audio.clock_hz(),
        channels: 2,
        // In-band FEC recovers isolated audio loss without a retransmission.
        sdp_fmtp_line: "minptime=10;useinbandfec=1;usedtx=1".to_owned(),
        rtcp_feedback: vec![feedback("transport-cc", ""), feedback("nack", "")],
    }
}

fn vp8_capability() -> RTCRtpCodecCapability {
    RTCRtpCodecCapability {
        mime_type: MIME_TYPE_VP8.to_owned(),
        clock_rate: RtpRouteKind::Video.clock_hz(),
        channels: 0,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: vec![
            feedback("transport-cc", ""),
            feedback("ccm", "fir"),
            feedback("nack", ""),
            feedback("nack", "pli"),
        ],
    }
}

/// Only Opus and VP8: VP8 keeps a small unencrypted payload header that the
/// browser packetizer/depacketizer needs; H.264 NAL parsing does not survive
/// frame encryption without a generic packetizer. No audio-level header
/// extension is registered, so the SFU never learns who is speaking.
///
/// # Errors
/// Propagates media engine registration failures.
pub fn register_rtp_codecs(engine: &mut MediaEngine) -> Result<(), webrtc::Error> {
    engine.register_codec(
        RTCRtpCodecParameters {
            capability: opus_capability(),
            payload_type: 111,
            ..Default::default()
        },
        RTPCodecType::Audio,
    )?;
    engine.register_codec(
        RTCRtpCodecParameters {
            capability: vp8_capability(),
            payload_type: 96,
            ..Default::default()
        },
        RTPCodecType::Video,
    )?;
    engine.register_header_extension(
        RTCRtpHeaderExtensionCapability {
            uri: TEMPORAL_LAYER_URI.to_owned(),
        },
        RTPCodecType::Video,
        None,
    )?;
    Ok(())
}

/// Interceptors for the RTP path: NACK *generator* toward publishers, RTCP
/// reports and TWCC receiver. No generic NACK responder: subscriber NACKs are
/// answered by [`PacketHistory`] (see there for why).
///
/// # Errors
/// Propagates registry configuration failures.
pub(crate) fn register_rtp_interceptors(
    mut registry: webrtc::interceptor::registry::Registry,
    engine: &mut MediaEngine,
    audio_feedback: AudioDownlinkFeedback,
) -> Result<webrtc::interceptor::registry::Registry, webrtc::Error> {
    for codec in [RTPCodecType::Audio, RTPCodecType::Video] {
        engine.register_feedback(feedback("nack", ""), codec);
    }
    engine.register_feedback(feedback("nack", "pli"), RTPCodecType::Video);
    registry.add(Box::new(PublisherNackBuilder));
    // Must precede the report interceptor: it writes through this writer.
    registry.add(Box::new(DownlinkLossMergeBuilder(audio_feedback)));
    registry = webrtc::api::interceptor_registry::configure_rtcp_reports(registry);
    webrtc::api::interceptor_registry::configure_twcc_receiver_only(registry, engine)
}

/// Adds sendrecv audio/video transceivers backed by forwarding tracks and
/// starts the per-session forwarders. Must run before the server offer.
///
/// # Errors
/// Propagates transceiver creation failures.
pub(crate) async fn prepare_rtp_session(
    peer: &Arc<RTCPeerConnection>,
    session_id: &SessionId,
    receipts: Option<crate::e2ee_bridge::AudioReceipts>,
    audio_feedback: &AudioDownlinkFeedback,
) -> Result<(), webrtc::Error> {
    let endpoint = Arc::new(RtpEndpoint::new(Arc::downgrade(peer)));
    let init = || {
        Some(RTCRtpTransceiverInit {
            direction: RTCRtpTransceiverDirection::Sendrecv,
            send_encodings: Vec::new(),
        })
    };
    let audio_transceiver = peer
        .add_transceiver_from_track(
            Arc::clone(&endpoint.audio) as Arc<dyn TrackLocal + Send + Sync>,
            init(),
        )
        .await?;
    let video_transceiver = peer
        .add_transceiver_from_track(
            Arc::clone(&endpoint.video) as Arc<dyn TrackLocal + Send + Sync>,
            init(),
        )
        .await?;
    // Third m-line (msid "ucr-e2ee screen"): idle until the browser attaches
    // a display track; it then carries only E2EE-sealed screen frames.
    let screen_transceiver = peer
        .add_transceiver_from_track(
            Arc::clone(&endpoint.screen) as Arc<dyn TrackLocal + Send + Sync>,
            init(),
        )
        .await?;
    endpoint
        .send_transceivers
        .set([
            Arc::downgrade(&audio_transceiver),
            Arc::downgrade(&video_transceiver),
            Arc::downgrade(&screen_transceiver),
        ])
        .map_err(|_| webrtc::Error::ErrConnectionClosed)?;
    let screen_transceiver_ref = Arc::downgrade(&screen_transceiver);
    let own = key(session_id);
    if let Ok(mut hub) = HUB.lock() {
        hub.retain(|_, entry| entry.peer.strong_count() > 0);
        if hub.len() >= RTP_MAX_SESSIONS {
            return Err(webrtc::Error::ErrConnectionClosed);
        }
        hub.insert(own.clone(), Arc::clone(&endpoint));
    }
    audio_feedback.bind(own.clone(), &endpoint)?;
    // Subscriber -> SFU keyframe requests (PLI/FIR) are relayed to the
    // publishers routed to this subscriber. RTCP must also be drained so the
    // NACK responder and report interceptors keep working.
    for (kind, transceiver) in [
        (RtpRouteKind::Audio, audio_transceiver),
        (RtpRouteKind::Video, video_transceiver),
        (RtpRouteKind::Screen, screen_transceiver),
    ] {
        let sender = transceiver.sender().await;
        tokio::spawn(serve_subscriber_rtcp(
            kind,
            sender,
            own.clone(),
            Arc::downgrade(&endpoint),
        ));
    }
    let weak = Arc::downgrade(&endpoint);
    tokio::spawn(relay_subscriber_loss(
        own.clone(),
        weak,
        Arc::clone(&endpoint.audio_report_ready),
        receipts,
    ));
    let source = session_id.clone();
    let weak_endpoint = Arc::downgrade(&endpoint);
    peer.on_track(Box::new(move |track, _receiver, transceiver| {
        let source = source.clone();
        let endpoint = weak_endpoint.clone();
        // The m-line, not the codec, decides the route: camera and screen are
        // both VP8 but are separately authorized and forwarded.
        let kind = if track.kind() == RTPCodecType::Audio {
            RtpRouteKind::Audio
        } else if screen_transceiver_ref
            .upgrade()
            .is_some_and(|screen| Arc::ptr_eq(&screen, &transceiver))
        {
            RtpRouteKind::Screen
        } else {
            RtpRouteKind::Video
        };
        Box::pin(async move {
            if let Some(endpoint) = endpoint.upgrade() {
                tokio::spawn(forward_track(track, kind, source, endpoint));
            }
        })
    }));
    let closing = own;
    let closing_endpoint = Arc::downgrade(&endpoint);
    peer.on_peer_connection_state_change(Box::new(move |state| {
        if let Some(endpoint) = closing_endpoint.upgrade() {
            update_endpoint_transport(&closing, &endpoint, state);
        }
        Box::pin(async {})
    }));
    Ok(())
}

/// Only the exact peer that completed `restart_ice` can mark a gap. A late
/// operation from a retired peer must not affect its successor's numbering.
pub(crate) fn note_ice_restart(session: &SessionId, peer: &RTCPeerConnection) {
    if let Ok(hub) = HUB.lock()
        && let Some(endpoint) = hub.get(&key(session))
        && std::ptr::eq(endpoint.peer.as_ptr(), peer)
    {
        endpoint
            .last_ice_restart_ms
            .store(now_ms(), Ordering::Relaxed);
        endpoint.feedback_epoch.fetch_add(1, Ordering::Release);
    }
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
fn invalidate_routes(id: &str) {
    if let Ok(mut routes) = ROUTES.lock() {
        routes.remove(id);
        for snapshot in routes.values_mut() {
            snapshot.audio.retain(|(target, _)| target != id);
            snapshot.video.retain(|(target, _)| target != id);
            snapshot.screen.retain(|(target, _)| target != id);
        }
    }
}

// Failed ICE can restart on this same peer. Removing the endpoint here used
// to make forward_track exit forever, even when both DTLS and ICE came back.
// Invalidate both directions atomically and require fresh canonical routes.
fn update_endpoint_transport(id: &str, endpoint: &Arc<RtpEndpoint>, state: RTCPeerConnectionState) {
    let Ok(mut hub) = HUB.lock() else { return };
    if !hub
        .get(id)
        .is_some_and(|current| Arc::ptr_eq(current, endpoint))
    {
        return;
    }
    match state {
        RTCPeerConnectionState::Closed => {
            hub.remove(id);
            invalidate_routes(id);
        }
        RTCPeerConnectionState::Failed => {
            if !endpoint.failed.swap(true, Ordering::Relaxed) {
                endpoint
                    .transport_generation
                    .fetch_add(1, Ordering::Relaxed);
            }
            invalidate_routes(id);
        }
        RTCPeerConnectionState::Connected => endpoint.failed.store(false, Ordering::Relaxed),
        _ => {}
    }
}

// SRTCP delivers the complete compound to every destination stream. A NACK
// from another leg must never index this leg's unrelated sequence space.
fn repair_for_stream(
    packet: &(dyn rtcp::packet::Packet + Send + Sync),
    kind: RtpRouteKind,
    ssrc: u32,
) -> bool {
    if ssrc == 0 {
        return false;
    }
    let any = packet.as_any();
    if let Some(nack) = any.downcast_ref::<TransportLayerNack>() {
        return nack.media_ssrc == ssrc;
    }
    // FIR names its targets in the command entries, not the common header.
    kind.is_video()
        && (any.is::<PictureLossIndication>() || any.is::<FullIntraRequest>())
        && packet.destination_ssrc().contains(&ssrc)
}

/// Keep the same RTCP read alive across deadline handling. Cancelling a
/// read inside an interceptor might discard a compound packet.
async fn receive_with_video_repair<T>(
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

/// Subscriber -> SFU RTCP: answers NACKs from the SFU-owned packet history
/// and relays keyframe requests (PLI/FIR, unrecoverable gaps) to publishers.
async fn serve_subscriber_rtcp(
    kind: RtpRouteKind,
    sender: Arc<webrtc::rtp_transceiver::rtp_sender::RTCRtpSender>,
    subscriber: String,
    weak: std::sync::Weak<RtpEndpoint>,
) {
    let mut leg_ssrc = None;
    loop {
        let Some(Ok((packets, _))) =
            receive_with_video_repair(sender.read_rtcp(), &subscriber, &weak, kind).await
        else {
            break;
        };
        let rtcp_arrived_at = now_ms();
        // One fixed send encoding per SFU transceiver for its lifetime.
        if leg_ssrc.is_none() {
            let params = sender.get_parameters().await;
            if let [encoding] = params.encodings.as_slice()
                && encoding.ssrc != 0
            {
                leg_ssrc = Some(encoding.ssrc);
            }
        }
        let Some(endpoint) = weak.upgrade() else {
            break;
        };
        if !endpoint_is_current(&subscriber, &endpoint) {
            break;
        }
        // The SRTP library demuxes RTCP by destination SSRC. Standalone
        // media_ssrc=0 might never reach this reader; diagnostics must report
        // that absence, not infer successful reception.
        // A BUNDLE compound can reach different stream readers a few
        // milliseconds apart. Never label co-delivered NACK sequences as
        // earlier TWCC evidence; a truncated set is conservatively overlap.
        let compound_nacks = if endpoint.twcc.is_some()
            && packets
                .iter()
                .any(|packet| packet.as_any().is::<TransportLayerCc>())
        {
            CompoundNackEvidence::from_packets(&packets)
        } else {
            CompoundNackEvidence::default()
        };
        let mut twcc_candidate: Option<TwccEntry> = None;
        let mut twcc_video_repairs: Vec<TwccEntry> = Vec::new();
        for packet in &packets {
            if let Some(report) = packet.as_any().downcast_ref::<TransportLayerCc>() {
                let obs = observe_subscriber_twcc(
                    &subscriber,
                    &endpoint,
                    report,
                    rtcp_arrived_at,
                    &compound_nacks,
                );
                if let Some(candidate) = obs.audio_repair
                    && twcc_candidate
                        .as_ref()
                        .is_none_or(|prior| candidate.at >= prior.at)
                {
                    twcc_candidate = Some(candidate);
                }
                for row in obs.video_repairs {
                    if twcc_video_repairs.len() < RTP_VIDEO_TWCC_REPAIR_MAX_PER_REPORT {
                        twcc_video_repairs.push(row);
                    }
                }
            }
        }
        let Some(ssrc) = leg_ssrc else { continue };
        // BUNDLE can deliver a compound RR/SR with both audio and video
        // blocks. Match the subscriber leg's SSRC, never the publisher SSRC.
        if let Some((loss, highest, total)) = stream_loss_report(&packets, ssrc) {
            record_subscriber_loss_with_total(
                &subscriber,
                &endpoint,
                kind,
                loss,
                highest,
                Some(total),
            );
        }
        let mut wants_keyframe = false;
        for packet in &packets {
            if !repair_for_stream(packet.as_ref(), kind, ssrc) {
                continue;
            }
            if let Some(nack) = packet.as_any().downcast_ref::<TransportLayerNack>() {
                serve_subscriber_nack(kind, nack, &subscriber, &endpoint, rtcp_arrived_at).await;
            } else {
                wants_keyframe = true;
            }
        }
        if wants_keyframe && endpoint_is_current(&subscriber, &endpoint) {
            relay_keyframe_request_to_publishers_of(&subscriber, &endpoint, kind).await;
        }
        if !twcc_video_repairs.is_empty() && endpoint_is_current(&subscriber, &endpoint) {
            serve_twcc_video_repair(&subscriber, &endpoint, &twcc_video_repairs).await;
        }
        if twcc_audio_repair_enabled()
            && let Some(candidate) = twcc_candidate
        {
            serve_twcc_audio_repair(&subscriber, &endpoint, &candidate).await;
        }
    }
}

/// NACK selection, charging and repair stay within one continuous feedback epoch.
async fn serve_subscriber_nack(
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
                let repair = history.answer_nack(&seqs, now_ms(), restart);
                // Subscriber video NACKs the SFU cannot answer because the
                // packet never arrived from the publisher: translate the
                // subscriber-leg sequence back into the current publisher
                // stream numbering. Padding gaps are excluded.
                if kind == RtpRouteKind::Video && repair.2.history_miss > 0 {
                    for &seq in &seqs {
                        let slot = usize::from(seq) % RTP_HISTORY_SLOTS;
                        let stored = matches!(&history.slots[slot], Some(sent) if sent.packet.header.sequence_number == seq);
                        let padding = history.padding_gaps[slot] == Some(seq);
                        if !stored
                            && !padding
                            && let Some(publisher_seq) = history.numbering.unmap_seq(seq)
                        {
                            uplink_misses.push(publisher_seq);
                        }
                    }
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
        let Some((id, owner)) = source.as_ref() else {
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
async fn write_subscriber_repair(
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

/// The exact actual TWCC loss is only a request to retransmit existing
/// authorized ciphertext, not a new loss/clean/playout authority. Ordinary
/// NACK/PLI has already had its turn on this RTCP read.
fn select_current_twcc_audio_repair(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    row: &TwccEntry,
    now: u64,
) -> Option<(String, Arc<RtpEndpoint>, webrtc::rtp::packet::Packet)> {
    let source = row.source.upgrade()?;
    let kind = RtpRouteKind::Audio;
    let mut history = endpoint.audio_history.lock().ok()?;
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
    let packet = history.select_twcc_audio_repair(row, now)?;
    Some((id, source, packet))
}

async fn serve_twcc_audio_repair(subscriber: &str, endpoint: &Arc<RtpEndpoint>, row: &TwccEntry) {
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

fn select_current_twcc_video_repair(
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

async fn serve_twcc_video_repair(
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

fn endpoint_is_current(id: &str, endpoint: &Arc<RtpEndpoint>) -> bool {
    HUB.lock().is_ok_and(|hub| {
        hub.get(id)
            .is_some_and(|entry| Arc::ptr_eq(entry, endpoint))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteDrop {
    Stale,
    NoRecipient,
    PeerReplaced,
    Denied,
    Quota,
}

fn route_meter_result(
    source: &str,
    owner: &Arc<RtpEndpoint>,
    target: &str,
    recipient: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
) -> Result<RtpBandwidthCharge, RouteDrop> {
    let hub = HUB.lock().map_err(|_| RouteDrop::Denied)?;
    if source == target {
        return Err(RouteDrop::Denied);
    }
    if owner.failed.load(Ordering::Relaxed)
        || recipient.failed.load(Ordering::Relaxed)
        || !hub
            .get(source)
            .is_some_and(|entry| Arc::ptr_eq(entry, owner))
        || !hub
            .get(target)
            .is_some_and(|entry| Arc::ptr_eq(entry, recipient))
    {
        return Err(RouteDrop::PeerReplaced);
    }
    let routes = ROUTES.lock().map_err(|_| RouteDrop::Denied)?;
    let snapshot = routes.get(source).ok_or(RouteDrop::NoRecipient)?;
    if route_snapshot_expired(snapshot.at.elapsed()) {
        return Err(RouteDrop::Stale);
    }
    if !snapshot.publisher.ptr_eq(&Arc::downgrade(owner)) {
        return Err(RouteDrop::PeerReplaced);
    }
    let targets = match kind {
        RtpRouteKind::Audio => &snapshot.audio,
        RtpRouteKind::Video => &snapshot.video,
        RtpRouteKind::Screen => &snapshot.screen,
    };
    if !targets
        .iter()
        .any(|(id, endpoint)| id == target && endpoint.ptr_eq(&Arc::downgrade(recipient)))
    {
        return Err(RouteDrop::Denied);
    }
    snapshot.charge.clone().ok_or(RouteDrop::Quota)
}

fn route_meter(
    source: &str,
    owner: &Arc<RtpEndpoint>,
    target: &str,
    recipient: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
) -> Option<RtpBandwidthCharge> {
    route_meter_result(source, owner, target, recipient, kind).ok()
}

fn empty_route_reason(source: &str, owner: &Arc<RtpEndpoint>, kind: RtpRouteKind) -> RouteDrop {
    let Ok(routes) = ROUTES.lock() else {
        return RouteDrop::Denied;
    };
    let Some(snapshot) = routes.get(source) else {
        return RouteDrop::NoRecipient;
    };
    if route_snapshot_expired(snapshot.at.elapsed()) {
        return RouteDrop::Stale;
    }
    if !snapshot.publisher.ptr_eq(&Arc::downgrade(owner)) {
        return RouteDrop::PeerReplaced;
    }
    let targets = match kind {
        RtpRouteKind::Audio => &snapshot.audio,
        RtpRouteKind::Video => &snapshot.video,
        RtpRouteKind::Screen => &snapshot.screen,
    };
    if snapshot.denied[kind.index()] {
        RouteDrop::Denied
    } else if targets.is_empty() {
        RouteDrop::NoRecipient
    } else if snapshot.charge.is_none() {
        RouteDrop::Quota
    } else {
        RouteDrop::Denied
    }
}

fn route_allowed(
    source: &str,
    owner: &Arc<RtpEndpoint>,
    target: &str,
    recipient: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
) -> bool {
    route_meter(source, owner, target, recipient, kind).is_some()
}

/// Count a packet before sending, including failed writes (no free retries).
fn charge_route(
    source: &str,
    owner: &Arc<RtpEndpoint>,
    target: &str,
    recipient: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
    bytes: usize,
) -> Result<(), RouteDrop> {
    let charge = route_meter_result(source, owner, target, recipient, kind)?;
    if charge(bytes) {
        Ok(())
    } else {
        Err(RouteDrop::Quota)
    }
}

fn resolve_routes(source: &SessionId, kind: RtpRouteKind) -> Vec<(String, Arc<RtpEndpoint>)> {
    let source = key(source);
    let (owner, targets) = {
        let Ok(routes) = ROUTES.lock() else {
            return Vec::new();
        };
        let Some(snapshot) = routes.get(&source) else {
            return Vec::new();
        };
        let Some(owner) = snapshot.publisher.upgrade() else {
            return Vec::new();
        };
        let targets = match kind {
            RtpRouteKind::Audio => &snapshot.audio,
            RtpRouteKind::Video => &snapshot.video,
            RtpRouteKind::Screen => &snapshot.screen,
        };
        (owner, targets.clone())
    };
    targets
        .into_iter()
        .filter_map(|(id, weak)| weak.upgrade().map(|target| (id, target)))
        .filter(|(id, target)| route_allowed(&source, &owner, id, target, kind))
        .collect()
}

/// Publisher-leg sequence accounting, independent of subscriber routing.
#[derive(Default)]
struct PublisherSequence {
    highest_seq: Option<u16>,
    last_media: Option<(u16, bool, Option<u16>)>,
}

impl PublisherSequence {
    fn advances(&self, seq: u16) -> bool {
        self.highest_seq
            .is_none_or(|high| seq.wrapping_sub(high).cast_signed() > 0)
    }

    /// One publisher ingress boundary for receipt freshness, ingress counters,
    /// and subscriber padding metadata. Check freshness before advancing the
    /// sequence window, so duplicates cannot masquerade as fresh media.
    fn observe_forwarded_packet(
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

/// Retire an exact leg when the SFU has deliberately not allocated an RTP
/// index (revoked/stale route or unavailable transport). Keep the last
/// allocated numbering and media clock; never convert quota or real network
/// loss into a clean interval. Previously held subscriber loss from this
/// retired leg must not be reissued after a short re-admission.
fn retire_unwritten_leg(
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
) {
    let retired = recipient
        .1
        .outbound(kind)
        .0
        .lock()
        .ok()
        .and_then(|mut history| {
            let stamp = history.stamp(source.1, recipient.1);
            history
                .suspend_before_write(source.0, source.1, recipient.1)
                .then_some(stamp)
        });
    if let Some(stamp) = retired
        && let Ok(mut loss) = source.1.feedback(kind).loss.lock()
    {
        loss.retire_leg(recipient.0, recipient.1, stamp);
    }
}

/// A negotiated route can exist before DTLS/SRTP or before a transceiver
/// may send. Do not allocate a subscriber sequence in a known no-write
/// interval; every uncertain actual write still consumes its sequence.
fn admit_before_numbering(
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    flow: &StreamFlow,
) -> bool {
    let count = match recipient.1.egress_admission(kind) {
        EgressAdmission::Ready => return true,
        EgressAdmission::TransportNotReady => &flow.transport_not_ready,
        EgressAdmission::DirectionNotReady => &flow.direction_not_ready,
    };
    count.fetch_add(1, Ordering::Relaxed);
    if route_allowed(source.0, source.1, recipient.0, recipient.1, kind) {
        retire_unwritten_leg(source, recipient, kind);
    }
    false
}

fn authorize_packet_egress(
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    bytes: usize,
    flow: &StreamFlow,
) -> bool {
    if let Err(reason) = charge_route(source.0, source.1, recipient.0, recipient.1, kind, bytes) {
        flow.record_drop(reason);
        if reason != RouteDrop::Quota {
            retire_unwritten_leg(source, recipient, kind);
        }
        return false;
    }
    flow.authorized.fetch_add(1, Ordering::Relaxed);
    admit_before_numbering(source, recipient, kind, flow)
}

/// Compare the exact route membership before the next packet is numbered.
fn refresh_track_routes(
    source: &SessionId,
    source_id: &str,
    own: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
    prior: &[(String, Arc<RtpEndpoint>)],
) -> Vec<(String, Arc<RtpEndpoint>)> {
    let next = resolve_routes(source, kind);
    for (id, endpoint) in prior {
        if !next
            .iter()
            .any(|(new, current)| new == id && Arc::ptr_eq(current, endpoint))
        {
            retire_unwritten_leg((source_id, own), (id, endpoint), kind);
        }
    }
    if kind.is_video() {
        for (id, endpoint) in &next {
            if !prior
                .iter()
                .any(|(old, prior)| old == id && Arc::ptr_eq(prior, endpoint))
                && let Ok(mut history) = endpoint.outbound(kind).0.lock()
            {
                // A revoked and re-admitted route can reuse the same
                // owner and numbering. The newly admitted viewer still
                // needs a reference frame at its first genuine egress.
                history.reference_pending = true;
            }
        }
    }
    next
}

fn negotiated_temporal_extension(track: &TrackRemote) -> Option<u8> {
    track
        .params()
        .header_extensions
        .iter()
        .find(|ext| ext.uri == TEMPORAL_LAYER_URI)
        .and_then(|ext| u8::try_from(ext.id).ok())
        .filter(|id| *id != 0)
}

fn prepare_subscriber_packet(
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

async fn forward_track(
    track: Arc<TrackRemote>,
    kind: RtpRouteKind,
    source: SessionId,
    own: Arc<RtpEndpoint>,
) {
    let feedback = own.feedback(kind);
    let source_id = key(&source);
    let flow = &own.flow[kind.index()];
    let stream_revision = feedback.bind(track.ssrc());
    let mut routes: Vec<(String, Arc<RtpEndpoint>)> = Vec::new();
    let mut refreshed: Option<Instant> = None;
    let mut sequence = PublisherSequence::default();
    let mut pacer = KeyframePacer::default();
    let layer_id = negotiated_temporal_extension(&track);
    let mut empty_reason = RouteDrop::NoRecipient;
    loop {
        let ingress_epoch = own.ingress_epoch();
        let Ok((mut packet, _)) = track.read_rtp().await else {
            break;
        };
        observe_sealed_payload(kind, &packet.payload);
        if feedback.ssrc.load(Ordering::Relaxed) != track.ssrc()
            || feedback.binding_revision.load(Ordering::Acquire) != stream_revision
        {
            break;
        }
        // A replaced peer must never inherit the replacement session routes.
        if !endpoint_is_current(&source_id, &own) {
            break;
        }
        let current_ingress = (ingress_epoch == own.ingress_epoch()
            && sequence.advances(packet.header.sequence_number))
        .then_some(ingress_epoch);
        if !feedback.observe_bound_sequence_with_payload(
            stream_revision,
            packet.header.sequence_number,
            current_ingress,
            !packet.payload.is_empty(),
        ) {
            break;
        }
        let padding_gap = sequence.observe_forwarded_packet(&own, kind, &packet);
        if kind == RtpRouteKind::Video {
            own.attach_publisher_video_nack(track.ssrc());
        }
        if refreshed.is_none_or(|at| at.elapsed() >= RTP_ROUTE_REFRESH) {
            let next = refresh_track_routes(&source, &source_id, &own, kind, &routes);
            routes = next;
            if routes.is_empty() {
                empty_reason = empty_route_reason(&source_id, &own, kind);
            }
            refreshed = Some(Instant::now());
        }
        if routes.is_empty() {
            flow.record_drop(empty_reason);
            RTP_UNROUTED_PACKETS.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // Publisher-leg header extensions (transport-cc sequence, mid) are
        // hop-local; never replay them on another leg.
        let tid = (kind == RtpRouteKind::Video)
            .then(|| temporal_layer(&packet, layer_id))
            .flatten();
        if let Some(deadline) = pacer.deadline(kind, &packet, Instant::now()) {
            tokio::time::sleep_until(deadline.into()).await;
            if feedback.binding_revision.load(Ordering::Acquire) != stream_revision
                || !endpoint_is_current(&source_id, &own)
            {
                break;
            }
            if ingress_epoch != own.ingress_epoch() {
                continue;
            }
        }
        let ingress_bytes = packet.marshal_size();
        clear_hop_extensions(&mut packet.header);
        for (target_id, target) in &routes {
            let Some((out, stamp)) = prepare_subscriber_packet(
                (&source_id, &own),
                (target_id, target),
                kind,
                &packet,
                tid,
                padding_gap,
                ingress_bytes,
            ) else {
                continue;
            };
            let (_, local) = target.outbound(kind);
            forward_subscriber_write(
                (&source_id, &own, current_ingress, stream_revision),
                (target_id, target),
                kind,
                stamp,
                &out,
                local,
                flow,
            )
            .await;
        }
    }
}

/// Publisher extension padding belongs to the publisher's serialized header.
/// Keeping it after stripping the extension makes a newly attached subscriber
/// extension disagree with the RTP marshalled length and can reject all media.
fn clear_hop_extensions(header: &mut webrtc::rtp::header::Header) {
    header.extension = false;
    header.extensions.clear();
    header.extension_profile = 0;
    header.extensions_padding = 0;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LegStamp {
    generations: (u64, u64),
    epoch: (u64, u64),
    revision: u64,
}

// Trial-only diagnostics: no new receiver-loss authority. Transport-wide
// sequence IDs belong to one subscriber DTLS association, never the source.
const TWCC_URI: &str = "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";
const TWCC_TICKET: usize = usize::MAX - 73;
const TWCC_SLOTS: usize = 1024;
const TWCC_TTL_MS: u64 = 1500;
fn twcc_enabled() -> bool {
    std::env::var("UCR_NATIVE_TWCC_DIAGNOSTICS").as_deref() == Ok("1")
}
fn twcc_audio_repair_enabled() -> bool {
    twcc_enabled() && std::env::var("UCR_NATIVE_TWCC_AUDIO_REPAIR").as_deref() == Ok("1")
}

#[derive(Default)]
struct TwccLedger {
    next: usize,
    entries: HashMap<u16, TwccEntry>,
    feedback_watermark: Option<(u8, u32)>,
    clean_audio: Option<TwccCleanRun>,
}

struct TwccEntry {
    ticket: usize,
    at: u64,
    kind: RtpRouteKind,
    source: Weak<RtpEndpoint>,
    stamp: LegStamp,
    rtp_seq: u16,
    nonempty: bool,
    wire: bool,
    accepted: bool,
    // Only the original advancing forward-track path can prove current
    // speech; retransmissions remain transport diagnostics, never new speech.
    primary_revision: Option<u64>,
}

#[derive(Clone)]
struct TwccCleanPacket {
    ticket: usize,
    seq: u16,
    at: u64,
    nonempty: bool,
}

struct TwccCleanRun {
    source: Weak<RtpEndpoint>,
    stamp: LegStamp,
    revision: u64,
    samples: VecDeque<TwccCleanPacket>,
}

#[derive(Clone)]
struct TwccCleanProof {
    source: Weak<RtpEndpoint>,
    stamp: LegStamp,
    revision: u64,
    last: TwccCleanPacket,
    expected: u16,
}

impl TwccCleanRun {
    fn proof(&self, now: u64) -> Option<TwccCleanProof> {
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
    fn recovery_after(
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
    fn reserve(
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

    fn mark_primary(&mut self, ticket: usize, revision: Option<u64>) {
        if let Some(row) = self.entries.get_mut(&twcc_seq(ticket))
            && row.ticket == ticket
        {
            row.primary_revision = revision;
        }
    }

    fn observe_clean_audio(&mut self, row: &TwccEntry, received: bool) {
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

    fn mark_wire(&mut self, ticket: usize, seq: u16) {
        if let Some(row) = self.entries.get_mut(&twcc_seq(ticket))
            && row.ticket == ticket
            && row.rtp_seq == seq
        {
            row.wire = true;
        }
    }

    fn complete(&mut self, ticket: usize, accepted: bool) {
        if let Some(row) = self.entries.get_mut(&twcc_seq(ticket))
            && row.ticket == ticket
        {
            row.accepted = accepted;
        }
    }

    fn accept_report(&mut self, report: &TransportLayerCc, at: u64) -> bool {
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

    fn take(&mut self, seq: u16, at: u64) -> Option<TwccEntry> {
        let row = self.entries.remove(&seq)?;
        (row.wire && row.accepted && at.checked_sub(row.at).is_some_and(|age| age <= TWCC_TTL_MS))
            .then_some(row)
    }
}

fn twcc_seq(ticket: usize) -> u16 {
    u16::try_from(ticket & usize::from(u16::MAX)).unwrap_or_default()
}

fn twcc_statuses(report: &TransportLayerCc) -> Option<Vec<bool>> {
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
struct CompoundNackEvidence {
    sequences: HashSet<u16>,
    truncated: bool,
}

impl CompoundNackEvidence {
    fn from_packets(packets: &[Box<dyn rtcp::packet::Packet + Send + Sync>]) -> Self {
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
    fn overlaps(&self, seq: u16) -> bool {
        self.truncated || self.sequences.contains(&seq)
    }
}

#[derive(Default)]
struct TwccObservation {
    audio_repair: Option<TwccEntry>,
    video_repairs: Vec<TwccEntry>,
}

fn observe_subscriber_twcc(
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
fn observe_subscriber_twcc_at(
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

fn observe_subscriber_twcc_with_context(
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

#[derive(Clone, Copy)]
enum SubscriberWritePolicy {
    Ordinary(Option<tokio::time::Instant>),
    OptionalSpeechRepair(tokio::time::Instant),
}

impl SubscriberWritePolicy {
    fn deadline(self, kind: RtpRouteKind) -> Option<tokio::time::Instant> {
        match self {
            Self::Ordinary(deadline) if kind.is_video() => deadline,
            Self::Ordinary(_) => None,
            Self::OptionalSpeechRepair(deadline) => Some(deadline),
        }
    }
}

async fn write_subscriber_rtp(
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

impl PacketHistory {
    fn stamp(&self, owner: &RtpEndpoint, recipient: &RtpEndpoint) -> LegStamp {
        LegStamp {
            generations: self.generations,
            epoch: owner.feedback_epochs(recipient),
            revision: self.binding_revision,
        }
    }
}

/// In-place ICE restart preserves route generations but invalidates selected
/// asynchronous feedback. Recheck before each charged repair and after writes.
fn repair_epoch_current(
    owner: &Arc<RtpEndpoint>,
    recipient: &Arc<RtpEndpoint>,
    generations: (u64, u64),
    epoch: (u64, u64),
) -> bool {
    generations == owner.leg_generations(recipient) && epoch == owner.feedback_epochs(recipient)
}

fn valid_history_leg(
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
fn video_repair_deadline(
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

struct DueVideoRepair {
    source: String,
    owner: Arc<RtpEndpoint>,
    stamp: LegStamp,
}

/// Recheck at the deadline, since egress can cancel the gap or either peer
/// can restart or leave while the original RTCP receive remains pending.
fn take_due_video_repair(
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
async fn record_subscriber_egress(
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

/// Receiver reports live on the publisher, keyed by subscriber. Reading an
/// observation here must not consume the regular RTCP relay's one-shot report.
fn subscriber_loss_at_least(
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

/// Protect compact VP8 packets and larger keyframe starts before NACK.
fn should_proactively_protect_video(
    kind: RtpRouteKind,
    source: (&str, &Arc<RtpEndpoint>),
    recipient: (&str, &Arc<RtpEndpoint>),
    payload: &[u8],
    now: u64,
) -> bool {
    if kind != RtpRouteKind::Video || payload.is_empty() || payload.len() > 950 {
        return false;
    }
    if payload.len() > 750
        && vp8_frame_start_payload_offset(payload).is_none_or(|offset| payload[offset] & 1 != 0)
    {
        return false;
    }
    let last = recipient.1.last_ice_restart_ms.load(Ordering::Relaxed);
    (last > 0 && now.checked_sub(last).is_some_and(|age| age <= 6_000))
        || subscriber_loss_at_least(source, recipient, RtpRouteKind::Video, 5, now)
        || subscriber_loss_at_least(source, recipient, RtpRouteKind::Audio, 8, now)
}

async fn forward_subscriber_write(
    source: (&str, &Arc<RtpEndpoint>, Option<(u64, u64)>, u64),
    recipient: (&str, &Arc<RtpEndpoint>),
    kind: RtpRouteKind,
    stamp: LegStamp,
    packet: &webrtc::rtp::packet::Packet,
    local: &TrackLocalStaticRTP,
    flow: &StreamFlow,
) {
    let write = write_subscriber_rtp(
        kind,
        SubscriberWritePolicy::Ordinary(None),
        local,
        packet,
        Some((
            source.1,
            (source.2 == Some((stamp.generations.0, stamp.epoch.0))).then_some(source.3),
        )),
        recipient.1,
        stamp,
    )
    .await;
    count_rtp_write(&write, flow);
    record_subscriber_egress((source.0, source.1), recipient, kind, stamp, packet, &write).await;
    let publisher = (source.0, source.1);
    if write.transmitted
        && !write.timed_out
        && should_proactively_protect_video(kind, publisher, recipient, &packet.payload, now_ms())
    {
        let reserved = recipient.1.video_history.lock().is_ok_and(|mut history| {
            valid_history_leg(&history, publisher, recipient, kind, stamp)
                && history.reserve_proactive_copy(packet, stamp, now_ms())
        });
        if !reserved {
            return;
        }
        // Use the charged repair path so a revoked or rebound leg cannot
        // receive a copy after the original write yielded.
        recipient.1.flow[kind.index()]
            .repair
            .selected
            .fetch_add(1, Ordering::Relaxed);
        let deadline = tokio::time::Instant::now() + RTP_VISUAL_REPAIR_BATCH_TIMEOUT;
        let result = write_subscriber_repair(
            publisher,
            recipient,
            kind,
            stamp,
            packet,
            Some(deadline),
            None,
        )
        .await;
        if result == Some(true)
            && let Ok(mut history) = recipient.1.video_history.lock()
            && valid_history_leg(&history, publisher, recipient, kind, stamp)
        {
            history.note_proactive_repair_transmitted(packet, now_ms(), stamp.epoch);
        }
    }
}

/// SFU transmission is distinct from valid ingress and from receiver playout.
struct RtpWriteOutcome {
    accepted: bool,
    transmitted: bool,
    timed_out: bool,
    twcc_ticket: Option<usize>,
}

impl RtpWriteOutcome {
    fn from_write(write: Result<usize, webrtc::Error>) -> Self {
        Self {
            accepted: write.is_ok(),
            transmitted: write.is_ok_and(|bytes| bytes > 0),
            timed_out: false,
            twcc_ticket: None,
        }
    }
}

/// A visual writer that has not completed cannot establish egress or an
/// epoch. Drop its uncertain result (never reuse the SRTP index for
/// different bytes); the canonical loss/NACK/PLI owners recover the frame.
/// One congested visual leg cannot retain media or feedback indefinitely.
async fn media_write(
    kind: RtpRouteKind,
    batch_deadline: Option<tokio::time::Instant>,
    write: impl std::future::Future<Output = Result<usize, webrtc::Error>>,
) -> RtpWriteOutcome {
    if !kind.is_video() {
        return bounded_media_write(RTP_SPEECH_WRITE_TIMEOUT, None, write).await;
    }
    bounded_media_write(RTP_VISUAL_WRITE_TIMEOUT, batch_deadline, write).await
}

async fn subscriber_media_write(
    kind: RtpRouteKind,
    policy: SubscriberWritePolicy,
    write: impl std::future::Future<Output = Result<usize, webrtc::Error>>,
) -> RtpWriteOutcome {
    match policy {
        SubscriberWritePolicy::Ordinary(visual_deadline) => {
            media_write(kind, visual_deadline, write).await
        }
        SubscriberWritePolicy::OptionalSpeechRepair(deadline) => {
            debug_assert_eq!(kind, RtpRouteKind::Audio);
            bounded_media_write(RTP_SPEECH_REPAIR_BATCH_TIMEOUT, Some(deadline), write).await
        }
    }
}

async fn bounded_media_write(
    timeout: Duration,
    batch_deadline: Option<tokio::time::Instant>,
    write: impl std::future::Future<Output = Result<usize, webrtc::Error>>,
) -> RtpWriteOutcome {
    let per_write = tokio::time::Instant::now() + timeout;
    let deadline = batch_deadline.map_or(per_write, |at| at.min(per_write));
    if deadline <= tokio::time::Instant::now() {
        return RtpWriteOutcome {
            accepted: false,
            transmitted: false,
            timed_out: true,
            twcc_ticket: None,
        };
    }
    match tokio::time::timeout_at(deadline, write).await {
        Ok(result) => RtpWriteOutcome::from_write(result),
        Err(_) => RtpWriteOutcome {
            accepted: false,
            transmitted: false,
            timed_out: true,
            twcc_ticket: None,
        },
    }
}

#[cfg(test)]
async fn write_counted_rtp(
    kind: RtpRouteKind,
    local: &TrackLocalStaticRTP,
    packet: &webrtc::rtp::packet::Packet,
    flow: &StreamFlow,
) -> RtpWriteOutcome {
    let outcome = media_write(kind, None, local.write_rtp(packet)).await;
    count_rtp_write(&outcome, flow);
    outcome
}

fn count_rtp_write(outcome: &RtpWriteOutcome, flow: &StreamFlow) {
    if outcome.timed_out {
        flow.write_timeouts.fetch_add(1, Ordering::Relaxed);
    }
    if outcome.transmitted {
        flow.egress.fetch_add(1, Ordering::Relaxed);
        RTP_FORWARDED_PACKETS.fetch_add(1, Ordering::Relaxed);
    } else {
        flow.write_failures.fetch_add(1, Ordering::Relaxed);
    }
}

/// The publisher has separate RTP sequence spaces and downstream loss
/// samples for Opus and VP8. A new track cannot inherit queued feedback.
#[derive(Default)]
struct StreamFeedback {
    ssrc: AtomicU32,
    ext_seq: AtomicU32,
    binding_revision: AtomicU64,
    loss: Mutex<SubscriberLoss>,
    audio_ingress: Mutex<PublisherIngressInterval>,
}

/// The SFU-generated RR reports a publisher sequence *interval*, not the
/// route that happens to be active when its asynchronous writer completes.
/// Preserve its real fraction in the legacy RTCP path. Directional proof is
/// available only when both ends of the reported interval belong to the
/// current publisher feedback epoch, with actual advancing RTP ingress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PublisherReportInterval {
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
struct PublisherIngressInterval {
    ingress: Option<((u64, u64), u32, u32)>,
    prior_ingress: Option<((u64, u64), u32, u32)>,
    // The existing advancing ingress owner records exact unique positions.
    // Reordered/duplicate or uncertain reads are not added; the resulting
    // suffix count is conservative, not an extrapolation from endpoints.
    observed: std::collections::VecDeque<(u32, bool, u64)>,
    prior_observed: std::collections::VecDeque<(u32, bool, u64)>,
    report_highest: Option<u32>,
    report_epoch: Option<(u64, u64)>,
    sequence_highest: Option<u32>,
    initial_binding: bool,
}

impl PublisherIngressInterval {
    #[cfg(test)]
    fn observe(&mut self, epoch: (u64, u64), sequence: u32) {
        self.observe_packet(epoch, sequence, true, now_ms());
    }

    // RTCP highest sequence acknowledges RTP transport packets, including
    // empty padding. Retain the transport watermark as in V1-V5, but count
    // only non-empty media for the mixed current speech suffix. Otherwise
    // an RR ending on padding is rejected even on a wholly current route.
    fn observe_packet(&mut self, epoch: (u64, u64), sequence: u32, media: bool, at: u64) {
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
    fn motion_window(
        &self,
        epoch: (u64, u64),
        now: u64,
    ) -> Option<crate::e2ee_bridge::PublisherMotionInterval> {
        if self.ingress?.0 != epoch {
            return None;
        }
        let (_, _, last) = *self.observed.iter().rev().find(|row| row.1)?;
        let age = now.checked_sub(last)?;
        if age > 120 {
            return None;
        }
        let from = last.saturating_sub(750);
        let mut rows = self.observed.iter().filter(|row| row.2 >= from);
        let &(first_seq, _, first_at) = rows.by_ref().find(|row| row.1)?;
        let mut previous_at = first_at;
        let mut last_seq = first_seq;
        let mut previous_seq = first_seq;
        let mut media = 1_u32;
        let mut padding = 0_u32;
        let mut between_padding = 0_u32;
        for &(seq, is_media, at) in rows {
            if at < previous_at || at > now || seq.wrapping_sub(previous_seq).cast_signed() <= 0 {
                return None;
            }
            previous_seq = seq;
            if !is_media {
                between_padding += 1;
                continue;
            }
            if at.checked_sub(previous_at)? > 120 {
                return None; // silence, backlog or an unmeasured burst
            }
            previous_at = at;
            last_seq = seq;
            media += 1;
            padding += between_padding;
            between_padding = 0;
        }
        let duration = last.checked_sub(first_at)?;
        let expected = last_seq
            .wrapping_sub(first_seq)
            .checked_add(1)?
            .checked_sub(padding)?;
        if !(400..=750).contains(&duration)
            || !(12..=512).contains(&expected)
            || media < 12
            || media > expected
        {
            return None;
        }
        Some(crate::e2ee_bridge::PublisherMotionInterval {
            expected: u16::try_from(expected).ok()?,
            received: u16::try_from(media).ok()?,
            duration_ms: u16::try_from(duration).ok()?,
            age_ms: u16::try_from(age).ok()?,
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

    fn classify_written_report(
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
    fn accepts_written_report(&mut self, epoch: (u64, u64), highest: u32) -> bool {
        self.classify_written_report(epoch, highest) == PublisherReportInterval::Current
    }
}

impl StreamFeedback {
    fn bind(&self, ssrc: u32) -> u64 {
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
    fn observe_sequence(&self, seq: u16) {
        self.observe_bound_sequence(self.binding_revision.load(Ordering::Acquire), seq, None);
    }

    #[cfg(test)]
    fn observe_bound_sequence(
        &self,
        revision: u64,
        seq: u16,
        audio_epoch: Option<(u64, u64)>,
    ) -> bool {
        self.observe_bound_sequence_with_payload(revision, seq, audio_epoch, true)
    }

    fn observe_bound_sequence_with_payload(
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

/// Media stream id of the forwarded E2EE video and screen tracks. Browsers
/// detect native E2EE RTP by the "a=msid:ucr-e2ee " prefix (unchanged).
pub(crate) const RTP_VIDEO_STREAM_ID: &str = "ucr-e2ee";
/// r12: separate stream id for audio, so speech is not lip-synced to video.
pub(crate) const RTP_AUDIO_STREAM_ID: &str = "ucr-e2ee-audio";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EgressAdmission {
    Ready,
    TransportNotReady,
    DirectionNotReady,
}

impl RtpEndpoint {
    fn egress_admission(&self, kind: RtpRouteKind) -> EgressAdmission {
        let dtls_ready = self
            .peer
            .upgrade()
            .is_some_and(|peer| peer.dtls_transport().state() == RTCDtlsTransportState::Connected);
        let direction_ready = self
            .send_transceivers
            .get()
            .and_then(|tracks| tracks[kind.index()].upgrade())
            .is_some_and(|transceiver| transceiver.current_direction().has_send());
        self.observe_egress_admission(kind, dtls_ready, direction_ready)
    }

    fn observe_egress_admission(
        &self,
        kind: RtpRouteKind,
        dtls_ready: bool,
        direction_ready: bool,
    ) -> EgressAdmission {
        // Only a positively observed transition invalidates receipt evidence.
        // Pausing video/screen alone must not tear down the speech proof.
        if self.dtls_ready.swap(dtls_ready, Ordering::AcqRel) && !dtls_ready {
            self.feedback_epoch.fetch_add(1, Ordering::Release);
        }
        if kind == RtpRouteKind::Audio
            && self
                .audio_direction_ready
                .swap(dtls_ready && direction_ready, Ordering::AcqRel)
            && dtls_ready
            && !direction_ready
        {
            self.feedback_epoch.fetch_add(1, Ordering::Release);
        }
        if !dtls_ready {
            EgressAdmission::TransportNotReady
        } else if !direction_ready {
            EgressAdmission::DirectionNotReady
        } else {
            EgressAdmission::Ready
        }
    }

    fn new(peer: Weak<RTCPeerConnection>) -> Self {
        // r12: audio is its own media stream (msid "ucr-e2ee-audio audio").
        // A shared stream id puts Opus into the browser's lip-sync group with
        // the E2EE video (and screen): every change of the video delay (decode,
        // WASM open, jitter after a route change) then moves the audio playout
        // delay, and NetEq time-stretches speech to follow it (field dumps
        // 2026-12-17: jitter buffer target 600-880 ms, 5-10 % accelerate,
        // "quacking" voice). Conversational audio plays at its own minimum
        // delay; video/screen keep "ucr-e2ee" (native-RTP detection, screen mid).
        let track = |codec, name: &str, stream: &str| {
            Arc::new(TrackLocalStaticRTP::new(
                codec,
                name.to_owned(),
                stream.to_owned(),
            ))
        };
        Self {
            peer,
            send_transceivers: OnceLock::new(),
            dtls_ready: AtomicBool::new(false),
            audio_direction_ready: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            transport_generation: AtomicU64::new(0),
            last_ice_restart_ms: AtomicU64::new(0),
            feedback_epoch: AtomicU64::new(0),
            audio_received: AtomicU32::new(0),
            audio_unique_received: AtomicU32::new(0),
            last_unique_audio_ms: AtomicU64::new(0),
            flow: std::array::from_fn(|_| StreamFlow::default()),
            last_audio_ms: AtomicU64::new(0),
            audio: track(opus_capability(), "audio", RTP_AUDIO_STREAM_ID),
            video: track(vp8_capability(), "video", RTP_VIDEO_STREAM_ID),
            screen: track(vp8_capability(), "screen", RTP_VIDEO_STREAM_ID),
            audio_feedback: StreamFeedback::default(),
            audio_report_ready: Arc::new(tokio::sync::Notify::new()),
            video_feedback: StreamFeedback::default(),
            screen_feedback: StreamFeedback::default(),
            next_pli_ms: AtomicU64::new(0),
            next_screen_pli_ms: AtomicU64::new(0),
            twcc: twcc_enabled().then(|| Mutex::new(TwccLedger::default())),
            audio_history: Mutex::new(PacketHistory::new()),
            video_history: Mutex::new(PacketHistory::new()),
            screen_history: Mutex::new(PacketHistory::new()),
            publisher_video_nack: Mutex::new(None),
        }
    }

    /// Binds this publisher endpoint to the NACK generator of its current
    /// uplink video SSRC when exactly one live stream owns that SSRC.
    fn attach_publisher_video_nack(&self, uplink_ssrc: u32) {
        let Ok(mut slot) = self.publisher_video_nack.lock() else {
            return;
        };
        if slot
            .as_ref()
            .is_some_and(|handle| handle.ssrc == uplink_ssrc)
        {
            return;
        }
        *slot = unique_publisher_video_nack(uplink_ssrc);
    }

    /// Immediately repeats the uplink NACK for subscriber-requested video
    /// sequences that are genuine tracked gaps of this publisher's current
    /// uplink stream, within the existing budget, TTL and cooldown.
    fn retry_uplink_video_nack(&self, uplink_seqs: &[u16]) {
        let handle = {
            let Ok(slot) = self.publisher_video_nack.lock() else {
                return;
            };
            let Some(handle) = slot.as_ref() else {
                return;
            };
            handle.clone()
        };
        // The attached generator must still be the unique live stream for
        // this SSRC; a replaced or ambiguous stream is not woken.
        let Some(live) = unique_publisher_video_nack(handle.ssrc) else {
            return;
        };
        if !Arc::ptr_eq(&live.stream, &handle.stream) {
            return;
        }
        let now = now_ms();
        let retry: Vec<u16> = {
            let Ok(mut stream) = handle.stream.lock() else {
                return;
            };
            if stream.highest_seq.is_none() {
                return;
            }
            uplink_seqs
                .iter()
                .copied()
                .filter(|&seq| stream.retry_tracked_now(seq, now))
                .collect()
        };
        if !retry.is_empty() {
            let _ = handle.immediate_tx.try_send((handle.ssrc, retry));
        }
    }

    fn ingress_epoch(&self) -> (u64, u64) {
        (
            self.transport_generation.load(Ordering::Acquire),
            self.feedback_epoch.load(Ordering::Acquire),
        )
    }

    fn leg_generations(&self, subscriber: &Self) -> (u64, u64) {
        (
            self.transport_generation.load(Ordering::Relaxed),
            subscriber.transport_generation.load(Ordering::Relaxed),
        )
    }

    fn feedback_epochs(&self, subscriber: &Self) -> (u64, u64) {
        (
            self.feedback_epoch.load(Ordering::Acquire),
            subscriber.feedback_epoch.load(Ordering::Acquire),
        )
    }

    fn observe_ingress(
        &self,
        kind: RtpRouteKind,
        packet: &webrtc::rtp::packet::Packet,
        advances: bool,
    ) {
        if kind == RtpRouteKind::Audio && !packet.payload.is_empty() {
            let at = now_ms();
            self.last_audio_ms.store(at, Ordering::Relaxed);
            self.audio_received.fetch_add(1, Ordering::Release);
            if advances {
                self.last_unique_audio_ms.store(at, Ordering::Relaxed);
                self.audio_unique_received.fetch_add(1, Ordering::Release);
            }
        }
    }

    fn outbound(&self, kind: RtpRouteKind) -> (&Mutex<PacketHistory>, &Arc<TrackLocalStaticRTP>) {
        match kind {
            RtpRouteKind::Audio => (&self.audio_history, &self.audio),
            RtpRouteKind::Video => (&self.video_history, &self.video),
            RtpRouteKind::Screen => (&self.screen_history, &self.screen),
        }
    }

    fn feedback(&self, kind: RtpRouteKind) -> &StreamFeedback {
        match kind {
            RtpRouteKind::Audio => &self.audio_feedback,
            RtpRouteKind::Video => &self.video_feedback,
            RtpRouteKind::Screen => &self.screen_feedback,
        }
    }
}

/// The SFU terminates RTCP per leg. Relay only loss fractions, never
/// subscriber identifiers, media, keys or the subscriber's sequence space.
struct LossObservation {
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
struct SubscriberLoss {
    reports: HashMap<String, LossObservation>,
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
    fn record(
        &mut self,
        id: &str,
        observation: (u8, bool),
        now: u64,
        owner: Weak<RtpEndpoint>,
        stamp: LegStamp,
    ) {
        self.record_interval(id, observation, now, owner, stamp, None);
    }

    fn record_interval(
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
    fn retire_leg(&mut self, subscriber: &str, target: &Arc<RtpEndpoint>, stamp: LegStamp) {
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
    fn worst_held(&mut self, now: u64, hold_ms: u64) -> Option<u8> {
        self.held_observation(now, hold_ms)
            .map(|report| report.fraction)
    }

    /// Coalesce one batch per tick. Replaying a single lossy RR at 4 Hz
    /// makes the publisher count it as a series of independent observations.
    fn take_worst(&mut self, now: u64) -> Option<u8> {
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
fn stream_loss_report(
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
fn extend_sequence(previous: u32, seq: u16) -> u32 {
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
fn record_subscriber_loss(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
    fraction_lost: u8,
    highest: u32,
) {
    record_subscriber_loss_with_total(subscriber, endpoint, kind, fraction_lost, highest, None);
}

fn record_subscriber_loss_with_total(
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
fn loss_feedback_report(media_ssrc: u32, ext_seq: u32, fraction_lost: u8) -> ReceiverReport {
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

fn take_feedback(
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
pub(crate) struct AudioDownlinkFeedback(Arc<OnceLock<(String, Weak<RtpEndpoint>)>>);

struct AudioLossSnapshot {
    id: String,
    publisher: Arc<RtpEndpoint>,
    ssrc: u32,
    stream_revision: u64,
    held: Option<(u8, u32)>,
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
    fn record_confirmed_write(&self, raw: u8, merged: u8, highest: u32, now: u64) {
        self.record_report(raw, merged, highest, now, true);
    }

    #[cfg(test)]
    fn record_write(&self, raw: u8, merged: u8, highest: u32, now: u64) {
        self.record_report(raw, merged, highest, now, false);
    }

    fn record_report(&self, raw: u8, merged: u8, highest: u32, now: u64, check_ingress: bool) {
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

    fn bind(&self, id: String, endpoint: &Arc<RtpEndpoint>) -> Result<(), webrtc::Error> {
        self.0
            .set((id, Arc::downgrade(endpoint)))
            .map_err(|_| webrtc::Error::ErrConnectionClosed)
    }

    fn snapshot(&self, now: u64) -> Option<AudioLossSnapshot> {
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
    fn held(&self, now: u64) -> Option<(u32, u8)> {
        let snapshot = self.snapshot(now)?;
        Some((snapshot.ssrc, snapshot.held?.0))
    }
}

type RtcpBatch = [Box<dyn rtcp::packet::Packet + Send + Sync>];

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
fn merge_downlink_loss(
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

type BoxedFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
type InterceptorResult<T> = Result<T, webrtc::interceptor::Error>;
type RtcpWriterArc = Arc<dyn webrtc::interceptor::RTCPWriter + Send + Sync>;
type RtcpReaderArc = Arc<dyn webrtc::interceptor::RTCPReader + Send + Sync>;
type RtpWriterArc = Arc<dyn webrtc::interceptor::RTPWriter + Send + Sync>;
type RtpReaderArc = Arc<dyn webrtc::interceptor::RTPReader + Send + Sync>;
type StreamInfo = webrtc::interceptor::stream_info::StreamInfo;

/// Publisher-leg NACK retry cooldown: fast enough to recover a lost NACK on
/// 40 ms paths while cutting 180 ms RTT duplicate NACKs from 9 down to 2-3.
const PUBLISHER_NACK_RETRY_MS: u64 = 60;
/// Periodic check interval for paced retries and bounded expiry.
const PUBLISHER_NACK_TICK_MS: u64 = 20;
/// Maximum lifetime of an unrecovered publisher-leg gap before expiring so
/// unrecoverable or padding-only gaps never cause an infinite NACK storm.
const PUBLISHER_NACK_MAX_AGE_MS: u64 = 450;
const PUBLISHER_NACK_MAX_ATTEMPTS: u8 = 6;
const PUBLISHER_NACK_MAX_GAP: u16 = 64;
const PUBLISHER_NACK_MAX_TRACKED: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingPublisherNack {
    first_seen: u64,
    last_nacked: u64,
    attempts: u8,
}

/// Canonical per-SSRC state for publisher-leg NACK generation: immediate
/// first NACK on gap detection, paced retries, late-packet cancellation, and
/// bounded expiry.
#[derive(Default)]
struct PublisherNackStream {
    highest_seq: Option<u16>,
    missing: HashMap<u16, PendingPublisherNack>,
}

impl PublisherNackStream {
    /// Observes an incoming publisher RTP sequence number. Returns newly
    /// detected missing sequences that should be requested via NACK immediately (0 ms).
    fn observe_rtp(&mut self, seq: u16, now: u64) -> Vec<u16> {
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
                    self.missing.insert(
                        cur,
                        PendingPublisherNack {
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
    fn retry_tracked_now(&mut self, seq: u16, now: u64) -> bool {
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
    fn poll_retries(&mut self, now: u64) -> Vec<u16> {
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

type ImmediateNackBatch = (u32, Vec<u16>);
type ImmediateNackRx = tokio::sync::mpsc::Receiver<ImmediateNackBatch>;
type PublisherNackStreams = Arc<Mutex<HashMap<u32, Arc<Mutex<PublisherNackStream>>>>>;

struct PublisherNackBuilder;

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
        media_ssrc: u32,
        seqs: &[u16],
    ) {
        if seqs.is_empty() {
            return;
        }
        let nack = TransportLayerNack {
            sender_ssrc,
            media_ssrc,
            nacks: webrtc::rtcp::transport_feedbacks::transport_layer_nack::nack_pairs_from_sequence_numbers(seqs),
        };
        let attrs = webrtc::interceptor::Attributes::new();
        let _ = rtcp_writer.write(&[Box::new(nack)], &attrs).await;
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
                    let Some((media_ssrc, seqs)) = maybe else {
                        return;
                    };
                    Self::write_nack(&rtcp_writer, sender_ssrc, media_ssrc, &seqs).await;
                }
                _ = ticker.tick() => {
                    let now = now_ms();
                    let due: Vec<(u32, Vec<u16>)> = streams
                        .lock()
                        .ok()
                        .map(|guard| {
                            guard
                                .iter()
                                .filter_map(|(&ssrc, stream)| {
                                    let seqs = stream.lock().ok()?.poll_retries(now);
                                    (!seqs.is_empty()).then_some((ssrc, seqs))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    for (media_ssrc, seqs) in due {
                        Self::write_nack(&rtcp_writer, sender_ssrc, media_ssrc, &seqs).await;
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
            let immediate = self
                .stream
                .lock()
                .ok()
                .map(|mut s| s.observe_rtp(pkt.header.sequence_number, now_ms()))
                .unwrap_or_default();
            if !immediate.is_empty() {
                let _ = self.immediate_tx.try_send((self.ssrc, immediate));
            }
            Ok((pkt, attrs))
        })
    }
}

struct DownlinkLossMergeBuilder(AudioDownlinkFeedback);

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

struct TwccWireWriter {
    inner: RtpWriterArc,
    feedback: AudioDownlinkFeedback,
    ext: u8,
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

struct DownlinkLossWriter {
    inner: RtcpWriterArc,
    feedback: AudioDownlinkFeedback,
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
fn receipt_allowed(id: &str, publisher: &Arc<RtpEndpoint>) -> bool {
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
struct AudioReceiptScope {
    subscriber: String,
    receiver: Arc<RtpEndpoint>,
    stamp: LegStamp,
    stream_revision: u64,
}

impl AudioReceiptScope {
    fn capture(id: &str, publisher: &Arc<RtpEndpoint>) -> Option<Self> {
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

    fn current(&self, id: &str, publisher: &Arc<RtpEndpoint>) -> bool {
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
struct AudioDownlinkObservation {
    receiver: Arc<RtpEndpoint>,
    stamp: LegStamp,
    fraction: u8,
    age_ms: u16,
    serial: u32,
    interval: Option<(u16, u16)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AudioDownlinkUnavailable {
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

fn direct_audio_observation_checked(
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
fn direct_audio_twcc_observation(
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
fn direct_audio_observation(
    id: &str,
    publisher: &Arc<RtpEndpoint>,
    now: u64,
) -> Option<AudioDownlinkObservation> {
    direct_audio_observation_checked(id, publisher, now).ok()
}

/// A video interval belongs to the exact same authorized direct subscriber,
/// same receipt owner and current leg. It is not a relayed synthetic RR.
fn direct_video_observation(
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
fn direct_audio_downlink(id: &str, publisher: &Arc<RtpEndpoint>, now: u64) -> Option<(u8, u16)> {
    direct_audio_observation(id, publisher, now).map(|row| (row.fraction, row.age_ms))
}

struct AudioReportObservation {
    report: crate::e2ee_bridge::AudioMergeProvenance,
    interval: PublisherReportInterval,
    receiver: Arc<RtpEndpoint>,
    stamp: LegStamp,
}

impl AudioReportObservation {
    fn same_downlink(&self, downlink: &AudioDownlinkObservation) -> bool {
        Arc::ptr_eq(&self.receiver, &downlink.receiver) && self.stamp == downlink.stamp
    }
}

fn transmitted_audio_provenance(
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
fn transmitted_audio_report(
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
async fn bounded_loss_relay<E>(write: impl std::future::Future<Output = Result<usize, E>>) -> bool {
    if let Ok(result) = tokio::time::timeout(RTP_LOSS_RELAY_WRITE_TIMEOUT, write).await {
        result.is_ok_and(|bytes| bytes > 0)
    } else {
        RTP_LOSS_RELAY_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
        false
    }
}

fn record_receipt_dispatch(dispatch: crate::e2ee_bridge::ReceiptDispatch) {
    use crate::e2ee_bridge::ReceiptDispatch;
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

fn audio_receipt_provenance(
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

fn current_publisher_motion(
    publisher: &RtpEndpoint,
    revision: u64,
    epoch: (u64, u64),
    now: u64,
) -> Option<crate::e2ee_bridge::PublisherMotionInterval> {
    let stream = publisher.feedback(RtpRouteKind::Audio);
    let ingress = stream.audio_ingress.lock().ok()?;
    if stream.ssrc.load(Ordering::Acquire) == 0
        || stream.binding_revision.load(Ordering::Acquire) != revision
        || publisher.ingress_epoch() != epoch
    {
        return None;
    }
    ingress.motion_window(epoch, now)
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

fn audio_receipt_provenance_with_twcc(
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
    let mut downstream = direct_audio_observation_checked(id, publisher, now);
    if mode >= 6
        && allow_twcc
        && matches!(
            downstream,
            Err(AudioDownlinkUnavailable::NoReport | AudioDownlinkUnavailable::Binding)
        )
        && transmitted.as_ref().is_some_and(|row| {
            matches!(row.interval, PublisherReportInterval::Mixed { .. })
                && row.report.held_serial == 0
                && row.report.raw == row.report.merged
        })
        && let Some(proof) = direct_audio_twcc_observation(id, publisher, now)
    {
        RTP_TWCC_MIXED_PROOF.fetch_add(1, Ordering::Relaxed);
        downstream = Ok(proof);
    }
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
    let publisher_motion = (mode >= 7)
        .then(|| current_publisher_motion(publisher, motion_revision, (generation, epoch), now))
        .flatten();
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
    crate::e2ee_bridge::AudioReceiptProvenance {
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
    }
}

async fn relay_subscriber_loss(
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

// A route admission, subscriber PLI and application hint can arrive on
// different tasks at once. Reserve the interval before the async write.
fn reserve_keyframe(next: &AtomicU64, now: u64) -> bool {
    let due = next.load(Ordering::Relaxed);
    due <= now
        && next
            .compare_exchange(
                due,
                now.saturating_add(RTP_PLI_INTERVAL_MS),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok()
}

fn retry_empty_keyframe(next: &AtomicU64, reserved_at: u64) {
    // A delayed completion must never shorten a newer request's interval.
    let _ = next.compare_exchange(
        reserved_at.saturating_add(RTP_PLI_INTERVAL_MS),
        reserved_at.saturating_add(RTP_PLI_RETRY_MS),
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
}

/// PLI shares the canonical keyframe owner and throttle, not the RTP
/// budget. A stuck RTCP write used to pin both frame forwarding and the
/// subscriber repair receiver awaiting it. No bytes means no acknowledgement:
/// the leg's existing `reference_pending` state remains eligible for retry.
async fn write_keyframe_request<E>(
    next: &AtomicU64,
    reserved_at: u64,
    write: impl std::future::Future<Output = Result<usize, E>>,
) -> bool {
    if let Ok(result) = tokio::time::timeout(RTP_VISUAL_WRITE_TIMEOUT, write).await {
        // Errors and timeouts are ambiguous. Keep the full throttle then.
        if matches!(result, Ok(0)) {
            retry_empty_keyframe(next, reserved_at);
        }
        result.is_ok_and(|bytes| bytes > 0)
    } else {
        RTP_KEYFRAME_WRITE_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
        false
    }
}

async fn request_keyframe(publisher: &RtpEndpoint, kind: RtpRouteKind) -> bool {
    // Camera and screen keep separate SSRCs and separate 250 ms PLI budgets,
    // so a screen viewer cannot starve camera keyframes or vice versa.
    let (ssrc, next) = match kind {
        RtpRouteKind::Screen => (
            publisher.screen_feedback.ssrc.load(Ordering::Relaxed),
            &publisher.next_screen_pli_ms,
        ),
        RtpRouteKind::Video | RtpRouteKind::Audio => (
            publisher.video_feedback.ssrc.load(Ordering::Relaxed),
            &publisher.next_pli_ms,
        ),
    };
    let Some(peer) = publisher.peer.upgrade() else {
        return false;
    };
    let now = now_ms();
    if ssrc == 0 || !reserve_keyframe(next, now) {
        return false;
    }
    let pli: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(PictureLossIndication {
        sender_ssrc: 0,
        media_ssrc: ssrc,
    });
    if write_keyframe_request(next, now, peer.write_rtcp(&[pli])).await {
        RTP_RELAYED_KEYFRAME_REQUESTS.fetch_add(1, Ordering::Relaxed);
        true
    } else {
        false
    }
}

pub(crate) async fn request_subscriber_keyframe(session: &SessionId, peer: &RTCPeerConnection) {
    let subscriber = key(session);
    let recipient = HUB.lock().ok().and_then(|hub| {
        hub.get(&subscriber)
            .filter(|endpoint| std::ptr::eq(endpoint.peer.as_ptr(), peer))
            .cloned()
    });
    if let Some(recipient) = recipient {
        relay_keyframe_request_to_publishers_of(&subscriber, &recipient, RtpRouteKind::Video).await;
    }
}

async fn relay_keyframe_request_to_publishers_of(
    subscriber: &str,
    recipient: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
) {
    let kind = if kind == RtpRouteKind::Screen {
        kind
    } else {
        RtpRouteKind::Video
    };
    let endpoints = HUB
        .lock()
        .map(|hub| {
            hub.iter()
                .map(|(id, entry)| (id.clone(), Arc::clone(entry)))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for (id, publisher) in &endpoints {
        if route_allowed(id, publisher, subscriber, recipient, kind) {
            request_keyframe(publisher, kind).await;
        }
    }
}

#[cfg(test)]
fn test_leg_stamp(
    endpoint: &RtpEndpoint,
    kind: RtpRouteKind,
    generations: (u64, u64),
    epoch: (u64, u64),
) -> LegStamp {
    LegStamp {
        generations,
        epoch,
        revision: endpoint.outbound(kind).0.lock().unwrap().binding_revision,
    }
}

#[cfg(test)]
mod tests {
    const UNBOUND_TEST_STAMP: LegStamp = LegStamp {
        generations: (0, 0),
        epoch: (0, 0),
        revision: 0,
    };
    use super::*;

    #[test]
    fn audio_is_not_lip_synced_to_video() {
        // Browsers lip-sync tracks that share an msid stream id; speech must
        // not be time-stretched to follow the E2EE video delay.
        let endpoint = RtpEndpoint::new(Weak::new());
        assert_eq!(endpoint.audio.stream_id(), RTP_AUDIO_STREAM_ID);
        assert_eq!(endpoint.video.stream_id(), RTP_VIDEO_STREAM_ID);
        assert_eq!(endpoint.screen.stream_id(), RTP_VIDEO_STREAM_ID);
        assert_ne!(RTP_AUDIO_STREAM_ID, RTP_VIDEO_STREAM_ID);
        // Native-RTP detection in the client keys on "a=msid:ucr-e2ee ".
        assert_eq!(RTP_VIDEO_STREAM_ID, "ucr-e2ee");
        assert!(!RTP_AUDIO_STREAM_ID.contains(char::is_whitespace));
    }

    #[test]
    fn flag_value_parsing_is_strict() {
        let on = |value: &str| value.trim().eq_ignore_ascii_case("rtp");
        assert!(on("rtp") && on(" RTP "));
        assert!(!on("") && !on("1") && !on("true") && !on("datachannel"));
    }

    #[test]
    fn codecs_never_offer_audio_level() {
        let opus = opus_capability();
        assert!(opus.sdp_fmtp_line.contains("useinbandfec=1"));
        let mut engine = MediaEngine::default();
        register_rtp_codecs(&mut engine).expect("codecs");
        // No header extension is registered here; the audio-level URI must
        // never be part of the RTP prototype configuration.
        let source = include_str!("rtp_forward.rs");
        for name in ["ssrc-audio-level", "csrc-audio-level"] {
            let uri = format!("\"urn:ietf:params:rtp-hdrext:{name}\"");
            assert!(!source.contains(&uri));
        }
    }

    #[test]
    fn subscriber_leg_numbering_survives_publisher_restart() {
        let packet = |ssrc: u32, seq: u16, ts: u32| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                ssrc,
                sequence_number: seq,
                timestamp: ts,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut leg = LegNumbering::default();
        // First publisher stream is forwarded transparently.
        let mut p = packet(1, 65_534, 1_000);
        leg.map(&mut p, 48_000, 10_000);
        assert_eq!(
            (p.header.sequence_number, p.header.timestamp),
            (65_534, 1_000)
        );
        let mut p = packet(1, 65_535, 1_960);
        leg.map(&mut p, 48_000, 10_020);
        // Publisher recovery: new SSRC, random base far BEHIND the old one.
        let mut p = packet(2, 30_000, 7);
        leg.map(&mut p, 48_000, 10_520);
        assert_eq!(
            p.header.sequence_number, 0,
            "continues at last + 1 (wrapping)"
        );
        assert_eq!(p.header.timestamp, 1_960 + 24_000, "advances by wall clock");
        let mut p = packet(2, 30_001, 967);
        leg.map(&mut p, 48_000, 10_540);
        assert_eq!(
            (p.header.sequence_number, p.header.timestamp),
            (1, 1_960 + 24_000 + 960)
        );
        // A delayed packet *before* the first forwarded packet of the new
        // stream overlaps the previous media and cannot be sent on this leg.
        let mut late = packet(2, 29_999, 0);
        assert!(!leg.map(&mut late, 48_000, 10_560));
        assert_eq!(late.header.sequence_number, 65_535);
        let mut repair = packet(2, 30_000, 7);
        assert!(leg.map(&mut repair, 48_000, 10_561));
        assert_eq!(repair.header.sequence_number, 0);
        assert_eq!(leg.map_seq(30_005), Some(5));
        // Resetting history (new owner / revoked route) never rewinds the leg.
        let mut history = PacketHistory::new();
        history.numbering = leg;
        history.reset_keep_numbering();
        let mut p = packet(2, 30_002, 1_927);
        history.numbering.map(&mut p, 48_000, 10_580);
        assert_eq!(p.header.sequence_number, 2);
    }

    #[test]
    fn known_pre_send_suspension_does_not_allocate_indices_or_reuse_uncertain_writes() {
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = RtpEndpoint::new(Weak::new());
        let packet = |seq: u16, ts: u32| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                ssrc: 7,
                sequence_number: seq,
                timestamp: ts,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut history = PacketHistory::new();
        assert!(history.bind("source", &publisher, &subscriber, 100, 1_000));
        let mut first = packet(100, 5_000);
        assert!(history.numbering.map(&mut first, 48_000, 1_000));
        let mut uncertain = packet(101, 5_960);
        assert!(history.numbering.map(&mut uncertain, 48_000, 1_020));
        // A write could have consumed the index even if no receipt arrived.
        // Another route cannot suspend the currently bound owner.
        history.suspend_before_write("unrelated", &publisher, &subscriber);
        assert!(history.owner.is_some());
        // Known transport suspension happens before mapping; an arbitrary
        // number of skipped packets cannot create a new subscriber hole.
        for _ in 0..50 {
            history.suspend_before_write("source", &publisher, &subscriber);
        }
        assert!(history.owner.is_none());
        assert_eq!(history.numbering.last.unwrap().0, 101);
        assert!(history.bind("source", &publisher, &subscriber, 250, 4_000));
        let mut resumed = packet(250, 150_000);
        assert!(history.numbering.map(&mut resumed, 48_000, 4_000));
        assert_eq!(resumed.header.sequence_number, 102);
        assert!(resumed.header.timestamp > uncertain.header.timestamp);
        assert!(history.reference_pending);
        let mut late = packet(249, 149_040);
        assert!(!history.numbering.map(&mut late, 48_000, 4_020));
    }

    fn short_route_packet(seq: u16) -> webrtc::rtp::packet::Packet {
        webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                ssrc: 17,
                sequence_number: seq,
                timestamp: u32::from(seq) * 960,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x10, 0x11]),
        }
    }

    #[test]
    fn svc_uses_negotiated_tid_and_preserves_every_subscriber_sequence() {
        assert_eq!(
            vp8_temporal_layer(&[0x90, 0xe0, 0x80, 1, 7, 0x80, 1]),
            Some(2)
        );
        assert_eq!(vp8_temporal_layer(&[0x90, 0xe0, 0x80]), None);
        assert_eq!(vp8_temporal_layer(&[0x90, 0x20, 0xc0]), None);
        let mut sample = short_route_packet(1);
        sample
            .header
            .set_extension(5, bytes::Bytes::from_static(&[1]))
            .unwrap();
        assert_eq!(temporal_layer(&sample, Some(5)), Some(1));
        assert_eq!(temporal_layer(&sample, Some(3)), None);
        clear_hop_extensions(&mut sample.header);
        assert_eq!(temporal_layer(&sample, Some(5)), None);
        for ceiling in 0..=2 {
            let mut numbers = LegNumbering::default();
            let mut selection = TemporalSelection::default();
            let mut delivered = Vec::new();
            for frame in 0_u16..8 {
                let tid = [0, 2, 1, 2][usize::from(frame % 4)];
                for part in 0..2 {
                    let mut packet = short_route_packet(65530_u16.wrapping_add(frame * 2 + part));
                    packet.header.timestamp = u32::from(frame) * 3000;
                    let first = (part == 0).then_some(tid);
                    if frame == 0 && part == 0 {
                        // Real frame-start keyframe establishes the reference
                        // for all requested layers before filtering begins.
                        packet.payload = bytes::Bytes::from_static(&[0x10, 0x00]);
                    }
                    if selection.admit(&packet, first, ceiling, &mut numbers) {
                        assert!(numbers.map(&mut packet, 90000, 0));
                        delivered.push(packet.header.sequence_number);
                        assert!(tid <= ceiling);
                    }
                }
            }
            assert_eq!(delivered.len(), 4 << ceiling);
            assert!(delivered.windows(2).all(|p| p[1] == p[0].wrapping_add(1)));
        }
    }

    #[test]
    fn temporal_ceiling_only_rises_on_forward_layer_sync_or_keyframe() {
        let mut selection = TemporalSelection::default();
        let mut numbering = LegNumbering::default();
        let frame = |seq: u16, tid: u8, sync: bool, key: bool| {
            let mut p = short_route_packet(seq);
            p.payload = bytes::Bytes::from(vec![
                0x90,
                0x20,
                (tid << 6) | (u8::from(sync) << 5),
                u8::from(!key),
            ]);
            p
        };
        let mut deliver = |seq, tid, sync, key, ceiling| {
            let mut p = frame(seq, tid, sync, key);
            let keep = selection.admit(&p, Some(tid), ceiling, &mut numbering);
            if keep {
                assert!(numbering.map(&mut p, 90_000, u64::from(seq)));
            }
            keep
        };
        assert!(deliver(1, 0, false, true, 2));
        assert!(deliver(2, 1, false, false, 2));
        assert!(!deliver(3, 2, false, false, 0));
        assert!(deliver(4, 0, false, false, 0));
        assert!(!deliver(5, 1, false, false, 2));
        assert!(!deliver(6, 2, true, false, 2)); // cannot skip the lower layer
        assert!(deliver(7, 1, true, false, 2));
        assert!(!deliver(8, 2, false, false, 2));
        assert!(deliver(9, 2, true, false, 2));
        assert!(deliver(10, 2, false, false, 2));
        assert!(!deliver(11, 1, false, false, 0));
        assert!(deliver(7, 1, true, false, 2)); // old sync cannot change current ceiling
        assert!(!deliver(12, 1, false, false, 2));
        assert!(deliver(13, 0, false, true, 2));
        assert!(deliver(14, 2, false, false, 2));
    }

    #[test]
    fn new_temporal_stream_cannot_begin_at_an_unverified_enhancement() {
        let mut selection = TemporalSelection::default();
        let mut numbering = LegNumbering::default();
        let first = short_route_packet(1);
        assert!(!selection.admit(&first, Some(2), 2, &mut numbering));
        let mut base = short_route_packet(2);
        assert!(selection.admit(&base, Some(0), 2, &mut numbering));
        assert!(numbering.map(&mut base, 90_000, 100));
        let next = short_route_packet(3);
        assert!(!selection.admit(&next, Some(1), 2, &mut numbering));
        let mut reference = short_route_packet(4);
        reference.payload = bytes::Bytes::from_static(&[0x10, 0x00]);
        assert!(selection.admit(&reference, Some(0), 2, &mut numbering));
        assert!(numbering.map(&mut reference, 90_000, 133));
        assert!(selection.admit(&short_route_packet(5), Some(2), 2, &mut numbering));
    }

    #[test]
    fn temporal_omission_preserves_earlier_base_repair_mapping() {
        let mut numbering = LegNumbering::default();
        let mut temporal = TemporalSelection::default();
        let mut packet = short_route_packet(99);
        assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut packet, 90_000, 100));
        assert_eq!(packet.header.sequence_number, 99);

        let mut packet = short_route_packet(101);
        assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut packet, 90_000, 133));
        assert_eq!(packet.header.sequence_number, 101);

        let omitted = short_route_packet(102);
        assert!(!temporal.admit(&omitted, Some(1), 0, &mut numbering));
        assert_eq!(numbering.seq_offset, -1);
        let mut same_frame = short_route_packet(103);
        same_frame.header.timestamp = omitted.header.timestamp;
        assert!(!temporal.admit(&same_frame, None, 0, &mut numbering));
        assert_eq!(numbering.seq_offset, -2);

        let mut packet = short_route_packet(104);
        assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut packet, 90_000, 166));
        assert_eq!(packet.header.sequence_number, 102);
        assert_eq!(numbering.unmap_seq(100), Some(100));
        assert_eq!(numbering.unmap_seq(102), Some(104));

        let mut repair = short_route_packet(100);
        assert!(temporal.admit(&repair, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut repair, 90_000, 180));
        assert_eq!(repair.header.sequence_number, 100);
        // Raising the ceiling or missing an extension cannot re-admit a
        // previously compressed sequence, nor change the current offset.
        assert!(!temporal.admit(&omitted, Some(1), 2, &mut numbering));
        assert!(!temporal.admit(&same_frame, None, 2, &mut numbering));
        assert_eq!(numbering.seq_offset, -2);
        assert_eq!(numbering.unmap_seq(100), Some(100));
    }

    #[test]
    fn temporal_mapping_wrap_and_stream_restart_are_exact() {
        let mut numbering = LegNumbering::default();
        let mut temporal = TemporalSelection::default();
        for seq in [65_533, 65_535] {
            let mut packet = short_route_packet(seq);
            assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
            assert!(numbering.map(&mut packet, 90_000, 100));
            assert_eq!(packet.header.sequence_number, seq);
        }
        let omitted = short_route_packet(0);
        assert!(!temporal.admit(&omitted, Some(1), 0, &mut numbering));
        let mut packet = short_route_packet(1);
        assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut packet, 90_000, 133));
        assert_eq!(packet.header.sequence_number, 0);
        assert_eq!(numbering.unmap_seq(65_534), Some(65_534));
        assert_eq!(numbering.unmap_seq(0), Some(1));
        let mut repair = short_route_packet(65_534);
        assert!(temporal.admit(&repair, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut repair, 90_000, 140));
        assert_eq!(repair.header.sequence_number, 65_534);

        // A replacement SSRC may legitimately use the same raw sequence
        // and timestamp as an earlier omitted packet.
        let mut replacement = short_route_packet(0);
        replacement.header.ssrc = 18;
        assert!(temporal.admit(&replacement, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut replacement, 90_000, 150));
        assert_eq!(replacement.header.sequence_number, 1);
        assert_eq!(numbering.unmap_seq(1), Some(0));
        assert_eq!(numbering.unmap_seq(0), None);
        assert!(numbering.omissions.is_empty());
    }

    #[test]
    fn temporal_mapping_history_eviction_never_guesses_or_reuses_a_gap() {
        let mut numbering = LegNumbering::default();
        let mut temporal = TemporalSelection::default();
        let mut first = short_route_packet(1);
        assert!(temporal.admit(&first, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut first, 90_000, 0));
        // Packet 2 is missing before the oldest compressed interval.
        let mut base = short_route_packet(3);
        assert!(temporal.admit(&base, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut base, 90_000, 0));
        for n in 0..=u16::try_from(TEMPORAL_OFFSET_HISTORY_CAP).unwrap() {
            let omitted = short_route_packet(4 + n * 2);
            assert!(!temporal.admit(&omitted, Some(1), 0, &mut numbering));
            let mut base = short_route_packet(5 + n * 2);
            assert!(temporal.admit(&base, Some(0), 0, &mut numbering));
            assert!(numbering.map(&mut base, 90_000, 0));
            assert_eq!(base.header.sequence_number, 4 + n);
        }
        assert_eq!(numbering.omissions.len(), TEMPORAL_OFFSET_HISTORY_CAP);
        assert_eq!(numbering.unmap_seq(2), None);
        assert_eq!(numbering.map_seq(2), None);
        let old = short_route_packet(4);
        assert!(!temporal.admit(&old, None, 2, &mut numbering));
        let mut old_base = short_route_packet(2);
        assert!(!numbering.map(&mut old_base, 90_000, 0));

        let next = 7 + 2 * u16::try_from(TEMPORAL_OFFSET_HISTORY_CAP).unwrap();
        let mut later = short_route_packet(next);
        assert!(temporal.admit(&later, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut later, 90_000, 0));
        let missing = next - 1;
        assert_eq!(
            numbering.unmap_seq(later.header.sequence_number - 1),
            Some(missing)
        );
        let mut repair = short_route_packet(missing);
        assert!(temporal.admit(&repair, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut repair, 90_000, 0));
        assert_eq!(
            repair.header.sequence_number,
            later.header.sequence_number - 1
        );
    }

    #[test]
    fn pacing_deadlines_are_absolute_and_only_large_keyframes_wait() {
        let start = Instant::now();
        for (kind, key) in [
            (RtpRouteKind::Video, true),
            (RtpRouteKind::Video, false),
            (RtpRouteKind::Audio, true),
        ] {
            let mut pacer = KeyframePacer::default();
            for index in 0_u16..60 {
                let mut packet = short_route_packet(index);
                packet.header.timestamp = 1;
                packet.header.marker = index == 59;
                packet.payload =
                    bytes::Bytes::from(vec![if index == 0 { 0x10 } else { 0 }, u8::from(!key)]);
                let deadline = pacer.deadline(kind, &packet, start);
                let expected = (kind.is_video() && key && index >= 8)
                    .then(|| start + Duration::from_millis(u64::from((index / 2).min(25))));
                assert_eq!(deadline, expected);
            }
            assert!(pacer.frame.is_none());
        }
    }

    fn twcc_fixture_report(
        base: u16,
        count: u8,
        reference: u32,
        symbols: &[SymbolTypeTcc],
    ) -> TransportLayerCc {
        use rtcp::transport_feedbacks::transport_layer_cc::{RecvDelta, RunLengthChunk};
        TransportLayerCc {
            base_sequence_number: base,
            packet_status_count: u16::try_from(symbols.len()).unwrap(),
            reference_time: reference,
            fb_pkt_count: count,
            media_ssrc: 17,
            packet_chunks: symbols
                .iter()
                .map(|symbol| {
                    PacketStatusChunk::RunLengthChunk(RunLengthChunk {
                        packet_status_symbol: *symbol,
                        run_length: 1,
                        ..Default::default()
                    })
                })
                .collect(),
            recv_deltas: symbols
                .iter()
                .filter(|symbol| {
                    matches!(
                        symbol,
                        SymbolTypeTcc::PacketReceivedSmallDelta
                            | SymbolTypeTcc::PacketReceivedLargeDelta
                    )
                })
                .map(|symbol| RecvDelta {
                    type_tcc_packet: *symbol,
                    delta: 250,
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn forwarding_rebuilds_subscriber_extensions_without_publisher_wire_padding() {
        use webrtc::util::{Marshal, Unmarshal};
        for (incoming_id, incoming_payload) in [(3, vec![1, 2]), (7, vec![1]), (9, vec![1, 2, 3])] {
            let mut original = short_route_packet(42);
            original.header.version = 2;
            original
                .header
                .set_extension(incoming_id, incoming_payload.into())
                .unwrap();
            // Deserialize actual publisher wire, including its RFC8285 padding.
            let mut packet =
                webrtc::rtp::packet::Packet::unmarshal(&mut original.marshal().unwrap()).unwrap();
            let old_padding = packet.header.extensions_padding;
            let mut previous = packet.clone();
            previous.header.extension = false;
            previous.header.extensions.clear();
            previous.header.extension_profile = 0;
            previous.header.set_extension(5, vec![3, 4].into()).unwrap();
            if matches!(old_padding, 1 | 2) {
                assert!(
                    previous.marshal().is_err(),
                    "old forwarding left incompatible publisher padding"
                );
            }
            clear_hop_extensions(&mut packet.header);
            assert_eq!(packet.header.extensions_padding, 0);
            packet.header.set_extension(5, vec![3, 4].into()).unwrap();
            let mut wire = packet
                .marshal()
                .expect("fresh subscriber extension must serialize");
            let reparsed = webrtc::rtp::packet::Packet::unmarshal(&mut wire).unwrap();
            assert_eq!(reparsed.header.get_extension_ids(), vec![5]);
            assert_eq!(reparsed.header.get_extension(5).unwrap().as_ref(), &[3, 4]);
            assert_eq!(reparsed.payload, original.payload);
            assert_eq!(
                reparsed.header.sequence_number,
                original.header.sequence_number
            );
        }
    }

    #[test]
    fn twcc_actual_report_decoder_rejects_bad_deltas_and_counts() {
        use rtcp::transport_feedbacks::transport_layer_cc::{
            StatusChunkTypeTcc, StatusVectorChunk, SymbolSizeTypeTcc,
        };
        use webrtc::util::{Marshal, Unmarshal};
        let symbols = [
            SymbolTypeTcc::PacketReceivedSmallDelta,
            SymbolTypeTcc::PacketNotReceived,
            SymbolTypeTcc::PacketReceivedLargeDelta,
        ];
        let mut report = twcc_fixture_report(u16::MAX, 255, 0xFF_FFFE, &symbols);
        let wire = report.marshal().unwrap();
        let parsed = TransportLayerCc::unmarshal(&mut wire.clone()).unwrap();
        assert_eq!(twcc_statuses(&parsed), Some(vec![true, false, true]));
        report.packet_chunks = vec![PacketStatusChunk::StatusVectorChunk(StatusVectorChunk {
            type_tcc: StatusChunkTypeTcc::StatusVectorChunk,
            symbol_size: SymbolSizeTypeTcc::TwoBit,
            symbol_list: [symbols.as_slice(), &[SymbolTypeTcc::PacketNotReceived; 4]].concat(),
        })];
        let wire = report.marshal().unwrap();
        assert_eq!(
            twcc_statuses(&TransportLayerCc::unmarshal(&mut wire.clone()).unwrap()),
            Some(vec![true, false, true])
        );
        report.recv_deltas.pop();
        assert!(twcc_statuses(&report).is_none());
        report.packet_status_count = 1025;
        assert!(twcc_statuses(&report).is_none());
    }

    #[test]
    fn twcc_current_zero_requires_consecutive_unique_primary_audio_and_original_time() {
        let owner = Arc::new(RtpEndpoint::new(Weak::new()));
        let mut ledger = TwccLedger::default();
        let sample = |ledger: &mut TwccLedger,
                      seq: u16,
                      at: u64,
                      received: bool,
                      primary: bool,
                      media: bool| {
            let mut packet = short_route_packet(seq);
            if !media {
                packet.payload = bytes::Bytes::new();
            }
            let ticket =
                ledger.reserve(RtpRouteKind::Audio, &owner, UNBOUND_TEST_STAMP, &packet, at);
            ledger.mark_primary(ticket, primary.then_some(1));
            ledger.mark_wire(ticket, seq);
            ledger.complete(ticket, true);
            let row = ledger.take(twcc_seq(ticket), at).unwrap();
            ledger.observe_clean_audio(&row, received);
        };
        for seq in 0..7 {
            sample(
                &mut ledger,
                seq,
                100 + 20 * u64::from(seq),
                true,
                true,
                true,
            );
        }
        sample(&mut ledger, 7, 240, true, true, false); // padding continuity only
        assert!(ledger.clean_audio.as_ref().unwrap().proof(240).is_none());
        sample(&mut ledger, 8, 260, true, true, true);
        let proof = ledger.clean_audio.as_ref().unwrap().proof(260).unwrap();
        assert_eq!(proof.expected, 8);
        assert_eq!(proof.last.at, 260);
        assert!(ledger.clean_audio.as_ref().unwrap().proof(711).is_none());
        sample(&mut ledger, 8, 280, true, false, true);
        assert!(
            ledger.clean_audio.is_none(),
            "repair does not supply a new sample"
        );
        for seq in 9..17 {
            sample(
                &mut ledger,
                seq,
                300 + 20 * u64::from(seq - 9),
                true,
                true,
                true,
            );
        }
        assert!(ledger.clean_audio.as_ref().unwrap().proof(440).is_some());
        sample(&mut ledger, 18, 460, true, true, true);
        assert!(
            ledger.clean_audio.as_ref().unwrap().proof(460).is_none(),
            "missing seq invalidates interval"
        );
        sample(&mut ledger, 19, 480, false, true, true);
        assert!(ledger.clean_audio.is_none(), "actual loss clears proof");
        for seq in 20..28 {
            sample(
                &mut ledger,
                seq,
                500 + 20 * u64::from(seq - 20),
                true,
                true,
                true,
            );
        }
        assert!(ledger.clean_audio.as_ref().unwrap().proof(640).is_some());
        sample(&mut ledger, 27, 660, true, true, true);
        assert!(
            ledger.clean_audio.as_ref().unwrap().proof(660).is_none(),
            "duplicate never renews evidence"
        );
    }

    #[test]
    fn twcc_current_zero_uses_canonical_rr_owner_and_exact_route_only() {
        let source = SessionId::from_opaque(ucr_model::OpaqueId::new("twcc-proof-source").unwrap());
        let target = SessionId::from_opaque(ucr_model::OpaqueId::new("twcc-proof-target").unwrap());
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let mut endpoint = RtpEndpoint::new(Weak::new());
        endpoint.twcc = Some(Mutex::new(TwccLedger::default()));
        let endpoint = Arc::new(endpoint);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), endpoint.clone());
        }
        set_rtp_routes(
            &source,
            Some(vec![target]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
        let revision = publisher.audio_feedback.bind(17);
        let stamp = {
            let mut h = endpoint.audio_history.lock().unwrap();
            h.bind(&src, &publisher, &endpoint, 100, now_ms());
            h.stamp(&publisher, &endpoint)
        };
        let at = now_ms();
        let ledger = endpoint.twcc.as_ref().unwrap();
        for seq in 100..108 {
            let mut ledger = ledger.lock().unwrap();
            let packet = short_route_packet(seq);
            let time = at + 20 * u64::from(seq - 100);
            let ticket = ledger.reserve(RtpRouteKind::Audio, &publisher, stamp, &packet, time);
            ledger.mark_primary(ticket, Some(revision));
            ledger.mark_wire(ticket, seq);
            ledger.complete(ticket, true);
            let row = ledger.take(twcc_seq(ticket), time).unwrap();
            ledger.observe_clean_audio(&row, true);
        }
        assert!(direct_audio_observation_checked(&src, &publisher, at + 140).is_err());
        let proof = direct_audio_twcc_observation(&src, &publisher, at + 140)
            .expect("exact independent transport zero");
        assert_eq!(proof.interval, Some((8, 0)));
        assert_eq!(proof.fraction, 0);
        let again = direct_audio_twcc_observation(&src, &publisher, at + 200).unwrap();
        assert_eq!(again.serial, proof.serial);
        assert_eq!(again.age_ms, 60);
        assert!(direct_audio_twcc_observation(&src, &publisher, at + 600).is_none());
        HUB.lock()
            .unwrap()
            .insert(dst.clone(), Arc::new(RtpEndpoint::new(Weak::new())));
        assert!(
            direct_audio_twcc_observation(&src, &publisher, at + 200).is_none(),
            "replacement same logical recipient cannot inherit transport receipt"
        );
        HUB.lock().unwrap().insert(dst.clone(), endpoint.clone());
        publisher
            .audio_feedback
            .loss
            .lock()
            .unwrap()
            .record_interval(
                &dst,
                (12, true),
                at + 200,
                Arc::downgrade(&endpoint),
                stamp,
                None,
            );
        assert!(
            direct_audio_twcc_observation(&src, &publisher, at + 200).is_none(),
            "real adverse RR always wins"
        );
        assert_eq!(
            direct_audio_observation_checked(&src, &publisher, at + 200)
                .unwrap()
                .fraction,
            12
        );
        endpoint.feedback_epoch.fetch_add(1, Ordering::Release);
        assert!(
            direct_audio_twcc_observation(&src, &publisher, at + 200).is_none(),
            "old path cannot certify new epoch"
        );
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[test]
    fn twcc_ledger_requires_both_actual_wire_and_outer_success_and_never_replays() {
        let owner = Arc::new(RtpEndpoint::new(Weak::new()));
        let mut ledger = TwccLedger {
            next: usize::from(u16::MAX) - 1,
            ..Default::default()
        };
        let packet = short_route_packet(29);
        let first = ledger.reserve(
            RtpRouteKind::Video,
            &owner,
            UNBOUND_TEST_STAMP,
            &packet,
            100,
        );
        let second = ledger.reserve(
            RtpRouteKind::Audio,
            &owner,
            UNBOUND_TEST_STAMP,
            &packet,
            100,
        );
        assert_eq!((twcc_seq(first), twcc_seq(second)), (u16::MAX, 0));
        ledger.mark_wire(first, 29);
        ledger.complete(first, true);
        ledger.mark_wire(second, 28);
        ledger.complete(second, true);
        let report = twcc_fixture_report(
            u16::MAX,
            255,
            0xFF_FFFE,
            &[
                SymbolTypeTcc::PacketReceivedSmallDelta,
                SymbolTypeTcc::PacketNotReceived,
            ],
        );
        assert!(ledger.accept_report(&report, 110));
        assert!(ledger.take(u16::MAX, 110).is_some());
        assert!(ledger.take(0, 110).is_none());
        assert!(!ledger.accept_report(&report, 110));
        let next = ledger.reserve(
            RtpRouteKind::Audio,
            &owner,
            UNBOUND_TEST_STAMP,
            &packet,
            120,
        );
        ledger.mark_wire(next, 29);
        ledger.complete(next, false);
        assert!(ledger.take(twcc_seq(next), 130).is_none());
        let next = ledger.reserve(
            RtpRouteKind::Audio,
            &owner,
            UNBOUND_TEST_STAMP,
            &packet,
            120,
        );
        ledger.mark_wire(next, 29);
        ledger.complete(next, true);
        let report = twcc_fixture_report(
            twcc_seq(next),
            0,
            1,
            &[SymbolTypeTcc::PacketReceivedSmallDelta],
        );
        assert!(
            ledger.accept_report(&report, 130),
            "feedback count and reference-time wrap"
        );
        assert!(
            ledger.take(twcc_seq(next), 1700).is_none(),
            "expired successful writes cannot prove new feedback"
        );
        for _ in 0..TWCC_SLOTS + 5 {
            ledger.reserve(
                RtpRouteKind::Audio,
                &owner,
                UNBOUND_TEST_STAMP,
                &packet,
                2000,
            );
        }
        assert!(ledger.entries.len() <= TWCC_SLOTS);
    }

    #[tokio::test]
    async fn twcc_wire_and_current_route_are_both_required_for_feedback_metric() {
        use webrtc::interceptor::{RTPWriter, RTPWriterFn};
        let source = SessionId::from_opaque(ucr_model::OpaqueId::new("twcc-exact-source").unwrap());
        let target = SessionId::from_opaque(ucr_model::OpaqueId::new("twcc-exact-target").unwrap());
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let mut endpoint = RtpEndpoint::new(Weak::new());
        endpoint.twcc = Some(Mutex::new(TwccLedger::default()));
        let endpoint = Arc::new(endpoint);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), endpoint.clone());
        }
        set_rtp_routes(
            &source,
            Some(vec![target]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(dst.clone(), &endpoint).unwrap();
        let writer = TwccWireWriter {
            inner: Arc::new(RTPWriterFn(Box::new(|_, _| Box::pin(async { Ok(10) })))),
            feedback,
            ext: 9,
        };
        let stamp = {
            let mut h = endpoint.audio_history.lock().unwrap();
            h.bind(&src, &publisher, &endpoint, 100, now_ms());
            h.stamp(&publisher, &endpoint)
        };
        let ledger = endpoint.twcc.as_ref().unwrap();
        let before = RTP_TWCC_AUDIO_RECEIVED.load(Ordering::Relaxed);
        for (sequence, ext, accepted) in [
            (100, 9, true),
            (101, 7, true),
            (102, 9, false),
            (103, 9, true),
        ] {
            let mut packet = short_route_packet(sequence);
            let ticket = ledger.lock().unwrap().reserve(
                RtpRouteKind::Audio,
                &publisher,
                stamp,
                &packet,
                now_ms(),
            );
            packet
                .header
                .set_extension(
                    ext,
                    bytes::Bytes::copy_from_slice(&twcc_seq(ticket).to_be_bytes()),
                )
                .unwrap();
            let attributes = webrtc::interceptor::Attributes::from([(TWCC_TICKET, ticket)]);
            assert_eq!(writer.write(&packet, &attributes).await, Ok(10));
            ledger.lock().unwrap().complete(ticket, accepted);
            if sequence == 103 {
                endpoint.feedback_epoch.fetch_add(1, Ordering::Release);
            }
            let report = twcc_fixture_report(
                twcc_seq(ticket),
                u8::try_from(sequence).unwrap(),
                sequence.into(),
                &[SymbolTypeTcc::PacketReceivedSmallDelta],
            );
            let _ = observe_subscriber_twcc(
                &dst,
                &endpoint,
                &report,
                now_ms(),
                &CompoundNackEvidence::default(),
            );
            let _ = observe_subscriber_twcc(
                &dst,
                &endpoint,
                &report,
                now_ms(),
                &CompoundNackEvidence::default(),
            ); // duplicate BUNDLE read
        }
        // Only first reached the negotiated extension, write owner and current route.
        assert_eq!(RTP_TWCC_AUDIO_RECEIVED.load(Ordering::Relaxed) - before, 1);
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[tokio::test]
    async fn subscriber_feedback_does_not_outlive_same_epoch_numbering_rebase() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        for (case, kind, initial) in [
            ("audio-loss", RtpRouteKind::Audio, 26),
            ("audio-clean", RtpRouteKind::Audio, 0),
            ("video-loss", RtpRouteKind::Video, 26),
            ("screen-loss", RtpRouteKind::Screen, 26),
        ] {
            let source = id(&format!("r15-feedback-leg-{case}-source"));
            let target = id(&format!("r15-feedback-leg-{case}-target"));
            let src = key(&source);
            let dst = key(&target);
            let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
            let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
            {
                let mut hub = HUB.lock().unwrap();
                hub.insert(src.clone(), publisher.clone());
                hub.insert(dst.clone(), subscriber.clone());
            }
            set_rtp_routes(
                &source,
                Some(vec![target.clone()]),
                Some(vec![target.clone()]),
                Some(vec![target]),
                Some(Arc::new(|_| true)),
            );
            publisher.feedback(kind).bind(17);
            let feedback = AudioDownlinkFeedback::default();
            feedback.bind(src.clone(), &publisher).unwrap();
            let history = subscriber.outbound(kind).0;
            let (packet, old) = {
                let mut h = history.lock().unwrap();
                assert!(h.bind(&src, &publisher, &subscriber, 100, 1_000));
                let mut p = short_route_packet(100);
                assert!(h.numbering.map(&mut p, 48_000, 1_000));
                (p, h.stamp(&publisher, &subscriber))
            };
            let sent = RtpWriteOutcome::from_write(Ok(1));
            record_subscriber_egress(
                (&src, &publisher),
                (&dst, &subscriber),
                kind,
                old,
                &packet,
                &sent,
            )
            .await;
            record_subscriber_loss(&dst, &subscriber, kind, initial, 100);
            if kind == RtpRouteKind::Audio {
                assert_eq!(
                    direct_audio_downlink(&src, &publisher, now_ms()).map(|r| r.0),
                    Some(initial),
                    "{case}: real old feedback"
                );
            } else {
                assert!(
                    publisher
                        .feedback(kind)
                        .loss
                        .lock()
                        .unwrap()
                        .reports
                        .contains_key(&dst)
                );
            }
            assert_feedback_rebase(&src, &publisher, &dst, &subscriber, kind, old).await;
            ROUTES.lock().unwrap().remove(&src);
            let mut hub = HUB.lock().unwrap();
            hub.remove(&src);
            hub.remove(&dst);
        }
    }

    async fn assert_feedback_rebase(
        src: &str,
        publisher: &Arc<RtpEndpoint>,
        dst: &str,
        subscriber: &Arc<RtpEndpoint>,
        kind: RtpRouteKind,
        old: LegStamp,
    ) {
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.to_owned(), publisher).unwrap();
        let history = subscriber.outbound(kind).0;
        let sent = RtpWriteOutcome::from_write(Ok(1));
        // An exact leg can be reset and rebound without changing either
        // transport epoch (e.g. delayed NACK on an unavailable route).
        // Do not let a cached loss OR affirmative clean observation
        // cross the new subscriber numbering instance.
        let (packet, new) = {
            let mut h = history.lock().unwrap();
            assert!(h.suspend_before_write(src, publisher, subscriber));
            assert!(h.bind(src, publisher, subscriber, 120, 1_240));
            let mut packet = short_route_packet(120);
            assert!(h.numbering.map(&mut packet, 48_000, 1_240));
            (packet, h.stamp(publisher, subscriber))
        };
        assert_eq!(old.epoch, new.epoch);
        assert_eq!(old.generations, new.generations);
        assert_ne!(old.revision, new.revision);
        if kind == RtpRouteKind::Audio {
            assert!(feedback.held(now_ms()).is_none(), "{kind:?}: retired loss");
            assert!(
                direct_audio_downlink(src, publisher, now_ms()).is_none(),
                "{kind:?}: retired directional proof"
            );
        } else {
            assert!(
                take_feedback(src, publisher, kind).is_none(),
                "{kind:?}: retired video pressure"
            );
        }
        record_subscriber_egress(
            (src, publisher),
            (dst, subscriber),
            kind,
            new,
            &packet,
            &sent,
        )
        .await;
        record_subscriber_loss(dst, subscriber, kind, 12, 101);
        if kind == RtpRouteKind::Audio {
            feedback
                .snapshot(now_ms())
                .unwrap()
                .record_write(0, 12, 101, now_ms());
        }
        // The delayed cleanup of the old binding must not erase the
        // report which was just observed on the replacement binding.
        publisher
            .feedback(kind)
            .loss
            .lock()
            .unwrap()
            .retire_leg(dst, subscriber, old);
        if kind == RtpRouteKind::Audio {
            assert_eq!(
                feedback.held(now_ms()),
                Some((17, 12)),
                "{kind:?}: current loss"
            );
            assert_eq!(
                direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
                Some(12)
            );
            let actual = transmitted_audio_report(src, publisher, now_ms()).unwrap();
            assert_eq!(
                actual.held_serial,
                direct_audio_observation(src, publisher, now_ms())
                    .unwrap()
                    .serial
            );
        } else {
            assert_eq!(
                take_feedback(src, publisher, kind).unwrap().reports[0].fraction_lost,
                12
            );
        }
    }

    #[tokio::test]
    async fn revoked_route_rebases_short_known_no_write_without_replaying_old_loss() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("short-negative-route-source");
        let target = id("short-negative-route-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        let admit = || {
            set_rtp_routes(
                &source,
                Some(vec![target.clone()]),
                None,
                None,
                Some(Arc::new(|_| true)),
            );
        };
        admit();
        let kind = RtpRouteKind::Audio;
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();
        publisher.audio_feedback.bind(17);
        let history = subscriber.outbound(kind).0;
        let (first, original) = {
            let mut h = history.lock().unwrap();
            assert!(h.bind(&src, &publisher, &subscriber, 100, 1_000));
            let mut packet = short_route_packet(100);
            assert!(h.numbering.map(&mut packet, 48_000, 1_000));
            (packet, h.stamp(&publisher, &subscriber))
        };
        let sent = RtpWriteOutcome::from_write(Ok(1));
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            original,
            &first,
            &sent,
        )
        .await;
        record_subscriber_loss(&dst, &subscriber, kind, 26, 100);
        assert_eq!(feedback.held(now_ms()), Some((17, 26)));
        // The next allocated write was awaiting its result when access ended.
        let mut uncertain = short_route_packet(101);
        assert!(
            history
                .lock()
                .unwrap()
                .numbering
                .map(&mut uncertain, 48_000, 1_020)
        );
        set_rtp_routes(&source, None, None, None, None);
        let flow = StreamFlow::default();
        assert!(!authorize_packet_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            100,
            &flow
        ));
        assert!(history.lock().unwrap().owner.is_none());
        admit();
        assert!(
            feedback.held(now_ms()).is_none(),
            "retired loss must not reappear after readmission"
        );
        verify_short_route_rebound(
            &src,
            &publisher,
            &dst,
            &subscriber,
            original,
            &uncertain,
            &feedback,
        )
        .await;
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    async fn verify_short_route_rebound(
        src: &str,
        publisher: &Arc<RtpEndpoint>,
        dst: &str,
        subscriber: &Arc<RtpEndpoint>,
        original: LegStamp,
        uncertain: &webrtc::rtp::packet::Packet,
        feedback: &AudioDownlinkFeedback,
    ) {
        let kind = RtpRouteKind::Audio;
        let history = subscriber.outbound(kind).0;
        let sent = RtpWriteOutcome::from_write(Ok(1));
        let (resumed, current) = {
            let mut h = history.lock().unwrap();
            assert!(h.bind(src, publisher, subscriber, 115, 1_300));
            let mut p = short_route_packet(115);
            assert!(h.numbering.map(&mut p, 48_000, 1_300));
            assert_eq!(p.header.sequence_number, 102);
            assert_eq!(p.header.timestamp, uncertain.header.timestamp + 13_440);
            (p, h.stamp(publisher, subscriber))
        };
        assert_eq!(original.epoch, current.epoch);
        assert_ne!(original.revision, current.revision);
        record_subscriber_egress(
            (src, publisher),
            (dst, subscriber),
            kind,
            original,
            uncertain,
            &sent,
        )
        .await;
        assert!(history.lock().unwrap().slots[101].is_none());
        record_subscriber_loss(dst, subscriber, kind, 49, 101);
        assert!(
            feedback.held(now_ms()).is_none(),
            "late RR ending at the retired allocation is not new loss"
        );
        record_subscriber_egress(
            (src, publisher),
            (dst, subscriber),
            kind,
            current,
            &resumed,
            &sent,
        )
        .await;
        record_subscriber_loss(dst, subscriber, kind, 12, 102);
        assert_eq!(
            feedback.held(now_ms()),
            Some((17, 12)),
            "current real loss still protects speech"
        );
        let mut next = short_route_packet(117);
        {
            let mut h = history.lock().unwrap();
            assert!(!h.bind(src, publisher, subscriber, 117, 1_340));
            assert!(h.numbering.map(&mut next, 48_000, 1_340));
            assert_eq!(
                next.header.sequence_number, 104,
                "ordinary transport loss remains visible"
            );
        }
    }

    #[test]
    fn readiness_revokes_only_current_speech_evidence() {
        use EgressAdmission::{DirectionNotReady, Ready, TransportNotReady};
        let endpoint = RtpEndpoint::new(Weak::new());
        assert_eq!(
            endpoint.egress_admission(RtpRouteKind::Audio),
            TransportNotReady
        );
        assert_eq!(
            endpoint.observe_egress_admission(RtpRouteKind::Audio, true, true),
            Ready
        );
        assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 0);
        assert_eq!(
            endpoint.observe_egress_admission(RtpRouteKind::Video, true, false),
            DirectionNotReady
        );
        assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 0);
        assert_eq!(
            endpoint.observe_egress_admission(RtpRouteKind::Audio, true, false),
            DirectionNotReady
        );
        assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 1);
        assert_eq!(
            endpoint.observe_egress_admission(RtpRouteKind::Audio, true, true),
            Ready
        );
        assert_eq!(
            endpoint.observe_egress_admission(RtpRouteKind::Video, false, false),
            TransportNotReady
        );
        assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 2);
        assert_eq!(
            endpoint.observe_egress_admission(RtpRouteKind::Audio, false, false),
            TransportNotReady
        );
        assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 2);
        assert_eq!(
            endpoint.observe_egress_admission(RtpRouteKind::Audio, true, true),
            Ready
        );
        assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn unbound_track_is_not_successful_egress_or_recovery_reference() {
        let api = webrtc::api::APIBuilder::new().build();
        let peer = Arc::new(
            api.new_peer_connection(
                webrtc::peer_connection::configuration::RTCConfiguration::default(),
            )
            .await
            .unwrap(),
        );
        let publisher = Arc::new(RtpEndpoint::new(Arc::downgrade(&peer)));
        publisher.video_feedback.bind(17);
        let subscriber = RtpEndpoint::new(Weak::new());
        let mut history = PacketHistory::new();
        assert!(history.bind("source", &publisher, &subscriber, 1, 0));
        assert!(history.reference_pending);
        let flow = StreamFlow::default();
        let packet = webrtc::rtp::packet::Packet {
            payload: bytes::Bytes::from_static(&[0x10, 0x11]),
            ..Default::default()
        };
        let outcome =
            write_counted_rtp(RtpRouteKind::Video, &subscriber.video, &packet, &flow).await;
        assert!(
            outcome.accepted,
            "local track with zero bindings may accept the packet"
        );
        assert!(!outcome.transmitted);
        assert_eq!(flow.egress.load(Ordering::Relaxed), 0);
        assert_eq!(flow.write_failures.load(Ordering::Relaxed), 1);
        assert!(!history.observe_write(&packet, 0, &outcome, RtpRouteKind::Video, (0, 0)));
        assert!(history.reference_pending);
        assert!(!request_keyframe(&publisher, RtpRouteKind::Video).await);
        let sent = RtpWriteOutcome::from_write(Ok(1));
        assert!(history.observe_write(&packet, 1, &sent, RtpRouteKind::Video, (0, 0)));
        assert!(history.reference_pending, "request not yet confirmed");
        history.reference_pending = false;
        assert!(!history.bind("source", &publisher, &subscriber, 2, 1));
        assert!(!history.reference_pending);
        subscriber
            .transport_generation
            .fetch_add(1, Ordering::Relaxed);
        assert!(history.bind("source", &publisher, &subscriber, 3, 2));
        assert!(history.reference_pending);
        peer.close().await.unwrap();
    }

    #[test]
    fn recovered_ice_rebases_same_ssrc_without_replaying_the_outage() {
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = RtpEndpoint::new(Weak::new());
        let mut history = PacketHistory::new();
        let packet = |seq: u16| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                ssrc: 17,
                sequence_number: seq,
                timestamp: u32::from(seq) * 960,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(history.bind("source", &publisher, &subscriber, 65_535, 1_000));
        let mut first = packet(65_535);
        assert!(history.numbering.map(&mut first, 48_000, 1_000));
        history.record(&first, 1_000, None);
        publisher
            .transport_generation
            .fetch_add(1, Ordering::Relaxed);
        assert!(history.publisher(&subscriber).is_none());
        assert!(history.bind("source", &publisher, &subscriber, 1_600, 33_000));
        let mut resumed = packet(1_600);
        assert!(history.numbering.map(&mut resumed, 48_000, 33_000));
        assert_eq!(resumed.header.sequence_number, 0);
        assert_eq!(
            resumed.header.timestamp,
            first.header.timestamp + 32 * 48_000
        );
        assert!(history.answer_nack(&[65_535], 33_010, 0).0.is_empty());
        assert!(!history.numbering.map(&mut packet(1599), 48_000, 33_020));
        assert!(!history.bind("source", &publisher, &subscriber, 1_602, 33_040));
        let mut gap = packet(1_602);
        assert!(history.numbering.map(&mut gap, 48_000, 33_040));
        assert_eq!(
            gap.header.sequence_number, 2,
            "ordinary packet loss stays visible"
        );
        let mut repair = packet(1_601);
        assert!(history.numbering.map(&mut repair, 48_000, 33_050));
        assert_eq!(repair.header.sequence_number, 1);
        subscriber
            .transport_generation
            .fetch_add(1, Ordering::Relaxed);
        assert!(history.publisher(&subscriber).is_none());
        assert!(history.bind("source", &publisher, &subscriber, 2_900, 59_000));
        let mut next = packet(2_900);
        assert!(history.numbering.map(&mut next, 48_000, 59_000));
        assert_eq!(next.header.sequence_number, 3);
    }

    #[test]
    fn one_way_restart_collapses_only_a_real_outage_on_the_publisher() {
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = RtpEndpoint::new(Weak::new());
        let mut history = PacketHistory::new();
        let packet = |seq| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                ssrc: 33,
                sequence_number: seq,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(history.bind("s", &publisher, &subscriber, 65_500, 1000));
        let mut p = packet(65_500);
        assert!(history.numbering.map(&mut p, 48_000, 1000));
        history.record(&p, 5_000, None);
        subscriber
            .last_ice_restart_ms
            .store(1100, Ordering::Relaxed);
        assert!(!history.bind("s", &publisher, &subscriber, 200, 6000));
        publisher.last_ice_restart_ms.store(1200, Ordering::Relaxed);
        assert!(!history.bind("s", &publisher, &subscriber, 200, 1300));
        assert!(!history.bind("s", &publisher, &subscriber, 65_499, 6000));
        assert!(!history.bind("s", &publisher, &subscriber, 65_502, 6000));
        assert_eq!(history.answer_nack(&[65_500], 6000, 0).0.len(), 1);
        assert!(history.bind("s", &publisher, &subscriber, 200, 6000));
        let mut resumed = packet(200);
        assert!(history.numbering.map(&mut resumed, 48_000, 6000));
        assert_eq!(resumed.header.sequence_number, 65_501);
        assert!(history.answer_nack(&[65_500], 6050, 0).0.is_empty());
        assert!(!history.numbering.map(&mut packet(199), 48_000, 6070));
        assert!(!history.bind("s", &publisher, &subscriber, 300, 9000));
    }

    #[test]
    fn downlink_restart_repairs_current_media_without_replaying_the_outage() {
        let mut history = PacketHistory::new();
        let mut add = |seq, at| {
            let mut packet = webrtc::rtp::packet::Packet::default();
            packet.header.sequence_number = seq;
            history.record(&packet, at, None);
        };
        add(65_534, 1_000);
        add(65_535, 2_500);
        add(0, 4_900);
        add(1, 5_001);
        let all = [65_534, 65_535, 0, 1];
        // Age alone cannot distinguish a network change from ordinary loss.
        assert_eq!(history.answer_nack(&all, 5_050, 0).0.len(), 4);
        let (sent, refresh, counts) = history.answer_nack(&all, 5_100, 5_000);
        assert!(refresh);
        assert_eq!(counts.expired_previous_path, 2);
        assert_eq!(counts.selected, 2);
        assert_eq!(
            sent.iter()
                .map(|p| p.header.sequence_number)
                .collect::<Vec<_>>(),
            vec![0, 1]
        );
        let (sent, refresh, counts) = history.answer_nack(&all, 6_500, 5_000);
        assert!(!refresh, "one keyframe hint per outage");
        assert_eq!(counts.expired_previous_path, 3);
        assert_eq!(counts.selected, 1);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].header.sequence_number, 1);
        let (sent, refresh, counts) = history.answer_nack(&[1], 9_000, 8_500);
        assert!(sent.is_empty() && refresh);
        assert_eq!(counts.expired_previous_path, 1);
    }

    #[test]
    fn history_survives_late_packets_and_flags_unrecoverable() {
        let packet = |seq: u16| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: seq,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut history = PacketHistory::new();
        for seq in 100..110 {
            if seq != 104 {
                history.record(&packet(seq), 800, None);
            }
        }
        // Publisher retransmission of 104 arrives late (older sequence).
        history.record(&packet(104), 900, None);
        history.record(&packet(110), 950, None);
        let (resend, unrecoverable, counts) = history.answer_nack(&[101, 104, 109], 1_000, 0);
        assert_eq!(resend.len(), 3, "late insert must not erase newer packets");
        assert!(!unrecoverable);
        assert_eq!(counts.selected, 3);
        // Same requested media is not counted as another resend.
        let (throttled, _, rejected) = history.answer_nack(&[101, 101], 1_005, 0);
        assert!(throttled.is_empty());
        assert_eq!(rejected.cooldown, 2);
        assert_eq!(rejected.selected, 0);
        let flow = RepairFlow::default();
        flow.record_selection(counts);
        flow.record_selection(rejected);
        flow.record_write(true, 180);
        flow.record_write(false, 220);
        let snapshot = flow.snapshot();
        assert_eq!(snapshot.selected, 3);
        assert_eq!(snapshot.cooldown, 2);
        assert_eq!(snapshot.written, 1);
        assert_eq!(snapshot.written_rtp_bytes, 180);
        assert_eq!(snapshot.write_failures, 1);
        // Proven padding gap: never tracked, never a keyframe.
        history.mark_padding_gap(300, 2);
        assert_eq!(history.answer_nack(&[300, 301], 3_000, 0).2.padding, 2);
        assert!(
            !history
                .answer_nack(&[300, 301], 3_000 + RTP_UNRECOVERABLE_AFTER_MS, 0)
                .1
        );
        assert_eq!(vp8_picture_id(&[0x90, 0x80, 0x81, 0x02]), Some(0x0102));
        assert_eq!(vp8_picture_id(&[0x90, 0x80, 0x05]), Some(5));
        // Never-forwarded packet: keyframe only after the grace period.
        let (_, refresh, missing) = history.answer_nack(&[200], 2_000, 0);
        assert!(!refresh);
        assert_eq!(missing.history_miss, 1);
        assert!(
            history
                .answer_nack(&[200], 2_000 + RTP_UNRECOVERABLE_AFTER_MS, 0)
                .1
        );
    }

    #[test]
    fn current_egress_bracket_spends_existing_video_repair_budget_before_nack() {
        let packet = |seq| {
            let mut p = webrtc::rtp::packet::Packet::default();
            p.header.sequence_number = seq;
            p.payload = bytes::Bytes::from_static(&[0x10, 0x11]);
            p
        };
        let epoch = (7, 9);
        for mode in [
            "current",
            "wrong-epoch",
            "untransmitted",
            "missing-predecessor",
            "too-old",
            "padding",
        ] {
            let mut h = PacketHistory::new();
            h.media_egress_epoch = Some(epoch);
            h.note_nack_epoch(epoch);
            let missing = u16::MAX;
            if mode != "missing-predecessor" {
                h.record(&packet(missing - 1), 1000, Some(epoch));
            }
            if mode == "padding" {
                h.mark_padding_gap(missing, 1);
            }
            h.record(
                &packet(0),
                1020,
                match mode {
                    "wrong-epoch" => Some((7, 8)),
                    "untransmitted" => None,
                    _ => Some(epoch),
                },
            );
            let now = if mode == "too-old" { 2500 } else { 1320 };
            assert!(!h.answer_nack(&[missing], now, 0).1, "{mode}");
            if mode == "padding" {
                assert!(h.repair_deadline(epoch).is_none());
                continue;
            }
            let expected = if mode == "current" {
                1020 + RTP_UNRECOVERABLE_AFTER_MS
            } else {
                now + RTP_UNRECOVERABLE_AFTER_MS
            };
            assert_eq!(h.repair_deadline(epoch), Some(expected), "{mode}");
            assert!(h.answer_nack(&[missing], expected, 0).1, "{mode}");
            // An unchanged NACK cannot cause a storm of keyframe requests
            // from the same old successor timestamp.
            assert!(!h.answer_nack(&[missing], expected + 1, 0).1);
            assert!(h.repair_deadline(epoch).is_none());
            h.record(&packet(missing), expected + 2, Some(epoch));
            assert_eq!(h.answer_nack(&[missing], expected + 30, 0).0.len(), 1);
        }
    }

    #[test]
    fn unrepeated_nack_matures_only_on_real_video_egress_and_late_packet_cancels() {
        let packet = |seq| {
            let mut p = webrtc::rtp::packet::Packet::default();
            p.header.sequence_number = seq;
            p.payload = bytes::Bytes::from_static(&[0x10, 0x11]);
            p
        };
        let success = RtpWriteOutcome::from_write(Ok(1));
        let unbound = RtpWriteOutcome::from_write(Ok(0));
        let mut history = PacketHistory::new();
        assert!(!history.answer_nack(&[12], 1_000, 0).1);
        assert!(!history.observe_write(&packet(13), 1_100, &success, RtpRouteKind::Video, (0, 0)));
        let expires = 1_000 + RTP_UNRECOVERABLE_AFTER_MS;
        assert!(!history.observe_write(
            &packet(14),
            expires,
            &unbound,
            RtpRouteKind::Video,
            (0, 0)
        ));
        assert!(history.missing.contains_key(&12));
        let padding = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: 14,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(!history.observe_write(&padding, expires, &success, RtpRouteKind::Video, (0, 0)));
        assert!(
            history.missing.contains_key(&12),
            "padding cannot consume reference recovery"
        );
        assert!(history.observe_write(
            &packet(15),
            expires + 1,
            &success,
            RtpRouteKind::Video,
            (0, 0)
        ));
        assert!(history.reference_pending);
        assert!(history.missing.is_empty());
        // A failed/throttled PLI does not clear pending; next true egress retries.
        assert!(history.observe_write(
            &packet(16),
            expires + 2,
            &success,
            RtpRouteKind::Video,
            (0, 0)
        ));
        history.reference_pending = false;
        assert!(!history.observe_write(
            &packet(17),
            expires + 3,
            &success,
            RtpRouteKind::Video,
            (0, 0)
        ));
        let mut late = PacketHistory::new();
        assert!(!late.answer_nack(&[12], 1_000, 0).1);
        assert!(!late.observe_write(&packet(12), expires, &success, RtpRouteKind::Video, (0, 0)));
        assert!(late.missing.is_empty());
        let mut audio = PacketHistory::new();
        assert!(!audio.answer_nack(&[12], 1_000, 0).1);
        assert!(!audio.observe_write(&packet(13), expires, &success, RtpRouteKind::Audio, (0, 0)));
        assert!(!audio.reference_pending);
    }

    #[test]
    fn video_repair_deadline_without_second_nack_or_egress_is_exact_leg_scoped() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("timer-repair-source");
        let target = id("timer-repair-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        let admit = || {
            set_rtp_routes(
                &source,
                None,
                Some(vec![target.clone()]),
                Some(vec![target.clone()]),
                Some(Arc::new(|_| true)),
            );
        };
        admit();
        let kind = RtpRouteKind::Video;
        let epoch = publisher.feedback_epochs(&subscriber);
        let history = subscriber.outbound(kind).0;
        let first = 1000;
        let due = first + RTP_UNRECOVERABLE_AFTER_MS;
        {
            let mut h = history.lock().unwrap();
            h.bind(&src, &publisher, &subscriber, 12, first);
            h.reference_pending = false;
            h.note_nack_epoch(epoch);
            assert!(!h.answer_nack(&[12], first, 0).1);
        }
        // A logically bound track alone does not establish real egress.
        assert_eq!(video_repair_deadline(&dst, &subscriber, kind), None);
        assert!(take_due_video_repair(&dst, &subscriber, kind, due).is_none());
        history.lock().unwrap().media_egress_epoch = Some(epoch);
        assert_eq!(video_repair_deadline(&dst, &subscriber, kind), Some(due));
        assert!(take_due_video_repair(&dst, &subscriber, kind, due - 1).is_none());
        // No subsequent NACK or RTP write: the original gap still matures.
        let repair = take_due_video_repair(&dst, &subscriber, kind, due).unwrap();
        assert_eq!(repair.source, src);
        assert!(Arc::ptr_eq(&repair.owner, &publisher));
        assert_eq!(repair.stamp.epoch, epoch);
        assert!(history.lock().unwrap().reference_pending);
        assert!(take_due_video_repair(&dst, &subscriber, kind, due + 1).is_none());
        assert!(take_due_video_repair(&dst, &subscriber, RtpRouteKind::Audio, due).is_none());
        assert!(take_due_video_repair(&dst, &subscriber, RtpRouteKind::Screen, due).is_none());

        // Exact late packet cancels the scheduled expiry, even without
        // another subscriber report. Known padding behaves identically.
        let next = due + 10;
        {
            let mut h = history.lock().unwrap();
            h.reference_pending = false;
            assert!(!h.answer_nack(&[20, 21], next, 0).1);
            let mut packet = webrtc::rtp::packet::Packet::default();
            packet.header.sequence_number = 20;
            h.record(&packet, next + 1, None);
            h.mark_padding_gap(21, 1);
        }
        assert!(
            take_due_video_repair(&dst, &subscriber, kind, next + RTP_UNRECOVERABLE_AFTER_MS)
                .is_none()
        );
        assert!(!history.lock().unwrap().reference_pending);

        // Route withdrawal / in-place restart invalidates queued evidence.
        {
            let mut h = history.lock().unwrap();
            assert!(!h.answer_nack(&[22], next, 0).1);
        }
        set_rtp_routes(&source, None, None, None, None);
        assert!(
            take_due_video_repair(&dst, &subscriber, kind, next + RTP_UNRECOVERABLE_AFTER_MS)
                .is_none()
        );
        admit();
        subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
        assert!(
            take_due_video_repair(&dst, &subscriber, kind, next + RTP_UNRECOVERABLE_AFTER_MS)
                .is_none()
        );
        {
            let mut h = history.lock().unwrap();
            let current = publisher.feedback_epochs(&subscriber);
            h.note_nack_epoch(current);
            assert!(h.missing.is_empty());
            h.media_egress_epoch = Some(current);
            assert!(!h.answer_nack(&[23], next, 0).1);
        }
        assert_eq!(
            video_repair_deadline(&dst, &subscriber, kind),
            Some(next + RTP_UNRECOVERABLE_AFTER_MS)
        );
        // Replacing an endpoint with the same logical ID cannot inherit a pending repair.
        HUB.lock()
            .unwrap()
            .insert(dst.clone(), Arc::new(RtpEndpoint::new(Weak::new())));
        assert!(
            take_due_video_repair(&dst, &subscriber, kind, next + RTP_UNRECOVERABLE_AFTER_MS)
                .is_none()
        );
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[tokio::test]
    async fn stale_egress_completion_cannot_refresh_repair_history_after_in_place_restart() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("egress-epoch-source");
        let target = id("egress-epoch-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        set_rtp_routes(
            &source,
            None,
            Some(vec![target]),
            None,
            Some(Arc::new(|_| true)),
        );
        let kind = RtpRouteKind::Video;
        let epoch = publisher.feedback_epochs(&subscriber);
        let generations = publisher.leg_generations(&subscriber);
        let history = subscriber.outbound(kind).0;
        {
            let mut h = history.lock().unwrap();
            h.bind(&src, &publisher, &subscriber, 20, now_ms());
            h.reference_pending = false;
        }
        // Same peer, route and sequence space. Only the feedback epoch changes
        // while the first write is awaiting the old transport.
        subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
        let current = publisher.feedback_epochs(&subscriber);
        assert_ne!(current, epoch);
        assert_eq!(publisher.leg_generations(&subscriber), generations);
        assert!(!repair_epoch_current(
            &publisher,
            &subscriber,
            generations,
            epoch
        ));
        assert!(repair_epoch_current(
            &publisher,
            &subscriber,
            generations,
            current
        ));
        let packet = |seq| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: seq,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x10, 0x11]),
        };
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            test_leg_stamp(&subscriber, kind, generations, epoch),
            &packet(20),
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
        assert!(
            history.lock().unwrap().slots[20].is_none(),
            "late old-path completion must not renew retransmission age"
        );
        assert!(history.lock().unwrap().media_egress_epoch.is_none());
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            test_leg_stamp(&subscriber, kind, generations, current),
            &packet(21),
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
        assert_eq!(history.lock().unwrap().media_egress_epoch, Some(current));
        assert!(history.lock().unwrap().slots[21].is_some());
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[tokio::test]
    async fn pending_rtcp_read_stays_alive_while_video_repair_deadline_fires() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("timer-repair-read-source");
        let target = id("timer-repair-read-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        set_rtp_routes(
            &source,
            None,
            Some(vec![target]),
            None,
            Some(Arc::new(|_| true)),
        );
        let kind = RtpRouteKind::Video;
        let epoch = publisher.feedback_epochs(&subscriber);
        let generations = publisher.leg_generations(&subscriber);
        let history = subscriber.outbound(kind).0;
        {
            let mut h = history.lock().unwrap();
            h.bind(&src, &publisher, &subscriber, 12, now_ms());
            h.reference_pending = false;
        }
        // Exercise the real egress-completion owner, not a fake timer flag.
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: 13,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x10, 0x11]),
        };
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            test_leg_stamp(&subscriber, kind, generations, epoch),
            &packet,
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
        {
            let mut h = history.lock().unwrap();
            h.note_nack_epoch(epoch);
            assert!(!h.answer_nack(&[12], now_ms(), 0).1);
        }
        assert!(video_repair_deadline(&dst, &subscriber, kind).is_some());
        // The modeled RTCP receive remains blocked for longer than the
        // repair grace period. No subsequent media or feedback is sent.
        let weak = Arc::downgrade(&subscriber);
        let (tx, rx) = tokio::sync::oneshot::channel::<u32>();
        let read = receive_with_video_repair(rx, &dst, &weak, kind);
        tokio::pin!(read);
        tokio::select! {
            result = &mut read => panic!("read finished early: {result:?}"),
            result = tokio::time::timeout(Duration::from_millis(850), async {
                loop {
                    if history.lock().unwrap().missing.is_empty() { break; }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }) => result.expect("repair deadline did not mature"),
        }
        {
            let h = history.lock().unwrap();
            assert!(
                h.missing.is_empty(),
                "deadline must mature without new packets"
            );
            assert!(h.reference_pending, "failed PLI remains pending");
        }
        assert!(
            tx.send(17).is_ok(),
            "timer did not cancel the original receive"
        );
        assert_eq!(read.await.unwrap().unwrap(), 17);
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[test]
    fn vp8_descriptor_offsets() {
        // S=1, PartID=0, no extension: payload starts at 1.
        assert_eq!(vp8_frame_start_payload_offset(&[0x10, 0xaa]), Some(1));
        // X=1, I=1 with 15-bit picture id: 1 + 1 + 2.
        assert_eq!(
            vp8_frame_start_payload_offset(&[0x90, 0x80, 0x81, 0x02, 0xaa]),
            Some(4)
        );
        // Continuation packet (S=0) is not a frame start.
        assert_eq!(vp8_frame_start_payload_offset(&[0x00, 0xaa]), None);
        let mut sealed = vec![0x10, 0x01, 0x02, 0x03];
        sealed.extend_from_slice(UCR_SEALED_FRAME_MAGIC);
        let before = RTP_VIDEO_FRAME_STARTS_SEALED.load(Ordering::Relaxed);
        observe_sealed_payload(RtpRouteKind::Video, &sealed);
        assert!(RTP_VIDEO_FRAME_STARTS_SEALED.load(Ordering::Relaxed) > before);
    }

    #[test]
    fn repairs_only_reach_the_named_subscriber_stream() {
        use rtcp::payload_feedbacks::full_intra_request::FirEntry;
        let nack = TransportLayerNack {
            media_ssrc: 7,
            ..Default::default()
        };
        let pli = PictureLossIndication {
            sender_ssrc: 1,
            media_ssrc: 8,
        };
        let fir = FullIntraRequest {
            sender_ssrc: 1,
            media_ssrc: 0,
            fir: vec![FirEntry {
                ssrc: 8,
                sequence_number: 1,
            }],
        };
        let audio = RtpRouteKind::Audio;
        let video = RtpRouteKind::Video;
        assert!(repair_for_stream(&nack, audio, 7));
        assert!(!repair_for_stream(&nack, video, 8));
        assert!(!repair_for_stream(&pli, audio, 8));
        assert!(!repair_for_stream(&pli, video, 7));
        assert!(repair_for_stream(&pli, video, 8));
        assert!(!repair_for_stream(&fir, video, 0));
        assert!(!repair_for_stream(&fir, video, 7));
        assert!(repair_for_stream(&fir, video, 8));
    }

    #[test]
    fn keyframe_requests_share_one_interval_from_startup() {
        let last = AtomicU64::new(0);
        assert!(reserve_keyframe(&last, 0));
        assert!(!reserve_keyframe(&last, 0));
        assert!(!reserve_keyframe(&last, RTP_PLI_INTERVAL_MS - 1));
        assert!(reserve_keyframe(&last, RTP_PLI_INTERVAL_MS + 1));
        assert!(!reserve_keyframe(&last, RTP_PLI_INTERVAL_MS + 2));
    }

    #[tokio::test]
    async fn stale_subscriber_keyframe_requests_do_not_follow_replacement_routes() {
        use webrtc::peer_connection::configuration::RTCConfiguration;

        let session = |name| SessionId::from_opaque(ucr_model::OpaqueId::new(name).unwrap());
        let camera = session("r15-pli-camera");
        let screen = session("r15-pli-screen");
        let viewer = session("r15-pli-viewer");
        let api = webrtc::api::APIBuilder::new().build();
        let old_peer = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let new_peer = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let old_viewer = Arc::new(RtpEndpoint::new(Arc::downgrade(&old_peer)));
        let new_viewer = Arc::new(RtpEndpoint::new(Arc::downgrade(&new_peer)));
        let source_peer = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let camera_publisher = Arc::new(RtpEndpoint::new(Arc::downgrade(&source_peer)));
        camera_publisher.video_feedback.bind(7);
        let screen_publisher = Arc::new(RtpEndpoint::new(Arc::downgrade(&source_peer)));
        // This peer publishes both kinds, but only its screen is now routed.
        screen_publisher.video_feedback.bind(8);
        screen_publisher.screen_feedback.bind(19);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(key(&camera), Arc::clone(&camera_publisher));
            hub.insert(key(&screen), Arc::clone(&screen_publisher));
            hub.insert(key(&viewer), Arc::clone(&old_viewer));
        }
        let charge: RtpBandwidthCharge = Arc::new(|_| true);
        let target = || Some(vec![viewer.clone()]);
        set_rtp_routes(&screen, None, target(), target(), Some(charge.clone()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(key(&viewer), Arc::clone(&new_viewer));
        }
        set_rtp_routes(&screen, None, None, target(), Some(charge.clone()));
        set_rtp_routes(&camera, None, target(), None, Some(charge.clone()));

        // Both existing feedback entry points must reject the retired viewer
        // even though the same session key has current, authorized routes.
        request_subscriber_keyframe(&viewer, &old_peer).await;
        relay_keyframe_request_to_publishers_of(&key(&viewer), &old_viewer, RtpRouteKind::Screen)
            .await;
        let stamp = |t: &AtomicU64| t.load(Ordering::Relaxed);
        assert_eq!(stamp(&camera_publisher.next_pli_ms), 0);
        assert_eq!(stamp(&screen_publisher.next_screen_pli_ms), 0);

        request_subscriber_keyframe(&viewer, &new_peer).await;
        assert_ne!(stamp(&camera_publisher.next_pli_ms), 0);
        assert_eq!(stamp(&screen_publisher.next_pli_ms), 0);
        assert_eq!(stamp(&screen_publisher.next_screen_pli_ms), 0);
        relay_keyframe_request_to_publishers_of(&key(&viewer), &new_viewer, RtpRouteKind::Screen)
            .await;
        assert_ne!(stamp(&screen_publisher.next_screen_pli_ms), 0);
        assert_eq!(stamp(&screen_publisher.next_pli_ms), 0);

        // A live peer cannot act on a revoked camera route either.
        set_rtp_routes(&camera, None, None, None, Some(charge));
        camera_publisher.next_pli_ms.store(0, Ordering::Relaxed);
        request_subscriber_keyframe(&viewer, &new_peer).await;
        assert_eq!(stamp(&camera_publisher.next_pli_ms), 0);
        {
            let mut hub = HUB.lock().unwrap();
            for id in [key(&camera), key(&screen), key(&viewer)] {
                hub.remove(&id);
                invalidate_routes(&id);
            }
        }
        source_peer.close().await.unwrap();
        old_peer.close().await.unwrap();
        new_peer.close().await.unwrap();
    }

    #[test]
    fn subscriber_loss_is_scoped_to_the_published_stream() {
        use webrtc::util::{Marshal as _, Unmarshal as _};
        // RR and SR (sendrecv subscriber) report blocks both carry the leg loss.
        let rr: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(ReceiverReport {
            ssrc: 7,
            reports: vec![
                ReceptionReport {
                    ssrc: 1,
                    fraction_lost: 5,
                    ..Default::default()
                },
                ReceptionReport {
                    ssrc: 2,
                    fraction_lost: 13,
                    ..Default::default()
                },
            ],
            profile_extensions: bytes::Bytes::new(),
        });
        let sr: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(SenderReport {
            ssrc: 8,
            reports: vec![ReceptionReport {
                ssrc: 1,
                fraction_lost: 9,
                ..Default::default()
            }],
            ..Default::default()
        });
        let pli: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(PictureLossIndication {
            sender_ssrc: 0,
            media_ssrc: 1,
        });
        let compound = [rr];
        assert_eq!(stream_loss_report(&compound, 1).map(|x| x.0), Some(5));
        assert_eq!(stream_loss_report(&compound, 2).map(|x| x.0), Some(13));
        assert_eq!(stream_loss_report(&compound, 3).map(|x| x.0), None);
        assert_eq!(stream_loss_report(&compound, 0).map(|x| x.0), None);
        assert_eq!(
            stream_loss_report(std::slice::from_ref(&sr), 1).map(|x| x.0),
            Some(9)
        );
        assert_eq!(
            stream_loss_report(&[compound[0].clone(), sr.clone(), sr], 1).map(|x| x.0),
            Some(9),
            "repeated RR/SR blocks in one batch contribute one maximum, not a sum"
        );
        assert_eq!(stream_loss_report(&[pli], 1).map(|x| x.0), None);

        // Worst fresh subscriber governs; zero/expired reports relay nothing.
        let mut loss = SubscriberLoss::default();
        assert_eq!(loss.take_worst(1_000), None);
        loss.record("a", (0, false), 1_000, Weak::new(), UNBOUND_TEST_STAMP);
        assert_eq!(loss.take_worst(1_000), None);
        loss.record("b", (6, false), 1_000, Weak::new(), UNBOUND_TEST_STAMP); // ~2.3 % on subscriber b's downlink
        loss.record("c", (3, false), 2_000, Weak::new(), UNBOUND_TEST_STAMP);
        assert_eq!(loss.take_worst(2_000), Some(6));
        assert_eq!(loss.take_worst(2_250), None, "never replay one sample");
        loss.record("b", (6, false), 2_500, Weak::new(), UNBOUND_TEST_STAMP);
        loss.record("c", (3, false), 2_500, Weak::new(), UNBOUND_TEST_STAMP);
        loss.record("b", (0, false), 3_000, Weak::new(), UNBOUND_TEST_STAMP);
        assert_eq!(loss.take_worst(3_000), Some(3));
        loss.record("c", (3, false), 2_000, Weak::new(), UNBOUND_TEST_STAMP);
        assert_eq!(
            loss.take_worst(2_000 + RTP_LOSS_REPORT_TTL_MS),
            None,
            "stale reports expire"
        );
        loss.record("c", (3, false), 20_000, Weak::new(), UNBOUND_TEST_STAMP);
        loss.record("d", (1, false), 50_000, Weak::new(), UNBOUND_TEST_STAMP);
        assert_eq!(loss.reports.len(), 1, "expired subscribers are pruned");

        // The relayed report addresses the publisher's own audio SSRC and
        // round-trips through the RTCP wire format.
        let report = loss_feedback_report(0xABCD_0001, 0x0002_0010, 6);
        let wire = report.marshal().expect("marshal");
        let parsed = ReceiverReport::unmarshal(&mut wire.clone()).expect("unmarshal");
        assert_eq!(parsed.reports.len(), 1);
        assert_eq!(parsed.reports[0].ssrc, 0xABCD_0001);
        assert_eq!(parsed.reports[0].fraction_lost, 6);
        assert_eq!(parsed.reports[0].last_sequence_number, 0x0002_0010);
    }

    #[tokio::test]
    async fn failed_ice_keeps_the_endpoint_but_requires_fresh_routes_in_both_directions() {
        use RTCPeerConnectionState::{Closed, Connected, Failed};
        use webrtc::{api::APIBuilder, peer_connection::configuration::RTCConfiguration};

        let api = APIBuilder::new().build();
        let peer = || api.new_peer_connection(RTCConfiguration::default());
        let old = Arc::new(peer().await.unwrap());
        let new = Arc::new(peer().await.unwrap());
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let a = id("handover-publisher");
        let b = id("handover-subscriber");
        let first = Arc::new(RtpEndpoint::new(Arc::downgrade(&old)));
        let other = Arc::new(RtpEndpoint::new(Weak::new()));
        let insert = |peer: &Arc<RtpEndpoint>| {
            let mut hub = HUB.lock().unwrap();
            hub.insert(key(&a), Arc::clone(peer));
            hub.insert(key(&b), Arc::clone(&other));
        };
        let admit = || {
            for (source, target) in [(&a, &b), (&b, &a)] {
                let recipients = Some(vec![target.clone()]);
                set_rtp_routes(
                    source,
                    recipients.clone(),
                    recipients,
                    None,
                    Some(Arc::new(|_| true)),
                );
            }
        };
        let expect_routes = |count: usize| {
            for source in [&a, &b] {
                let owner = HUB.lock().unwrap().get(&key(source)).cloned();
                if let Some(owner) = owner {
                    assert_eq!(receipt_allowed(&key(source), &owner), count == 1);
                }
                for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
                    assert_eq!(resolve_routes(source, kind).len(), count);
                }
            }
        };
        insert(&first);
        admit();
        expect_routes(1);
        update_endpoint_transport(&key(&a), &first, Failed);
        assert!(endpoint_is_current(&key(&a), &first));
        expect_routes(0);
        admit();
        expect_routes(0);
        update_endpoint_transport(&key(&a), &first, Connected);
        expect_routes(0);
        admit();
        expect_routes(1);
        let replacement = Arc::new(RtpEndpoint::new(Arc::downgrade(&new)));
        insert(&replacement);
        assert!(!receipt_allowed(&key(&a), &first));
        expect_routes(0);
        admit();
        for state in [Failed, Connected, Closed] {
            update_endpoint_transport(&key(&a), &first, state);
            expect_routes(1);
        }
        retire_rtp_peer(&key(&a), &old);
        expect_routes(1);
        retire_rtp_peer(&key(&a), &new);
        admit();
        expect_routes(0);
        update_endpoint_transport(&key(&a), &replacement, Connected);
        assert!(!endpoint_is_current(&key(&a), &replacement));
        expect_routes(0);
        update_endpoint_transport(&key(&b), &other, Closed);
        assert!(!ROUTES.lock().unwrap().contains_key(&key(&a)));
        assert!(!ROUTES.lock().unwrap().contains_key(&key(&b)));
        old.close().await.unwrap();
        new.close().await.unwrap();
    }

    #[test]
    fn queued_loss_requires_the_same_authorized_subscriber_at_flush() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("rtp-feedback-source");
        let target = id("rtp-feedback-target");
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        let video = RtpRouteKind::Video;
        publisher.video_feedback.bind(171);
        publisher.video_feedback.observe_sequence(349);
        let src = key(&source);
        let dst = key(&target);
        let history = &subscriber.video_history;
        history
            .lock()
            .unwrap()
            .bind(&src, &publisher, &subscriber, 1, 0);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), Arc::clone(&publisher));
            hub.insert(dst.clone(), Arc::clone(&subscriber));
        }
        let admit = || {
            let targets = Some(vec![target.clone()]);
            set_rtp_routes(&source, None, targets, None, Some(Arc::new(|_| true)));
        };
        let sequence = std::cell::Cell::new(1);
        let queue = || {
            let current = sequence.get();
            sequence.set(current + 1);
            record_subscriber_loss(&dst, &subscriber, video, 12, current);
        };
        let flush = || take_feedback(&src, &publisher, video);
        admit();
        queue();
        assert!(take_feedback(&src, &publisher, RtpRouteKind::Audio).is_none());
        let rr = flush().unwrap();
        assert_eq!(rr.reports[0].ssrc, 171);
        assert_eq!(rr.reports[0].last_sequence_number, 349);
        assert_eq!(rr.reports[0].fraction_lost, 12);
        assert!(flush().is_none());

        for endpoint in [&publisher, &subscriber] {
            queue();
            endpoint
                .transport_generation
                .fetch_add(1, Ordering::Relaxed);
            admit();
            assert!(
                flush().is_none(),
                "prior transport loss must not reach recovered camera"
            );
            history
                .lock()
                .unwrap()
                .bind(&src, &publisher, &subscriber, 20, now_ms());
            queue();
            assert_eq!(flush().unwrap().reports[0].fraction_lost, 12);
        }
        queue();
        set_rtp_routes(&source, None, None, None, None);
        assert!(flush().is_none());
        admit();
        queue();
        let replacement = Arc::new(RtpEndpoint::new(Weak::new()));
        HUB.lock().unwrap().insert(dst.clone(), replacement);
        admit();
        assert!(flush().is_none());
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[tokio::test]
    async fn proactive_video_requires_eligible_vp8_and_recent_restart() {
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        let protect = |kind, payload: &[u8], now| {
            should_proactively_protect_video(
                kind,
                ("src", &publisher),
                ("dst", &subscriber),
                payload,
                now,
            )
        };
        let video = RtpRouteKind::Video;
        let mut frame = vec![1; 951];
        frame[0] = 0x10;
        assert!(!protect(video, &frame[..750], 1000));
        subscriber
            .last_ice_restart_ms
            .store(1000, Ordering::Relaxed);
        assert!(protect(video, &frame[..750], 7000));
        assert!(!protect(video, &frame[..750], 7001));
        assert!(!protect(video, &frame[..751], 1000));
        frame[1] = 0;
        assert!(protect(video, &frame[..950], 1000));
        assert!(!protect(video, &frame, 1000));
        assert!(!protect(video, &[], 1000));
        frame[0] = 0; // VP8 continuation (S=0).
        assert!(protect(video, &frame[..750], 7000));
        assert!(!protect(video, &frame[..750], 7001));
        assert!(!protect(video, &frame[..751], 1000));
        assert!(!protect(RtpRouteKind::Screen, &frame[..750], 1000));
        assert!(!protect(RtpRouteKind::Audio, &frame[..750], 1000));
    }

    #[tokio::test]
    async fn proactive_video_uses_only_fresh_loss_for_the_selected_subscriber() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("proactive-loss-source");
        let target = id("proactive-loss-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        let kind = RtpRouteKind::Video;
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            Some(vec![target.clone()]),
            None,
            Some(Arc::new(|_| true)),
        );
        let protect = |now| {
            should_proactively_protect_video(
                kind,
                (&src, &publisher),
                (&dst, &subscriber),
                &[0, 1],
                now,
            )
        };
        for (stream, threshold) in [(RtpRouteKind::Video, 5), (RtpRouteKind::Audio, 8)] {
            let stamp = {
                let mut history = subscriber.outbound(stream).0.lock().unwrap();
                history.bind(&src, &publisher, &subscriber, 100, 1000);
                history.stamp(&publisher, &subscriber)
            };
            let feedback = &publisher.feedback(stream).loss;
            let record = |fraction, owner| {
                feedback
                    .lock()
                    .unwrap()
                    .record(&dst, (fraction, true), 1000, owner, stamp);
            };
            record(threshold - 1, Arc::downgrade(&subscriber));
            assert!(!protect(1000));
            record(threshold, Arc::downgrade(&publisher));
            assert!(!protect(1000));
            record(threshold, Arc::downgrade(&subscriber));
            assert!(protect(1000));
            assert!(!protect(1000 + RTP_LOSS_REPORT_TTL_MS));
            assert_eq!(feedback.lock().unwrap().take_worst(1000), Some(threshold));
            subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
            assert!(!protect(1000));
        }
        set_rtp_routes(&source, None, None, None, None);
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[tokio::test]
    async fn video_interval_counts_the_actual_subscriber_packets_once_on_current_egress() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("video-interval-source");
        let target = id("video-interval-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        let kind = RtpRouteKind::Video;
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            Some(vec![target.clone()]),
            None,
            Some(Arc::new(|_| true)),
        );
        publisher.video_feedback.bind(17);
        publisher.video_feedback.observe_sequence(349);
        {
            let mut history = subscriber.video_history.lock().unwrap();
            history.bind(&src, &publisher, &subscriber, 100, 1_000);
            history.reference_pending = false;
        }
        let generations = publisher.leg_generations(&subscriber);
        let epoch = publisher.feedback_epochs(&subscriber);
        for sequence in [100, 105, 110, 115, 120, 125] {
            let packet = webrtc::rtp::packet::Packet {
                header: webrtc::rtp::header::Header {
                    sequence_number: sequence,
                    ..Default::default()
                },
                payload: bytes::Bytes::from_static(&[0x10, 0x11]),
            };
            record_subscriber_egress(
                (&src, &publisher),
                (&dst, &subscriber),
                kind,
                test_leg_stamp(&subscriber, kind, generations, epoch),
                &packet,
                &RtpWriteOutcome::from_write(Ok(1)),
            )
            .await;
        }
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 100, Some(12));
        assert!(
            direct_video_observation(&src, &publisher, now_ms()).is_none(),
            "first report has no denominator"
        );
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 105, Some(13));
        let one = direct_video_observation(&src, &publisher, now_ms()).unwrap();
        assert_eq!((one.expected, one.lost, one.fraction), (5, 1, 51));
        let synthetic = take_feedback(&src, &publisher, kind).unwrap();
        assert_eq!(
            synthetic.reports[0].total_lost, 0,
            "legacy RR is NOT the subscriber cumulative loss"
        );
        assert_eq!(
            direct_video_observation(&src, &publisher, now_ms())
                .unwrap()
                .serial,
            one.serial
        );
        assert!(
            take_feedback(&src, &publisher, kind).is_none(),
            "legacy relay not replayed"
        );
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 105, Some(14));
        assert_eq!(
            direct_video_observation(&src, &publisher, now_ms())
                .unwrap()
                .serial,
            one.serial,
            "same sequence cannot change proof"
        );
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 110, Some(15));
        assert!(
            direct_video_observation(&src, &publisher, now_ms()).is_none(),
            "fraction and cumulative delta disagree"
        );
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 102, 115, Some(17));
        assert_eq!(
            direct_video_observation(&src, &publisher, now_ms())
                .unwrap()
                .lost,
            2
        );
        // An in-place restart cannot carry the old interval or issue a
        // new observation ending on the retired path.
        subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 120, Some(18));
        assert!(direct_video_observation(&src, &publisher, now_ms()).is_none());
        set_rtp_routes(&source, None, None, None, None);
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[test]
    fn video_padding_classification_requires_actual_extended_current_egress() {
        let kind = RtpRouteKind::Video;
        let epoch = (7, 9);
        let packet = |seq, media| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: seq,
                ..Default::default()
            },
            payload: if media {
                bytes::Bytes::from_static(&[0x10, 0x11])
            } else {
                bytes::Bytes::new()
            },
        };
        for mode in [
            "wrap",
            "zero",
            "failed-write",
            "unknown",
            "mixed",
            "wrong-cycle",
            "old-epoch",
            "inconsistent-counter",
        ] {
            let mut history = PacketHistory::new();
            history.record(&packet(65534, true), 1_000, Some(epoch));
            history.record(&packet(65535, false), 1_020, Some(epoch));
            if mode != "unknown" {
                history.record(
                    &packet(0, mode == "mixed"),
                    1_040,
                    if mode == "failed-write" {
                        None
                    } else {
                        Some(epoch)
                    },
                );
            }
            history.record(&packet(1, false), 1_060, Some(epoch));
            let offset = if mode == "wrong-cycle" { 65536 } else { 0 };
            let old_epoch = if mode == "old-epoch" { (7, 8) } else { epoch };
            assert!(
                history
                    .receiver_loss_interval(65534 + offset, Some(3), 0, old_epoch, kind)
                    .is_none()
            );
            let result = history.receiver_loss_interval(
                65537 + offset,
                Some(if mode == "zero" { 3 } else { 4 }),
                if mode == "zero" {
                    0
                } else if mode == "inconsistent-counter" {
                    40
                } else {
                    85
                },
                epoch,
                kind,
            );
            assert_eq!(
                matches!(result, Some(ReceiverLossObservation::PaddingOnly)),
                matches!(mode, "wrap" | "zero"),
                "{mode}"
            );
        }
        // A rebind/reset with continuous subscriber numbering keeps the
        // extended sequence space; stale previous cycle cannot be relayed as proof.
        let mut history = PacketHistory::new();
        history.record(&packet(65535, false), 1_000, Some(epoch));
        history.reset_keep_numbering();
        history.record(&packet(0, false), 1_020, Some(epoch));
        assert_eq!(
            history.reported_packet(65536).unwrap().extended_sequence,
            65536
        );
    }

    #[tokio::test]
    async fn padding_only_video_reports_do_not_renew_a_real_picture_loss_observation() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("video-padding-interval-source");
        let target = id("video-padding-interval-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        let kind = RtpRouteKind::Video;
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            Some(vec![target.clone()]),
            None,
            Some(Arc::new(|_| true)),
        );
        publisher.video_feedback.bind(17);
        publisher.video_feedback.observe_sequence(349);
        subscriber
            .video_history
            .lock()
            .unwrap()
            .bind(&src, &publisher, &subscriber, 100, 1_000);
        let generations = publisher.leg_generations(&subscriber);
        let epoch = publisher.feedback_epochs(&subscriber);
        for sequence in 100..=125_u16 {
            // Genuine media through 105, then actual outgoing no-media padding.
            // At 116 and 121 deliberately mix an actual picture into the interval.
            let media = sequence <= 105 || sequence == 116 || sequence == 121;
            if sequence == 123 {
                continue;
            } // unknown/unwritten packet must stay conservative
            let packet = webrtc::rtp::packet::Packet {
                header: webrtc::rtp::header::Header {
                    sequence_number: sequence,
                    ..Default::default()
                },
                payload: if media {
                    bytes::Bytes::from_static(&[0x10, 0x11])
                } else {
                    bytes::Bytes::new()
                },
            };
            record_subscriber_egress(
                (&src, &publisher),
                (&dst, &subscriber),
                kind,
                test_leg_stamp(&subscriber, kind, generations, epoch),
                &packet,
                &RtpWriteOutcome::from_write(Ok(1)),
            )
            .await;
        }
        let report = |fraction, seq, total| {
            record_subscriber_loss_with_total(&dst, &subscriber, kind, fraction, seq, Some(total));
        };
        report(0, 100, 0);
        report(51, 105, 1);
        let real = direct_video_observation(&src, &publisher, now_ms()).unwrap();
        assert_eq!(real.lost, 1);
        assert_eq!(
            take_feedback(&src, &publisher, kind).unwrap().reports[0].fraction_lost,
            51
        );
        report(51, 110, 2); // 1/5 genuine transport loss, but all five packets were padding.
        assert!(
            take_feedback(&src, &publisher, kind).is_none(),
            "padding is not a new picture-loss vote"
        );
        let same = direct_video_observation(&src, &publisher, now_ms()).unwrap();
        assert_eq!(
            same.serial, real.serial,
            "old genuine media observation must not be rewritten as clean or renewed"
        );
        report(0, 115, 2);
        assert!(
            take_feedback(&src, &publisher, kind).is_none(),
            "zero-loss padding cannot clear the genuine old picture-loss sample"
        );
        report(51, 120, 3); // actual media + padding: retain real adverse fraction.
        assert_eq!(
            take_feedback(&src, &publisher, kind).unwrap().reports[0].fraction_lost,
            51
        );
        assert!(
            direct_video_observation(&src, &publisher, now_ms()).is_none(),
            "mixed padding endpoint grants no positive picture proof"
        );
        report(51, 125, 4); // media and unknown packet: old conservative behavior.
        assert_eq!(
            take_feedback(&src, &publisher, kind).unwrap().reports[0].fraction_lost,
            51
        );
        set_rtp_routes(&source, None, None, None, None);
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[tokio::test]
    async fn audio_interval_requires_two_actual_current_leg_reports() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("audio-interval-source");
        let target = id("audio-interval-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        let kind = RtpRouteKind::Audio;
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
        publisher.audio_feedback.bind(17);
        subscriber
            .audio_history
            .lock()
            .unwrap()
            .bind(&src, &publisher, &subscriber, 100, 1_000);
        for sequence in [100, 110, 120, 130] {
            let packet = webrtc::rtp::packet::Packet {
                header: webrtc::rtp::header::Header {
                    sequence_number: sequence,
                    ..Default::default()
                },
                payload: bytes::Bytes::from_static(&[0x10, 0x11]),
            };
            record_subscriber_egress(
                (&src, &publisher),
                (&dst, &subscriber),
                kind,
                test_leg_stamp(
                    &subscriber,
                    kind,
                    publisher.leg_generations(&subscriber),
                    publisher.feedback_epochs(&subscriber),
                ),
                &packet,
                &RtpWriteOutcome::from_write(Ok(1)),
            )
            .await;
        }
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 100, Some(7));
        assert_eq!(
            direct_audio_observation(&src, &publisher, now_ms())
                .unwrap()
                .interval,
            None
        );
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 110, Some(7));
        let current = direct_audio_observation(&src, &publisher, now_ms()).unwrap();
        assert_eq!(current.interval, Some((10, 0)));
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 110, Some(8));
        assert_eq!(
            direct_audio_observation(&src, &publisher, now_ms())
                .unwrap()
                .serial,
            current.serial
        );
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 120, Some(9));
        assert_eq!(
            direct_audio_observation(&src, &publisher, now_ms())
                .unwrap()
                .interval,
            None,
            "inconsistent cumulative loss is not clean proof"
        );
        subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 130, Some(9));
        assert!(direct_audio_observation(&src, &publisher, now_ms()).is_none());
        set_rtp_routes(&source, None, None, None, None);
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    struct AudioPaddingCase {
        source: SessionId,
        src: String,
        dst: String,
        publisher: Arc<RtpEndpoint>,
        subscriber: Arc<RtpEndpoint>,
        start: u32,
        revision: u64,
        feedback: AudioDownlinkFeedback,
    }

    impl AudioPaddingCase {
        fn new(mode: &str) -> Self {
            let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
            let source = id(&format!("audio-rr-padding-{mode}-src"));
            let target = id(&format!("audio-rr-padding-{mode}-dst"));
            let src = key(&source);
            let dst = key(&target);
            let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
            let mut receiver = RtpEndpoint::new(Weak::new());
            if mode.starts_with("twcc") {
                receiver.twcc = Some(Mutex::new(TwccLedger::default()));
            }
            let subscriber = Arc::new(receiver);
            {
                let mut hub = HUB.lock().unwrap();
                hub.insert(src.clone(), publisher.clone());
                hub.insert(dst.clone(), subscriber.clone());
            }
            set_rtp_routes(
                &source,
                Some(vec![target]),
                None,
                None,
                Some(Arc::new(|_| true)),
            );
            let revision = publisher.audio_feedback.bind(17);
            let case = Self {
                source,
                src,
                dst,
                publisher,
                subscriber,
                start: if mode == "wrap" { u32::MAX - 4 } else { 100 },
                revision,
                feedback: AudioDownlinkFeedback::default(),
            };
            case.bind(0);
            case
        }

        fn seq(&self, delta: u32) -> u32 {
            self.start.wrapping_add(delta)
        }
        fn seq16(&self, delta: u32) -> u16 {
            (self.seq(delta) & 0xffff) as u16
        }
        fn bind(&self, delta: u32) {
            self.subscriber.audio_history.lock().unwrap().bind(
                &self.src,
                &self.publisher,
                &self.subscriber,
                self.seq16(delta),
                now_ms(),
            );
        }
        // Every packet goes through the actual subscriber egress owner,
        // with a real write outcome and exact leg/feedback-epoch stamp.
        async fn write(&self, delta: u32, media: bool, bytes: usize) {
            let kind = RtpRouteKind::Audio;
            let packet = webrtc::rtp::packet::Packet {
                header: webrtc::rtp::header::Header {
                    sequence_number: self.seq16(delta),
                    ..Default::default()
                },
                payload: if media {
                    bytes::Bytes::from_static(&[0x10, 0x11])
                } else {
                    bytes::Bytes::new()
                },
            };
            let outcome = if bytes == usize::MAX {
                RtpWriteOutcome {
                    accepted: false,
                    transmitted: false,
                    timed_out: true,
                    twcc_ticket: None,
                }
            } else {
                RtpWriteOutcome::from_write(Ok(bytes))
            };
            record_subscriber_egress(
                (&self.src, &self.publisher),
                (&self.dst, &self.subscriber),
                kind,
                test_leg_stamp(
                    &self.subscriber,
                    kind,
                    self.publisher.leg_generations(&self.subscriber),
                    self.publisher.feedback_epochs(&self.subscriber),
                ),
                &packet,
                &outcome,
            )
            .await;
        }
        fn rr(&self, delta: u32, fraction: u8, total: u32) {
            record_subscriber_loss_with_total(
                &self.dst,
                &self.subscriber,
                RtpRouteKind::Audio,
                fraction,
                self.seq(delta),
                Some(total),
            );
        }
        fn observe(&self) -> Option<AudioDownlinkObservation> {
            direct_audio_observation(&self.src, &self.publisher, now_ms())
        }
        fn prepare_mixed(&self) {
            self.feedback
                .bind(self.src.clone(), &self.publisher)
                .unwrap();
            assert!(self.publisher.audio_feedback.observe_bound_sequence(
                self.revision,
                900,
                Some((0, 0))
            ));
            self.feedback
                .snapshot(now_ms())
                .unwrap()
                .record_confirmed_write(0, 0, 900, now_ms());
            self.publisher
                .feedback_epoch
                .fetch_add(1, Ordering::Release);
            for n in 920..=930 {
                assert!(self.publisher.audio_feedback.observe_bound_sequence(
                    self.revision,
                    n,
                    Some((0, 1))
                ));
            }
        }
        fn mixed_receipt(&self) -> crate::e2ee_bridge::AudioReceiptProvenance {
            audio_receipt_provenance(&self.src, &self.publisher, 6, 0, 1, now_ms())
        }
        fn cleanup(&self) {
            set_rtp_routes(&self.source, None, None, None, None);
            ROUTES.lock().unwrap().remove(&self.src);
            let mut hub = HUB.lock().unwrap();
            hub.remove(&self.src);
            hub.remove(&self.dst);
        }
    }

    async fn record_audio_padding_case(case: &AudioPaddingCase, mode: &str) {
        if mode == "mixed" {
            case.prepare_mixed();
        }
        if mode == "retired-middle" {
            case.write(4, true, 1).await;
            case.subscriber
                .feedback_epoch
                .fetch_add(1, Ordering::Release);
        }
        case.write(0, mode != "padding-baseline", 1).await;
        if mode != "no-baseline" {
            case.rr(0, 0, 7);
        }
        if mode == "same-leg-rebound" {
            case.subscriber
                .audio_history
                .lock()
                .unwrap()
                .reset_keep_numbering();
            case.bind(1);
        }
        for i in 1..=10 {
            if matches!(mode, "missing" | "retired-middle") && i == 4 {
                continue;
            }
            let media = i != 10
                && mode != "padding-only"
                && !(matches!(mode, "partial-media" | "duplicate-media") && i > 7)
                && !(mode == "interleaved" && i == 4);
            let bytes = if mode == "accepted-only" && i == 4 {
                0
            } else if mode == "failed-write" && i == 4 {
                usize::MAX
            } else {
                1
            };
            case.write(i, media, bytes).await;
            if mode == "duplicate-media" && i == 1 {
                case.write(1, true, 1).await;
            }
        }
        if mode == "old-end" {
            case.subscriber
                .feedback_epoch
                .fetch_add(1, Ordering::Release);
        }
        case.rr(
            10,
            if mode == "positive" { 25 } else { 0 },
            if matches!(mode, "contradictory" | "positive") {
                8
            } else {
                7
            },
        );
    }

    async fn assert_mixed_padding_receipt(case: &AudioPaddingCase) {
        case.feedback
            .snapshot(now_ms())
            .unwrap()
            .record_confirmed_write(128, 128, 930, now_ms());
        let before = RTP_MIXED_DOWNLINK_PROVED.load(Ordering::Relaxed);
        let wire = case.mixed_receipt();
        let mixed = wire
            .mixed
            .expect("actual prior/current publisher epoch write");
        assert_eq!((mixed.expected_current, mixed.received_current), (11, 11));
        assert_eq!(wire.downlink.map(|row| row.0), Some(0));
        assert_eq!(wire.audio_interval, Some((10, 0)));
        assert!(RTP_MIXED_DOWNLINK_PROVED.load(Ordering::Relaxed) > before);
        for n in 11..=20 {
            case.write(n, false, 1).await;
        }
        case.rr(20, 0, 7);
        let before = RTP_MIXED_DOWNLINK_UNCONFIRMED_ZERO.load(Ordering::Relaxed);
        let wire = case.mixed_receipt();
        assert!(wire.mixed.is_some());
        assert!(wire.downlink.is_none());
        assert!(wire.audio_interval.is_none());
        assert!(RTP_MIXED_DOWNLINK_UNCONFIRMED_ZERO.load(Ordering::Relaxed) > before);
    }

    #[test]
    fn publisher_motion_interval_uses_actual_current_sequence_and_arrival_clock() {
        let epoch = (3, 7);
        let mut ledger = PublisherIngressInterval::default();
        for i in 0..38_u32 {
            ledger.observe_packet(epoch, 100 + i, true, 1_000 + u64::from(i) * 20);
        }
        let row = ledger
            .motion_window(epoch, 1_760)
            .expect("38 current media packets");
        assert_eq!(
            (row.expected, row.received, row.duration_ms, row.age_ms),
            (38, 38, 740, 20)
        );
        // Reordered/duplicate positions do not advance the observation clock.
        ledger.observe_packet(epoch, 137, true, 1_850);
        ledger.observe_packet(epoch, 120, true, 1_860);
        assert_eq!(ledger.motion_window(epoch, 1_760), Some(row));
        assert!(ledger.motion_window(epoch, 1_861).is_none());
        assert!(ledger.motion_window((3, 8), 1_760).is_none());
        ledger.observe_packet((3, 8), 138, true, 1_880);
        assert!(
            ledger.motion_window((3, 8), 1_900).is_none(),
            "new epoch cannot inherit the old interval"
        );
        assert!(ledger.motion_window(epoch, 1_900).is_none());
    }

    #[test]
    fn publisher_motion_interval_counts_unknown_positions_as_loss_never_as_padding() {
        let epoch = (3, 7);
        let mut ledger = PublisherIngressInterval::default();
        for i in 0..38_u32 {
            // Received padding at 12 and a missing unknown position at 18.
            if i != 18 {
                ledger.observe_packet(epoch, 100 + i, i != 12, 1_000 + u64::from(i) * 20);
            }
        }
        let row = ledger.motion_window(epoch, 1_760).unwrap();
        assert_eq!((row.expected, row.received), (37, 36));
        ledger.observe_packet(epoch, 118, false, 1_780); // no late recovery credit
        assert_eq!(ledger.motion_window(epoch, 1_780).unwrap().received, 36);
        // Media silence is not repaired by continual padding arrival.
        let mut sparse = PublisherIngressInterval::default();
        for i in 0..38_u32 {
            sparse.observe_packet(
                epoch,
                100 + i,
                !(10..20).contains(&i),
                1_000 + u64::from(i) * 20,
            );
        }
        assert!(sparse.motion_window(epoch, 1_760).is_none());
        let mut pad_only = PublisherIngressInterval::default();
        for i in 0..38_u32 {
            pad_only.observe_packet(epoch, 100 + i, false, 1_000 + u64::from(i) * 20);
        }
        assert!(pad_only.motion_window(epoch, 1_760).is_none());
        let mut burst = PublisherIngressInterval::default();
        for i in 0..38_u32 {
            burst.observe_packet(epoch, 100 + i, true, 1_000 + u64::from(i));
        }
        assert!(burst.motion_window(epoch, 1_100).is_none());
    }

    async fn twcc_repair_packet(
        case: &AudioPaddingCase,
        seq: u16,
        at: u64,
        mode: &str,
    ) -> (usize, webrtc::rtp::packet::Packet, LegStamp) {
        let stamp = case
            .subscriber
            .audio_history
            .lock()
            .unwrap()
            .stamp(&case.publisher, &case.subscriber);
        let mut packet = short_route_packet(seq);
        if mode == "padding" {
            packet.payload = bytes::Bytes::new();
        }
        let ticket = {
            let mut ledger = case.subscriber.twcc.as_ref().unwrap().lock().unwrap();
            let ticket = ledger.reserve(RtpRouteKind::Audio, &case.publisher, stamp, &packet, at);
            ledger.mark_primary(
                ticket,
                if mode == "retry" {
                    None
                } else {
                    Some(case.revision)
                },
            );
            if mode != "no-wire" {
                ledger.mark_wire(ticket, seq);
            }
            ledger.complete(ticket, mode != "failed");
            ticket
        };
        let mut outcome =
            RtpWriteOutcome::from_write(Ok(usize::from(mode != "no-history" && mode != "failed")));
        outcome.twcc_ticket = Some(if mode == "wrong-ticket" {
            ticket + 1
        } else {
            ticket
        });
        record_subscriber_egress(
            (&case.src, &case.publisher),
            (&case.dst, &case.subscriber),
            RtpRouteKind::Audio,
            stamp,
            &packet,
            &outcome,
        )
        .await;
        (ticket, packet, stamp)
    }

    async fn camera_timing_case(
        mode: &str,
    ) -> (
        AudioPaddingCase,
        webrtc::rtp::packet::Packet,
        LegStamp,
        usize,
        u64,
    ) {
        let case = AudioPaddingCase::new(&format!("twcc-camera-timing-{mode}"));
        let target = SessionId::from_opaque(ucr_model::OpaqueId::new(&case.dst).unwrap());
        set_rtp_routes(
            &case.source,
            Some(vec![target.clone()]),
            Some(vec![target]),
            None,
            Some(Arc::new(|_| true)),
        );
        let kind = RtpRouteKind::Video;
        case.publisher.video_feedback.bind(17);
        let now = now_ms();
        let stamp = {
            let mut history = case.subscriber.video_history.lock().unwrap();
            history.bind(&case.src, &case.publisher, &case.subscriber, 100, now);
            history.reference_pending = false;
            history.stamp(&case.publisher, &case.subscriber)
        };
        let mut packet = short_route_packet(100);
        if mode == "padding" {
            packet.payload = bytes::Bytes::new();
        }
        let ticket = {
            let mut ledger = case.subscriber.twcc.as_ref().unwrap().lock().unwrap();
            let ticket = ledger.reserve(kind, &case.publisher, stamp, &packet, now);
            if mode != "no-wire" {
                ledger.mark_wire(ticket, 100);
            }
            ledger.complete(ticket, mode != "failed");
            ticket
        };
        let mut outcome = RtpWriteOutcome::from_write(Ok(usize::from(mode != "failed")));
        outcome.twcc_ticket = Some(if mode == "wrong-ticket" {
            ticket + 1
        } else {
            ticket
        });
        record_subscriber_egress(
            (&case.src, &case.publisher),
            (&case.dst, &case.subscriber),
            kind,
            stamp,
            &packet,
            &outcome,
        )
        .await;
        let egress_at = case.subscriber.video_history.lock().unwrap().slots
            [100 % RTP_HISTORY_SLOTS]
            .as_ref()
            .unwrap()
            .sent_at;
        if mode == "prior-nack" {
            case.subscriber
                .video_history
                .lock()
                .unwrap()
                .note_video_nack_timing(&[100], stamp.epoch, egress_at + 20);
        }
        if mode == "old-epoch" {
            case.subscriber
                .feedback_epoch
                .fetch_add(1, Ordering::Release);
        }
        if mode == "rebind" {
            let mut h = case.subscriber.video_history.lock().unwrap();
            h.reset_keep_numbering();
            h.bind(&case.src, &case.publisher, &case.subscriber, 100, now);
        }
        if mode == "revoked" {
            set_rtp_routes(&case.source, None, None, None, None);
        }
        (case, packet, stamp, ticket, egress_at)
    }

    fn assert_camera_timing_nack(
        case: &AudioPaddingCase,
        mode: &str,
        packet: &webrtc::rtp::packet::Packet,
        stamp: LegStamp,
        arrived: u64,
        after: &RtpForwardCounters,
    ) {
        if matches!(mode, "early" | "same-time" | "same-compound" | "prior-nack") {
            let nack_at = if mode == "same-time" {
                arrived
            } else {
                arrived + 90
            };
            let mut h = case.subscriber.video_history.lock().unwrap();
            h.note_video_nack_timing(&[100, 100], stamp.epoch, nack_at);
            let (packets, _, counts) = h.answer_nack(&[100], nack_at, 0);
            assert_eq!(
                counts.selected, 1,
                "diagnostic must not consume normal repair or cooldown"
            );
            assert_eq!(packets[0].payload, packet.payload);
            let correlated = rtp_forward_counters();
            assert_eq!(
                correlated.twcc_video_nack_after_twcc - after.twcc_video_nack_after_twcc,
                u64::from(mode == "early"),
                "{mode}"
            );
            assert_eq!(
                correlated.twcc_video_nack_lead_ge50_ms - after.twcc_video_nack_lead_ge50_ms,
                u64::from(mode == "early"),
                "{mode}"
            );
            if mode == "early" {
                assert!(correlated.twcc_video_nack_lead_max_ms >= 90);
            }
        }
    }

    fn assert_camera_timing_counts(
        mode: &str,
        before: &RtpForwardCounters,
        after: &RtpForwardCounters,
    ) {
        assert_eq!(
            after.twcc_video_unproven - before.twcc_video_unproven,
            u64::from(matches!(
                mode,
                "wrong-ticket" | "old-epoch" | "rebind" | "revoked"
            )),
            "{mode}"
        );
        let lost = matches!(mode, "early" | "prior-nack" | "same-compound" | "same-time");
        assert_eq!(
            after.twcc_video_lost - before.twcc_video_lost,
            u64::from(lost),
            "{mode}"
        );
        assert_eq!(
            after.twcc_video_received - before.twcc_video_received,
            u64::from(mode == "received"),
            "{mode}"
        );
        assert_eq!(
            after.twcc_video_loss_pending_nack - before.twcc_video_loss_pending_nack,
            u64::from(matches!(mode, "early" | "same-time")),
            "{mode}"
        );
        assert_eq!(
            after.twcc_video_loss_prior_nack - before.twcc_video_loss_prior_nack,
            u64::from(mode == "prior-nack"),
            "{mode}"
        );
        assert_eq!(
            after.twcc_video_loss_compound_nack - before.twcc_video_loss_compound_nack,
            u64::from(mode == "same-compound"),
            "{mode}"
        );
    }

    #[tokio::test]
    async fn twcc_camera_timing_correlates_only_current_actual_original_with_later_nack() {
        use rtcp::transport_feedbacks::transport_layer_nack::NackPair;
        for mode in [
            "early",
            "prior-nack",
            "same-compound",
            "same-time",
            "received",
            "padding",
            "wrong-ticket",
            "failed",
            "no-wire",
            "old-epoch",
            "rebind",
            "revoked",
            "expired",
        ] {
            let (case, packet, stamp, ticket, egress_at) = camera_timing_case(mode).await;
            let compound: Vec<Box<dyn rtcp::packet::Packet + Send + Sync>> =
                if mode == "same-compound" {
                    vec![Box::new(TransportLayerNack {
                        nacks: vec![NackPair {
                            packet_id: 100,
                            lost_packets: 0,
                        }],
                        ..Default::default()
                    })]
                } else {
                    vec![]
                };
            let compound = CompoundNackEvidence::from_packets(&compound);
            let report = twcc_fixture_report(
                twcc_seq(ticket),
                1,
                1,
                &[if mode == "received" {
                    SymbolTypeTcc::PacketReceivedSmallDelta
                } else {
                    SymbolTypeTcc::PacketNotReceived
                }],
            );
            let before = rtp_forward_counters();
            let arrived = egress_at
                + if mode == "expired" {
                    TWCC_TTL_MS + 1
                } else {
                    80
                };
            let candidate = observe_subscriber_twcc_with_context(
                &case.dst,
                &case.subscriber,
                &report,
                arrived,
                arrived,
                &compound,
            );
            assert!(
                candidate.audio_repair.is_none(),
                "camera diagnostic must never become speech repair"
            );
            // Same BUNDLE report cannot add another vote or diagnostic.
            let _ = observe_subscriber_twcc_with_context(
                &case.dst,
                &case.subscriber,
                &report,
                arrived,
                arrived,
                &compound,
            );
            let after = rtp_forward_counters();
            assert_camera_timing_counts(mode, &before, &after);
            assert_camera_timing_nack(&case, mode, &packet, stamp, arrived, &after);
            case.cleanup();
        }
        let compound = CompoundNackEvidence {
            sequences: HashSet::new(),
            truncated: true,
        };
        assert!(
            compound.overlaps(999),
            "truncated compound cannot prove an earlier TWCC signal"
        );
    }

    #[tokio::test]
    async fn proactive_copy_shares_cooldown_with_twcc_and_nack() {
        let (case, packet, stamp, ticket, egress_at) = camera_timing_case("proactive").await;
        let report =
            twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
        let obs = observe_subscriber_twcc_with_context(
            &case.dst,
            &case.subscriber,
            &report,
            egress_at + 40,
            egress_at + 40,
            &CompoundNackEvidence::default(),
        );
        assert_eq!(
            obs.video_repairs.len(),
            1,
            "TWCC video loss must select an early repair candidate before NACK arrives"
        );
        let row = &obs.video_repairs[0];
        {
            let mut history = case.subscriber.video_history.lock().unwrap();
            let start = egress_at + 40;
            let mut other = packet.clone();
            other.payload = bytes::Bytes::from_static(&[0x10, 0x55]);
            assert!(!history.reserve_proactive_copy(&other, stamp, start));
            assert!(history.reserve_proactive_copy(&packet, stamp, start));
            assert!(
                history
                    .select_twcc_video_repair(row, start + 1, 0)
                    .is_none()
            );
            history.note_proactive_repair_transmitted(&packet, start + 5, stamp.epoch);
            let end = start + 5 + RTP_RESEND_GAP_MS;
            assert!(history.select_twcc_video_repair(row, end - 1, 0).is_none());
            let (copies, _, counts) = history.answer_nack(&[100], end - 1, 0);
            assert!(copies.is_empty());
            assert_eq!(counts.cooldown, 1);
            assert_eq!(history.answer_nack(&[100], end, 0).0.len(), 1);
            assert!(!history.reserve_proactive_copy(&packet, stamp, end + 1));
        }
        case.cleanup();
    }

    #[tokio::test]
    async fn twcc_video_loss_triggers_bounded_early_repair_and_respects_nack_cooldown() {
        let (case, packet, _stamp, ticket, egress_at) = camera_timing_case("early").await;
        let report =
            twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
        let obs = observe_subscriber_twcc_with_context(
            &case.dst,
            &case.subscriber,
            &report,
            egress_at + 40,
            egress_at + 40,
            &CompoundNackEvidence::default(),
        );
        assert_eq!(
            obs.video_repairs.len(),
            1,
            "TWCC video loss must select an early repair candidate before NACK arrives"
        );
        let row = &obs.video_repairs[0];
        let (id, owner, repaired) =
            select_current_twcc_video_repair(&case.dst, &case.subscriber, row, egress_at + 40)
                .expect("early TWCC repair must pull from existing video_history slot");
        assert_eq!(id, case.src);
        assert!(Arc::ptr_eq(&owner, &case.publisher));
        assert_eq!(repaired.header, packet.header);
        assert_eq!(repaired.payload, packet.payload);

        // Subsequent subscriber NACK within RTP_RESEND_GAP_MS (20 ms) must hit shared cooldown.
        let (resend, _, counts) = case.subscriber.video_history.lock().unwrap().answer_nack(
            &[100],
            egress_at + 40 + RTP_RESEND_GAP_MS - 1,
            0,
        );
        assert!(
            resend.is_empty(),
            "NACK within cooldown after TWCC repair must not double-send"
        );
        assert_eq!(counts.cooldown, 1);

        // After cooldown elapses, ordinary NACK can still repair if the early repair was itself lost.
        let (resend_after, _, counts_after) = case
            .subscriber
            .video_history
            .lock()
            .unwrap()
            .answer_nack(&[100], egress_at + 40 + RTP_RESEND_GAP_MS, 0);
        assert_eq!(resend_after.len(), 1);
        assert_eq!(counts_after.selected, 1);
        case.cleanup();
    }

    #[tokio::test]
    async fn twcc_video_unproven_is_not_a_repair_candidate_and_counters_stay_quiet() {
        for mode in ["wrong-ticket", "old-epoch", "rebind", "revoked"] {
            let (case, _packet, _stamp, ticket, egress_at) = camera_timing_case(mode).await;
            let report =
                twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
            let before = rtp_forward_counters();
            let obs = observe_subscriber_twcc_with_context(
                &case.dst,
                &case.subscriber,
                &report,
                egress_at + 40,
                egress_at + 40,
                &CompoundNackEvidence::default(),
            );
            let after = rtp_forward_counters();
            assert!(
                obs.video_repairs.is_empty(),
                "{mode} is unproven and must not become an early TWCC video repair candidate"
            );
            assert_eq!(
                after.twcc_video_unproven - before.twcc_video_unproven,
                1,
                "{mode}"
            );
            assert_eq!(
                after.twcc_video_repair_selected - before.twcc_video_repair_selected,
                0,
                "{mode} must not select a repair"
            );
            assert_eq!(
                after.twcc_video_repair_written - before.twcc_video_repair_written,
                0,
                "{mode} must not write a repair"
            );
            case.cleanup();
        }
    }

    #[tokio::test]
    async fn twcc_video_repair_rejects_route_reset_and_epoch_change() {
        for mode in ["rebind", "old-epoch"] {
            let (case, _packet, _stamp, ticket, egress_at) = camera_timing_case(mode).await;
            let report =
                twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
            let obs = observe_subscriber_twcc_with_context(
                &case.dst,
                &case.subscriber,
                &report,
                egress_at + 40,
                egress_at + 40,
                &CompoundNackEvidence::default(),
            );
            assert!(
                obs.video_repairs.is_empty(),
                "{mode} must not schedule early TWCC video repair for pre-reset/old-epoch packets"
            );
            case.cleanup();
        }
    }

    #[tokio::test]
    async fn twcc_video_repair_is_bounded_per_report_on_burst_loss() {
        let case = AudioPaddingCase::new("twcc-video-burst");
        let target = SessionId::from_opaque(ucr_model::OpaqueId::new(&case.dst).unwrap());
        set_rtp_routes(
            &case.source,
            Some(vec![target.clone()]),
            Some(vec![target]),
            None,
            Some(Arc::new(|_| true)),
        );
        case.publisher.video_feedback.bind(17);
        let now = now_ms();
        let stamp = {
            let mut history = case.subscriber.video_history.lock().unwrap();
            history.bind(&case.src, &case.publisher, &case.subscriber, 200, now);
            history.reference_pending = false;
            history.stamp(&case.publisher, &case.subscriber)
        };
        let mut first_ticket = None;
        for i in 0..8u16 {
            let seq = 200 + i;
            let packet = short_route_packet(seq);
            let ticket = {
                let mut ledger = case.subscriber.twcc.as_ref().unwrap().lock().unwrap();
                let ticket =
                    ledger.reserve(RtpRouteKind::Video, &case.publisher, stamp, &packet, now);
                ledger.mark_wire(ticket, seq);
                ledger.complete(ticket, true);
                ticket
            };
            if first_ticket.is_none() {
                first_ticket = Some(ticket);
            }
            let mut outcome = RtpWriteOutcome::from_write(Ok(1));
            outcome.twcc_ticket = Some(ticket);
            record_subscriber_egress(
                (&case.src, &case.publisher),
                (&case.dst, &case.subscriber),
                RtpRouteKind::Video,
                stamp,
                &packet,
                &outcome,
            )
            .await;
        }
        let statuses = [SymbolTypeTcc::PacketNotReceived; 8];
        let report = twcc_fixture_report(twcc_seq(first_ticket.unwrap()), 8, 1, &statuses);
        let obs = observe_subscriber_twcc_with_context(
            &case.dst,
            &case.subscriber,
            &report,
            now + 50,
            now + 50,
            &CompoundNackEvidence::default(),
        );
        assert_eq!(
            obs.video_repairs.len(),
            RTP_VIDEO_TWCC_REPAIR_MAX_PER_REPORT,
            "burst video loss in one TWCC report must be strictly bounded"
        );
        case.cleanup();
    }

    #[tokio::test]
    async fn twcc_exact_lost_speech_write_reaches_existing_repair_owner() {
        let case = AudioPaddingCase::new("twcc-repair-baseline");
        let now = now_ms();
        let (ticket, original, stamp) = twcc_repair_packet(&case, 100, now, "exact").await;
        let report =
            twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
        let row = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, now + 20)
            .expect("exact actual lost current speech must reach repair owner");
        assert!(
            observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, now + 20).is_none(),
            "BUNDLE/replay cannot repair twice"
        );
        let (id, owner, packet) =
            select_current_twcc_audio_repair(&case.dst, &case.subscriber, &row, now + 20)
                .expect("existing exact history slot");
        assert!(Arc::ptr_eq(&owner, &case.publisher));
        assert_eq!(packet.header, original.header);
        assert_eq!(packet.payload, original.payload);
        assert!(
            select_current_twcc_audio_repair(&case.dst, &case.subscriber, &row, now + 21).is_none(),
            "optional repair rate/cooldown cannot repeat"
        );
        let (nack, _, counts) =
            case.subscriber
                .audio_history
                .lock()
                .unwrap()
                .answer_nack(&[100], now + 21, 0);
        assert!(nack.is_empty());
        assert_eq!(counts.cooldown, 1, "ordinary NACK shares the same cooldown");
        // The real local track is unbound here. A selected/accepted packet
        // must never count as a successful transmission without actual bytes.
        let before = case.subscriber.flow[0]
            .repair
            .written
            .load(Ordering::Relaxed);
        let write = write_subscriber_repair(
            (&id, &owner),
            (&case.dst, &case.subscriber),
            RtpRouteKind::Audio,
            stamp,
            &packet,
            Some(tokio::time::Instant::now() + RTP_SPEECH_REPAIR_BATCH_TIMEOUT),
            Some(&row),
        )
        .await;
        assert_eq!(write, Some(false));
        assert_eq!(
            case.subscriber.flow[0]
                .repair
                .written
                .load(Ordering::Relaxed),
            before
        );
        // Admission remains required by the real RTCP service, not by a
        // successful selection alone. No actual network peer in this unit.
        serve_twcc_audio_repair(&case.dst, &case.subscriber, &row).await;
        assert_eq!(
            case.subscriber.flow[0]
                .repair
                .selected
                .load(Ordering::Relaxed),
            0
        );
        case.cleanup();
    }

    #[tokio::test]
    async fn twcc_audio_repair_cannot_bypass_existing_route_quota() {
        let case = AudioPaddingCase::new("twcc-repair-quota");
        let now = now_ms();
        let (ticket, _, stamp) = twcc_repair_packet(&case, 100, now, "exact").await;
        let row = observe_subscriber_twcc_at(
            &case.dst,
            &case.subscriber,
            &twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]),
            now + 20,
        )
        .unwrap();
        let (id, owner, packet) =
            select_current_twcc_audio_repair(&case.dst, &case.subscriber, &row, now + 20).unwrap();
        let charged = Arc::new(AtomicU64::new(0));
        let count = charged.clone();
        let target = SessionId::from_opaque(ucr_model::OpaqueId::new(&case.dst).unwrap());
        set_rtp_routes(
            &case.source,
            Some(vec![target]),
            None,
            None,
            Some(Arc::new(move |_| {
                count.fetch_add(1, Ordering::Relaxed);
                false
            })),
        );
        let outcome = write_subscriber_repair(
            (&id, &owner),
            (&case.dst, &case.subscriber),
            RtpRouteKind::Audio,
            stamp,
            &packet,
            Some(tokio::time::Instant::now() + RTP_SPEECH_REPAIR_BATCH_TIMEOUT),
            Some(&row),
        )
        .await;
        assert_eq!(charged.load(Ordering::Relaxed), 1);
        assert_eq!(
            outcome, None,
            "quota-denied optional repair must not reach writer"
        );
        assert_eq!(
            case.subscriber.flow[0]
                .repair
                .written
                .load(Ordering::Relaxed),
            0
        );
        case.cleanup();
    }

    #[tokio::test]
    async fn twcc_audio_repair_retires_unknown_stale_rebound_duplicate_or_budgeted_feedback() {
        for mode in [
            "padding",
            "failed",
            "no-wire",
            "retry",
            "no-history",
            "wrong-ticket",
            "stale",
            "old-epoch",
            "source-rebind",
            "leg-rebind",
            "route-revoked",
            "rate",
        ] {
            let case = AudioPaddingCase::new(&format!("twcc-repair-{mode}"));
            let now = now_ms();
            let (ticket, _, _) = twcc_repair_packet(&case, 100, now, mode).await;
            if mode == "old-epoch" {
                case.subscriber
                    .feedback_epoch
                    .fetch_add(1, Ordering::Release);
            }
            if mode == "source-rebind" {
                case.publisher.audio_feedback.bind(18);
            }
            if mode == "leg-rebind" {
                case.subscriber
                    .audio_history
                    .lock()
                    .unwrap()
                    .reset_keep_numbering();
                case.bind(1);
            }
            if mode == "route-revoked" {
                set_rtp_routes(&case.source, None, None, None, None);
            }
            let at = now
                + if mode == "stale" {
                    RTP_SPEECH_REPAIR_MAX_AGE_MS + 1
                } else {
                    20
                };
            let report =
                twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
            let row = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, at);
            let selected = row.as_ref().and_then(|row| {
                select_current_twcc_audio_repair(&case.dst, &case.subscriber, row, at)
            });
            if mode == "rate" {
                assert!(selected.is_some());
                let (ticket, _, _) = twcc_repair_packet(&case, 101, now, "exact").await;
                let next = twcc_fixture_report(
                    twcc_seq(ticket),
                    2,
                    2,
                    &[SymbolTypeTcc::PacketNotReceived],
                );
                let candidate =
                    observe_subscriber_twcc_at(&case.dst, &case.subscriber, &next, at + 30)
                        .unwrap();
                assert!(
                    select_current_twcc_audio_repair(
                        &case.dst,
                        &case.subscriber,
                        &candidate,
                        at + 30
                    )
                    .is_none(),
                    "no more than one optional attempt per 200ms"
                );
            } else {
                assert!(selected.is_none(), "{mode}");
            }
            case.cleanup();
        }
    }

    #[test]
    fn twcc_real_mixed_receipt_keeps_rr_pressure_and_only_v6_uses_exact_zero() {
        let case = AudioPaddingCase::new("twcc");
        case.prepare_mixed();
        let stamp = case
            .subscriber
            .audio_history
            .lock()
            .unwrap()
            .stamp(&case.publisher, &case.subscriber);
        let at = now_ms();
        let ledger = case.subscriber.twcc.as_ref().unwrap();
        for seq in 100..108 {
            let mut ledger = ledger.lock().unwrap();
            let packet = short_route_packet(seq);
            let time = at + 20 * u64::from(seq - 100);
            let ticket = ledger.reserve(RtpRouteKind::Audio, &case.publisher, stamp, &packet, time);
            ledger.mark_primary(ticket, Some(case.revision));
            ledger.mark_wire(ticket, seq);
            ledger.complete(ticket, true);
        }
        let report = twcc_fixture_report(1, 1, 1, &[SymbolTypeTcc::PacketReceivedSmallDelta; 8]);
        let _ = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, at + 150);
        case.feedback
            .snapshot(at + 150)
            .unwrap()
            .record_confirmed_write(128, 128, 930, at + 150);
        let read = |mode, active| {
            audio_receipt_provenance_with_twcc(
                &case.src,
                &case.publisher,
                mode,
                0,
                1,
                at + 150,
                active,
            )
        };
        let without = read(6, false);
        assert!(without.mixed.is_some());
        assert!(without.downlink.is_none());
        assert!(read(5, true).downlink.is_none());
        let with = read(6, true);
        assert!(with.mixed.is_some());
        assert_eq!(with.downlink.map(|row| row.0), Some(0));
        assert_eq!(with.audio_interval, Some((8, 0)));
        assert!(
            case.feedback.held(at + 150).is_none(),
            "TWCC must never enter RR held-loss owner"
        );
        let next = ledger
            .lock()
            .unwrap()
            .clean_audio
            .as_ref()
            .unwrap()
            .samples
            .back()
            .unwrap()
            .ticket;
        let missing = twcc_fixture_report(
            twcc_seq(next.wrapping_add(1)),
            2,
            2,
            &[SymbolTypeTcc::PacketNotReceived],
        );
        // Missing unknown report alone cannot renew stale evidence. A subsequent actual
        // current sample with a skipped report count invalidates the run.
        let _ = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &missing, at + 150);
        let ticket = {
            let mut ledger = ledger.lock().unwrap();
            let packet = short_route_packet(108);
            let ticket = ledger.reserve(
                RtpRouteKind::Audio,
                &case.publisher,
                stamp,
                &packet,
                at + 160,
            );
            ledger.mark_primary(ticket, Some(case.revision));
            ledger.mark_wire(ticket, 108);
            ledger.complete(ticket, true);
            ticket
        };
        let report = twcc_fixture_report(
            twcc_seq(ticket),
            3,
            3,
            &[SymbolTypeTcc::PacketReceivedSmallDelta],
        );
        let _ = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, at + 170);
        assert!(
            direct_audio_twcc_observation(&case.src, &case.publisher, at + 170).is_none(),
            "missing report count breaks interval"
        );
        case.cleanup();
    }

    #[tokio::test]
    async fn audio_rr_ending_on_padding_proves_only_a_complete_current_media_interval() {
        let before = RTP_AUDIO_RR_PADDING_PROVED.load(Ordering::Relaxed);
        for mode in [
            "exact",
            "wrap",
            "padding-baseline",
            "interleaved",
            "mixed",
            "no-baseline",
            "padding-only",
            "partial-media",
            "duplicate-media",
            "missing",
            "accepted-only",
            "failed-write",
            "retired-middle",
            "old-end",
            "contradictory",
            "positive",
            "same-leg-rebound",
        ] {
            let case = AudioPaddingCase::new(mode);
            record_audio_padding_case(&case, mode).await;
            let current = case.observe();
            if matches!(
                mode,
                "exact" | "wrap" | "padding-baseline" | "interleaved" | "mixed"
            ) {
                let report=current.unwrap_or_else(||panic!("{mode}: actual zero-loss interval ending on written padding must prove current media"));
                assert_eq!(report.fraction, 0, "{mode}");
                assert_eq!(report.interval, Some((10, 0)), "{mode}");
                // Repeated highest cannot refresh or mutate proof.
                case.rr(10, 25, 8);
                assert_eq!(case.observe().unwrap().serial, report.serial);
                if mode == "mixed" {
                    assert_mixed_padding_receipt(&case).await;
                }
            } else if mode == "positive" {
                let report = current.unwrap();
                assert_eq!(report.fraction, 25);
                assert_eq!(report.interval, None);
            } else {
                assert!(
                    current.is_none(),
                    "{mode}: cannot certify current zero speech"
                );
                if matches!(
                    mode,
                    "padding-only"
                        | "partial-media"
                        | "duplicate-media"
                        | "missing"
                        | "accepted-only"
                        | "failed-write"
                        | "no-baseline"
                        | "contradictory"
                ) {
                    assert!(
                        matches!(
                            direct_audio_observation_checked(&case.src, &case.publisher, now_ms()),
                            Err(AudioDownlinkUnavailable::UnconfirmedZero)
                        ),
                        "{mode} diagnostic"
                    );
                }
            }
            case.cleanup();
        }
        assert!(RTP_AUDIO_RR_PADDING_PROVED.load(Ordering::Relaxed) >= before + 5);
    }

    #[tokio::test]
    async fn increasing_receiver_report_for_old_transmitted_packet_is_not_current_path_loss() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("rr-egress-epoch-source");
        let target = id("rr-egress-epoch-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        let audio = RtpRouteKind::Audio;
        let video = RtpRouteKind::Video;
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            Some(vec![target.clone()]),
            None,
            Some(Arc::new(|_| true)),
        );
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();
        publisher.audio_feedback.bind(17);
        publisher.video_feedback.bind(19);
        for kind in [audio, video] {
            let mut history = subscriber.outbound(kind).0.lock().unwrap();
            history.bind(&src, &publisher, &subscriber, 65534, 1_000);
            history.reference_pending = false;
        }
        let packet = |seq| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: seq,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x10, 0x11]),
        };
        let generations = publisher.leg_generations(&subscriber);
        let old = publisher.feedback_epochs(&subscriber);
        for kind in [audio, video] {
            for seq in [65534, 65535] {
                record_subscriber_egress(
                    (&src, &publisher),
                    (&dst, &subscriber),
                    kind,
                    test_leg_stamp(&subscriber, kind, generations, old),
                    &packet(seq),
                    &RtpWriteOutcome::from_write(Ok(1)),
                )
                .await;
            }
            record_subscriber_loss(&dst, &subscriber, kind, 0, 65534);
        }
        subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
        let current = publisher.feedback_epochs(&subscriber);
        for kind in [audio, video] {
            // An increasing RR, arriving after restart, still refers to
            // the last actually transmitted packet on its retired path.
            record_subscriber_loss(&dst, &subscriber, kind, 180, 65535);
        }
        assert!(
            feedback.held(now_ms()).is_none(),
            "historical downlink loss cannot be re-issued as current"
        );
        assert!(take_feedback(&src, &publisher, video).is_none());
        for kind in [audio, video] {
            record_subscriber_egress(
                (&src, &publisher),
                (&dst, &subscriber),
                kind,
                test_leg_stamp(&subscriber, kind, generations, current),
                &packet(0),
                &RtpWriteOutcome::from_write(Ok(1)),
            )
            .await;
            // Sequence wrap is part of the continuous receiver leg. Real
            // current-path positive loss remains a protective signal.
            record_subscriber_loss(&dst, &subscriber, kind, 26, 65536);
        }
        assert_eq!(feedback.held(now_ms()), Some((17, 26)));
        assert_eq!(
            take_feedback(&src, &publisher, video).unwrap().reports[0].fraction_lost,
            26
        );
        record_subscriber_loss(&dst, &subscriber, audio, 0, 65536);
        assert_eq!(
            feedback.held(now_ms()),
            Some((17, 26)),
            "duplicate zero cannot clear real current loss"
        );
        verify_current_direct_zero(&src, &publisher, &dst, &subscriber, &feedback).await;
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    async fn verify_current_direct_zero(
        src: &str,
        publisher: &Arc<RtpEndpoint>,
        dst: &str,
        subscriber: &Arc<RtpEndpoint>,
        feedback: &AudioDownlinkFeedback,
    ) {
        let audio = RtpRouteKind::Audio;
        let generations = publisher.leg_generations(subscriber);
        let current = publisher.feedback_epochs(subscriber);
        let packet = |seq| webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: seq,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x10, 0x11]),
        };
        // An unknown increasing zero can clear ordinary held pressure but
        // cannot preserve a camera as affirmative current-direction proof.
        let padding = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        record_subscriber_egress(
            (src, publisher),
            (dst, subscriber),
            audio,
            test_leg_stamp(subscriber, audio, generations, current),
            &padding,
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
        record_subscriber_loss(dst, subscriber, audio, 0, 65537);
        assert!(feedback.held(now_ms()).is_none());
        assert_eq!(direct_audio_downlink(src, publisher, now_ms()), None);
        record_subscriber_egress(
            (src, publisher),
            (dst, subscriber),
            audio,
            test_leg_stamp(subscriber, audio, generations, current),
            &packet(2),
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
        record_subscriber_loss(dst, subscriber, audio, 0, 65538);
        assert_eq!(
            direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
            Some(0)
        );
    }

    #[test]
    fn current_repair_transmission_updates_feedback_epoch_not_packet_age() {
        let mut history = PacketHistory::new();
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: 71,
                timestamp: 2_000,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x01]),
        };
        let old = (0, 0);
        let current = (0, 1);
        history.record(&packet, 1_000, Some(old));
        assert!(history.report_ends_on_retired_egress(71, current));
        let mut unrelated = packet.clone();
        unrelated.header.timestamp += 1;
        history.note_repair_transmitted(&unrelated, current);
        assert!(history.report_ends_on_retired_egress(71, current));
        history.note_repair_transmitted(&packet, current);
        assert!(!history.report_ends_on_retired_egress(71, current));
        assert_eq!(history.slots[71].as_ref().unwrap().sent_at, 1_000);
    }

    #[test]
    fn independent_receiver_reports_survive_continuous_leg_rebinding() {
        let mut history = PacketHistory::new();
        assert!(history.accept_receiver_report(u32::MAX - 1));
        assert!(!history.accept_receiver_report(u32::MAX - 1));
        assert!(!history.accept_receiver_report(u32::MAX - 2));
        history.reset_keep_numbering();
        assert!(!history.accept_receiver_report(u32::MAX - 1));
        assert!(history.accept_receiver_report(u32::MAX));
        assert!(history.accept_receiver_report(0));
        assert!(!history.accept_receiver_report(u32::MAX));
        assert!(history.accept_receiver_report(1));
        assert!(
            PacketHistory::new().accept_receiver_report(1),
            "a new subscriber leg owns a new report sequence space"
        );
    }

    #[test]
    fn audio_downlink_loss_is_held_until_the_subscriber_reports_again() {
        // r14 field dumps: one subscriber RR every few seconds, smoothed away
        // by the publisher's Opus encoder when relayed once.
        let mut loss = SubscriberLoss::default();
        loss.record("phone", (26, false), 1_000, Weak::new(), UNBOUND_TEST_STAMP); // ~10 %
        assert_eq!(loss.worst_held(1_000, RTP_AUDIO_LOSS_HOLD_MS), Some(26));
        assert_eq!(
            loss.worst_held(3_500, RTP_AUDIO_LOSS_HOLD_MS),
            Some(26),
            "held, not drained"
        );
        loss.record("phone", (0, false), 4_000, Weak::new(), UNBOUND_TEST_STAMP);
        assert_eq!(
            loss.worst_held(4_000, RTP_AUDIO_LOSS_HOLD_MS),
            None,
            "a clean report clears it"
        );
        loss.record("phone", (13, false), 5_000, Weak::new(), UNBOUND_TEST_STAMP);
        assert_eq!(
            loss.worst_held(5_000 + RTP_AUDIO_LOSS_HOLD_MS, RTP_AUDIO_LOSS_HOLD_MS),
            None,
            "bounded hold"
        );
    }

    fn assert_fresh_feedback_after_restart(
        src: &str,
        dst: &str,
        publisher: &Arc<RtpEndpoint>,
        subscriber: &Arc<RtpEndpoint>,
        feedback: &AudioDownlinkFeedback,
        rr_sequence: &mut u32,
    ) {
        let audio = RtpRouteKind::Audio;
        let video = RtpRouteKind::Video;
        record_subscriber_loss(dst, subscriber, audio, 26, *rr_sequence);
        record_subscriber_loss(dst, subscriber, video, 30, *rr_sequence);
        assert!(
            feedback.held(now_ms()).is_none(),
            "late pre-restart report must not contaminate the repaired path"
        );
        assert!(take_feedback(src, publisher, video).is_none());
        *rr_sequence += 1;
        record_subscriber_loss(dst, subscriber, audio, 26, *rr_sequence);
        record_subscriber_loss(dst, subscriber, video, 30, *rr_sequence);
        assert_eq!(
            feedback.held(now_ms()),
            Some((17, 26)),
            "new genuine loss still reaches Opus"
        );
        assert_eq!(
            direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
            Some(26)
        );
        assert_eq!(
            take_feedback(src, publisher, video).unwrap().reports[0].fraction_lost,
            30
        );
        record_subscriber_loss(dst, subscriber, audio, 0, *rr_sequence);
        assert_eq!(
            feedback.held(now_ms()),
            Some((17, 26)),
            "duplicate zero cannot erase real loss"
        );
        assert_eq!(
            direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
            Some(26)
        );
        *rr_sequence += 1;
        record_subscriber_loss(dst, subscriber, audio, 0, *rr_sequence);
        assert!(feedback.held(now_ms()).is_none());
        assert_eq!(
            direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
            None,
            "an RR without current transmitted media is not directional proof"
        );
        *rr_sequence += 1;
    }

    #[tokio::test]
    async fn in_place_ice_restart_expires_feedback_without_revoking_live_routes() {
        use webrtc::{api::APIBuilder, peer_connection::configuration::RTCConfiguration};

        let api = APIBuilder::new().build();
        let a_peer = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let b_peer = Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let a = id("same-peer-restart-feedback-a");
        let b = id("same-peer-restart-feedback-b");
        let src = key(&a);
        let dst = key(&b);
        let publisher = Arc::new(RtpEndpoint::new(Arc::downgrade(&a_peer)));
        let subscriber = Arc::new(RtpEndpoint::new(Arc::downgrade(&b_peer)));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), Arc::clone(&publisher));
            hub.insert(dst.clone(), Arc::clone(&subscriber));
        }
        let audio = RtpRouteKind::Audio;
        let video = RtpRouteKind::Video;
        let kinds = Some(vec![b.clone()]);
        set_rtp_routes(&a, kinds.clone(), kinds, None, Some(Arc::new(|_| true)));
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();
        publisher.audio_feedback.bind(17);
        publisher.video_feedback.bind(19);
        for kind in [audio, video] {
            subscriber.outbound(kind).0.lock().unwrap().bind(
                &src,
                &publisher,
                &subscriber,
                20,
                now_ms(),
            );
        }
        let mut rr_sequence = 100;
        for (session, peer) in [(&a, &a_peer), (&b, &b_peer)] {
            let old = publisher.leg_generations(&subscriber);
            record_subscriber_loss(&dst, &subscriber, audio, 26, rr_sequence);
            record_subscriber_loss(&dst, &subscriber, video, 30, rr_sequence);
            assert_eq!(feedback.held(now_ms()), Some((17, 26)));
            note_ice_restart(session, peer);
            assert_eq!(
                publisher.leg_generations(&subscriber),
                old,
                "same peer restart must not invalidate RTP numbering or routes"
            );
            assert_eq!(resolve_routes(&a, audio).len(), 1);
            assert!(
                subscriber
                    .outbound(audio)
                    .0
                    .lock()
                    .unwrap()
                    .publisher(&subscriber)
                    .is_some()
            );
            assert!(
                feedback.held(now_ms()).is_none(),
                "old audio RR must not echo onto new path"
            );
            assert!(
                take_feedback(&src, &publisher, video).is_none(),
                "queued old video RR must not flush"
            );
            assert_fresh_feedback_after_restart(
                &src,
                &dst,
                &publisher,
                &subscriber,
                &feedback,
                &mut rr_sequence,
            );
        }
        ROUTES.lock().unwrap().remove(&src);
        {
            let mut hub = HUB.lock().unwrap();
            hub.remove(&src);
            hub.remove(&dst);
        }
        a_peer.close().await.unwrap();
        b_peer.close().await.unwrap();
    }

    fn record_bound_test_audio_loss(
        (source, publisher): (&str, &Arc<RtpEndpoint>),
        (target, subscriber): (&str, &Arc<RtpEndpoint>),
        fraction: u8,
        now: u64,
    ) {
        let stamp = {
            let mut history = subscriber.audio_history.lock().unwrap();
            // Model the live egress binding for each transport generation.
            history.bind(source, publisher, subscriber, 10, now);
            history.stamp(publisher, subscriber)
        };
        publisher.audio_feedback.loss.lock().unwrap().record(
            target,
            (fraction, true),
            now,
            Arc::downgrade(subscriber),
            stamp,
        );
    }

    #[test]
    fn audio_downlink_feedback_is_scoped_to_authorized_live_peer() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("r14-audio-feedback-source");
        let target = id("r14-audio-feedback-target");
        let unrelated = id("r14-audio-feedback-unrelated");
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        let other_publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let route_owner = key(&source);
        let dst = key(&target);
        let other_id = key(&unrelated);
        let feedback = AudioDownlinkFeedback::default();
        let other_feedback = AudioDownlinkFeedback::default();
        let ssrc = 0x0A0B_0C0D;
        publisher.audio_feedback.bind(ssrc);
        other_publisher.audio_feedback.bind(ssrc);
        feedback.bind(route_owner.clone(), &publisher).unwrap();
        other_feedback
            .bind(other_id.clone(), &other_publisher)
            .unwrap();
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(route_owner.clone(), Arc::clone(&publisher));
            hub.insert(dst.clone(), Arc::clone(&subscriber));
            hub.insert(other_id.clone(), Arc::clone(&other_publisher));
        }
        let admit = || {
            set_rtp_routes(
                &source,
                Some(vec![target.clone()]),
                None,
                None,
                Some(Arc::new(|_| true)),
            );
        };
        let queue = |fraction, now| {
            record_bound_test_audio_loss(
                (&route_owner, &publisher),
                (&dst, &subscriber),
                fraction,
                now,
            );
        };
        admit();
        queue(200, 10_000);
        assert_eq!(feedback.held(10_100), Some((ssrc, RTP_AUDIO_LOSS_HOLD_MAX)));
        assert_eq!(
            other_feedback.held(10_100),
            None,
            "same SSRC in another peer"
        );
        assert_eq!(feedback.held(15_000), None, "original observation expires");
        queue(0, 15_050);
        assert_eq!(
            feedback.held(15_100),
            None,
            "a zero report clears only held pressure"
        );
        queue(5, 15_100);
        assert_eq!(feedback.held(15_200), Some((ssrc, 5)));
        for endpoint in [&publisher, &subscriber] {
            endpoint
                .transport_generation
                .fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                feedback.held(15_200),
                None,
                "old path loss must not be held across recovery"
            );
            queue(5, 15_100);
            assert_eq!(
                feedback.held(15_200),
                Some((ssrc, 5)),
                "new loss remains visible"
            );
        }
        publisher.audio_feedback.bind(ssrc + 1);
        assert_eq!(feedback.held(15_200), None, "track replaced");
        queue(5, 15_300);
        set_rtp_routes(&source, None, None, None, None);
        assert_eq!(feedback.held(15_300), None, "route revoked");
        admit();
        queue(5, 15_400);
        HUB.lock().unwrap().remove(&route_owner);
        assert_eq!(feedback.held(15_400), None, "peer retired");
        let mut hub = HUB.lock().unwrap();
        hub.remove(&dst);
        hub.remove(&other_id);
        drop(hub);
        ROUTES.lock().unwrap().remove(&route_owner);
    }

    #[test]
    fn merge_proof_distinguishes_one_held_loss_from_new_upstream_and_subscriber_reports() {
        use std::future::Future as _;

        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("r15-merge-proof-publisher");
        let target = id("r15-merge-proof-subscriber");
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        let src = key(&source);
        let dst = key(&target);
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();
        publisher.audio_feedback.bind(17);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), Arc::clone(&publisher));
            hub.insert(dst.clone(), Arc::clone(&subscriber));
        }
        let admit = || {
            set_rtp_routes(
                &source,
                Some(vec![target.clone()]),
                None,
                None,
                Some(Arc::new(|_| true)),
            );
        };
        admit();
        let queue =
            |now| record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 14, now);
        queue(1_000);
        let first = feedback.snapshot(1_050).unwrap();
        assert_eq!(first.held.map(|row| row.0), Some(14));
        assert!(transmitted_audio_report(&src, &publisher, 1_050).is_none());
        // Merely observing a loss snapshot must not wake the sideband owner.
        let mut ready = std::pin::pin!(publisher.audio_report_ready.notified());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(ready.as_mut().poll(&mut cx).is_pending());
        first.record_write(0, 14, 100, 1_060);
        assert!(ready.as_mut().poll(&mut cx).is_ready());
        let mut duplicate = std::pin::pin!(publisher.audio_report_ready.notified());
        first.record_write(0, 14, 100, 1_061);
        assert!(duplicate.as_mut().poll(&mut cx).is_pending());
        let report = transmitted_audio_report(&src, &publisher, 1_070).unwrap();
        assert_eq!((report.raw, report.merged, report.age_ms), (0, 14, 10));
        assert_eq!(
            report.held_serial,
            direct_audio_observation(&src, &publisher, 1_070)
                .unwrap()
                .serial
        );
        first.record_write(0, 14, 100, 1_100);
        assert_eq!(
            transmitted_audio_report(&src, &publisher, 1_110)
                .unwrap()
                .report_serial,
            report.report_serial
        );
        feedback
            .snapshot(1_200)
            .unwrap()
            .record_write(2, 14, 101, 1_210);
        let repeat = transmitted_audio_report(&src, &publisher, 1_220).unwrap();
        assert_eq!(repeat.held_serial, report.held_serial);
        assert_ne!(repeat.report_serial, report.report_serial);
        assert_eq!(repeat.raw, 2);
        queue(1_250);
        feedback
            .snapshot(1_260)
            .unwrap()
            .record_write(0, 14, 102, 1_270);
        let changed = transmitted_audio_report(&src, &publisher, 1_280).unwrap();
        assert_ne!(
            changed.held_serial, repeat.held_serial,
            "fresh subscriber report, even same fraction, is independent"
        );
        feedback
            .snapshot(1_300)
            .unwrap()
            .record_write(15, 15, 103, 1_310);
        let actual = transmitted_audio_report(&src, &publisher, 1_320).unwrap();
        assert_eq!((actual.raw, actual.merged, actual.held_serial), (15, 15, 0));
        assert!(
            transmitted_audio_report(&src, &publisher, 3_000).is_none(),
            "expired proof"
        );
        assert_merge_report_route_fencing(&src, &dst, &publisher, &subscriber, &feedback);
        set_rtp_routes(&source, None, None, None, None);
        HUB.lock().unwrap().remove(&src);
        HUB.lock().unwrap().remove(&dst);
        ROUTES.lock().unwrap().remove(&src);
    }

    fn assert_merge_report_route_fencing(
        src: &str,
        dst: &str,
        publisher: &Arc<RtpEndpoint>,
        subscriber: &Arc<RtpEndpoint>,
        feedback: &AudioDownlinkFeedback,
    ) {
        let old = feedback.snapshot(1_400).unwrap();
        retire_unwritten_leg((src, publisher), (dst, subscriber), RtpRouteKind::Audio);
        assert!(transmitted_audio_report(src, publisher, 1_410).is_none());
        subscriber
            .audio_history
            .lock()
            .unwrap()
            .bind(src, publisher, subscriber, 20, 1_420);
        old.record_write(0, 14, 104, 1_430);
        assert!(
            transmitted_audio_report(src, publisher, 1_440).is_none(),
            "old late write cannot reestablish proof after same-route readmission"
        );
        feedback
            .snapshot(1_450)
            .unwrap()
            .record_write(0, 0, 105, 1_460);
        assert_eq!(
            transmitted_audio_report(src, publisher, 1_470)
                .unwrap()
                .held_serial,
            0
        );
        publisher.feedback_epoch.fetch_add(1, Ordering::Relaxed);
        assert!(transmitted_audio_report(src, publisher, 1_480).is_none());
    }

    #[test]
    fn real_report_owner_keeps_legacy_loss_but_rejects_mixed_epoch_proof() {
        let source =
            SessionId::from_opaque(ucr_model::OpaqueId::new("r15-ingress-epoch-src").unwrap());
        let target =
            SessionId::from_opaque(ucr_model::OpaqueId::new("r15-ingress-epoch-dst").unwrap());
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();
        let stream = &publisher.audio_feedback;
        let revision = stream.bind(17);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), Arc::clone(&publisher));
            hub.insert(dst.clone(), Arc::clone(&subscriber));
        }
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
        let queue =
            |at| record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 44, at);
        queue(1_000);
        assert!(stream.observe_bound_sequence(revision, 100, Some((0, 0))));
        assert!(stream.observe_bound_sequence(revision, 125, Some((0, 0))));
        feedback
            .snapshot(1_010)
            .unwrap()
            .record_confirmed_write(5, 44, 125, 1_020);
        let old = transmitted_audio_report(&src, &publisher, 1_030).unwrap();
        assert_eq!((old.raw, old.merged), (5, 44));
        publisher.feedback_epoch.fetch_add(1, Ordering::Release);
        queue(1_100);
        for seq in 150..=175 {
            if seq != 153 {
                assert!(stream.observe_bound_sequence(revision, seq, Some((0, 1))));
            }
        }
        let mixed = feedback.snapshot(1_110).unwrap();
        assert_eq!(mixed.held.map(|row| row.0), Some(44));
        mixed.record_confirmed_write(5, 44, 160, 1_120);
        assert!(transmitted_audio_report(&src, &publisher, 1_130).is_none());
        let actual = transmitted_audio_provenance(&src, &publisher, 1_130).unwrap();
        assert_eq!((actual.report.raw, actual.report.merged), (5, 44));
        assert_eq!(
            actual.interval,
            PublisherReportInterval::Mixed {
                expected: 11,
                received: 10
            }
        );
        let before = RTP_MIXED_DOWNLINK_ADVERSE.load(Ordering::Relaxed);
        let wire = audio_receipt_provenance(&src, &publisher, 6, 0, 1, 1_130);
        assert!(wire.mixed.is_some());
        assert_eq!(wire.downlink.map(|row| row.0), Some(44));
        assert!(RTP_MIXED_DOWNLINK_ADVERSE.load(Ordering::Relaxed) > before);
        let mut downstream = direct_audio_observation(&src, &publisher, 1_130).unwrap();
        assert!(actual.same_downlink(&downstream));
        downstream.receiver = Arc::new(RtpEndpoint::new(Weak::new()));
        assert!(
            !actual.same_downlink(&downstream),
            "recipient replacement cannot combine proof"
        );
        downstream.receiver = subscriber.clone();
        downstream.stamp.epoch.1 += 1;
        assert!(
            !actual.same_downlink(&downstream),
            "new subscriber transport invalidates old interval"
        );
        downstream.stamp.epoch.1 -= 1;
        downstream.stamp.revision += 1;
        assert!(
            !actual.same_downlink(&downstream),
            "numbering rebind invalidates old interval"
        );
        assert_eq!(
            feedback.held(1_130),
            Some((17, 44)),
            "real legacy pressure remains"
        );
        feedback
            .snapshot(1_140)
            .unwrap()
            .record_confirmed_write(5, 44, 175, 1_150);
        let current = transmitted_audio_report(&src, &publisher, 1_160).unwrap();
        assert_eq!((current.raw, current.merged), (5, 44));
        assert_ne!(old.report_serial, current.report_serial);
        let retired = feedback.snapshot(1_170).unwrap();
        let new_revision = stream.bind(17);
        assert!(stream.observe_bound_sequence(new_revision, 180, Some((0, 1))));
        retired.record_confirmed_write(0, 0, 180, 1_180);
        assert!(transmitted_audio_report(&src, &publisher, 1_190).is_none());
        set_rtp_routes(&source, None, None, None, None);
        HUB.lock().unwrap().remove(&src);
        HUB.lock().unwrap().remove(&dst);
        ROUTES.lock().unwrap().remove(&src);
    }

    fn assert_expired_r20_recovery(
        src: &str,
        publisher: &Arc<RtpEndpoint>,
        feedback: &AudioDownlinkFeedback,
        push: &impl Fn(u16, u64, bool),
    ) {
        // A recoverable-looking transport window can outlive the 1500ms
        // independent RR envelope. It must not emit an invalid extension and
        // cause the browser to discard fresh numeric publisher receipts.
        feedback
            .snapshot(2700)
            .unwrap()
            .record_write(0, 35, 101, 2700);
        for seq in 155..185 {
            push(seq, 2300 + 20 * u64::from(seq - 155), true);
        }
        let old_rr = audio_receipt_provenance_with_twcc(src, publisher, 8, 0, 0, 2920, true);
        assert!(
            old_rr.downlink.is_some(),
            "original adverse RR remains visible"
        );
        assert_eq!(old_rr.downlink.unwrap().0, 35);
        assert!(old_rr.merge.is_some());
        assert!(
            old_rr.downlink_recovery.is_none(),
            "old optional proof must not poison fresh base receipt"
        );
    }

    #[test]
    fn r20_v8_recovery_proves_only_new_primary_delivery_after_exact_held_rr() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("r20-recovery-source");
        let target = id("r20-recovery-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let mut receiver = RtpEndpoint::new(Weak::new());
        receiver.twcc = Some(Mutex::new(TwccLedger::default()));
        let receiver = Arc::new(receiver);
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();
        let revision = publisher.audio_feedback.bind(17);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), receiver.clone());
        }
        set_rtp_routes(
            &source,
            Some(vec![target]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
        record_bound_test_audio_loss((&src, &publisher), (&dst, &receiver), 35, 1000);
        feedback
            .snapshot(1100)
            .unwrap()
            .record_write(0, 35, 100, 1100);
        let stamp = receiver
            .audio_history
            .lock()
            .unwrap()
            .stamp(&publisher, &receiver);
        let push = |seq: u16, at: u64, acknowledged: bool| {
            let mut ledger = receiver.twcc.as_ref().unwrap().lock().unwrap();
            let packet = short_route_packet(seq);
            let ticket = ledger.reserve(RtpRouteKind::Audio, &publisher, stamp, &packet, at);
            ledger.mark_primary(ticket, Some(revision));
            ledger.mark_wire(ticket, seq);
            ledger.complete(ticket, true);
            let row = ledger.take(twcc_seq(ticket), at).unwrap();
            ledger.observe_clean_audio(&row, acknowledged);
        };
        for seq in 100..130 {
            push(seq, 1020 + 20 * u64::from(seq - 100), true);
        }
        let v7 = audio_receipt_provenance_with_twcc(&src, &publisher, 7, 0, 0, 1650, true);
        let v8 = audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1650, true);
        assert_eq!(v7.downlink, v8.downlink);
        assert_eq!(v7.merge, v8.merge);
        assert!(v7.downlink_recovery.is_none());
        assert!(
            audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1650, false)
                .downlink_recovery
                .is_none()
        );
        let proof = v8.downlink_recovery.unwrap();
        assert_eq!(proof.held_serial, v8.downlink_serial);
        assert_eq!(
            (proof.expected, proof.duration_ms, proof.age_ms),
            (30, 580, 50)
        );
        assert_eq!(v8.downlink.unwrap().0, 35);
        assert!(
            audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1851, true)
                .downlink_recovery
                .is_none()
        );
        push(130, 1620, false);
        assert!(
            audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1650, true)
                .downlink_recovery
                .is_none()
        );
        for seq in 131..155 {
            let at = 1640 + 20 * u64::from(seq - 131) + if seq >= 139 { 120 } else { 0 };
            push(seq, at, true);
        }
        assert!(
            audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 2270, true)
                .downlink_recovery
                .is_none(),
            "nonempty cadence gap cannot certify recovery"
        );
        assert_expired_r20_recovery(&src, &publisher, &feedback, &push);
        receiver.feedback_epoch.fetch_add(1, Ordering::Release);
        assert!(
            audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1650, true)
                .downlink_recovery
                .is_none()
        );
        set_rtp_routes(&source, None, None, None, None);
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[test]
    fn r20_receipt_scope_rejects_rebinding_and_mismatched_epoch_before_serialization() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("r20-receipt-source");
        let target = id("r20-receipt-target");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();
        publisher.audio_feedback.bind(17);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        let admit = || {
            set_rtp_routes(
                &source,
                Some(vec![target.clone()]),
                None,
                None,
                Some(Arc::new(|_| true)),
            );
        };
        admit();
        record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 46, 1000);
        feedback
            .snapshot(1010)
            .unwrap()
            .record_write(0, 46, 100, 1020);
        let original = AudioReceiptScope::capture(&src, &publisher).unwrap();
        let proved = audio_receipt_provenance_with_twcc(&src, &publisher, 7, 0, 0, 1030, false);
        assert_eq!(proved.downlink.map(|row| row.0), Some(46));
        assert_eq!(proved.merge.unwrap().merged, 46);
        assert!(original.current(&src, &publisher));

        // A caller whose dispatch epoch was already retired cannot serialize
        // otherwise genuine current direct observations under that old header.
        let wrong = audio_receipt_provenance_with_twcc(&src, &publisher, 7, 0, 1, 1030, false);
        assert_eq!(wrong.downlink, None);
        assert_eq!(wrong.downlink_serial, 0);
        assert!(wrong.merge.is_none() && wrong.mixed.is_none() && wrong.audio_interval.is_none());
        assert!(wrong.publisher_motion.is_none() && wrong.video.is_none());

        // Same SSRC rebind is a new publisher observation owner; same numeric
        // session/SSRC does not make the old capsule safe.
        publisher.audio_feedback.bind(17);
        assert!(!original.current(&src, &publisher));
        record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 46, 1040);
        let rebound = AudioReceiptScope::capture(&src, &publisher).unwrap();
        assert!(rebound.current(&src, &publisher));
        subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
        assert!(!rebound.current(&src, &publisher));
        record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 46, 1050);
        let rotated = AudioReceiptScope::capture(&src, &publisher).unwrap();
        assert!(rotated.current(&src, &publisher));
        let other = Arc::new(RtpEndpoint::new(Weak::new()));
        HUB.lock().unwrap().insert(dst.clone(), other);
        assert!(!rotated.current(&src, &publisher));
        HUB.lock().unwrap().insert(dst.clone(), subscriber.clone());
        set_rtp_routes(&source, None, None, None, None);
        assert!(!rotated.current(&src, &publisher));
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    #[test]
    fn direct_downlink_proof_requires_current_single_recipient() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("r15-direct-source");
        let target = id("r15-direct-target");
        let unrelated = id("r15-direct-unrelated");
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        let other_publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let route_owner = key(&source);
        let dst = key(&target);
        let other_id = key(&unrelated);
        publisher.audio_feedback.bind(0x0A0B_0C0D);
        other_publisher.audio_feedback.bind(0x0A0B_0C0D);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(route_owner.clone(), Arc::clone(&publisher));
            hub.insert(dst.clone(), Arc::clone(&subscriber));
            hub.insert(other_id.clone(), Arc::clone(&other_publisher));
        }
        let admit = || {
            set_rtp_routes(
                &source,
                Some(vec![target.clone()]),
                None,
                None,
                Some(Arc::new(|_| true)),
            );
        };
        let queue = |fraction, now| {
            record_bound_test_audio_loss(
                (&route_owner, &publisher),
                (&dst, &subscriber),
                fraction,
                now,
            );
        };
        admit();
        assert_eq!(
            direct_audio_downlink(&route_owner, &publisher, 10_000),
            None
        );
        queue(200, 10_000);
        assert_eq!(
            direct_audio_downlink(&route_owner, &publisher, 10_100),
            Some((200, 100))
        );
        assert_eq!(
            direct_audio_downlink(&other_id, &other_publisher, 10_100),
            None
        );
        assert_eq!(
            direct_audio_downlink(&route_owner, &publisher, 15_000),
            None
        );
        queue(0, 15_050);
        assert_eq!(
            direct_audio_downlink(&route_owner, &publisher, 15_100),
            Some((0, 50))
        );
        set_rtp_routes(
            &source,
            Some(vec![target.clone(), unrelated.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
        assert_eq!(
            direct_audio_downlink(&route_owner, &publisher, 15_100),
            None
        );
        admit();
        for endpoint in [&publisher, &subscriber] {
            queue(0, 15_100);
            assert_eq!(
                direct_audio_downlink(&route_owner, &publisher, 15_200),
                Some((0, 100))
            );
            endpoint
                .transport_generation
                .fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                direct_audio_downlink(&route_owner, &publisher, 15_200),
                None
            );
        }
        let mut hub = HUB.lock().unwrap();
        hub.remove(&route_owner);
        hub.remove(&dst);
        hub.remove(&other_id);
        drop(hub);
        ROUTES.lock().unwrap().remove(&route_owner);
    }

    #[test]
    fn audio_downlink_merge_preserves_own_leg_stats() {
        let ssrc = 0x0A0B_0C0D;
        let rr = |ssrc: u32, fraction_lost: u8| -> Box<dyn rtcp::packet::Packet + Send + Sync> {
            Box::new(ReceiverReport {
                ssrc: 7,
                reports: vec![ReceptionReport {
                    ssrc,
                    fraction_lost,
                    total_lost: 3,
                    last_sequence_number: 900,
                    jitter: 11,
                    last_sender_report: 0x1234,
                    delay: 99,
                }],
                profile_extensions: bytes::Bytes::new(),
            })
        };
        let lookup = |report_ssrc: u32| (report_ssrc == ssrc).then_some(5);
        let merged = merge_downlink_loss(&[rr(ssrc, 0), rr(0x0101_0101, 0)], lookup)
            .expect("the publisher's RR is raised");
        let first = merged[0]
            .as_any()
            .downcast_ref::<ReceiverReport>()
            .expect("rr");
        assert_eq!(first.reports[0].fraction_lost, 5);
        assert_eq!(
            (
                first.reports[0].total_lost,
                first.reports[0].jitter,
                first.reports[0].last_sender_report,
                first.reports[0].delay
            ),
            (3, 11, 0x1234, 99),
            "own leg stats kept"
        );
        let other = merged[1]
            .as_any()
            .downcast_ref::<ReceiverReport>()
            .expect("rr");
        assert_eq!(other.reports[0].fraction_lost, 0, "other streams untouched");
        assert!(
            merge_downlink_loss(&[rr(ssrc, 30)], lookup).is_none(),
            "own higher loss wins"
        );
    }

    #[test]
    fn track_replacement_clears_only_its_feedback() {
        let audio = StreamFeedback::default();
        let video = StreamFeedback::default();
        for stream in [&audio, &video] {
            stream.bind(7);
            stream.observe_sequence(65535);
            stream.observe_sequence(3);
            let mut loss = stream.loss.lock().unwrap();
            loss.record("a", (9, false), 1000, Weak::new(), UNBOUND_TEST_STAMP);
        }
        video.bind(8);
        assert_eq!(video.ext_seq.load(Ordering::Relaxed), 0);
        assert_eq!(video.loss.lock().unwrap().take_worst(1200), None);
        assert_eq!(audio.ext_seq.load(Ordering::Relaxed), 65539);
        assert_eq!(audio.loss.lock().unwrap().take_worst(1200), Some(9));
    }

    #[test]
    fn upstream_report_interval_cannot_inherit_a_new_feedback_epoch() {
        let mut ingress = PublisherIngressInterval {
            initial_binding: true,
            ..Default::default()
        };
        ingress.observe((0, 0), 65_530);
        ingress.observe((0, 0), 65_535);
        assert!(ingress.accepts_written_report((0, 0), 65_535));
        ingress.observe((0, 1), 65_540);
        ingress.observe((0, 1), 65_560);
        assert!(
            !ingress.accepts_written_report((0, 1), 65_538),
            "retired ingress"
        );
        assert!(
            !ingress.accepts_written_report((0, 1), 65_550),
            "first mixed interval"
        );
        assert!(
            ingress.accepts_written_report((0, 1), 65_560),
            "whole interval is current"
        );
        assert!(!ingress.accepts_written_report((0, 1), 65_560), "duplicate");
        assert!(
            !ingress.accepts_written_report((0, 1), 65_561),
            "future sequence"
        );
        assert!(
            !ingress.accepts_written_report((0, 2), 65_560),
            "restart before ingress"
        );
        // Unknown/duplicate observations must not move the ingress boundary.
        ingress.observe((0, 1), 65_542);
        ingress.observe((0, 1), 65_570);
        assert!(ingress.accepts_written_report((0, 1), 65_570));
        let mut fresh_after_restart = PublisherIngressInterval::default();
        fresh_after_restart.observe((0, 2), 100);
        assert!(!fresh_after_restart.accepts_written_report((0, 2), 100));
        fresh_after_restart.observe((0, 2), 110);
        assert!(fresh_after_restart.accepts_written_report((0, 2), 110));
    }

    #[test]
    fn mixed_publisher_suffix_counts_only_confirmed_advancing_ingress() {
        for mode in [
            "actual",
            "wrap",
            "unknown-baseline",
            "unknown-old-end",
            "unknown-new-end",
            "too-wide",
        ] {
            let mut ingress = PublisherIngressInterval {
                initial_binding: true,
                ..Default::default()
            };
            let first = if mode == "wrap" { u32::MAX - 4 } else { 100 };
            let sequence = |delta: u32| first.wrapping_add(delta);
            ingress.observe((0, 0), sequence(0));
            ingress.observe((0, 0), sequence(2));
            if mode != "unknown-baseline" {
                assert!(ingress.accepts_written_report(
                    (0, 0),
                    sequence(if mode == "unknown-old-end" { 1 } else { 2 })
                ));
            }
            for n in 5..=if mode == "too-wide" { 530 } else { 20 } {
                if n != 8 && !(mode == "unknown-new-end" && n == 18) {
                    ingress.observe((0, 1), sequence(n));
                }
            }
            // An old reordered sample and duplicate must not fill a hole.
            ingress.observe((0, 1), sequence(8));
            let end = if mode == "too-wide" { 530 } else { 18 };
            let got = ingress.classify_written_report((0, 1), sequence(end));
            if mode == "actual" || mode == "wrap" {
                assert_eq!(
                    got,
                    PublisherReportInterval::Mixed {
                        expected: 14,
                        received: 13
                    }
                );
                assert_eq!(
                    ingress.classify_written_report((0, 1), sequence(end)),
                    PublisherReportInterval::Unknown
                );
                assert_eq!(
                    ingress.classify_written_report((0, 1), sequence(20)),
                    PublisherReportInterval::Current
                );
            } else {
                assert_eq!(got, PublisherReportInterval::Unknown, "{mode}");
            }
        }
    }

    #[test]
    fn audio_padding_advances_transport_report_without_fabricating_speech() {
        let stream = StreamFeedback::default();
        let revision = stream.bind(17);
        let observe = |seq, epoch, media| {
            assert!(stream.observe_bound_sequence_with_payload(revision, seq, Some(epoch), media));
        };
        let classify = |epoch, highest| {
            stream
                .audio_ingress
                .lock()
                .unwrap()
                .classify_written_report(epoch, highest)
        };
        observe(100, (0, 0), true);
        observe(101, (0, 0), false); // RTCP highest can be padding.
        assert_eq!(classify((0, 0), 101), PublisherReportInterval::Current);
        for seq in 110..=124 {
            observe(seq, (0, 1), seq != 124);
        }
        assert_eq!(
            classify((0, 1), 124),
            PublisherReportInterval::Mixed {
                expected: 15,
                received: 14
            }
        );
        // A padding-only post-epoch interval must not be a speech suffix.
        for seq in 130..=144 {
            observe(seq, (0, 2), false);
        }
        assert_eq!(classify((0, 2), 144), PublisherReportInterval::Unknown);
        observe(145, (0, 2), true);
        observe(146, (0, 2), false);
        assert_eq!(classify((0, 2), 146), PublisherReportInterval::Current);
        assert_eq!(classify((0, 2), 147), PublisherReportInterval::Unknown);
    }

    #[test]
    fn same_ssrc_rebinding_retires_pending_ingress_and_report() {
        let stream = StreamFeedback::default();
        let old = stream.bind(17);
        assert!(stream.observe_bound_sequence(old, 700, Some((0, 0))));
        let new = stream.bind(17);
        assert_ne!(old, new);
        assert!(!stream.observe_bound_sequence(old, 701, Some((0, 0))));
        assert_eq!(stream.ext_seq.load(Ordering::Acquire), 0);
        assert!(stream.observe_bound_sequence(new, 100, Some((0, 0))));
        assert_eq!(stream.ext_seq.load(Ordering::Acquire), 100);
        let mut ingress = stream.audio_ingress.lock().unwrap();
        assert!(!ingress.accepts_written_report((0, 0), 701));
        assert!(
            !ingress.accepts_written_report((0, 0), 100),
            "same-SSRC rebinding must establish a new baseline"
        );
        drop(ingress);
        assert!(stream.observe_bound_sequence(new, 110, Some((0, 0))));
        assert!(
            stream
                .audio_ingress
                .lock()
                .unwrap()
                .accepts_written_report((0, 0), 110)
        );
    }

    #[test]
    fn initial_rtp_zero_wrap_and_generation_only_restart_have_real_boundaries() {
        let stream = StreamFeedback::default();
        let revision = stream.bind(17);
        assert!(stream.observe_bound_sequence(revision, 0, Some((0, 0))));
        assert!(stream.observe_bound_sequence(revision, u16::MAX, None));
        assert_eq!(stream.ext_seq.load(Ordering::Acquire), 0);
        assert!(stream.observe_bound_sequence(revision, 1, Some((0, 0))));
        assert_eq!(stream.ext_seq.load(Ordering::Acquire), 1);
        assert!(
            stream
                .audio_ingress
                .lock()
                .unwrap()
                .accepts_written_report((0, 0), 1)
        );
        // Failed ICE can change transport generation while local feedback epoch stays unchanged.
        assert!(stream.observe_bound_sequence(revision, 10, Some((1, 0))));
        assert!(
            !stream
                .audio_ingress
                .lock()
                .unwrap()
                .accepts_written_report((1, 0), 10)
        );
        assert!(stream.observe_bound_sequence(revision, 20, Some((1, 0))));
        assert!(
            stream
                .audio_ingress
                .lock()
                .unwrap()
                .accepts_written_report((1, 0), 20)
        );
    }

    #[test]
    fn extended_audio_sequence_wraps_and_ignores_reordering() {
        assert_eq!(extend_sequence(0, 65_530), 65_530);
        assert_eq!(extend_sequence(65_530, 65_535), 65_535);
        assert_eq!(extend_sequence(65_535, 2), 0x1_0002);
        assert_eq!(
            extend_sequence(0x1_0002, 65_534),
            0x1_0002,
            "late packet keeps the maximum"
        );
        assert_eq!(extend_sequence(0x1_0002, 3), 0x1_0003);
    }

    #[test]
    fn unrouted_without_or_with_revoked_snapshot() {
        let id =
            SessionId::from_opaque(ucr_model::OpaqueId::new("rtp-test-publisher").expect("id"));
        assert!(resolve_routes(&id, RtpRouteKind::Video).is_empty());
        set_rtp_routes(&id, None, None, None, None);
        assert!(resolve_routes(&id, RtpRouteKind::Audio).is_empty());
        assert!(resolve_routes(&id, RtpRouteKind::Video).is_empty());
    }
}

#[cfg(test)]
mod route_age_tests {
    use super::*;

    #[test]
    fn warning_does_not_extend_snapshot_lifetime() {
        for (ms, warned, expired) in [
            (749, false, false),
            (750, true, false),
            (999, true, false),
            (1000, true, true),
            (1300, true, true),
            (2100, true, true),
        ] {
            let age = Duration::from_millis(ms);
            assert_eq!(age >= RTP_ROUTE_WARN_AGE, warned, "{ms}");
            assert_eq!(route_snapshot_expired(age), expired, "{ms}");
        }
    }

    #[test]
    fn stalled_refresh_preserves_ingress_but_stops_charge_and_egress() {
        let session = |name| SessionId::from_opaque(ucr_model::OpaqueId::new(name).unwrap());
        let a = session("r15-flow-a");
        let b = session("r15-flow-b");
        let (ka, kb) = (key(&a), key(&b));
        let source = Arc::new(RtpEndpoint::new(Weak::new()));
        let target = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(ka.clone(), Arc::clone(&source));
            hub.insert(kb.clone(), Arc::clone(&target));
        }
        let charged = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&charged);
        let meter = Arc::new(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
            true
        });
        let kind = RtpRouteKind::Audio;
        let flow = &source.flow[kind.index()];
        set_rtp_routes(&a, Some(vec![b.clone()]), None, None, Some(meter.clone()));
        assert!(charge_route(&ka, &source, &kb, &target, kind, 120).is_ok());
        assert_eq!(charged.load(Ordering::Relaxed), 1);
        assert_eq!(
            empty_route_reason(&ka, &source, RtpRouteKind::Video),
            RouteDrop::Denied
        );
        {
            let mut routes = ROUTES.lock().unwrap();
            routes.get_mut(&ka).unwrap().at =
                Instant::now().checked_sub(RTP_ROUTE_MAX_AGE).unwrap();
        }
        for _ in 0..3 {
            flow.ingress.fetch_add(1, Ordering::Relaxed);
            let dropped = charge_route(&ka, &source, &kb, &target, kind, 120).unwrap_err();
            assert_eq!(dropped, RouteDrop::Stale);
            flow.record_drop(dropped);
        }
        let snapshot = flow.snapshot();
        assert_eq!(
            (
                snapshot.ingress_packets,
                snapshot.egress_packets,
                snapshot.stale_routes
            ),
            (3, 0, 3)
        );
        assert_eq!(
            charged.load(Ordering::Relaxed),
            1,
            "stale packets never touch quota"
        );
        set_rtp_routes(&a, Some(vec![b.clone()]), None, None, Some(meter));
        assert!(charge_route(&ka, &source, &kb, &target, kind, 120).is_ok());
        assert_eq!(charged.load(Ordering::Relaxed), 2);
        let new_target = Arc::new(RtpEndpoint::new(Weak::new()));
        HUB.lock()
            .unwrap()
            .insert(kb.clone(), Arc::clone(&new_target));
        assert_eq!(
            charge_route(&ka, &source, &kb, &target, kind, 120),
            Err(RouteDrop::PeerReplaced)
        );
        assert_eq!(
            new_target.flow[kind.index()].snapshot(),
            RtpStreamFlowCounters::default()
        );
        let mut hub = HUB.lock().unwrap();
        hub.remove(&ka);
        hub.remove(&kb);
        ROUTES.lock().unwrap().remove(&ka);
    }
}

#[cfg(test)]
mod fast_audio_receipt_tests {
    use super::*;

    #[tokio::test]
    async fn stalled_optional_loss_write_cannot_consume_the_receipt_tick() {
        let before = RTP_LOSS_RELAY_TIMEOUTS.load(Ordering::Relaxed);
        assert!(!bounded_loss_relay(std::future::pending::<Result<usize, ()>>()).await);
        assert!(!bounded_loss_relay(std::future::pending::<Result<usize, ()>>()).await);
        assert!(RTP_LOSS_RELAY_TIMEOUTS.load(Ordering::Relaxed) >= before + 2);
        // The peer's normal writes remain usable, and a timed-out or empty
        // write is never counted as a relayed RR. Even two stuck optional
        // writes plus the established AudioReceipts budget fit one tick.
        assert!(bounded_loss_relay(async { Ok::<usize, ()>(12) }).await);
        assert!(!bounded_loss_relay(async { Ok::<usize, ()>(0) }).await);
        assert!(!bounded_loss_relay(async { Err::<usize, ()>(()) }).await);
        assert!(
            2 * RTP_LOSS_RELAY_WRITE_TIMEOUT + Duration::from_millis(40)
                < RTP_LOSS_FEEDBACK_INTERVAL
        );
    }

    #[tokio::test]
    async fn visual_writer_and_keyframe_control_cannot_pin_the_canonical_media_owner() {
        let pending = || std::future::pending::<Result<usize, webrtc::Error>>();
        let outer = Duration::from_millis(300);
        let epoch = (2, 3);
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: 71,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[1, 2, 3]),
        };
        let mut history = PacketHistory::new();
        history.reference_pending = true;
        for kind in [RtpRouteKind::Video, RtpRouteKind::Screen] {
            let stalled = tokio::time::timeout(outer, media_write(kind, None, pending()))
                .await
                .expect("stalled visual writer must yield before next media observation");
            assert!(stalled.timed_out);
            assert!(!stalled.accepted && !stalled.transmitted);
            assert!(!history.observe_write(&packet, 100, &stalled, kind, epoch));
            assert!(history.slots[71 % RTP_HISTORY_SLOTS].is_none());
            assert!(history.reference_pending);
        }
        let next = AtomicU64::new(0);
        assert!(reserve_keyframe(&next, 100));
        let before = RTP_KEYFRAME_WRITE_TIMEOUTS.load(Ordering::Relaxed);
        assert!(
            !tokio::time::timeout(outer, write_keyframe_request(&next, 100, pending()))
                .await
                .expect("stalled PLI must not pin the media owner")
        );
        assert!(RTP_KEYFRAME_WRITE_TIMEOUTS.load(Ordering::Relaxed) > before);
        assert!(
            history.reference_pending,
            "uncertain PLI does not clear pending reference"
        );
        assert!(!reserve_keyframe(&next, 200));
        assert!(reserve_keyframe(&next, 400));
        let empty = async { Ok::<usize, webrtc::Error>(0) };
        assert!(!write_keyframe_request(&next, 400, empty).await);
        assert!(!reserve_keyframe(&next, 449));
        assert!(reserve_keyframe(&next, 450));
        let sent = async { Ok::<usize, webrtc::Error>(8) };
        assert!(write_keyframe_request(&next, 450, sent).await);
        retry_empty_keyframe(&next, 400);
        assert!(!reserve_keyframe(&next, 699));
        assert!(reserve_keyframe(&next, 700));
        let written = media_write(RtpRouteKind::Video, None, async { Ok(3) }).await;
        assert!(history.observe_write(&packet, 150, &written, RtpRouteKind::Video, epoch));
        let stored = history.slots[71 % RTP_HISTORY_SLOTS].as_ref().unwrap();
        assert_eq!(stored.transmitted_epoch, Some(epoch));
        assert_eq!(stored.packet.payload, packet.payload);
        // Speech is independent: the optional-camera deadline cannot drop a
        // normally completing speech write, even if a visual batch expired.
        let speech = media_write(
            RtpRouteKind::Audio,
            Some(tokio::time::Instant::now()),
            async { Ok(5) },
        )
        .await;
        assert!(speech.transmitted && !speech.timed_out);
        let stalled =
            tokio::time::timeout(outer, media_write(RtpRouteKind::Audio, None, pending()))
                .await
                .expect("stalled speech must yield to later packets");
        assert!(stalled.timed_out && !stalled.accepted && !stalled.transmitted);
    }

    #[tokio::test]
    async fn optional_speech_repair_yields_at_its_deadline_without_cutting_normal_speech() {
        let deadline = tokio::time::Instant::now() + RTP_SPEECH_REPAIR_BATCH_TIMEOUT;
        let stalled = subscriber_media_write(
            RtpRouteKind::Audio,
            SubscriberWritePolicy::OptionalSpeechRepair(deadline),
            std::future::pending(),
        )
        .await;
        assert!(stalled.timed_out && !stalled.accepted && !stalled.transmitted);
        let polled = std::cell::Cell::new(false);
        let late = subscriber_media_write(
            RtpRouteKind::Audio,
            SubscriberWritePolicy::OptionalSpeechRepair(deadline),
            async {
                polled.set(true);
                Ok(10)
            },
        )
        .await;
        assert!(
            late.timed_out && !polled.get(),
            "expired optional repair cannot submit another write"
        );
        let normal = subscriber_media_write(
            RtpRouteKind::Audio,
            SubscriberWritePolicy::Ordinary(Some(deadline)),
            async {
                tokio::time::sleep(RTP_SPEECH_REPAIR_BATCH_TIMEOUT + Duration::from_millis(5))
                    .await;
                Ok(10)
            },
        )
        .await;
        assert!(
            normal.transmitted && !normal.timed_out,
            "fresh ordinary speech retains its independent writer"
        );
    }

    #[tokio::test]
    async fn visual_repair_batch_does_not_submit_after_its_absolute_deadline() {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
        let first = tokio::time::timeout(
            Duration::from_millis(250),
            media_write(RtpRouteKind::Video, Some(deadline), std::future::pending()),
        )
        .await
        .expect("repair must yield at the batch deadline");
        assert!(first.timed_out && !first.transmitted);
        let submitted = AtomicU64::new(0);
        let next = media_write(RtpRouteKind::Video, Some(deadline), async {
            submitted.fetch_add(1, Ordering::Relaxed);
            Ok(6)
        })
        .await;
        assert!(next.timed_out && !next.accepted);
        assert_eq!(submitted.load(Ordering::Relaxed), 0);
        let fresh = media_write(RtpRouteKind::Video, None, async { Ok(6) }).await;
        assert!(fresh.transmitted);
    }

    #[test]
    fn v2_counts_only_fresh_media_not_duplicates_or_late_packets() {
        let endpoint = RtpEndpoint::new(Weak::new());
        let mut sequence = PublisherSequence::default();
        for seq in [65534u16, 65535, 0, 0, 65535, 1, 3, 2] {
            let packet = webrtc::rtp::packet::Packet {
                header: webrtc::rtp::header::Header {
                    sequence_number: seq,
                    ..Default::default()
                },
                payload: bytes::Bytes::from_static(&[1]),
            };
            assert_eq!(
                sequence.observe_forwarded_packet(&endpoint, RtpRouteKind::Audio, &packet),
                None
            );
        }
        assert_eq!(endpoint.audio_received.load(Ordering::Acquire), 8);
        assert_eq!(endpoint.audio_unique_received.load(Ordering::Acquire), 5);
        let empty = webrtc::rtp::packet::Packet::default();
        assert_eq!(
            sequence.observe_forwarded_packet(&endpoint, RtpRouteKind::Audio, &empty),
            None
        );
        assert_eq!(endpoint.audio_unique_received.load(Ordering::Acquire), 5);
        assert_eq!(endpoint.audio_received.load(Ordering::Acquire), 8);
        assert_eq!(
            endpoint.flow[RtpRouteKind::Audio.index()]
                .ingress
                .load(Ordering::Relaxed),
            9
        );
    }

    type RecordedNack = (Instant, u32, Vec<u16>);

    struct RecordingRtcpWriter {
        nacks: Arc<Mutex<Vec<RecordedNack>>>,
    }

    impl webrtc::interceptor::RTCPWriter for RecordingRtcpWriter {
        fn write<'a, 'b, 'c, 'async_trait>(
            &'a self,
            pkts: &'b [Box<dyn rtcp::packet::Packet + Send + Sync>],
            _attributes: &'c webrtc::interceptor::Attributes,
        ) -> BoxedFuture<'async_trait, InterceptorResult<usize>>
        where
            'a: 'async_trait,
            'b: 'async_trait,
            'c: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let now = Instant::now();
                for pkt in pkts {
                    if let Some(nack) = pkt.as_any().downcast_ref::<TransportLayerNack>() {
                        let seqs: Vec<u16> = nack
                            .nacks
                            .iter()
                            .flat_map(
                                webrtc::rtcp::transport_feedbacks::transport_layer_nack::NackPair::packet_list,
                            )
                            .collect();
                        if let Ok(mut guard) = self.nacks.lock() {
                            guard.push((now, nack.media_ssrc, seqs));
                        }
                    }
                }
                Ok(0)
            })
        }
    }

    struct SeqRtpReader {
        seqs: Arc<Mutex<VecDeque<u16>>>,
    }

    impl webrtc::interceptor::RTPReader for SeqRtpReader {
        fn read<'a, 'b, 'c, 'async_trait>(
            &'a self,
            _buf: &'b mut [u8],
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
            let attrs = attributes.clone();
            Box::pin(async move {
                let seq = self
                    .seqs
                    .lock()
                    .ok()
                    .and_then(|mut q| q.pop_front())
                    .unwrap_or(0);
                Ok((
                    webrtc::rtp::packet::Packet {
                        header: webrtc::rtp::header::Header {
                            sequence_number: seq,
                            ..Default::default()
                        },
                        payload: bytes::Bytes::from_static(&[0x90, 0x80, 0x01]),
                    },
                    attrs,
                ))
            })
        }
    }

    #[tokio::test]
    async fn publisher_nack_is_immediate_and_paced() {
        let mut engine = MediaEngine::default();
        register_rtp_codecs(&mut engine).expect("register codecs");
        let registry = register_rtp_interceptors(
            webrtc::interceptor::registry::Registry::new(),
            &mut engine,
            AudioDownlinkFeedback::default(),
        )
        .expect("register interceptors");
        let chain = registry.build("test-pub-nack").expect("build chain");

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let writer: RtcpWriterArc = Arc::new(RecordingRtcpWriter {
            nacks: Arc::clone(&recorded),
        });
        let _bound_writer = chain.bind_rtcp_writer(writer).await;

        let seqs = Arc::new(Mutex::new(VecDeque::from([10u16, 12u16, 11u16])));
        let reader: RtpReaderArc = Arc::new(SeqRtpReader {
            seqs: Arc::clone(&seqs),
        });
        let mut info = StreamInfo {
            ssrc: 0x4242,
            ..Default::default()
        };
        info.rtcp_feedback
            .push(webrtc::interceptor::stream_info::RTCPFeedback {
                typ: "nack".to_owned(),
                parameter: String::new(),
            });
        let bound_reader = chain.bind_remote_stream(&info, reader).await;

        let mut buf = [0u8; 64];
        let attrs = webrtc::interceptor::Attributes::new();
        // First packet (seq 10) — no gap.
        let _ = bound_reader.read(&mut buf, &attrs).await.expect("read 10");
        // Second packet (seq 12) — gap at seq 11 must trigger immediate NACK.
        let gap_at = Instant::now();
        let _ = bound_reader.read(&mut buf, &attrs).await.expect("read 12");
        tokio::time::sleep(Duration::from_millis(8)).await;
        let first_count = recorded.lock().expect("lock").len();
        assert_eq!(
            first_count, 1,
            "missing seq 11 must trigger an immediate NACK without waiting for a 20ms poll tick"
        );
        {
            let guard = recorded.lock().expect("lock");
            assert_eq!(guard[0].1, 0x4242);
            assert_eq!(guard[0].2, vec![11]);
            assert!(guard[0].0.duration_since(gap_at) < Duration::from_millis(10));
        }

        // During the 60ms retry cooldown (wait 35ms more -> total ~43ms),
        // no duplicate NACK storm may be sent.
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert_eq!(
            recorded.lock().expect("lock").len(),
            1,
            "missing seq 11 must be paced (no 20ms duplicate NACK storm)"
        );

        // After the 60ms cooldown elapses, one paced retry NACK is sent.
        tokio::time::sleep(Duration::from_millis(45)).await;
        let after_retry = recorded.lock().expect("lock").len();
        assert_eq!(after_retry, 2, "one paced retry NACK after cooldown");

        // Late packet (seq 11) arrives -> cancels further NACKs.
        let _ = bound_reader.read(&mut buf, &attrs).await.expect("read 11");
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert_eq!(
            recorded.lock().expect("lock").len(),
            2,
            "late arrival of seq 11 must cancel further NACKs"
        );

        chain.unbind_remote_stream(&info).await;
        let _ = chain.close().await;
    }

    #[test]
    fn publisher_nack_stream_immediate_pacing_cancel_expiry_and_wrap() {
        let mut s = PublisherNackStream::default();
        // Initial packet: no gap.
        assert!(s.observe_rtp(65534, 1_000).is_empty());
        // Wraparound gap: 65535 and 0 are missing -> immediate NACK at t=1000.
        assert_eq!(s.observe_rtp(1, 1_000), vec![65535, 0]);
        // Within retry cooldown (<60ms): no duplicate NACK.
        assert!(s.poll_retries(1_020).is_empty());
        assert!(s.poll_retries(1_059).is_empty());
        // At 60ms cooldown: paced retry for both missing seqs.
        assert_eq!(s.poll_retries(1_060), vec![0, 65535]);
        // Late arrival of seq 65535 cancels it immediately.
        assert!(s.observe_rtp(65535, 1_090).is_empty());
        assert_eq!(s.poll_retries(1_120), vec![0]);
        // Exhaust attempts / max age -> bounded expiry stops infinite NACK storms.
        assert_eq!(s.poll_retries(1_180), vec![0]);
        assert_eq!(s.poll_retries(1_240), vec![0]);
        assert_eq!(s.poll_retries(1_300), vec![0]);
        assert!(
            s.poll_retries(1_360).is_empty(),
            "exhausted attempts (6) must expire cleanly"
        );
        // Max age expiry even with fewer attempts.
        assert_eq!(s.observe_rtp(3, 2_000), vec![2]);
        assert!(
            s.poll_retries(2_000 + PUBLISHER_NACK_MAX_AGE_MS + 1)
                .is_empty(),
            "stale gap past max age must expire"
        );
        // Huge gap (> PUBLISHER_NACK_MAX_GAP) does not flood NACKs.
        assert!(
            s.observe_rtp(3 + PUBLISHER_NACK_MAX_GAP + 5, 3_000)
                .is_empty()
        );
    }

    struct CaptureRtcpWriter(Mutex<Vec<Vec<ReceptionReport>>>);

    impl webrtc::interceptor::RTCPWriter for CaptureRtcpWriter {
        fn write<'a, 'b, 'c, 'async_trait>(
            &'a self,
            pkts: &'b RtcpBatch,
            _attributes: &'c webrtc::interceptor::Attributes,
        ) -> BoxedFuture<'async_trait, InterceptorResult<usize>>
        where
            'a: 'async_trait,
            'b: 'async_trait,
            'c: 'async_trait,
            Self: 'async_trait,
        {
            let reports: Vec<ReceptionReport> = pkts
                .iter()
                .filter_map(|p| p.as_any().downcast_ref::<ReceiverReport>())
                .flat_map(|rr| rr.reports.iter().cloned())
                .collect();
            self.0.lock().unwrap().push(reports);
            Box::pin(async move { Ok(pkts.len().max(1)) })
        }
    }

    fn observe_uplink_range(
        publisher: &RtpEndpoint,
        audio_rev: u64,
        video_rev: u64,
        seqs: std::ops::RangeInclusive<u16>,
        epoch: (u64, u64),
        dropped_video_seq: Option<u16>,
    ) {
        for seq in seqs {
            assert!(
                publisher
                    .audio_feedback
                    .observe_bound_sequence(audio_rev, seq, Some(epoch))
            );
            if dropped_video_seq != Some(seq) {
                assert!(publisher.video_feedback.observe_bound_sequence(
                    video_rev,
                    seq,
                    Some(epoch)
                ));
            }
        }
    }

    async fn write_uplink_rr(
        writer: &DownlinkLossWriter,
        captured: &CaptureRtcpWriter,
        reports: Vec<ReceptionReport>,
    ) -> Vec<ReceptionReport> {
        use webrtc::interceptor::RTCPWriter;
        let batch: Vec<Box<dyn rtcp::packet::Packet + Send + Sync>> =
            vec![Box::new(ReceiverReport {
                ssrc: 0,
                reports,
                profile_extensions: bytes::Bytes::new(),
            })];
        writer
            .write(&batch, &webrtc::interceptor::Attributes::new())
            .await
            .unwrap();
        captured.0.lock().unwrap().last().unwrap().clone()
    }

    #[tokio::test]
    async fn uplink_cross_epoch_rr_is_isolated_while_same_epoch_loss_passes_through() {
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let (audio_ssrc, video_ssrc) = (0x1111_2222, 0x3333_4444);
        let audio_rev = publisher.audio_feedback.bind(audio_ssrc);
        let video_rev = publisher.video_feedback.bind(video_ssrc);
        let feedback = AudioDownlinkFeedback::default();
        feedback
            .bind("uplink-epoch-isolation-pub".into(), &publisher)
            .unwrap();
        let captured = Arc::new(CaptureRtcpWriter(Mutex::new(Vec::new())));
        let writer = DownlinkLossWriter {
            inner: captured.clone(),
            feedback,
        };
        let report = |ssrc, fraction_lost, last_sequence_number| ReceptionReport {
            ssrc,
            fraction_lost,
            total_lost: 0,
            last_sequence_number,
            jitter: 0,
            last_sender_report: 0,
            delay: 0,
        };

        // Epoch (0, 0): initial steady-state ingress and baseline RR.
        observe_uplink_range(&publisher, audio_rev, video_rev, 100..=120, (0, 0), None);
        let _written = write_uplink_rr(
            &writer,
            &captured,
            vec![report(audio_ssrc, 0, 120), report(video_ssrc, 0, 120)],
        )
        .await;

        // Handover to epoch (0, 1): blackout drops 121..=150; new path delivers
        // 151..=170 cleanly for audio, and drops seq 160 (1/20 = 12/256) for video.
        publisher.feedback_epoch.store(1, Ordering::Release);
        observe_uplink_range(
            &publisher,
            audio_rev,
            video_rev,
            151..=170,
            (0, 1),
            Some(160),
        );
        // Raw stock webrtc-rs RR reports 62.5% (160) on audio and 91.8% (235) on video.
        let written = write_uplink_rr(
            &writer,
            &captured,
            vec![report(audio_ssrc, 160, 170), report(video_ssrc, 235, 170)],
        )
        .await;
        {
            let mixed = &written;
            assert_eq!(
                mixed[0].fraction_lost, 0,
                "Mixed audio RR must isolate blackout loss to exact 0% current-epoch loss"
            );
            assert_eq!(
                mixed[1].fraction_lost, 12,
                "Mixed video RR must isolate blackout loss to exact 1/20 (12/256) current-epoch loss"
            );
        }

        // Subsequent clean same-epoch RR on (0, 1) with genuine 15% loss (38/256) passes through.
        observe_uplink_range(&publisher, audio_rev, video_rev, 171..=200, (0, 1), None);
        let written = write_uplink_rr(
            &writer,
            &captured,
            vec![report(audio_ssrc, 38, 200), report(video_ssrc, 51, 200)],
        )
        .await;
        {
            let current = &written;
            assert_eq!(
                current[0].fraction_lost, 38,
                "same-epoch audio loss must pass through accurately"
            );
            assert_eq!(
                current[1].fraction_lost, 51,
                "same-epoch video loss must pass through accurately"
            );
        }

        // Unknown cross-epoch RR (epoch bumped to (0, 2) before any (0, 2) packets arrive)
        // with raw 91.8% (235) must be suppressed to 0.
        publisher.feedback_epoch.store(2, Ordering::Release);
        let written = write_uplink_rr(
            &writer,
            &captured,
            vec![report(audio_ssrc, 235, 200), report(video_ssrc, 235, 200)],
        )
        .await;
        {
            let unknown = &written;
            assert_eq!(
                unknown[0].fraction_lost, 0,
                "Unknown audio RR must be zeroed"
            );
            assert_eq!(
                unknown[1].fraction_lost, 0,
                "Unknown video RR must be zeroed"
            );
        }
    }

    #[tokio::test]
    async fn downlink_cross_epoch_subscriber_rr_is_not_recorded_or_merged() {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let source = id("downlink-epoch-iso-src");
        let target = id("downlink-epoch-iso-dst");
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), Arc::clone(&publisher));
            hub.insert(dst.clone(), Arc::clone(&subscriber));
        }
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            Some(vec![target.clone()]),
            None,
            Some(Arc::new(|_| true)),
        );
        let audio_ssrc = 0x5555_6666;
        let video_ssrc = 0x7777_8888;
        publisher.audio_feedback.bind(audio_ssrc);
        publisher.video_feedback.bind(video_ssrc);
        subscriber
            .audio_history
            .lock()
            .unwrap()
            .bind(&src, &publisher, &subscriber, 100, 1_000);
        subscriber
            .video_history
            .lock()
            .unwrap()
            .bind(&src, &publisher, &subscriber, 100, 1_000);
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();

        let generations = publisher.leg_generations(&subscriber);
        let send_egress = |seq, epoch| {
            send_downlink_rr_test_egress(
                (&src, &publisher),
                (&dst, &subscriber),
                generations,
                seq,
                epoch,
            )
        };

        // Epoch (0, 0): establish baseline on both audio and video.
        for seq in 100..=105_u16 {
            send_egress(seq, (0, 0)).await;
        }
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 105, Some(0));
        }

        // Subscriber switches path -> epoch (0, 1). Egress resumes at seq 150..=165.
        subscriber.feedback_epoch.store(1, Ordering::Release);
        for seq in 150..=165_u16 {
            send_egress(seq, (0, 1)).await;
        }

        // Cross-epoch RR spanning (0, 0) -> (0, 1) with 70.3% (180/256) blackout loss
        // must NOT be recorded into SubscriberLoss or merged into the unswitched peer's RR.
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            record_subscriber_loss_with_total(&dst, &subscriber, kind, 180, 160, Some(40));
        }
        assert_eq!(
            feedback.held(now_ms()),
            None,
            "cross-epoch audio RR must not be held for downlink merge"
        );
        assert!(
            take_feedback(&src, &publisher, RtpRouteKind::Video).is_none(),
            "cross-epoch video RR must not be recorded into SubscriberLoss"
        );

        // Subsequent same-epoch RR on (0, 1) with genuine 20% (1/5 = 51/256) loss IS recorded and merged.
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 165, Some(41));
        }
        assert_eq!(
            feedback.held(now_ms()),
            Some((audio_ssrc, 51)),
            "same-epoch audio loss must be recorded and held for merge"
        );
        let video_rr = take_feedback(&src, &publisher, RtpRouteKind::Video)
            .expect("same-epoch video loss must be recorded");
        assert_eq!(video_rr.reports[0].fraction_lost, 51);

        assert_rebound_downlink_intervals(
            (&src, &publisher),
            (&dst, &subscriber),
            &feedback,
            audio_ssrc,
            send_egress,
        )
        .await;

        set_rtp_routes(&source, None, None, None, None);
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }

    async fn send_downlink_rr_test_egress(
        source: (&str, &Arc<RtpEndpoint>),
        target: (&str, &Arc<RtpEndpoint>),
        generations: (u64, u64),
        seq: u16,
        epoch: (u64, u64),
    ) {
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            let packet = webrtc::rtp::packet::Packet {
                header: webrtc::rtp::header::Header {
                    sequence_number: seq,
                    ..Default::default()
                },
                payload: bytes::Bytes::from_static(&[0x10, 0x20, 0x30]),
            };
            record_subscriber_egress(
                source,
                target,
                kind,
                test_leg_stamp(target.1, kind, generations, epoch),
                &packet,
                &RtpWriteOutcome::from_write(Ok(1)),
            )
            .await;
        }
    }

    async fn assert_rebound_downlink_intervals<Fut: std::future::Future<Output = ()>>(
        (src, publisher): (&str, &Arc<RtpEndpoint>),
        (dst, subscriber): (&str, &Arc<RtpEndpoint>),
        feedback: &AudioDownlinkFeedback,
        audio_ssrc: u32,
        send_egress: impl Fn(u16, (u64, u64)) -> Fut,
    ) {
        // The active restart can also reset the forwarding history while
        // retaining the receiver's outbound sequence space. The old code
        // discarded the RR boundary here and recorded the first mixed 40/256
        // fraction as current. Test both a new epoch and a rebind in the same
        // epoch: neither can grant clean proof or veto the current route using
        // the retired interval. A genuinely adverse next interval still wins.
        for (previous_epoch, epoch, start, old_total) in
            [((0, 1), (0, 2), 171_u16, 41_u32), ((0, 2), (0, 2), 221, 49)]
        {
            // These packets were attempted on the old binding after its last
            // RR, so an interval covering them is positively mixed.
            for seq in start - 5..start {
                send_egress(seq, previous_epoch).await;
            }
            subscriber.feedback_epoch.store(epoch.1, Ordering::Release);
            for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
                let mut history = subscriber.outbound(kind).0.lock().unwrap();
                history.reset_keep_numbering();
                history.bind(src, publisher, subscriber, start, 2_000);
            }
            for seq in start..start + 45 {
                send_egress(seq, epoch).await;
            }
            let first = u32::from(start + 19);
            for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
                record_subscriber_loss_with_total(
                    dst,
                    subscriber,
                    kind,
                    40,
                    first,
                    Some(old_total + 4),
                );
            }
            assert_eq!(
                feedback.held(now_ms()),
                None,
                "mixed report after history reset"
            );
            assert!(take_feedback(src, publisher, RtpRouteKind::Video).is_none());
            for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
                record_subscriber_loss_with_total(
                    dst,
                    subscriber,
                    kind,
                    40,
                    first + 25,
                    Some(old_total + 8),
                );
            }
            assert_eq!(
                feedback.held(now_ms()),
                Some((audio_ssrc, 40)),
                "genuine current adverse interval"
            );
            assert_eq!(
                take_feedback(src, publisher, RtpRouteKind::Video)
                    .unwrap()
                    .reports[0]
                    .fraction_lost,
                40
            );
        }

        // Control: after the RR at 265 the old leg has no uncovered slots.
        // A new binding's first fully current RR must retain true adverse loss.
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            let mut history = subscriber.outbound(kind).0.lock().unwrap();
            history.reset_keep_numbering();
            history.bind(src, publisher, subscriber, 266, 3_000);
        }
        for seq in 266..=290 {
            send_egress(seq, (0, 2)).await;
        }
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            record_subscriber_loss_with_total(dst, subscriber, kind, 40, 290, Some(61));
        }
        assert_eq!(
            feedback.held(now_ms()),
            Some((audio_ssrc, 40)),
            "genuine first current interval after reset"
        );
        assert_eq!(
            take_feedback(src, publisher, RtpRouteKind::Video)
                .unwrap()
                .reports[0]
                .fraction_lost,
            40
        );
    }

    #[test]
    fn subscriber_video_history_miss_wakes_tracked_uplink_gap_within_budget() {
        let ssrc = 0x5A5A_1234;
        let stream = Arc::new(Mutex::new(PublisherNackStream::default()));
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let handle = PublisherVideoNackHandle {
            ssrc,
            stream: Arc::clone(&stream),
            immediate_tx: tx,
        };
        PUBLISHER_VIDEO_NACK_STREAMS
            .lock()
            .unwrap()
            .entry(ssrc)
            .or_default()
            .push(handle);
        let publisher = RtpEndpoint::new(Weak::new());
        publisher.attach_publisher_video_nack(ssrc);
        let t0 = now_ms();
        {
            let mut s = stream.lock().unwrap();
            assert!(s.observe_rtp(10, t0).is_empty());
            assert_eq!(s.observe_rtp(12, t0), vec![11]);
        }
        // Cooldown: the first uplink NACK was just sent, no duplicate.
        publisher.retry_uplink_video_nack(&[11]);
        assert!(rx.try_recv().is_err(), "cooldown prevents a duplicate");
        // The process clock starts near zero; let it pass one retry cooldown.
        std::thread::sleep(std::time::Duration::from_millis(
            PUBLISHER_NACK_RETRY_MS + 20,
        ));
        // Untracked sequence (e.g. padding or never a detected gap).
        stream
            .lock()
            .unwrap()
            .missing
            .get_mut(&11)
            .unwrap()
            .last_nacked = t0.saturating_sub(PUBLISHER_NACK_RETRY_MS);
        publisher.retry_uplink_video_nack(&[77]);
        assert!(rx.try_recv().is_err(), "untracked sequence is not retried");
        // Genuine tracked uplink gap past the cooldown: immediate retry.
        publisher.retry_uplink_video_nack(&[11]);
        let (got_ssrc, got) = rx.try_recv().expect("immediate uplink NACK");
        assert_eq!((got_ssrc, got), (ssrc, vec![11]));
        assert_eq!(stream.lock().unwrap().missing[&11].attempts, 2);
        // Exhausted budget.
        {
            let mut s = stream.lock().unwrap();
            let e = s.missing.get_mut(&11).unwrap();
            e.attempts = PUBLISHER_NACK_MAX_ATTEMPTS;
            e.last_nacked = t0.saturating_sub(PUBLISHER_NACK_RETRY_MS);
        }
        publisher.retry_uplink_video_nack(&[11]);
        assert!(rx.try_recv().is_err(), "exhausted budget is not retried");
        // Expired TTL.
        std::thread::sleep(std::time::Duration::from_millis(
            PUBLISHER_NACK_MAX_AGE_MS + 20,
        ));
        {
            let mut s = stream.lock().unwrap();
            s.missing.insert(
                11,
                PendingPublisherNack {
                    first_seen: t0.saturating_sub(PUBLISHER_NACK_MAX_AGE_MS + 1),
                    last_nacked: t0.saturating_sub(PUBLISHER_NACK_RETRY_MS),
                    attempts: 1,
                },
            );
        }
        publisher.retry_uplink_video_nack(&[11]);
        assert!(rx.try_recv().is_err(), "expired gap is not retried");
        // Replaced stream (new epoch) with the same SSRC: old handle is stale.
        let replacement = Arc::new(Mutex::new(PublisherNackStream::default()));
        {
            let mut s = replacement.lock().unwrap();
            s.observe_rtp(10, t0);
            s.observe_rtp(12, t0);
            s.missing.get_mut(&11).unwrap().last_nacked =
                t0.saturating_sub(PUBLISHER_NACK_RETRY_MS);
        }
        {
            let mut reg = PUBLISHER_VIDEO_NACK_STREAMS.lock().unwrap();
            let list = reg.get_mut(&ssrc).unwrap();
            list.clear();
            list.push(PublisherVideoNackHandle {
                ssrc,
                stream: Arc::clone(&replacement),
                immediate_tx: handle_tx_clone(&publisher),
            });
        }
        publisher.retry_uplink_video_nack(&[11]);
        assert!(rx.try_recv().is_err(), "stale stream epoch is not woken");
        PUBLISHER_VIDEO_NACK_STREAMS.lock().unwrap().remove(&ssrc);
    }

    fn handle_tx_clone(publisher: &RtpEndpoint) -> tokio::sync::mpsc::Sender<ImmediateNackBatch> {
        publisher
            .publisher_video_nack
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .immediate_tx
            .clone()
    }
}
