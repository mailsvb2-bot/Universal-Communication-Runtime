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
    // counter. It can prove an interval only within the same egress epoch.
    receiver_interval_baseline: Option<(u32, i32, (u64, u64), bool)>,
    // Keep the subscriber's extended transmitted/attempted sequence space
    // across a leg reset, just as numbering survives. A low 16-bit slot
    // alone must never certify a padding interval from a different cycle.
    recorded_highest: Option<u32>,
    last_twcc_audio_repair_at: Option<u64>,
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
        let recorded_highest = self.recorded_highest;
        let last_twcc_audio_repair_at = self.last_twcc_audio_repair_at;
        let binding_revision = self.binding_revision.wrapping_add(1);
        *self = Self::new();
        self.numbering = numbering;
        self.receiver_report_highest = receiver_report_highest;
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
        self.receiver_interval_baseline = Some((highest, total, epoch, media_end));
        let (old_highest, old_total, old_epoch, old_media_end) = baseline?;
        if old_epoch != epoch {
            return Some(ReceiverLossObservation::CrossEpoch);
        }
        let expected = highest.wrapping_sub(old_highest);
        let lost = u32::try_from(total.checked_sub(old_total)?).ok()?;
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
                    .confirmed_video_padding_span(old_highest, expected, epoch)
                    .then_some(ReceiverLossObservation::PaddingOnly);
            }
            // Retain legacy positive interval semantics: a prior padding
            // endpoint is a boundary only for classifying padding, never
            // new evidence for a sparse video frame or camera admission.
            if !old_media_end {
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
                || !self.confirmed_audio_span(old_highest, expected, epoch)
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
mod tests;
