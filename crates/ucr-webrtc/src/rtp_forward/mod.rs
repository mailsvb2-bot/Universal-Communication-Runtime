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

mod endpoint_registry;
mod feedback;
mod history;
mod twcc;

use std::{
    collections::HashMap,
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
        transport_feedbacks::{
            transport_layer_cc::TransportLayerCc, transport_layer_nack::TransportLayerNack,
        },
    },
    rtp_transceiver::{
        RTCPFeedback, RTCRtpTransceiver, RTCRtpTransceiverInit,
        rtp_codec::{
            RTCRtpCodecCapability, RTCRtpCodecParameters, RTCRtpHeaderExtensionCapability,
            RTPCodecType,
        },
        rtp_transceiver_direction::RTCRtpTransceiverDirection,
    },
    track::{
        track_local::{TrackLocal, track_local_static_rtp::TrackLocalStaticRTP},
        track_remote::TrackRemote,
    },
};

use crate::transport_leg::TransportIngressAuthority;
use endpoint_registry::{
    CallbackAdmission, HUB, callback_admission, endpoint_admitted, endpoint_is_current,
    invalidate_routes, promoted_visual_routes, request_promoted_visual_references,
};
pub(crate) use endpoint_registry::{PreparedRtpEndpoint, retire_rtp_peer};
pub(crate) use feedback::AudioDownlinkFeedback;
use feedback::{
    DownlinkLossMergeBuilder, PublisherNackBuilder, PublisherVideoNackHandle, StreamFeedback,
    record_subscriber_loss_with_total, relay_subscriber_loss, stream_loss_report,
    subscriber_loss_at_least, unique_publisher_video_nack,
};
use history::{
    KeyframePacer, PacketHistory, PublisherSequence, prepare_subscriber_packet,
    receive_with_video_repair, record_subscriber_egress, serve_subscriber_nack, temporal_layer,
    valid_history_leg, vp8_frame_start_payload_offset, write_subscriber_repair,
};
use twcc::{
    CompoundNackEvidence, TwccEntry, TwccLedger, observe_subscriber_twcc, serve_twcc_audio_repair,
    serve_twcc_video_repair, twcc_audio_repair_enabled, twcc_enabled, twcc_video_repair_enabled,
    write_subscriber_rtp,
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
// The existing optional visual recovery window, shared by physical route
// replacement and same-peer ICE restart.
const RTP_VISUAL_RECOVERY_PROTECTION_MS: u64 = 6_000;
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

impl RouteSnapshot {
    fn same_forwarding_membership(&self, other: &Self) -> bool {
        let same_targets = |old: &[(String, Weak<RtpEndpoint>)],
                            new: &[(String, Weak<RtpEndpoint>)]| {
            old.len() == new.len()
                && old
                    .iter()
                    .zip(new)
                    .all(|((old_id, old_peer), (new_id, new_peer))| {
                        old_id == new_id && old_peer.ptr_eq(new_peer)
                    })
        };
        self.publisher.ptr_eq(&other.publisher)
            && self.denied == other.denied
            && self.charge.is_some() == other.charge.is_some()
            && same_targets(&self.audio, &other.audio)
            && same_targets(&self.video, &other.video)
            && same_targets(&self.screen, &other.screen)
    }

    fn announce_membership_change(&self) {
        if let Some(owner) = self.publisher.upgrade() {
            owner.route_revision.fetch_add(1, Ordering::Release);
        }
    }

    fn invalidate_target(&mut self, id: &str) {
        let previous = [self.audio.len(), self.video.len(), self.screen.len()];
        self.audio.retain(|(target, _)| target != id);
        self.video.retain(|(target, _)| target != id);
        self.screen.retain(|(target, _)| target != id);
        if previous != [self.audio.len(), self.video.len(), self.screen.len()] {
            self.announce_membership_change();
        }
    }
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
        .filter(|(_, entry)| {
            endpoint_admitted(entry)
                && entry.peer.strong_count() > 0
                && !entry.failed.load(Ordering::Relaxed)
        })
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
        .filter(|p| endpoint_admitted(p) && !p.failed.load(Ordering::Relaxed))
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
                    .filter(|p| endpoint_admitted(p) && !p.failed.load(Ordering::Relaxed))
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
    let mut references = Vec::new();
    let publisher = snapshot.publisher.clone();
    if let Ok(mut routes) = ROUTES.lock() {
        if routes.len() >= RTP_MAX_SESSIONS {
            routes.retain(|_, snapshot| {
                let current = !route_snapshot_expired(snapshot.at.elapsed());
                if !current {
                    snapshot.announce_membership_change();
                }
                current
            });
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
            let changed = routes.get(&publisher_key).is_none_or(|previous| {
                route_snapshot_expired(previous.at.elapsed())
                    || !previous.same_forwarding_membership(&snapshot)
            });
            references = promoted_visual_routes(routes.get(&publisher_key), &snapshot);
            routes.insert(publisher_key.clone(), snapshot);
            // Publish the exact canonical membership first, then wake only
            // this publisher's cached media readers. No global invalidation
            // or per-packet policy lookup is introduced.
            if changed {
                owner.route_revision.fetch_add(1, Ordering::Release);
            }
        }
    }
    drop(hub);
    // Route publication, not promotion itself, establishes the new physical
    // recipient's exact canonical authorization. The keyframe hint never
    // carries an old route, ciphertext, or a new media authority.
    request_promoted_visual_references(publisher_key, publisher, references);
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
        #[cfg(feature = "field-trace")]
        crate::field_trace::record_route(
            crate::field_trace::Event::RouteDrop,
            (file!(), line!(), column!()),
            [
                match reason {
                    RouteDrop::Stale => 1,
                    RouteDrop::NoRecipient => 2,
                    RouteDrop::PeerReplaced => 3,
                    RouteDrop::Denied => 4,
                    RouteDrop::Quota => 5,
                },
                0,
                0,
            ],
            [0, 0],
        );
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
    #[cfg(feature = "field-trace")]
    trace_ordinal: u64,
    peer: Weak<RTCPeerConnection>,
    // The same exact physical leg authority as the encrypted DataChannel.
    // All real endpoints bind it before installing any callbacks.
    ingress_authority: OnceLock<TransportIngressAuthority>,
    send_transceivers: OnceLock<[Weak<RTCRtpTransceiver>; 3]>,
    dtls_ready: AtomicBool,
    audio_direction_ready: AtomicBool,
    // Accessed under HUB alongside the identity and current route snapshot.
    failed: AtomicBool,
    // Canonical route publication wakes this exact publisher's cached
    // audio/video/screen readers; it conveys no forwarding permission.
    route_revision: AtomicU64,
    // Only the exact standby registry swap sets this quality hint, not admission.
    promoted_standby_at_ms: AtomicU64,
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
    /// Optional proactive copies never block the primary forwarding loop.
    /// A single in-flight copy per subscriber shares the canonical repair history.
    proactive_video_slot: Arc<tokio::sync::Semaphore>,
    /// Publisher-leg video NACK generator of this endpoint's own peer
    /// connection, attached once its uplink video SSRC is observed.
    publisher_video_nack: Mutex<Option<PublisherVideoNackHandle>>,
}

/// SRTP replay window on the RTP path (libwebrtc uses 1024 as well).
pub(crate) const RTP_SRTP_REPLAY_WINDOW: usize = 1_024;

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn now_ms() -> u64 {
    u64::try_from(EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn now_us() -> u64 {
    u64::try_from(EPOCH.elapsed().as_micros()).unwrap_or(u64::MAX)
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
    // Loop 1 (publisher -> SFU): register transport-wide-cc SDP feedback and
    // header extension for Audio & Video with a 50 ms TWCC report interval
    // (tightened from webrtc-rs's 100 ms default; libwebrtc uses 50–100 ms).
    for codec in [RTPCodecType::Video, RTPCodecType::Audio] {
        engine.register_feedback(
            feedback(webrtc::rtp_transceiver::TYPE_RTCP_FB_TRANSPORT_CC, ""),
            codec,
        );
        engine.register_header_extension(
            webrtc::rtp_transceiver::rtp_codec::RTCRtpHeaderExtensionCapability {
                uri: twcc::TWCC_URI.to_owned(),
            },
            codec,
            None,
        )?;
    }
    registry.add(Box::new(
        webrtc::interceptor::twcc::receiver::Receiver::builder()
            .with_interval(Duration::from_millis(50)),
    ));
    Ok(registry)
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
    authority: &TransportIngressAuthority,
) -> Result<PreparedRtpEndpoint, webrtc::Error> {
    if !authority.matches_session(session_id) {
        return Err(webrtc::Error::ErrConnectionClosed);
    }
    let endpoint = Arc::new(RtpEndpoint::new(Arc::downgrade(peer)));
    endpoint
        .ingress_authority
        .set(authority.clone())
        .map_err(|_| webrtc::Error::ErrConnectionClosed)?;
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
    // Bind all fallible local prerequisites before publishing forwarding authority.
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
    let closing = own.clone();
    let closing_endpoint = Arc::downgrade(&endpoint);
    peer.on_peer_connection_state_change(Box::new(move |state| {
        if let Some(endpoint) = closing_endpoint.upgrade() {
            update_endpoint_transport(&closing, &endpoint, state);
        }
        Box::pin(async {})
    }));
    Ok(PreparedRtpEndpoint::new(own, endpoint))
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

// Failed ICE can restart on this same peer. Removing the endpoint here used
// to make forward_track exit forever, even when both DTLS and ICE came back.
// Invalidate both directions atomically and require fresh canonical routes.
fn update_endpoint_transport(id: &str, endpoint: &Arc<RtpEndpoint>, state: RTCPeerConnectionState) {
    let Ok(mut hub) = HUB.lock() else { return };
    if state == RTCPeerConnectionState::Closed
        && let Some(authority) = endpoint.ingress_authority.get()
    {
        authority.retire();
    }
    if !hub
        .get(id)
        .is_some_and(|current| Arc::ptr_eq(current, endpoint))
    {
        return;
    }
    #[cfg(feature = "field-trace")]
    crate::field_trace::record_route(
        crate::field_trace::Event::Transport,
        (file!(), line!(), column!()),
        [
            match state {
                RTCPeerConnectionState::New => 1,
                RTCPeerConnectionState::Connecting => 2,
                RTCPeerConnectionState::Connected => 3,
                RTCPeerConnectionState::Disconnected => 4,
                RTCPeerConnectionState::Failed => 5,
                RTCPeerConnectionState::Closed => 6,
                RTCPeerConnectionState::Unspecified => 0,
            },
            0,
            0,
        ],
        [endpoint.trace_ordinal, 0],
    );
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

fn subscriber_twcc_repairs(
    subscriber: &str,
    endpoint: &Arc<RtpEndpoint>,
    packets: &[Box<dyn rtcp::packet::Packet + Send + Sync>],
    rtcp_arrived_at: u64,
) -> (Option<TwccEntry>, Vec<TwccEntry>) {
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
        CompoundNackEvidence::from_packets(packets)
    } else {
        CompoundNackEvidence::default()
    };
    let mut twcc_candidate: Option<TwccEntry> = None;
    let mut twcc_video_repairs: Vec<TwccEntry> = Vec::new();
    for packet in packets {
        if let Some(report) = packet.as_any().downcast_ref::<TransportLayerCc>() {
            let obs = observe_subscriber_twcc(
                subscriber,
                endpoint,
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
    (twcc_candidate, twcc_video_repairs)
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
        let Some(endpoint) = weak.upgrade() else {
            break;
        };
        let before = callback_admission(&subscriber, &endpoint);
        drop(endpoint);
        if before == CallbackAdmission::Retired {
            break;
        }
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
        match callback_admission(&subscriber, &endpoint) {
            CallbackAdmission::Retired => break,
            CallbackAdmission::Drain => continue,
            CallbackAdmission::Current => {}
        }
        let (twcc_candidate, twcc_video_repairs) =
            subscriber_twcc_repairs(&subscriber, &endpoint, &packets, rtcp_arrived_at);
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
        if twcc_video_repair_enabled()
            && !twcc_video_repairs.is_empty()
            && endpoint_is_current(&subscriber, &endpoint)
        {
            serve_twcc_video_repair(&subscriber, &endpoint, &twcc_video_repairs).await;
        }
        if twcc_audio_repair_enabled()
            && let Some(candidate) = twcc_candidate
        {
            serve_twcc_audio_repair(&subscriber, &endpoint, &candidate).await;
        }
    }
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
    if !endpoint_admitted(owner)
        || !endpoint_admitted(recipient)
        || owner.failed.load(Ordering::Relaxed)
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

/// Associate only synthetic fixture side numbers with test-local ordinals.
/// No `SessionId`, address, account or key reaches the trace writer.
#[cfg(feature = "field-trace")]
pub fn trace_fixture_link(session: &SessionId, side: u64) {
    if side > 1 {
        return;
    }
    if let Ok(hub) = HUB.lock()
        && let Some(endpoint) = hub.get(&key(session))
    {
        crate::field_trace::record_route(
            crate::field_trace::Event::FixtureLink,
            (file!(), line!(), column!()),
            [side, 0, 0],
            [endpoint.trace_ordinal, 0],
        );
    }
}

/// Mark a synthetic fixture phase on the SFU writer's own clock.
/// No session, media, route or browser timestamp is carried by this marker.
#[cfg(feature = "field-trace")]
pub fn trace_fixture_phase(turn: u64, phase: u64) {
    if turn <= 3 && phase <= 2 {
        crate::field_trace::record_route(
            crate::field_trace::Event::FixturePhase,
            (file!(), line!(), column!()),
            [turn, phase, 0],
            [0, 0],
        );
    }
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

#[cfg(feature = "field-trace")]
fn trace_rtp_ingress(
    kind: RtpRouteKind,
    own: &RtpEndpoint,
    payload_len: usize,
    current_ingress: bool,
) {
    crate::field_trace::record_route(
        crate::field_trace::Event::Ingress,
        (file!(), line!(), column!()),
        [
            kind.index() as u64,
            u64::try_from(payload_len).unwrap_or(u64::MAX),
            u64::from(current_ingress),
        ],
        [own.trace_ordinal, 0],
    );
}

#[cfg(feature = "field-trace")]
fn trace_rtp_route_refresh(kind: RtpRouteKind, own: &RtpEndpoint, route_count: usize) {
    crate::field_trace::record_route(
        crate::field_trace::Event::RouteRefresh,
        (file!(), line!(), column!()),
        [
            kind.index() as u64,
            u64::try_from(route_count).unwrap_or(u64::MAX),
            0,
        ],
        [own.trace_ordinal, 0],
    );
}

#[cfg(feature = "field-trace")]
fn trace_rtp_pacing(kind: RtpRouteKind, own: &RtpEndpoint, deadline: Instant) {
    crate::field_trace::record_route(
        crate::field_trace::Event::Pacing,
        (file!(), line!(), column!()),
        [
            kind.index() as u64,
            u64::try_from(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_micros(),
            )
            .unwrap_or(u64::MAX),
            0,
        ],
        [own.trace_ordinal, 0],
    );
}

async fn forward_bound_packet(
    source: (&str, &Arc<RtpEndpoint>, Option<(u64, u64)>, u64),
    kind: RtpRouteKind,
    packet: &mut webrtc::rtp::packet::Packet,
    tid: Option<u8>,
    padding_gap: Option<(u16, u16)>,
    routes: &[(String, Arc<RtpEndpoint>)],
    flow: &StreamFlow,
) {
    let ingress_bytes = packet.marshal_size();
    clear_hop_extensions(&mut packet.header);
    for (target_id, target) in routes {
        let Some((out, stamp)) = prepare_subscriber_packet(
            (source.0, source.1),
            (target_id, target),
            kind,
            packet,
            tid,
            padding_gap,
            ingress_bytes,
        ) else {
            continue;
        };
        let (_, local) = target.outbound(kind);
        forward_subscriber_write(source, (target_id, target), kind, stamp, &out, local, flow).await;
    }
}

fn route_cache_refresh_due(
    last: Option<Instant>,
    sampled_revision: u64,
    current_revision: u64,
) -> bool {
    sampled_revision != current_revision || last.is_none_or(|at| at.elapsed() >= RTP_ROUTE_REFRESH)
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
    let mut refreshed_revision = 0;
    let mut sequence = PublisherSequence::default();
    let mut pacer = KeyframePacer::default();
    let layer_id = negotiated_temporal_extension(&track);
    let mut empty_reason = RouteDrop::NoRecipient;
    loop {
        let before = callback_admission(&source_id, &own);
        if before == CallbackAdmission::Retired {
            break;
        }
        let ingress_epoch = own.ingress_epoch();
        let Ok((mut packet, _)) = track.read_rtp().await else {
            break;
        };
        if feedback.ssrc.load(Ordering::Relaxed) != track.ssrc()
            || feedback.binding_revision.load(Ordering::Acquire) != stream_revision
        {
            break;
        }
        // A completed read is processed only while this exact leg is
        // current. Prepared traffic never contributes to the active stream.
        // Do not discard the first post-admission RTCP/RTP simply because
        // a normal cold-start reader began waiting before the offer ACK.
        match callback_admission(&source_id, &own) {
            CallbackAdmission::Retired => break,
            CallbackAdmission::Drain => continue,
            CallbackAdmission::Current => {}
        }
        observe_sealed_payload(kind, &packet.payload);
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
        #[cfg(feature = "field-trace")]
        trace_rtp_ingress(kind, &own, packet.payload.len(), current_ingress.is_some());
        let padding_gap = sequence.observe_forwarded_packet(&own, kind, &packet);
        if kind == RtpRouteKind::Video {
            own.attach_publisher_video_nack(track.ssrc());
        }
        // A newly authorized receiver must not wait for the periodic
        // refresh. Observe the revision BEFORE reading membership: if a
        // publication races this snapshot, the next packet refreshes again.
        // Every packet still checks the exact route and current quota.
        let route_revision = own.route_revision.load(Ordering::Acquire);
        if route_cache_refresh_due(refreshed, refreshed_revision, route_revision) {
            let next = refresh_track_routes(&source, &source_id, &own, kind, &routes);
            routes = next;
            #[cfg(feature = "field-trace")]
            trace_rtp_route_refresh(kind, &own, routes.len());
            if routes.is_empty() {
                empty_reason = empty_route_reason(&source_id, &own, kind);
            }
            refreshed = Some(Instant::now());
            refreshed_revision = route_revision;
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
            #[cfg(feature = "field-trace")]
            trace_rtp_pacing(kind, &own, deadline);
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
        forward_bound_packet(
            (&source_id, &own, current_ingress, stream_revision),
            kind,
            &mut packet,
            tid,
            padding_gap,
            &routes,
            flow,
        )
        .await;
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
    // A promoted receiver is a fresh physical decoder, not an ICE
    // restart. Share the existing bounded protection owner, without
    // manufacturing old restart/numbering/feedback-epoch evidence.
    let recent_recovery = [
        recipient.1.last_ice_restart_ms.load(Ordering::Relaxed),
        recipient.1.promoted_standby_at_ms.load(Ordering::Relaxed),
    ]
    .into_iter()
    .any(|at| {
        at > 0
            && now
                .checked_sub(at)
                .is_some_and(|age| age <= RTP_VISUAL_RECOVERY_PROTECTION_MS)
    });
    recent_recovery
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
    #[cfg(feature = "field-trace")]
    crate::field_trace::record_route(
        if packet.payload.is_empty() {
            crate::field_trace::Event::EgressPadding
        } else {
            crate::field_trace::Event::Egress
        },
        (file!(), line!(), column!()),
        [
            kind.index() as u64,
            u64::from(write.transmitted),
            u64::from(write.timed_out),
        ],
        [source.1.trace_ordinal, recipient.1.trace_ordinal],
    );
    count_rtp_write(&write, flow);
    record_subscriber_egress((source.0, source.1), recipient, kind, stamp, packet, &write).await;
    let publisher = (source.0, source.1);
    if write.transmitted
        && !write.timed_out
        && should_proactively_protect_video(kind, publisher, recipient, &packet.payload, now_ms())
    {
        let deadline = tokio::time::Instant::now() + RTP_VISUAL_REPAIR_BATCH_TIMEOUT;
        // Optional copy I/O must not serialize the next primary packet or
        // later subscriber behind up to one visual writer timeout. No waiting
        // queue: a busy slot simply declines the optional copy; NACK/TWCC and
        // the ordinary primary path retain their existing priority and scope.
        try_schedule_proactive_copy(&recipient.1.proactive_video_slot, || {
            // Clone only after the nonblocking slot has been acquired.
            let source_id = publisher.0.to_owned();
            let source = publisher.1.clone();
            let target_id = recipient.0.to_owned();
            let target = recipient.1.clone();
            let packet = packet.clone();
            async move {
                let publisher = (source_id.as_str(), &source);
                let recipient = (target_id.as_str(), &target);
                // Recheck the existing route/loss owner and age before claiming
                // history. A NACK can win the same cooldown in the meantime.
                if tokio::time::Instant::now() >= deadline
                    || !should_proactively_protect_video(
                        kind,
                        publisher,
                        recipient,
                        &packet.payload,
                        now_ms(),
                    )
                {
                    return;
                }
                let reserved = target.video_history.lock().is_ok_and(|mut history| {
                    valid_history_leg(&history, publisher, recipient, kind, stamp)
                        && history.reserve_proactive_copy(&packet, stamp, now_ms())
                });
                if !reserved {
                    return;
                }
                target.flow[kind.index()]
                    .repair
                    .selected
                    .fetch_add(1, Ordering::Relaxed);
                let result = write_subscriber_repair(
                    publisher,
                    recipient,
                    kind,
                    stamp,
                    &packet,
                    Some(deadline),
                    None,
                )
                .await;
                if result == Some(true)
                    && let Ok(mut history) = target.video_history.lock()
                    && valid_history_leg(&history, publisher, recipient, kind, stamp)
                {
                    history.note_proactive_repair_transmitted(&packet, now_ms(), stamp.epoch);
                }
            }
        });
    }
}

/// Admit at most one optional task per target without awaiting a permit.
/// The owned permit is released on completion, cancellation or panic.
fn try_schedule_proactive_copy<F, Fut>(slot: &Arc<tokio::sync::Semaphore>, work: F) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(permit) = slot.clone().try_acquire_owned() else {
        return false;
    };
    let future = work();
    tokio::spawn(async move {
        let _permit = permit;
        future.await;
    });
    true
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
            #[cfg(feature = "field-trace")]
            trace_ordinal: crate::field_trace::endpoint_ordinal(),
            peer,
            ingress_authority: OnceLock::new(),
            send_transceivers: OnceLock::new(),
            dtls_ready: AtomicBool::new(false),
            audio_direction_ready: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            route_revision: AtomicU64::new(0),
            promoted_standby_at_ms: AtomicU64::new(0),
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
            proactive_video_slot: Arc::new(tokio::sync::Semaphore::new(1)),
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
        #[cfg(feature = "field-trace")]
        crate::field_trace::record_route(
            crate::field_trace::Event::PliOutcome,
            (file!(), line!(), column!()),
            [kind.index() as u64, 0, 0],
            [publisher.trace_ordinal, 0],
        );
        return false;
    };
    let now = now_ms();
    if ssrc == 0 || !reserve_keyframe(next, now) {
        #[cfg(feature = "field-trace")]
        crate::field_trace::record_route(
            crate::field_trace::Event::PliOutcome,
            (file!(), line!(), column!()),
            [kind.index() as u64, if ssrc == 0 { 1 } else { 2 }, 0],
            [publisher.trace_ordinal, 0],
        );
        return false;
    }
    let pli: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(PictureLossIndication {
        sender_ssrc: 0,
        media_ssrc: ssrc,
    });
    if write_keyframe_request(next, now, peer.write_rtcp(&[pli])).await {
        RTP_RELAYED_KEYFRAME_REQUESTS.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "field-trace")]
        crate::field_trace::record_route(
            crate::field_trace::Event::PliOutcome,
            (file!(), line!(), column!()),
            [kind.index() as u64, 3, 0],
            [publisher.trace_ordinal, 0],
        );
        true
    } else {
        #[cfg(feature = "field-trace")]
        crate::field_trace::record_route(
            crate::field_trace::Event::PliOutcome,
            (file!(), line!(), column!()),
            [kind.index() as u64, 4, 0],
            [publisher.trace_ordinal, 0],
        );
        false
    }
}

// A publisher can request a reference only for its own currently admitted
// camera. Reuse the exact canonical route and the existing per-publisher PLI
// reservation; this is neither media admission nor a subscriber request.
pub(crate) async fn request_own_camera_keyframe(session: &SessionId, peer: &RTCPeerConnection) {
    let source = key(session);
    let owner = HUB.lock().ok().and_then(|hub| {
        hub.get(&source)
            .filter(|endpoint| std::ptr::eq(endpoint.peer.as_ptr(), peer))
            .cloned()
    });
    let Some(owner) = owner else {
        return;
    };
    if resolve_routes(session, RtpRouteKind::Video)
        .iter()
        .any(|(id, recipient)| route_allowed(&source, &owner, id, recipient, RtpRouteKind::Video))
    {
        request_keyframe(&owner, RtpRouteKind::Video).await;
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
