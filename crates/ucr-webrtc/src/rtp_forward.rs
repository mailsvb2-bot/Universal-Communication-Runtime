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
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex, Weak,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ucr_model::SessionId;
use webrtc::{
    api::media_engine::{MIME_TYPE_OPUS, MIME_TYPE_VP8, MediaEngine},
    peer_connection::{RTCPeerConnection, peer_connection_state::RTCPeerConnectionState},
    rtcp::{
        self, payload_feedbacks::full_intra_request::FullIntraRequest,
        payload_feedbacks::picture_loss_indication::PictureLossIndication,
    },
    rtp_transceiver::{
        RTCPFeedback, RTCRtpTransceiverInit,
        rtp_codec::{RTCRtpCodecCapability, RTCRtpCodecParameters, RTPCodecType},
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
const RTP_MAX_SESSIONS: usize = 4096;

/// Which encrypted media kind a publisher wants to forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtpRouteKind {
    Audio,
    Video,
}

/// Route snapshot older than this is treated as revoked (fail closed).
pub const RTP_ROUTE_MAX_AGE: Duration = Duration::from_secs(1);

struct RouteSnapshot {
    at: Instant,
    audio: Option<Vec<String>>,
    video: Option<Vec<String>>,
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
        .filter(|(_, entry)| entry.peer.strong_count() > 0)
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
) {
    let convert = |targets: Option<Vec<SessionId>>| {
        targets.map(|list| list.iter().map(key).take(64).collect::<Vec<_>>())
    };
    if let Ok(mut routes) = ROUTES.lock() {
        if routes.len() >= RTP_MAX_SESSIONS {
            routes.retain(|_, snapshot| snapshot.at.elapsed() < RTP_ROUTE_MAX_AGE);
        }
        routes.insert(
            key(publisher),
            RouteSnapshot {
                at: Instant::now(),
                audio: convert(audio),
                video: convert(video),
            },
        );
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

static RTP_FORWARDED_PACKETS: AtomicU64 = AtomicU64::new(0);
static RTP_UNROUTED_PACKETS: AtomicU64 = AtomicU64::new(0);
static RTP_RELAYED_KEYFRAME_REQUESTS: AtomicU64 = AtomicU64::new(0);
static RTP_AUDIO_PACKETS: AtomicU64 = AtomicU64::new(0);
static RTP_AUDIO_SEALED: AtomicU64 = AtomicU64::new(0);
static RTP_AUDIO_UNSEALED_LOGGED: AtomicU64 = AtomicU64::new(0);
static RTP_EMPTY_PAYLOADS: AtomicU64 = AtomicU64::new(0);
static RTP_VIDEO_FRAME_STARTS: AtomicU64 = AtomicU64::new(0);
static RTP_VIDEO_FRAME_STARTS_SEALED: AtomicU64 = AtomicU64::new(0);

/// Magic of the canonical UCR sealed frame (`ucr_protocol::SFU_FORWARD_WIRE_MAGIC`).
const UCR_SEALED_FRAME_MAGIC: &[u8; 8] = b"UCRE2EE1";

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
            if payload.starts_with(UCR_SEALED_FRAME_MAGIC) {
                RTP_AUDIO_SEALED.fetch_add(1, Ordering::Relaxed);
            } else if RTP_AUDIO_UNSEALED_LOGGED.fetch_add(1, Ordering::Relaxed) < 8 {
                // Content-free: only the size of the unexpected payload.
                eprintln!("UCR_RTP_PROTO unsealed_audio_payload_len={}", payload.len());
            }
        }
        RtpRouteKind::Video => {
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
            if body
                .get(clear..)
                .is_some_and(|rest| rest.starts_with(UCR_SEALED_FRAME_MAGIC))
            {
                RTP_VIDEO_FRAME_STARTS_SEALED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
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

/// Content-free counters for diagnostics/tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpForwardCounters {
    pub forwarded_packets: u64,
    pub unrouted_packets: u64,
    pub relayed_keyframe_requests: u64,
    pub audio_packets: u64,
    pub audio_packets_sealed: u64,
    pub video_frame_starts: u64,
    pub video_frame_starts_sealed: u64,
    pub empty_payloads: u64,
}

#[must_use]
pub fn rtp_forward_counters() -> RtpForwardCounters {
    RtpForwardCounters {
        forwarded_packets: RTP_FORWARDED_PACKETS.load(Ordering::Relaxed),
        unrouted_packets: RTP_UNROUTED_PACKETS.load(Ordering::Relaxed),
        relayed_keyframe_requests: RTP_RELAYED_KEYFRAME_REQUESTS.load(Ordering::Relaxed),
        audio_packets: RTP_AUDIO_PACKETS.load(Ordering::Relaxed),
        audio_packets_sealed: RTP_AUDIO_SEALED.load(Ordering::Relaxed),
        video_frame_starts: RTP_VIDEO_FRAME_STARTS.load(Ordering::Relaxed),
        video_frame_starts_sealed: RTP_VIDEO_FRAME_STARTS_SEALED.load(Ordering::Relaxed),
        empty_payloads: RTP_EMPTY_PAYLOADS.load(Ordering::Relaxed),
    }
}

struct RtpEndpoint {
    peer: Weak<RTCPeerConnection>,
    audio: Arc<TrackLocalStaticRTP>,
    video: Arc<TrackLocalStaticRTP>,
    /// SSRC of this session's own published video (for PLI), 0 = unknown.
    video_ssrc: AtomicU32,
    last_pli_ms: AtomicU64,
    /// Sessions this endpoint currently forwards video to.
    video_routes: Mutex<Vec<String>>,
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
        clock_rate: 48_000,
        channels: 2,
        // In-band FEC recovers isolated audio loss without a retransmission.
        sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
        rtcp_feedback: vec![feedback("transport-cc", ""), feedback("nack", "")],
    }
}

fn vp8_capability() -> RTCRtpCodecCapability {
    RTCRtpCodecCapability {
        mime_type: MIME_TYPE_VP8.to_owned(),
        clock_rate: 90_000,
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
    Ok(())
}

/// Adds sendrecv audio/video transceivers backed by forwarding tracks and
/// starts the per-session forwarders. Must run before the server offer.
///
/// # Errors
/// Propagates transceiver creation failures.
pub async fn prepare_rtp_session(
    peer: &Arc<RTCPeerConnection>,
    session_id: &SessionId,
) -> Result<(), webrtc::Error> {
    let audio = Arc::new(TrackLocalStaticRTP::new(
        opus_capability(),
        "audio".to_owned(),
        "ucr-e2ee".to_owned(),
    ));
    let video = Arc::new(TrackLocalStaticRTP::new(
        vp8_capability(),
        "video".to_owned(),
        "ucr-e2ee".to_owned(),
    ));
    let init = || {
        Some(RTCRtpTransceiverInit {
            direction: RTCRtpTransceiverDirection::Sendrecv,
            send_encodings: Vec::new(),
        })
    };
    let audio_transceiver = peer
        .add_transceiver_from_track(
            Arc::clone(&audio) as Arc<dyn TrackLocal + Send + Sync>,
            init(),
        )
        .await?;
    let video_transceiver = peer
        .add_transceiver_from_track(
            Arc::clone(&video) as Arc<dyn TrackLocal + Send + Sync>,
            init(),
        )
        .await?;
    let endpoint = Arc::new(RtpEndpoint {
        peer: Arc::downgrade(peer),
        audio,
        video,
        video_ssrc: AtomicU32::new(0),
        last_pli_ms: AtomicU64::new(0),
        video_routes: Mutex::new(Vec::new()),
    });
    let own = key(session_id);
    if let Ok(mut hub) = HUB.lock() {
        hub.retain(|_, entry| entry.peer.strong_count() > 0);
        if hub.len() >= RTP_MAX_SESSIONS {
            return Err(webrtc::Error::ErrConnectionClosed);
        }
        hub.insert(own.clone(), Arc::clone(&endpoint));
    }
    // Subscriber -> SFU keyframe requests (PLI/FIR) are relayed to the
    // publishers routed to this subscriber. RTCP must also be drained so the
    // NACK responder and report interceptors keep working.
    for transceiver in [audio_transceiver, video_transceiver] {
        let sender = transceiver.sender().await;
        let subscriber = own.clone();
        tokio::spawn(async move {
            while let Ok((packets, _)) = sender.read_rtcp().await {
                let wants_keyframe = packets.iter().any(|packet| {
                    let any = packet.as_any();
                    any.downcast_ref::<PictureLossIndication>().is_some()
                        || any.downcast_ref::<FullIntraRequest>().is_some()
                });
                if wants_keyframe {
                    relay_keyframe_request_to_publishers_of(&subscriber).await;
                }
            }
        });
    }
    let source = session_id.clone();
    let weak_endpoint = Arc::downgrade(&endpoint);
    peer.on_track(Box::new(move |track, _receiver, _transceiver| {
        let source = source.clone();
        let endpoint = weak_endpoint.clone();
        Box::pin(async move {
            if let Some(endpoint) = endpoint.upgrade() {
                tokio::spawn(forward_track(track, source, endpoint));
            }
        })
    }));
    let closing = own;
    let closing_endpoint = Arc::downgrade(&endpoint);
    peer.on_peer_connection_state_change(Box::new(move |state| {
        if matches!(
            state,
            RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed
        ) && let Ok(mut hub) = HUB.lock()
        {
            if let Some(endpoint) = closing_endpoint.upgrade()
                && hub
                    .get(&closing)
                    .is_some_and(|current| Arc::ptr_eq(current, &endpoint))
            {
                hub.remove(&closing);
            }
        }
        Box::pin(async {})
    }));
    Ok(())
}

fn resolve_routes(source: &SessionId, kind: RtpRouteKind) -> Vec<(String, Arc<RtpEndpoint>)> {
    let own = key(source);
    let targets = {
        let Ok(routes) = ROUTES.lock() else {
            return Vec::new();
        };
        let Some(snapshot) = routes.get(&own) else {
            return Vec::new();
        };
        if snapshot.at.elapsed() > RTP_ROUTE_MAX_AGE {
            return Vec::new();
        }
        let chosen = match kind {
            RtpRouteKind::Audio => &snapshot.audio,
            RtpRouteKind::Video => &snapshot.video,
        };
        let Some(list) = chosen else {
            return Vec::new();
        };
        list.clone()
    };
    let Ok(hub) = HUB.lock() else {
        return Vec::new();
    };
    targets
        .into_iter()
        .filter(|target| *target != own)
        .filter_map(|target| hub.get(&target).map(|entry| (target, Arc::clone(entry))))
        .filter(|(_, entry)| entry.peer.strong_count() > 0)
        .collect()
}

async fn forward_track(track: Arc<TrackRemote>, source: SessionId, own: Arc<RtpEndpoint>) {
    let kind = if track.kind() == RTPCodecType::Audio {
        RtpRouteKind::Audio
    } else {
        own.video_ssrc.store(track.ssrc(), Ordering::Relaxed);
        RtpRouteKind::Video
    };
    let mut routes: Vec<(String, Arc<RtpEndpoint>)> = Vec::new();
    let mut refreshed: Option<Instant> = None;
    while let Ok((mut packet, _)) = track.read_rtp().await {
        observe_sealed_payload(kind, &packet.payload);
        // A replaced peer must never inherit the replacement session routes.
        let current = HUB.lock().is_ok_and(|hub| {
            hub.get(&key(&source))
                .is_some_and(|entry| Arc::ptr_eq(entry, &own))
        });
        if !current {
            break;
        }
        if refreshed.is_none_or(|at| at.elapsed() >= RTP_ROUTE_REFRESH) {
            let next = resolve_routes(&source, kind);
            let added = next
                .iter()
                .any(|(target, _)| !routes.iter().any(|(old, _)| old == target));
            routes = next;
            refreshed = Some(Instant::now());
            if kind == RtpRouteKind::Video {
                if let Ok(mut current) = own.video_routes.lock() {
                    *current = routes.iter().map(|(target, _)| target.clone()).collect();
                }
                // A newly admitted subscriber needs a reference frame now.
                if added {
                    request_keyframe(&own).await;
                }
            }
        }
        if routes.is_empty() {
            RTP_UNROUTED_PACKETS.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // Publisher-leg header extensions (transport-cc sequence, mid) are
        // hop-local; never replay them on another leg.
        packet.header.extension = false;
        packet.header.extensions.clear();
        packet.header.extension_profile = 0;
        for (_, target) in &routes {
            let local = match kind {
                RtpRouteKind::Audio => &target.audio,
                RtpRouteKind::Video => &target.video,
            };
            if local.write_rtp(&packet).await.is_ok() {
                RTP_FORWARDED_PACKETS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn request_keyframe(publisher: &RtpEndpoint) {
    let ssrc = publisher.video_ssrc.load(Ordering::Relaxed);
    if ssrc == 0 {
        return;
    }
    let now = now_ms();
    let last = publisher.last_pli_ms.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < RTP_PLI_INTERVAL_MS {
        return;
    }
    publisher.last_pli_ms.store(now, Ordering::Relaxed);
    let Some(peer) = publisher.peer.upgrade() else {
        return;
    };
    let pli: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(PictureLossIndication {
        sender_ssrc: 0,
        media_ssrc: ssrc,
    });
    if peer.write_rtcp(&[pli]).await.is_ok() {
        RTP_RELAYED_KEYFRAME_REQUESTS.fetch_add(1, Ordering::Relaxed);
    }
}

async fn relay_keyframe_request_to_publishers_of(subscriber: &str) {
    let publishers: Vec<Arc<RtpEndpoint>> = {
        let Ok(hub) = HUB.lock() else { return };
        hub.values()
            .filter(|entry| {
                entry
                    .video_routes
                    .lock()
                    .is_ok_and(|routes| routes.iter().any(|target| target == subscriber))
            })
            .cloned()
            .collect()
    };
    for publisher in publishers {
        request_keyframe(&publisher).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn unrouted_without_or_with_revoked_snapshot() {
        let id =
            SessionId::from_opaque(ucr_model::OpaqueId::new("rtp-test-publisher").expect("id"));
        assert!(resolve_routes(&id, RtpRouteKind::Video).is_empty());
        set_rtp_routes(&id, None, None);
        assert!(resolve_routes(&id, RtpRouteKind::Audio).is_empty());
        assert!(resolve_routes(&id, RtpRouteKind::Video).is_empty());
    }
}
