use std::{
    collections::HashMap,
    future::Future,
    sync::{
        Arc, LazyLock, Mutex, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use super::TransportIngressAuthority;
use bytes::Bytes;
use tokio::sync::{broadcast, mpsc};
use webrtc::{data_channel::RTCDataChannel, peer_connection::RTCPeerConnection};

use ucr_model::{GroupMediaFrameHeader, MediaKind, SessionId, SfuForwardEnvelope};
use ucr_protocol::{
    MAX_SFU_FORWARD_WIRE_BYTES, SfuForwardWireError, SfuProtocolError, decode_sfu_forward_envelope,
    encode_sfu_forward_envelope,
};

/// Saturating counters: no content, keys, identifiers or payload lengths.
static E2EE_INGRESS_AUDIO_FULL: AtomicU64 = AtomicU64::new(0);
static E2EE_INGRESS_VIDEO_FULL: AtomicU64 = AtomicU64::new(0);
static E2EE_INGRESS_CLOSED: AtomicU64 = AtomicU64::new(0);
// Egress congestion is a different failure location from endpoint->SFU ingress
// saturation. Never mix these counters when attributing video loss.
static E2EE_EGRESS_AUDIO_CONGESTED: AtomicU64 = AtomicU64::new(0);
static E2EE_EGRESS_VIDEO_CONGESTED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebRtcE2eeEgressCongestion {
    pub audio_frames: u64,
    pub video_frames: u64,
}

#[must_use]
pub fn egress_congestion_counters() -> WebRtcE2eeEgressCongestion {
    WebRtcE2eeEgressCongestion {
        audio_frames: E2EE_EGRESS_AUDIO_CONGESTED.load(Ordering::Relaxed),
        video_frames: E2EE_EGRESS_VIDEO_CONGESTED.load(Ordering::Relaxed),
    }
}

// Receiver-driven keyframe feedback (RTCP PLI equivalent for E2EE frames).
static E2EE_RECEIVER_KEYFRAME_REQUESTS: AtomicU64 = AtomicU64::new(0);
static E2EE_PUBLISHER_KEYFRAME_REQUESTS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebRtcE2eeKeyframeFeedback {
    /// `UCRKFRQ1` hints received from subscribing browsers.
    pub receiver_requests: u64,
    /// Throttled `UCRKFRQ1` hints relayed to the publishing browser.
    pub publisher_requests: u64,
}

#[must_use]
pub fn keyframe_feedback_counters() -> WebRtcE2eeKeyframeFeedback {
    WebRtcE2eeKeyframeFeedback {
        receiver_requests: E2EE_RECEIVER_KEYFRAME_REQUESTS.load(Ordering::Relaxed),
        publisher_requests: E2EE_PUBLISHER_KEYFRAME_REQUESTS.load(Ordering::Relaxed),
    }
}

/// One keyframe request per publisher at most every 250 ms: a receiver loss
/// burst (or several receivers) cannot turn into a keyframe storm, which
/// would cost the publisher CPU and every receiver bandwidth.
const PUBLISHER_KEYFRAME_REQUEST_INTERVAL_MS: u64 = 250;
const MAX_PUBLISHER_FEEDBACK_ENTRIES: usize = 4096;

struct PublisherFeedback {
    channel: Weak<RTCDataChannel>,
    authority: TransportIngressAuthority,
    last_request_ms: AtomicU64,
}

/// Where to send a keyframe hint for a given encrypted video source. Keys are
/// public routing metadata only (tenant, call, group, device, stream); holds
/// weak channel handles, so it never keeps a closed peer alive.
static PUBLISHER_FEEDBACK: LazyLock<Mutex<HashMap<String, Arc<PublisherFeedback>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static FEEDBACK_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn feedback_now_ms() -> u64 {
    u64::try_from(FEEDBACK_EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn publisher_feedback_key(header: &GroupMediaFrameHeader) -> String {
    format!(
        "{:?}\u{0}{:?}\u{0}{:?}\u{0}{:?}\u{0}{:?}",
        header.scope, header.call_id, header.group_id, header.source_device_id, header.stream_id
    )
}

/// Remember the v2 channel that delivered a complete video envelope for this
/// source. Only a hint target: a wrong entry can at worst delay recovery to
/// the periodic keyframe; it never affects keys, signatures or forwarding.
fn register_publisher_feedback(
    header: &GroupMediaFrameHeader,
    channel: &Arc<RTCDataChannel>,
    authority: &TransportIngressAuthority,
) {
    if header.media_kind != MediaKind::Video {
        return;
    }
    let key = publisher_feedback_key(header);
    let Ok(mut map) = PUBLISHER_FEEDBACK.lock() else {
        return;
    };
    if let Some(existing) = map.get(&key)
        && existing
            .channel
            .upgrade()
            .is_some_and(|current| Arc::ptr_eq(&current, channel))
    {
        return;
    }
    if map.len() >= MAX_PUBLISHER_FEEDBACK_ENTRIES {
        map.retain(|_, entry| entry.channel.strong_count() > 0);
        if map.len() >= MAX_PUBLISHER_FEEDBACK_ENTRIES {
            return;
        }
    }
    map.insert(
        key,
        Arc::new(PublisherFeedback {
            channel: Arc::downgrade(channel),
            authority: authority.clone(),
            last_request_ms: AtomicU64::new(0),
        }),
    );
}

/// Throttled decision for one publisher; returns the channel to notify.
fn publisher_feedback_target(key: &str, now_ms: u64) -> Option<Arc<RTCDataChannel>> {
    let entry = PUBLISHER_FEEDBACK.lock().ok()?.get(key).cloned()?;
    if !entry.authority.is_current() {
        return None;
    }
    let channel = entry.channel.upgrade()?;
    claim_feedback_slot(&entry.last_request_ms, now_ms).then_some(channel)
}

// The source-free wire hint applies to recently forwarded video sources only.
// Retain a bounded, short-lived set per subscriber, never a global broadcast.
const MAX_RECENT_VIDEO_SOURCES: usize = 64;
const RECENT_VIDEO_SOURCE_MS: u64 = 2_000;

#[derive(Default)]
struct RecentVideoSources {
    sources: HashMap<String, u64>,
}

impl RecentVideoSources {
    fn observe(&mut self, key: String, now_ms: u64) {
        self.sources
            .retain(|_, seen| now_ms.saturating_sub(*seen) <= RECENT_VIDEO_SOURCE_MS);
        if self.sources.len() < MAX_RECENT_VIDEO_SOURCES || self.sources.contains_key(&key) {
            self.sources.insert(key, now_ms);
        }
    }

    fn eligible(&self, now_ms: u64) -> impl Iterator<Item = &String> {
        self.sources.iter().filter_map(move |(key, seen)| {
            (now_ms.saturating_sub(*seen) <= RECENT_VIDEO_SOURCE_MS).then_some(key)
        })
    }
}

fn claim_feedback_slot(last_request_ms: &AtomicU64, now_ms: u64) -> bool {
    let last = last_request_ms.load(Ordering::Relaxed);
    if last != 0 && now_ms.saturating_sub(last) < PUBLISHER_KEYFRAME_REQUEST_INTERVAL_MS {
        return false;
    }
    last_request_ms
        .compare_exchange(last, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebRtcE2eeIngressDrops {
    pub audio_full: u64,
    pub video_full: u64,
    pub channel_closed: u64,
}

#[must_use]
pub fn ingress_drop_counters() -> WebRtcE2eeIngressDrops {
    WebRtcE2eeIngressDrops {
        audio_full: E2EE_INGRESS_AUDIO_FULL.load(Ordering::Relaxed),
        video_full: E2EE_INGRESS_VIDEO_FULL.load(Ordering::Relaxed),
        channel_closed: E2EE_INGRESS_CLOSED.load(Ordering::Relaxed),
    }
}

fn record_ingress_overflow(error: mpsc::error::TrySendError<WebRtcE2eeIngressFrame>) {
    match error {
        mpsc::error::TrySendError::Closed(_) => {
            E2EE_INGRESS_CLOSED.fetch_add(1, Ordering::Relaxed);
        }
        mpsc::error::TrySendError::Full(frame) => {
            match frame.envelope.frame.header.media_kind {
                MediaKind::Audio => &E2EE_INGRESS_AUDIO_FULL,
                MediaKind::Video => &E2EE_INGRESS_VIDEO_FULL,
            }
            .fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub const WEBRTC_E2EE_DATA_CHANNEL_LABEL: &str = "ucr.e2ee.media.v1";
pub const LIVE_WEBRTC_E2EE_INGRESS_CAPACITY: usize = 128;
// Video admission must leave queue room for time-sensitive audio. This is
// a bounded transport preference, never a substitute for MLS authorization.
const MAX_E2EE_INGRESS_AUDIO_RESERVE: usize = 16;
// Align the server's outbound pressure ceiling with the first-party browser.
// A 4 MiB SCTP backlog can hold seconds of obsolete 30 fps camera frames
// while the decoder is waiting for a new reference frame.
pub const MAX_WEBRTC_E2EE_BUFFERED_BYTES: usize = 384 * 1024;
pub const MAX_WEBRTC_E2EE_VIDEO_BUFFERED_BYTES: usize = 256 * 1024;

fn outbound_buffer_budget(kind: MediaKind, already_buffered: usize, new_bytes: usize) -> bool {
    let limit = if kind == MediaKind::Video {
        MAX_WEBRTC_E2EE_VIDEO_BUFFERED_BYTES
    } else {
        MAX_WEBRTC_E2EE_BUFFERED_BYTES
    };
    already_buffered
        .checked_add(new_bytes)
        .is_some_and(|total| total <= limit)
}

pub const MAX_WEBRTC_E2EE_WIRE_BYTES: usize = MAX_SFU_FORWARD_WIRE_BYTES;
pub const MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES: usize = 16_000;
const WEBRTC_E2EE_CHUNK_MAGIC: &[u8; 8] = b"UCRCHK01";
const WEBRTC_E2EE_CHUNK_HEADER_BYTES: usize = 24;
const WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES: usize =
    MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES - WEBRTC_E2EE_CHUNK_HEADER_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRtcE2eeIngressFrame {
    pub session_id: SessionId,
    pub envelope: SfuForwardEnvelope,
    authority: TransportIngressAuthority,
}

impl WebRtcE2eeIngressFrame {
    /// True only while the physical publishing leg that produced this frame is admitted.
    #[must_use]
    pub fn transport_is_current(&self) -> bool {
        self.authority.matches_session(&self.session_id) && self.authority.is_current()
    }
    /// Read-only source admission identity for the existing runtime and provider queue.
    #[must_use]
    pub fn transport_authority(&self) -> TransportIngressAuthority {
        self.authority.clone()
    }
}

fn enqueue_ingress_with_audio_reserve(
    sender: &mpsc::Sender<WebRtcE2eeIngressFrame>,
    frame: WebRtcE2eeIngressFrame,
) {
    let authority = frame.authority.clone();
    if !authority.matches_session(&frame.session_id) {
        return;
    }
    let _ = authority.with_current(move || {
        // Sender capacity is the *available* free space. Preserve at least one
        // slot at small capacities and at most 16 for the normal 128-frame queue.
        // Audio always remains subject to the actual bounded channel capacity.
        let capacity = sender.max_capacity();
        let reserve = if capacity > 1 {
            (capacity / 4).clamp(1, MAX_E2EE_INGRESS_AUDIO_RESERVE)
        } else {
            0
        };
        if frame.envelope.frame.header.media_kind == MediaKind::Video
            && sender.capacity() <= reserve
        {
            E2EE_INGRESS_VIDEO_FULL.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Err(error) = sender.try_send(frame) {
            record_ingress_overflow(error);
        }
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingWebRtcE2eeMessage {
    message_id: u64,
    total_length: usize,
    chunk_count: u16,
    next_chunk_index: u16,
    bytes: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct WebRtcE2eeReassembler {
    pending: Option<PendingWebRtcE2eeMessage>,
}

impl WebRtcE2eeReassembler {
    #[must_use]
    pub const fn new() -> Self {
        Self { pending: None }
    }

    /// Accepts one ordered reliable `DataChannel` chunk and returns a complete canonical envelope
    /// only after the final bounded chunk arrives.
    ///
    /// # Errors
    /// Rejects malformed/out-of-order/oversized chunk sequences and clears partial state.
    pub fn push_chunk(
        &mut self,
        chunk: &[u8],
    ) -> Result<Option<SfuForwardEnvelope>, WebRtcE2eeWireError> {
        let result = self.push_chunk_impl(chunk);
        if result.is_err() {
            self.pending = None;
        }
        result
    }

    fn push_chunk_impl(
        &mut self,
        chunk: &[u8],
    ) -> Result<Option<SfuForwardEnvelope>, WebRtcE2eeWireError> {
        if chunk.len() > MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES
            || chunk.len() < WEBRTC_E2EE_CHUNK_HEADER_BYTES
        {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        let mut reader = WireReader::new(chunk);
        if reader.take(WEBRTC_E2EE_CHUNK_MAGIC.len())? != WEBRTC_E2EE_CHUNK_MAGIC {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        let message_id = reader.u64()?;
        let chunk_index = reader.u16()?;
        let chunk_count = reader.u16()?;
        let total_length =
            usize::try_from(reader.u32()?).map_err(|_| WebRtcE2eeWireError::TooLarge)?;
        if chunk_count == 0
            || chunk_index >= chunk_count
            || total_length == 0
            || total_length > MAX_WEBRTC_E2EE_WIRE_BYTES
        {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        let payload = reader.take(chunk.len().saturating_sub(reader.cursor))?;
        if payload.len() > WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES {
            return Err(WebRtcE2eeWireError::TooLarge);
        }

        if chunk_index == 0 {
            if self.pending.is_some() {
                return Err(WebRtcE2eeWireError::Malformed);
            }
            self.pending = Some(PendingWebRtcE2eeMessage {
                message_id,
                total_length,
                chunk_count,
                next_chunk_index: 0,
                bytes: Vec::with_capacity(total_length),
            });
        }
        let pending = self
            .pending
            .as_mut()
            .ok_or(WebRtcE2eeWireError::Malformed)?;
        if pending.message_id != message_id
            || pending.total_length != total_length
            || pending.chunk_count != chunk_count
            || pending.next_chunk_index != chunk_index
        {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        let new_length = pending
            .bytes
            .len()
            .checked_add(payload.len())
            .ok_or(WebRtcE2eeWireError::TooLarge)?;
        if new_length > pending.total_length {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        pending.bytes.extend_from_slice(payload);
        pending.next_chunk_index = pending
            .next_chunk_index
            .checked_add(1)
            .ok_or(WebRtcE2eeWireError::Malformed)?;

        if pending.next_chunk_index != pending.chunk_count {
            return Ok(None);
        }
        let completed = self.pending.take().ok_or(WebRtcE2eeWireError::Malformed)?;
        if completed.bytes.len() != completed.total_length {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        decode_webrtc_e2ee_envelope(&completed.bytes).map(Some)
    }
}

pub(crate) struct LiveWebRtcE2eeChannel {
    channel: Arc<RTCDataChannel>,
    next_message_id: u64,
    /// Item C2: optional unordered/no-retransmit channel. Used for sending
    /// only after the peer proved v2 support by sending a valid v2 chunk;
    /// until then (or forever, for v1-only peers) the reliable v1 channel is
    /// used — that is the version negotiation and fallback.
    unordered: Option<UnorderedE2eeChannel>,
    pub(crate) audio: Arc<LiveAudioChannel>,
}

// The audio stream has its own admission lane and no ordered delivery
// dependency on fragmented video. The existing peer and SFU remain owners.
pub(crate) const AUDIO_CHANNEL_LABEL: &str = "ucr.e2ee.audio.v3";
const AUDIO_CHANNEL_HELLO: &[u8; 8] = b"UCRAUD03";
// Existing unordered audio lane; opt-in is a receipt transport capability,
// never a media admission or an additional receipt stream.
const AUDIO_RECEIPT_LANE_HINT: &[u8; 8] = b"UCRMAU04";
const AUDIO_RECEIPT_LANE_HINT_V6: &[u8; 8] = b"UCRMAU06";
const AUDIO_MAX_BUFFERED: usize = 32_000;

fn accept_receipt_lane_hint(
    wire: &[u8],
    is_string: bool,
    capable: bool,
    receipt_lane: &AtomicBool,
    mode: &AtomicU8,
) -> bool {
    if is_string || (wire != AUDIO_RECEIPT_LANE_HINT && wire != AUDIO_RECEIPT_LANE_HINT_V6) {
        return false;
    }
    if capable {
        // Publish the requested schema before making this lane selectable.
        // V4 fallback cannot downgrade a previously accepted modern schema.
        if wire == AUDIO_RECEIPT_LANE_HINT_V6 {
            mode.fetch_max(6, Ordering::AcqRel);
        }
        receipt_lane.store(true, Ordering::Release);
    }
    true
}

pub(crate) struct LiveAudioChannel {
    channel: Arc<RTCDataChannel>,
    negotiated: Arc<AtomicBool>,
    receipt_lane: Arc<AtomicBool>,
    media_send_started: AtomicBool,
    pub(crate) send_lane: Arc<tokio::sync::Mutex<()>>,
}

impl LiveAudioChannel {
    pub(crate) fn negotiated(&self) -> bool {
        self.negotiated.load(Ordering::Acquire)
    }

    pub(crate) async fn send(
        &self,
        envelope: &SfuForwardEnvelope,
        deadline: Instant,
        close_rx: &mut broadcast::Receiver<crate::LiveWebRtcCloseSignal>,
        session_key: &str,
        offer_id: &str,
    ) -> Result<(), crate::WebRtcProviderError> {
        if envelope.frame.header.media_kind != MediaKind::Audio
            || self.channel.ready_state()
                != webrtc::data_channel::data_channel_state::RTCDataChannelState::Open
        {
            return Err(crate::WebRtcProviderError::SessionUnavailable);
        }
        let wire = encode_webrtc_e2ee_envelope(envelope)
            .map_err(|_| crate::WebRtcProviderError::Internal)?;
        let buffered = cancellable_transport_operation(
            self.channel.buffered_amount(),
            deadline,
            close_rx,
            session_key,
            offer_id,
            Ok,
        )
        .await?;
        if wire.len() > MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES
            || buffered.saturating_add(wire.len()) > AUDIO_MAX_BUFFERED
        {
            E2EE_EGRESS_AUDIO_CONGESTED.fetch_add(1, Ordering::Relaxed);
            return Err(crate::WebRtcProviderError::CapacityExceeded);
        }
        // An ambiguous actual media send must still be drained on close.
        self.media_send_started.store(true, Ordering::Release);
        cancellable_transport_operation(
            self.channel.send(&Bytes::from(wire)),
            deadline,
            close_rx,
            session_key,
            offer_id,
            |result| result.map_err(|_| crate::WebRtcProviderError::TemporarilyUnavailable),
        )
        .await?;
        Ok(())
    }

    async fn drain_before_close(
        &self,
        deadline: Instant,
    ) -> Result<(), crate::WebRtcProviderError> {
        let receipt_only = self.receipt_lane.swap(false, Ordering::AcqRel);
        let _lane = self.send_lane.lock().await;
        // On native RTP the audio DataChannel may have carried only
        // disposable path observations and HELLO. Their missing ACK must
        // not block the caller's Close. If any encrypted audio could have
        // been accepted, preserve the original media drain contract.
        if receipt_only && !self.media_send_started.load(Ordering::Acquire) {
            return Ok(());
        }
        wait_for_buffered_amount_zero(
            || self.channel.buffered_amount(),
            || {
                self.channel.ready_state()
                    == webrtc::data_channel::data_channel_state::RTCDataChannelState::Closed
            },
            deadline,
        )
        .await
    }
}

async fn create_audio_channel(
    peer: &RTCPeerConnection,
    session_id: &SessionId,
    ingress: mpsc::Sender<WebRtcE2eeIngressFrame>,
    receipt_lane: Arc<AtomicBool>,
    receipt_mode: Option<Arc<AtomicU8>>,
    authority: TransportIngressAuthority,
) -> Result<Arc<LiveAudioChannel>, crate::WebRtcProviderError> {
    // Audio has its own DataChannel so video bursts cannot HOL-block speech.
    // It must still retransmit: max_retransmits=0 on a TURN path lost 13-14%
    // of authenticated audio sequences in a 17-minute relay call, while the
    // deadline-bounded video v2 channel delivered 97-99% of video frames.
    // Reuse the same RFC 3758 lifetime as media v2 (default 1600 ms, same
    // UCR_WEBRTC_E2EE_MEDIA_DEADLINE_MS opt-out). Unlike video v2, audio is
    // unordered: 50 frames/s on an ordered+lifetime channel can expire a
    // cascade of later frames after one delayed fragment (head-of-line).
    // Opus frames are independently decodable; anti-replay still rejects
    // duplicates and stale sequences. Ciphertext is unchanged.
    let init = audio_channel_init(media_retransmit_deadline_from_env());
    let channel = peer
        .create_data_channel(AUDIO_CHANNEL_LABEL, Some(init))
        .await
        .map_err(|_| crate::WebRtcProviderError::Internal)?;
    let negotiated = Arc::new(AtomicBool::new(false));
    let ready = Arc::clone(&negotiated);
    let receipt_opt_in = Arc::clone(&receipt_lane);
    let feedback = Arc::downgrade(&channel);
    let session_id = session_id.clone();
    channel.on_message(Box::new(move |message| {
        let ready = Arc::clone(&ready);
        let receipt_opt_in = Arc::clone(&receipt_opt_in);
        let receipt_mode = receipt_mode.clone();
        let feedback = feedback.clone();
        let ingress = ingress.clone();
        let authority = authority.clone();
        let session_id = session_id.clone();
        Box::pin(async move {
            if message.is_string {
                return;
            }
            if message.data.as_ref() == AUDIO_CHANNEL_HELLO {
                // Transport capability only, never media admission.
                if let Some(channel) = feedback.upgrade() {
                    // Confirm on the same stream. A duplicate hello only repeats
                    // capability acknowledgement, not any media operation.
                    ready.store(true, Ordering::Release);
                    let _ = channel.send(&Bytes::from_static(AUDIO_CHANNEL_HELLO)).await;
                }
                return;
            }
            if receipt_mode.as_ref().is_some_and(|mode| {
                accept_receipt_lane_hint(
                    message.data.as_ref(),
                    message.is_string,
                    ready.load(Ordering::Acquire),
                    &receipt_opt_in,
                    mode,
                )
            }) {
                return;
            }
            if !authority.is_current()
                || !ready.load(Ordering::Acquire)
                || message.data.len() > MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES
            {
                return;
            }
            if let Ok(envelope) = decode_webrtc_e2ee_envelope(&message.data)
                && envelope.frame.header.media_kind == MediaKind::Audio
            {
                enqueue_ingress_with_audio_reserve(
                    &ingress,
                    WebRtcE2eeIngressFrame {
                        session_id,
                        envelope,
                        authority,
                    },
                );
            }
        })
    }));
    Ok(Arc::new(LiveAudioChannel {
        channel,
        negotiated,
        receipt_lane,
        media_send_started: AtomicBool::new(false),
        send_lane: Arc::new(tokio::sync::Mutex::new(())),
    }))
}

struct UnorderedE2eeChannel {
    channel: Arc<RTCDataChannel>,
    peer_speaks_v2: Arc<AtomicBool>,
    wants_audio_receipts: Arc<AtomicU8>,
    /// This subscriber lost a video frame and asked for a fresh keyframe.
    subscriber_wants_keyframe: Arc<AtomicBool>,
    recent_video_sources: RecentVideoSources,
}

impl LiveWebRtcE2eeChannel {
    // A native media leg also carries the existing reliable control and
    // optional low-latency audio/receipt capability. Open DTLS alone does
    // not prove those SCTP lanes survived preflight.
    pub(crate) fn reliable_transport_open(&self) -> bool {
        self.channel.ready_state()
            == webrtc::data_channel::data_channel_state::RTCDataChannelState::Open
    }

    pub(crate) fn preserves_preflight_control_from(&self, active: &Self) -> bool {
        self.reliable_transport_open()
            && (!active.audio.negotiated() || self.audio.negotiated())
            && active.audio_receipts().is_none_or(|old| {
                let (old_mode, old_audio_lane) = old.required_selection();
                old_mode == 0
                    || self.audio_receipts().is_some_and(|new| {
                        let (new_mode, new_audio_lane) = new.selection();
                        new_mode >= old_mode && (!old_audio_lane || new_audio_lane)
                    })
            })
    }

    pub(crate) fn audio_receipts(&self) -> Option<AudioReceipts> {
        self.unordered.as_ref().map(|u| AudioReceipts {
            channel: Arc::downgrade(&u.channel),
            mode: Arc::clone(&u.wants_audio_receipts),
            audio_channel: Arc::downgrade(&self.audio.channel),
            audio_lane: Arc::clone(&self.audio.receipt_lane),
            recovery: ReceiptRecoveryBudget::default(),
        })
    }
}

// Optional feedback to the same publisher over its DTLS channel. No user
// payload, participant, wall clock, RTP sequence number or media key crosses
// this boundary. A control hint never selects the v2 media transport.
/// Numeric path evidence only: no participant identity, SSRC, media or key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AudioMergeProvenance {
    pub(crate) raw: u8,
    pub(crate) merged: u8,
    pub(crate) age_ms: u16,
    /// Opaque observation IDs, not RTP sequences or participant identities.
    pub(crate) report_serial: u32,
    pub(crate) held_serial: u32,
}

/// Actual published RR spanning a confirmed previous publisher epoch.
/// Kept separate from independent current-path merge provenance. The
/// fraction is the original wire value, never rewritten as clean.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MixedAudioReport {
    pub(crate) report: AudioMergeProvenance,
    pub(crate) expected_current: u16,
    pub(crate) received_current: u16,
}

/// Subscriber-side RTCP interval, restricted to opaque serial and counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct VideoLossInterval {
    pub(crate) serial: u32,
    pub(crate) fraction: u8,
    pub(crate) expected: u16,
    pub(crate) lost: u16,
    pub(crate) age_ms: u16,
}

/// Anonymous, current publisher ingress counts using the SFU clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PublisherMotionInterval {
    pub(crate) expected: u16,
    pub(crate) received: u16,
    pub(crate) duration_ms: u16,
    pub(crate) age_ms: u16,
}

/// V8: a newer consecutive nonempty primary delivery window on the exact
/// subscriber leg of an adverse held RR. This is separate transport evidence,
/// not a replacement for the adverse RR, not proof of playout, and not authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DownlinkRecoveryInterval {
    pub(crate) held_serial: u32,
    pub(crate) expected: u16,
    pub(crate) duration_ms: u16,
    pub(crate) age_ms: u16,
}

/// Subscriber-leg TWCC congestion estimate (V9). Carries bottleneck drain
/// capacity, queuing delay, and TWCC loss fraction so an unimpaired publisher
/// adapts to downstream congestion within ~250 ms instead of waiting 5 s for RR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DownlinkCongestionEstimate {
    pub(crate) cap_bps: u32,
    pub(crate) queue_delay_ms: u16,
    pub(crate) loss_fraction: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AudioReceiptProvenance {
    pub(crate) generation: u64,
    pub(crate) epoch: u64,
    /// Latest independent report from the exact single authorized subscriber.
    /// Missing is deliberately distinct from an observed zero-loss interval.
    pub(crate) downlink: Option<(u8, u16)>,
    pub(crate) downlink_serial: u32,
    pub(crate) merge: Option<AudioMergeProvenance>,
    pub(crate) video: Option<VideoLossInterval>,
    pub(crate) mixed: Option<MixedAudioReport>,
    /// Exact interval belongs to the same downlink serial/fraction above.
    pub(crate) audio_interval: Option<(u16, u16)>,
    pub(crate) publisher_motion: Option<PublisherMotionInterval>,
    pub(crate) downlink_recovery: Option<DownlinkRecoveryInterval>,
    pub(crate) downlink_congestion: Option<DownlinkCongestionEstimate>,
}

pub(crate) struct AudioReceipts {
    channel: Weak<RTCDataChannel>,
    mode: Arc<AtomicU8>,
    audio_channel: Weak<RTCDataChannel>,
    audio_lane: Arc<AtomicBool>,
    recovery: ReceiptRecoveryBudget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiptDispatch {
    Retired,
    Backlog,
    Accepted { recovery: bool },
    Failed { recovery: bool },
    TimedOut,
}

// A path can regain RTP while SCTP still accounts for expired reports from
// the previous route. One bounded current-path allowance prevents the old
// four-report soft budget from indefinitely withholding fresh observations.
// It never grants media capacity, changes the ordinary backlog limit, or
// interprets an enqueue as evidence of delivery.
const RECEIPT_RECOVERY_WINDOW_MS: u64 = 8_000;
const RECEIPT_RECOVERY_PROBES: u8 = 3;
#[derive(Default)]
struct ReceiptRecoveryBudget {
    restart: u64,
    armed_at: Option<u64>,
    remaining: u8,
    last_count: Option<u32>,
}

#[derive(Clone, Copy)]
pub(crate) struct ReceiptDispatchContext {
    pub(crate) now: u64,
    pub(crate) ice_restart: u64,
    pub(crate) proof_only: bool,
}

impl ReceiptRecoveryBudget {
    fn observe(&mut self, context: ReceiptDispatchContext, count: u32, periodic: bool) -> bool {
        if !periodic {
            return false;
        }
        let ReceiptDispatchContext {
            now, ice_restart, ..
        } = context;
        let delta = count.wrapping_sub(self.last_count.replace(count).unwrap_or(count));
        if ice_restart > self.restart && ice_restart <= now {
            self.restart = ice_restart;
            self.remaining = 0;
            if now - ice_restart <= RECEIPT_RECOVERY_WINDOW_MS
                && self
                    .armed_at
                    .is_none_or(|at| now.saturating_sub(at) >= RECEIPT_RECOVERY_WINDOW_MS)
            {
                self.armed_at = Some(now);
                self.remaining = RECEIPT_RECOVERY_PROBES;
            }
        }
        if now.saturating_sub(self.restart) > RECEIPT_RECOVERY_WINDOW_MS {
            self.remaining = 0;
        }
        ice_restart == self.restart && ice_restart <= now && delta > 0 && delta < 0x8000_0000
    }

    fn permit(&mut self, buffered: usize, size: usize, current_ingress: bool) -> Option<bool> {
        if buffered <= 3 * size {
            return Some(false);
        }
        // At most eight tiny numeric reports may exist even after restart;
        // the extra allowance cannot be consumed by proof-only RR events.
        if current_ingress && self.remaining > 0 && buffered <= 7 * size {
            self.remaining -= 1;
            return Some(true);
        }
        None
    }
}

fn receipt_transport(legacy_mode: u8, audio_opted_in: bool, audio_open: bool) -> (u8, bool) {
    if audio_opted_in && audio_open {
        (legacy_mode.max(4), true)
    } else {
        (legacy_mode, false)
    }
}

impl AudioReceipts {
    fn selection(&self) -> (u8, bool) {
        use webrtc::data_channel::data_channel_state::RTCDataChannelState;
        let audio_opted_in = self.audio_lane.load(Ordering::Acquire);
        receipt_transport(
            self.mode.load(Ordering::Acquire),
            audio_opted_in,
            self.audio_channel
                .upgrade()
                .is_some_and(|channel| channel.ready_state() == RTCDataChannelState::Open),
        )
    }

    // A failed old SCTP lane must not lower the capability required from its
    // successor. Dispatch selection still checks actual current open state.
    fn required_selection(&self) -> (u8, bool) {
        receipt_transport(
            self.mode.load(Ordering::Acquire),
            self.audio_lane.load(Ordering::Acquire),
            true,
        )
    }

    pub(crate) fn mode(&self) -> u8 {
        self.selection().0
    }

    fn selected_channel(&self, mode: u8) -> Option<Arc<RTCDataChannel>> {
        let (current, audio) = self.selection();
        if current != mode || mode == 0 {
            return None;
        }
        if audio {
            self.audio_channel.upgrade()
        } else {
            self.channel.upgrade()
        }
    }

    pub(crate) async fn report(
        &mut self,
        mode: u8,
        sample: u32,
        received: u32,
        quiet_ms: u16,
        provenance: Option<AudioReceiptProvenance>,
        context: ReceiptDispatchContext,
    ) -> ReceiptDispatch {
        let proof_only = context.proof_only;
        let moving = self.recovery.observe(context, received, !proof_only);
        if proof_only && mode < 4 {
            return ReceiptDispatch::Retired;
        }
        let Some(wire) =
            audio_receipt_payload(mode, sample, received, quiet_ms, provenance, proof_only)
        else {
            return ReceiptDispatch::Retired;
        };
        if self.mode() != mode {
            return ReceiptDispatch::Retired; // a negotiated upgrade cannot send an old-version sample
        }
        let Some(channel) = self.selected_channel(mode) else {
            return ReceiptDispatch::Retired;
        };
        // One authoritative stream, unchanged V4 wire and serial. The audio
        // lane is unordered, so loss of an older control message on the
        // ordered video lane cannot hold fresh evidence after a handover.
        // Older peers stay on their original stream; never send duplicates.
        let audio_lane = self.selection().1;
        tokio::time::timeout(Duration::from_millis(40), async {
            let buffered = channel.buffered_amount().await;
            if !self
                .selected_channel(mode)
                .is_some_and(|current| Arc::ptr_eq(&channel, &current))
            {
                return ReceiptDispatch::Retired;
            }
            let Some(recovery) = self.recovery.permit(
                buffered,
                wire.len(),
                audio_lane && mode >= 4 && !proof_only && quiet_ms <= 120 && moving,
            ) else {
                return ReceiptDispatch::Backlog;
            };
            match channel.send(&wire).await {
                Ok(_) => ReceiptDispatch::Accepted { recovery },
                Err(_) => ReceiptDispatch::Failed { recovery },
            }
        })
        .await
        .unwrap_or(ReceiptDispatch::TimedOut)
    }
}

// Keep wire ownership separate from the asynchronous channel/backlog owner.
// Only one small bounded copy is made, with the exact negotiated payload.
fn audio_receipt_payload(
    mode: u8,
    sample: u32,
    received: u32,
    quiet_ms: u16,
    provenance: Option<AudioReceiptProvenance>,
    proof_only: bool,
) -> Option<Bytes> {
    if proof_only && mode < 4 {
        return None;
    }
    match mode {
        6..=9 => {
            let provenance = provenance?;
            let base =
                audio_receipt_epoch_wire(sample, received, quiet_ms, provenance, proof_only)?;
            if mode == 6 {
                return Some(Bytes::copy_from_slice(&base));
            }
            let motion = audio_receipt_wire_v7(base, provenance.publisher_motion, proof_only);
            if mode == 7 {
                return Some(Bytes::copy_from_slice(&motion));
            }
            let v8 = audio_receipt_wire_v8(motion, provenance.downlink_recovery, proof_only);
            if mode == 8 {
                return Some(Bytes::copy_from_slice(&v8));
            }
            Some(Bytes::copy_from_slice(&audio_receipt_wire_v9(
                v8,
                provenance.downlink_congestion,
                proof_only,
            )))
        }
        4..=5 => {
            let provenance = provenance?;
            let base = if proof_only {
                audio_receipt_proof_wire_v4(provenance)?
            } else {
                audio_receipt_wire_v4(sample, received, quiet_ms, provenance)
            };
            if mode == 4 {
                Some(Bytes::copy_from_slice(&base))
            } else {
                Some(Bytes::copy_from_slice(&audio_receipt_wire_v5(
                    base,
                    provenance.video,
                )))
            }
        }
        3 => Some(Bytes::copy_from_slice(&audio_receipt_wire_v3(
            sample,
            received,
            quiet_ms,
            provenance?,
        ))),
        _ => Some(Bytes::copy_from_slice(&audio_receipt_wire(
            mode, sample, received, quiet_ms,
        )?)),
    }
}

// V1 is unchanged for older peers. V2 is an explicit opt-in to a faster
// cadence using the same numeric receipt; no new channel or media authority.
fn audio_receipt_hint(data: &[u8]) -> Option<u8> {
    match data {
        b"UCRMON01" => Some(1),
        b"UCRMON02" => Some(2),
        b"UCRMON03" => Some(3),
        b"UCRMON04" => Some(4),
        b"UCRMON05" => Some(5),
        b"UCRMON06" => Some(6),
        b"UCRMON07" => Some(7),
        b"UCRMON08" => Some(8),
        b"UCRMON09" => Some(9),
        _ => None,
    }
}

fn audio_receipt_wire(mode: u8, sample: u32, received: u32, quiet_ms: u16) -> Option<[u8; 18]> {
    let magic = match mode {
        1 => b"UCRRTP01",
        2 => b"UCRRTP02",
        _ => return None,
    };
    let mut wire = [0; 18];
    wire[..8].copy_from_slice(magic);
    wire[8..12].copy_from_slice(&sample.to_be_bytes());
    wire[12..16].copy_from_slice(&received.to_be_bytes());
    wire[16..].copy_from_slice(&quiet_ms.to_be_bytes());
    Some(wire)
}

// V3 retains the original ingress counters and adds opaque publisher
// transport epochs plus a bounded downstream loss observation. An absent
// report has flag zero, not zero loss. Older peers keep the exact V1/V2 wire.
fn audio_receipt_wire_v3(
    sample: u32,
    received: u32,
    quiet_ms: u16,
    provenance: AudioReceiptProvenance,
) -> [u8; 38] {
    let mut wire = [0; 38];
    wire[..8].copy_from_slice(b"UCRRTP03");
    wire[8..12].copy_from_slice(&sample.to_be_bytes());
    wire[12..16].copy_from_slice(&received.to_be_bytes());
    wire[16..18].copy_from_slice(&quiet_ms.to_be_bytes());
    wire[18..26].copy_from_slice(&provenance.generation.to_be_bytes());
    wire[26..34].copy_from_slice(&provenance.epoch.to_be_bytes());
    if let Some((fraction, age_ms)) = provenance.downlink {
        wire[34] = 1;
        wire[35] = fraction;
        wire[36..38].copy_from_slice(&age_ms.to_be_bytes());
    }
    wire
}

// V4 preserves V3 bytes and identifies the raw/merged RR that actually
// passed the SFU writer. Repeated held downstream pressure retains one
// opaque identity. Missing provenance cannot be interpreted as clean.
fn audio_receipt_wire_v4(
    sample: u32,
    received: u32,
    quiet_ms: u16,
    provenance: AudioReceiptProvenance,
) -> [u8; 55] {
    let mut wire = [0; 55];
    wire[..38].copy_from_slice(&audio_receipt_wire_v3(
        sample, received, quiet_ms, provenance,
    ));
    wire[..8].copy_from_slice(b"UCRRTP04");
    wire[51..55].copy_from_slice(&provenance.downlink_serial.to_be_bytes());
    if let Some(row) = provenance.merge {
        wire[38] = 1;
        wire[39] = row.raw;
        wire[40] = row.merged;
        wire[41..43].copy_from_slice(&row.age_ms.to_be_bytes());
        wire[43..47].copy_from_slice(&row.report_serial.to_be_bytes());
        wire[47..51].copy_from_slice(&row.held_serial.to_be_bytes());
    }
    wire
}

// Flag 2 is a proof-only update. Older V4 receivers already reject this flag
// without sending the frame to media. It can never count as an ingress sample.
fn audio_receipt_proof_wire_v4(provenance: AudioReceiptProvenance) -> Option<[u8; 55]> {
    provenance.merge?;
    let mut wire = audio_receipt_wire_v4(0, 0, 0, provenance);
    wire[38] = 2;
    Some(wire)
}

/// V5 keeps every V4 field and adds a bounded subscriber-video interval.
/// No remote sequence number, participant identity or media is sent.
fn audio_receipt_wire_v5(base: [u8; 55], video: Option<VideoLossInterval>) -> [u8; 67] {
    let mut wire = [0; 67];
    wire[..55].copy_from_slice(&base);
    wire[..8].copy_from_slice(b"UCRRTP05");
    if let Some(row) = video {
        wire[55] = 1;
        wire[56] = row.fraction;
        wire[57..59].copy_from_slice(&row.expected.to_be_bytes());
        wire[59..61].copy_from_slice(&row.lost.to_be_bytes());
        wire[61..63].copy_from_slice(&row.age_ms.to_be_bytes());
        wire[63..67].copy_from_slice(&row.serial.to_be_bytes());
    }
    wire
}

/// V6 preserves every V5 field. An isolated mixed interval is carried in
/// its own extension, never presented as independent current audio loss.
/// All counters and serials are opaque; no RTP sequence leaves the SFU.
fn audio_receipt_wire_v6(
    base: [u8; 67],
    provenance: AudioReceiptProvenance,
    proof_only: bool,
) -> [u8; 89] {
    let mut wire = [0; 89];
    wire[..67].copy_from_slice(&base);
    wire[..8].copy_from_slice(b"UCRRTP06");
    if let Some(row) = provenance.mixed {
        debug_assert!(provenance.merge.is_none());
        wire[67] = if proof_only { 2 } else { 1 };
        wire[68] = row.report.raw;
        wire[69] = row.report.merged;
        wire[70..72].copy_from_slice(&row.report.age_ms.to_be_bytes());
        wire[72..76].copy_from_slice(&row.report.report_serial.to_be_bytes());
        wire[76..80].copy_from_slice(&row.report.held_serial.to_be_bytes());
        wire[80..82].copy_from_slice(&row.expected_current.to_be_bytes());
        wire[82..84].copy_from_slice(&row.received_current.to_be_bytes());
    }
    if let Some((expected, lost)) = provenance.audio_interval {
        debug_assert!(provenance.downlink.is_some() && provenance.downlink_serial != 0);
        wire[84] = 1;
        wire[85..87].copy_from_slice(&expected.to_be_bytes());
        wire[87..89].copy_from_slice(&lost.to_be_bytes());
    }
    wire
}

/// V7 is opt-in and preserves every byte of the V6 payload (except magic).
/// Only periodic numeric samples carry publisher interval data. It is not
/// a new RR, receiver proof, cadence sample or media authority.
fn audio_receipt_wire_v7(
    base: [u8; 89],
    motion: Option<PublisherMotionInterval>,
    proof_only: bool,
) -> [u8; 98] {
    let mut wire = [0; 98];
    wire[..89].copy_from_slice(&base);
    wire[..8].copy_from_slice(b"UCRRTP07");
    if let Some(row) = motion.filter(|_| !proof_only) {
        wire[89] = 1;
        wire[90..92].copy_from_slice(&row.expected.to_be_bytes());
        wire[92..94].copy_from_slice(&row.received.to_be_bytes());
        wire[94..96].copy_from_slice(&row.duration_ms.to_be_bytes());
        wire[96..98].copy_from_slice(&row.age_ms.to_be_bytes());
    }
    wire
}

/// V8 preserves V7, including the original adverse downlink fraction and
/// RR-write identity; a periodic opt-in sample alone may carry recovery.
fn audio_receipt_wire_v8(
    base: [u8; 98],
    recovery: Option<DownlinkRecoveryInterval>,
    proof_only: bool,
) -> [u8; 109] {
    let mut wire = [0; 109];
    wire[..98].copy_from_slice(&base);
    wire[..8].copy_from_slice(b"UCRRTP08");
    if let Some(row) = recovery.filter(|_| !proof_only) {
        wire[98] = 1;
        wire[99..103].copy_from_slice(&row.held_serial.to_be_bytes());
        wire[103..105].copy_from_slice(&row.expected.to_be_bytes());
        wire[105..107].copy_from_slice(&row.duration_ms.to_be_bytes());
        wire[107..109].copy_from_slice(&row.age_ms.to_be_bytes());
    }
    wire
}

/// V9 preserves V8 and appends subscriber-leg TWCC downlink congestion
/// evidence (capacity cap, queuing delay, loss) on periodic samples.
fn audio_receipt_wire_v9(
    base: [u8; 109],
    congestion: Option<DownlinkCongestionEstimate>,
    proof_only: bool,
) -> [u8; 117] {
    let mut wire = [0; 117];
    wire[..109].copy_from_slice(&base);
    wire[..8].copy_from_slice(b"UCRRTP09");
    if let Some(row) = congestion {
        wire[109] = if proof_only { 2 } else { 1 };
        wire[110..114].copy_from_slice(&row.cap_bps.to_be_bytes());
        wire[114..116].copy_from_slice(&row.queue_delay_ms.to_be_bytes());
        wire[116] = row.loss_fraction;
    }
    wire
}

fn audio_receipt_epoch_wire(
    sample: u32,
    received: u32,
    quiet_ms: u16,
    provenance: AudioReceiptProvenance,
    proof_only: bool,
) -> Option<[u8; 89]> {
    // A mixed write has its own V6-only event flag. Never put mixed
    // provenance in the legacy independent merge field.
    let base =
        if proof_only && provenance.mixed.is_none() && provenance.downlink_congestion.is_none() {
            audio_receipt_proof_wire_v4(provenance)?
        } else {
            audio_receipt_wire_v4(
                if proof_only { 0 } else { sample },
                if proof_only { 0 } else { received },
                if proof_only { 0 } else { quiet_ms },
                provenance,
            )
        };
    Some(audio_receipt_wire_v6(
        audio_receipt_wire_v5(base, provenance.video),
        provenance,
        proof_only,
    ))
}

async fn wait_for_matching_close(
    close_rx: &mut broadcast::Receiver<crate::LiveWebRtcCloseSignal>,
    session_key: &str,
    offer_id: &str,
) {
    loop {
        match close_rx.recv().await {
            Ok((closed_session, closed_offer))
                if closed_session.is_empty()
                    || (closed_session == session_key
                        && closed_offer
                            .as_deref()
                            .is_none_or(|expected| expected == offer_id)) =>
            {
                return;
            }
            Ok(_) => {}
            // A lost close signal must fail closed. The provider's bounded Close
            // remains queued on the control channel and will retire the peer.
            Err(broadcast::error::RecvError::Lagged(_) | broadcast::error::RecvError::Closed) => {
                return;
            }
        }
    }
}

async fn cancellable_transport_operation<T, F>(
    operation: F,
    deadline: Instant,
    close_rx: &mut broadcast::Receiver<crate::LiveWebRtcCloseSignal>,
    session_key: &str,
    offer_id: &str,
    map: impl FnOnce(F::Output) -> Result<T, crate::WebRtcProviderError>,
) -> Result<T, crate::WebRtcProviderError>
where
    F: Future,
{
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(crate::WebRtcProviderError::TemporarilyUnavailable)?;
    tokio::select! {
        biased;
        () = wait_for_matching_close(close_rx, session_key, offer_id) => {
            Err(crate::WebRtcProviderError::SessionUnavailable)
        }
        () = tokio::time::sleep(remaining) => {
            Err(crate::WebRtcProviderError::TemporarilyUnavailable)
        }
        result = operation => map(result),
    }
}

async fn wait_for_buffered_amount_zero<F, Fut, C>(
    mut buffered_amount: F,
    mut is_closed: C,
    deadline: Instant,
) -> Result<(), crate::WebRtcProviderError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = usize>,
    C: FnMut() -> bool,
{
    loop {
        // A closed DataChannel cannot deliver its remaining local buffer to
        // the remote peer. Do not quarantine an otherwise closed peer forever.
        if is_closed() {
            return Ok(());
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(crate::WebRtcProviderError::TemporarilyUnavailable)?;
        let buffered = tokio::time::timeout(remaining, buffered_amount())
            .await
            .map_err(|_| crate::WebRtcProviderError::TemporarilyUnavailable)?;
        if buffered == 0 {
            return Ok(());
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(crate::WebRtcProviderError::TemporarilyUnavailable)?;
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
}

impl LiveWebRtcE2eeChannel {
    pub(crate) async fn send(
        &mut self,
        envelope: &SfuForwardEnvelope,
        deadline: Instant,
        close_rx: &mut broadcast::Receiver<crate::LiveWebRtcCloseSignal>,
        session_key: &str,
        offer_id: &str,
    ) -> Result<(), crate::WebRtcProviderError> {
        let message_id = self.next_message_id;
        self.next_message_id = self
            .next_message_id
            .checked_add(1)
            .ok_or(crate::WebRtcProviderError::CapacityExceeded)?;
        let (channel, chunks) = match &self.unordered {
            Some(unordered) if unordered.peer_speaks_v2.load(Ordering::SeqCst) => (
                &unordered.channel,
                encode_webrtc_e2ee_chunks_v2(envelope, message_id)
                    .map_err(|_| crate::WebRtcProviderError::Internal)?,
            ),
            _ => (
                &self.channel,
                encode_webrtc_e2ee_chunks(envelope, message_id)
                    .map_err(|_| crate::WebRtcProviderError::Internal)?,
            ),
        };
        // Close is queued before its matching cancellation signal. This select
        // drops a blocked DataChannel future so the session lane can retire
        // before Close drains it; no later chunk is submitted after the fence.
        let buffered = cancellable_transport_operation(
            channel.buffered_amount(),
            deadline,
            close_rx,
            session_key,
            offer_id,
            Ok,
        )
        .await?;
        // The queue bound must account for the WHOLE fragmented encrypted
        // envelope, not just the bytes already queued before we start.
        // Reject it atomically before the first SCTP send; an incomplete key
        // frame would otherwise poison the decoder until its next refresh.
        let new_bytes = chunks
            .iter()
            .try_fold(0_usize, |total, chunk| total.checked_add(chunk.len()))
            .ok_or(crate::WebRtcProviderError::CapacityExceeded)?;
        if !outbound_buffer_budget(envelope.frame.header.media_kind, buffered, new_bytes) {
            match envelope.frame.header.media_kind {
                MediaKind::Audio => &E2EE_EGRESS_AUDIO_CONGESTED,
                MediaKind::Video => &E2EE_EGRESS_VIDEO_CONGESTED,
            }
            .fetch_add(1, Ordering::Relaxed);
            return Err(crate::WebRtcProviderError::CapacityExceeded);
        }
        for chunk in chunks {
            cancellable_transport_operation(
                channel.send(&Bytes::from(chunk)),
                deadline,
                close_rx,
                session_key,
                offer_id,
                |result| result.map_err(|_| crate::WebRtcProviderError::TemporarilyUnavailable),
            )
            .await?;
        }
        // Only remember video that passed the existing authorized forwarding
        // path and was accepted by the transport. A hint is source-free, so
        // fan out to all recently forwarded sources, not just the next one.
        if envelope.frame.header.media_kind == MediaKind::Video
            && let Some(unordered) = &mut self.unordered
        {
            let now_ms = feedback_now_ms();
            unordered
                .recent_video_sources
                .observe(publisher_feedback_key(&envelope.frame.header), now_ms);
            if unordered
                .subscriber_wants_keyframe
                .swap(false, Ordering::SeqCst)
            {
                for key in unordered.recent_video_sources.eligible(now_ms) {
                    if let Some(publisher) = publisher_feedback_target(key, now_ms) {
                        E2EE_PUBLISHER_KEYFRAME_REQUESTS.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(async move {
                            let _ = publisher
                                .send(&Bytes::from_static(WEBRTC_E2EE_KEYFRAME_REQUEST))
                                .await;
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Waits until every ciphertext chunk already accepted by either `DataChannel`
    /// has left its local send buffer. Close acknowledgement must not race a
    /// frame that was accepted before the cancellation signal.
    ///
    /// # Errors
    /// Returns a bounded timeout when an accepted ciphertext remains buffered.
    pub(crate) async fn drain_before_close(
        &self,
        deadline: Instant,
    ) -> Result<(), crate::WebRtcProviderError> {
        if let Some(unordered) = &self.unordered {
            unordered.wants_audio_receipts.store(0, Ordering::Relaxed);
        }
        wait_for_buffered_amount_zero(
            || self.channel.buffered_amount(),
            || {
                self.channel.ready_state()
                    == webrtc::data_channel::data_channel_state::RTCDataChannelState::Closed
            },
            deadline,
        )
        .await?;
        // send() can select v2 only after this monotonic flag is set.
        // Holding the send lane with it still false proves this channel
        // has carried only disposable hints. A lost SCTP acknowledgement
        // for an 18-byte receipt must not block Close for the RPC deadline.
        // Never infer that a buffer is safe to skip from its size.
        if let Some(unordered) = &self.unordered
            && unordered.peer_speaks_v2.load(Ordering::SeqCst)
        {
            wait_for_buffered_amount_zero(
                || unordered.channel.buffered_amount(),
                || {
                    unordered.channel.ready_state()
                        == webrtc::data_channel::data_channel_state::RTCDataChannelState::Closed
                },
                deadline,
            )
            .await?;
        }
        self.audio.drain_before_close(deadline).await?;
        Ok(())
    }
}

pub(crate) async fn create_live_e2ee_data_channel(
    peer_connection: &Arc<RTCPeerConnection>,
    session_id: &SessionId,
    ingress_tx: mpsc::Sender<WebRtcE2eeIngressFrame>,
    authority: TransportIngressAuthority,
) -> Result<LiveWebRtcE2eeChannel, crate::WebRtcProviderError> {
    let ingress_tx_v2 = ingress_tx.clone();
    let ingress_tx_audio = ingress_tx.clone();
    let channel = peer_connection
        .create_data_channel(WEBRTC_E2EE_DATA_CHANNEL_LABEL, None)
        .await
        .map_err(|_| crate::WebRtcProviderError::Internal)?;
    let reassembler = Arc::new(tokio::sync::Mutex::new(WebRtcE2eeReassembler::new()));
    let callback_reassembler = Arc::clone(&reassembler);
    let callback_session_id = session_id.clone();
    let callback_authority = authority.clone();
    channel.on_message(Box::new(move |message| {
        let reassembler = Arc::clone(&callback_reassembler);
        let ingress_tx = ingress_tx.clone();
        let session_id = callback_session_id.clone();
        let authority = callback_authority.clone();
        Box::pin(async move {
            if message.is_string || !authority.is_current() {
                return;
            }
            let decoded = {
                let mut reassembler = reassembler.lock().await;
                reassembler.push_chunk(&message.data)
            };
            if let Ok(Some(envelope)) = decoded {
                enqueue_ingress_with_audio_reserve(
                    &ingress_tx,
                    WebRtcE2eeIngressFrame {
                        session_id,
                        envelope,
                        authority,
                    },
                );
            }
        })
    }));
    let receipt_lane = Arc::new(AtomicBool::new(false));
    let unordered = if unordered_e2ee_enabled_from_env() {
        Some(
            create_unordered_channel(
                peer_connection,
                session_id,
                ingress_tx_v2,
                Arc::clone(&receipt_lane),
                authority.clone(),
            )
            .await?,
        )
    } else {
        None
    };
    let receipt_mode = unordered
        .as_ref()
        .map(|u| Arc::clone(&u.wants_audio_receipts));
    let audio = create_audio_channel(
        peer_connection,
        session_id,
        ingress_tx_audio,
        receipt_lane,
        receipt_mode,
        authority,
    )
    .await?;
    Ok(LiveWebRtcE2eeChannel {
        channel,
        next_message_id: 1,
        unordered,
        audio,
    })
}

/// Offer the independently negotiated low-latency, no-retransmit v2 path by
/// default. A v1-only browser continues on v1: outbound v2 only activates
/// after a peer sends a structurally valid v2 ciphertext fragment.
///
/// Set `UCR_WEBRTC_E2EE_UNORDERED=0` to disable the offer without altering
/// MLS, endpoint signer or canonical SFU authorization.
#[must_use]
pub fn unordered_e2ee_enabled_from_env() -> bool {
    unordered_e2ee_enabled(std::env::var("UCR_WEBRTC_E2EE_UNORDERED").ok().as_deref())
}

fn unordered_e2ee_enabled(value: Option<&str>) -> bool {
    match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        None | Some("1" | "true" | "on") => true,
        // Unknown operator values never silently enable an experimental path.
        Some(_) => false,
    }
}

/// Real paths (TURN relay, 1-5% loss, 50-300 ms RTT) lose a WHOLE
/// fragmented frame when any one SCTP packet of it is lost and the channel
/// never retransmits: a 40-packet keyframe survives 4% loss only ~20% of the
/// time, so receivers sit in sequence-gap/keyframe-resync loops. Real-time
/// media stacks recover with deadline-bounded retransmission (RTP NACK/RTX).
/// The SCTP equivalent is RFC 3758 timed partial reliability: a lost packet is
/// retransmitted, but abandoned once it is older than the media deadline, so
/// latency stays bounded. The stream is ordered so a retransmitted frame can
/// never arrive after a newer one and trip the receiver's gap fence.
///
/// Default ON at `DEFAULT_MEDIA_RETRANSMIT_DEADLINE_MS` (1600 ms). The server
/// timer fires at RTO.Min (400 ms). A browser's first timer is 500 ms and the
/// next is 1000 ms (dcSCTP). The retransmit still has to be acknowledged.
/// A 250 ms lifetime expired before either timer, so the chunk was abandoned
/// with no retransmission. TURN calls on 2026-11-30, 2026-12-01 and
/// 2026-12-02 still delivered about half of the video frames and resynced on
/// a keyframe about once a second; ICE-connected to E2EE stayed ~1100 ms,
/// consistent with a lost SCTP packet at a 1 s initial timer, but not proof.
/// 1600 ms gives a second retry a chance if the actual RTO and RTT permit. Fast retransmit still
/// repairs a hole in about one RTT when later packets generate three SACKs.
///
/// `UCR_WEBRTC_E2EE_MEDIA_DEADLINE_MS` tunes it (50..=2000). Only an explicit
/// `0`/`false`/`off`/`no` opts out to the legacy unordered, no-retransmit v2
/// channel. An unrecognized or out-of-range value keeps the default instead
/// of silently freezing video (same opt-out semantics as
/// `UCR_FIRST_PARTY_CALL_WAIT`). Ciphertext, MLS keys, signatures and
/// anti-replay are untouched: this changes only how SCTP carries
/// already-sealed fragments.
#[must_use]
pub fn media_retransmit_deadline_from_env() -> Option<u16> {
    media_retransmit_deadline(
        std::env::var("UCR_WEBRTC_E2EE_MEDIA_DEADLINE_MS")
            .ok()
            .as_deref(),
    )
}

/// Default SCTP lifetime of an encrypted media fragment (RFC 3758).
/// Allows a second retry when the actual backoff and relay RTT permit.
pub const DEFAULT_MEDIA_RETRANSMIT_DEADLINE_MS: u16 = 1600;

fn media_retransmit_deadline(value: Option<&str>) -> Option<u16> {
    let Some(value) = value.map(str::trim) else {
        return Some(DEFAULT_MEDIA_RETRANSMIT_DEADLINE_MS);
    };
    if matches!(
        value.to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    ) {
        return None;
    }
    // Below one relay RTT nothing can be repaired. Above 2000 ms a fragment
    // that is never acknowledged would hold the shared audio/video stream
    // that long; a fragment that is repaired releases it after one RTT.
    Some(
        value
            .parse::<u16>()
            .ok()
            .filter(|ms| (50..=2000).contains(ms))
            .unwrap_or(DEFAULT_MEDIA_RETRANSMIT_DEADLINE_MS),
    )
}

fn v2_channel_init(
    deadline_ms: Option<u16>,
) -> webrtc::data_channel::data_channel_init::RTCDataChannelInit {
    match deadline_ms {
        Some(ms) => webrtc::data_channel::data_channel_init::RTCDataChannelInit {
            // Video stays ordered so a retransmitted fragment cannot land
            // after a newer frame and trip the receiver gap fence.
            ordered: Some(true),
            max_packet_life_time: Some(ms),
            ..Default::default()
        },
        None => webrtc::data_channel::data_channel_init::RTCDataChannelInit {
            ordered: Some(false),
            max_retransmits: Some(0),
            ..Default::default()
        },
    }
}

fn audio_channel_init(
    deadline_ms: Option<u16>,
) -> webrtc::data_channel::data_channel_init::RTCDataChannelInit {
    match deadline_ms {
        Some(ms) => webrtc::data_channel::data_channel_init::RTCDataChannelInit {
            ordered: Some(false),
            max_packet_life_time: Some(ms),
            ..Default::default()
        },
        None => webrtc::data_channel::data_channel_init::RTCDataChannelInit {
            ordered: Some(false),
            max_retransmits: Some(0),
            ..Default::default()
        },
    }
}

async fn create_unordered_channel(
    peer_connection: &Arc<RTCPeerConnection>,
    session_id: &SessionId,
    ingress_tx: mpsc::Sender<WebRtcE2eeIngressFrame>,
    receipt_lane: Arc<AtomicBool>,
    authority: TransportIngressAuthority,
) -> Result<UnorderedE2eeChannel, crate::WebRtcProviderError> {
    let init = v2_channel_init(media_retransmit_deadline_from_env());
    let channel = peer_connection
        .create_data_channel(WEBRTC_E2EE_UNORDERED_DATA_CHANNEL_LABEL, Some(init))
        .await
        .map_err(|_| crate::WebRtcProviderError::Internal)?;
    let peer_speaks_v2 = Arc::new(AtomicBool::new(false));
    let wants_audio_receipts = Arc::new(AtomicU8::new(0));
    let receipt_opt_in = Arc::clone(&wants_audio_receipts);
    let subscriber_wants_keyframe = Arc::new(AtomicBool::new(false));
    let reassembler = Arc::new(tokio::sync::Mutex::new(WebRtcE2eeLossyReassembler::new()));
    let feedback = Arc::downgrade(&channel);
    let (cb_v2, cb_sub, cb_session) = (
        Arc::clone(&peer_speaks_v2),
        Arc::clone(&subscriber_wants_keyframe),
        session_id.clone(),
    );
    let peer = Arc::downgrade(peer_connection);
    channel.on_message(Box::new(move |message| {
        // Explicit capability from the same authenticated SCTP association.
        // Control negotiation need not wait for a media HELLO on the new
        // lane; actual V4 delivery proves that lane to the receiving browser.
        // It cannot activate encrypted media or change the receipt authority.
        if accept_receipt_lane_hint(
            message.data.as_ref(),
            message.is_string,
            true,
            &receipt_lane,
            &receipt_opt_in,
        ) {
            return Box::pin(async {});
        }
        if !message.is_string
            && let Some(mode) = audio_receipt_hint(message.data.as_ref())
        {
            // A legacy fallback sent while the V2 response was in flight
            // must not downgrade the already negotiated faster cadence.
            receipt_opt_in.fetch_max(mode, Ordering::Relaxed);
            return Box::pin(async {});
        }
        let reassembler = Arc::clone(&reassembler);
        let ingress_tx = ingress_tx.clone();
        let authority = authority.clone();
        let session_id = cb_session.clone();
        let feedback = feedback.clone();
        let peer = peer.clone();
        let (peer_speaks_v2, subscriber_wants_keyframe) = (Arc::clone(&cb_v2), Arc::clone(&cb_sub));
        Box::pin(async move {
            if message.is_string || !authority.is_current() {
                return;
            }
            // Exactly the 8-byte hint, never a prefix of a media chunk: a v2
            // chunk is always longer than its 25-byte header.
            if message.data.as_ref() == WEBRTC_E2EE_OWN_CAMERA_KEYFRAME.as_slice() {
                if let Some(peer) = peer.upgrade() {
                    crate::rtp_forward::request_own_camera_keyframe(&session_id, &peer).await;
                }
                return;
            }
            if message.data.as_ref() == WEBRTC_E2EE_KEYFRAME_REQUEST.as_slice() {
                E2EE_RECEIVER_KEYFRAME_REQUESTS.fetch_add(1, Ordering::Relaxed);
                subscriber_wants_keyframe.store(true, Ordering::SeqCst);
                // Native RTP has no DataChannel video envelopes to drain this
                // flag. Resolve the same subscriber through the current
                // canonical RTP route snapshot and send a bounded RTCP PLI.
                if let Some(peer) = peer.upgrade() {
                    crate::rtp_forward::request_subscriber_keyframe(&session_id, &peer).await;
                }
                return;
            }
            let (decoded, wants_keyframe) = {
                let mut reassembler = reassembler.lock().await;
                let decoded = reassembler.push_chunk(&message.data);
                (decoded, reassembler.take_keyframe_request())
            };
            if wants_keyframe && authority.is_current() {
                // Ask the publisher for one fresh keyframe. A lost request
                // still falls back to the periodic encoder interval. Spawned
                // so this receive callback cannot block on the send lock.
                let feedback = feedback.clone();
                let authority = authority.clone();
                tokio::spawn(async move {
                    if authority.is_current()
                        && let Some(channel) = feedback.upgrade()
                    {
                        let _ = channel
                            .send(&Bytes::from_static(WEBRTC_E2EE_KEYFRAME_REQUEST))
                            .await;
                    }
                });
            }
            // An incomplete first fragment is NOT evidence that the peer
            // can receive an entire v2 envelope. Until a structurally
            // complete message arrives keep the outbound v1 fallback.
            if let Ok(Some(envelope)) = decoded {
                let _ = authority.with_current(|| {
                    peer_speaks_v2.store(true, Ordering::SeqCst);
                    if let Some(channel) = feedback.upgrade() {
                        register_publisher_feedback(&envelope.frame.header, &channel, &authority);
                    }
                });
                enqueue_ingress_with_audio_reserve(
                    &ingress_tx,
                    WebRtcE2eeIngressFrame {
                        session_id,
                        envelope,
                        authority,
                    },
                );
            }
        })
    }));
    Ok(UnorderedE2eeChannel {
        channel,
        peer_speaks_v2,
        wants_audio_receipts,
        subscriber_wants_keyframe,
        recent_video_sources: RecentVideoSources::default(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebRtcE2eeWireError {
    TooLarge,
    Malformed,
    UnsupportedVersion,
    InvalidEnvelope(SfuProtocolError),
}

impl From<SfuForwardWireError> for WebRtcE2eeWireError {
    fn from(error: SfuForwardWireError) -> Self {
        match error {
            SfuForwardWireError::TooLarge => Self::TooLarge,
            SfuForwardWireError::Malformed => Self::Malformed,
            SfuForwardWireError::UnsupportedVersion => Self::UnsupportedVersion,
            SfuForwardWireError::InvalidEnvelope(error) => Self::InvalidEnvelope(error),
        }
    }
}

/// Encodes one canonical SFU ciphertext envelope using the protocol-owned wire codec.
///
/// # Errors
/// Returns protocol validation or bounded-wire failures without exposing endpoint key material.
pub fn encode_webrtc_e2ee_envelope(
    envelope: &SfuForwardEnvelope,
) -> Result<Vec<u8>, WebRtcE2eeWireError> {
    encode_sfu_forward_envelope(envelope).map_err(Into::into)
}

/// Splits one canonical encrypted SFU envelope into ordered `DataChannel` messages below the
/// WebRTC-rs/browser per-message compatibility ceiling.
///
/// # Errors
/// Rejects an invalid envelope, impossible message identifier arithmetic, or excessive chunk count.
pub fn encode_webrtc_e2ee_chunks(
    envelope: &SfuForwardEnvelope,
    message_id: u64,
) -> Result<Vec<Vec<u8>>, WebRtcE2eeWireError> {
    let wire = encode_webrtc_e2ee_envelope(envelope)?;
    let chunk_count_usize = wire.len().div_ceil(WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES);
    let chunk_count =
        u16::try_from(chunk_count_usize).map_err(|_| WebRtcE2eeWireError::TooLarge)?;
    let total_length = u32::try_from(wire.len()).map_err(|_| WebRtcE2eeWireError::TooLarge)?;
    let mut chunks = Vec::with_capacity(chunk_count_usize);
    for (index, payload) in wire.chunks(WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES).enumerate() {
        let chunk_index = u16::try_from(index).map_err(|_| WebRtcE2eeWireError::TooLarge)?;
        let mut chunk = Vec::with_capacity(WEBRTC_E2EE_CHUNK_HEADER_BYTES + payload.len());
        chunk.extend_from_slice(WEBRTC_E2EE_CHUNK_MAGIC);
        chunk.extend_from_slice(&message_id.to_be_bytes());
        chunk.extend_from_slice(&chunk_index.to_be_bytes());
        chunk.extend_from_slice(&chunk_count.to_be_bytes());
        chunk.extend_from_slice(&total_length.to_be_bytes());
        chunk.extend_from_slice(payload);
        if chunk.len() > MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES {
            return Err(WebRtcE2eeWireError::TooLarge);
        }
        chunks.push(chunk);
    }
    Ok(chunks)
}

/// Decodes one reassembled WebRTC message through the protocol-owned SFU wire codec.
///
/// # Errors
/// Rejects oversized, malformed, unknown-version, trailing-byte or non-canonical ciphertext input.
pub fn decode_webrtc_e2ee_envelope(
    bytes: &[u8],
) -> Result<SfuForwardEnvelope, WebRtcE2eeWireError> {
    decode_sfu_forward_envelope(bytes).map_err(Into::into)
}

/// Item C2 v2 chunk format for the unordered, no-retransmit channel:
/// `UCRCHK02 | seq u64 | index u16 | count u16 | total u32 | flags u8 | payload`.
/// `flags` bit 0 = keyframe. Chunks may arrive in any order or not at all.
pub const WEBRTC_E2EE_UNORDERED_DATA_CHANNEL_LABEL: &str = "ucr.e2ee.media.v2";
/// One-shot loss feedback on the unordered channel. Shorter than a v2 chunk,
/// so reassembly rejects it instead of treating it as ciphertext. The
/// publisher's browser turns it into the existing local encoder keyframe bit.
pub const WEBRTC_E2EE_KEYFRAME_REQUEST: &[u8; 8] = b"UCRKFRQ1";
const WEBRTC_E2EE_OWN_CAMERA_KEYFRAME: &[u8; 8] = b"UCRKFOWN";
const WEBRTC_E2EE_CHUNK_MAGIC_V2: &[u8; 8] = b"UCRCHK02";
const WEBRTC_E2EE_CHUNK_HEADER_BYTES_V2: usize = 25;
const WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES_V2: usize =
    MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES - WEBRTC_E2EE_CHUNK_HEADER_BYTES_V2;
/// Incomplete messages kept concurrently. Audio and video share one sequence
/// space, so this must cover a multi-chunk keyframe plus the Opus frames that
/// finish while that keyframe is still arriving. Eviction is the only loss
/// signal: completing a newer message must not abandon an older one.
const WEBRTC_E2EE_LOSSY_WINDOW: usize = 32;
/// Duplicate chunks of a finished message are ignored. The set is bounded;
/// a replay that falls out of it is still rejected by endpoint anti-replay.
const WEBRTC_E2EE_COMPLETED_MEMORY: usize = 64;
const WEBRTC_E2EE_FLAG_KEYFRAME: u8 = 1;

/// Splits an envelope into v2 chunks carrying sequence, keyframe flag and
/// fragmentation metadata.
///
/// # Errors
/// Rejects an invalid envelope or excessive chunk count.
pub fn encode_webrtc_e2ee_chunks_v2(
    envelope: &SfuForwardEnvelope,
    sequence: u64,
) -> Result<Vec<Vec<u8>>, WebRtcE2eeWireError> {
    let wire = encode_webrtc_e2ee_envelope(envelope)?;
    let chunk_count = u16::try_from(wire.len().div_ceil(WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES_V2))
        .map_err(|_| WebRtcE2eeWireError::TooLarge)?;
    let total_length = u32::try_from(wire.len()).map_err(|_| WebRtcE2eeWireError::TooLarge)?;
    let flags = if envelope.frame.header.keyframe {
        WEBRTC_E2EE_FLAG_KEYFRAME
    } else {
        0
    };
    wire.chunks(WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES_V2)
        .enumerate()
        .map(|(index, payload)| {
            let index = u16::try_from(index).map_err(|_| WebRtcE2eeWireError::TooLarge)?;
            let mut chunk = Vec::with_capacity(WEBRTC_E2EE_CHUNK_HEADER_BYTES_V2 + payload.len());
            chunk.extend_from_slice(WEBRTC_E2EE_CHUNK_MAGIC_V2);
            chunk.extend_from_slice(&sequence.to_be_bytes());
            chunk.extend_from_slice(&index.to_be_bytes());
            chunk.extend_from_slice(&chunk_count.to_be_bytes());
            chunk.extend_from_slice(&total_length.to_be_bytes());
            chunk.push(flags);
            chunk.extend_from_slice(payload);
            Ok(chunk)
        })
        .collect()
}

#[derive(Debug)]
struct LossyPending {
    sequence: u64,
    total_length: usize,
    keyframe: bool,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
}

/// Reassembles v2 chunks arriving unordered and with loss.
///
/// A finished message never cancels other in-flight messages. Opus and camera
/// frames share this channel: treating the latest completed sequence as a
/// watermark discarded multi-chunk keyframes as soon as the next 20 ms audio
/// frame assembled, so the decoder waited up to the periodic keyframe interval
/// before showing a new picture. Only an explicit window eviction abandons a
/// message. That eviction is counted as loss and raises one keyframe request,
/// held until a keyframe is delivered.
#[derive(Debug, Default)]
pub struct WebRtcE2eeLossyReassembler {
    pending: Vec<LossyPending>,
    completed: std::collections::BTreeSet<u64>,
    /// Sequences at or below this value were evicted and must not restart.
    forget_through: Option<u64>,
    keyframe_needed: bool,
    keyframe_request: bool,
    #[cfg(test)]
    lost: u64,
}

impl WebRtcE2eeLossyReassembler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of messages known to be lost.
    #[must_use]
    #[cfg(test)]
    pub const fn lost(&self) -> u64 {
        self.lost
    }

    /// Returns (and clears) a new keyframe request.
    pub fn take_keyframe_request(&mut self) -> bool {
        std::mem::take(&mut self.keyframe_request)
    }

    fn note_abandoned(&mut self, sequence: u64) {
        self.forget_through = Some(
            self.forget_through
                .map_or(sequence, |floor| floor.max(sequence)),
        );
        self.completed.retain(|done| *done > sequence);
    }

    fn remember_completed(&mut self, sequence: u64) {
        self.completed.insert(sequence);
        while self.completed.len() > WEBRTC_E2EE_COMPLETED_MEMORY {
            if let Some(oldest) = self.completed.iter().next().copied() {
                self.completed.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn mark_lost(&mut self, count: u64) {
        if count > 0 {
            #[cfg(test)]
            {
                self.lost = self.lost.saturating_add(count);
            }
            if !self.keyframe_needed {
                self.keyframe_request = true;
            }
            self.keyframe_needed = true;
        }
    }

    /// Accepts one v2 chunk in any order.
    ///
    /// # Errors
    /// Rejects malformed or oversized chunks (the chunk is ignored; other
    /// in-flight messages are kept).
    pub fn push_chunk(
        &mut self,
        chunk: &[u8],
    ) -> Result<Option<SfuForwardEnvelope>, WebRtcE2eeWireError> {
        if chunk.len() > MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES
            || chunk.len() <= WEBRTC_E2EE_CHUNK_HEADER_BYTES_V2
        {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        let mut reader = WireReader::new(chunk);
        if reader.take(WEBRTC_E2EE_CHUNK_MAGIC_V2.len())? != WEBRTC_E2EE_CHUNK_MAGIC_V2 {
            return Err(WebRtcE2eeWireError::UnsupportedVersion);
        }
        let sequence = reader.u64()?;
        let index = usize::from(reader.u16()?);
        let count = usize::from(reader.u16()?);
        let total_length =
            usize::try_from(reader.u32()?).map_err(|_| WebRtcE2eeWireError::TooLarge)?;
        let flags = reader.take(1)?[0];
        let payload = &chunk[reader.cursor..];
        if count == 0
            || index >= count
            || total_length == 0
            || total_length > MAX_WEBRTC_E2EE_WIRE_BYTES
            || count != total_length.div_ceil(WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES_V2)
            || flags & !WEBRTC_E2EE_FLAG_KEYFRAME != 0
        {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        let expected = if index + 1 == count {
            total_length - index * WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES_V2
        } else {
            WEBRTC_E2EE_CHUNK_PAYLOAD_BYTES_V2
        };
        if payload.len() != expected {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        if self.forget_through.is_some_and(|floor| sequence <= floor)
            || self.completed.contains(&sequence)
        {
            return Ok(None);
        }
        let position =
            if let Some(position) = self.pending.iter().position(|p| p.sequence == sequence) {
                position
            } else {
                if self.pending.len() == WEBRTC_E2EE_LOSSY_WINDOW {
                    let oldest = (0..self.pending.len())
                        .min_by_key(|&i| self.pending[i].sequence)
                        .unwrap_or(0);
                    if self.pending[oldest].sequence > sequence {
                        // A sequence older than every in-flight message can never
                        // be useful once the window is full. Remember it so a
                        // later chunk cannot resurrect a stale frame.
                        self.note_abandoned(sequence);
                        self.mark_lost(1);
                        return Ok(None);
                    }
                    let evicted = self.pending.swap_remove(oldest);
                    self.note_abandoned(evicted.sequence);
                    self.mark_lost(1);
                    if self.forget_through.is_some_and(|floor| sequence <= floor) {
                        return Ok(None);
                    }
                }
                self.pending.push(LossyPending {
                    sequence,
                    total_length,
                    keyframe: flags & WEBRTC_E2EE_FLAG_KEYFRAME != 0,
                    parts: vec![None; count],
                    received: 0,
                });
                self.pending.len() - 1
            };
        let entry = &mut self.pending[position];
        if entry.total_length != total_length || entry.parts.len() != count {
            return Err(WebRtcE2eeWireError::Malformed);
        }
        if entry.parts[index].is_some() {
            return Ok(None);
        }
        entry.parts[index] = Some(payload.to_vec());
        entry.received += 1;
        if entry.received != count {
            return Ok(None);
        }
        let done = self.pending.swap_remove(position);
        self.remember_completed(done.sequence);
        if done.keyframe {
            self.keyframe_needed = false;
            self.keyframe_request = false;
        }
        let bytes: Vec<u8> = done.parts.into_iter().flatten().flatten().collect();
        decode_webrtc_e2ee_envelope(&bytes).map(Some)
    }
}

struct WireReader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> WireReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], WebRtcE2eeWireError> {
        let end = self
            .cursor
            .checked_add(length)
            .ok_or(WebRtcE2eeWireError::Malformed)?;
        let value = self
            .bytes
            .get(self.cursor..end)
            .ok_or(WebRtcE2eeWireError::Malformed)?;
        self.cursor = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WebRtcE2eeWireError> {
        self.take(N)?
            .try_into()
            .map_err(|_| WebRtcE2eeWireError::Malformed)
    }

    fn u16(&mut self) -> Result<u16, WebRtcE2eeWireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, WebRtcE2eeWireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, WebRtcE2eeWireError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use ucr_model::{
        CallId, CryptoSuite, DeviceId, EncryptedGroupMediaFrame, GroupId, GroupMediaFrameHeader,
        GroupMediaSourceSignature, KeyId, MediaKind, NamespaceId, OpaqueId, PrincipalId,
        PrincipalKind, PrincipalRef, TenantId, TenantScope, VideoSourceKind,
    };
    use ucr_protocol::{
        ALGORITHM_VERSION, GROUP_MEDIA_FRAME_HEADER_VERSION, SFU_FORWARD_WIRE_MAGIC,
        SIGNATURE_ALGORITHM_ID,
    };

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("id")
    }

    #[tokio::test]
    async fn datachannel_drain_waits_for_accepted_ciphertext_before_close_ack() {
        let buffered = Arc::new(std::sync::atomic::AtomicUsize::new(2));
        let observed = Arc::clone(&buffered);
        let task = tokio::spawn(async move {
            wait_for_buffered_amount_zero(
                || std::future::ready(observed.load(Ordering::Acquire)),
                || false,
                Instant::now() + Duration::from_secs(1),
            )
            .await
        });
        tokio::task::yield_now().await;
        buffered.store(0, Ordering::Release);
        assert_eq!(task.await.expect("drain task"), Ok(()));
    }

    #[tokio::test]
    async fn datachannel_drain_fails_closed_when_ciphertext_never_leaves_buffer() {
        let result = wait_for_buffered_amount_zero(
            || std::future::ready(1),
            || false,
            Instant::now() + Duration::from_millis(15),
        )
        .await;
        assert_eq!(
            result,
            Err(crate::WebRtcProviderError::TemporarilyUnavailable)
        );
    }

    #[tokio::test]
    async fn closed_datachannel_is_drained_even_if_its_local_buffer_is_nonzero() {
        assert_eq!(
            wait_for_buffered_amount_zero(
                || std::future::ready(128),
                || true,
                Instant::now() + Duration::from_millis(15),
            )
            .await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn matching_close_cancels_an_inflight_datachannel_acceptance() {
        let (close_tx, _) = broadcast::channel(4);
        let mut close_rx = close_tx.subscribe();
        let started = Arc::new(tokio::sync::Notify::new());
        let (accept_tx, accept_rx) = tokio::sync::oneshot::channel::<()>();
        let operation_started = Arc::clone(&started);
        let operation = async move {
            operation_started.notify_one();
            accept_rx.await.map_err(|_| ())
        };
        let task = tokio::spawn(async move {
            cancellable_transport_operation(
                operation,
                Instant::now() + std::time::Duration::from_secs(2),
                &mut close_rx,
                "session-a",
                "offer-a",
                |result| result.map_err(|()| crate::WebRtcProviderError::Internal),
            )
            .await
        });

        started.notified().await;
        close_tx
            .send(("session-a".to_owned(), Some("offer-a".to_owned())))
            .expect("in-flight sender subscribed before command enqueue");

        assert_eq!(
            task.await.expect("send task"),
            Err(crate::WebRtcProviderError::SessionUnavailable)
        );
        assert!(
            accept_tx.send(()).is_err(),
            "matching Close must drop the pending DataChannel acceptance future"
        );
    }

    #[tokio::test]
    async fn datachannel_acceptance_uses_the_remaining_request_deadline() {
        let (close_tx, _) = broadcast::channel(4);
        let mut close_rx = close_tx.subscribe();
        let operation = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok::<(), ()>(())
        };

        assert_eq!(
            cancellable_transport_operation(
                operation,
                Instant::now() + Duration::from_secs(2),
                &mut close_rx,
                "session-a",
                "offer-a",
                |result| result.map_err(|()| crate::WebRtcProviderError::Internal),
            )
            .await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn expired_transport_deadline_does_not_poll_acceptance() {
        let (close_tx, _) = broadcast::channel(4);
        let mut close_rx = close_tx.subscribe();
        let polled = std::cell::Cell::new(false);
        let operation = async {
            polled.set(true);
        };
        assert_eq!(
            cancellable_transport_operation(
                operation,
                Instant::now()
                    .checked_sub(Duration::from_millis(1))
                    .expect("past deadline"),
                &mut close_rx,
                "session-a",
                "offer-a",
                Ok,
            )
            .await,
            Err(crate::WebRtcProviderError::TemporarilyUnavailable)
        );
        assert!(!polled.get());
    }

    #[tokio::test]
    async fn stale_offer_close_does_not_cancel_the_current_datachannel_attempt() {
        let (close_tx, _) = broadcast::channel(4);
        let mut close_rx = close_tx.subscribe();
        let started = Arc::new(tokio::sync::Notify::new());
        let (accept_tx, accept_rx) = tokio::sync::oneshot::channel::<()>();
        let operation_started = Arc::clone(&started);
        let operation = async move {
            operation_started.notify_one();
            accept_rx.await.map_err(|_| ())
        };
        let task = tokio::spawn(async move {
            cancellable_transport_operation(
                operation,
                Instant::now() + std::time::Duration::from_secs(2),
                &mut close_rx,
                "session-a",
                "offer-current",
                |result| result.map_err(|()| crate::WebRtcProviderError::Internal),
            )
            .await
        });

        started.notified().await;
        close_tx
            .send(("session-a".to_owned(), Some("offer-stale".to_owned())))
            .expect("in-flight sender subscribed before command enqueue");
        accept_tx
            .send(())
            .expect("stale close must not cancel current send");

        assert_eq!(task.await.expect("send task"), Ok(()));
    }

    fn admitted_test_authority(session_id: &SessionId) -> TransportIngressAuthority {
        let authority = TransportIngressAuthority::prepared(session_id);
        assert!(authority.admit(session_id.as_opaque().as_str()));
        authority
    }

    #[tokio::test]
    async fn a_retired_physical_leg_cannot_enqueue_or_authorize_old_queued_frames() {
        let (sender, mut receiver) = mpsc::channel(4);
        let session_id = SessionId::from_opaque(id("same-logical-session"));
        let old = TransportIngressAuthority::prepared(&session_id);
        let standby = TransportIngressAuthority::prepared(&session_id);
        let frame = |authority: &TransportIngressAuthority| WebRtcE2eeIngressFrame {
            session_id: session_id.clone(),
            envelope: envelope(),
            authority: authority.clone(),
        };
        enqueue_ingress_with_audio_reserve(&sender, frame(&standby));
        assert!(receiver.try_recv().is_err());
        assert!(old.admit(session_id.as_opaque().as_str()));
        enqueue_ingress_with_audio_reserve(&sender, frame(&old));
        old.retire();
        enqueue_ingress_with_audio_reserve(&sender, frame(&old));
        let retired = receiver.try_recv().unwrap();
        assert!(!retired.transport_is_current());
        assert!(receiver.try_recv().is_err());
        assert!(standby.admit(session_id.as_opaque().as_str()));
        let mut foreign = frame(&standby);
        foreign.session_id = SessionId::from_opaque(id("different-logical-session"));
        assert!(!foreign.transport_is_current());
        enqueue_ingress_with_audio_reserve(&sender, foreign);
        assert!(receiver.try_recv().is_err());
        enqueue_ingress_with_audio_reserve(&sender, frame(&standby));
        let active = receiver.try_recv().unwrap();
        assert_eq!(active.session_id, retired.session_id);
        assert!(active.transport_is_current());
        assert!(!retired.transport_is_current());
        assert!(!old.admit(session_id.as_opaque().as_str()));
    }

    #[tokio::test]
    async fn video_ingress_burst_preserves_audio_queue_slot() {
        let (sender, mut receiver) = mpsc::channel(4);
        let session_id = SessionId::from_opaque(id("test-session"));
        for _ in 0..4 {
            enqueue_ingress_with_audio_reserve(
                &sender,
                WebRtcE2eeIngressFrame {
                    session_id: session_id.clone(),
                    envelope: envelope(),
                    authority: admitted_test_authority(&session_id),
                },
            );
        }
        // The fourth video is shed; a following audio packet still enters.
        assert_eq!(sender.capacity(), 1);
        let mut audio = envelope();
        audio.frame.header.media_kind = MediaKind::Audio;
        enqueue_ingress_with_audio_reserve(
            &sender,
            WebRtcE2eeIngressFrame {
                session_id: session_id.clone(),
                envelope: audio,
                authority: admitted_test_authority(&session_id),
            },
        );
        assert_eq!(sender.capacity(), 0);
        for _ in 0..3 {
            assert_eq!(
                receiver
                    .try_recv()
                    .unwrap()
                    .envelope
                    .frame
                    .header
                    .media_kind,
                MediaKind::Video,
            );
        }
        assert_eq!(
            receiver
                .try_recv()
                .unwrap()
                .envelope
                .frame
                .header
                .media_kind,
            MediaKind::Audio,
        );
    }

    #[tokio::test]
    async fn video_ingress_reserve_scales_at_production_capacity() {
        let (sender, mut receiver) = mpsc::channel(LIVE_WEBRTC_E2EE_INGRESS_CAPACITY);
        let session_id = SessionId::from_opaque(id("test-session"));
        let video_budget = LIVE_WEBRTC_E2EE_INGRESS_CAPACITY - MAX_E2EE_INGRESS_AUDIO_RESERVE;
        for _ in 0..LIVE_WEBRTC_E2EE_INGRESS_CAPACITY {
            enqueue_ingress_with_audio_reserve(
                &sender,
                WebRtcE2eeIngressFrame {
                    session_id: session_id.clone(),
                    envelope: envelope(),
                    authority: admitted_test_authority(&session_id),
                },
            );
        }
        assert_eq!(sender.capacity(), MAX_E2EE_INGRESS_AUDIO_RESERVE);
        for _ in 0..video_budget {
            assert_eq!(
                receiver
                    .try_recv()
                    .unwrap()
                    .envelope
                    .frame
                    .header
                    .media_kind,
                MediaKind::Video,
            );
        }
        assert!(receiver.try_recv().is_err());
        let mut audio = envelope();
        audio.frame.header.media_kind = MediaKind::Audio;
        enqueue_ingress_with_audio_reserve(
            &sender,
            WebRtcE2eeIngressFrame {
                session_id: session_id.clone(),
                envelope: audio,
                authority: admitted_test_authority(&session_id),
            },
        );
        assert_eq!(
            receiver
                .try_recv()
                .unwrap()
                .envelope
                .frame
                .header
                .media_kind,
            MediaKind::Audio,
        );
    }

    #[tokio::test]
    async fn single_slot_ingress_does_not_starve_all_video() {
        let (sender, mut receiver) = mpsc::channel(1);
        let session_id = SessionId::from_opaque(id("test-session"));
        enqueue_ingress_with_audio_reserve(
            &sender,
            WebRtcE2eeIngressFrame {
                session_id: session_id.clone(),
                envelope: envelope(),
                authority: admitted_test_authority(&session_id),
            },
        );
        assert_eq!(
            receiver
                .try_recv()
                .unwrap()
                .envelope
                .frame
                .header
                .media_kind,
            MediaKind::Video,
        );
    }

    pub(crate) fn envelope() -> SfuForwardEnvelope {
        SfuForwardEnvelope {
            frame: EncryptedGroupMediaFrame {
                header: GroupMediaFrameHeader {
                    scope: TenantScope {
                        tenant_id: TenantId::from_opaque(id("tenant")),
                        namespace_id: Some(NamespaceId::from_opaque(id("namespace"))),
                    },
                    call_id: CallId::from_opaque(id("call")),
                    group_id: GroupId::from_opaque(id("group")),
                    stream_id: id("video-main"),
                    source: PrincipalRef {
                        principal_id: PrincipalId::from_opaque(id("alice")),
                        kind: PrincipalKind::Person,
                    },
                    source_device_id: DeviceId::from_opaque(id("alice-device")),
                    negotiation_ref: id("negotiation"),
                    negotiation_generation: 2,
                    crypto_epoch: 9,
                    crypto_state_ref: id("crypto-state"),
                    crypto_suite: CryptoSuite::UcrV1,
                    header_version: GROUP_MEDIA_FRAME_HEADER_VERSION,
                    media_kind: MediaKind::Video,
                    video_source_kind: Some(VideoSourceKind::Camera),
                    sequence: 44,
                    media_timestamp: 90_000,
                    keyframe: true,
                },
                nonce: [3_u8; 24],
                ciphertext: vec![7_u8; 512],
                source_signature: GroupMediaSourceSignature {
                    key_id: KeyId::from_opaque(id("signing-key")),
                    algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
                    algorithm_version: ALGORITHM_VERSION,
                    signature: vec![5_u8; 64],
                },
            },
        }
    }

    #[test]
    fn recovered_receipt_budget_is_bounded_to_current_ingress_after_restart() {
        let mut budget = ReceiptRecoveryBudget::default();
        let context = |now, ice_restart| ReceiptDispatchContext {
            now,
            ice_restart,
            proof_only: false,
        };
        assert!(!budget.observe(context(100, 0), 10, true));
        assert_eq!(
            budget.permit(220, 55, true),
            None,
            "old path budget remains unchanged"
        );
        // Fresh RTP on a recovered route, but old control receipts still
        // occupy more than the ordinary four-report soft budget.
        assert!(!budget.observe(context(1000, 1000), 10, true));
        assert_eq!(
            budget.permit(220, 55, false),
            None,
            "quiet route cannot borrow capacity"
        );
        assert!(budget.observe(context(1250, 1000), 20, true));
        assert_eq!(budget.permit(220, 55, true), Some(true));
        assert_eq!(
            budget.permit(165, 55, false),
            Some(false),
            "ordinary allowance unchanged"
        );
        assert!(!budget.observe(context(1300, 1000), 20, false));
        assert_eq!(
            budget.permit(275, 55, false),
            None,
            "RR-only event has no recovery allowance"
        );
        assert!(budget.observe(context(1500, 1000), 30, true));
        assert_eq!(
            budget.permit(440, 55, true),
            None,
            "absolute bound cannot grow"
        );
        assert_eq!(budget.permit(275, 55, true), Some(true));
        assert!(budget.observe(context(1750, 1000), 40, true));
        assert_eq!(budget.permit(330, 55, true), Some(true));
        assert!(budget.observe(context(2000, 1000), 50, true));
        assert_eq!(
            budget.permit(385, 55, true),
            None,
            "only three extra admissions"
        );
        assert!(budget.observe(context(2250, 2200), 60, true));
        assert_eq!(
            budget.permit(220, 55, true),
            None,
            "rapid restart cannot refill allowance"
        );
        assert!(budget.observe(context(11000, 11000), 70, true));
        assert!(
            !budget.observe(context(11250, 1000), 80, true),
            "old restart cannot authorize probe"
        );
        assert!(budget.observe(context(11500, 11000), 90, true));
        assert_eq!(budget.permit(220, 55, true), Some(true));
        assert!(budget.observe(context(19200, 11000), 100, true));
        assert_eq!(
            budget.permit(275, 55, true),
            None,
            "recovery allowance expires"
        );
    }

    #[test]
    fn native_receipts_prefer_one_explicit_unordered_lane_without_duplicate_fallback() {
        for legacy in 0..=4 {
            assert_eq!(receipt_transport(legacy, false, true), (legacy, false));
            assert_eq!(receipt_transport(legacy, true, false), (legacy, false));
            assert_eq!(receipt_transport(legacy, true, true), (4, true));
        }
        assert_eq!(audio_receipt_hint(AUDIO_RECEIPT_LANE_HINT), None);
        assert_ne!(AUDIO_RECEIPT_LANE_HINT, AUDIO_CHANNEL_HELLO);
        // Same opt-in owner accepts a binary capability on legacy control;
        // the audio lane itself requires its media HELLO before accepting it.
        let opted_in = AtomicBool::new(false);
        let mode = AtomicU8::new(0);
        assert!(accept_receipt_lane_hint(
            AUDIO_RECEIPT_LANE_HINT,
            false,
            false,
            &opted_in,
            &mode
        ));
        assert!(!opted_in.load(Ordering::Acquire));
        assert!(!accept_receipt_lane_hint(
            AUDIO_RECEIPT_LANE_HINT,
            true,
            true,
            &opted_in,
            &mode
        ));
        assert!(!accept_receipt_lane_hint(
            b"UCRMAU04x",
            false,
            true,
            &opted_in,
            &mode
        ));
        assert!(!opted_in.load(Ordering::Acquire));
        assert!(accept_receipt_lane_hint(
            AUDIO_RECEIPT_LANE_HINT,
            false,
            true,
            &opted_in,
            &mode
        ));
        assert!(opted_in.load(Ordering::Acquire));
        assert_eq!(
            receipt_transport(4, opted_in.load(Ordering::Acquire), false),
            (4, false)
        );
        assert_eq!(
            receipt_transport(4, opted_in.load(Ordering::Acquire), true),
            (4, true)
        );
    }

    #[test]
    fn retired_audio_lane_keeps_its_negotiated_standby_requirement() {
        let old = AudioReceipts {
            channel: Weak::new(),
            mode: Arc::new(AtomicU8::new(9)),
            audio_channel: Weak::new(),
            audio_lane: Arc::new(AtomicBool::new(true)),
            recovery: ReceiptRecoveryBudget::default(),
        };
        assert_eq!(old.selection(), (9, false), "no active audio dispatch");
        assert_eq!(
            old.required_selection(),
            (9, true),
            "no capability downgrade at swap"
        );
        old.audio_lane.store(false, Ordering::Release);
        assert_eq!(
            old.required_selection(),
            (9, false),
            "ordinary legacy selection unchanged"
        );
    }

    #[test]
    fn modern_receipt_lane_negotiates_schema_before_first_sample() {
        let opted_in = AtomicBool::new(false);
        let mode = AtomicU8::new(0);
        let select = |open| {
            let opted = opted_in.load(Ordering::Acquire);
            receipt_transport(mode.load(Ordering::Acquire), opted, open)
        };
        assert!(accept_receipt_lane_hint(
            AUDIO_RECEIPT_LANE_HINT_V6,
            false,
            false,
            &opted_in,
            &mode
        ));
        assert!(!accept_receipt_lane_hint(
            AUDIO_RECEIPT_LANE_HINT_V6,
            true,
            true,
            &opted_in,
            &mode
        ));
        assert!(!accept_receipt_lane_hint(
            b"UCRMAU06x",
            false,
            true,
            &opted_in,
            &mode
        ));
        assert_eq!(select(true), (0, false));
        assert!(accept_receipt_lane_hint(
            AUDIO_RECEIPT_LANE_HINT_V6,
            false,
            true,
            &opted_in,
            &mode
        ));
        assert_eq!(select(true), (6, true));
        assert_eq!(select(false), (6, false));
        assert!(accept_receipt_lane_hint(
            AUDIO_RECEIPT_LANE_HINT,
            false,
            true,
            &opted_in,
            &mode
        ));
        assert_eq!(select(true), (6, true));
    }

    #[test]
    fn source_free_feedback_retains_both_recent_publishers_and_expires_old_sources() {
        let mut sources = RecentVideoSources::default();
        sources.observe("publisher-b".to_owned(), 100);
        sources.observe("publisher-a".to_owned(), 200);
        let mut eligible: Vec<_> = sources.eligible(200).map(String::as_str).collect();
        eligible.sort_unstable();
        assert_eq!(eligible, ["publisher-a", "publisher-b"]);
        assert_eq!(sources.eligible(2_101).count(), 1);
        for n in 0..100 {
            sources.observe(format!("source-{n}"), 3_000);
        }
        assert_eq!(sources.eligible(3_000).count(), MAX_RECENT_VIDEO_SOURCES);
    }

    #[test]
    fn publisher_keyframe_feedback_is_throttled_per_publisher() {
        let slot = AtomicU64::new(0);
        assert!(claim_feedback_slot(&slot, 1_000));
        assert!(!claim_feedback_slot(&slot, 1_100));
        assert!(!claim_feedback_slot(&slot, 1_249));
        assert!(claim_feedback_slot(&slot, 1_250));
        // A clock at 0 still records a non-zero claim.
        let zero = AtomicU64::new(0);
        assert!(claim_feedback_slot(&zero, 0));
        assert!(!claim_feedback_slot(&zero, 100));
        assert_eq!(WEBRTC_E2EE_KEYFRAME_REQUEST.len(), 8);
        assert!(WEBRTC_E2EE_KEYFRAME_REQUEST.len() < WEBRTC_E2EE_CHUNK_HEADER_BYTES_V2);
    }

    #[test]
    fn media_deadline_is_default_on_bounded_and_explicitly_opt_out() {
        // Default ON: unset, empty, typos and out-of-range keep 1600 ms.
        for value in [
            None,
            Some(""),
            Some("49"),
            Some("2001"),
            Some("x"),
            Some("yes"),
        ] {
            assert_eq!(
                media_retransmit_deadline(value),
                Some(DEFAULT_MEDIA_RETRANSMIT_DEADLINE_MS),
                "{value:?}"
            );
        }
        assert_eq!(DEFAULT_MEDIA_RETRANSMIT_DEADLINE_MS, 1600);
        // Only an explicit opt-out restores the legacy no-retransmit channel.
        for value in ["0", "false", "OFF", " no "] {
            assert_eq!(media_retransmit_deadline(Some(value)), None, "{value:?}");
        }
        assert_eq!(media_retransmit_deadline(Some(" 250 ")), Some(250));
        assert_eq!(media_retransmit_deadline(Some("50")), Some(50));
        assert_eq!(media_retransmit_deadline(Some("1000")), Some(1000));
        assert_eq!(media_retransmit_deadline(Some("1600")), Some(1600));
        assert_eq!(media_retransmit_deadline(Some("2000")), Some(2000));
        let default = v2_channel_init(None);
        assert_eq!(default.ordered, Some(false));
        assert_eq!(default.max_retransmits, Some(0));
        assert_eq!(default.max_packet_life_time, None);
        for value in [None, Some("50"), Some("250"), Some("1600"), Some("2000")] {
            let deadline = media_retransmit_deadline(value);
            let timed = v2_channel_init(deadline);
            assert_eq!(timed.ordered, Some(true));
            assert_eq!(timed.max_packet_life_time, deadline);
            assert_eq!(timed.max_retransmits, None);
            let audio = audio_channel_init(deadline);
            assert_eq!(audio.ordered, Some(false));
            assert_eq!(audio.max_packet_life_time, deadline);
            if deadline.is_some() {
                assert_eq!(audio.max_retransmits, None);
            } else {
                assert_eq!(audio.max_retransmits, Some(0));
            }
        }
    }

    #[test]
    fn v2_unordered_reassembly_tolerates_reorder_and_requests_keyframe_on_loss() {
        let mut big = envelope();
        big.frame.ciphertext = vec![9_u8; 40 * 1024];
        big.frame.header.keyframe = false;
        let mut key = envelope();
        key.frame.header.keyframe = true;
        let mut r = WebRtcE2eeLossyReassembler::new();

        // Out-of-order chunks of one message still reassemble.
        let mut chunks = encode_webrtc_e2ee_chunks_v2(&big, 1).unwrap();
        assert!(chunks.len() > 2);
        chunks.reverse();
        let last = chunks.pop().unwrap();
        for c in &chunks {
            assert_eq!(r.push_chunk(c).unwrap(), None);
        }
        assert_eq!(r.push_chunk(&last).unwrap(), Some(big.clone()));
        assert!(!r.take_keyframe_request());

        // A finished later message must not abandon an earlier multi-chunk frame.
        // That watermark made every keyframe lose to the next Opus packet.
        let mut video = encode_webrtc_e2ee_chunks_v2(&big, 2).unwrap();
        let video_tail = video.pop().unwrap();
        for chunk in &video {
            assert_eq!(r.push_chunk(chunk).unwrap(), None);
        }
        for sequence in 3..13 {
            let audio = encode_webrtc_e2ee_chunks_v2(&envelope(), sequence).unwrap();
            assert_eq!(audio.len(), 1);
            assert!(r.push_chunk(&audio[0]).unwrap().is_some());
        }
        assert_eq!(r.lost(), 0);
        assert!(!r.take_keyframe_request());
        assert_eq!(r.push_chunk(&video_tail).unwrap(), Some(big.clone()));

        // Only the bounded window abandons a message. Its straggler stays dead,
        // and a second eviction does not raise another keyframe request.
        let mut crowded = WebRtcE2eeLossyReassembler::new();
        for sequence in 1..=WEBRTC_E2EE_LOSSY_WINDOW as u64 {
            let chunks = encode_webrtc_e2ee_chunks_v2(&big, sequence).unwrap();
            assert_eq!(crowded.push_chunk(&chunks[0]).unwrap(), None);
        }
        let overflow =
            encode_webrtc_e2ee_chunks_v2(&big, WEBRTC_E2EE_LOSSY_WINDOW as u64 + 1).unwrap();
        assert_eq!(crowded.push_chunk(&overflow[0]).unwrap(), None);
        assert_eq!(crowded.lost(), 1);
        assert!(crowded.take_keyframe_request());
        assert!(
            !crowded.take_keyframe_request(),
            "request is edge-triggered"
        );
        let abandoned = encode_webrtc_e2ee_chunks_v2(&big, 1).unwrap();
        assert_eq!(crowded.push_chunk(&abandoned[1]).unwrap(), None);
        let second =
            encode_webrtc_e2ee_chunks_v2(&big, WEBRTC_E2EE_LOSSY_WINDOW as u64 + 2).unwrap();
        assert_eq!(crowded.push_chunk(&second[0]).unwrap(), None);
        assert_eq!(crowded.lost(), 2);
        assert!(!crowded.take_keyframe_request());
        for chunk in
            encode_webrtc_e2ee_chunks_v2(&key, WEBRTC_E2EE_LOSSY_WINDOW as u64 + 3).unwrap()
        {
            assert!(crowded.push_chunk(&chunk).is_ok());
        }
        assert!(
            !crowded.take_keyframe_request(),
            "delivered keyframe clears the pending request"
        );
        // Completing the keyframe frees its slot, so the window fills again
        // before the next eviction can request another keyframe.
        let filler =
            encode_webrtc_e2ee_chunks_v2(&big, WEBRTC_E2EE_LOSSY_WINDOW as u64 + 4).unwrap();
        assert_eq!(crowded.push_chunk(&filler[0]).unwrap(), None);
        assert!(!crowded.take_keyframe_request());
        let again =
            encode_webrtc_e2ee_chunks_v2(&big, WEBRTC_E2EE_LOSSY_WINDOW as u64 + 5).unwrap();
        assert_eq!(crowded.push_chunk(&again[0]).unwrap(), None);
        assert!(crowded.take_keyframe_request());
    }

    #[test]
    fn v2_rejects_v1_chunks_and_malformed_headers_without_dropping_state() {
        let mut r = WebRtcE2eeLossyReassembler::new();
        let v1 = encode_webrtc_e2ee_chunks(&envelope(), 1).unwrap();
        assert_eq!(
            r.push_chunk(&v1[0]),
            Err(WebRtcE2eeWireError::UnsupportedVersion)
        );
        let mut bad = encode_webrtc_e2ee_chunks_v2(&envelope(), 1)
            .unwrap()
            .remove(0);
        bad[24] = 0x80; // unknown flag bit
        assert_eq!(r.push_chunk(&bad), Err(WebRtcE2eeWireError::Malformed));
        let good = encode_webrtc_e2ee_chunks_v2(&envelope(), 1).unwrap();
        assert_eq!(r.push_chunk(&good[0]).unwrap(), Some(envelope()));
        assert_eq!(
            r.push_chunk(WEBRTC_E2EE_KEYFRAME_REQUEST),
            Err(WebRtcE2eeWireError::Malformed),
            "keyframe feedback must not reassemble as ciphertext or count as loss"
        );
        assert_eq!(r.lost(), 0);
        // v1 reassembler likewise ignores v2 chunks (fallback stays isolated).
        assert!(WebRtcE2eeReassembler::new().push_chunk(&good[0]).is_err());
    }

    #[test]
    fn unordered_v2_offer_default_and_operator_opt_out() {
        assert!(unordered_e2ee_enabled(None));
        for value in ["1", "true", "ON", " true "] {
            assert!(unordered_e2ee_enabled(Some(value)));
        }
        for value in ["0", "false", "OFF", "", "garbage"] {
            assert!(!unordered_e2ee_enabled(Some(value)));
        }
    }

    #[test]
    fn media_buffer_budget_rejects_whole_video_frame_before_sctp_send() {
        assert!(outbound_buffer_budget(MediaKind::Video, 0, 16_000));
        assert!(outbound_buffer_budget(
            MediaKind::Video,
            128 * 1024,
            128 * 1024
        ));
        assert!(!outbound_buffer_budget(
            MediaKind::Video,
            128 * 1024,
            128 * 1024 + 1
        ));
        assert!(!outbound_buffer_budget(MediaKind::Video, 0, 256 * 1024 + 1));
        assert!(outbound_buffer_budget(
            MediaKind::Audio,
            256 * 1024,
            128 * 1024
        ));
        assert!(!outbound_buffer_budget(MediaKind::Audio, 384 * 1024, 1));
        assert!(!outbound_buffer_budget(MediaKind::Video, usize::MAX, 1));
    }

    #[test]
    fn canonical_envelope_round_trips_without_key_material() {
        let expected = envelope();
        let wire = encode_webrtc_e2ee_envelope(&expected).expect("encode");
        assert!(wire.len() < MAX_WEBRTC_E2EE_WIRE_BYTES);
        assert_eq!(
            decode_webrtc_e2ee_envelope(&wire).expect("decode"),
            expected
        );
    }

    #[test]
    fn decoder_rejects_trailing_and_unknown_version_data() {
        let mut wire = encode_webrtc_e2ee_envelope(&envelope()).expect("encode");
        wire.push(0);
        assert_eq!(
            decode_webrtc_e2ee_envelope(&wire),
            Err(WebRtcE2eeWireError::Malformed)
        );

        let mut version = encode_webrtc_e2ee_envelope(&envelope()).expect("encode");
        version[SFU_FORWARD_WIRE_MAGIC.len()] = 99;
        assert_eq!(
            decode_webrtc_e2ee_envelope(&version),
            Err(WebRtcE2eeWireError::UnsupportedVersion)
        );
    }

    #[test]
    fn chunking_round_trips_large_video_envelope_below_datachannel_ceiling() {
        let mut expected = envelope();
        expected.frame.ciphertext = vec![9_u8; 128 * 1024];
        let chunks = encode_webrtc_e2ee_chunks(&expected, 77).expect("chunks");
        assert!(chunks.len() > 1);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.len() <= MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES)
        );
        let mut reassembler = WebRtcE2eeReassembler::new();
        let mut completed = None;
        for chunk in chunks {
            let next = reassembler.push_chunk(&chunk).expect("chunk");
            if next.is_some() {
                completed = next;
            }
        }
        assert_eq!(completed, Some(expected));
    }

    #[test]
    fn reassembler_fails_closed_on_out_of_order_chunks() {
        let mut expected = envelope();
        expected.frame.ciphertext = vec![8_u8; 64 * 1024];
        let mut chunks = encode_webrtc_e2ee_chunks(&expected, 88).expect("chunks");
        chunks.swap(0, 1);
        let mut reassembler = WebRtcE2eeReassembler::new();
        assert_eq!(
            reassembler.push_chunk(&chunks[0]),
            Err(WebRtcE2eeWireError::Malformed)
        );
    }

    async fn independent_e2ee_peer() -> (
        std::sync::Arc<webrtc::peer_connection::RTCPeerConnection>,
        tokio::sync::mpsc::Receiver<std::sync::Arc<webrtc::data_channel::RTCDataChannel>>,
    ) {
        use webrtc::{
            api::{
                APIBuilder, interceptor_registry::register_default_interceptors,
                media_engine::MediaEngine,
            },
            interceptor::registry::Registry,
            peer_connection::configuration::RTCConfiguration,
        };
        let mut engine = MediaEngine::default();
        engine.register_default_codecs().expect("codecs");
        let interceptors =
            register_default_interceptors(Registry::new(), &mut engine).expect("interceptors");
        let api = APIBuilder::new()
            .with_media_engine(engine)
            .with_interceptor_registry(interceptors)
            .build();
        let remote = std::sync::Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .expect("independent peer"),
        );
        let (channel_tx, channel_rx) = tokio::sync::mpsc::channel(1);
        remote.on_data_channel(Box::new(move |channel| {
            let channel_tx = channel_tx.clone();
            Box::pin(async move {
                let _ = channel_tx.try_send(channel);
            })
        }));
        (remote, channel_rx)
    }

    #[test]
    fn live_datachannel_ingress_preserves_ciphertext_and_session_binding() {
        use crate::{LiveWebRtcProvider, WebRtcProvider, WebRtcSessionConfig};
        use std::time::Duration;
        use ucr_model::{IceTransportPolicy, SessionId, WebRtcSdpType, WebRtcSessionDescription};
        use webrtc::peer_connection::{
            peer_connection_state::RTCPeerConnectionState,
            sdp::session_description::RTCSessionDescription,
        };

        // Another concurrent WebRTC test may have installed the same provider.
        // rustls installation is process-global and intentionally single-shot.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("test runtime");
        runtime.block_on(async {
            let (ingress_tx, mut ingress_rx) = tokio::sync::mpsc::channel(4);
            let provider =
                LiveWebRtcProvider::with_e2ee_ingress(ingress_tx).expect("live ingress provider");
            let session_id = SessionId::from_opaque(id("e2ee-live-ingress-session"));
            let config = WebRtcSessionConfig {
                session_id: session_id.clone(),
                ice_servers: Vec::new(),
                ice_transport_policy: IceTransportPolicy::All,
                media_transport: crate::WebRtcMediaTransport::DataChannel,
            };
            let (remote, mut channel_rx) = independent_e2ee_peer().await;
            let offer = provider.create_session(&config).expect("server offer");
            remote
                .set_remote_description(
                    RTCSessionDescription::offer(offer.sdp).expect("valid offer"),
                )
                .await
                .expect("apply offer");
            let answer = remote.create_answer(None).await.expect("create answer");
            let mut gathered = remote.gathering_complete_promise().await;
            remote
                .set_local_description(answer)
                .await
                .expect("set answer");
            tokio::time::timeout(Duration::from_secs(12), gathered.recv())
                .await
                .expect("gather ICE");
            let answer_sdp = remote
                .local_description()
                .await
                .expect("gathered answer")
                .sdp;
            provider
                .set_remote_description(&WebRtcSessionDescription {
                    session_id: session_id.clone(),
                    sdp_type: WebRtcSdpType::Answer,
                    sdp: answer_sdp,
                })
                .expect("apply answer");

            let channel = tokio::time::timeout(Duration::from_secs(15), channel_rx.recv())
                .await
                .expect("server DataChannel arrives")
                .expect("channel");
            assert_eq!(channel.label(), WEBRTC_E2EE_DATA_CHANNEL_LABEL);
            tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    if channel.ready_state()
                        == webrtc::data_channel::data_channel_state::RTCDataChannelState::Open
                        && remote.connection_state() == RTCPeerConnectionState::Connected
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("DataChannel established");

            let expected = envelope();
            for chunk in encode_webrtc_e2ee_chunks(&expected, 42).expect("canonical chunks") {
                channel
                    .send(&bytes::Bytes::from(chunk))
                    .await
                    .expect("send ciphertext");
            }
            let frame = tokio::time::timeout(Duration::from_secs(5), ingress_rx.recv())
                .await
                .expect("bounded live ingress")
                .expect("ingress frame");
            assert_eq!(frame.session_id, session_id);
            assert_eq!(
                frame.envelope, expected,
                "SFU ingress must receive unchanged ciphertext"
            );
            assert!(
                ingress_rx.try_recv().is_err(),
                "one envelope produces one ingress"
            );
            assert_live_ciphertext_egress(&provider, &session_id, &channel, &expected).await;
            remote.close().await.expect("close peer");
            assert_eq!(provider.close_session(&session_id), Ok(()));
        });
    }

    async fn assert_live_ciphertext_egress(
        provider: &crate::LiveWebRtcProvider,
        session_id: &ucr_model::SessionId,
        channel: &std::sync::Arc<webrtc::data_channel::RTCDataChannel>,
        expected: &SfuForwardEnvelope,
    ) {
        use std::time::Duration;
        let (message_tx, mut message_rx) = tokio::sync::mpsc::channel(1);
        let reassembler =
            std::sync::Arc::new(tokio::sync::Mutex::new(WebRtcE2eeReassembler::new()));
        channel.on_message(Box::new(move |message| {
            let reassembler = std::sync::Arc::clone(&reassembler);
            let message_tx = message_tx.clone();
            Box::pin(async move {
                if message.is_string {
                    return;
                }
                let complete = reassembler
                    .lock()
                    .await
                    .push_chunk(&message.data)
                    .expect("valid outbound canonical ciphertext chunks");
                if let Some(envelope) = complete {
                    message_tx
                        .send(envelope)
                        .await
                        .expect("capture live ciphertext");
                }
            })
        }));
        provider
            .send_e2ee_envelope(session_id, expected)
            .expect("send SFU ciphertext over real DataChannel");
        let delivered = tokio::time::timeout(Duration::from_secs(5), message_rx.recv())
            .await
            .expect("outbound E2EE must reach independent WebRTC peer")
            .expect("captured ciphertext envelope");
        assert_eq!(
            delivered, *expected,
            "outbound WebRTC must preserve the encrypted envelope verbatim"
        );
        assert!(
            message_rx.try_recv().is_err(),
            "one outbound envelope must not be delivered twice"
        );
    }

    #[test]
    fn closed_session_rejects_e2ee_egress() {
        use crate::{LiveWebRtcProvider, WebRtcProvider, WebRtcSessionConfig};
        use ucr_model::{IceTransportPolicy, SessionId};

        let provider = LiveWebRtcProvider::new().expect("live peer provider");
        let session_id = SessionId::from_opaque(id("closed-e2ee-peer"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: crate::WebRtcMediaTransport::DataChannel,
        };
        provider.create_session(&config).expect("create live peer");
        assert_eq!(provider.close_session(&session_id), Ok(()));
        assert_eq!(
            provider.send_e2ee_envelope(&session_id, &envelope()),
            Err(crate::WebRtcProviderError::SessionUnavailable),
            "closed peer must never accept encrypted egress"
        );
    }

    async fn attach_independent_e2ee_peer(
        provider: &crate::LiveWebRtcProvider,
        session_id: &ucr_model::SessionId,
    ) -> (
        std::sync::Arc<webrtc::peer_connection::RTCPeerConnection>,
        std::sync::Arc<webrtc::data_channel::RTCDataChannel>,
    ) {
        use crate::{WebRtcProvider, WebRtcSessionConfig};
        use ucr_model::{IceTransportPolicy, WebRtcSdpType, WebRtcSessionDescription};
        use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;

        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: crate::WebRtcMediaTransport::DataChannel,
        };
        let (remote, mut channel_rx) = independent_e2ee_peer().await;
        let offer = provider.create_session(&config).expect("server offer");
        remote
            .set_remote_description(
                RTCSessionDescription::offer(offer.sdp).expect("valid server offer"),
            )
            .await
            .expect("apply offer");
        let answer = remote.create_answer(None).await.expect("peer answer");
        let mut gathered = remote.gathering_complete_promise().await;
        remote
            .set_local_description(answer)
            .await
            .expect("set peer answer");
        tokio::time::timeout(std::time::Duration::from_secs(12), gathered.recv())
            .await
            .expect("ICE gathering");
        provider
            .set_remote_description(&WebRtcSessionDescription {
                session_id: session_id.clone(),
                sdp_type: WebRtcSdpType::Answer,
                sdp: remote.local_description().await.expect("peer SDP").sdp,
            })
            .expect("apply remote answer");
        let channel = tokio::time::timeout(std::time::Duration::from_secs(15), channel_rx.recv())
            .await
            .expect("remote channel establishment")
            .expect("E2EE channel");
        assert_eq!(channel.label(), WEBRTC_E2EE_DATA_CHANNEL_LABEL);
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            loop {
                if channel.ready_state()
                    == webrtc::data_channel::data_channel_state::RTCDataChannelState::Open
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("open live E2EE channel");
        (remote, channel)
    }

    #[test]
    fn two_independent_peers_transfer_canonical_ciphertext_without_server_decryption() {
        use crate::{LiveWebRtcProvider, WebRtcProvider};
        use ucr_model::SessionId;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("test runtime");
        runtime.block_on(async {
            let (ingress_tx, mut ingress_rx) = tokio::sync::mpsc::channel(4);
            let provider =
                LiveWebRtcProvider::with_e2ee_ingress(ingress_tx).expect("live provider");
            let alice_id = SessionId::from_opaque(id("rt0-alice-peer"));
            let bob_id = SessionId::from_opaque(id("rt0-bob-peer"));
            let (alice, alice_channel) = attach_independent_e2ee_peer(&provider, &alice_id).await;
            let (bob, bob_channel) = attach_independent_e2ee_peer(&provider, &bob_id).await;
            let expected = envelope();
            for chunk in encode_webrtc_e2ee_chunks(&expected, 63).expect("wire chunks") {
                alice_channel
                    .send(&bytes::Bytes::from(chunk))
                    .await
                    .expect("Alice sends E2EE ciphertext");
            }
            let frame = tokio::time::timeout(std::time::Duration::from_secs(5), ingress_rx.recv())
                .await
                .expect("live ingress")
                .expect("Alice ingress");
            assert_eq!(frame.session_id, alice_id, "bind ciphertext to Alice");
            assert_eq!(frame.envelope, expected, "ingress preserves ciphertext");
            assert_live_ciphertext_egress(&provider, &bob_id, &bob_channel, &frame.envelope).await;
            assert!(ingress_rx.try_recv().is_err(), "no duplicate ingress");
            alice.close().await.expect("close Alice");
            bob.close().await.expect("close Bob");
            assert_eq!(provider.close_session(&alice_id), Ok(()));
            assert_eq!(provider.close_session(&bob_id), Ok(()));
        });
    }

    #[test]
    fn decoder_rejects_unbounded_messages_before_parsing() {
        let wire = vec![0_u8; MAX_WEBRTC_E2EE_WIRE_BYTES + 1];
        assert_eq!(
            decode_webrtc_e2ee_envelope(&wire),
            Err(WebRtcE2eeWireError::TooLarge)
        );
    }
}

#[cfg(test)]
mod audio_receipt_version_tests {
    use super::*;

    #[test]
    fn fast_receipt_requires_exact_opt_in_and_preserves_legacy_wire() {
        assert_eq!(audio_receipt_hint(b"UCRMON01"), Some(1));
        assert_eq!(audio_receipt_hint(b"UCRMON02"), Some(2));
        assert_eq!(audio_receipt_hint(b"UCRMON02extra"), None);
        let mode = AtomicU8::new(0);
        mode.fetch_max(2, Ordering::Relaxed);
        mode.fetch_max(1, Ordering::Relaxed);
        assert_eq!(mode.load(Ordering::Relaxed), 2);
        let legacy = audio_receipt_wire(1, u32::MAX, 127, 42).unwrap();
        let fast = audio_receipt_wire(2, u32::MAX, 127, 42).unwrap();
        assert_eq!(&legacy[..8], b"UCRRTP01");
        assert_eq!(&fast[..8], b"UCRRTP02");
        assert_eq!(&legacy[8..], &fast[8..]);
        assert_eq!(&fast[8..12], &u32::MAX.to_be_bytes());
        assert_eq!(&fast[12..16], &127u32.to_be_bytes());
        assert_eq!(&fast[16..], &42u16.to_be_bytes());
        assert!(audio_receipt_wire(0, 0, 0, 0).is_none());
    }

    #[test]
    fn directional_receipt_distinguishes_unknown_from_measured_zero_without_downgrade() {
        assert_eq!(audio_receipt_hint(b"UCRMON03"), Some(3));
        assert_eq!(audio_receipt_hint(b"UCRMON03extra"), None);
        let mode = AtomicU8::new(0);
        mode.fetch_max(3, Ordering::Relaxed);
        mode.fetch_max(2, Ordering::Relaxed);
        mode.fetch_max(1, Ordering::Relaxed);
        assert_eq!(mode.load(Ordering::Relaxed), 3);
        let proof = AudioReceiptProvenance {
            generation: 7,
            epoch: 11,
            downlink: None,
            downlink_serial: 0,
            merge: None,
            video: None,
            mixed: None,
            audio_interval: None,
            publisher_motion: None,
            downlink_recovery: None,
            downlink_congestion: None,
        };
        let absent = audio_receipt_wire_v3(5, 80, 31, proof);
        let clean = audio_receipt_wire_v3(
            5,
            80,
            31,
            AudioReceiptProvenance {
                downlink: Some((0, 88)),
                ..proof
            },
        );
        let lossy = audio_receipt_wire_v3(
            5,
            80,
            31,
            AudioReceiptProvenance {
                downlink: Some((37, 900)),
                ..proof
            },
        );
        assert_eq!(&absent[..8], b"UCRRTP03");
        assert_eq!(
            &absent[8..18],
            &audio_receipt_wire(2, 5, 80, 31).unwrap()[8..]
        );
        assert_eq!(&absent[18..26], &7u64.to_be_bytes());
        assert_eq!(&absent[26..34], &11u64.to_be_bytes());
        assert_eq!(&absent[34..], &[0, 0, 0, 0]);
        assert_eq!(&clean[34..], &[1, 0, 0, 88]);
        assert_eq!(&lossy[34..], &[1, 37, 3, 132]);
    }

    #[test]
    fn v7_publisher_motion_preserves_v6_bytes_and_is_never_an_event() {
        assert_eq!(audio_receipt_hint(b"UCRMON07"), Some(7));
        assert_eq!(audio_receipt_hint(b"UCRMON07extra"), None);
        assert_eq!(receipt_transport(7, true, true), (7, true));
        let mut base = [0; 89];
        base[..8].copy_from_slice(b"UCRRTP06");
        base[8..].copy_from_slice(&[42; 81]);
        let interval = PublisherMotionInterval {
            expected: 38,
            received: 37,
            duration_ms: 700,
            age_ms: 20,
        };
        let wire = audio_receipt_wire_v7(base, Some(interval), false);
        assert_eq!(&wire[..8], b"UCRRTP07");
        assert_eq!(&wire[8..89], &base[8..]);
        assert_eq!(&wire[89..], &[1, 0, 38, 0, 37, 2, 188, 0, 20]);
        assert_eq!(
            &audio_receipt_wire_v7(base, Some(interval), true)[89..],
            &[0; 9]
        );
        assert_eq!(&audio_receipt_wire_v7(base, None, false)[89..], &[0; 9]);
    }

    #[test]
    fn v8_recovery_keeps_original_rr_bytes_and_never_appears_in_events() {
        assert_eq!(audio_receipt_hint(b"UCRMON08"), Some(8));
        assert_eq!(audio_receipt_hint(b"UCRMON08extra"), None);
        let mut base = [0; 98];
        base[..8].copy_from_slice(b"UCRRTP07");
        base[8..].copy_from_slice(&[35; 90]);
        let proof = DownlinkRecoveryInterval {
            held_serial: 17,
            expected: 30,
            duration_ms: 580,
            age_ms: 50,
        };
        let wire = audio_receipt_wire_v8(base, Some(proof), false);
        assert_eq!(&wire[..8], b"UCRRTP08");
        assert_eq!(&wire[8..98], &base[8..]);
        assert_eq!(&wire[98..], &[1, 0, 0, 0, 17, 0, 30, 2, 68, 0, 50]);
        assert_eq!(
            &audio_receipt_wire_v8(base, Some(proof), true)[98..],
            &[0; 11]
        );
        assert_eq!(&audio_receipt_wire_v8(base, None, false)[98..], &[0; 11]);
    }

    #[test]
    fn v9_downlink_congestion_preserves_v8_bytes_and_encodes_cap() {
        assert_eq!(audio_receipt_hint(b"UCRMON09"), Some(9));
        let mut base = [0; 109];
        base[..8].copy_from_slice(b"UCRRTP08");
        base[100] = 42;
        let est = DownlinkCongestionEstimate {
            cap_bps: 54_000,
            queue_delay_ms: 140,
            loss_fraction: 13,
        };
        let wire = audio_receipt_wire_v9(base, Some(est), false);
        assert_eq!(&wire[..8], b"UCRRTP09");
        assert_eq!(&wire[8..109], &base[8..]);
        assert_eq!(wire[109], 1);
        assert_eq!(
            u32::from_be_bytes(wire[110..114].try_into().unwrap()),
            54_000
        );
        assert_eq!(u16::from_be_bytes(wire[114..116].try_into().unwrap()), 140);
        assert_eq!(wire[116], 13);
        let proof = audio_receipt_wire_v9(base, Some(est), true);
        assert_eq!(proof[109], 2);
        assert_eq!(&proof[110..], &wire[110..]);
        assert_eq!(&audio_receipt_wire_v9(base, None, false)[109..], &[0; 8]);
    }

    #[test]
    fn v5_video_interval_uses_opaque_counts_and_preserves_every_v4_field() {
        assert_eq!(audio_receipt_hint(b"UCRMON05"), Some(5));
        assert_eq!(audio_receipt_hint(b"UCRMON05extra"), None);
        assert_eq!(receipt_transport(5, true, true), (5, true));
        let provenance = AudioReceiptProvenance {
            generation: 7,
            epoch: 11,
            downlink: None,
            downlink_serial: 0,
            merge: None,
            video: Some(VideoLossInterval {
                serial: 9,
                fraction: 51,
                expected: 5,
                lost: 1,
                age_ms: 100,
            }),
            mixed: None,
            audio_interval: None,
            publisher_motion: None,
            downlink_recovery: None,
            downlink_congestion: None,
        };
        let base = audio_receipt_wire_v4(5, 80, 31, provenance);
        let modern = audio_receipt_wire_v5(base, provenance.video);
        assert_eq!(&modern[..8], b"UCRRTP05");
        assert_eq!(&modern[8..55], &base[8..]);
        assert_eq!(&modern[55..], &[1, 51, 0, 5, 0, 1, 0, 100, 0, 0, 0, 9]);
        assert_eq!(&audio_receipt_wire_v5(base, None)[55..], &[0; 12]);
    }

    #[test]
    fn v6_mixed_report_is_separate_from_independent_v5_merge() {
        assert_eq!(audio_receipt_hint(b"UCRMON06"), Some(6));
        assert_eq!(audio_receipt_hint(b"UCRMON06extra"), None);
        assert_eq!(receipt_transport(6, true, true), (6, true));
        let provenance = AudioReceiptProvenance {
            generation: 7,
            epoch: 11,
            downlink: Some((0, 25)),
            downlink_serial: 9,
            merge: None,
            video: None,
            mixed: Some(MixedAudioReport {
                report: AudioMergeProvenance {
                    raw: 128,
                    merged: 128,
                    age_ms: 60,
                    report_serial: 12,
                    held_serial: 0,
                },
                expected_current: 25,
                received_current: 24,
            }),
            audio_interval: Some((20, 0)),
            publisher_motion: None,
            downlink_recovery: None,
            downlink_congestion: None,
        };
        let base = audio_receipt_wire_v5(audio_receipt_wire_v4(5, 80, 31, provenance), None);
        assert_eq!(
            base[38], 0,
            "mixed report never masquerades as independent merge"
        );
        let modern = audio_receipt_wire_v6(base, provenance, false);
        assert_eq!(&modern[..8], b"UCRRTP06");
        assert_eq!(&modern[8..67], &base[8..]);
        assert_eq!(
            &modern[67..],
            &[
                1, 128, 128, 0, 60, 0, 0, 0, 12, 0, 0, 0, 0, 0, 25, 0, 24, 1, 0, 20, 0, 0
            ]
        );
        let event = audio_receipt_wire_v6(
            audio_receipt_wire_v5(audio_receipt_wire_v4(0, 0, 0, provenance), None),
            provenance,
            true,
        );
        assert_eq!(event[67], 2);
        assert_eq!(&event[8..18], &[0; 10]);
        assert_eq!(&event[68..], &modern[68..]);
    }

    #[test]
    fn merged_receipt_v4_preserves_legacy_wire_and_distinguishes_held_report_identity() {
        assert_eq!(audio_receipt_hint(b"UCRMON04"), Some(4));
        assert_eq!(audio_receipt_hint(b"UCRMON04extra"), None);
        let proof = AudioReceiptProvenance {
            generation: 7,
            epoch: 11,
            downlink: Some((14, 88)),
            downlink_serial: 9,
            merge: Some(AudioMergeProvenance {
                raw: 0,
                merged: 14,
                age_ms: 91,
                report_serial: 17,
                held_serial: 9,
            }),
            video: None,
            mixed: None,
            audio_interval: None,
            publisher_motion: None,
            downlink_recovery: None,
            downlink_congestion: None,
        };
        let modern = audio_receipt_wire_v4(5, 80, 31, proof);
        let legacy = audio_receipt_wire_v3(5, 80, 31, proof);
        assert_eq!(&modern[..8], b"UCRRTP04");
        assert_eq!(&modern[8..38], &legacy[8..]);
        assert_eq!(&modern[38..43], &[1, 0, 14, 0, 91]);
        assert_eq!(&modern[43..47], &17u32.to_be_bytes());
        assert_eq!(&modern[47..51], &9u32.to_be_bytes());
        assert_eq!(&modern[51..55], &9u32.to_be_bytes());
        let event = audio_receipt_proof_wire_v4(proof).unwrap();
        assert_eq!(&event[..8], b"UCRRTP04");
        assert_eq!(&event[8..18], &[0; 10]);
        assert_eq!(&event[18..38], &modern[18..38]);
        assert_eq!(event[38], 2);
        assert_eq!(&event[39..], &modern[39..]);
        assert!(
            audio_receipt_proof_wire_v4(AudioReceiptProvenance {
                merge: None,
                ..proof
            })
            .is_none()
        );
        let absent = audio_receipt_wire_v4(
            5,
            80,
            31,
            AudioReceiptProvenance {
                merge: None,
                downlink: None,
                downlink_serial: 0,
                ..proof
            },
        );
        assert_eq!(&absent[34..], &[0; 21]);
    }
}
