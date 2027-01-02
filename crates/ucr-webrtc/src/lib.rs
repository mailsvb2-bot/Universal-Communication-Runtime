#![forbid(unsafe_code)]

mod e2ee_bridge;
#[cfg(feature = "field-trace")]
pub mod field_trace;
mod rtp_forward;
mod standby_worker;
mod transport_leg;
pub use e2ee_bridge::{
    LIVE_WEBRTC_E2EE_INGRESS_CAPACITY, MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES,
    MAX_WEBRTC_E2EE_WIRE_BYTES, WEBRTC_E2EE_DATA_CHANNEL_LABEL, WebRtcE2eeEgressCongestion,
    WebRtcE2eeIngressDrops, WebRtcE2eeIngressFrame, WebRtcE2eeKeyframeFeedback,
    WebRtcE2eeReassembler, WebRtcE2eeWireError, decode_webrtc_e2ee_envelope,
    egress_congestion_counters, encode_webrtc_e2ee_chunks, encode_webrtc_e2ee_envelope,
    ingress_drop_counters, keyframe_feedback_counters, media_retransmit_deadline_from_env,
};
pub use rtp_forward::{
    RTP_ROUTE_MAX_AGE, RTP_ROUTE_REFRESH, RTP_ROUTE_WARN_AGE, RtpBandwidthCharge,
    RtpForwardCounters, RtpRepairCounters, RtpRouteKind, RtpStreamFlowCounters,
    rtp_forward_counters, rtp_media_transport_enabled_from_env, rtp_publisher_sessions,
    set_rtp_routes,
};
#[cfg(feature = "field-trace")]
pub use rtp_forward::{trace_fixture_link, trace_fixture_phase};
use standby_worker::{StandbyCommand, StandbyWorker};
pub use transport_leg::TransportIngressAuthority;
use transport_leg::{LiveTransportLeg, MediaSendLane};

use core::fmt;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc as std_mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use ucr_model::{
    IceCredentialType, IceServerConfig, IceTransportPolicy, MediaKind, SessionId,
    SfuForwardEnvelope, WebRtcIceCandidate, WebRtcSessionDescription,
};
use ucr_protocol::{
    CapabilityDescriptor, WebRtcProtocolError, canonical_ice_server, canonical_webrtc_candidate,
    canonical_webrtc_description, phase46_webrtc_capabilities,
};
use ucr_secrets::{ActiveSecretSet, SecretHandle, SecretProvider, SecretPurpose};
use webrtc::{
    api::{
        APIBuilder, interceptor_registry::register_default_interceptors, media_engine::MediaEngine,
        setting_engine::SettingEngine,
    },
    ice_transport::{ice_candidate::RTCIceCandidateInit, ice_server::RTCIceServer},
    interceptor::registry::Registry,
    peer_connection::{
        RTCPeerConnection, configuration::RTCConfiguration,
        policy::ice_transport_policy::RTCIceTransportPolicy,
        sdp::session_description::RTCSessionDescription as EngineSessionDescription,
    },
    rtp_transceiver::rtp_codec::RTPCodecType,
};
use zeroize::ZeroizeOnDrop;

use crate::e2ee_bridge::{LiveAudioChannel, LiveWebRtcE2eeChannel, create_live_e2ee_data_channel};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebRtcProviderError {
    InvalidProtocol(WebRtcProtocolError),
    SessionUnavailable,
    Conflict,
    CapacityExceeded,
    TemporarilyUnavailable,
    Internal,
}

impl From<WebRtcProtocolError> for WebRtcProviderError {
    fn from(error: WebRtcProtocolError) -> Self {
        Self::InvalidProtocol(error)
    }
}

/// Transport chosen by the authenticated Call owner, not by an SDP request
/// or a process-wide flag applied indiscriminately to conference sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebRtcMediaTransport {
    /// Canonical E2EE envelope forwarding supports conference/meeting media.
    DataChannel,
    /// Opt-in, two-party first-party encrypted RTP path.
    NativeRtp,
}

impl WebRtcMediaTransport {
    /// The caller supplies the same authenticated direct-call classification
    /// used by the native RTP route authority.
    #[must_use]
    pub const fn for_direct_call(direct: bool, native_opt_in: bool) -> Self {
        if direct && native_opt_in {
            Self::NativeRtp
        } else {
            Self::DataChannel
        }
    }

    #[must_use]
    pub const fn is_native_rtp(self) -> bool {
        matches!(self, Self::NativeRtp)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WebRtcSessionConfig {
    pub session_id: SessionId,
    pub ice_servers: Vec<IceServerConfig>,
    pub ice_transport_policy: IceTransportPolicy,
    pub media_transport: WebRtcMediaTransport,
}

impl fmt::Debug for WebRtcSessionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebRtcSessionConfig")
            .field("session_id", &self.session_id)
            .field("ice_server_count", &self.ice_servers.len())
            .field("ice_transport_policy", &self.ice_transport_policy)
            .field("media_transport", &self.media_transport)
            .finish()
    }
}

pub trait WebRtcProvider: fmt::Debug + Send + Sync {
    /// Returns truthful runtime capability maturity for this provider.
    fn current_capabilities(&self) -> Vec<CapabilityDescriptor>;

    /// Creates one ephemeral peer-connection session. Canonical Call/Conference state stays
    /// outside this provider.
    ///
    /// # Errors
    /// Returns bounded provider/protocol failures.
    fn create_session(
        &self,
        config: &WebRtcSessionConfig,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError>;

    /// Restarts ICE for one existing peer session and returns a fresh local offer.
    ///
    /// The configuration may contain freshly issued TURN credentials for the same authenticated
    /// realtime session. Canonical Call/Conference state is unchanged.
    ///
    /// # Errors
    /// Returns bounded provider/protocol failures or `SessionUnavailable` for an unknown session.
    fn restart_session(
        &self,
        config: &WebRtcSessionConfig,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError>;

    /// Atomically checks the current offer and restarts ICE on that transport.
    /// Network-facing callers must use this operation. Providers without
    /// an atomic check cannot safely implement it as a lookup followed by restart.
    ///
    /// # Errors
    /// Returns `SessionUnavailable` for a stale offer or an unsupported provider.
    fn restart_session_if_offer_matches(
        &self,
        _config: &WebRtcSessionConfig,
        _offer_id: &str,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }

    /// Returns the current offer identity. A successful ICE restart rotates it.
    ///
    /// # Errors
    /// Returns `SessionUnavailable` if no matching active transport exists.
    fn session_offer_id(&self, _session_id: &SessionId) -> Result<String, WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }

    /// Applies the remote offer/answer for an existing provider session.
    ///
    /// # Errors
    /// Returns bounded provider/protocol failures.
    fn set_remote_description(
        &self,
        description: &WebRtcSessionDescription,
    ) -> Result<(), WebRtcProviderError>;

    /// Applies one trickle-ICE candidate.
    ///
    /// # Errors
    /// Returns bounded provider/protocol failures.
    fn add_remote_candidate(
        &self,
        candidate: &WebRtcIceCandidate,
    ) -> Result<(), WebRtcProviderError>;

    /// Applies signaling only to the active transport attempt; never to its successor.
    ///
    /// # Errors
    /// Returns `SessionUnavailable` if the attempt differs or is absent.
    fn set_remote_description_if_offer_matches(
        &self,
        _description: &WebRtcSessionDescription,
        _offer_id: &str,
    ) -> Result<(), WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }

    /// Applies an ICE candidate only to its owning transport attempt.
    ///
    /// # Errors
    /// Returns `SessionUnavailable` if the attempt differs or is absent.
    fn add_remote_candidate_if_offer_matches(
        &self,
        _candidate: &WebRtcIceCandidate,
        _offer_id: &str,
    ) -> Result<(), WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }

    /// Prepare a second physical native transport while the exact existing
    /// offer remains active. This does not grant, join or publish a Call.
    /// # Errors
    /// Returns bounded transport/capacity errors or a stale-offer rejection.
    fn prepare_standby_session(
        &self,
        _config: &WebRtcSessionConfig,
        _active_offer: &str,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }
    /// Apply the answer only to the exact reserved physical transport.
    /// # Errors
    /// Rejects stale offers, missing reservation or transport failure.
    fn answer_standby_session(
        &self,
        _description: &WebRtcSessionDescription,
        _active_offer: &str,
        _standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }
    /// Apply a trickle candidate only to the reserved physical transport.
    /// # Errors
    /// Rejects stale offers, missing reservation or invalid candidate.
    fn add_standby_candidate(
        &self,
        _candidate: &WebRtcIceCandidate,
        _active_offer: &str,
        _standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }
    /// Promotion requires an independently negotiated transport and the
    /// caller's current canonical logical lease; it creates no new grant.
    /// # Errors
    /// Rejects stale or not-yet-ready transport, or unsupported provider.
    fn promote_standby_session(
        &self,
        _session_id: &SessionId,
        _active_offer: &str,
        _standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }
    /// Retire the exact standby without stopping its active counterpart.
    /// # Errors
    /// Rejects stale offers or an unconfirmed physical close.
    fn abort_standby_session(
        &self,
        _session_id: &SessionId,
        _active_offer: &str,
        _standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }

    /// Closes ephemeral provider state. It does not end the canonical Call by itself.
    ///
    /// # Errors
    /// Returns bounded provider failures.
    fn close_session(&self, session_id: &SessionId) -> Result<(), WebRtcProviderError>;

    /// Closes only the transport attempt identified by its original offer.
    /// A delayed close must not tear down a subsequent attempt for the same session.
    ///
    /// # Errors
    /// Returns `SessionUnavailable` when the active attempt differs or is absent.
    fn close_session_if_offer_matches(
        &self,
        _session_id: &SessionId,
        _offer_id: &str,
    ) -> Result<(), WebRtcProviderError> {
        Err(WebRtcProviderError::SessionUnavailable)
    }
}

pub const MIN_TURN_CREDENTIAL_TTL_SECONDS: u32 = 30;
pub const MAX_TURN_CREDENTIAL_TTL_SECONDS: u32 = 3_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnCredentialError {
    InvalidTtl,
    ClockOverflow,
    KeyUnavailable,
    CryptoUnavailable,
}

#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct TurnRestSecret([u8; 32]);

impl TurnRestSecret {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for TurnRestSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("TurnRestSecret")
            .field(&"<redacted>")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct IssuedTurnCredential {
    pub username: String,
    pub credential: String,
    pub expires_at_unix_seconds: u64,
}

impl fmt::Debug for IssuedTurnCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IssuedTurnCredential")
            .field("username", &"<redacted>")
            .field("credential", &"<redacted>")
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .finish()
    }
}

#[derive(Clone)]
enum TurnRestSecretSource {
    Static(TurnRestSecret),
    Provider {
        provider: Arc<dyn SecretProvider>,
        handle: SecretHandle,
    },
}

impl fmt::Debug for TurnRestSecretSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(_) => formatter.write_str("Static(<redacted>)"),
            Self::Provider { handle, .. } => formatter
                .debug_struct("Provider")
                .field("handle", handle)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Clone)]
pub struct TurnRestCredentialIssuer {
    secret_source: TurnRestSecretSource,
}

impl fmt::Debug for TurnRestCredentialIssuer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TurnRestCredentialIssuer")
            .field("secret_source", &self.secret_source)
            .finish()
    }
}

impl TurnRestCredentialIssuer {
    #[must_use]
    pub const fn new(secret: TurnRestSecret) -> Self {
        Self {
            secret_source: TurnRestSecretSource::Static(secret),
        }
    }

    /// Creates a TURN REST issuer backed by the shared secret-provider boundary.
    ///
    /// Issuance always reads the provider's current `TurnCredentials` version so rotations become
    /// effective without rebuilding the WebRTC session-config factory. TURN infrastructure must
    /// separately prove overlap/reload semantics before zero-downtime rotation is claimed.
    ///
    /// # Errors
    /// Rejects a non-TURN handle, unavailable/missing provider state, or malformed key material.
    pub fn with_secret_provider(
        provider: Arc<dyn SecretProvider>,
        handle: SecretHandle,
    ) -> Result<Self, TurnCredentialError> {
        if handle.purpose != SecretPurpose::TurnCredentials {
            return Err(TurnCredentialError::KeyUnavailable);
        }
        let set = provider
            .active_secret_set(&handle)
            .map_err(|_| TurnCredentialError::KeyUnavailable)?;
        turn_rest_secret_from_active_set(&set)?;
        Ok(Self {
            secret_source: TurnRestSecretSource::Provider { provider, handle },
        })
    }

    fn current_secret(&self) -> Result<TurnRestSecret, TurnCredentialError> {
        match &self.secret_source {
            TurnRestSecretSource::Static(secret) => Ok(secret.clone()),
            TurnRestSecretSource::Provider { provider, handle } => {
                let set = provider
                    .active_secret_set(handle)
                    .map_err(|_| TurnCredentialError::KeyUnavailable)?;
                turn_rest_secret_from_active_set(&set)
            }
        }
    }

    /// Issues coturn TURN REST API compatible time-limited credentials for one realtime session.
    ///
    /// The username embeds the expiry timestamp and canonical session identifier. The credential
    /// is HMAC-SHA1 as required by coturn shared-secret mode. The shared secret never leaves this
    /// issuer and is not persisted by the WebRTC provider.
    ///
    /// # Errors
    /// Returns `InvalidTtl` outside the bounded lifetime, `ClockOverflow` on expiry overflow, or
    /// `CryptoUnavailable` if the platform crypto provider fails.
    pub fn issue(
        &self,
        session_id: &SessionId,
        ttl_seconds: u32,
        now_unix_seconds: u64,
    ) -> Result<IssuedTurnCredential, TurnCredentialError> {
        if !(MIN_TURN_CREDENTIAL_TTL_SECONDS..=MAX_TURN_CREDENTIAL_TTL_SECONDS)
            .contains(&ttl_seconds)
        {
            return Err(TurnCredentialError::InvalidTtl);
        }
        let expires_at_unix_seconds = now_unix_seconds
            .checked_add(u64::from(ttl_seconds))
            .ok_or(TurnCredentialError::ClockOverflow)?;
        let username = format!(
            "{expires_at_unix_seconds}:{}",
            session_id.as_opaque().as_str()
        );
        let secret = self.current_secret()?;
        let key = PKey::hmac(&secret.0).map_err(|_| TurnCredentialError::CryptoUnavailable)?;
        let mut signer = Signer::new(MessageDigest::sha1(), &key)
            .map_err(|_| TurnCredentialError::CryptoUnavailable)?;
        signer
            .update(username.as_bytes())
            .map_err(|_| TurnCredentialError::CryptoUnavailable)?;
        let mac = signer
            .sign_to_vec()
            .map_err(|_| TurnCredentialError::CryptoUnavailable)?;
        Ok(IssuedTurnCredential {
            username,
            credential: STANDARD.encode(mac),
            expires_at_unix_seconds,
        })
    }
}

fn turn_rest_secret_from_active_set(
    set: &ActiveSecretSet,
) -> Result<TurnRestSecret, TurnCredentialError> {
    let current = turn_rest_secret_from_material(set.current.material.as_bytes())?;
    if let Some(previous) = &set.previous {
        turn_rest_secret_from_material(previous.material.as_bytes())?;
    }
    Ok(current)
}

/// Validates deployment TURN REST root material against the canonical coturn-safe alphabet.
///
/// UCR intentionally uses a base64url-safe subset so the same bytes can be represented without
/// quoting or control-character ambiguity in coturn configuration and SQL-backed dynamic secrets.
///
/// # Errors
/// Returns `KeyUnavailable` unless the material is exactly 32 bytes of ASCII alphanumeric,
/// '-' or '_'.
pub fn validate_coturn_rest_secret_material(material: &[u8]) -> Result<(), TurnCredentialError> {
    if material.len() != 32
        || !material
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_'))
    {
        return Err(TurnCredentialError::KeyUnavailable);
    }
    Ok(())
}

fn turn_rest_secret_from_material(material: &[u8]) -> Result<TurnRestSecret, TurnCredentialError> {
    validate_coturn_rest_secret_material(material)?;
    let bytes: [u8; 32] = material
        .try_into()
        .map_err(|_| TurnCredentialError::KeyUnavailable)?;
    Ok(TurnRestSecret::from_bytes(bytes))
}

pub const LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY: usize = 256;
pub const LIVE_WEBRTC_MAX_SESSIONS: usize = 1_024;
pub const LIVE_WEBRTC_REQUEST_TIMEOUT_SECONDS: u64 = 20;
pub const LIVE_WEBRTC_MEDIA_REQUEST_TIMEOUT_MILLIS: u64 = 2_000;

// Real-time media is not a reliable control request. Bound the total
// authorization handoff by the useful lifetime of a live frame; do not
// allow an old video frame to monopolize the SQLite writer reservation
// for the ordinary offer lookup timeout.
const LIVE_WEBRTC_AUDIO_HANDOFF_MILLIS: u64 = 40;
const LIVE_WEBRTC_VIDEO_HANDOFF_MILLIS: u64 = 100;

fn media_handoff_budget(kind: MediaKind) -> Duration {
    Duration::from_millis(match kind {
        MediaKind::Audio => LIVE_WEBRTC_AUDIO_HANDOFF_MILLIS,
        MediaKind::Video => LIVE_WEBRTC_VIDEO_HANDOFF_MILLIS,
    })
}
pub const LIVE_WEBRTC_ICE_GATHER_TIMEOUT_SECONDS: u64 = 12;
/// Historical offer gather budget (kept for caller compatibility).
/// A gathered host, server-reflexive or relay candidate used to return the
/// offer immediately: waiting out this budget for a relay line added 1.1 s
/// on a real call that already had a host candidate. Later candidates still
/// join connectivity checks and surface as peer-reflexive.
/// webrtc-ice waits up to 5 s (`STUN_GATHER_TIMEOUT`) for every unanswered
/// STUN/TURN server, which is why an empty gather must stay capped.
pub const LIVE_WEBRTC_OFFER_GATHER_BUDGET_MILLIS: u64 = 1_000;
/// When TURN is configured, wait this long after the first host or srflx
/// candidate for a relay line to appear in the un-trickled offer. A nearby
/// TURN allocate usually finishes in this window; if it does not, the offer
/// still returns and later server candidates continue as prflx. This is not
/// the 1 s historical budget and not `STUN_GATHER_TIMEOUT`.
pub const LIVE_WEBRTC_OFFER_RELAY_GRACE: Duration = Duration::from_millis(150);
/// Under policy All, a succeeded relay pair is held this long for a direct
/// pair to outrank it. The engine default is 2 s. Both browsers on the
/// 2026-11-30 call nominated relay and spent ~2.4 s in `ICE_CONNECTING`.
/// 200 ms is one direct-check RTT; a host or server-reflexive pair that
/// succeeds in that window is still nominated first.
pub const LIVE_WEBRTC_RELAY_NOMINATION_WAIT: Duration = Duration::from_millis(200);

pub(crate) type LiveWebRtcCloseSignal = (String, Option<String>);

enum LiveWebRtcCommand {
    Standby(StandbyCommand),
    Create {
        config: WebRtcSessionConfig,
        deadline: Instant,
        reply: std_mpsc::Sender<Result<WebRtcSessionDescription, WebRtcProviderError>>,
    },
    Restart {
        config: WebRtcSessionConfig,
        offer_id: Option<String>,
        deadline: Instant,
        reply: std_mpsc::Sender<Result<WebRtcSessionDescription, WebRtcProviderError>>,
    },
    GetOfferId {
        session_id: SessionId,
        deadline: Instant,
        reply: std_mpsc::Sender<Result<String, WebRtcProviderError>>,
    },
    SetRemoteDescription {
        description: WebRtcSessionDescription,
        offer_id: Option<String>,
        deadline: Instant,
        reply: std_mpsc::Sender<Result<(), WebRtcProviderError>>,
    },
    AddRemoteCandidate {
        candidate: WebRtcIceCandidate,
        offer_id: Option<String>,
        deadline: Instant,
        reply: std_mpsc::Sender<Result<(), WebRtcProviderError>>,
    },
    SendE2ee {
        admission: Arc<MediaHandoffAdmission>,
        source_authority: Option<TransportIngressAuthority>,
        session_id: SessionId,
        offer_id: String,
        envelope: Arc<SfuForwardEnvelope>,
        close_rx: tokio::sync::broadcast::Receiver<LiveWebRtcCloseSignal>,
        deadline: Instant,
        reply: std_mpsc::Sender<Result<(), WebRtcProviderError>>,
    },
    Close {
        session_id: SessionId,
        offer_id: Option<String>,
        deadline: Instant,
        reply: std_mpsc::Sender<Result<(), WebRtcProviderError>>,
    },
}

// The authorization owner may cancel a queued command, but must not release
// its fence while an admitted transport future can still submit ciphertext.
#[derive(Default)]
struct MediaHandoffAdmission(AtomicU8);

impl MediaHandoffAdmission {
    fn begin(&self) -> bool {
        self.0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn cancel_before_start(&self) -> bool {
        self.0
            .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn await_receipt(
        &self,
        receipt: &std_mpsc::Receiver<Result<(), WebRtcProviderError>>,
        deadline: Instant,
    ) -> Result<(), WebRtcProviderError> {
        match receipt.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(result) => result,
            Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                Err(WebRtcProviderError::TemporarilyUnavailable)
            }
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                if self.cancel_before_start() {
                    return Err(WebRtcProviderError::TemporarilyUnavailable);
                }
                // The worker already owns the send. Its transport operations
                // have the same absolute deadline; wait for cancellation or
                // acceptance to finish before releasing authorization.
                receipt
                    .recv()
                    .map_err(|_| WebRtcProviderError::TemporarilyUnavailable)?
            }
        }
    }
}

pub struct LiveWebRtcProvider {
    command_tx: Option<tokio::sync::mpsc::Sender<LiveWebRtcCommand>>,
    // Media admission uses the SAME worker/session map. Each session has
    // its own bounded send lane, while control commands retain priority.
    media_tx: Option<tokio::sync::mpsc::Sender<LiveWebRtcCommand>>,
    audio_tx: Option<tokio::sync::mpsc::Sender<LiveWebRtcCommand>>,
    // Broadcast is only a cancellation signal for in-flight transport futures;
    // canonical Call/Device authorization remains in the existing stores.
    close_tx: tokio::sync::broadcast::Sender<LiveWebRtcCloseSignal>,
    worker: Option<thread::JoinHandle<()>>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
    route_refresh_notify: Arc<tokio::sync::Notify>,
    request_timeout: Duration,
    // Cache only the immutable attempt fence; the worker rechecks it on each
    // encrypted send. No canonical authorization or key authority is cached.
    media_offer_cache: Mutex<HashMap<String, String>>,
}

impl fmt::Debug for LiveWebRtcProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveWebRtcProvider")
            .field(
                "command_queue_capacity",
                &LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY,
            )
            .field("max_sessions", &LIVE_WEBRTC_MAX_SESSIONS)
            .finish_non_exhaustive()
    }
}

// Reusing an SDP fence avoids one synchronous worker command per packet.
// Concurrency may race the first lookup, but cannot bypass the worker's
// immutable per-offer check. Never hold a mutex during worker I/O.
fn cached_media_offer(
    cache: &Mutex<HashMap<String, String>>,
    session_key: &str,
    lookup: impl FnOnce() -> Result<String, WebRtcProviderError>,
) -> Result<String, WebRtcProviderError> {
    if let Some(value) = cache
        .lock()
        .map_err(|_| WebRtcProviderError::Internal)?
        .get(session_key)
        .cloned()
    {
        return Ok(value);
    }
    let fetched = lookup()?;
    if fetched.is_empty() || fetched.len() > 64 {
        return Err(WebRtcProviderError::SessionUnavailable);
    }
    let mut entries = cache.lock().map_err(|_| WebRtcProviderError::Internal)?;
    if entries.len() >= LIVE_WEBRTC_MAX_SESSIONS && !entries.contains_key(session_key) {
        entries.clear();
    }
    entries.insert(session_key.to_owned(), fetched.clone());
    Ok(fetched)
}

impl LiveWebRtcProvider {
    /// Starts one isolated Tokio worker that owns all ephemeral peer-connection state.
    ///
    /// Canonical Call/Conference/SFU state never enters this worker. The bounded command queue
    /// prevents synchronous callers from creating an unbounded amount of transport work.
    ///
    /// # Errors
    /// Returns `TemporarilyUnavailable` if the worker runtime cannot be started.
    pub fn new() -> Result<Self, WebRtcProviderError> {
        Self::start(None)
    }

    /// Starts the live peer engine with one bounded ciphertext-only E2EE ingress queue.
    ///
    /// # Errors
    /// Returns a temporary-unavailable error if the isolated worker runtime cannot be started.
    pub fn with_e2ee_ingress(
        ingress_tx: tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>,
    ) -> Result<Self, WebRtcProviderError> {
        Self::start(Some(ingress_tx))
    }

    fn start(
        e2ee_ingress: Option<tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>>,
    ) -> Result<Self, WebRtcProviderError> {
        // DTLS asks rustls for the process-level provider. When one build
        // unifies features that enable BOTH ring and aws-lc-rs (e.g.
        // `cargo build -p ucr-runtime -p ucr-https-edge`, or a workspace
        // build), auto-detection panics on the peer worker and every browser
        // stays at ICE "connected" / DTLS "connecting" with no media. Select
        // the same ring provider as the HTTPS edge and SFU node; installation
        // is process-global and single-shot, so a prior install is kept.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (command_tx, command_rx) =
            tokio::sync::mpsc::channel(LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY);
        let (media_tx, media_rx) =
            tokio::sync::mpsc::channel(LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY * 3 / 4);
        let (audio_tx, audio_rx) =
            tokio::sync::mpsc::channel(LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY / 4);
        let (close_tx, _) = tokio::sync::broadcast::channel(LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);
        let shutdown_notify = Arc::new(tokio::sync::Notify::new());
        let worker_shutdown_notify = Arc::clone(&shutdown_notify);
        let route_refresh_notify = Arc::new(tokio::sync::Notify::new());
        let worker_route_refresh_notify = Arc::clone(&route_refresh_notify);
        let worker = thread::Builder::new()
            .name("ucr-webrtc-peer-engine".to_owned())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => {
                        let _ = ready_tx.send(Ok(()));
                        runtime.block_on(run_live_webrtc_worker(
                            command_rx,
                            media_rx,
                            audio_rx,
                            worker_shutdown,
                            worker_shutdown_notify,
                            worker_route_refresh_notify,
                            e2ee_ingress,
                        ));
                        runtime.shutdown_timeout(Duration::from_secs(2));
                    }
                    Err(_) => {
                        let _ = ready_tx.send(Err(WebRtcProviderError::TemporarilyUnavailable));
                    }
                }
            })
            .map_err(|_| WebRtcProviderError::TemporarilyUnavailable)?;
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok(Self {
                command_tx: Some(command_tx),
                media_tx: Some(media_tx),
                audio_tx: Some(audio_tx),
                close_tx,
                worker: Some(worker),
                shutdown,
                shutdown_notify,
                route_refresh_notify,
                request_timeout: Duration::from_secs(LIVE_WEBRTC_REQUEST_TIMEOUT_SECONDS),
                media_offer_cache: Mutex::new(HashMap::new()),
            }),
            Ok(Err(error)) => {
                let _ = worker.join();
                Err(error)
            }
            Err(_) => {
                drop(command_tx);
                drop(media_tx);
                drop(audio_tx);
                let _ = worker.join();
                Err(WebRtcProviderError::TemporarilyUnavailable)
            }
        }
    }

    /// Coalesced wake after an actual physical standby promotion.
    /// The caller must reevaluate all canonical Call/Device/route authority;
    /// this notification contains no route decision or authorization.
    #[must_use]
    pub fn route_refresh_signal(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.route_refresh_notify)
    }

    /// Resolves the cached transport offer, without accepting any media.
    ///
    /// # Errors
    /// Returns bounded lookup or worker failures. The result is not authorization.
    pub fn media_offer_id(&self, session_id: &SessionId) -> Result<String, WebRtcProviderError> {
        let key = session_key(session_id);
        cached_media_offer(&self.media_offer_cache, &key, || {
            self.request_on_with_timeout(
                |reply, deadline| LiveWebRtcCommand::GetOfferId {
                    session_id: session_id.clone(),
                    deadline,
                    reply,
                },
                false,
                Duration::from_millis(LIVE_WEBRTC_MEDIA_REQUEST_TIMEOUT_MILLIS),
            )
        })
    }

    fn invalidate_media_offer(&self, session_id: &SessionId, expected: Option<&str>) {
        if let Ok(mut cache) = self.media_offer_cache.lock() {
            let key = session_key(session_id);
            if expected.is_none_or(|offer| cache.get(&key).is_some_and(|id| id == offer)) {
                cache.remove(&key);
            }
        }
    }

    fn request<T>(
        &self,
        command: impl FnOnce(
            std_mpsc::Sender<Result<T, WebRtcProviderError>>,
            Instant,
        ) -> LiveWebRtcCommand,
    ) -> Result<T, WebRtcProviderError> {
        self.request_on_with_timeout(command, false, self.request_timeout)
    }

    fn request_on_with_timeout<T>(
        &self,
        command: impl FnOnce(
            std_mpsc::Sender<Result<T, WebRtcProviderError>>,
            Instant,
        ) -> LiveWebRtcCommand,
        media: bool,
        timeout: Duration,
    ) -> Result<T, WebRtcProviderError> {
        let sender = if media {
            &self.media_tx
        } else {
            &self.command_tx
        }
        .as_ref()
        .ok_or(WebRtcProviderError::TemporarilyUnavailable)?;
        if self.shutdown.load(Ordering::Acquire) {
            return Err(WebRtcProviderError::TemporarilyUnavailable);
        }
        // The SFU may hold a canonical authorization transaction across this
        // handoff. Media offer lookup uses the same bounded budget as sending.
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(WebRtcProviderError::TemporarilyUnavailable)?;
        let (reply_tx, reply_rx) = std_mpsc::channel();
        sender
            .try_send(command(reply_tx, deadline))
            .map_err(|error| match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    WebRtcProviderError::CapacityExceeded
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    WebRtcProviderError::TemporarilyUnavailable
                }
            })?;
        reply_rx
            .recv_timeout(timeout)
            .map_err(|_| WebRtcProviderError::TemporarilyUnavailable)?
    }

    fn request_close(
        &self,
        session_id: &SessionId,
        offer_id: Option<String>,
    ) -> Result<(), WebRtcProviderError> {
        let sender = self
            .command_tx
            .as_ref()
            .ok_or(WebRtcProviderError::TemporarilyUnavailable)?;
        if self.shutdown.load(Ordering::Acquire) {
            return Err(WebRtcProviderError::TemporarilyUnavailable);
        }
        let deadline = Instant::now()
            .checked_add(self.request_timeout)
            .ok_or(WebRtcProviderError::TemporarilyUnavailable)?;
        let (reply_tx, reply_rx) = std_mpsc::channel();
        // Queue the safety operation FIRST. The worker gives this control queue
        // priority over media; the following signal interrupts a send already
        // selected by that worker without racing a new post-Close media command.
        sender
            .try_send(LiveWebRtcCommand::Close {
                session_id: session_id.clone(),
                offer_id: offer_id.clone(),
                deadline,
                reply: reply_tx,
            })
            .map_err(|error| match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    WebRtcProviderError::CapacityExceeded
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    WebRtcProviderError::TemporarilyUnavailable
                }
            })?;
        let _ = self.close_tx.send((session_key(session_id), offer_id));
        reply_rx
            .recv_timeout(self.request_timeout)
            .map_err(|_| WebRtcProviderError::TemporarilyUnavailable)?
    }

    /// Returns whether the isolated peer-engine worker is still available to accept commands.
    #[must_use]
    pub fn is_available(&self) -> bool {
        !self.shutdown.load(Ordering::Acquire)
            && self
                .command_tx
                .as_ref()
                .is_some_and(|sender| !sender.is_closed())
            && self
                .media_tx
                .as_ref()
                .is_some_and(|sender| !sender.is_closed())
            && self
                .audio_tx
                .as_ref()
                .is_some_and(|sender| !sender.is_closed())
            && self
                .worker
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
    }

    /// Sends one already-encrypted canonical SFU envelope through the session E2EE `DataChannel`.
    /// No endpoint keys or plaintext enter this provider.
    ///
    /// # Errors
    /// Returns bounded session, backpressure or transport failures.
    pub fn send_e2ee_envelope(
        &self,
        session_id: &SessionId,
        envelope: &SfuForwardEnvelope,
    ) -> Result<(), WebRtcProviderError> {
        let offer_id = self.media_offer_id(session_id)?;
        self.send_e2ee_envelope_if_offer_matches(session_id, &offer_id, envelope)
    }

    /// Sends ciphertext only when it still belongs to the caller's captured peer offer.
    ///
    /// Callers that already own the immutable offer ID should use this method rather than
    /// synchronously querying the worker for every frame. The worker remains the sole owner of
    /// peer state and rejects stale offer IDs before touching the `DataChannel`.
    ///
    /// # Errors
    /// Returns a bounded session, backpressure or transport failure.
    pub fn send_e2ee_envelope_if_offer_matches(
        &self,
        session_id: &SessionId,
        offer_id: &str,
        envelope: &SfuForwardEnvelope,
    ) -> Result<(), WebRtcProviderError> {
        self.send_e2ee_fanout_if_offers_match(
            &[(session_id.clone(), offer_id.to_owned())],
            envelope,
        )
        .into_iter()
        .next()
        .ok_or(WebRtcProviderError::Internal)?
    }

    /// Submit all offer-fenced destinations before waiting for transport receipts.
    /// The caller must retain its authorization fence until this method returns.
    /// A shared deadline bounds the entire fan-out, not each destination.
    ///
    /// # Errors
    /// Returns per-destination transport or admission errors in input order.
    pub fn send_e2ee_fanout_if_offers_match(
        &self,
        offers: &[(SessionId, String)],
        envelope: &SfuForwardEnvelope,
    ) -> Vec<Result<(), WebRtcProviderError>> {
        self.send_e2ee_fanout_for_source(offers, envelope, None)
    }

    /// Submit an ingress frame only while its physical source leg is admitted.
    /// A queued frame cannot gain authority from a replacement logical session.
    /// # Errors
    /// Returns per-destination admission and transport errors in input order.
    pub fn send_e2ee_fanout_from_transport(
        &self,
        offers: &[(SessionId, String)],
        envelope: &SfuForwardEnvelope,
        source: &TransportIngressAuthority,
    ) -> Vec<Result<(), WebRtcProviderError>> {
        self.send_e2ee_fanout_for_source(offers, envelope, Some(source))
    }

    fn send_e2ee_fanout_for_source(
        &self,
        offers: &[(SessionId, String)],
        envelope: &SfuForwardEnvelope,
        source_authority: Option<&TransportIngressAuthority>,
    ) -> Vec<Result<(), WebRtcProviderError>> {
        let deadline = Instant::now() + media_handoff_budget(envelope.frame.header.media_kind);
        let envelope = Arc::new(envelope.clone());
        let pending: Vec<_> = offers
            .iter()
            .map(|(session_id, offer_id)| {
                if source_authority
                    .as_ref()
                    .is_some_and(|source| !source.is_current())
                {
                    return Err(WebRtcProviderError::TemporarilyUnavailable);
                }
                if offer_id.is_empty() || offer_id.len() > 64 {
                    return Err(WebRtcProviderError::SessionUnavailable);
                }
                let sender = match envelope.frame.header.media_kind {
                    MediaKind::Audio => &self.audio_tx,
                    MediaKind::Video => &self.media_tx,
                }
                .as_ref()
                .ok_or(WebRtcProviderError::TemporarilyUnavailable)?;
                if self.shutdown.load(Ordering::Acquire) || command_expired(deadline) {
                    return Err(WebRtcProviderError::TemporarilyUnavailable);
                }
                let (reply, receipt) = std_mpsc::channel();
                let admission = Arc::new(MediaHandoffAdmission::default());
                sender
                    .try_send(LiveWebRtcCommand::SendE2ee {
                        admission: Arc::clone(&admission),
                        source_authority: source_authority.cloned(),
                        session_id: session_id.clone(),
                        offer_id: offer_id.clone(),
                        envelope: Arc::clone(&envelope),
                        close_rx: self.close_tx.subscribe(),
                        deadline,
                        reply,
                    })
                    .map_err(|error| match error {
                        tokio::sync::mpsc::error::TrySendError::Full(_) => {
                            WebRtcProviderError::CapacityExceeded
                        }
                        tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                            WebRtcProviderError::TemporarilyUnavailable
                        }
                    })?;
                Ok((admission, receipt))
            })
            .collect();
        pending
            .into_iter()
            .zip(offers)
            .map(|(receipt, (session_id, offer_id))| {
                let result = receipt
                    .and_then(|(admission, receipt)| admission.await_receipt(&receipt, deadline));
                if matches!(
                    result,
                    Err(WebRtcProviderError::SessionUnavailable | WebRtcProviderError::Conflict)
                ) {
                    self.invalidate_media_offer(session_id, Some(offer_id));
                }
                result
            })
            .collect()
    }
}

impl Drop for LiveWebRtcProvider {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.close_tx.send((String::new(), None));
        self.shutdown_notify.notify_one();
        self.command_tx.take();
        self.media_tx.take();
        self.audio_tx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl WebRtcProvider for LiveWebRtcProvider {
    fn current_capabilities(&self) -> Vec<CapabilityDescriptor> {
        // The engine is real, but UCR keeps these capabilities Prepared until public signalling,
        // browser/mobile interoperability and production TURN evidence pass their release gates.
        phase46_webrtc_capabilities()
    }

    fn create_session(
        &self,
        config: &WebRtcSessionConfig,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
        validate_live_config(config)?;
        self.invalidate_media_offer(&config.session_id, None);
        self.request(|reply, deadline| LiveWebRtcCommand::Create {
            config: config.clone(),
            deadline,
            reply,
        })
    }

    fn restart_session(
        &self,
        config: &WebRtcSessionConfig,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
        validate_live_config(config)?;
        self.invalidate_media_offer(&config.session_id, None);
        self.request(|reply, deadline| LiveWebRtcCommand::Restart {
            config: config.clone(),
            offer_id: None,
            deadline,
            reply,
        })
    }

    fn restart_session_if_offer_matches(
        &self,
        config: &WebRtcSessionConfig,
        offer_id: &str,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
        validate_live_config(config)?;
        self.invalidate_media_offer(&config.session_id, Some(offer_id));
        self.request(|reply, deadline| LiveWebRtcCommand::Restart {
            config: config.clone(),
            offer_id: Some(offer_id.to_owned()),
            deadline,
            reply,
        })
    }

    fn session_offer_id(&self, session_id: &SessionId) -> Result<String, WebRtcProviderError> {
        self.request(|reply, deadline| LiveWebRtcCommand::GetOfferId {
            session_id: session_id.clone(),
            deadline,
            reply,
        })
    }

    fn set_remote_description(
        &self,
        description: &WebRtcSessionDescription,
    ) -> Result<(), WebRtcProviderError> {
        let description = canonical_webrtc_description(description)?;
        self.request(|reply, deadline| LiveWebRtcCommand::SetRemoteDescription {
            description,
            offer_id: None,
            deadline,
            reply,
        })
    }

    fn add_remote_candidate(
        &self,
        candidate: &WebRtcIceCandidate,
    ) -> Result<(), WebRtcProviderError> {
        let candidate = canonical_webrtc_candidate(candidate)?;
        self.request(|reply, deadline| LiveWebRtcCommand::AddRemoteCandidate {
            candidate,
            offer_id: None,
            deadline,
            reply,
        })
    }

    fn set_remote_description_if_offer_matches(
        &self,
        description: &WebRtcSessionDescription,
        offer_id: &str,
    ) -> Result<(), WebRtcProviderError> {
        let description = canonical_webrtc_description(description)?;
        self.request(|reply, deadline| LiveWebRtcCommand::SetRemoteDescription {
            description,
            offer_id: Some(offer_id.to_owned()),
            deadline,
            reply,
        })
    }

    fn add_remote_candidate_if_offer_matches(
        &self,
        candidate: &WebRtcIceCandidate,
        offer_id: &str,
    ) -> Result<(), WebRtcProviderError> {
        let candidate = canonical_webrtc_candidate(candidate)?;
        self.request(|reply, deadline| LiveWebRtcCommand::AddRemoteCandidate {
            candidate,
            offer_id: Some(offer_id.to_owned()),
            deadline,
            reply,
        })
    }

    fn prepare_standby_session(
        &self,
        config: &WebRtcSessionConfig,
        active_offer: &str,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
        validate_live_config(config)?;
        if !config.media_transport.is_native_rtp()
            || active_offer.is_empty()
            || active_offer.len() > 64
        {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        self.request(|reply, deadline| {
            LiveWebRtcCommand::Standby(StandbyCommand::Prepare {
                config: config.clone(),
                active_offer: active_offer.to_owned(),
                deadline,
                reply,
            })
        })
    }
    fn answer_standby_session(
        &self,
        description: &WebRtcSessionDescription,
        active_offer: &str,
        standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        validate_standby_offers(active_offer, standby_offer)?;
        let description = canonical_webrtc_description(description)?;
        if description.sdp_type != ucr_model::WebRtcSdpType::Answer {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        self.request(|reply, deadline| {
            LiveWebRtcCommand::Standby(StandbyCommand::Answer {
                description,
                active_offer: active_offer.to_owned(),
                standby_offer: standby_offer.to_owned(),
                deadline,
                reply,
            })
        })
    }
    fn add_standby_candidate(
        &self,
        candidate: &WebRtcIceCandidate,
        active_offer: &str,
        standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        validate_standby_offers(active_offer, standby_offer)?;
        let candidate = canonical_webrtc_candidate(candidate)?;
        self.request(|reply, deadline| {
            LiveWebRtcCommand::Standby(StandbyCommand::Candidate {
                candidate,
                active_offer: active_offer.to_owned(),
                standby_offer: standby_offer.to_owned(),
                deadline,
                reply,
            })
        })
    }
    fn promote_standby_session(
        &self,
        session_id: &SessionId,
        active_offer: &str,
        standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        validate_standby_offers(active_offer, standby_offer)?;
        self.invalidate_media_offer(session_id, Some(active_offer));
        self.request(|reply, deadline| {
            LiveWebRtcCommand::Standby(StandbyCommand::Promote {
                session_id: session_id.clone(),
                active_offer: active_offer.to_owned(),
                standby_offer: standby_offer.to_owned(),
                deadline,
                reply,
            })
        })
    }
    fn abort_standby_session(
        &self,
        session_id: &SessionId,
        active_offer: &str,
        standby_offer: &str,
    ) -> Result<(), WebRtcProviderError> {
        validate_standby_offers(active_offer, standby_offer)?;
        self.request(|reply, _deadline| {
            LiveWebRtcCommand::Standby(StandbyCommand::Abort {
                session_id: session_id.clone(),
                active_offer: active_offer.to_owned(),
                standby_offer: standby_offer.to_owned(),
                reply,
            })
        })
    }

    fn close_session(&self, session_id: &SessionId) -> Result<(), WebRtcProviderError> {
        self.invalidate_media_offer(session_id, None);
        self.request_close(session_id, None)
    }

    fn close_session_if_offer_matches(
        &self,
        session_id: &SessionId,
        offer_id: &str,
    ) -> Result<(), WebRtcProviderError> {
        if offer_id.is_empty() || offer_id.len() > 64 {
            return Err(WebRtcProviderError::SessionUnavailable);
        }
        self.invalidate_media_offer(session_id, Some(offer_id));
        self.request_close(session_id, Some(offer_id.to_owned()))
    }
}

fn validate_standby_offers(active: &str, standby: &str) -> Result<(), WebRtcProviderError> {
    if active.is_empty()
        || standby.is_empty()
        || active.len() > 64
        || standby.len() > 64
        || active == standby
    {
        Err(WebRtcProviderError::SessionUnavailable)
    } else {
        Ok(())
    }
}

fn validate_live_config(config: &WebRtcSessionConfig) -> Result<(), WebRtcProviderError> {
    if config.media_transport.is_native_rtp() && !cfg!(feature = "experimental-native-rtp") {
        return Err(WebRtcProviderError::TemporarilyUnavailable);
    }
    if config.ice_servers.len() > ucr_protocol::MAX_ICE_SERVERS {
        return Err(WebRtcProviderError::InvalidProtocol(
            WebRtcProtocolError::TooManyIceServers,
        ));
    }
    for server in &config.ice_servers {
        canonical_ice_server(server)?;
    }
    Ok(())
}

// A failed peer setup must not drop the only live transport handle.
// The worker closes it before reporting failure and retains it quarantined
// if the provider cannot confirm closure.
struct LiveWebRtcCreateFailure {
    error: WebRtcProviderError,
    retained_peer: Option<LiveTransportLeg>,
}

impl LiveWebRtcCreateFailure {
    fn before_peer(error: WebRtcProviderError) -> Self {
        Self {
            error,
            retained_peer: None,
        }
    }
}

impl fmt::Debug for LiveWebRtcCreateFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveWebRtcCreateFailure")
            .field("error", &self.error)
            .field("retained_peer", &self.retained_peer.is_some())
            .finish()
    }
}

// Complete ICE gathering must not hold the single session-map command loop.
// Only the worker admits a completed peer into the canonical per-session map;
// an in-flight Close quarantines that attempt until its transport is closed.
const LIVE_WEBRTC_MAX_PENDING_CREATES: usize = 16;

struct PendingLiveCreate {
    deadline: Instant,
    reply: std_mpsc::Sender<Result<WebRtcSessionDescription, WebRtcProviderError>>,
    close_replies: Vec<std_mpsc::Sender<Result<(), WebRtcProviderError>>>,
    offer_replies: Vec<(
        Instant,
        std_mpsc::Sender<Result<String, WebRtcProviderError>>,
    )>,
}

type LiveCreateOutcome =
    Result<(LiveTransportLeg, WebRtcSessionDescription), LiveWebRtcCreateFailure>;

async fn complete_live_create(
    sessions: &mut HashMap<String, LiveTransportLeg>,
    pending: &mut HashMap<String, PendingLiveCreate>,
    key: String,
    outcome: LiveCreateOutcome,
    shutdown: bool,
) {
    let Some(waiter) = pending.remove(&key) else {
        // Defensive: a completion without its reservation must never publish a peer.
        if let Ok((mut session, _)) = outcome {
            session.mark_retiring(&key);
            let _ = bounded_peer_close(&session.peer_connection).await;
        } else if let Err(failure) = outcome
            && let Some(mut session) = failure.retained_peer
        {
            session.mark_retiring(&key);
            let _ = bounded_peer_close(&session.peer_connection).await;
        }
        return;
    };
    let revoked = shutdown || command_expired(waiter.deadline) || !waiter.close_replies.is_empty();
    let offer_replies = waiter.offer_replies;
    // The creation reservation is the only logical admission owner. Native
    // RTP preparation attaches media, but cannot publish its route before
    // that reservation survives cancellation and the exact offer is ready.
    let outcome = match outcome {
        Ok((mut session, description)) if !revoked => match session.activate_prepared_rtp(&key) {
            Ok(()) => Ok((session, description)),
            Err(error) => Err(LiveWebRtcCreateFailure {
                error,
                retained_peer: Some(session),
            }),
        },
        other => other,
    };
    match outcome {
        Ok((mut session, description)) => {
            session.replace_offer(webrtc_offer_id(&description.sdp));
            if revoked {
                // Retain the peer while closing so a failed close remains retryable.
                session.mark_retiring(&key);
                let peer = Arc::clone(&session.peer_connection);
                sessions.insert(key.clone(), session);
                let closed = bounded_peer_close(&peer).await;
                let closed = retire_peer_only_after_confirmed_close(sessions, &key, closed);
                let _ = waiter
                    .reply
                    .send(Err(WebRtcProviderError::SessionUnavailable));
                for reply in waiter.close_replies {
                    let _ = reply.send(closed);
                }
            } else {
                sessions.insert(key.clone(), session);
                if waiter.reply.send(Ok(description)).is_err()
                    && let Some(retained) = sessions.get_mut(&key)
                {
                    retained.mark_retiring(&key);
                    let peer = Arc::clone(&retained.peer_connection);
                    let closed = bounded_peer_close(&peer).await;
                    let _ = retire_peer_only_after_confirmed_close(sessions, &key, closed);
                }
            }
        }
        Err(mut failure) => {
            // Revocation wins over a concurrent setup failure, regardless of
            // whether ICE produced an offer. The handle still must be retired.
            if revoked {
                failure.error = WebRtcProviderError::SessionUnavailable;
            }
            retire_failed_live_create(sessions, key.clone(), failure, waiter.reply).await;
            let closed = if sessions.contains_key(&key) {
                Err(WebRtcProviderError::TemporarilyUnavailable)
            } else {
                Ok(())
            };
            for reply in waiter.close_replies {
                let _ = reply.send(closed);
            }
        }
    }
    // Same-session queries wait for cleanup; other sessions are never stalled.
    for (deadline, reply) in offer_replies {
        let result = if command_expired(deadline) {
            Err(WebRtcProviderError::TemporarilyUnavailable)
        } else {
            sessions
                .get(&key)
                .filter(|session| session.permits_signaling_and_media())
                .map(|session| session.offer_id.clone())
                .ok_or(WebRtcProviderError::SessionUnavailable)
        };
        let _ = reply.send(result);
    }
}

// A reserved session is absent from the admission map until its control
// operation completes. The reservation still owns its capacity slot.
type LiveControlOutcome = (String, Option<LiveTransportLeg>);

fn live_control_key(command: &LiveWebRtcCommand) -> Option<String> {
    match command {
        LiveWebRtcCommand::Restart { config, .. } => Some(session_key(&config.session_id)),
        LiveWebRtcCommand::SetRemoteDescription { description, .. } => {
            Some(session_key(&description.session_id))
        }
        LiveWebRtcCommand::AddRemoteCandidate { candidate, .. } => {
            Some(session_key(&candidate.session_id))
        }
        LiveWebRtcCommand::Close { session_id, .. } => Some(session_key(session_id)),
        _ => None,
    }
}

fn reject_live_control(command: LiveWebRtcCommand) {
    let error = WebRtcProviderError::TemporarilyUnavailable;
    match command {
        LiveWebRtcCommand::Standby(command) => command.reject(error),
        LiveWebRtcCommand::Create { reply, .. } | LiveWebRtcCommand::Restart { reply, .. } => {
            let _ = reply.send(Err(error));
        }
        LiveWebRtcCommand::GetOfferId { reply, .. } => {
            let _ = reply.send(Err(error));
        }
        LiveWebRtcCommand::SetRemoteDescription { reply, .. }
        | LiveWebRtcCommand::AddRemoteCandidate { reply, .. }
        | LiveWebRtcCommand::Close { reply, .. }
        | LiveWebRtcCommand::SendE2ee { reply, .. } => {
            let _ = reply.send(Err(error));
        }
    }
}

fn spawn_live_control(
    key: String,
    session: LiveTransportLeg,
    command: LiveWebRtcCommand,
    completed: tokio::sync::mpsc::Sender<LiveControlOutcome>,
) {
    tokio::spawn(async move {
        // The existing handlers remain the only execution path for control.
        // Exclusive ownership prevents media admission during SDP mutation.
        let mut owned = HashMap::from([(key.clone(), session)]);
        handle_live_webrtc_command(command, &mut owned, &AtomicBool::new(false), None).await;
        let outcome = (key.clone(), owned.remove(&key));
        if let Err(error) = completed.send(outcome).await
            && let Some(mut session) = error.0.1
        {
            session.mark_retiring(&key);
            session.wait_for_media_idle().await;
            let _ = bounded_peer_close(&session.peer_connection).await;
        }
    });
}

// Follow-up commands must observe the completed session state, even when
// the previous handler has already replied to its caller. Keep the reservation
// until the registry has consumed the completion, then replay in FIFO order.
fn route_live_control(
    command: LiveWebRtcCommand,
    sessions: &mut HashMap<String, LiveTransportLeg>,
    controls: &mut HashMap<String, std::collections::VecDeque<LiveWebRtcCommand>>,
    control_tx: &tokio::sync::mpsc::Sender<LiveControlOutcome>,
) -> Option<LiveWebRtcCommand> {
    let control_key = live_control_key(&command);
    let key = match &command {
        LiveWebRtcCommand::Create { config, .. } => Some(session_key(&config.session_id)),
        LiveWebRtcCommand::GetOfferId { session_id, .. } => Some(session_key(session_id)),
        _ => control_key.clone(),
    };
    if let Some(key) = key
        && let Some(queue) = controls.get_mut(&key)
    {
        // Reserve one slot for revocation/Close even when ordinary signaling
        // has saturated this session. Keep FIFO ordering for admitted commands.
        let capacity = if matches!(&command, LiveWebRtcCommand::Close { .. }) {
            LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY
        } else {
            LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY - 1
        };
        if queue.len() < capacity {
            queue.push_back(command);
        } else {
            reject_live_control(command);
        }
        return None;
    }
    if let Some(key) = control_key
        && let Some(session) = sessions.remove(&key)
    {
        controls.insert(key.clone(), std::collections::VecDeque::new());
        spawn_live_control(key, session, command, control_tx.clone());
        return None;
    }
    Some(command)
}

fn restore_live_control(
    sessions: &mut HashMap<String, LiveTransportLeg>,
    controls: &mut HashMap<String, std::collections::VecDeque<LiveWebRtcCommand>>,
    deferred: &mut std::collections::VecDeque<LiveWebRtcCommand>,
    (key, session): LiveControlOutcome,
) {
    if let Some(session) = session {
        sessions.insert(key.clone(), session);
    }
    if let Some(mut queue) = controls.remove(&key) {
        queue.append(deferred);
        *deferred = queue;
    }
}

// Both queues feed the same canonical admission path. The biased selection
// reserves priority for audio without duplicating session/offer checks.
async fn next_live_media_command(
    audio: &mut tokio::sync::mpsc::Receiver<LiveWebRtcCommand>,
    video: &mut tokio::sync::mpsc::Receiver<LiveWebRtcCommand>,
) -> Option<LiveWebRtcCommand> {
    tokio::select! {
        biased;
        command = audio.recv(), if !audio.is_closed() => command,
        command = video.recv(), if !video.is_closed() => command,
        else => None,
    }
}

async fn dispatch_worker_media(
    command: LiveWebRtcCommand,
    sessions: &mut HashMap<String, LiveTransportLeg>,
    controls: &HashMap<String, std::collections::VecDeque<LiveWebRtcCommand>>,
    shutdown: &AtomicBool,
    e2ee_ingress: Option<&tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>>,
) {
    // A reserved peer is temporarily busy, not missing. Do not
    // invalidate its cached offer or admit media during control.
    if let LiveWebRtcCommand::SendE2ee { session_id, .. } = &command
        && controls.contains_key(&session_key(session_id))
    {
        reject_live_control(command);
    } else {
        handle_live_webrtc_command(command, sessions, shutdown, e2ee_ingress).await;
    }
}

async fn run_live_webrtc_worker(
    mut commands: tokio::sync::mpsc::Receiver<LiveWebRtcCommand>,
    mut media_commands: tokio::sync::mpsc::Receiver<LiveWebRtcCommand>,
    mut audio_commands: tokio::sync::mpsc::Receiver<LiveWebRtcCommand>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
    route_refresh_notify: Arc<tokio::sync::Notify>,
    e2ee_ingress: Option<tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>>,
) {
    let mut sessions = HashMap::<String, LiveTransportLeg>::new();
    let mut pending = HashMap::<String, PendingLiveCreate>::new();
    let mut controls = HashMap::<String, std::collections::VecDeque<LiveWebRtcCommand>>::new();
    let mut deferred = std::collections::VecDeque::new();
    let (control_tx, mut control_rx) =
        tokio::sync::mpsc::channel::<LiveControlOutcome>(LIVE_WEBRTC_MAX_SESSIONS);
    let (completed_tx, mut completed_rx) =
        tokio::sync::mpsc::channel::<(String, LiveCreateOutcome)>(LIVE_WEBRTC_MAX_PENDING_CREATES);
    let (standby_tx, mut standby_rx) = tokio::sync::mpsc::channel(LIVE_WEBRTC_MAX_SESSIONS);
    let mut standby = StandbyWorker::new(standby_tx, route_refresh_notify);
    let mut standby_tick = tokio::time::interval(Duration::from_secs(1));
    standby_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if shutdown.load(Ordering::Acquire)
            || (commands.is_closed() && media_commands.is_closed() && audio_commands.is_closed())
        {
            break;
        }
        tokio::select! {
            biased;
            () = shutdown_notify.notified() => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
            }
            control = control_rx.recv(), if !controls.is_empty() => {
                if let Some(outcome) = control {
                    restore_live_control(&mut sessions, &mut controls, &mut deferred, outcome);
                }
            }
            _ = standby_tick.tick(), if standby.occupied() > 0 => standby.expire_unusable(Instant::now()),
            completion = standby_rx.recv() => {
                if let Some(completion) = completion { standby.complete(completion, &sessions, &mut deferred); }
            }
            command = async {
                if let Some(command) = deferred.pop_front() {
                    Some(command)
                } else {
                    commands.recv().await
                }
            }, if !deferred.is_empty() || !commands.is_closed() => {
                let Some(command) = command else { continue; };
                let physical_count = sessions.len() + pending.len() + controls.len() + standby.occupied();
                let pending_count = pending.len() + standby.preparing();
                if let Some(command) = standby.route_command(command, &mut sessions, physical_count, pending_count, e2ee_ingress.as_ref())
                    && let Some(command) = route_live_control(command, &mut sessions, &mut controls, &control_tx)
                {
                    if let LiveWebRtcCommand::Create { reply, .. } = &command
                        && (physical_count >= LIVE_WEBRTC_MAX_SESSIONS || pending_count >= LIVE_WEBRTC_MAX_PENDING_CREATES)
                    {
                        let _ = reply.send(Err(WebRtcProviderError::CapacityExceeded));
                        continue;
                    }
                    dispatch_live_command(
                        command, &mut sessions, &mut pending, &completed_tx,
                        &shutdown, e2ee_ingress.as_ref()
                    ).await;
                }
            }
            completion = completed_rx.recv(), if !pending.is_empty() => {
                if let Some((key, outcome)) = completion {
                    complete_live_create(&mut sessions, &mut pending, key, outcome, shutdown.load(Ordering::Acquire)).await;
                }
            }
            command = next_live_media_command(&mut audio_commands, &mut media_commands),
                if !audio_commands.is_closed() || !media_commands.is_closed() => {
                if let Some(command) = command {
                    dispatch_worker_media(command,&mut sessions,&controls,&shutdown,e2ee_ingress.as_ref()).await;
                }
            }
        }
    }
    commands.close();
    media_commands.close();
    audio_commands.close();
    standby
        .drain_shutdown(
            &mut standby_rx,
            &mut sessions,
            &mut deferred,
            LIVE_WEBRTC_CLOSE_WAIT,
        )
        .await;
    teardown_live_webrtc_worker(
        &mut sessions,
        &mut pending,
        &mut controls,
        deferred,
        &mut control_rx,
        &mut completed_rx,
        LIVE_WEBRTC_CLOSE_WAIT,
    )
    .await;
}

async fn teardown_live_webrtc_worker(
    sessions: &mut HashMap<String, LiveTransportLeg>,
    pending: &mut HashMap<String, PendingLiveCreate>,
    controls: &mut HashMap<String, std::collections::VecDeque<LiveWebRtcCommand>>,
    deferred: std::collections::VecDeque<LiveWebRtcCommand>,
    control_rx: &mut tokio::sync::mpsc::Receiver<LiveControlOutcome>,
    completed_rx: &mut tokio::sync::mpsc::Receiver<(String, LiveCreateOutcome)>,
    wait: Duration,
) {
    for command in deferred {
        reject_live_control(command);
    }
    // Do not drop peers owned by an in-flight control task at runtime teardown,
    // but bound the wait so a wedged third-party control future cannot deadlock
    // Drop::drop() -> worker.join() indefinitely.
    while !controls.is_empty() {
        let Ok(Some((key, session))) = tokio::time::timeout(wait, control_rx.recv()).await else {
            for (_, queue) in controls.drain() {
                for command in queue {
                    reject_live_control(command);
                }
            }
            break;
        };
        if let Some(queue) = controls.remove(&key) {
            for command in queue {
                reject_live_control(command);
            }
        }
        if let Some(mut session) = session {
            session.mark_retiring(&key);
            let _ = tokio::time::timeout(wait, session.wait_for_media_idle()).await;
            let _ = bounded_peer_close(&session.peer_connection).await;
        }
    }
    // Never abandon in-flight peers while tearing down the worker runtime,
    // bounded so a stuck ICE gather cannot hang Drop::drop() forever.
    while !pending.is_empty() {
        let Ok(Some((key, outcome))) = tokio::time::timeout(wait, completed_rx.recv()).await else {
            pending.clear();
            break;
        };
        complete_live_create(sessions, pending, key, outcome, true).await;
    }
    for (key, mut session) in sessions.drain() {
        session.mark_retiring(&key);
        let _ = tokio::time::timeout(wait, session.wait_for_media_idle()).await;
        let _ = bounded_peer_close(&session.peer_connection).await;
    }
}

fn pending_live_create_admission(
    sessions: &HashMap<String, LiveTransportLeg>,
    pending: &HashMap<String, PendingLiveCreate>,
    key: &str,
    deadline: Instant,
) -> Option<WebRtcProviderError> {
    if command_expired(deadline) {
        Some(WebRtcProviderError::TemporarilyUnavailable)
    } else if sessions.contains_key(key) || pending.contains_key(key) {
        Some(WebRtcProviderError::Conflict)
    } else if sessions.len() + pending.len() >= LIVE_WEBRTC_MAX_SESSIONS
        || pending.len() >= LIVE_WEBRTC_MAX_PENDING_CREATES
    {
        Some(WebRtcProviderError::CapacityExceeded)
    } else {
        None
    }
}

async fn dispatch_live_command(
    command: LiveWebRtcCommand,
    sessions: &mut HashMap<String, LiveTransportLeg>,
    pending: &mut HashMap<String, PendingLiveCreate>,
    completed_tx: &tokio::sync::mpsc::Sender<(String, LiveCreateOutcome)>,
    shutdown: &AtomicBool,
    e2ee_ingress: Option<&tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>>,
) {
    match command {
        LiveWebRtcCommand::Create {
            config,
            deadline,
            reply,
        } => {
            let key = session_key(&config.session_id);
            let error = pending_live_create_admission(sessions, pending, &key, deadline);
            if let Some(error) = error {
                let _ = reply.send(Err(error));
                return;
            }
            pending.insert(
                key.clone(),
                PendingLiveCreate {
                    deadline,
                    reply,
                    close_replies: Vec::new(),
                    offer_replies: Vec::new(),
                },
            );
            let completed_tx = completed_tx.clone();
            let ingress = e2ee_ingress.cloned();
            tokio::spawn(async move {
                let outcome = create_live_peer_connection(&config, ingress).await;
                if let Err(error) = completed_tx.send((key, outcome)).await {
                    // Worker teardown must not silently strand a created peer.
                    let (key, outcome) = error.0;
                    match outcome {
                        Ok((mut session, _)) => {
                            session.mark_retiring(&key);
                            let _ = bounded_peer_close(&session.peer_connection).await;
                        }
                        Err(failure) => {
                            if let Some(mut session) = failure.retained_peer {
                                session.mark_retiring(&key);
                                let _ = bounded_peer_close(&session.peer_connection).await;
                            }
                        }
                    }
                }
            });
        }
        LiveWebRtcCommand::GetOfferId {
            session_id,
            deadline,
            reply,
        } => {
            let key = session_key(&session_id);
            if let Some(inflight) = pending.get_mut(&key) {
                inflight.offer_replies.push((deadline, reply));
            } else {
                handle_live_webrtc_command(
                    LiveWebRtcCommand::GetOfferId {
                        session_id,
                        deadline,
                        reply,
                    },
                    sessions,
                    shutdown,
                    e2ee_ingress,
                )
                .await;
            }
        }
        LiveWebRtcCommand::Close {
            session_id,
            offer_id,
            deadline,
            reply,
        } => {
            let key = session_key(&session_id);
            if let Some(inflight) = pending.get_mut(&key) {
                if offer_id.is_some() {
                    // No SDP fence exists until the new offer is admitted.
                    let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
                } else {
                    // Acknowledgement is deferred until the new peer is really closed.
                    inflight.close_replies.push(reply);
                }
            } else {
                handle_live_webrtc_command(
                    LiveWebRtcCommand::Close {
                        session_id,
                        offer_id,
                        deadline,
                        reply,
                    },
                    sessions,
                    shutdown,
                    e2ee_ingress,
                )
                .await;
            }
        }
        other => handle_live_webrtc_command(other, sessions, shutdown, e2ee_ingress).await,
    }
}

async fn handle_live_webrtc_command(
    command: LiveWebRtcCommand,
    sessions: &mut HashMap<String, LiveTransportLeg>,
    _shutdown: &AtomicBool,
    _e2ee_ingress: Option<&tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>>,
) {
    match command {
        LiveWebRtcCommand::Standby(command) => {
            command.reject(WebRtcProviderError::TemporarilyUnavailable);
        }
        LiveWebRtcCommand::Create { reply, .. } => {
            // All creates are reserved and dispatched by dispatch_live_command.
            let _ = reply.send(Err(WebRtcProviderError::TemporarilyUnavailable));
        }
        LiveWebRtcCommand::Restart {
            config,
            offer_id,
            deadline,
            reply,
        } => handle_live_restart(sessions, config, offer_id, deadline, reply).await,
        LiveWebRtcCommand::GetOfferId {
            session_id,
            deadline,
            reply,
        } => {
            let result = if command_expired(deadline) {
                Err(WebRtcProviderError::TemporarilyUnavailable)
            } else {
                sessions
                    .get(&session_key(&session_id))
                    .filter(|session| session.permits_signaling_and_media())
                    .map(|session| session.offer_id.clone())
                    .ok_or(WebRtcProviderError::SessionUnavailable)
            };
            let _ = reply.send(result);
        }
        LiveWebRtcCommand::SetRemoteDescription {
            description,
            offer_id,
            deadline,
            reply,
        } => {
            handle_live_remote_description(sessions, description, offer_id, deadline, reply).await;
        }
        LiveWebRtcCommand::AddRemoteCandidate {
            candidate,
            offer_id,
            deadline,
            reply,
        } => {
            handle_live_remote_candidate(sessions, candidate, offer_id, deadline, reply).await;
        }
        LiveWebRtcCommand::SendE2ee {
            admission,
            source_authority,
            session_id,
            offer_id,
            envelope,
            close_rx,
            deadline,
            reply,
        } => {
            handle_live_send_e2ee(
                sessions,
                &session_id,
                offer_id,
                (envelope, admission, source_authority),
                close_rx,
                deadline,
                reply,
            );
        }
        LiveWebRtcCommand::Close {
            session_id,
            offer_id,
            deadline,
            reply,
        } => handle_live_close(sessions, session_id, offer_id, deadline, reply).await,
    }
}

async fn retire_failed_live_create(
    sessions: &mut HashMap<String, LiveTransportLeg>,
    key: String,
    failure: LiveWebRtcCreateFailure,
    reply: std_mpsc::Sender<Result<WebRtcSessionDescription, WebRtcProviderError>>,
) {
    let LiveWebRtcCreateFailure {
        error,
        retained_peer,
    } = failure;
    if let Some(mut session) = retained_peer {
        session.mark_retiring(&key);
        let peer = Arc::clone(&session.peer_connection);
        sessions.insert(key.clone(), session);
        let result = bounded_peer_close(&peer).await;
        let _ = retire_peer_only_after_confirmed_close(sessions, &key, result);
    }
    // A failed setup is never acknowledged while its transport is still
    // being closed. If close failed, only a retry can release its slot.
    let _ = reply.send(Err(error));
}

async fn handle_live_restart(
    sessions: &mut HashMap<String, LiveTransportLeg>,
    config: WebRtcSessionConfig,
    offer_id: Option<String>,
    deadline: Instant,
    reply: std_mpsc::Sender<Result<WebRtcSessionDescription, WebRtcProviderError>>,
) {
    if command_expired(deadline) {
        let _ = reply.send(Err(WebRtcProviderError::TemporarilyUnavailable));
        return;
    }
    let key = session_key(&config.session_id);
    // The control lane exclusively owns this session. Reject a delayed restart
    // before waiting for media, changing ICE or entering failed-peer retirement.
    if sessions.get(&key).is_some_and(|session| {
        !session.permits_signaling_and_media()
            || session.media_transport != config.media_transport
            || offer_id.as_ref().is_some_and(|id| id != &session.offer_id)
    }) {
        let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
        return;
    }
    let result = match sessions.get(&key) {
        Some(session) => {
            session.wait_for_media_idle().await;
            if command_expired(deadline) {
                let _ = reply.send(Err(WebRtcProviderError::TemporarilyUnavailable));
                return;
            }
            tokio::time::timeout(
                deadline.saturating_duration_since(Instant::now()),
                restart_live_peer_connection(&session.peer_connection, &config, deadline),
            )
            .await
            .unwrap_or(Err(WebRtcProviderError::TemporarilyUnavailable))
        }
        None => Err(WebRtcProviderError::SessionUnavailable),
    };
    // Even a *failed* ICE restart can already have changed the ICE
    // configuration, credentials or local SDP. A caller that received an
    // error does not own that mutated transport. Retire it just like an
    // abandoned success, retaining the handle if peer.close() fails.
    let abandoned = command_expired(deadline);
    let must_retire = restart_requires_peer_retirement(&result, abandoned);
    // An ICE restart issues a new SDP offer. The previous offer fence must
    // stop authorizing remote answers, ICE candidates and late closes.
    // Only publish the new fence after the caller receives the new offer.
    let new_offer_id = result
        .as_ref()
        .ok()
        .map(|description| webrtc_offer_id(&description.sdp));
    let reply_result = if abandoned {
        Err(WebRtcProviderError::TemporarilyUnavailable)
    } else {
        result
    };
    // Never acknowledge a failed or abandoned restart while its mutated
    // transport can still be sending. Retire first; if close fails, retain
    // the handle for the canonical retry path rather than releasing its slot.
    if must_retire {
        if let Some(session) = sessions.get_mut(&key) {
            session.mark_retiring(&key);
            let peer = Arc::clone(&session.peer_connection);
            retire_restart_before_reporting_error(
                sessions,
                &key,
                async move { bounded_peer_close(&peer).await },
                reply,
                reply_result,
            )
            .await;
        } else {
            let _ = reply.send(reply_result);
        }
        return;
    }
    if reply.send(reply_result).is_ok() {
        if let (Some(session), Some(new_offer_id)) = (sessions.get_mut(&key), new_offer_id) {
            session.replace_offer(new_offer_id);
        }
        return;
    }
    // The successful offer was not delivered: the caller cannot own this
    // mutated peer. Retire it before allowing any subsequent worker command.
    if let Some(session) = sessions.get_mut(&key) {
        session.mark_retiring(&key);
        let closed = bounded_peer_close(&session.peer_connection).await;
        let _ = retire_peer_only_after_confirmed_close(sessions, &key, closed);
    }
}

// The reply is an acknowledgement boundary: a failed restart cannot be
// reported before its transport is confirmed closed (or retained for retry).
// Generic peer storage and a supplied close future allow deterministic
// ordering tests without a fake second WebRTC provider.
async fn retire_restart_before_reporting_error<T, F>(
    sessions: &mut HashMap<String, T>,
    key: &str,
    close: F,
    reply: std_mpsc::Sender<Result<WebRtcSessionDescription, WebRtcProviderError>>,
    result: Result<WebRtcSessionDescription, WebRtcProviderError>,
) where
    F: std::future::Future<Output = Result<(), WebRtcProviderError>>,
{
    let closed = close.await;
    let _ = retire_peer_only_after_confirmed_close(sessions, key, closed);
    let _ = reply.send(result);
}

// Any failed restart may have partially mutated the existing peer. Only a
// delivered successful offer can safely leave that transport active.
fn restart_requires_peer_retirement<T>(
    result: &Result<T, WebRtcProviderError>,
    abandoned: bool,
) -> bool {
    abandoned || result.is_err()
}

async fn handle_live_remote_description(
    sessions: &mut HashMap<String, LiveTransportLeg>,
    description: WebRtcSessionDescription,
    offer_id: Option<String>,
    deadline: Instant,
    reply: std_mpsc::Sender<Result<(), WebRtcProviderError>>,
) {
    if command_expired(deadline) {
        let _ = reply.send(Err(WebRtcProviderError::TemporarilyUnavailable));
        return;
    }
    let result = match sessions.get_mut(&session_key(&description.session_id)) {
        Some(session) if !session.permits_signaling_and_media() => {
            Err(WebRtcProviderError::SessionUnavailable)
        }
        Some(session) if offer_id.as_deref().is_some_and(|id| id != session.offer_id) => {
            Err(WebRtcProviderError::SessionUnavailable)
        }
        Some(session) => {
            session.wait_for_media_idle().await;
            if command_expired(deadline) {
                Err(WebRtcProviderError::TemporarilyUnavailable)
            } else {
                let scoped_answer =
                    offer_id.is_some() && description.sdp_type == ucr_model::WebRtcSdpType::Answer;
                if scoped_answer && session.acknowledged_answer.as_ref() == Some(&description) {
                    // The preceding operation committed even if its HTTPS reply was lost.
                    Ok(())
                } else {
                    session.acknowledged_answer = None;
                    let result = tokio::time::timeout(
                        deadline.saturating_duration_since(Instant::now()),
                        set_engine_remote_description(&session.peer_connection, &description),
                    )
                    .await
                    .unwrap_or(Err(WebRtcProviderError::TemporarilyUnavailable));
                    if result.is_ok() && scoped_answer {
                        session.acknowledged_answer = Some(description);
                    }
                    result
                }
            }
        }
        None => Err(WebRtcProviderError::SessionUnavailable),
    };
    let _ = reply.send(result);
}

async fn handle_live_remote_candidate(
    sessions: &HashMap<String, LiveTransportLeg>,
    candidate: WebRtcIceCandidate,
    offer_id: Option<String>,
    deadline: Instant,
    reply: std_mpsc::Sender<Result<(), WebRtcProviderError>>,
) {
    if command_expired(deadline) {
        let _ = reply.send(Err(WebRtcProviderError::TemporarilyUnavailable));
        return;
    }
    let result = match sessions.get(&session_key(&candidate.session_id)) {
        Some(session) if !session.permits_signaling_and_media() => {
            Err(WebRtcProviderError::SessionUnavailable)
        }
        Some(session) if offer_id.as_deref().is_some_and(|id| id != session.offer_id) => {
            Err(WebRtcProviderError::SessionUnavailable)
        }
        Some(session) => {
            session.wait_for_media_idle().await;
            if command_expired(deadline) {
                Err(WebRtcProviderError::TemporarilyUnavailable)
            } else {
                tokio::time::timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    add_engine_remote_candidate(&session.peer_connection, &candidate),
                )
                .await
                .unwrap_or(Err(WebRtcProviderError::TemporarilyUnavailable))
            }
        }
        None => Err(WebRtcProviderError::SessionUnavailable),
    };
    let _ = reply.send(result);
}

fn handle_live_send_e2ee(
    sessions: &HashMap<String, LiveTransportLeg>,
    session_id: &SessionId,
    offer_id: String,
    (envelope, admission, source_authority): (
        Arc<SfuForwardEnvelope>,
        Arc<MediaHandoffAdmission>,
        Option<TransportIngressAuthority>,
    ),
    mut close_rx: tokio::sync::broadcast::Receiver<LiveWebRtcCloseSignal>,
    deadline: Instant,
    reply: std_mpsc::Sender<Result<(), WebRtcProviderError>>,
) {
    if command_expired(deadline)
        || source_authority
            .as_ref()
            .is_some_and(|source| !source.is_current())
    {
        let _ = reply.send(Err(WebRtcProviderError::TemporarilyUnavailable));
        return;
    }
    let key = session_key(session_id);
    let channel = sessions
        .get(&key)
        .ok_or(WebRtcProviderError::SessionUnavailable)
        .and_then(|session| {
            session.try_begin_media_send(&offer_id, envelope.frame.header.media_kind)
        });
    let channel = match channel {
        Ok(channel) => channel,
        Err(error) => {
            let _ = reply.send(Err(error));
            return;
        }
    };
    // One in-flight send per negotiated media lane, no unbounded task queue. The worker
    // remains the sole owner of peer admission and the offer fence. Other
    // sessions can make progress while this transport awaits SCTP.
    tokio::spawn(async move {
        if command_expired(deadline)
            || !source_authority.as_ref().map_or_else(
                || admission.begin(),
                |source| source.with_current(|| admission.begin()).unwrap_or(false),
            )
        {
            let _ = reply.send(Err(WebRtcProviderError::TemporarilyUnavailable));
            return;
        }
        let result = match channel {
            MediaSendLane::Shared(mut channel) => {
                channel
                    .send(&envelope, deadline, &mut close_rx, &key, &offer_id)
                    .await
            }
            MediaSendLane::Audio(channel, _lane) => {
                channel
                    .send(&envelope, deadline, &mut close_rx, &key, &offer_id)
                    .await
            }
        };
        // Keep the existing synchronous acceptance contract: never report
        // queue admission as successful transport acceptance.
        let _ = reply.send(result);
    });
}

async fn handle_live_close(
    sessions: &mut HashMap<String, LiveTransportLeg>,
    session_id: SessionId,
    offer_id: Option<String>,
    deadline: Instant,
    reply: std_mpsc::Sender<Result<(), WebRtcProviderError>>,
) {
    // Close is a safety operation, not a new admission. A blocked Create or
    // Restart may outlive the caller's request timeout; once the worker
    // recovers, it must still retire the revoked peer instead of discarding
    // the queued Close solely because its reply deadline expired.
    // The offer fence below still rejects stale closes for a newer offer.
    let key = session_key(&session_id);
    if offer_id.as_deref().is_some_and(|expected| {
        sessions
            .get(&key)
            .is_none_or(|current| current.offer_id != expected)
    }) {
        let _ = reply.send(Err(WebRtcProviderError::SessionUnavailable));
        return;
    }
    // Never discard the only live peer handle before the transport has
    // confirmed closure. A failed close must remain retryable; otherwise a
    // revoked session could keep sending after its registry entry is gone.
    let result = match sessions.get_mut(&key) {
        Some(session) => {
            // Quarantine BEFORE either fallible operation: a retained peer is retry-only.
            session.mark_retiring(&key);
            // The matching Close signal interrupts any in-flight send. Wait
            // for that session's lane before draining accepted ciphertext.
            // No new send can be admitted while the worker handles Close.
            let drain_deadline = deadline
                .checked_sub(LIVE_WEBRTC_CLOSE_WAIT)
                .unwrap_or(deadline);
            let drained = match session.e2ee_channel.as_ref() {
                Some(channel) => tokio::time::timeout(
                    drain_deadline.saturating_duration_since(Instant::now()),
                    async {
                        channel
                            .lock()
                            .await
                            .drain_before_close(drain_deadline)
                            .await
                    },
                )
                .await
                .unwrap_or(Err(WebRtcProviderError::TemporarilyUnavailable)),
                None => Ok(()),
            };
            let closed = bounded_peer_close(&session.peer_connection).await;
            match (drained, closed) {
                (Ok(()), Ok(())) => Ok(()),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        }
        None => Err(WebRtcProviderError::SessionUnavailable),
    };
    let _ = reply.send(retire_peer_only_after_confirmed_close(
        sessions, &key, result,
    ));
}

// Keep a failed close retryable without handing its live transport slot to
// another Join. The same rule is used for both unconditional and offer-fenced
// provider close operations.
fn retire_peer_only_after_confirmed_close<T>(
    sessions: &mut HashMap<String, T>,
    key: &str,
    result: Result<(), WebRtcProviderError>,
) -> Result<(), WebRtcProviderError> {
    if result.is_ok() {
        sessions.remove(key);
    }
    result
}

/// Stable opaque identifier derived from the server's unique original SDP offer.
/// It is a fencing value, not a bearer credential or an authorization grant.
#[must_use]
pub fn webrtc_offer_id(sdp: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.encode(openssl::sha::sha256(sdp.as_bytes()))
}

fn command_expired(deadline: Instant) -> bool {
    Instant::now() >= deadline
}

// A peer can wait forever inside its WebRTC library's close future after a
// broken SCTP/DTLS transport. The sole worker must not hang behind that peer.
// Callers quarantine the existing session BEFORE this attempt and remove its
// handle ONLY if close completes successfully. A timeout is NOT a success.
const LIVE_WEBRTC_CLOSE_WAIT: Duration = Duration::from_secs(3);

// The upstream close collects errors from every layer. A remotely closed
// SCTP association cannot send a stream reset, but the subsequent SCTP,
// DTLS and ICE shutdowns can still complete. Accept only that exact error
// with all transport states closed; never accept an arbitrary close failure.
fn remote_reset_after_close(error: &str) -> bool {
    !error.is_empty()
        && error
            .lines()
            .all(|line| line == "data_channels: sending reset packet in non-Established state")
}

async fn bounded_peer_close(peer: &RTCPeerConnection) -> Result<(), WebRtcProviderError> {
    use webrtc::{
        dtls_transport::dtls_transport_state::RTCDtlsTransportState,
        ice_transport::ice_transport_state::RTCIceTransportState,
        peer_connection::peer_connection_state::RTCPeerConnectionState,
        sctp_transport::sctp_transport_state::RTCSctpTransportState,
    };
    let result = tokio::time::timeout(LIVE_WEBRTC_CLOSE_WAIT, peer.close())
        .await
        .map_err(|_| WebRtcProviderError::TemporarilyUnavailable)?;
    let sctp = peer.sctp();
    let dtls = sctp.transport();
    let closed = peer.connection_state() == RTCPeerConnectionState::Closed
        && sctp.state() == RTCSctpTransportState::Closed
        && dtls.state() == RTCDtlsTransportState::Closed
        && dtls.ice_transport().state() == RTCIceTransportState::Closed;
    match result {
        Ok(()) if closed => Ok(()),
        Err(error) if closed && remote_reset_after_close(&error.to_string()) => Ok(()),
        _ => Err(WebRtcProviderError::Internal),
    }
}

/// ICE nomination timing for the browser-facing peer (this server is the
/// controlling agent). webrtc-ice 0.17.2 refuses to nominate an already
/// SUCCEEDED pair until a per-type wait has elapsed: 1 s for a peer-reflexive
/// remote candidate and 2 s for a relayed one. A browser's first check
/// always arrives before its trickled candidates are posted (and real
/// browsers hide host addresses behind mDNS), so the remote side of the first
/// valid pair is peer-reflexive: that wait is zero. A relay pair under All
/// waits `LIVE_WEBRTC_RELAY_NOMINATION_WAIT` (200 ms), not the engine's 2 s.
/// The waits only rank path types; they are not an authentication step. STUN message
/// integrity, the DTLS fingerprint and endpoint E2EE are unchanged.
#[must_use]
pub fn live_webrtc_acceptance_waits(policy: IceTransportPolicy) -> LiveWebRtcAcceptanceWaits {
    LiveWebRtcAcceptanceWaits {
        // A browser-originated, integrity-checked check IS the browser's real
        // address on this path (host, NAT mapping or its own relay).
        prflx: Duration::ZERO,
        // Relay-only has nothing better to wait for. Under All, hold a
        // succeeded relay pair briefly so a direct pair already in flight
        // can win, then nominate the relay instead of the engine's 2 s wait.
        relay: match policy {
            IceTransportPolicy::RelayOnly => Some(Duration::ZERO),
            IceTransportPolicy::All => Some(LIVE_WEBRTC_RELAY_NOMINATION_WAIT),
        },
    }
}

/// Nomination waits applied to the browser-facing ICE agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiveWebRtcAcceptanceWaits {
    /// Peer-reflexive remote candidate wait.
    pub prflx: Duration,
    /// Relayed candidate wait; `None` keeps the engine default.
    pub relay: Option<Duration>,
}

fn live_webrtc_setting_engine(config: &WebRtcSessionConfig) -> SettingEngine {
    let waits = live_webrtc_acceptance_waits(config.ice_transport_policy);
    let mut engine = SettingEngine::default();
    engine.set_prflx_acceptance_min_wait(Some(waits.prflx));
    if let Some(relay) = waits.relay {
        engine.set_relay_acceptance_min_wait(Some(relay));
    }
    if config.media_transport.is_native_rtp() {
        // SRTP anti-replay stays on, with the libwebrtc-sized window: the
        // webrtc-rs default (64 packets) rejects legitimate NACK
        // retransmissions as replays once ~64 newer packets (incl. Chrome's
        // padding probes on the media SSRC) arrived first.
        engine.set_srtp_replay_protection_window(rtp_forward::RTP_SRTP_REPLAY_WINDOW);
    }
    engine
}

/// Whether a server offer may be returned before ICE gathering completes.
///
/// The offer is not trickled, but candidates gathered later are still used:
/// the controlling agent runs connectivity checks from them, and the browser
/// learns those addresses as peer-reflexive (STUN integrity unchanged).
/// - relay-only: a relay candidate is the only usable type, return on the first;
/// - all, no TURN: the first host, server-reflexive or relay candidate is enough;
/// - all, TURN configured: return immediately on a relay candidate, otherwise
///   return once `elapsed` reaches `relay_grace` after a host/srflx line.
///   An empty offer is never usable, even if gathering has already ended.
#[must_use]
pub fn live_webrtc_offer_candidates_ready(
    sdp: &str,
    policy: IceTransportPolicy,
    elapsed: Duration,
    relay_grace: Duration,
    turn_configured: bool,
) -> bool {
    let mut any = false;
    let mut relay = false;
    for line in sdp.lines() {
        let Some(candidate) = line.trim_end().strip_prefix("a=candidate:") else {
            continue;
        };
        any = true;
        let tokens: Vec<&str> = candidate.split_ascii_whitespace().collect();
        if tokens.windows(2).any(|w| w[0] == "typ" && w[1] == "relay") {
            relay = true;
        }
    }
    match policy {
        IceTransportPolicy::RelayOnly => relay,
        IceTransportPolicy::All if turn_configured => relay || (any && elapsed >= relay_grace),
        IceTransportPolicy::All => any,
    }
}

/// If the operator listed only UDP TURN, also offer TCP on the same host
/// and port. A VPN or firewall can block STUN/TURN UDP while HTTPS-like
/// TCP still works. Never invent a different host or a `turns:` listener:
/// TLS on 443 must be configured explicitly (see the ICE cascade helper).
///
/// Browser ICE stacks gather these TCP/`turns:` URLs. `webrtc-ice` 0.17
/// (the SFU) does not: `gather_candidates_relay` only implements UDP TURN.
/// The SFU should therefore keep host candidates so a browser on TURN-TCP
/// can reach it through coturn (relayed UDP to the SFU host). Process-wide
/// `UCR_WEBRTC_RELAY_ONLY` on the SFU will fail when UDP TURN is blocked.
#[must_use]
pub fn expand_turn_transport_fallbacks(urls: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(urls.len().saturating_mul(2));
    let mut seen = std::collections::BTreeSet::new();
    for url in urls {
        let trimmed = url.trim();
        if seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_owned());
        }
        if let Some(tcp) = turn_udp_tcp_sibling(trimmed)
            && seen.insert(tcp.to_ascii_lowercase())
        {
            out.push(tcp);
        }
    }
    out
}

fn turn_udp_tcp_sibling(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("turn:") {
        return None;
    }
    let (base, query) = match url.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (url, None),
    };
    let transport = match query {
        None => None,
        Some(q) => {
            let (key, value) = q.split_once('=')?;
            if !key.eq_ignore_ascii_case("transport") || q.contains('&') {
                return None;
            }
            Some(value)
        }
    };
    match transport {
        Some(value) if value.eq_ignore_ascii_case("tcp") => None,
        Some(value) if !value.eq_ignore_ascii_case("udp") => None,
        _ => Some(format!("{base}?transport=tcp")),
    }
}

fn ice_servers_include_turn(config: &WebRtcSessionConfig) -> bool {
    config.ice_servers.iter().any(|server| {
        server.urls.iter().any(|url| {
            url.get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("turn:"))
                || url
                    .get(..6)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("turns:"))
        })
    })
}

/// Wait for a policy-eligible candidate, bounded by `hard_limit`.
/// Completion removes the optional relay grace, but cannot make an empty
/// (or relay-only host) offer usable.
async fn await_offer_candidates(
    peer_connection: &RTCPeerConnection,
    gathering_complete: &mut tokio::sync::mpsc::Receiver<()>,
    policy: IceTransportPolicy,
    hard_limit: Duration,
    turn_configured: bool,
) -> Result<(), WebRtcProviderError> {
    let started = Instant::now();
    loop {
        let elapsed = started.elapsed();
        if elapsed >= hard_limit {
            return Err(WebRtcProviderError::TemporarilyUnavailable);
        }
        let tick = Duration::from_millis(25).min(hard_limit.saturating_sub(elapsed));
        // `None` (closed channel) also means gathering ended.
        let completed = tokio::time::timeout(tick, gathering_complete.recv())
            .await
            .is_ok();
        if let Some(local) = peer_connection.local_description().await
            && live_webrtc_offer_candidates_ready(
                &local.sdp,
                policy,
                started.elapsed(),
                LIVE_WEBRTC_OFFER_RELAY_GRACE,
                turn_configured && !completed,
            )
        {
            return Ok(());
        }
        if completed {
            return Err(WebRtcProviderError::TemporarilyUnavailable);
        }
    }
}

fn live_webrtc_ice_configuration(config: &WebRtcSessionConfig) -> RTCConfiguration {
    RTCConfiguration {
        ice_servers: config
            .ice_servers
            .iter()
            .map(engine_ice_server)
            .collect::<Vec<_>>(),
        ice_transport_policy: match config.ice_transport_policy {
            IceTransportPolicy::All => RTCIceTransportPolicy::All,
            IceTransportPolicy::RelayOnly => RTCIceTransportPolicy::Relay,
        },
        ..Default::default()
    }
}

async fn create_live_peer_engine(
    config: &WebRtcSessionConfig,
    audio_feedback: rtp_forward::AudioDownlinkFeedback,
) -> Result<Arc<RTCPeerConnection>, LiveWebRtcCreateFailure> {
    create_live_peer_engine_with_settings(
        config,
        audio_feedback,
        live_webrtc_setting_engine(config),
    )
    .await
}

async fn create_live_peer_engine_with_settings(
    config: &WebRtcSessionConfig,
    audio_feedback: rtp_forward::AudioDownlinkFeedback,
    setting_engine: SettingEngine,
) -> Result<Arc<RTCPeerConnection>, LiveWebRtcCreateFailure> {
    let mut media_engine = MediaEngine::default();
    if config.media_transport.is_native_rtp() {
        rtp_forward::register_rtp_codecs(&mut media_engine)
    } else {
        media_engine.register_default_codecs()
    }
    .map_err(|_| LiveWebRtcCreateFailure::before_peer(WebRtcProviderError::Internal))?;
    let registry = if config.media_transport.is_native_rtp() {
        rtp_forward::register_rtp_interceptors(Registry::new(), &mut media_engine, audio_feedback)
    } else {
        register_default_interceptors(Registry::new(), &mut media_engine)
    }
    .map_err(|_| LiveWebRtcCreateFailure::before_peer(WebRtcProviderError::Internal))?;
    let api = APIBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(setting_engine)
        .build();
    let engine_config = live_webrtc_ice_configuration(config);
    Ok(Arc::new(
        api.new_peer_connection(engine_config).await.map_err(|_| {
            LiveWebRtcCreateFailure::before_peer(WebRtcProviderError::TemporarilyUnavailable)
        })?,
    ))
}

async fn create_initial_live_offer(
    peer_connection: &RTCPeerConnection,
    config: &WebRtcSessionConfig,
) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
    let offer = peer_connection
        .create_offer(None)
        .await
        .map_err(|_| WebRtcProviderError::Internal)?;
    let mut gathering_complete = peer_connection.gathering_complete_promise().await;
    peer_connection
        .set_local_description(offer)
        .await
        .map_err(|_| WebRtcProviderError::Internal)?;
    // No server-to-browser trickle channel exists. Return at complete
    // gathering or the first policy-eligible candidate; do not hold a
    // usable offer for an unreachable STUN/TURN server.
    await_offer_candidates(
        peer_connection,
        &mut gathering_complete,
        config.ice_transport_policy,
        Duration::from_secs(LIVE_WEBRTC_ICE_GATHER_TIMEOUT_SECONDS),
        ice_servers_include_turn(config),
    )
    .await?;
    let local = peer_connection
        .local_description()
        .await
        .ok_or(WebRtcProviderError::Internal)?;
    Ok(WebRtcSessionDescription {
        session_id: config.session_id.clone(),
        sdp_type: ucr_model::WebRtcSdpType::Offer,
        sdp: local.sdp,
    })
}

async fn prepare_live_peer_media(
    peer: &Arc<RTCPeerConnection>,
    config: &WebRtcSessionConfig,
    audio_receipts: Option<crate::e2ee_bridge::AudioReceipts>,
    audio_feedback: &rtp_forward::AudioDownlinkFeedback,
    authority: &TransportIngressAuthority,
) -> Result<Option<rtp_forward::PreparedRtpEndpoint>, WebRtcProviderError> {
    if config.media_transport.is_native_rtp() {
        return rtp_forward::prepare_rtp_session(
            peer,
            &config.session_id,
            audio_receipts,
            audio_feedback,
            authority,
        )
        .await
        .map(Some)
        .map_err(|_| WebRtcProviderError::Internal);
    }
    peer.add_transceiver_from_kind(RTPCodecType::Audio, None)
        .await
        .map_err(|_| WebRtcProviderError::Internal)?;
    peer.add_transceiver_from_kind(RTPCodecType::Video, None)
        .await
        .map_err(|_| WebRtcProviderError::Internal)?;
    Ok(None)
}

async fn create_live_peer_connection(
    config: &WebRtcSessionConfig,
    e2ee_ingress: Option<tokio::sync::mpsc::Sender<WebRtcE2eeIngressFrame>>,
) -> Result<(LiveTransportLeg, WebRtcSessionDescription), LiveWebRtcCreateFailure> {
    let audio_feedback = rtp_forward::AudioDownlinkFeedback::default();
    let ingress_authority = TransportIngressAuthority::prepared(&config.session_id);
    let peer_connection = create_live_peer_engine(config, audio_feedback.clone()).await?;
    let mut audio_channel = None;
    let mut audio_receipts = None;
    let e2ee_channel = match e2ee_ingress {
        Some(ingress_tx) => {
            match create_live_e2ee_data_channel(
                &peer_connection,
                &config.session_id,
                ingress_tx,
                ingress_authority.clone(),
            )
            .await
            {
                Ok(channel) => {
                    audio_channel = Some(Arc::clone(&channel.audio));
                    audio_receipts = channel.audio_receipts();
                    Some(Arc::new(tokio::sync::Mutex::new(channel)))
                }
                Err(error) => {
                    return Err(LiveWebRtcCreateFailure {
                        error,
                        retained_peer: Some(LiveTransportLeg {
                            media_transport: config.media_transport,
                            offer_id: String::new(),
                            acknowledged_answer: None,
                            peer_connection,
                            e2ee_channel: None,
                            audio_channel: None,
                            ingress_authority,
                            pending_rtp: None,
                            shutdown_pending: true,
                        }),
                    });
                }
            }
        }
        None => None,
    };
    let result = async {
        let pending_rtp = prepare_live_peer_media(
            &peer_connection,
            config,
            audio_receipts,
            &audio_feedback,
            &ingress_authority,
        )
        .await?;
        let description = create_initial_live_offer(&peer_connection, config).await?;
        Ok::<_, WebRtcProviderError>((pending_rtp, description))
    }
    .await;

    match result {
        Ok((pending_rtp, description)) => Ok((
            LiveTransportLeg {
                media_transport: config.media_transport,
                offer_id: String::new(),
                acknowledged_answer: None,
                peer_connection,
                e2ee_channel,
                audio_channel,
                ingress_authority,
                pending_rtp,
                shutdown_pending: false,
            },
            description,
        )),
        Err(error) => Err(LiveWebRtcCreateFailure {
            error,
            retained_peer: Some(LiveTransportLeg {
                media_transport: config.media_transport,
                offer_id: String::new(),
                acknowledged_answer: None,
                peer_connection,
                e2ee_channel,
                audio_channel,
                ingress_authority,
                pending_rtp: None,
                shutdown_pending: true,
            }),
        }),
    }
}

async fn restart_live_peer_connection(
    peer_connection: &RTCPeerConnection,
    config: &WebRtcSessionConfig,
    deadline: Instant,
) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
    peer_connection
        .set_configuration(live_webrtc_ice_configuration(config))
        .await
        .map_err(|_| WebRtcProviderError::Conflict)?;
    // webrtc-ice 0.17.2 publishes the end-of-candidates event before
    // storing Complete in the agent. An immediate restart may see Gathering.
    // Retry only that pre-mutation rejection, within the original request budget.
    loop {
        if command_expired(deadline) {
            return Err(WebRtcProviderError::TemporarilyUnavailable);
        }
        // The native RTP offer pins Opus to PT 111. ICE may copy the
        // already protected datagram only for this connected peer.
        let overlap = config.media_transport.is_native_rtp()
            && peer_connection.connection_state()
                == webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState::Connected;
        let restart = peer_connection.restart_ice();
        let result = if overlap {
            webrtc::ice::agent::handover::with_opus_overlap(restart).await
        } else {
            restart.await
        };
        match result {
            Ok(()) => {
                if config.media_transport.is_native_rtp() {
                    rtp_forward::note_ice_restart(&config.session_id, peer_connection);
                }
                break;
            }
            Err(webrtc::Error::Ice(webrtc::ice::Error::ErrRestartWhenGathering)) => {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(_) => return Err(WebRtcProviderError::TemporarilyUnavailable),
        }
    }
    let offer = peer_connection
        .create_offer(None)
        .await
        .map_err(|_| WebRtcProviderError::Internal)?;
    let mut gathering_complete = peer_connection.gathering_complete_promise().await;
    peer_connection
        .set_local_description(offer)
        .await
        .map_err(|_| WebRtcProviderError::Conflict)?;
    // ICE restart uses the same bounded candidate policy as the first offer.
    await_offer_candidates(
        peer_connection,
        &mut gathering_complete,
        config.ice_transport_policy,
        Duration::from_secs(LIVE_WEBRTC_ICE_GATHER_TIMEOUT_SECONDS)
            .min(deadline.saturating_duration_since(Instant::now())),
        ice_servers_include_turn(config),
    )
    .await?;
    let local = peer_connection
        .local_description()
        .await
        .ok_or(WebRtcProviderError::Internal)?;
    Ok(WebRtcSessionDescription {
        session_id: config.session_id.clone(),
        sdp_type: ucr_model::WebRtcSdpType::Offer,
        sdp: local.sdp,
    })
}

fn engine_ice_server(server: &IceServerConfig) -> RTCIceServer {
    RTCIceServer {
        urls: server.urls.clone(),
        username: server.username.clone().unwrap_or_default(),
        credential: server.credential.clone().unwrap_or_default(),
    }
}

async fn set_engine_remote_description(
    peer_connection: &RTCPeerConnection,
    description: &WebRtcSessionDescription,
) -> Result<(), WebRtcProviderError> {
    let engine_description = match description.sdp_type {
        ucr_model::WebRtcSdpType::Offer => EngineSessionDescription::offer(description.sdp.clone()),
        ucr_model::WebRtcSdpType::Answer => {
            EngineSessionDescription::answer(description.sdp.clone())
        }
    }
    .map_err(|_| WebRtcProviderError::InvalidProtocol(WebRtcProtocolError::InvalidSdp))?;
    peer_connection
        .set_remote_description(engine_description)
        .await
        .map_err(|_| WebRtcProviderError::Conflict)
}

async fn add_engine_remote_candidate(
    peer_connection: &RTCPeerConnection,
    candidate: &WebRtcIceCandidate,
) -> Result<(), WebRtcProviderError> {
    peer_connection
        .add_ice_candidate(RTCIceCandidateInit {
            candidate: candidate.candidate.clone(),
            sdp_mid: candidate.sdp_mid.clone(),
            sdp_mline_index: candidate.sdp_mline_index,
            ..Default::default()
        })
        .await
        .map_err(|_| WebRtcProviderError::Conflict)
}

fn session_key(session_id: &SessionId) -> String {
    session_id.as_opaque().as_str().to_owned()
}

#[derive(Clone)]
pub struct WebRtcSessionConfigFactory {
    stun_urls: Vec<String>,
    turn_urls: Vec<String>,
    turn_issuer: Option<TurnRestCredentialIssuer>,
    turn_ttl_seconds: u32,
    ice_transport_policy: IceTransportPolicy,
}

impl fmt::Debug for WebRtcSessionConfigFactory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebRtcSessionConfigFactory")
            .field("stun_server_count", &self.stun_urls.len())
            .field("turn_server_count", &self.turn_urls.len())
            .field("has_turn_issuer", &self.turn_issuer.is_some())
            .field("turn_ttl_seconds", &self.turn_ttl_seconds)
            .field("ice_transport_policy", &self.ice_transport_policy)
            .finish()
    }
}

impl Default for WebRtcSessionConfigFactory {
    fn default() -> Self {
        Self {
            stun_urls: Vec::new(),
            turn_urls: Vec::new(),
            turn_issuer: None,
            turn_ttl_seconds: 300,
            ice_transport_policy: IceTransportPolicy::All,
        }
    }
}

impl WebRtcSessionConfigFactory {
    /// Validates deployment ICE settings once, while keeping TURN credentials session-bound.
    ///
    /// # Errors
    /// Rejects invalid STUN/TURN URLs, excessive server counts, inconsistent TURN-secret
    /// configuration or a TURN credential lifetime outside the bounded policy.
    pub fn new(
        stun_urls: Vec<String>,
        turn_urls: Vec<String>,
        turn_issuer: Option<TurnRestCredentialIssuer>,
        turn_ttl_seconds: u32,
        ice_transport_policy: IceTransportPolicy,
    ) -> Result<Self, WebRtcProviderError> {
        let turn_urls = expand_turn_transport_fallbacks(turn_urls);
        if stun_urls.len().saturating_add(turn_urls.len()) > ucr_protocol::MAX_ICE_SERVERS {
            return Err(WebRtcProviderError::InvalidProtocol(
                WebRtcProtocolError::TooManyIceServers,
            ));
        }
        if turn_urls.is_empty() != turn_issuer.is_none() {
            return Err(WebRtcProviderError::InvalidProtocol(
                WebRtcProtocolError::InvalidIceCredential,
            ));
        }
        if !turn_urls.is_empty()
            && !(MIN_TURN_CREDENTIAL_TTL_SECONDS..=MAX_TURN_CREDENTIAL_TTL_SECONDS)
                .contains(&turn_ttl_seconds)
        {
            return Err(WebRtcProviderError::InvalidProtocol(
                WebRtcProtocolError::InvalidIceCredential,
            ));
        }
        for url in &stun_urls {
            canonical_ice_server(&IceServerConfig {
                urls: vec![url.clone()],
                username: None,
                credential: None,
                credential_type: IceCredentialType::Password,
            })?;
        }
        for url in &turn_urls {
            canonical_ice_server(&IceServerConfig {
                urls: vec![url.clone()],
                username: Some("validation".to_owned()),
                credential: Some("validation".to_owned()),
                credential_type: IceCredentialType::Password,
            })?;
        }
        Ok(Self {
            stun_urls,
            turn_urls,
            turn_issuer,
            turn_ttl_seconds,
            ice_transport_policy,
        })
    }

    #[must_use]
    pub fn has_turn(&self) -> bool {
        !self.turn_urls.is_empty() && self.turn_issuer.is_some()
    }

    /// Creates one ephemeral ICE configuration for the authenticated realtime session.
    ///
    /// # Errors
    /// Returns bounded TURN issuance or protocol failures without persisting generated credentials.
    pub fn session_config(
        &self,
        session_id: &SessionId,
        now_unix_seconds: u64,
    ) -> Result<WebRtcSessionConfig, WebRtcProviderError> {
        self.session_config_with_turn_ttl(session_id, now_unix_seconds, self.turn_ttl_seconds)
    }

    /// Creates one ephemeral ICE configuration whose TURN credential cannot outlive the
    /// authenticated realtime session.
    ///
    /// # Errors
    /// Refuses TURN issuance when the realtime session is expired or has less than the minimum
    /// credential lifetime remaining.
    pub fn session_config_until(
        &self,
        session_id: &SessionId,
        now_unix_seconds: u64,
        session_expires_at_unix_seconds: u64,
    ) -> Result<WebRtcSessionConfig, WebRtcProviderError> {
        if self.turn_issuer.is_none() {
            return self.session_config(session_id, now_unix_seconds);
        }
        let remaining = session_expires_at_unix_seconds
            .checked_sub(now_unix_seconds)
            .ok_or(WebRtcProviderError::TemporarilyUnavailable)?;
        let remaining = u32::try_from(remaining).unwrap_or(u32::MAX);
        let effective_ttl = self.turn_ttl_seconds.min(remaining);
        if effective_ttl < MIN_TURN_CREDENTIAL_TTL_SECONDS {
            return Err(WebRtcProviderError::TemporarilyUnavailable);
        }
        self.session_config_with_turn_ttl(session_id, now_unix_seconds, effective_ttl)
    }

    fn session_config_with_turn_ttl(
        &self,
        session_id: &SessionId,
        now_unix_seconds: u64,
        turn_ttl_seconds: u32,
    ) -> Result<WebRtcSessionConfig, WebRtcProviderError> {
        let mut ice_servers = Vec::with_capacity(self.stun_urls.len() + self.turn_urls.len());
        for url in &self.stun_urls {
            ice_servers.push(IceServerConfig {
                urls: vec![url.clone()],
                username: None,
                credential: None,
                credential_type: IceCredentialType::Password,
            });
        }
        if let Some(issuer) = &self.turn_issuer {
            let issued = issuer
                .issue(session_id, turn_ttl_seconds, now_unix_seconds)
                .map_err(map_turn_credential_error)?;
            for url in &self.turn_urls {
                ice_servers.push(IceServerConfig {
                    urls: vec![url.clone()],
                    username: Some(issued.username.clone()),
                    credential: Some(issued.credential.clone()),
                    credential_type: IceCredentialType::Password,
                });
            }
        }
        Ok(WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers,
            ice_transport_policy: self.ice_transport_policy,
            media_transport: WebRtcMediaTransport::DataChannel,
        })
    }
}

const fn map_turn_credential_error(error: TurnCredentialError) -> WebRtcProviderError {
    match error {
        TurnCredentialError::InvalidTtl => {
            WebRtcProviderError::InvalidProtocol(WebRtcProtocolError::InvalidIceCredential)
        }
        TurnCredentialError::KeyUnavailable => WebRtcProviderError::TemporarilyUnavailable,
        TurnCredentialError::ClockOverflow | TurnCredentialError::CryptoUnavailable => {
            WebRtcProviderError::Internal
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PreparedWebRtcProvider;

impl WebRtcProvider for PreparedWebRtcProvider {
    fn current_capabilities(&self) -> Vec<CapabilityDescriptor> {
        phase46_webrtc_capabilities()
    }

    fn create_session(
        &self,
        config: &WebRtcSessionConfig,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
        if config.ice_servers.len() > ucr_protocol::MAX_ICE_SERVERS {
            return Err(WebRtcProviderError::InvalidProtocol(
                WebRtcProtocolError::TooManyIceServers,
            ));
        }
        for server in &config.ice_servers {
            canonical_ice_server(server)?;
        }
        Err(WebRtcProviderError::TemporarilyUnavailable)
    }

    fn restart_session(
        &self,
        config: &WebRtcSessionConfig,
    ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
        validate_live_config(config)?;
        Err(WebRtcProviderError::TemporarilyUnavailable)
    }

    fn set_remote_description(
        &self,
        description: &WebRtcSessionDescription,
    ) -> Result<(), WebRtcProviderError> {
        canonical_webrtc_description(description)?;
        Err(WebRtcProviderError::TemporarilyUnavailable)
    }

    fn add_remote_candidate(
        &self,
        candidate: &WebRtcIceCandidate,
    ) -> Result<(), WebRtcProviderError> {
        canonical_webrtc_candidate(candidate)?;
        Err(WebRtcProviderError::TemporarilyUnavailable)
    }

    fn close_session(&self, _session_id: &SessionId) -> Result<(), WebRtcProviderError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ucr_model::{IceCredentialType, OpaqueId};
    use ucr_protocol::{CapabilityMaturity, WEBRTC_BROWSER_CAPABILITY};
    use ucr_secrets::{
        InMemorySecretProvider, SecretHandle, SecretMaterial, SecretProvider, SecretPurpose,
        SecretVersion,
    };

    #[test]
    fn server_offer_does_not_wait_for_unreachable_stun() {
        let grace = LIVE_WEBRTC_OFFER_RELAY_GRACE;
        let budget = Duration::from_millis(LIVE_WEBRTC_OFFER_GATHER_BUDGET_MILLIS);
        let host = "v=0\r\na=candidate:1 1 udp 2130706431 10.0.0.2 50000 typ host\r\n";
        let relay =
            "a=candidate:2 1 udp 16777215 203.0.113.9 40000 typ relay raddr 0.0.0.0 rport 0\r\n";
        let early = Duration::from_millis(10);
        // All without TURN: the first host candidate still returns immediately.
        assert!(live_webrtc_offer_candidates_ready(
            host,
            IceTransportPolicy::All,
            early,
            grace,
            false,
        ));
        // All with TURN: a lone host candidate waits the short grace so a
        // nearby allocate can land in the un-trickled offer. Do not sit out
        // the historical 1 s budget or STUN_GATHER_TIMEOUT.
        assert!(!live_webrtc_offer_candidates_ready(
            host,
            IceTransportPolicy::All,
            early,
            grace,
            true,
        ));
        assert!(live_webrtc_offer_candidates_ready(
            host,
            IceTransportPolicy::All,
            grace,
            grace,
            true,
        ));
        assert!(live_webrtc_offer_candidates_ready(
            &format!("{host}{relay}"),
            IceTransportPolicy::All,
            early,
            grace,
            true,
        ));
        // No candidate at all never returns early.
        assert!(!live_webrtc_offer_candidates_ready(
            "v=0\r\n",
            IceTransportPolicy::All,
            budget * 10,
            grace,
            true,
        ));
        // Relay-only never returns without a relay candidate.
        assert!(!live_webrtc_offer_candidates_ready(
            host,
            IceTransportPolicy::RelayOnly,
            budget * 10,
            grace,
            true,
        ));
        assert!(live_webrtc_offer_candidates_ready(
            relay,
            IceTransportPolicy::RelayOnly,
            early,
            grace,
            true,
        ));
        // "relay" outside the type field is not a relay candidate.
        let tricky = "a=candidate:3 1 udp 1 10.0.0.3 5 typ host generation relay\r\n";
        assert!(!live_webrtc_offer_candidates_ready(
            tricky,
            IceTransportPolicy::RelayOnly,
            budget,
            grace,
            true,
        ));
        assert!(
            Duration::from_millis(LIVE_WEBRTC_OFFER_GATHER_BUDGET_MILLIS) < Duration::from_secs(5)
        );
    }

    #[tokio::test]
    async fn completed_gather_without_local_candidates_is_not_a_successful_offer() {
        let api = APIBuilder::new().build();
        let peer = api
            .new_peer_connection(RTCConfiguration::default())
            .await
            .expect("peer");
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        drop(sender);
        for policy in [IceTransportPolicy::All, IceTransportPolicy::RelayOnly] {
            assert_eq!(
                await_offer_candidates(&peer, &mut receiver, policy, Duration::from_secs(1), true)
                    .await,
                Err(WebRtcProviderError::TemporarilyUnavailable)
            );
        }
        peer.close().await.expect("close peer");
    }

    #[test]
    fn only_remote_closed_sctp_reset_is_benign() {
        let reset = "data_channels: sending reset packet in non-Established state";
        assert!(remote_reset_after_close(reset));
        assert!(remote_reset_after_close(&format!("{reset}\n{reset}")));
        assert!(!remote_reset_after_close(&format!(
            "{reset}\nice_transport: failed"
        )));
        assert!(!remote_reset_after_close(""));
    }

    #[test]
    fn native_transport_requires_both_direct_call_and_deployment_opt_in() {
        use WebRtcMediaTransport::{DataChannel, NativeRtp};
        assert_eq!(
            WebRtcMediaTransport::for_direct_call(false, false),
            DataChannel
        );
        assert_eq!(
            WebRtcMediaTransport::for_direct_call(false, true),
            DataChannel
        );
        assert_eq!(
            WebRtcMediaTransport::for_direct_call(true, false),
            DataChannel
        );
        assert_eq!(WebRtcMediaTransport::for_direct_call(true, true), NativeRtp);
    }

    #[cfg(feature = "experimental-native-rtp")]
    #[tokio::test]
    async fn direct_and_conference_offers_keep_distinct_media_and_reject_transport_switch() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (ingress, _receiver) = tokio::sync::mpsc::channel(4);
        let mut sessions = HashMap::new();
        let mut configs = Vec::new();
        for direct in [false, true] {
            let config = WebRtcSessionConfig {
                session_id: SessionId::from_opaque(
                    OpaqueId::new(format!("mixed-transport-{direct}")).expect("id"),
                ),
                ice_servers: Vec::new(),
                ice_transport_policy: IceTransportPolicy::All,
                media_transport: WebRtcMediaTransport::for_direct_call(direct, true),
            };
            let feedback = rtp_forward::AudioDownlinkFeedback::default();
            let peer = create_live_peer_engine(&config, feedback.clone())
                .await
                .expect("engine");
            let ingress_authority = TransportIngressAuthority::prepared(&config.session_id);
            let channel = create_live_e2ee_data_channel(
                &peer,
                &config.session_id,
                ingress.clone(),
                ingress_authority.clone(),
            )
            .await
            .expect("canonical encrypted channel");
            let audio_channel = Arc::clone(&channel.audio);
            let pending_rtp = prepare_live_peer_media(
                &peer,
                &config,
                channel.audio_receipts(),
                &feedback,
                &ingress_authority,
            )
            .await
            .expect("canonical media preparation");
            assert!(
                !rtp_publisher_sessions().contains(&config.session_id),
                "preparation is not route authority"
            );
            let offer = peer.create_offer(None).await.expect("SDP").sdp;
            assert_eq!(
                offer
                    .lines()
                    .any(|line| line.starts_with("a=msid:ucr-e2ee ")),
                direct
            );
            assert!(offer.lines().any(|line| line.starts_with("m=application ")));
            let key = session_key(&config.session_id);
            let offer_id = webrtc_offer_id(&offer);
            let mut leg = LiveTransportLeg {
                media_transport: config.media_transport,
                offer_id: offer_id.clone(),
                acknowledged_answer: None,
                peer_connection: Arc::clone(&peer),
                e2ee_channel: Some(Arc::new(tokio::sync::Mutex::new(channel))),
                audio_channel: Some(audio_channel),
                ingress_authority,
                pending_rtp,
                shutdown_pending: false,
            };
            leg.activate_prepared_rtp(&key)
                .expect("exact transport admission");
            assert_eq!(
                rtp_publisher_sessions().contains(&config.session_id),
                direct
            );
            sessions.insert(key, leg);
            configs.push((direct, config));
        }

        // Both actual peer engines remain alive simultaneously in the same
        // provider registry. A restart is not a new offer owner.
        assert_eq!(sessions.len(), 2);
        for (direct, config) in configs {
            let key = session_key(&config.session_id);
            let offer_id = sessions[&key].offer_id.clone();
            let peer = Arc::clone(&sessions[&key].peer_connection);
            assert_eq!(
                rtp_publisher_sessions().contains(&config.session_id),
                direct
            );
            let mut wrong = config.clone();
            wrong.media_transport = WebRtcMediaTransport::for_direct_call(!direct, true);
            let (reply, result) = std_mpsc::channel();
            handle_live_restart(
                &mut sessions,
                wrong,
                Some(offer_id.clone()),
                Instant::now() + Duration::from_secs(2),
                reply,
            )
            .await;
            assert_eq!(
                result.try_recv(),
                Ok(Err(WebRtcProviderError::SessionUnavailable))
            );
            assert_eq!(sessions[&key].offer_id, offer_id);
            assert_eq!(sessions[&key].media_transport, config.media_transport);
            assert!(Arc::ptr_eq(&sessions[&key].peer_connection, &peer));
        }
        for (key, session) in sessions {
            rtp_forward::retire_rtp_peer(&key, &session.peer_connection);
            session
                .peer_connection
                .close()
                .await
                .expect("close test peer");
        }
    }

    #[cfg(feature = "experimental-native-rtp")]
    #[tokio::test]
    async fn failed_native_prepare_and_revoke_do_not_leave_rtp_authority() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = WebRtcSessionConfig {
            session_id: SessionId::from_opaque(OpaqueId::new("native-prepare-revoke").unwrap()),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::NativeRtp,
        };
        let feedback = rtp_forward::AudioDownlinkFeedback::default();
        let peer = create_live_peer_engine(&config, feedback.clone())
            .await
            .unwrap();
        let ingress_authority = TransportIngressAuthority::prepared(&config.session_id);
        let pending_rtp =
            prepare_live_peer_media(&peer, &config, None, &feedback, &ingress_authority)
                .await
                .unwrap();
        assert!(!rtp_publisher_sessions().contains(&config.session_id));
        let mut leg = LiveTransportLeg {
            media_transport: config.media_transport,
            offer_id: String::new(),
            acknowledged_answer: None,
            peer_connection: Arc::clone(&peer),
            e2ee_channel: None,
            audio_channel: None,
            ingress_authority,
            pending_rtp,
            shutdown_pending: false,
        };
        leg.activate_prepared_rtp(&session_key(&config.session_id))
            .unwrap();
        assert!(rtp_publisher_sessions().contains(&config.session_id));
        leg.mark_retiring(&session_key(&config.session_id));
        assert!(!leg.permits_signaling_and_media());
        assert!(!rtp_publisher_sessions().contains(&config.session_id));
        // Reusing a bound feedback owner simulates a failure before callbacks
        // are installed. Failed preparation must never publish an RTP owner.
        let second = create_live_peer_engine(&config, feedback.clone())
            .await
            .unwrap();
        assert!(
            prepare_live_peer_media(
                &second,
                &config,
                None,
                &feedback,
                &TransportIngressAuthority::prepared(&config.session_id)
            )
            .await
            .is_err()
        );
        assert!(!rtp_publisher_sessions().contains(&config.session_id));
        peer.close().await.unwrap();
        second.close().await.unwrap();
    }

    #[tokio::test]
    async fn revoked_pending_create_failure_reports_terminal_session_unavailable() {
        let key = "revoked-before-ice-ready".to_owned();
        let mut sessions = HashMap::new();
        let (reply, result) = std_mpsc::channel();
        let (close, closed) = std_mpsc::channel();
        let (offer, offered) = std_mpsc::channel();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut pending = HashMap::from([(
            key.clone(),
            PendingLiveCreate {
                deadline,
                reply,
                close_replies: vec![close],
                offer_replies: vec![(deadline, offer)],
            },
        )]);
        let failure =
            LiveWebRtcCreateFailure::before_peer(WebRtcProviderError::TemporarilyUnavailable);
        complete_live_create(&mut sessions, &mut pending, key, Err(failure), false).await;
        assert_eq!(
            result.try_recv(),
            Ok(Err(WebRtcProviderError::SessionUnavailable))
        );
        assert_eq!(closed.try_recv(), Ok(Ok(())));
        assert_eq!(
            offered.try_recv(),
            Ok(Err(WebRtcProviderError::SessionUnavailable))
        );
        assert!(sessions.is_empty() && pending.is_empty());
    }

    #[tokio::test]
    async fn in_flight_create_close_and_offer_lookup_keep_one_session_fence() {
        let mut sessions = HashMap::new();
        let mut pending = HashMap::new();
        let (complete_tx, mut complete_rx) =
            tokio::sync::mpsc::channel(LIVE_WEBRTC_MAX_PENDING_CREATES);
        let shutdown = AtomicBool::new(false);
        let session_id = SessionId::from_opaque(OpaqueId::new("pending-close").expect("id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let (create_tx, create_rx) = std_mpsc::channel();
        dispatch_live_command(
            LiveWebRtcCommand::Create {
                config: config.clone(),
                deadline,
                reply: create_tx,
            },
            &mut sessions,
            &mut pending,
            &complete_tx,
            &shutdown,
            None,
        )
        .await;
        assert_eq!(pending.len(), 1, "one reserved but not admitted peer");
        let (close_tx, close_rx) = std_mpsc::channel();
        dispatch_live_command(
            LiveWebRtcCommand::Close {
                session_id: session_id.clone(),
                offer_id: None,
                deadline,
                reply: close_tx,
            },
            &mut sessions,
            &mut pending,
            &complete_tx,
            &shutdown,
            None,
        )
        .await;
        let (offer_tx, offer_rx) = std_mpsc::channel();
        dispatch_live_command(
            LiveWebRtcCommand::GetOfferId {
                session_id: session_id.clone(),
                deadline,
                reply: offer_tx,
            },
            &mut sessions,
            &mut pending,
            &complete_tx,
            &shutdown,
            None,
        )
        .await;
        assert_eq!(close_rx.try_recv(), Err(std_mpsc::TryRecvError::Empty));
        assert_eq!(offer_rx.try_recv(), Err(std_mpsc::TryRecvError::Empty));
        let (key, outcome) = tokio::time::timeout(Duration::from_secs(5), complete_rx.recv())
            .await
            .expect("bounded ICE completion")
            .expect("worker completion");
        complete_live_create(&mut sessions, &mut pending, key, outcome, false).await;
        assert_eq!(
            create_rx.try_recv(),
            Ok(Err(WebRtcProviderError::SessionUnavailable))
        );
        assert_eq!(close_rx.try_recv(), Ok(Ok(())));
        assert_eq!(
            offer_rx.try_recv(),
            Ok(Err(WebRtcProviderError::SessionUnavailable)),
            "a revoked pending peer cannot issue an offer fence"
        );
        assert!(sessions.is_empty(), "no quarantined transport after close");
        assert!(
            pending.is_empty(),
            "reservation released after confirmed close"
        );
    }

    #[test]
    fn realtime_handoff_budget_is_distinct_from_control_lookup_timeout() {
        assert_eq!(
            media_handoff_budget(MediaKind::Audio),
            Duration::from_millis(40)
        );
        assert_eq!(
            media_handoff_budget(MediaKind::Video),
            Duration::from_millis(100)
        );
        assert!(
            media_handoff_budget(MediaKind::Video)
                < Duration::from_millis(LIVE_WEBRTC_MEDIA_REQUEST_TIMEOUT_MILLIS)
        );
    }

    #[test]
    fn expired_queued_handoff_cannot_start_after_authorization_returns() {
        let admission = MediaHandoffAdmission::default();
        let (_reply, receipt) = std_mpsc::channel();
        assert_eq!(
            admission.await_receipt(&receipt, Instant::now()),
            Err(WebRtcProviderError::TemporarilyUnavailable)
        );
        assert!(!admission.begin());
    }

    #[test]
    fn admitted_handoff_keeps_authorization_until_terminal_receipt() {
        let admission = Arc::new(MediaHandoffAdmission::default());
        assert!(admission.begin());
        let (reply, receipt) = std_mpsc::channel();
        let (done_tx, done_rx) = std_mpsc::channel();
        let caller = thread::spawn(move || {
            done_tx
                .send(admission.await_receipt(&receipt, Instant::now()))
                .expect("terminal result");
        });
        assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_err());
        reply
            .send(Err(WebRtcProviderError::TemporarilyUnavailable))
            .expect("terminal cancellation");
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(2)),
            Ok(Err(WebRtcProviderError::TemporarilyUnavailable))
        );
        caller.join().expect("authorization caller");
    }

    #[test]
    fn fanout_submits_other_device_before_waiting_for_blocked_receipt() {
        let (media_tx, mut media_rx) = tokio::sync::mpsc::channel(4);
        let (close_tx, _) = tokio::sync::broadcast::channel(4);
        let provider = LiveWebRtcProvider {
            command_tx: None,
            media_tx: Some(media_tx.clone()),
            audio_tx: Some(media_tx),
            close_tx,
            worker: None,
            shutdown: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            route_refresh_notify: Arc::new(tokio::sync::Notify::new()),
            request_timeout: Duration::from_secs(5),
            media_offer_cache: Mutex::new(HashMap::new()),
        };
        let offers = [
            (
                SessionId::from_opaque(OpaqueId::new("blocked-device").expect("id")),
                "blocked-offer".to_owned(),
            ),
            (
                SessionId::from_opaque(OpaqueId::new("healthy-device").expect("id")),
                "healthy-offer".to_owned(),
            ),
        ];
        let envelope = crate::e2ee_bridge::tests::envelope();
        let caller =
            thread::spawn(move || provider.send_e2ee_fanout_if_offers_match(&offers, &envelope));
        let Some(LiveWebRtcCommand::SendE2ee {
            reply: blocked,
            deadline: first_deadline,
            ..
        }) = media_rx.blocking_recv()
        else {
            panic!("first destination");
        };
        let Some(LiveWebRtcCommand::SendE2ee {
            reply: healthy,
            deadline: second_deadline,
            ..
        }) = media_rx.blocking_recv()
        else {
            panic!("second destination must be submitted before waiting");
        };
        assert_eq!(first_deadline, second_deadline);
        healthy.send(Ok(())).expect("healthy transport receipt");
        let results = caller.join().expect("bounded fanout");
        assert_eq!(
            results,
            vec![Err(WebRtcProviderError::TemporarilyUnavailable), Ok(())]
        );
        drop(blocked);
    }

    #[test]
    fn media_offer_lookup_is_reused_but_worker_fence_remains_required() {
        let cache = Mutex::new(HashMap::new());
        let lookups = std::sync::atomic::AtomicUsize::new(0);
        let get = || {
            cached_media_offer(&cache, "session-a", || {
                lookups.fetch_add(1, Ordering::Relaxed);
                Ok("offer-a".to_owned())
            })
        };
        assert_eq!(get(), Ok("offer-a".to_owned()));
        assert_eq!(get(), Ok("offer-a".to_owned()));
        assert_eq!(lookups.load(Ordering::Relaxed), 1);

        // An ICE restart invalidates the old attempt: the caller must never
        // reuse a cached offer ID after an explicit lifecycle transition.
        cache.lock().unwrap().remove("session-a");
        let refreshed = cached_media_offer(&cache, "session-a", || {
            lookups.fetch_add(1, Ordering::Relaxed);
            Ok("offer-b".to_owned())
        });
        assert_eq!(refreshed, Ok("offer-b".to_owned()));
        assert_eq!(lookups.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn media_offer_cache_never_accepts_empty_or_oversized_offer() {
        let cache = Mutex::new(HashMap::new());
        assert_eq!(
            cached_media_offer(&cache, "session-a", || Ok(String::new())),
            Err(WebRtcProviderError::SessionUnavailable)
        );
        assert_eq!(
            cached_media_offer(&cache, "session-a", || Ok("x".repeat(65))),
            Err(WebRtcProviderError::SessionUnavailable)
        );
        assert!(cache.lock().unwrap().is_empty());
    }

    #[test]
    fn failed_or_abandoned_ice_restart_must_retire_mutated_peer() {
        assert!(!restart_requires_peer_retirement(&Ok(()), false));
        assert!(restart_requires_peer_retirement::<()>(
            &Err(WebRtcProviderError::Conflict),
            false
        ));
        assert!(restart_requires_peer_retirement(&Ok(()), true));
        assert!(restart_requires_peer_retirement::<()>(
            &Err(WebRtcProviderError::TemporarilyUnavailable),
            true
        ));
    }

    #[test]
    fn turn_rest_credentials_are_short_lived_session_bound_and_redacted() {
        let session_id = SessionId::from_opaque(OpaqueId::new("session").expect("id"));
        let issuer = TurnRestCredentialIssuer::new(TurnRestSecret::from_bytes([7_u8; 32]));
        let first = issuer.issue(&session_id, 300, 1_000).expect("issue");
        let second = issuer.issue(&session_id, 300, 1_000).expect("issue");
        assert_eq!(first, second);
        assert_eq!(first.expires_at_unix_seconds, 1_300);
        assert_eq!(first.username, "1300:session");
        assert!(!first.credential.is_empty());
        let debug = format!("{first:?}");
        assert!(!debug.contains(&first.username));
        assert!(!debug.contains("session"));
        assert!(!debug.contains(&first.credential));
        assert!(!format!("{issuer:?}").contains("AAAAAAAA"));
        assert_eq!(
            issuer.issue(&session_id, MIN_TURN_CREDENTIAL_TTL_SECONDS - 1, 1_000),
            Err(TurnCredentialError::InvalidTtl)
        );
        assert_eq!(
            issuer.issue(&session_id, MAX_TURN_CREDENTIAL_TTL_SECONDS + 1, 1_000),
            Err(TurnCredentialError::InvalidTtl)
        );
    }

    #[test]
    fn turn_provider_rotation_changes_new_credentials_without_static_secret_fallback() {
        let provider = Arc::new(InMemorySecretProvider::default());
        let handle = SecretHandle {
            secret_id: OpaqueId::new("turn-root").expect("id"),
            purpose: SecretPurpose::TurnCredentials,
        };
        provider
            .provision(
                handle.clone(),
                SecretVersion {
                    version_id: OpaqueId::new("v1").expect("version"),
                    material: SecretMaterial::new(vec![b'A'; 32]).expect("secret"),
                },
            )
            .expect("provision");
        let issuer =
            TurnRestCredentialIssuer::with_secret_provider(provider.clone(), handle.clone())
                .expect("provider issuer");
        let session_id =
            SessionId::from_opaque(OpaqueId::new("provider-session").expect("session"));
        let first = issuer
            .issue(&session_id, 300, 1_000)
            .expect("v1 credential");

        provider
            .rotate(
                &handle,
                SecretVersion {
                    version_id: OpaqueId::new("v2").expect("version"),
                    material: SecretMaterial::new(vec![b'B'; 32]).expect("secret"),
                },
            )
            .expect("rotate");
        let second = issuer
            .issue(&session_id, 300, 1_000)
            .expect("v2 credential");

        assert_eq!(first.username, second.username);
        assert_ne!(first.credential, second.credential);
        assert!(!format!("{issuer:?}").contains("07070707"));
        assert!(matches!(
            TurnRestCredentialIssuer::with_secret_provider(
                provider,
                SecretHandle {
                    secret_id: OpaqueId::new("turn-root").expect("id"),
                    purpose: SecretPurpose::JoinSigning,
                },
            ),
            Err(TurnCredentialError::KeyUnavailable)
        ));
    }

    #[test]
    fn coturn_provider_material_uses_unambiguous_base64url_safe_alphabet() {
        assert_eq!(
            validate_coturn_rest_secret_material(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            Ok(())
        );
        assert_eq!(
            validate_coturn_rest_secret_material(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!"),
            Err(TurnCredentialError::KeyUnavailable)
        );
        assert_eq!(
            validate_coturn_rest_secret_material(b"short"),
            Err(TurnCredentialError::KeyUnavailable)
        );
    }

    #[test]
    fn turn_provider_rejects_non_textual_or_mixed_overlap_roots() {
        let provider = Arc::new(InMemorySecretProvider::default());
        let handle = SecretHandle {
            secret_id: OpaqueId::new("turn-portability").expect("id"),
            purpose: SecretPurpose::TurnCredentials,
        };
        provider
            .provision(
                handle.clone(),
                SecretVersion {
                    version_id: OpaqueId::new("binary").expect("version"),
                    material: SecretMaterial::new(vec![7_u8; 32]).expect("secret"),
                },
            )
            .expect("provision");
        assert!(matches!(
            TurnRestCredentialIssuer::with_secret_provider(provider.clone(), handle.clone()),
            Err(TurnCredentialError::KeyUnavailable)
        ));

        provider
            .rotate(
                &handle,
                SecretVersion {
                    version_id: OpaqueId::new("portable").expect("version"),
                    material: SecretMaterial::new(vec![b'C'; 32]).expect("secret"),
                },
            )
            .expect("rotate");
        assert!(matches!(
            TurnRestCredentialIssuer::with_secret_provider(provider, handle),
            Err(TurnCredentialError::KeyUnavailable)
        ));
    }

    #[test]
    fn expired_queued_create_cannot_leave_an_orphan_session() {
        let provider = LiveWebRtcProvider::new().expect("live provider");
        let session_id = SessionId::from_opaque(OpaqueId::new("expired-session").expect("id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .expect("expired deadline");
        let (reply_tx, reply_rx) = std_mpsc::channel();
        provider
            .command_tx
            .as_ref()
            .expect("command sender")
            .try_send(LiveWebRtcCommand::Create {
                config: config.clone(),
                deadline: expired,
                reply: reply_tx,
            })
            .expect("queue expired create");
        assert_eq!(
            reply_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("expired response"),
            Err(WebRtcProviderError::TemporarilyUnavailable)
        );

        let offer = provider.create_session(&config).expect("retry live offer");
        assert_eq!(offer.session_id, session_id);
        assert_eq!(provider.close_session(&session_id), Ok(()));
    }

    #[test]
    fn abandoned_create_reply_does_not_orphan_peer_or_block_reuse() {
        let provider = LiveWebRtcProvider::new().expect("live provider");
        let session_id = SessionId::from_opaque(OpaqueId::new("abandoned-create").expect("id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(LIVE_WEBRTC_REQUEST_TIMEOUT_SECONDS))
            .expect("future deadline");
        let (reply_tx, reply_rx) = std_mpsc::channel();
        drop(reply_rx);
        provider
            .command_tx
            .as_ref()
            .expect("command sender")
            .try_send(LiveWebRtcCommand::Create {
                config: config.clone(),
                deadline,
                reply: reply_tx,
            })
            .expect("queue abandoned create");
        // The worker serializes this query after Create and its close.
        assert_eq!(
            provider.session_offer_id(&session_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "abandoned successful offer must close before releasing its slot"
        );
        let replacement = provider.create_session(&config).expect("new owned offer");
        assert_eq!(replacement.session_id, session_id);
        assert_eq!(provider.close_session(&session_id), Ok(()));
    }

    #[test]
    fn abandoned_restart_reply_closes_changed_peer_before_reuse() {
        let provider = LiveWebRtcProvider::new().expect("live provider");
        let session_id = SessionId::from_opaque(OpaqueId::new("abandoned-restart").expect("id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        provider
            .create_session(&config)
            .expect("initial live offer");
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(LIVE_WEBRTC_REQUEST_TIMEOUT_SECONDS))
            .expect("future deadline");
        let (reply_tx, reply_rx) = std_mpsc::channel();
        drop(reply_rx);
        provider
            .command_tx
            .as_ref()
            .expect("command sender")
            .try_send(LiveWebRtcCommand::Restart {
                config: config.clone(),
                offer_id: None,
                deadline,
                reply: reply_tx,
            })
            .expect("queue abandoned restart");
        // The worker serializes this query after the restart and its cleanup.
        assert_eq!(
            provider.session_offer_id(&session_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "cancelled ICE restart must not retain a mutated live peer"
        );
        let replacement = provider.create_session(&config).expect("new owned offer");
        assert_eq!(replacement.session_id, session_id);
        assert_eq!(provider.close_session(&session_id), Ok(()));
    }

    #[test]
    fn reserved_control_queue_keeps_capacity_for_close() {
        let session_id = SessionId::from_opaque(OpaqueId::new("control-close-slot").expect("id"));
        let key = session_key(&session_id);
        let mut sessions = HashMap::new();
        let mut controls = HashMap::from([(key.clone(), std::collections::VecDeque::new())]);
        let (control_tx, _control_rx) = tokio::sync::mpsc::channel(1);
        let deadline = Instant::now() + Duration::from_secs(5);
        for _ in 0..LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY - 1 {
            let (reply, _receiver) = std_mpsc::channel();
            assert!(
                route_live_control(
                    LiveWebRtcCommand::GetOfferId {
                        session_id: session_id.clone(),
                        deadline,
                        reply,
                    },
                    &mut sessions,
                    &mut controls,
                    &control_tx,
                )
                .is_none()
            );
        }
        let (reply, receiver) = std_mpsc::channel();
        assert!(
            route_live_control(
                LiveWebRtcCommand::GetOfferId {
                    session_id: session_id.clone(),
                    deadline,
                    reply,
                },
                &mut sessions,
                &mut controls,
                &control_tx,
            )
            .is_none()
        );
        assert_eq!(
            receiver.try_recv(),
            Ok(Err(WebRtcProviderError::TemporarilyUnavailable))
        );
        let (reply, receiver) = std_mpsc::channel();
        assert!(
            route_live_control(
                LiveWebRtcCommand::Close {
                    session_id,
                    offer_id: None,
                    deadline,
                    reply,
                },
                &mut sessions,
                &mut controls,
                &control_tx,
            )
            .is_none()
        );
        let queue = controls.get(&key).expect("reserved session");
        assert_eq!(queue.len(), LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY);
        assert!(matches!(
            queue.back(),
            Some(LiveWebRtcCommand::Close { .. })
        ));
        assert!(matches!(
            receiver.try_recv(),
            Err(std_mpsc::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn busy_media_lane_is_session_local_and_close_waits_for_its_owner() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config_a = WebRtcSessionConfig {
            session_id: SessionId::from_opaque(OpaqueId::new("media-lane-a").expect("id")),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        let config_b = WebRtcSessionConfig {
            session_id: SessionId::from_opaque(OpaqueId::new("media-lane-b").expect("id")),
            ..config_a.clone()
        };
        let (ingress, _receiver) = tokio::sync::mpsc::channel(4);
        let (a, b) = tokio::join!(
            create_live_peer_connection(&config_a, Some(ingress.clone())),
            create_live_peer_connection(&config_b, Some(ingress)),
        );
        let (mut a, offer_a) = a.expect("peer A");
        let (mut b, offer_b) = b.expect("peer B");
        a.replace_offer(webrtc_offer_id(&offer_a.sdp));
        b.replace_offer(webrtc_offer_id(&offer_b.sdp));
        let key_a = session_key(&config_a.session_id);
        let key_b = session_key(&config_b.session_id);
        let held_a = a
            .try_begin_media_send(&a.offer_id, MediaKind::Video)
            .expect("lane A");
        assert!(matches!(
            a.try_begin_media_send(&a.offer_id, MediaKind::Video),
            Err(WebRtcProviderError::CapacityExceeded)
        ));
        assert!(matches!(
            a.try_begin_media_send("stale-offer", MediaKind::Video),
            Err(WebRtcProviderError::SessionUnavailable)
        ));
        let held_b = b
            .try_begin_media_send(&b.offer_id, MediaKind::Video)
            .expect("independent lane B");
        drop(held_b);
        let mut sessions = HashMap::from([(key_a.clone(), a), (key_b.clone(), b)]);
        let (reply, receiver) = std_mpsc::channel();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut close = Box::pin(handle_live_close(
            &mut sessions,
            config_a.session_id,
            None,
            deadline,
            reply,
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(5), &mut close)
                .await
                .is_err(),
            "close must not acknowledge while a media send holds the lane"
        );
        assert!(matches!(
            receiver.try_recv(),
            Err(std_mpsc::TryRecvError::Empty)
        ));
        drop(held_a);
        close.await;
        assert_eq!(receiver.try_recv(), Ok(Ok(())));
        assert!(!sessions.contains_key(&key_a));
        let b = sessions.get(&key_b).expect("peer B retained");
        assert!(
            b.try_begin_media_send(&b.offer_id, MediaKind::Video)
                .is_ok()
        );
        b.peer_connection.close().await.expect("close peer B");
    }

    #[test]
    fn shutdown_pending_peer_rejects_restart_and_remote_signaling() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        runtime.block_on(async {
            let session_id = SessionId::from_opaque(OpaqueId::new("shutdown-pending").expect("id"));
            let config = WebRtcSessionConfig {
                session_id: session_id.clone(),
                ice_servers: Vec::new(),
                ice_transport_policy: IceTransportPolicy::All,
                media_transport: WebRtcMediaTransport::DataChannel,
            };
            let (mut session, description) = create_live_peer_connection(&config, None)
                .await
                .expect("peer");
            session.mark_retiring(&session_key(&session_id));
            assert!(!session.permits_signaling_and_media());
            let key = session_key(&session_id);
            let mut sessions = HashMap::from([(key.clone(), session)]);
            let deadline = Instant::now() + Duration::from_secs(20);
            let (reply, receiver) = std_mpsc::channel();
            handle_live_restart(&mut sessions, config, None, deadline, reply).await;
            assert!(matches!(
                receiver.try_recv(),
                Ok(Err(WebRtcProviderError::SessionUnavailable))
            ));
            let (reply, receiver) = std_mpsc::channel();
            handle_live_remote_description(&mut sessions, description, None, deadline, reply).await;
            assert!(matches!(
                receiver.try_recv(),
                Ok(Err(WebRtcProviderError::SessionUnavailable))
            ));
            // Shutdown retries must still be allowed, even for a quarantined peer.
            let peer = &sessions.get(&key).expect("retained peer").peer_connection;
            peer.close().await.expect("close");
        });
    }

    #[test]
    fn expired_queued_close_still_retires_real_peer() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        runtime.block_on(async {
            let session_id = SessionId::from_opaque(OpaqueId::new("expired-close").expect("id"));
            let config = WebRtcSessionConfig {
                session_id: session_id.clone(),
                ice_servers: Vec::new(),
                ice_transport_policy: IceTransportPolicy::All,
                media_transport: WebRtcMediaTransport::DataChannel,
            };
            let (session, _) = create_live_peer_connection(&config, None)
                .await
                .expect("real peer");
            let mut sessions = HashMap::from([(session_key(&session_id), session)]);
            let expired = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("clock");
            let (reply, receiver) = std_mpsc::channel();
            handle_live_close(&mut sessions, session_id, None, expired, reply).await;
            assert_eq!(receiver.try_recv(), Ok(Ok(())));
            assert!(
                sessions.is_empty(),
                "a timed-out caller must not leave a revoked peer active"
            );
        });
    }

    #[test]
    fn failed_create_closes_real_peer_before_reporting_failure() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        runtime.block_on(async {
            let session_id =
                SessionId::from_opaque(OpaqueId::new("failed-create-peer").expect("id"));
            let config = WebRtcSessionConfig {
                session_id: session_id.clone(),
                ice_servers: Vec::new(),
                ice_transport_policy: IceTransportPolicy::All,
                media_transport: WebRtcMediaTransport::DataChannel,
            };
            let (mut session, _) = create_live_peer_connection(&config, None)
                .await
                .expect("real peer");
            session.mark_retiring(&session_key(&session_id));
            let failure = LiveWebRtcCreateFailure {
                error: WebRtcProviderError::Internal,
                retained_peer: Some(session),
            };
            let (reply, receiver) = std_mpsc::channel();
            let mut sessions = HashMap::new();
            retire_failed_live_create(&mut sessions, session_key(&session_id), failure, reply)
                .await;
            assert!(sessions.is_empty(), "confirmed close retires failed setup");
            assert_eq!(receiver.try_recv(), Ok(Err(WebRtcProviderError::Internal)));
        });
    }

    #[test]
    fn failed_peer_close_retains_handle_until_confirmed_retry() {
        let mut sessions = HashMap::from([("owned-session".to_owned(), 42_u8)]);
        assert_eq!(
            retire_peer_only_after_confirmed_close(
                &mut sessions,
                "owned-session",
                Err(WebRtcProviderError::Internal),
            ),
            Err(WebRtcProviderError::Internal)
        );
        assert_eq!(
            sessions.get("owned-session"),
            Some(&42),
            "failed close must not discard the only peer handle"
        );
        assert_eq!(
            retire_peer_only_after_confirmed_close(&mut sessions, "owned-session", Ok(())),
            Ok(())
        );
        assert!(
            !sessions.contains_key("owned-session"),
            "only confirmed close may release the transport slot"
        );
    }

    #[test]
    fn restart_failure_reply_waits_for_close_and_retains_failed_close_handle() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        runtime.block_on(async {
            let mut sessions = HashMap::from([("owned-session".to_owned(), 42_u8)]);
            let (reply, receiver) = std_mpsc::channel();
            let (close_sender, close_receiver) = tokio::sync::oneshot::channel::<()>();
            let mut completion = Box::pin(retire_restart_before_reporting_error(
                &mut sessions,
                "owned-session",
                async {
                    let _ = close_receiver.await;
                    Ok(())
                },
                reply,
                Err(WebRtcProviderError::Internal),
            ));
            assert!(
                tokio::time::timeout(Duration::from_millis(5), &mut completion)
                    .await
                    .is_err(),
                "the reply must wait for the pending peer close"
            );
            assert!(matches!(
                receiver.try_recv(),
                Err(std_mpsc::TryRecvError::Empty)
            ));
            close_sender.send(()).expect("release pending close");
            completion.await;
            assert!(sessions.is_empty(), "confirmed close retires the peer");
            assert_eq!(receiver.try_recv(), Ok(Err(WebRtcProviderError::Internal)));

            let mut failed = HashMap::from([("failed-close".to_owned(), 7_u8)]);
            let (reply, receiver) = std_mpsc::channel();
            retire_restart_before_reporting_error(
                &mut failed,
                "failed-close",
                async { Err(WebRtcProviderError::TemporarilyUnavailable) },
                reply,
                Err(WebRtcProviderError::Internal),
            )
            .await;
            assert_eq!(
                failed.get("failed-close"),
                Some(&7),
                "failed close must keep the transport handle for retry"
            );
            assert_eq!(receiver.try_recv(), Ok(Err(WebRtcProviderError::Internal)));
        });
    }

    #[test]
    fn expired_queued_close_retires_peer_even_after_deadline() {
        let provider = LiveWebRtcProvider::new().expect("live provider");
        let session_id = SessionId::from_opaque(OpaqueId::new("close-retry").expect("id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        let offer = provider.create_session(&config).expect("live offer");
        let offer_id = webrtc_offer_id(&offer.sdp);
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .expect("expired deadline");
        let (reply_tx, reply_rx) = std_mpsc::channel();
        provider
            .command_tx
            .as_ref()
            .expect("command sender")
            .try_send(LiveWebRtcCommand::Close {
                session_id: session_id.clone(),
                offer_id: Some(offer_id.clone()),
                deadline: expired,
                reply: reply_tx,
            })
            .expect("queue expired close");
        assert_eq!(
            reply_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("expired close response"),
            Ok(())
        );
        assert_eq!(
            provider.session_offer_id(&session_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "expired close must retire the peer instead of keeping media alive"
        );
        assert_eq!(
            provider.close_session_if_offer_matches(&session_id, &offer_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "a retired peer must not be resurrected by a retry"
        );
        assert_eq!(
            provider.close_session(&session_id),
            Err(WebRtcProviderError::SessionUnavailable)
        );
    }

    #[test]
    fn shutdown_flag_bypasses_buffered_commands() {
        let mut provider = LiveWebRtcProvider::new().expect("live provider");
        let sender = provider
            .command_tx
            .as_ref()
            .expect("command sender")
            .clone();
        let deadline = Instant::now()
            .checked_add(Duration::from_mins(1))
            .expect("future deadline");
        for index in 0..LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY {
            let (reply, _receiver) = std_mpsc::channel();
            let session_id =
                SessionId::from_opaque(OpaqueId::new(format!("queued-{index}")).expect("id"));
            match sender.try_send(LiveWebRtcCommand::Close {
                session_id,
                offer_id: None,
                deadline,
                reply,
            }) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => break,
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    panic!("worker closed unexpectedly")
                }
            }
        }
        provider.shutdown.store(true, Ordering::Release);
        provider.shutdown_notify.notify_one();
        provider.command_tx.take();
        let worker = provider.worker.take().expect("worker");
        let started = Instant::now();
        worker.join().expect("worker shutdown");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn live_provider_creates_audio_video_offer_and_closes_ephemeral_session() {
        let provider = LiveWebRtcProvider::new().expect("live provider");
        assert!(provider.is_available());
        let session_id = SessionId::from_opaque(OpaqueId::new("live-session").expect("id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        let offer = provider.create_session(&config).expect("live offer");
        assert_eq!(offer.session_id, session_id);
        assert_eq!(offer.sdp_type, ucr_model::WebRtcSdpType::Offer);
        assert!(offer.sdp.starts_with("v=0"));
        assert!(offer.sdp.contains("m=audio"));
        assert!(offer.sdp.contains("m=video"));
        let original_offer_id = webrtc_offer_id(&offer.sdp);
        assert_eq!(
            provider.close_session_if_offer_matches(&session_id, "old-attempt"),
            Err(WebRtcProviderError::SessionUnavailable)
        );
        assert_eq!(
            provider.create_session(&config),
            Err(WebRtcProviderError::Conflict),
            "stale close must preserve the current peer"
        );
        assert_eq!(
            provider.close_session_if_offer_matches(&session_id, &original_offer_id),
            Ok(())
        );
        let replacement = provider.create_session(&config).expect("replacement peer");
        assert_ne!(webrtc_offer_id(&replacement.sdp), original_offer_id);
        assert_eq!(
            provider.set_remote_description_if_offer_matches(&replacement, &original_offer_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "stale SDP cannot mutate the replacement peer"
        );
        let stale_ice = WebRtcIceCandidate {
            session_id: session_id.clone(),
            candidate: "candidate:1 1 udp 2122260223 192.0.2.1 54400 typ host".to_owned(),
            sdp_mid: Some("0".to_owned()),
            sdp_mline_index: Some(0),
        };
        assert_eq!(
            provider.add_remote_candidate_if_offer_matches(&stale_ice, &original_offer_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "stale ICE cannot mutate the replacement peer"
        );
        assert_eq!(
            provider.create_session(&config),
            Err(WebRtcProviderError::Conflict),
            "rejected stale SDP must preserve the replacement peer"
        );
        assert_eq!(
            provider.close_session_if_offer_matches(&session_id, &original_offer_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "late old close cannot delete replacement session"
        );
        assert_eq!(
            provider
                .close_session_if_offer_matches(&session_id, &webrtc_offer_id(&replacement.sdp)),
            Ok(())
        );
        assert_eq!(
            provider.close_session(&session_id),
            Err(WebRtcProviderError::SessionUnavailable)
        );
    }

    #[tokio::test]
    async fn live_provider_acknowledges_answer_when_initial_reply_was_lost() {
        let provider = LiveWebRtcProvider::new().expect("live provider");
        let session_id = SessionId::from_opaque(OpaqueId::new("answer-reply-lost").expect("id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        let offer = provider.create_session(&config).expect("live offer");
        let offer_id = webrtc_offer_id(&offer.sdp);
        let remote =
            create_live_peer_engine(&config, rtp_forward::AudioDownlinkFeedback::default())
                .await
                .expect("answer engine");
        set_engine_remote_description(&remote, &offer)
            .await
            .expect("apply offer");
        let answer = canonical_webrtc_description(&WebRtcSessionDescription {
            session_id: session_id.clone(),
            sdp_type: ucr_model::WebRtcSdpType::Answer,
            sdp: remote.create_answer(None).await.expect("answer SDP").sdp,
        })
        .expect("bounded answer");

        let (reply, receiver) = std_mpsc::channel();
        drop(receiver);
        provider
            .command_tx
            .as_ref()
            .expect("command sender")
            .try_send(LiveWebRtcCommand::SetRemoteDescription {
                description: answer.clone(),
                offer_id: Some(offer_id.clone()),
                deadline: Instant::now() + Duration::from_secs(5),
                reply,
            })
            .expect("queue answer with dropped reply");
        assert_eq!(
            provider.set_remote_description_if_offer_matches(&answer, &offer_id),
            Ok(())
        );
        let updated = provider
            .restart_session_if_offer_matches(&config, &offer_id)
            .expect("new offer");
        assert_ne!(webrtc_offer_id(&updated.sdp), offer_id);
        assert_eq!(
            provider.set_remote_description_if_offer_matches(&answer, &offer_id),
            Err(WebRtcProviderError::SessionUnavailable)
        );
        assert_eq!(provider.close_session(&session_id), Ok(()));
        assert_eq!(
            provider.set_remote_description_if_offer_matches(&answer, &offer_id),
            Err(WebRtcProviderError::SessionUnavailable)
        );
        remote.close().await.expect("close remote");
    }

    #[test]
    fn live_provider_ice_restart_preserves_session_and_emits_fresh_offer() {
        let provider = LiveWebRtcProvider::new().expect("live provider");
        let session_id = SessionId::from_opaque(OpaqueId::new("restart-session").expect("id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        let initial = provider.create_session(&config).expect("initial offer");
        let offer_id = provider
            .session_offer_id(&session_id)
            .expect("original offer ID");
        assert_eq!(offer_id, webrtc_offer_id(&initial.sdp));
        let restarted = provider
            .restart_session_if_offer_matches(&config, &offer_id)
            .expect("restart offer");
        assert_eq!(restarted.session_id, session_id);
        assert_eq!(restarted.sdp_type, ucr_model::WebRtcSdpType::Offer);
        assert!(restarted.sdp.starts_with("v=0"));
        assert_ne!(initial.sdp, restarted.sdp);
        let restarted_offer_id = webrtc_offer_id(&restarted.sdp);
        assert_ne!(offer_id, restarted_offer_id);
        assert_eq!(
            provider.restart_session_if_offer_matches(&config, &offer_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "a delayed duplicate must not restart or retire the newer transport"
        );
        assert_eq!(
            provider.session_offer_id(&session_id),
            Ok(restarted_offer_id.clone()),
            "successful ICE restart must rotate the offer fence"
        );
        let stale_ice = WebRtcIceCandidate {
            session_id: session_id.clone(),
            candidate: "candidate:1 1 udp 2122260223 192.0.2.1 54400 typ host".to_owned(),
            sdp_mid: Some("0".to_owned()),
            sdp_mline_index: Some(0),
        };
        assert_eq!(
            provider.add_remote_candidate_if_offer_matches(&stale_ice, &offer_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "pre-restart ICE must not mutate the restarted peer"
        );
        assert_eq!(
            provider.close_session_if_offer_matches(&session_id, &offer_id),
            Err(WebRtcProviderError::SessionUnavailable),
            "late pre-restart close must not retire the new offer"
        );
        assert_eq!(
            provider.close_session_if_offer_matches(&session_id, &restarted_offer_id),
            Ok(())
        );
    }

    #[test]
    fn session_config_factory_issues_fresh_session_bound_turn_credentials() {
        let factory = WebRtcSessionConfigFactory::new(
            vec!["stun:stun.example.test:3478".to_owned()],
            vec!["turns:turn.example.test:5349?transport=tcp".to_owned()],
            Some(TurnRestCredentialIssuer::new(TurnRestSecret::from_bytes(
                [9_u8; 32],
            ))),
            300,
            IceTransportPolicy::RelayOnly,
        )
        .expect("factory");
        let first_session =
            SessionId::from_opaque(OpaqueId::new("session-a").expect("first session"));
        let second_session =
            SessionId::from_opaque(OpaqueId::new("session-b").expect("second session"));
        let first = factory
            .session_config(&first_session, 1_000)
            .expect("first config");
        let second = factory
            .session_config(&second_session, 1_000)
            .expect("second config");
        assert_eq!(first.ice_servers.len(), 2);
        assert_eq!(first.ice_transport_policy, IceTransportPolicy::RelayOnly);
        assert_eq!(first.ice_servers[0].username, None);
        assert_ne!(
            first.ice_servers[1].username,
            second.ice_servers[1].username
        );
        assert_ne!(
            first.ice_servers[1].credential,
            second.ice_servers[1].credential
        );
        assert!(!format!("{factory:?}").contains("09090909"));
    }

    #[test]
    fn turn_udp_urls_gain_tcp_fallback_on_the_same_host() {
        let expanded = expand_turn_transport_fallbacks(vec![
            "stun:stun.example.test:3478".to_owned(),
            "turn:turn.example.test:3478?transport=udp".to_owned(),
        ]);
        assert_eq!(
            expanded,
            vec![
                "stun:stun.example.test:3478".to_owned(),
                "turn:turn.example.test:3478?transport=udp".to_owned(),
                "turn:turn.example.test:3478?transport=tcp".to_owned(),
            ]
        );
        let already_tcp = expand_turn_transport_fallbacks(vec![
            "turn:turn.example.test:3478?transport=tcp".to_owned(),
            "turns:turn.example.test:443?transport=tcp".to_owned(),
        ]);
        assert_eq!(already_tcp.len(), 2, "do not invent TURNS or duplicate TCP");
        assert!(already_tcp.iter().all(|url| !url.contains("transport=udp")));
    }

    #[test]
    fn turn_credentials_never_outlive_authenticated_realtime_session() {
        let factory = WebRtcSessionConfigFactory::new(
            Vec::new(),
            vec!["turn:turn.example.test:3478?transport=udp".to_owned()],
            Some(TurnRestCredentialIssuer::new(TurnRestSecret::from_bytes(
                [7_u8; 32],
            ))),
            300,
            IceTransportPolicy::All,
        )
        .expect("factory");
        let session = SessionId::from_opaque(OpaqueId::new("bounded-session").expect("session"));
        let config = factory
            .session_config_until(&session, 1_000, 1_090)
            .expect("bounded config");
        assert_eq!(
            config.ice_servers[0].username.as_deref(),
            Some("1090:bounded-session")
        );
        assert_eq!(
            factory.session_config_until(&session, 1_000, 1_020),
            Err(WebRtcProviderError::TemporarilyUnavailable)
        );
    }

    #[test]
    fn prepared_provider_is_truthful_and_never_claims_live_transport() {
        let provider = PreparedWebRtcProvider;
        let capabilities = provider.current_capabilities();
        assert!(capabilities.iter().any(|capability| {
            capability.id == WEBRTC_BROWSER_CAPABILITY
                && capability.maturity == CapabilityMaturity::Prepared
        }));
        let config = WebRtcSessionConfig {
            session_id: SessionId::from_opaque(OpaqueId::new("session").expect("id")),
            ice_servers: vec![IceServerConfig {
                urls: vec!["stun:stun.example.test:3478".to_owned()],
                username: None,
                credential: None,
                credential_type: IceCredentialType::Password,
            }],
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::DataChannel,
        };
        assert_eq!(
            provider.create_session(&config),
            Err(WebRtcProviderError::TemporarilyUnavailable)
        );
    }
    #[test]
    fn worker_teardown_bounds_stalled_control_and_rejects_queued_commands() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut sessions = HashMap::new();
            let mut pending = HashMap::new();
            let mut controls = HashMap::new();
            let (reply_tx, reply_rx) = std_mpsc::channel();
            let sid = SessionId::from_opaque(OpaqueId::new("stalled-session").unwrap());
            let mut queue = std::collections::VecDeque::new();
            queue.push_back(LiveWebRtcCommand::GetOfferId {
                session_id: sid,
                deadline: Instant::now() + Duration::from_secs(5),
                reply: reply_tx,
            });
            controls.insert("stalled-session".to_owned(), queue);
            let (_control_tx, mut control_rx) = tokio::sync::mpsc::channel(4);
            let (_completed_tx, mut completed_rx) = tokio::sync::mpsc::channel(4);
            let started = Instant::now();
            teardown_live_webrtc_worker(
                &mut sessions,
                &mut pending,
                &mut controls,
                std::collections::VecDeque::new(),
                &mut control_rx,
                &mut completed_rx,
                Duration::from_millis(50),
            )
            .await;
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "stalled control teardown must exit promptly"
            );
            assert!(controls.is_empty());
            assert_eq!(
                reply_rx.recv().unwrap(),
                Err(WebRtcProviderError::TemporarilyUnavailable)
            );
        });
    }
}
