#![forbid(unsafe_code)]

use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
    header::{
        ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
        AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN, VARY,
    },
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_stream::{StreamExt, wrappers::ReceiverStream};
use tonic::{Request as GrpcRequest, metadata::MetadataValue, transport::Channel};
use ucr_api_grpc::pb;

const DEFAULT_BIND: &str = "127.0.0.1:8080";
const DEFAULT_UPSTREAM: &str = "http://127.0.0.1:50051";
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_ROOM_PROXY_BODY_BYTES: usize = 12 * 1024;
const MAX_ROOM_PROXY_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_VIEWING_BYTES: usize = 32 * 1024 * 1024;
const ROOM_PROXY_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_BEARER_BYTES: usize = 4096;
mod standby;

const MAX_SIGNALING_SDP_BYTES: usize = 256 * 1024;
const MAX_SIGNALING_ICE_CANDIDATE_BYTES: usize = 4096;
const MAX_SIGNALING_ICE_MID_BYTES: usize = 256;
const DENOISE_JS: &str = include_str!("../static/audio_denoise.js");
const DENOISE_WORKLET_JS: &str = include_str!("../static/audio_denoise_worklet.js");
const RNNOISE_WASM: &[u8] = include_bytes!("../static/rnnoise.wasm");
#[cfg(not(feature = "field-trace"))]
const MEDIA_ARBITER_JS: &str = include_str!("../static/media_arbiter.js");
#[cfg(feature = "field-trace")]
const MEDIA_ARBITER_JS: &str =
    include_str!(concat!(env!("OUT_DIR"), "/field-trace/media_arbiter.js"));
#[cfg(not(feature = "field-trace"))]
const MEDIA_APPLIER_JS: &str = include_str!("../static/media_applier.js");
#[cfg(feature = "field-trace")]
const MEDIA_APPLIER_JS: &str =
    include_str!(concat!(env!("OUT_DIR"), "/field-trace/media_applier.js"));
#[cfg(not(feature = "field-trace"))]
const VIDEO_CONTROLLER_JS: &str = include_str!("../static/video_controller.js");
#[cfg(feature = "field-trace")]
const VIDEO_CONTROLLER_JS: &str =
    include_str!(concat!(env!("OUT_DIR"), "/field-trace/video_controller.js"));
#[cfg(not(feature = "field-trace"))]
const RECOVERY_CONTROLLER_JS: &str = include_str!("../static/recovery_controller.js");
#[cfg(feature = "field-trace")]
const RECOVERY_CONTROLLER_JS: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/field-trace/recovery_controller.js"
));
const RTP_STATS_SCOPE_JS: &str = include_str!("../static/rtp_stats_scope.js");
const PEER_STATS_READER_JS: &str = include_str!("../static/peer_stats_reader.js");
const AUDIO_PLAYOUT_OBSERVER_JS: &str = include_str!("../static/audio_playout_observer.js");
const TRANSPORT_LEG_OWNER_JS: &str = include_str!("../static/transport_leg_owner.js");
#[cfg(not(feature = "field-trace"))]
const STANDBY_TRANSPORT_JS: &str = include_str!("../static/standby_transport.js");
#[cfg(feature = "field-trace")]
const STANDBY_TRANSPORT_JS: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/field-trace/standby_transport.js"
));
const WEBCODECS_PIPELINE_JS: &str = include_str!("../static/webcodecs_pipeline.js");
#[cfg(not(feature = "field-trace"))]
const MEDIA_DIAGNOSTICS_JS: &str = include_str!("../static/media_diagnostics.js");
#[cfg(feature = "field-trace")]
const MEDIA_DIAGNOSTICS_JS: &str = include_str!(concat!(
    env!("OUT_DIR"),
    "/field-trace/media_diagnostics.js"
));
#[cfg(not(feature = "field-trace"))]
const WEBRTC_SESSION_JS: &str = include_str!("../static/webrtc_session.js");
#[cfg(feature = "field-trace")]
const WEBRTC_SESSION_JS: &str =
    include_str!(concat!(env!("OUT_DIR"), "/field-trace/webrtc_session.js"));
#[cfg(not(feature = "field-trace"))]
const CLIENT_JS: &str = include_str!("../static/client.js");
#[cfg(feature = "field-trace")]
const CLIENT_JS: &str = include_str!(concat!(env!("OUT_DIR"), "/field-trace/client.js"));
#[cfg(not(feature = "field-trace"))]
const CLIENT_HTML: &str = include_str!("../static/client.html");
#[cfg(feature = "field-trace")]
const CLIENT_HTML: &str = include_str!(concat!(env!("OUT_DIR"), "/field-trace/client.html"));
const FIRST_PARTY_START_HTML: &str = include_str!("../static/start.html");
const FIRST_PARTY_START_JS: &str = include_str!("../static/start.js");
const FIRST_PARTY_PHONEBOOK_JS: &str = include_str!("../static/phonebook.js");
const FIRST_PARTY_BRIDGES_JS: &str = include_str!("../static/bridges.js");
const FIRST_PARTY_CONSUMER_ACTIONS_JS: &str = include_str!("../static/consumer-actions.js");
const FIRST_PARTY_READINESS_JS: &str = include_str!("../static/readiness.js");
const MOBILE_BROWSER_PROBE_JS: &str = include_str!("../static/mobile-browser-probe.js");

// Generated endpoint-only public code: no secrets, grants or MLS state in these
// artifacts. The gateway serves only an explicit allowlist, never a directory.
const REFERENCE_MEDIA_ASSETS: [(&str, &str, &str); 3] = [
    (
        "/endpoint-media/reference_browser_media_installer.js",
        "endpoint-media/reference_browser_media_installer.js",
        "text/javascript; charset=utf-8",
    ),
    (
        "/endpoint-wasm/ucr_endpoint_wasm.js",
        "endpoint-wasm/ucr_endpoint_wasm.js",
        "text/javascript; charset=utf-8",
    ),
    (
        "/endpoint-wasm/ucr_endpoint_wasm_bg.wasm",
        "endpoint-wasm/ucr_endpoint_wasm_bg.wasm",
        "application/wasm",
    ),
];

type HttpBody = UnsyncBoxBody<Bytes, Infallible>;
type HttpResponse = Response<HttpBody>;

#[derive(Debug, Clone, Copy)]
struct GatewayFailure {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl GatewayFailure {
    const fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
        }
    }

    fn into_response(self) -> HttpResponse {
        api_error(self.status, self.code, self.message)
    }
}

#[derive(Clone, Debug)]
struct AppState {
    upstream: Channel,
    allowed_origins: Vec<String>,
    room_api: SocketAddr,
    first_party_api: Option<SocketAddr>,
}

#[derive(Debug, Deserialize)]
struct SessionRequest {
    #[serde(rename = "tenant_id")]
    tenant: String,
    #[serde(rename = "namespace_id")]
    namespace: Option<String>,
    #[serde(rename = "call_id")]
    call: String,
    #[serde(rename = "session_id")]
    session: String,
}

#[derive(Debug, Deserialize)]
struct WebRtcOfferRequest {
    #[serde(flatten)]
    session: SessionRequest,
    offer_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LeaveRequest {
    #[serde(flatten)]
    session: SessionRequest,
    expected_session_sequence: u64,
}

#[derive(Debug, Deserialize)]
struct HeartbeatRequest {
    #[serde(flatten)]
    session: SessionRequest,
    expected_session_sequence: u64,
}

#[derive(Debug, Deserialize)]
struct RaisedHandRequest {
    #[serde(flatten)]
    session: SessionRequest,
    raised: bool,
}

#[derive(Debug, Deserialize)]
struct PublishReactionRequest {
    #[serde(flatten)]
    session: SessionRequest,
    reaction: String,
}

#[derive(Debug, Deserialize)]
struct ListReactionsRequest {
    #[serde(flatten)]
    session: SessionRequest,
    after_sequence: u64,
    max_items: u32,
}

#[derive(Debug, Serialize)]
struct ReactionResponse {
    sequence: u64,
    participant_id_b64: String,
    reaction: String,
}

#[derive(Debug, Serialize)]
struct ReactionListResponse {
    ok: bool,
    reactions: Vec<ReactionResponse>,
}

#[derive(Debug, Serialize)]
struct ReactionReceiptResponse {
    ok: bool,
    sequence: u64,
}

#[derive(Debug, Serialize)]
struct ReceiveRosterSourceResponse {
    source_id: String,
    source_kind: i32,
}

#[derive(Debug, Serialize)]
struct ReceiveRosterResponse {
    ok: bool,
    call_revision: u64,
    sources: Vec<ReceiveRosterSourceResponse>,
}

#[derive(Debug, Deserialize)]
struct BrowserMediaSubscription {
    source_id: String,
    source_kind: i32,
    media_kind: i32,
    stream_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SetMediaSubscriptionsRequest {
    #[serde(flatten)]
    session: SessionRequest,
    subscriptions: Vec<BrowserMediaSubscription>,
}

#[derive(Debug, Deserialize)]
struct AdaptiveMediaRequest {
    #[serde(flatten)]
    session: SessionRequest,
    estimated_bandwidth_bps: u64,
    packet_loss_basis_points: u32,
    jitter_ms: u32,
    rtt_ms: u32,
    cpu_utilization_percent: u32,
    gpu_utilization_percent: Option<u32>,
    battery_percent: u32,
    external_power: bool,
    thermal_state: String,
}

#[derive(Debug, Serialize)]
struct AdaptiveVideoResponse {
    codec_capability_id: String,
    width: u32,
    height: u32,
    frame_rate: u32,
    target_bitrate_bps: u32,
}

#[derive(Debug, Serialize)]
struct AdaptiveMediaResponse {
    ok: bool,
    stage: String,
    changed: bool,
    requires_media_renegotiation: bool,
    video: Option<AdaptiveVideoResponse>,
    opus_target_bitrate_bps: Option<u32>,
    deferred_fallbacks: Vec<String>,
    pressures: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AudioLevelRequest {
    #[serde(flatten)]
    session: SessionRequest,
    level: u32,
}

#[derive(Debug, Serialize)]
struct ActiveSpeakerResponse {
    ok: bool,
    participant_id_b64: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SendChatMessageRequest {
    #[serde(flatten)]
    session: SessionRequest,
    message_id: String,
    created_at_unix_ms: i64,
    correlation_id: String,
    idempotency_key: Option<String>,
    content: String,
}

#[derive(Debug, Deserialize)]
struct GetChatMessageRequest {
    #[serde(flatten)]
    session: SessionRequest,
    message_id: String,
}

#[derive(Debug, Serialize)]
struct ChatMessageReceiptResponse {
    ok: bool,
    message_id: String,
}

#[derive(Debug, Serialize)]
struct ChatMessageResponse {
    ok: bool,
    message_id: String,
    author_id_b64: String,
    author_kind: i32,
    created_at_unix_ms: i64,
    logical_order: u64,
    content: String,
}

#[derive(Debug, Deserialize)]
struct ListChatMessagesRequest {
    #[serde(flatten)]
    session: SessionRequest,
    after_sequence: u64,
    max_items: u32,
}

#[derive(Debug, Serialize)]
struct SequencedChatMessageResponse {
    sequence: u64,
    message_id: String,
    author_id_b64: String,
    author_kind: i32,
    created_at_unix_ms: i64,
    logical_order: u64,
    content: String,
}

#[derive(Debug, Serialize)]
struct ChatMessageListResponse {
    ok: bool,
    messages: Vec<SequencedChatMessageResponse>,
    next_sequence: u64,
}

#[derive(Debug, Deserialize)]
struct PublishRequest {
    #[serde(flatten)]
    session: SessionRequest,
    envelope_base64: String,
}

#[derive(Debug, Deserialize)]
struct WebRtcRemoteDescriptionRequest {
    #[serde(flatten)]
    session: SessionRequest,
    offer_id: Option<String>,
    sdp_type: String,
    sdp: String,
}

#[derive(Debug, Deserialize)]
struct WebRtcIceCandidateRequest {
    #[serde(flatten)]
    session: SessionRequest,
    offer_id: Option<String>,
    candidate: String,
    sdp_mid: Option<String>,
    sdp_mline_index: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct MlsKeyPackageRequest {
    tenant_id: String,
    namespace_id: Option<String>,
    call_id: String,
    session_id: String,
    key_package_base64: String,
}

#[derive(Debug, Serialize)]
struct TrustedDeviceKeyResponse {
    device_id: String,
    key_id: String,
    public_key_base64: String,
}

#[derive(Debug, Serialize)]
struct MlsAdmissionContextResponse {
    ok: bool,
    group_id: String,
    endpoint_state_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    media_negotiation_ref: Option<String>,
    media_negotiation_generation: u64,
    group_crypto_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_crypto_state_ref: Option<String>,
    trusted_device_keys: Vec<TrustedDeviceKeyResponse>,
}

#[derive(Debug, Serialize)]
struct MlsCryptoStateResponse {
    crypto_epoch: u64,
    crypto_state_ref: String,
}

#[derive(Debug, Serialize)]
struct MlsBootstrapCommitResponse {
    commit_base64: String,
    next_crypto_state: MlsCryptoStateResponse,
}

#[derive(Debug, Serialize)]
struct MlsBootstrapResponse {
    ok: bool,
    group_id: String,
    welcome_base64: String,
    welcome_crypto_state: MlsCryptoStateResponse,
    subsequent_commits: Vec<MlsBootstrapCommitResponse>,
    current_crypto_state: MlsCryptoStateResponse,
}

#[derive(Debug, Serialize)]
struct WebRtcIceServerResponse {
    urls: Vec<String>,
    username: Option<String>,
    credential: Option<String>,
}

#[derive(Debug, Serialize)]
struct WebRtcOfferResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    offer_id: Option<String>,
    code: &'static str,
    message: &'static str,
    sdp_type: &'static str,
    sdp: String,
    ice_servers: Vec<WebRtcIceServerResponse>,
}

#[derive(Debug, Serialize)]
struct BrowserMediaPolicyResponse {
    #[serde(rename = "publish_audio_allowed")]
    audio: Option<bool>,
    #[serde(rename = "publish_camera_allowed")]
    camera: Option<bool>,
    #[serde(rename = "screen_share_allowed")]
    screen_share: Option<bool>,
}

impl From<pb::RealtimeMediaPolicy> for BrowserMediaPolicyResponse {
    fn from(value: pb::RealtimeMediaPolicy) -> Self {
        Self {
            audio: value.publish_audio_allowed,
            camera: value.publish_camera_allowed,
            screen_share: value.screen_share_allowed,
        }
    }
}

#[derive(Default)]
struct RealtimeResponseState {
    admission_state: Option<&'static str>,
    media_policy: Option<BrowserMediaPolicyResponse>,
    session_sequence: Option<u64>,
}

#[derive(Debug, Serialize)]
struct ApiResponse {
    ok: bool,
    code: &'static str,
    message: String,
    expires_at_unix_ms: Option<i64>,
    heartbeat_interval_ms: Option<u64>,
    accepted_recipient_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admission_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    media_policy: Option<BrowserMediaPolicyResponse>,
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("ucr-realtime-web: {error}");
        std::process::exit(2);
    }
}

async fn run() -> Result<(), String> {
    // Diagnostic assets are opt-in, never a default production artifact.
    #[cfg(feature = "field-trace")]
    if std::env::var("UCR_ENABLE_FIELD_TRACE_TEST").as_deref() != Ok("1") {
        return Err(
            "test-only field-trace build requires UCR_ENABLE_FIELD_TRACE_TEST=1".to_owned(),
        );
    }
    #[cfg(feature = "field-trace")]
    if FIELD_TRACE_NATIVE_BUNDLE_SHA != "none"
        && (std::env::var_os("UCR_REALTIME_WEB_ASSET_DIR").is_none()
            || std::env::var_os("UCR_REALTIME_WEB_RELEASE_MANIFEST").is_none()
            || std::env::var_os("UCR_REALTIME_WEB_EXPECTED_SOURCE_SHA").is_none()
            || !browser_media_assets_present())
    {
        return Err(
            "native field-trace requires exact isolated SDK/WASM assets and test manifest"
                .to_owned(),
        );
    }
    let bind: SocketAddr = std::env::var("UCR_REALTIME_WEB_BIND")
        .unwrap_or_else(|_| DEFAULT_BIND.to_owned())
        .parse()
        .map_err(|error| format!("invalid UCR_REALTIME_WEB_BIND: {error}"))?;
    validate_loopback_bind(bind)?;

    let upstream =
        std::env::var("UCR_REALTIME_GRPC_UPSTREAM").unwrap_or_else(|_| DEFAULT_UPSTREAM.to_owned());
    let channel = Channel::from_shared(upstream)
        .map_err(|error| format!("invalid realtime upstream URI: {error}"))?
        .connect()
        .await
        .map_err(|error| format!("connect realtime upstream: {error}"))?;
    let allowed_origins_raw = std::env::var("UCR_REALTIME_ALLOWED_ORIGINS").unwrap_or_default();
    let allowed_origins = parse_allowed_origins(&allowed_origins_raw)?;
    let state = AppState {
        upstream: channel,
        allowed_origins,
        room_api: room_api_socket()?,
        first_party_api: first_party_socket()?,
    };

    let listener = TcpListener::bind(bind)
        .await
        .map_err(|error| format!("bind browser gateway: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("resolve browser gateway: {error}"))?;
    println!("UCR_REALTIME_WEB_READY endpoint=http://{address} tls_edge=required");

    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|error| format!("accept browser gateway connection: {error}"))?;
        // The HTTPS edge speaks HTTP/2 here: concurrent call-setup responses
        // are separate frame writes. Nagle would hold every second write for
        // the edge's delayed ACK (~40 ms Linux, up to 200 ms Windows).
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let connection_state = state.clone();
        tokio::spawn(async move {
            let service =
                service_fn(move |request| handle_request(request, connection_state.clone()));
            let builder = auto::Builder::new(TokioExecutor::new());
            if let Err(error) = builder.serve_connection(io, service).await {
                eprintln!("ucr-realtime-web: connection closed: {error}");
            }
        });
    }
}

fn validate_loopback_bind(bind: SocketAddr) -> Result<(), String> {
    if bind.ip().is_loopback() {
        Ok(())
    } else {
        Err(
            "browser gateway requires a loopback bind; publish it only through a trusted HTTPS reverse proxy"
                .to_owned(),
        )
    }
}

// The canonical first-party Identity/Device/Call owner remains in ucr-runtime.
// This gateway only forwards its exact namespace to a loopback BFF. Deploy
// the browser gateway behind a trusted HTTPS edge: Secure session cookies
// must never be exposed through a public plaintext listener.
fn first_party_socket() -> Result<Option<SocketAddr>, String> {
    let Ok(value) = std::env::var("UCR_FIRST_PARTY_UPSTREAM") else {
        return Ok(None);
    };
    parse_first_party_upstream(&value).map(Some)
}

fn parse_first_party_upstream(value: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = value
        .parse()
        .map_err(|_| "invalid UCR_FIRST_PARTY_UPSTREAM")?;
    if !addr.ip().is_loopback() {
        return Err("first-party upstream must be loopback".into());
    }
    Ok(addr)
}

async fn proxy_first_party(
    request: Request<Incoming>,
    upstream: Option<SocketAddr>,
) -> HttpResponse {
    let Some(upstream) = upstream else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "first_party_unconfigured",
            "First-party Identity/Device/Call server is not connected",
        );
    };
    if request.method() != Method::GET && request.method() != Method::POST {
        return api_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "first-party method denied",
        );
    }
    if request.uri().query().is_some() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "query_denied",
            "first-party query strings are not supported",
        );
    }
    match tokio::time::timeout(ROOM_PROXY_TIMEOUT, forward_first_party(request, upstream)).await {
        Ok(Ok(response)) => response,
        Ok(Err(())) => api_error(
            StatusCode::BAD_GATEWAY,
            "first_party_unreachable",
            "first-party BFF did not answer",
        ),
        Err(_) => api_error(
            StatusCode::GATEWAY_TIMEOUT,
            "first_party_timeout",
            "first-party BFF timed out",
        ),
    }
}

async fn collect_first_party_bounded<B>(mut body: B, limit: usize) -> Result<Bytes, StatusCode>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let mut collected = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if data.len() > limit.saturating_sub(collected.len()) {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            collected.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(collected))
}

async fn forward_first_party(
    request: Request<Incoming>,
    upstream: SocketAddr,
) -> Result<HttpResponse, ()> {
    use hyper::client::conn::http1;
    let (parts, body) = request.into_parts();
    let data = match collect_first_party_bounded(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(data) => data,
        Err(status) => {
            return Ok(api_error(
                status,
                "first_party_body_rejected",
                "first-party request body exceeds limit or is invalid",
            ));
        }
    };
    let stream = TcpStream::connect(upstream).await.map_err(|_| ())?;
    // Interactive request/response hop: never wait for a delayed ACK.
    let _ = stream.set_nodelay(true);
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| ())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut builder = Request::builder()
        .method(parts.method)
        .uri(parts.uri.path());
    // Forward only the headers required by first-party CSRF, request encoding
    // and HttpOnly session authentication. Never forward untrusted routing headers.
    for header in [
        ORIGIN,
        CONTENT_TYPE,
        hyper::header::COOKIE,
        hyper::header::ACCEPT,
    ] {
        if let Some(value) = parts.headers.get(&header) {
            builder = builder.header(header, value);
        }
    }
    if let Some(value) = parts.headers.get("X-UCR-First-Party-Request") {
        builder = builder.header("X-UCR-First-Party-Request", value);
    }
    let outgoing = builder
        .header(HOST, upstream.to_string())
        .body(Full::new(data))
        .map_err(|_| ())?;
    let response = sender.send_request(outgoing).await.map_err(|_| ())?;
    let status = response.status();
    let headers = response.headers().clone();
    let data = collect_first_party_bounded(response.into_body(), MAX_REQUEST_BODY_BYTES)
        .await
        .map_err(|_| ())?;
    let mut builder = Response::builder()
        .status(status)
        .header(CACHE_CONTROL, "no-store");
    for header in [CONTENT_TYPE, hyper::header::SET_COOKIE] {
        for value in headers.get_all(&header) {
            builder = builder.header(&header, value);
        }
    }
    builder.body(full_body(data)).map_err(|_| ())
}

// Opening a TCP port is not proof that the BFF is alive: require an actual
// HTTP 200 from the scoped bootstrap endpoint before reporting readiness.
async fn first_party_bootstrap_ready(bff: SocketAddr) -> Result<bool, ()> {
    use hyper::client::conn::http1;
    let stream = TcpStream::connect(bff).await.map_err(|_| ())?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| ())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::GET)
        .uri("/v1/first-party/bootstrap")
        .header(HOST, bff.to_string())
        .body(Full::new(Bytes::new()))
        .map_err(|_| ())?;
    let response = sender.send_request(request).await.map_err(|_| ())?;
    Ok(response.status() == StatusCode::OK)
}

async fn browser_ready_response(state: &AppState) -> HttpResponse {
    if !browser_media_assets_present() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "endpoint_media_asset_missing",
            "Build the pinned endpoint WASM and browser installer before making calls",
        );
    }
    let Some(bff) = state.first_party_api else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "first_party_unconfigured",
            "Set UCR_FIRST_PARTY_UPSTREAM to the canonical loopback BFF",
        );
    };
    if !matches!(
        tokio::time::timeout(Duration::from_secs(2), first_party_bootstrap_ready(bff)).await,
        Ok(Ok(true))
    ) {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "first_party_unreachable",
            "The canonical first-party BFF is unreachable or self-service registration is unconfigured",
        );
    }
    text_response(StatusCode::OK, "ready")
}

fn static_script_response(source: &'static str) -> HttpResponse {
    javascript_response(source, "text/javascript; charset=utf-8")
}

fn client_script_response(source: &'static str) -> HttpResponse {
    javascript_response(source, "application/javascript; charset=utf-8")
}

fn javascript_response(source: &'static str, mime: &'static str) -> HttpResponse {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, mime)
        .header(CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .body(full_body(Bytes::from_static(source.as_bytes())))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

/// Browsers request it on every page; a 405 was logged as a load error.
fn favicon_response() -> HttpResponse {
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(CACHE_CONTROL, "public, max-age=86400")
        .body(full_body(Bytes::new()))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}

fn first_party_readiness_js_response() -> HttpResponse {
    static_script_response(FIRST_PARTY_READINESS_JS)
}

fn mobile_browser_probe_js_response() -> HttpResponse {
    static_script_response(MOBILE_BROWSER_PROBE_JS)
}

fn first_party_static_response(path: &str) -> Option<HttpResponse> {
    Some(match path {
        "/start" | "/start.html" => first_party_start_response(),
        "/audio_denoise.js" => static_script_response(DENOISE_JS),
        "/audio_denoise_worklet.js" => static_script_response(DENOISE_WORKLET_JS),
        "/rnnoise.wasm" => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/wasm")
            .header(CACHE_CONTROL, "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .body(full_body(Bytes::from_static(RNNOISE_WASM)))
            .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR)),
        "/peer_stats_reader.js" => client_script_response(PEER_STATS_READER_JS),
        "/media_diagnostics.js" => client_script_response(MEDIA_DIAGNOSTICS_JS),
        "/transport_leg_owner.js" => client_script_response(TRANSPORT_LEG_OWNER_JS),
        "/standby_transport.js" => client_script_response(STANDBY_TRANSPORT_JS),
        "/audio_playout_observer.js" => client_script_response(AUDIO_PLAYOUT_OBSERVER_JS),
        "/webrtc_session.js" => client_script_response(WEBRTC_SESSION_JS),
        "/client.js" => client_script_response(CLIENT_JS),
        "/rtp_stats_scope.js" => static_script_response(RTP_STATS_SCOPE_JS),
        "/media_arbiter.js" => static_script_response(MEDIA_ARBITER_JS),
        "/media_applier.js" => static_script_response(MEDIA_APPLIER_JS),
        "/video_controller.js" => static_script_response(VIDEO_CONTROLLER_JS),
        "/recovery_controller.js" => static_script_response(RECOVERY_CONTROLLER_JS),
        "/webcodecs_pipeline.js" => client_script_response(WEBCODECS_PIPELINE_JS),
        "/start.js" => first_party_start_js_response(),
        "/phonebook.js" => static_script_response(FIRST_PARTY_PHONEBOOK_JS),
        "/bridges.js" => static_script_response(FIRST_PARTY_BRIDGES_JS),
        "/consumer-actions.js" => static_script_response(FIRST_PARTY_CONSUMER_ACTIONS_JS),
        "/readiness.js" => first_party_readiness_js_response(),
        "/mobile-browser-probe.js" => mobile_browser_probe_js_response(),
        "/audio-playout-worklet.js" => {
            static_script_response(include_str!("../static/audio-playout-worklet.js"))
        }
        "/favicon.ico" => favicon_response(),
        _ => return None,
    })
}

async fn handle_room_proxy(
    request: Request<Incoming>,
    room_api: SocketAddr,
    path: &str,
    origin: Option<&str>,
) -> HttpResponse {
    let authorization = optional_authorization(request.headers());
    let body = match bounded_body(request.into_body()).await {
        Ok(body) => body,
        Err(error) => return error.into_response(),
    };
    if body.len() > MAX_ROOM_PROXY_BODY_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "room request is too large",
        );
    }
    if !canonical_room_ready(room_api).await {
        return with_cors(
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "room_backend_unavailable",
                "Эфир временно недоступен: production-сервис комнаты не готов",
            ),
            origin,
        );
    }
    let response = proxy_room_post(room_api, path, &body, authorization.as_deref()).await;
    with_cors(response, origin)
}

async fn handle_request(
    request: Request<Incoming>,
    state: AppState,
) -> Result<HttpResponse, Infallible> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let origin = match request_origin(request.headers(), &state.allowed_origins) {
        Ok(origin) => origin,
        Err(error) => return Ok(error.into_response()),
    };

    if method == Method::OPTIONS {
        return Ok(cors_preflight(origin.as_deref()));
    }

    if method == Method::GET && path == "/healthz" {
        return Ok(text_response(StatusCode::OK, "ok"));
    }
    if method == Method::GET && path == "/readyz" {
        return Ok(browser_ready_response(&state).await);
    }
    if method == Method::GET
        && let Some(response) = first_party_static_response(&path)
    {
        return Ok(response);
    }
    if method == Method::GET && path == "/v1/room/status" {
        return Ok(room_status_response(state.room_api).await);
    }
    if method == Method::GET && path == "/room" {
        return Ok(html_body_response(StatusCode::OK, room_page()));
    }
    if method == Method::GET
        && matches!(
            path.as_str(),
            "/" | "/join" | "/conference" | "/client.html"
        )
    {
        return Ok(html_response(StatusCode::OK, CLIENT_HTML));
    }
    if method == Method::GET && reference_media_asset(&path).is_some() {
        return Ok(serve_reference_media_asset(&path));
    }
    if method == Method::GET
        && let Some((revision, route)) = revisioned_reference_media_asset(&path)
    {
        return Ok(serve_revisioned_media_asset(revision, route));
    }
    if room_viewing_path(&method, &path) {
        return Ok(with_cors(
            handle_room_viewing(request, &state, &method, &path).await,
            origin.as_deref(),
        ));
    }

    if path.starts_with("/v1/first-party/") {
        return Ok(proxy_first_party(request, state.first_party_api).await);
    }

    if method != Method::POST {
        return Ok(api_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "only POST is supported for realtime operations",
        ));
    }

    // Room enrollment is not a realtime session. The browser stays on this
    // origin; only these exact paths are forwarded to the loopback room API.
    // A bearer is optional. When the browser sends one, it is forwarded so
    // the room can tell a speaker from an attendee. It is not logged.
    if room_proxy_path(&path) {
        return Ok(handle_room_proxy(request, state.room_api, &path, origin.as_deref()).await);
    }

    let token = match bearer_from_headers(request.headers()) {
        Ok(token) => token,
        Err(error) => return Ok(error.into_response()),
    };
    let body = match bounded_body(request.into_body()).await {
        Ok(body) => body,
        Err(error) => return Ok(error.into_response()),
    };

    let response = handle_post_route(&state, &token, &path, &body).await;

    Ok(with_cors(response, origin.as_deref()))
}

async fn handle_post_route(state: &AppState, token: &str, path: &str, body: &[u8]) -> HttpResponse {
    match path {
        "/v1/realtime/join" => match decode_json::<SessionRequest>(body) {
            Ok(input) => join(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/heartbeat" => match decode_json::<HeartbeatRequest>(body) {
            Ok(input) => heartbeat(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/leave" => match decode_json::<LeaveRequest>(body) {
            Ok(input) => leave(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/mls-context" => match decode_json::<SessionRequest>(body) {
            Ok(input) => get_mls_admission_context(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/mls-key-package" => match decode_json::<MlsKeyPackageRequest>(body) {
            Ok(input) => register_mls_key_package(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/mls-bootstrap" => match decode_json::<SessionRequest>(body) {
            Ok(input) => get_mls_bootstrap(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/raised-hand" => match decode_json::<RaisedHandRequest>(body) {
            Ok(input) => set_raised_hand(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/reactions/publish" => match decode_json::<PublishReactionRequest>(body) {
            Ok(input) => publish_reaction(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/reactions/list" => match decode_json::<ListReactionsRequest>(body) {
            Ok(input) => list_reactions(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/receive-roster" => match decode_json::<SessionRequest>(body) {
            Ok(input) => get_receive_roster(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/subscriptions" => match decode_json::<SetMediaSubscriptionsRequest>(body) {
            Ok(input) => set_media_subscriptions(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/adaptive-media" => match decode_json::<AdaptiveMediaRequest>(body) {
            Ok(input) => report_adaptive_media(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/audio-level" | "/v1/realtime/active-speaker" => {
            handle_active_speaker_route(state, token, path, body).await
        }
        "/v1/realtime/chat/send" | "/v1/realtime/chat/get" | "/v1/realtime/chat/list" => {
            handle_chat_route(state, token, path, body).await
        }
        "/v1/realtime/media/publish" => match decode_json::<PublishRequest>(body) {
            Ok(input) => publish_media(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/media/stream" => match decode_json::<SessionRequest>(body) {
            Ok(input) => subscribe_media(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/webrtc/start" => match decode_json::<SessionRequest>(body) {
            Ok(input) => start_webrtc(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/webrtc/remote-description" => {
            match decode_json::<WebRtcRemoteDescriptionRequest>(body) {
                Ok(input) => set_webrtc_remote_description(state, token, input).await,
                Err(error) => error.into_response(),
            }
        }
        "/v1/realtime/webrtc/ice" => match decode_json::<WebRtcIceCandidateRequest>(body) {
            Ok(input) => add_webrtc_ice_candidate(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/webrtc/standby" => standby::handle(state, token, body).await,
        "/v1/realtime/webrtc/restart" => match decode_json::<WebRtcOfferRequest>(body) {
            Ok(input) => restart_webrtc(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/webrtc/close" => match decode_json::<WebRtcOfferRequest>(body) {
            Ok(input) => close_webrtc(state, token, input).await,
            Err(error) => error.into_response(),
        },
        _ => api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "realtime route not found",
        ),
    }
}

fn parse_allowed_origins(raw: &str) -> Result<Vec<String>, String> {
    let mut origins = Vec::new();
    for candidate in raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if candidate == "*" {
            return Err(
                "UCR_REALTIME_ALLOWED_ORIGINS must not contain wildcard origins".to_owned(),
            );
        }
        let valid_scheme = candidate.starts_with("https://")
            || candidate.starts_with("http://127.0.0.1:")
            || candidate.starts_with("http://localhost:");
        if !valid_scheme
            || candidate.contains(char::is_whitespace)
            || candidate.ends_with('/')
            || candidate.contains('#')
            || candidate.contains('?')
        {
            return Err(format!("invalid allowed realtime origin: {candidate}"));
        }
        if !origins.iter().any(|origin| origin == candidate) {
            origins.push(candidate.to_owned());
        }
    }
    Ok(origins)
}

fn request_origin(
    headers: &hyper::HeaderMap,
    allowed_origins: &[String],
) -> Result<Option<String>, GatewayFailure> {
    let Some(value) = headers.get(ORIGIN) else {
        return Ok(None);
    };
    let origin = value.to_str().map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_REQUEST,
            "invalid_origin",
            "invalid browser Origin header",
        )
    })?;
    let same_origin = headers
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .is_some_and(|host| {
            origin == format!("https://{host}") || origin == format!("http://{host}")
        });
    if same_origin || allowed_origins.iter().any(|allowed| allowed == origin) {
        Ok(Some(origin.to_owned()))
    } else {
        Err(GatewayFailure::new(
            StatusCode::FORBIDDEN,
            "origin_denied",
            "browser origin is not allowed for this realtime gateway",
        ))
    }
}

fn with_cors(mut response: HttpResponse, origin: Option<&str>) -> HttpResponse {
    if let Some(origin) = origin
        && let Ok(value) = hyper::header::HeaderValue::from_str(origin)
    {
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, value);
        response
            .headers_mut()
            .insert(VARY, hyper::header::HeaderValue::from_static("Origin"));
    }
    response
}

fn cors_preflight(origin: Option<&str>) -> HttpResponse {
    let mut response = empty_response(StatusCode::NO_CONTENT);
    response.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        hyper::header::HeaderValue::from_static("POST, OPTIONS"),
    );
    response.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        hyper::header::HeaderValue::from_static("Authorization, Content-Type"),
    );
    with_cors(response, origin)
}

async fn join(state: &AppState, token: &str, input: SessionRequest) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeJoinRequest {
        scope: Some(pb_scope(&input)),
        call_id: Some(pb_id(&input.call)),
        session_id: Some(pb_id(&input.session)),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.join_realtime(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_join_response::Result::Session(session)) => {
                let media_policy = session.media_policy.map(BrowserMediaPolicyResponse::from);
                if session.session_sequence == 0 {
                    return api_error(
                        StatusCode::BAD_GATEWAY,
                        "invalid_join_sequence",
                        "realtime upstream did not bind the Join to a session generation",
                    );
                }
                api_ok_with_realtime_state(
                    "joined",
                    "realtime session joined",
                    Some(session.expires_at_unix_ms),
                    Some(session.heartbeat_interval_ms),
                    None,
                    RealtimeResponseState {
                        admission_state: admission_state_name(session.admission_state),
                        media_policy,
                        session_sequence: Some(session.session_sequence),
                    },
                )
            }
            Some(pb::realtime_join_response::Result::Error(error)) => join_error(&error),
            None => api_error(
                StatusCode::UNAUTHORIZED,
                "join_rejected",
                "realtime join rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

fn join_error(error: &pb::ErrorEnvelope) -> HttpResponse {
    if error.code == pb::ErrorCode::PolicyDenied as i32 && error.retryable {
        return api_error(
            StatusCode::TOO_EARLY,
            "waiting_room",
            "conference entry is not open yet",
        );
    }
    api_error(
        StatusCode::UNAUTHORIZED,
        "join_rejected",
        "realtime join rejected",
    )
}

async fn heartbeat(state: &AppState, token: &str, input: HeartbeatRequest) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeHeartbeatRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        expected_session_sequence: input.expected_session_sequence,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.heartbeat_realtime(request).await {
        Ok(response) => {
            let response = response.into_inner();
            match response.result {
                Some(pb::realtime_heartbeat_response::Result::Acknowledgement(_)) => {
                    let media_policy = response.media_policy.map(BrowserMediaPolicyResponse::from);
                    api_ok_with_realtime_state(
                        "alive",
                        "realtime heartbeat accepted",
                        None,
                        None,
                        None,
                        RealtimeResponseState {
                            admission_state: admission_state_name(response.admission_state),
                            media_policy,
                            ..RealtimeResponseState::default()
                        },
                    )
                }
                // Same 409 rejection; only the code says WHY when the server
                // confirmed an explicit end of this session's Call.
                Some(pb::realtime_heartbeat_response::Result::Error(_))
                    if response.admission_state == pb::RealtimeAdmissionState::CallEnded as i32 =>
                {
                    api_error(
                        StatusCode::CONFLICT,
                        "call_ended",
                        "realtime call ended by a participant",
                    )
                }
                Some(pb::realtime_heartbeat_response::Result::Error(_))
                    if response.failure_reason
                        == Some(pb::RealtimeHeartbeatFailureReason::SessionLost as i32) =>
                {
                    api_error(
                        StatusCode::CONFLICT,
                        "heartbeat_session_lost",
                        "joined media session no longer exists",
                    )
                }
                Some(pb::realtime_heartbeat_response::Result::Error(_))
                    if response.failure_reason
                        == Some(pb::RealtimeHeartbeatFailureReason::JoinSuperseded as i32) =>
                {
                    api_error(
                        StatusCode::CONFLICT,
                        "heartbeat_join_superseded",
                        "joined media session is no longer current",
                    )
                }
                Some(pb::realtime_heartbeat_response::Result::Error(error))
                    if error.code == pb::ErrorCode::TemporarilyUnavailable as i32 =>
                {
                    api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "heartbeat_unavailable",
                        "realtime heartbeat temporarily unavailable",
                    )
                }
                Some(pb::realtime_heartbeat_response::Result::Error(_)) | None => api_error(
                    StatusCode::CONFLICT,
                    "heartbeat_rejected",
                    "realtime heartbeat rejected",
                ),
            }
        }
        Err(status) => grpc_error(&status),
    }
}

async fn get_mls_admission_context(
    state: &AppState,
    token: &str,
    input: SessionRequest,
) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeGetMlsAdmissionContextRequest {
        scope: Some(pb_scope(&input)),
        call_id: Some(pb_id(&input.call)),
        session_id: Some(pb_id(&input.session)),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }
    match client.get_mls_admission_context(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_get_mls_admission_context_response::Result::Context(context)) => {
                let Some(group_id) = context.group_id else {
                    return GatewayFailure::new(
                        StatusCode::BAD_GATEWAY,
                        "invalid_mls_context",
                        "realtime upstream returned an MLS context without Group ID",
                    )
                    .into_response();
                };
                let mode =
                    match pb::RealtimeMlsEndpointStateMode::try_from(context.endpoint_state_mode) {
                        Ok(pb::RealtimeMlsEndpointStateMode::Register) => "register",
                        Ok(pb::RealtimeMlsEndpointStateMode::Restore) => "restore",
                        Ok(pb::RealtimeMlsEndpointStateMode::LegacyServerOwned) => {
                            "legacy_server_owned"
                        }
                        _ => {
                            return GatewayFailure::new(
                                StatusCode::BAD_GATEWAY,
                                "invalid_mls_context",
                                "realtime upstream returned an unspecified MLS endpoint state mode",
                            )
                            .into_response();
                        }
                    };
                match String::from_utf8(group_id.value) {
                    Ok(group_id) => {
                        let media_negotiation_ref = context
                            .media_negotiation_ref
                            .and_then(|value| String::from_utf8(value.value).ok());
                        let group_crypto_state_ref = context
                            .group_crypto_state_ref
                            .and_then(|value| String::from_utf8(value.value).ok());
                        let mut trusted_device_keys = Vec::new();
                        for key in context.trusted_device_keys {
                            let (Some(device_id), Some(key_id)) = (key.device_id, key.key_id)
                            else {
                                continue;
                            };
                            let (Ok(device_id), Ok(key_id)) = (
                                String::from_utf8(device_id.value),
                                String::from_utf8(key_id.value),
                            ) else {
                                continue;
                            };
                            if key.public_key.len() != 32 {
                                continue;
                            }
                            trusted_device_keys.push(TrustedDeviceKeyResponse {
                                device_id,
                                key_id,
                                public_key_base64: STANDARD.encode(key.public_key),
                            });
                        }
                        json_response(
                            StatusCode::OK,
                            &MlsAdmissionContextResponse {
                                ok: true,
                                group_id,
                                endpoint_state_mode: mode,
                                media_negotiation_ref,
                                media_negotiation_generation: context.media_negotiation_generation,
                                group_crypto_epoch: context.group_crypto_epoch,
                                group_crypto_state_ref,
                                trusted_device_keys,
                            },
                        )
                    }
                    Err(_) => GatewayFailure::new(
                        StatusCode::BAD_GATEWAY,
                        "invalid_mls_context",
                        "realtime upstream returned a non-text MLS Group ID",
                    )
                    .into_response(),
                }
            }
            Some(pb::realtime_get_mls_admission_context_response::Result::Error(error)) => {
                canonical_error_response(
                    &error,
                    "mls_context_rejected",
                    "device-bound MLS admission context rejected",
                )
            }
            None => empty_upstream(),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn register_mls_key_package(
    state: &AppState,
    token: &str,
    input: MlsKeyPackageRequest,
) -> HttpResponse {
    let key_package = match STANDARD.decode(input.key_package_base64.as_bytes()) {
        Ok(bytes)
            if !bytes.is_empty()
                && bytes.len() <= ucr_api_grpc::REALTIME_MLS_KEY_PACKAGE_MAX_BYTES =>
        {
            bytes
        }
        _ => {
            return GatewayFailure::new(
                StatusCode::BAD_REQUEST,
                "invalid_mls_key_package",
                "MLS KeyPackage is invalid or exceeds the wire bound",
            )
            .into_response();
        }
    };
    let session = SessionRequest {
        tenant: input.tenant_id,
        namespace: input.namespace_id,
        call: input.call_id,
        session: input.session_id,
    };
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeRegisterMlsKeyPackageRequest {
        scope: Some(pb_scope(&session)),
        call_id: Some(pb_id(&session.call)),
        session_id: Some(pb_id(&session.session)),
        key_package,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }
    match client.register_mls_key_package(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_register_mls_key_package_response::Result::Acknowledgement(_)) => {
                match load_mls_bootstrap(state, token, &session).await {
                    Ok(bootstrap) => json_response(StatusCode::OK, &bootstrap),
                    Err(_) => json_response(StatusCode::OK, &serde_json::json!({"ok": true})),
                }
            }
            Some(pb::realtime_register_mls_key_package_response::Result::Error(error)) => {
                canonical_error_response(
                    &error,
                    "mls_key_package_rejected",
                    "device-bound MLS KeyPackage rejected",
                )
            }
            None => empty_upstream(),
        },
        Err(status) => grpc_error(&status),
    }
}

fn decode_mls_crypto_state(
    state: pb::RealtimeMlsCryptoState,
) -> Result<MlsCryptoStateResponse, GatewayFailure> {
    let state_ref = state.crypto_state_ref.ok_or_else(|| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "invalid_mls_bootstrap",
            "realtime upstream returned an invalid MLS crypto state",
        )
    })?;
    let crypto_state_ref = String::from_utf8(state_ref.value).map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "invalid_mls_bootstrap",
            "realtime upstream returned a non-text MLS state reference",
        )
    })?;
    Ok(MlsCryptoStateResponse {
        crypto_epoch: state.crypto_epoch,
        crypto_state_ref,
    })
}

fn decode_mls_bootstrap(
    bootstrap: pb::RealtimeMlsBootstrap,
) -> Result<MlsBootstrapResponse, GatewayFailure> {
    let group_id = bootstrap.group_id.ok_or_else(|| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "invalid_mls_bootstrap",
            "realtime upstream returned an MLS bootstrap without a Group ID",
        )
    })?;
    let group_id = String::from_utf8(group_id.value).map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "invalid_mls_bootstrap",
            "realtime upstream returned a non-text MLS Group ID",
        )
    })?;
    let welcome_crypto_state =
        decode_mls_crypto_state(bootstrap.welcome_crypto_state.ok_or_else(|| {
            GatewayFailure::new(
                StatusCode::BAD_GATEWAY,
                "invalid_mls_bootstrap",
                "realtime upstream returned an MLS bootstrap without Welcome state",
            )
        })?)?;
    let current_crypto_state =
        decode_mls_crypto_state(bootstrap.current_crypto_state.ok_or_else(|| {
            GatewayFailure::new(
                StatusCode::BAD_GATEWAY,
                "invalid_mls_bootstrap",
                "realtime upstream returned an MLS bootstrap without current state",
            )
        })?)?;
    let mut subsequent_commits = Vec::with_capacity(bootstrap.subsequent_commits.len());
    for commit in bootstrap.subsequent_commits {
        let next_crypto_state =
            decode_mls_crypto_state(commit.next_crypto_state.ok_or_else(|| {
                GatewayFailure::new(
                    StatusCode::BAD_GATEWAY,
                    "invalid_mls_bootstrap",
                    "realtime upstream returned an MLS commit without next state",
                )
            })?)?;
        subsequent_commits.push(MlsBootstrapCommitResponse {
            commit_base64: STANDARD.encode(commit.commit),
            next_crypto_state,
        });
    }
    Ok(MlsBootstrapResponse {
        ok: true,
        group_id,
        welcome_base64: STANDARD.encode(bootstrap.welcome),
        welcome_crypto_state,
        subsequent_commits,
        current_crypto_state,
    })
}

async fn get_mls_bootstrap(state: &AppState, token: &str, input: SessionRequest) -> HttpResponse {
    match load_mls_bootstrap(state, token, &input).await {
        Ok(bootstrap) => json_response(StatusCode::OK, &bootstrap),
        Err(error) => error.into_response(),
    }
}

async fn load_mls_bootstrap(
    state: &AppState,
    token: &str,
    input: &SessionRequest,
) -> Result<MlsBootstrapResponse, GatewayFailure> {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeGetMlsBootstrapRequest {
        scope: Some(pb_scope(input)),
        call_id: Some(pb_id(&input.call)),
        session_id: Some(pb_id(&input.session)),
    });
    attach_bearer(&mut request, token)?;
    match client.get_mls_bootstrap(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_get_mls_bootstrap_response::Result::Bootstrap(bootstrap)) => {
                decode_mls_bootstrap(bootstrap)
            }
            Some(pb::realtime_get_mls_bootstrap_response::Result::Error(error)) => {
                Err(GatewayFailure::new(
                    canonical_http_status(&error),
                    "mls_bootstrap_rejected",
                    "device-bound MLS bootstrap rejected",
                ))
            }
            None => Err(GatewayFailure::new(
                StatusCode::BAD_GATEWAY,
                "invalid_upstream_response",
                "realtime upstream returned an incomplete response",
            )),
        },
        Err(status) => Err(GatewayFailure::new(
            grpc_http_status(&status),
            "upstream_rejected",
            "realtime upstream rejected the request",
        )),
    }
}

async fn leave(state: &AppState, token: &str, input: LeaveRequest) -> HttpResponse {
    if input.expected_session_sequence == 0 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_session_sequence",
            "Leave requires a nonzero authenticated Join generation",
        );
    }
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeLeaveRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        expected_session_sequence: input.expected_session_sequence,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.leave_realtime(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_leave_response::Result::Acknowledgement(_)) => {
                api_ok("left", "realtime session left", None, None, None)
            }
            Some(pb::realtime_leave_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "leave_rejected",
                "realtime leave rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn set_raised_hand(state: &AppState, token: &str, input: RaisedHandRequest) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeSetRaisedHandRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        raised: input.raised,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.set_raised_hand(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_set_raised_hand_response::Result::Acknowledgement(_)) => api_ok(
                if input.raised {
                    "hand_raised"
                } else {
                    "hand_lowered"
                },
                if input.raised {
                    "raised hand set"
                } else {
                    "raised hand cleared"
                },
                None,
                None,
                None,
            ),
            Some(pb::realtime_set_raised_hand_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "raised_hand_rejected",
                "raised hand update rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn publish_reaction(
    state: &AppState,
    token: &str,
    input: PublishReactionRequest,
) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimePublishReactionRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        reaction: input.reaction,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.publish_reaction(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_publish_reaction_response::Result::Receipt(receipt)) => {
                json_response(
                    StatusCode::OK,
                    &ReactionReceiptResponse {
                        ok: true,
                        sequence: receipt.sequence,
                    },
                )
            }
            Some(pb::realtime_publish_reaction_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "reaction_rejected",
                "conference reaction rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn list_reactions(
    state: &AppState,
    token: &str,
    input: ListReactionsRequest,
) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeListReactionsRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        after_sequence: input.after_sequence,
        max_items: input.max_items,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.list_reactions(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_list_reactions_response::Result::Reactions(list)) => {
                let reactions = list
                    .reactions
                    .into_iter()
                    .map(|reaction| {
                        let participant_id_b64 = reaction
                            .participant
                            .and_then(|participant| participant.principal_id)
                            .map(|id| STANDARD.encode(id.value))
                            .unwrap_or_default();
                        ReactionResponse {
                            sequence: reaction.sequence,
                            participant_id_b64,
                            reaction: reaction.reaction,
                        }
                    })
                    .collect();
                json_response(
                    StatusCode::OK,
                    &ReactionListResponse {
                        ok: true,
                        reactions,
                    },
                )
            }
            Some(pb::realtime_list_reactions_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "reactions_rejected",
                "conference reaction list rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn handle_chat_route(state: &AppState, token: &str, path: &str, body: &[u8]) -> HttpResponse {
    match path {
        "/v1/realtime/chat/send" => match decode_json::<SendChatMessageRequest>(body) {
            Ok(input) => send_chat_message(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/chat/get" => match decode_json::<GetChatMessageRequest>(body) {
            Ok(input) => get_chat_message(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/chat/list" => match decode_json::<ListChatMessagesRequest>(body) {
            Ok(input) => list_chat_messages(state, token, input).await,
            Err(error) => error.into_response(),
        },
        _ => api_error(
            StatusCode::NOT_FOUND,
            "route_not_found",
            "realtime route not found",
        ),
    }
}

async fn send_chat_message(
    state: &AppState,
    token: &str,
    input: SendChatMessageRequest,
) -> HttpResponse {
    // Direct media is not a development Room. The canonical Realtime API
    // verifies the bearer against this exact scope/call/session, so changing
    // the request call ID cannot bypass moderation for a Room grant.
    if chat_requires_room_moderation(&input.session.call)
        && let Err(response) = admit_room_chat(state, token).await
    {
        return response;
    }
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeSendChatMessageRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        message_id: Some(pb_id(&input.message_id)),
        created_at_unix_ms: input.created_at_unix_ms,
        correlation_id: Some(pb_id(&input.correlation_id)),
        idempotency_key: input.idempotency_key,
        content: input.content.into_bytes(),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.send_chat_message(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_send_chat_message_response::Result::Receipt(receipt)) => {
                let Some(message_id) = receipt.message_id else {
                    return empty_upstream();
                };
                match String::from_utf8(message_id.value) {
                    Ok(message_id) => json_response(
                        StatusCode::OK,
                        &ChatMessageReceiptResponse {
                            ok: true,
                            message_id,
                        },
                    ),
                    Err(_) => empty_upstream(),
                }
            }
            Some(pb::realtime_send_chat_message_response::Result::Error(error)) => {
                canonical_error_response(
                    &error,
                    "chat_message_rejected",
                    "conference chat message rejected",
                )
            }
            None => empty_upstream(),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn list_chat_messages(
    state: &AppState,
    token: &str,
    input: ListChatMessagesRequest,
) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeListChatMessagesRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        after_sequence: input.after_sequence,
        max_items: input.max_items,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.list_chat_messages(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_list_chat_messages_response::Result::Messages(list)) => {
                let mut messages = Vec::with_capacity(list.messages.len());
                for entry in list.messages {
                    let Some(message) = entry.message else {
                        continue;
                    };
                    let Some(message_id) = message.message_id else {
                        continue;
                    };
                    let Some(author) = message.author else {
                        continue;
                    };
                    let Some(actor_id) = author.actor_id else {
                        continue;
                    };
                    let Ok(message_id) = String::from_utf8(message_id.value) else {
                        continue;
                    };
                    let Ok(content) = String::from_utf8(message.content) else {
                        continue;
                    };
                    messages.push(SequencedChatMessageResponse {
                        sequence: entry.sequence,
                        message_id,
                        author_id_b64: STANDARD.encode(actor_id.value),
                        author_kind: author.kind,
                        created_at_unix_ms: message.created_at_unix_ms,
                        logical_order: message.logical_order,
                        content,
                    });
                }
                json_response(
                    StatusCode::OK,
                    &ChatMessageListResponse {
                        ok: true,
                        messages,
                        next_sequence: list.next_sequence,
                    },
                )
            }
            Some(pb::realtime_list_chat_messages_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "chat_list_rejected",
                "conference chat list rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn get_chat_message(
    state: &AppState,
    token: &str,
    input: GetChatMessageRequest,
) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeGetChatMessageRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        message_id: Some(pb_id(&input.message_id)),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.get_chat_message(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_get_chat_message_response::Result::Message(message)) => {
                let Some(message_id) = message.message_id else {
                    return empty_upstream();
                };
                let Some(author) = message.author else {
                    return empty_upstream();
                };
                let Some(actor_id) = author.actor_id else {
                    return empty_upstream();
                };
                let Ok(message_id) = String::from_utf8(message_id.value) else {
                    return empty_upstream();
                };
                let Ok(content) = String::from_utf8(message.content) else {
                    return api_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "chat_content_not_text",
                        "conference chat content is not UTF-8 text",
                    );
                };
                json_response(
                    StatusCode::OK,
                    &ChatMessageResponse {
                        ok: true,
                        message_id,
                        author_id_b64: STANDARD.encode(actor_id.value),
                        author_kind: author.kind,
                        created_at_unix_ms: message.created_at_unix_ms,
                        logical_order: message.logical_order,
                        content,
                    },
                )
            }
            Some(pb::realtime_get_chat_message_response::Result::Error(_)) | None => api_error(
                StatusCode::NOT_FOUND,
                "chat_message_not_found",
                "conference chat message not found",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

/// The current accepted sender candidates are projected from the canonical
/// `CallSession`, after validating this same bearer/session and active admission.
/// These identities cannot be invented or changed by an untrusted browser.
async fn get_receive_roster(state: &AppState, token: &str, input: SessionRequest) -> HttpResponse {
    let mut request = GrpcRequest::new(pb::RealtimeGetReceiveRosterRequest {
        scope: Some(pb_scope(&input)),
        call_id: Some(pb_id(&input.call)),
        session_id: Some(pb_id(&input.session)),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }
    let mut client = client(state);
    match client.get_receive_roster(request).await {
        Ok(reply) => match reply.into_inner().result {
            Some(pb::realtime_get_receive_roster_response::Result::Roster(roster)) => {
                let mut sources = Vec::with_capacity(roster.accepted_sources.len());
                for principal in roster.accepted_sources {
                    let Some(id) = principal.principal_id else {
                        return api_error(
                            StatusCode::BAD_GATEWAY,
                            "invalid_roster",
                            "canonical source identity unavailable",
                        );
                    };
                    let Ok(source_id) = String::from_utf8(id.value) else {
                        return api_error(
                            StatusCode::BAD_GATEWAY,
                            "unsupported_roster_id",
                            "canonical source identity cannot be represented in browser",
                        );
                    };
                    if !valid_subscription_id(&source_id) {
                        return api_error(
                            StatusCode::BAD_GATEWAY,
                            "invalid_roster_id",
                            "canonical source identity exceeds browser bounds",
                        );
                    }
                    sources.push(ReceiveRosterSourceResponse {
                        source_id,
                        source_kind: principal.kind,
                    });
                }
                json_response(
                    StatusCode::OK,
                    &ReceiveRosterResponse {
                        ok: true,
                        call_revision: roster.call_revision,
                        sources,
                    },
                )
            }
            Some(pb::realtime_get_receive_roster_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "receive_roster_rejected",
                "canonical receive roster unavailable or access revoked",
            ),
        },
        Err(error) => grpc_error(&error),
    }
}

/// Replace only this authenticated viewer's ephemeral receive set. Exact stream IDs
/// allow the current canonical SFU to forward a selected ciphertext layer without
/// decoding frames or changing any publisher's shared encoder.
async fn set_media_subscriptions(
    state: &AppState,
    token: &str,
    input: SetMediaSubscriptionsRequest,
) -> HttpResponse {
    if input.subscriptions.len() > 32 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "too_many_subscriptions",
            "subscriber stream selection exceeds capacity",
        );
    }
    let mut layers = Vec::with_capacity(input.subscriptions.len());
    for item in input.subscriptions {
        if !valid_subscription_id(&item.source_id)
            || item
                .stream_id
                .as_ref()
                .is_some_and(|id| !valid_subscription_id(id))
            || item.media_kind != pb::MediaKind::Audio as i32
                && item.media_kind != pb::MediaKind::Video as i32
            || item.media_kind == pb::MediaKind::Audio as i32 && item.stream_id.is_some()
        {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_stream_selection",
                "invalid subscriber source or encrypted video stream",
            );
        }
        layers.push(pb::ConferenceMediaSubscription {
            source: Some(pb::PrincipalRef {
                principal_id: Some(pb_id(&item.source_id)),
                kind: item.source_kind,
            }),
            media_kind: item.media_kind,
            stream_id: item.stream_id.as_deref().map(pb_id),
        });
    }
    let mut request = GrpcRequest::new(pb::RealtimeSetSubscriptionsRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        subscriptions: layers,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }
    let mut client = client(state);
    match client.set_subscriptions(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_set_subscriptions_response::Result::Acknowledgement(_)) => {
                json_response(StatusCode::OK, &serde_json::json!({"ok": true}))
            }
            Some(pb::realtime_set_subscriptions_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "subscription_rejected",
                "canonical subscriber selection denied",
            ),
        },
        Err(error) => grpc_error(&error),
    }
}

fn valid_subscription_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

async fn report_adaptive_media(
    state: &AppState,
    token: &str,
    input: AdaptiveMediaRequest,
) -> HttpResponse {
    let thermal_state = match input.thermal_state.as_str() {
        "nominal" => pb::MediaThermalState::Nominal,
        "elevated" => pb::MediaThermalState::Elevated,
        "serious" => pb::MediaThermalState::Serious,
        "critical" => pb::MediaThermalState::Critical,
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_thermal_state",
                "thermal_state must be nominal, elevated, serious, or critical",
            );
        }
    };
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeReportAdaptiveMediaRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        telemetry: Some(pb::AdaptiveMediaTelemetry {
            estimated_bandwidth_bps: input.estimated_bandwidth_bps,
            packet_loss_basis_points: input.packet_loss_basis_points,
            jitter_ms: input.jitter_ms,
            rtt_ms: input.rtt_ms,
            cpu_utilization_percent: input.cpu_utilization_percent,
            gpu_utilization_percent: input.gpu_utilization_percent,
            battery_percent: input.battery_percent,
            external_power: input.external_power,
            thermal_state: thermal_state as i32,
        }),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.report_adaptive_media(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_report_adaptive_media_response::Result::Decision(value)) => {
                json_response(
                    StatusCode::OK,
                    &AdaptiveMediaResponse {
                        ok: true,
                        stage: adaptive_stage_name(value.stage).to_owned(),
                        changed: value.changed,
                        requires_media_renegotiation: value.requires_media_renegotiation,
                        video: value.video.map(|video| AdaptiveVideoResponse {
                            codec_capability_id: video.codec_capability_id,
                            width: video.width,
                            height: video.height,
                            frame_rate: video.frame_rate,
                            target_bitrate_bps: video.target_bitrate_bps,
                        }),
                        opus_target_bitrate_bps: value.opus_target_bitrate_bps,
                        deferred_fallbacks: value
                            .deferred_fallbacks
                            .into_iter()
                            .map(deferred_fallback_name)
                            .map(str::to_owned)
                            .collect(),
                        pressures: value
                            .pressures
                            .into_iter()
                            .map(adaptive_pressure_name)
                            .map(str::to_owned)
                            .collect(),
                    },
                )
            }
            Some(pb::realtime_report_adaptive_media_response::Result::Error(_)) | None => {
                api_error(
                    StatusCode::CONFLICT,
                    "adaptive_media_rejected",
                    "adaptive media telemetry rejected",
                )
            }
        },
        Err(status) => grpc_error(&status),
    }
}

fn adaptive_stage_name(value: i32) -> &'static str {
    match pb::AdaptiveMediaStage::try_from(value) {
        Ok(pb::AdaptiveMediaStage::Video1080p) => "video_1080p",
        Ok(pb::AdaptiveMediaStage::Video720p) => "video_720p",
        Ok(pb::AdaptiveMediaStage::Video480p) => "video_480p",
        Ok(pb::AdaptiveMediaStage::VideoLowFps) => "video_low_fps",
        Ok(pb::AdaptiveMediaStage::Audio) => "audio",
        Ok(pb::AdaptiveMediaStage::AudioLowBitrate) => "audio_low_bitrate",
        Ok(pb::AdaptiveMediaStage::EventualFallbackRequired) => "eventual_fallback_required",
        Ok(pb::AdaptiveMediaStage::Unspecified) | Err(_) => "unspecified",
    }
}

fn deferred_fallback_name(value: i32) -> &'static str {
    match pb::DeferredMediaFallback::try_from(value) {
        Ok(pb::DeferredMediaFallback::VoiceMessage) => "voice_message",
        Ok(pb::DeferredMediaFallback::Text) => "text",
        Ok(pb::DeferredMediaFallback::StoreAndForward) => "store_and_forward",
        Ok(pb::DeferredMediaFallback::Unspecified) | Err(_) => "unspecified",
    }
}

fn adaptive_pressure_name(value: i32) -> &'static str {
    match pb::AdaptiveMediaPressure::try_from(value) {
        Ok(pb::AdaptiveMediaPressure::Bandwidth) => "bandwidth",
        Ok(pb::AdaptiveMediaPressure::PacketLoss) => "packet_loss",
        Ok(pb::AdaptiveMediaPressure::Jitter) => "jitter",
        Ok(pb::AdaptiveMediaPressure::Rtt) => "rtt",
        Ok(pb::AdaptiveMediaPressure::Cpu) => "cpu",
        Ok(pb::AdaptiveMediaPressure::Gpu) => "gpu",
        Ok(pb::AdaptiveMediaPressure::Battery) => "battery",
        Ok(pb::AdaptiveMediaPressure::Thermal) => "thermal",
        Ok(pb::AdaptiveMediaPressure::Unspecified) | Err(_) => "unspecified",
    }
}

async fn handle_active_speaker_route(
    state: &AppState,
    token: &str,
    path: &str,
    body: &[u8],
) -> HttpResponse {
    match path {
        "/v1/realtime/audio-level" => match decode_json::<AudioLevelRequest>(body) {
            Ok(input) => report_audio_level(state, token, input).await,
            Err(error) => error.into_response(),
        },
        "/v1/realtime/active-speaker" => match decode_json::<SessionRequest>(body) {
            Ok(input) => get_active_speaker(state, token, input).await,
            Err(error) => error.into_response(),
        },
        _ => api_error(
            StatusCode::NOT_FOUND,
            "route_not_found",
            "realtime route not found",
        ),
    }
}

async fn report_audio_level(
    state: &AppState,
    token: &str,
    input: AudioLevelRequest,
) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeReportAudioLevelRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        level: input.level,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.report_audio_level(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_report_audio_level_response::Result::Acknowledgement(_)) => api_ok(
                "audio_level_reported",
                "audio level reported",
                None,
                None,
                None,
            ),
            Some(pb::realtime_report_audio_level_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "audio_level_rejected",
                "audio level report rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn get_active_speaker(state: &AppState, token: &str, input: SessionRequest) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeGetActiveSpeakerRequest {
        scope: Some(pb_scope(&input)),
        call_id: Some(pb_id(&input.call)),
        session_id: Some(pb_id(&input.session)),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.get_active_speaker(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_get_active_speaker_response::Result::ActiveSpeaker(value)) => {
                let participant_id_b64 = value
                    .participant
                    .and_then(|participant| participant.principal_id)
                    .map(|id| STANDARD.encode(id.value));
                json_response(
                    StatusCode::OK,
                    &ActiveSpeakerResponse {
                        ok: true,
                        participant_id_b64,
                    },
                )
            }
            Some(pb::realtime_get_active_speaker_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "active_speaker_rejected",
                "active speaker projection rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn publish_media(state: &AppState, token: &str, input: PublishRequest) -> HttpResponse {
    let Ok(bytes) = STANDARD.decode(input.envelope_base64.as_bytes()) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_media",
            "invalid base64 media envelope",
        );
    };
    let Ok(envelope) = pb::SfuForwardEnvelope::decode(bytes.as_slice()) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_media",
            "invalid protobuf media envelope",
        );
    };

    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimePublishMediaRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        envelope: Some(envelope),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.publish_media(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_publish_media_response::Result::Receipt(receipt)) => api_ok(
                "published",
                "encrypted media accepted for SFU routing",
                None,
                None,
                Some(receipt.accepted_recipient_count),
            ),
            Some(pb::realtime_publish_media_response::Result::Error(_)) | None => api_error(
                StatusCode::CONFLICT,
                "publish_rejected",
                "encrypted media publish rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn subscribe_media(state: &AppState, token: &str, input: SessionRequest) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeSubscribeMediaRequest {
        scope: Some(pb_scope(&input)),
        call_id: Some(pb_id(&input.call)),
        session_id: Some(pb_id(&input.session)),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    let response = match client.subscribe_media(request).await {
        Ok(response) => response,
        Err(status) => return grpc_error(&status),
    };
    let mut stream = response.into_inner();
    let (sender, receiver) = mpsc::channel::<Bytes>(32);
    tokio::spawn(async move {
        // Encrypted media does not travel on this plaintext downlink, so the
        // loop can sit in message() forever. Without watching the HTTP
        // consumer, a closed tab keeps the realtime session "connected"
        // until its grant expires.
        loop {
            tokio::select! {
                message = stream.message() => {
                    match message {
                        Ok(Some(message)) => {
                            let payload = STANDARD.encode(message.encode_to_vec());
                            let event = Bytes::from(format!("event: media\ndata: {payload}\n\n"));
                            if sender.send(event).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            let _ = sender
                                .send(Bytes::from_static(
                                    b"event: error\ndata: realtime stream closed\n\n",
                                ))
                                .await;
                            break;
                        }
                    }
                }
                () = sender.closed() => break,
            }
        }
    });

    let frames = ReceiverStream::new(receiver)
        .map(|bytes| Ok::<Frame<Bytes>, Infallible>(Frame::data(bytes)));
    let body = StreamBody::new(frames).boxed_unsync();
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream")
        .header(CACHE_CONTROL, "no-cache, no-store")
        .body(body)
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

async fn start_webrtc(state: &AppState, token: &str, input: SessionRequest) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeStartWebRtcRequest {
        scope: Some(pb_scope(&input)),
        call_id: Some(pb_id(&input.call)),
        session_id: Some(pb_id(&input.session)),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.start_web_rtc(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_start_web_rtc_response::Result::Offer(offer)) => {
                let Some(description) = offer.description else {
                    return api_error(
                        StatusCode::BAD_GATEWAY,
                        "invalid_webrtc_offer",
                        "realtime upstream returned an invalid WebRTC offer",
                    );
                };
                let sdp_type = match pb::WebRtcSdpType::try_from(description.sdp_type) {
                    Ok(pb::WebRtcSdpType::Offer) => "offer",
                    _ => {
                        return api_error(
                            StatusCode::BAD_GATEWAY,
                            "invalid_webrtc_offer",
                            "realtime upstream returned an invalid WebRTC offer",
                        );
                    }
                };
                json_response(
                    StatusCode::OK,
                    &WebRtcOfferResponse {
                        ok: true,
                        code: "webrtc_offer",
                        message: "WebRTC offer ready",
                        sdp_type,
                        sdp: description.sdp,
                        offer_id: offer.offer_id,
                        ice_servers: offer
                            .ice_servers
                            .into_iter()
                            .map(|server| WebRtcIceServerResponse {
                                urls: server.urls,
                                username: server.username,
                                credential: server.credential,
                            })
                            .collect(),
                    },
                )
            }
            Some(pb::realtime_start_web_rtc_response::Result::Error(error)) => webrtc_error(
                &error,
                "webrtc_start_rejected",
                "WebRTC session start rejected",
            ),
            None => api_error(
                StatusCode::BAD_GATEWAY,
                "invalid_webrtc_response",
                "realtime upstream returned an invalid WebRTC response",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn set_webrtc_remote_description(
    state: &AppState,
    token: &str,
    input: WebRtcRemoteDescriptionRequest,
) -> HttpResponse {
    if !valid_sdp(&input.sdp) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_sdp",
            "WebRTC SDP exceeds bounds or has invalid content",
        );
    }
    let sdp_type = match input.sdp_type.as_str() {
        "offer" => pb::WebRtcSdpType::Offer as i32,
        "answer" => pb::WebRtcSdpType::Answer as i32,
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_sdp_type",
                "WebRTC SDP type must be offer or answer",
            );
        }
    };
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeSetWebRtcRemoteDescriptionRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        offer_id: input.offer_id,
        description: Some(pb::WebRtcDescription {
            sdp_type,
            sdp: input.sdp,
        }),
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }
    match client.set_web_rtc_remote_description(request).await {
        Ok(response) => match response.into_inner().result {
            Some(
                pb::realtime_set_web_rtc_remote_description_response::Result::Acknowledgement(_),
            ) => api_ok(
                "webrtc_remote_set",
                "WebRTC remote description accepted",
                None,
                None,
                None,
            ),
            Some(pb::realtime_set_web_rtc_remote_description_response::Result::Error(error)) => {
                webrtc_error(
                    &error,
                    "webrtc_remote_rejected",
                    "WebRTC remote description rejected",
                )
            }
            None => api_error(
                StatusCode::BAD_GATEWAY,
                "invalid_webrtc_response",
                "realtime upstream returned an invalid WebRTC response",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn add_webrtc_ice_candidate(
    state: &AppState,
    token: &str,
    input: WebRtcIceCandidateRequest,
) -> HttpResponse {
    if !valid_ice_candidate(&input.candidate, input.sdp_mid.as_deref()) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_ice_candidate",
            "WebRTC ICE candidate exceeds bounds or has invalid content",
        );
    }
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeAddWebRtcIceCandidateRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        offer_id: input.offer_id,
        candidate: input.candidate,
        sdp_mid: input.sdp_mid,
        sdp_mline_index: input.sdp_mline_index,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }
    match client.add_web_rtc_ice_candidate(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_add_web_rtc_ice_candidate_response::Result::Acknowledgement(_)) => {
                api_ok(
                    "webrtc_ice_added",
                    "WebRTC ICE candidate accepted",
                    None,
                    None,
                    None,
                )
            }
            Some(pb::realtime_add_web_rtc_ice_candidate_response::Result::Error(error)) => {
                webrtc_error(
                    &error,
                    "webrtc_ice_rejected",
                    "WebRTC ICE candidate rejected",
                )
            }
            None => api_error(
                StatusCode::BAD_GATEWAY,
                "invalid_webrtc_response",
                "realtime upstream returned an invalid WebRTC response",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn restart_webrtc(state: &AppState, token: &str, input: WebRtcOfferRequest) -> HttpResponse {
    let mut client = client(state);
    let mut request = GrpcRequest::new(pb::RealtimeRestartWebRtcRequest {
        scope: Some(pb_scope(&input.session)),
        call_id: Some(pb_id(&input.session.call)),
        session_id: Some(pb_id(&input.session.session)),
        offer_id: input.offer_id,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }

    match client.restart_web_rtc(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_restart_web_rtc_response::Result::Offer(offer)) => {
                webrtc_offer_response("webrtc_restarted", "WebRTC ICE restart offer ready", offer)
            }
            Some(pb::realtime_restart_web_rtc_response::Result::Error(error)) => webrtc_error(
                &error,
                "webrtc_restart_rejected",
                "WebRTC ICE restart rejected",
            ),
            None => api_error(
                StatusCode::BAD_GATEWAY,
                "webrtc_restart_rejected",
                "WebRTC ICE restart rejected",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn close_webrtc(state: &AppState, token: &str, input: WebRtcOfferRequest) -> HttpResponse {
    let mut client = client(state);
    let session = &input.session;
    let mut request = GrpcRequest::new(pb::RealtimeCloseWebRtcRequest {
        scope: Some(pb_scope(session)),
        call_id: Some(pb_id(&session.call)),
        session_id: Some(pb_id(&session.session)),
        offer_id: input.offer_id,
    });
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }
    match client.close_web_rtc(request).await {
        Ok(response) => match response.into_inner().result {
            Some(pb::realtime_close_web_rtc_response::Result::Acknowledgement(_)) => {
                api_ok("webrtc_closed", "WebRTC session closed", None, None, None)
            }
            Some(pb::realtime_close_web_rtc_response::Result::Error(error)) => webrtc_error(
                &error,
                "webrtc_close_rejected",
                "WebRTC session close rejected",
            ),
            None => api_error(
                StatusCode::BAD_GATEWAY,
                "invalid_webrtc_response",
                "realtime upstream returned an invalid WebRTC response",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

async fn bounded_body(body: Incoming) -> Result<Bytes, GatewayFailure> {
    bounded_body_limit(body, MAX_REQUEST_BODY_BYTES).await
}

async fn bounded_body_limit(body: Incoming, limit: usize) -> Result<Bytes, GatewayFailure> {
    let collected = body.collect().await.map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "could not read request body",
        )
    })?;
    let bytes = collected.to_bytes();
    if bytes.len() > limit {
        return Err(GatewayFailure::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "realtime request body exceeds the bounded limit",
        ));
    }
    Ok(bytes)
}

fn valid_sdp(sdp: &str) -> bool {
    !sdp.is_empty() && sdp.len() <= MAX_SIGNALING_SDP_BYTES && !sdp.bytes().any(|byte| byte == 0)
}

fn valid_ice_candidate(candidate: &str, mid: Option<&str>) -> bool {
    !candidate.is_empty()
        && candidate.len() <= MAX_SIGNALING_ICE_CANDIDATE_BYTES
        && !candidate
            .bytes()
            .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
        && mid.is_none_or(|value| {
            value.len() <= MAX_SIGNALING_ICE_MID_BYTES
                && !value
                    .bytes()
                    .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
        })
}

fn decode_json<T>(body: &[u8]) -> Result<T, GatewayFailure>
where
    T: for<'de> Deserialize<'de>,
{
    serde_json::from_slice(body).map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "invalid realtime request JSON",
        )
    })
}

fn bearer_from_headers(headers: &hyper::HeaderMap) -> Result<String, GatewayFailure> {
    let value = headers.get(AUTHORIZATION).ok_or_else(|| {
        GatewayFailure::new(
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "missing realtime bearer token",
        )
    })?;
    let value = value.to_str().map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_REQUEST,
            "invalid_token",
            "invalid realtime bearer token",
        )
    })?;
    let token = value.strip_prefix("Bearer ").ok_or_else(|| {
        GatewayFailure::new(
            StatusCode::BAD_REQUEST,
            "invalid_token",
            "invalid realtime bearer token",
        )
    })?;
    if token.is_empty() || token.len() > MAX_BEARER_BYTES || token.chars().any(char::is_whitespace)
    {
        return Err(GatewayFailure::new(
            StatusCode::BAD_REQUEST,
            "invalid_token",
            "invalid realtime bearer token",
        ));
    }
    Ok(token.to_owned())
}

fn client(state: &AppState) -> pb::realtime_service_client::RealtimeServiceClient<Channel> {
    pb::realtime_service_client::RealtimeServiceClient::new(state.upstream.clone())
}

fn attach_bearer<T>(request: &mut GrpcRequest<T>, token: &str) -> Result<(), GatewayFailure> {
    let bearer = format!("Bearer {token}");
    let value = MetadataValue::try_from(bearer.as_str()).map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_REQUEST,
            "invalid_token",
            "invalid realtime bearer token",
        )
    })?;
    request.metadata_mut().insert("authorization", value);
    Ok(())
}

fn pb_scope(input: &SessionRequest) -> pb::TenantScope {
    pb::TenantScope {
        tenant_id: Some(pb_id(&input.tenant)),
        namespace_id: input.namespace.as_deref().map(pb_id),
    }
}

fn pb_id(value: &str) -> pb::OpaqueId {
    pb::OpaqueId {
        value: value.as_bytes().to_vec(),
    }
}

fn webrtc_offer_response(
    code: &'static str,
    message: &'static str,
    offer: pb::RealtimeWebRtcOffer,
) -> HttpResponse {
    let Some(description) = offer.description else {
        return api_error(
            StatusCode::BAD_GATEWAY,
            "invalid_webrtc_offer",
            "realtime upstream returned an invalid WebRTC offer",
        );
    };
    let sdp_type = match pb::WebRtcSdpType::try_from(description.sdp_type) {
        Ok(pb::WebRtcSdpType::Offer) => "offer",
        _ => {
            return api_error(
                StatusCode::BAD_GATEWAY,
                "invalid_webrtc_offer",
                "realtime upstream returned an invalid WebRTC offer",
            );
        }
    };
    json_response(
        StatusCode::OK,
        &WebRtcOfferResponse {
            ok: true,
            code,
            message,
            sdp_type,
            sdp: description.sdp,
            offer_id: offer.offer_id,
            ice_servers: offer
                .ice_servers
                .into_iter()
                .map(|server| WebRtcIceServerResponse {
                    urls: server.urls,
                    username: server.username,
                    credential: server.credential,
                })
                .collect(),
        },
    )
}

fn canonical_http_status(error: &pb::ErrorEnvelope) -> StatusCode {
    match pb::ErrorCode::try_from(error.code) {
        Ok(pb::ErrorCode::InvalidArgument | pb::ErrorCode::MalformedFrame) => {
            StatusCode::BAD_REQUEST
        }
        Ok(pb::ErrorCode::Unauthenticated) => StatusCode::UNAUTHORIZED,
        Ok(pb::ErrorCode::PermissionDenied | pb::ErrorCode::PolicyDenied) => StatusCode::FORBIDDEN,
        Ok(pb::ErrorCode::RateLimited | pb::ErrorCode::ResourceExhausted) => {
            StatusCode::TOO_MANY_REQUESTS
        }
        Ok(pb::ErrorCode::DeadlineExceeded | pb::ErrorCode::Cancelled) => {
            StatusCode::REQUEST_TIMEOUT
        }
        Ok(pb::ErrorCode::TemporarilyUnavailable) => StatusCode::SERVICE_UNAVAILABLE,
        Ok(pb::ErrorCode::Conflict) => StatusCode::CONFLICT,
        Ok(pb::ErrorCode::NotFound) => StatusCode::NOT_FOUND,
        Ok(
            pb::ErrorCode::UnsupportedProtocolVersion
            | pb::ErrorCode::DowngradeRejected
            | pb::ErrorCode::UnsupportedCriticalExtension
            | pb::ErrorCode::CapabilityMismatch,
        ) => StatusCode::BAD_REQUEST,
        Ok(
            pb::ErrorCode::IntegrityFailure | pb::ErrorCode::Internal | pb::ErrorCode::Unspecified,
        )
        | Err(_) => StatusCode::BAD_GATEWAY,
    }
}

fn canonical_error_response(
    error: &pb::ErrorEnvelope,
    code: &'static str,
    message: &'static str,
) -> HttpResponse {
    api_error(canonical_http_status(error), code, message)
}

fn webrtc_error(
    error: &pb::ErrorEnvelope,
    code: &'static str,
    message: &'static str,
) -> HttpResponse {
    canonical_error_response(error, code, message)
}

fn grpc_http_status(status: &tonic::Status) -> StatusCode {
    match status.code() {
        tonic::Code::InvalidArgument => StatusCode::BAD_REQUEST,
        tonic::Code::Unauthenticated => StatusCode::UNAUTHORIZED,
        tonic::Code::PermissionDenied => StatusCode::FORBIDDEN,
        tonic::Code::NotFound => StatusCode::NOT_FOUND,
        tonic::Code::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
        tonic::Code::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_GATEWAY,
    }
}

fn grpc_error(status: &tonic::Status) -> HttpResponse {
    api_error(
        grpc_http_status(status),
        "upstream_rejected",
        "realtime upstream rejected the request",
    )
}

fn api_ok(
    code: &'static str,
    message: impl Into<String>,
    expires_at_unix_ms: Option<i64>,
    heartbeat_interval_ms: Option<u64>,
    accepted_recipient_count: Option<u32>,
) -> HttpResponse {
    api_ok_with_realtime_state(
        code,
        message,
        expires_at_unix_ms,
        heartbeat_interval_ms,
        accepted_recipient_count,
        RealtimeResponseState::default(),
    )
}

fn api_ok_with_realtime_state(
    code: &'static str,
    message: impl Into<String>,
    expires_at_unix_ms: Option<i64>,
    heartbeat_interval_ms: Option<u64>,
    accepted_recipient_count: Option<u32>,
    realtime_state: RealtimeResponseState,
) -> HttpResponse {
    json_response(
        StatusCode::OK,
        &ApiResponse {
            ok: true,
            code,
            message: message.into(),
            expires_at_unix_ms,
            heartbeat_interval_ms,
            accepted_recipient_count,
            session_sequence: realtime_state.session_sequence,
            admission_state: realtime_state.admission_state,
            media_policy: realtime_state.media_policy,
        },
    )
}

fn admission_state_name(value: i32) -> Option<&'static str> {
    match pb::RealtimeAdmissionState::try_from(value).ok()? {
        pb::RealtimeAdmissionState::WaitingRoom => Some("waiting_room"),
        pb::RealtimeAdmissionState::Admitted => Some("admitted"),
        pb::RealtimeAdmissionState::Closed => Some("closed"),
        // Terminal reason of a rejected heartbeat, never an admission state.
        pb::RealtimeAdmissionState::CallEnded | pb::RealtimeAdmissionState::Unspecified => None,
    }
}

fn empty_upstream() -> HttpResponse {
    api_error(
        StatusCode::BAD_GATEWAY,
        "invalid_upstream_response",
        "realtime upstream returned an incomplete response",
    )
}

fn api_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> HttpResponse {
    json_response(
        status,
        &ApiResponse {
            ok: false,
            code,
            message: message.into(),
            expires_at_unix_ms: None,
            heartbeat_interval_ms: None,
            accepted_recipient_count: None,
            session_sequence: None,
            admission_state: None,
            media_policy: None,
        },
    )
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> HttpResponse {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| {
        b"{\"ok\":false,\"code\":\"internal\",\"message\":\"response encoding failed\",\"expires_at_unix_ms\":null,\"heartbeat_interval_ms\":null,\"accepted_recipient_count\":null}".to_vec()
    });
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::from(bytes)))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn browser_media_assets_present() -> bool {
    let root = std::env::var_os("UCR_REALTIME_WEB_ASSET_DIR").map_or_else(
        || std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/static")),
        std::path::PathBuf::from,
    );
    if !browser_media_assets_present_in(&root) {
        return false;
    }
    // Release builds can pin the exact browser assets to the declared Git
    // revision. When either half of the policy is configured, require both.
    let manifest = std::env::var_os("UCR_REALTIME_WEB_RELEASE_MANIFEST");
    let source = std::env::var("UCR_REALTIME_WEB_EXPECTED_SOURCE_SHA").ok();
    match (manifest, source) {
        (None, None) => true, // local/development gateway retains legacy readiness
        (Some(manifest), Some(source)) => {
            browser_media_assets_match_manifest(&root, std::path::Path::new(&manifest), &source)
        }
        _ => false,
    }
}

#[cfg(feature = "field-trace")]
const FIELD_TRACE_NATIVE_BUNDLE_SHA: &str =
    include_str!(concat!(env!("OUT_DIR"), "/field-trace/native-sdk.sha256"));
#[cfg(feature = "field-trace")]
const FIELD_TRACE_BROWSER_SOURCE_SHA: &str =
    include_str!(concat!(env!("OUT_DIR"), "/field-trace/source.sha"));

fn browser_media_assets_match_manifest(
    root: &std::path::Path,
    manifest: &std::path::Path,
    expected_sha: &str,
) -> bool {
    use sha2::{Digest as _, Sha256};
    #[cfg(feature = "field-trace")]
    let field_native_expected = FIELD_TRACE_NATIVE_BUNDLE_SHA;
    #[cfg(feature = "field-trace")]
    if field_native_expected != "none" && expected_sha != FIELD_TRACE_BROWSER_SOURCE_SHA {
        return false;
    }
    if expected_sha.len() != 40 || !expected_sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    if manifest.is_symlink() {
        return false;
    }
    let Ok(raw) = std::fs::read(manifest) else {
        return false;
    };
    if raw.len() > 64 * 1024 {
        return false;
    }
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return false;
    };
    if document.get("schema").and_then(serde_json::Value::as_u64) != Some(1)
        || document
            .get("source_sha")
            .and_then(serde_json::Value::as_str)
            != Some(expected_sha)
    {
        return false;
    }
    let Some(files) = document.get("files").and_then(serde_json::Value::as_object) else {
        return false;
    };
    if files.len() != REFERENCE_MEDIA_ASSETS.len() {
        return false;
    }
    REFERENCE_MEDIA_ASSETS.iter().all(|(_, filename, _)| {
        let path = root.join(filename);
        if path.is_symlink() {
            return false;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            return false;
        };
        if bytes.is_empty() || bytes.len() > 16 * 1024 * 1024 {
            return false;
        }
        let Some(known) = files.get(*filename) else {
            return false;
        };
        let expected_length = known.get("size").and_then(serde_json::Value::as_u64);
        let expected_hash = known.get("sha256").and_then(serde_json::Value::as_str);
        #[cfg(feature = "field-trace")]
        if field_native_expected != "none"
            && *filename == "endpoint-media/reference_browser_media_installer.js"
            && expected_hash != Some(field_native_expected)
        {
            return false;
        }
        let mut actual_hash = String::with_capacity(64);
        for byte in Sha256::digest(&bytes) {
            use std::fmt::Write as _;
            let _ = write!(&mut actual_hash, "{byte:02x}");
        }
        expected_length == Some(bytes.len() as u64) && expected_hash == Some(actual_hash.as_str())
    })
}

fn browser_media_assets_present_in(root: &std::path::Path) -> bool {
    REFERENCE_MEDIA_ASSETS.iter().all(|(_, file, _)| {
        std::fs::metadata(root.join(file)).is_ok_and(|metadata| {
            metadata.is_file() && (1..=16 * 1024 * 1024).contains(&metadata.len())
        })
    })
}

fn reference_media_asset(path: &str) -> Option<(&'static str, &'static str)> {
    REFERENCE_MEDIA_ASSETS
        .iter()
        .find(|(route, _, _)| *route == path)
        .map(|(_, file, mime)| (*file, *mime))
}

fn serve_reference_media_asset(path: &str) -> HttpResponse {
    let Some((file, mime)) = reference_media_asset(path) else {
        return empty_response(StatusCode::NOT_FOUND);
    };
    // A configured release manifest must continue to match at the moment of
    // serving, not only during an earlier readiness probe. Never serve an
    // unverified E2EE module if a deploy replaces one of its files in-place.
    if (std::env::var_os("UCR_REALTIME_WEB_RELEASE_MANIFEST").is_some()
        || std::env::var_os("UCR_REALTIME_WEB_EXPECTED_SOURCE_SHA").is_some())
        && !browser_media_assets_present()
    {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "endpoint_media_integrity_mismatch",
            "Browser E2EE assets do not match the source-bound release manifest",
        );
    }
    // A deployment must provide the exact WASM and SDK bundles built for its
    // source revision. Never generate an adapter dynamically or load a remote
    // untrusted CDN script. Missing assets fail closed, not to plaintext media.
    let directory = std::env::var_os("UCR_REALTIME_WEB_ASSET_DIR").map_or_else(
        || std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/static")),
        std::path::PathBuf::from,
    );
    match std::fs::read(directory.join(file)) {
        #[cfg(feature = "field-trace")]
        Ok(ref bytes)
            if FIELD_TRACE_NATIVE_BUNDLE_SHA != "none"
                && file == "endpoint-media/reference_browser_media_installer.js"
                && sha256_hex(bytes) != FIELD_TRACE_NATIVE_BUNDLE_SHA =>
        {
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "endpoint_media_integrity_mismatch",
                "Native diagnostics SDK does not match the compiled source-bound overlay",
            )
        }
        Ok(bytes) if !bytes.is_empty() && bytes.len() <= 16 * 1024 * 1024 => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, mime)
            .header(CACHE_CONTROL, "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .body(full_body(Bytes::from(bytes)))
            .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR)),
        _ => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "endpoint_media_asset_missing",
            "Authorized endpoint E2EE package not installed on the gateway",
        ),
    }
}

// ---- Revision-addressed browser E2EE assets ---------------------------
// The logical asset URLs above are MUTABLE across deploys and stay no-store.
// The same verified bytes are additionally served under an immutable
// release-revision path `/r/<revision>/<logical route>`. The revision is
// derived from the SHA-256 of every asset (the same value
// tools/verify_release_artifacts.py records in the release manifest), so a
// revision URL can never name different bytes: a stale revision is 404 and
// every revisioned response is re-hashed against the revision before it is
// served. Entry documents stay no-store and carry an import map with SRI
// (`integrity`) plus a non-executable JSON block for the WASM binary.
const ASSET_REVISION_DOMAIN: &str = "ucr-browser-release.v1\n";
const REVISIONED_ASSET_PREFIX: &str = "/r/";
const IMMUTABLE_ASSET_CACHE_CONTROL: &str = "private, max-age=31536000, immutable";

#[derive(Debug)]
struct RevisionedAsset {
    route: &'static str,
    /// JavaScript module (import-mapped) rather than a fetched binary.
    module: bool,
    sha256_hex: String,
    integrity: String,
}

#[derive(Debug)]
struct AssetRevision {
    revision: String,
    source_sha: Option<String>,
    assets: Vec<RevisionedAsset>,
}

type AssetFingerprint = Vec<(u64, Option<std::time::SystemTime>)>;

fn reference_media_asset_root() -> std::path::PathBuf {
    std::env::var_os("UCR_REALTIME_WEB_ASSET_DIR").map_or_else(
        || std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/static")),
        std::path::PathBuf::from,
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Deterministic release revision over (filename, sha256, size), sorted by
/// filename. Mirrors `release_revision()` in `tools/verify_release_artifacts.py`.
fn browser_release_revision(entries: &[(&str, &str, u64)]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|left, right| left.0.cmp(right.0));
    let mut canonical = String::from(ASSET_REVISION_DOMAIN);
    for (name, hash, size) in sorted {
        canonical.push_str(name);
        canonical.push('\0');
        canonical.push_str(hash);
        canonical.push('\0');
        canonical.push_str(&size.to_string());
        canonical.push('\n');
    }
    sha256_hex(canonical.as_bytes())[..32].to_owned()
}

fn compute_asset_revision(root: &std::path::Path) -> Option<AssetRevision> {
    use sha2::{Digest as _, Sha256};
    let manifest = std::env::var_os("UCR_REALTIME_WEB_RELEASE_MANIFEST");
    let source = std::env::var("UCR_REALTIME_WEB_EXPECTED_SOURCE_SHA").ok();
    match (&manifest, &source) {
        (None, None) => {}
        (Some(manifest), Some(source)) => {
            if !browser_media_assets_match_manifest(root, std::path::Path::new(manifest), source) {
                return None;
            }
        }
        _ => return None,
    }
    let mut assets = Vec::with_capacity(REFERENCE_MEDIA_ASSETS.len());
    let mut entries = Vec::with_capacity(REFERENCE_MEDIA_ASSETS.len());
    for (route, file, mime) in REFERENCE_MEDIA_ASSETS {
        let path = root.join(file);
        if path.is_symlink() {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        if bytes.is_empty() || bytes.len() > 16 * 1024 * 1024 {
            return None;
        }
        let digest = Sha256::digest(&bytes);
        let sha256_hex = sha256_hex(&bytes);
        assets.push(RevisionedAsset {
            route,
            module: mime.starts_with("text/javascript"),
            integrity: format!("sha256-{}", STANDARD.encode(digest.as_slice())),
            sha256_hex: sha256_hex.clone(),
        });
        entries.push((file, sha256_hex, bytes.len() as u64));
    }
    let borrowed: Vec<(&str, &str, u64)> = entries
        .iter()
        .map(|(file, hash, size)| (*file, hash.as_str(), *size))
        .collect();
    let revision = browser_release_revision(&borrowed);
    // A manifest that names a revision must name THIS revision.
    if let Some(manifest) = manifest {
        let raw = std::fs::read(manifest).ok()?;
        let document = serde_json::from_slice::<serde_json::Value>(&raw).ok()?;
        if let Some(recorded) = document.get("revision")
            && recorded.as_str() != Some(revision.as_str())
        {
            return None;
        }
    }
    Some(AssetRevision {
        revision,
        source_sha: source.map(|sha| sha.to_ascii_lowercase()),
        assets,
    })
}

fn asset_fingerprint(root: &std::path::Path) -> Option<AssetFingerprint> {
    REFERENCE_MEDIA_ASSETS
        .iter()
        .map(|(_, file, _)| {
            let metadata = std::fs::symlink_metadata(root.join(file)).ok()?;
            metadata
                .is_file()
                .then(|| (metadata.len(), metadata.modified().ok()))
        })
        .collect()
}

/// The current verified asset revision, recomputed only when an asset file's
/// size or mtime changes. `None` keeps every page on the no-store URLs.
fn current_asset_revision() -> Option<std::sync::Arc<AssetRevision>> {
    type Cache = Option<(AssetFingerprint, Option<std::sync::Arc<AssetRevision>>)>;
    static CACHE: std::sync::Mutex<Cache> = std::sync::Mutex::new(None);
    let root = reference_media_asset_root();
    // A cached digest is not release authorization. Revalidate the same
    // configured manifest policy as the logical asset route on every use.
    // In particular, deletion/replacement must immediately revoke the URL.
    let manifest = std::env::var_os("UCR_REALTIME_WEB_RELEASE_MANIFEST");
    let source = std::env::var("UCR_REALTIME_WEB_EXPECTED_SOURCE_SHA").ok();
    if manifest.is_some() || source.is_some() {
        return compute_asset_revision(&root).map(std::sync::Arc::new);
    }
    let fingerprint = asset_fingerprint(&root)?;
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((known, revision)) = cache.as_ref()
        && *known == fingerprint
    {
        return revision.clone();
    }
    let revision = compute_asset_revision(&root).map(std::sync::Arc::new);
    *cache = Some((fingerprint, revision.clone()));
    revision
}

fn revisioned_reference_media_asset(path: &str) -> Option<(&str, &'static str)> {
    let rest = path.strip_prefix(REVISIONED_ASSET_PREFIX)?;
    let (revision, route) = rest.split_at(rest.find('/')?);
    if revision.len() != 32 || !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    REFERENCE_MEDIA_ASSETS
        .iter()
        .find(|(known, _, _)| *known == route)
        .map(|(known, _, _)| (revision, *known))
}

fn serve_revisioned_media_asset(revision: &str, route: &str) -> HttpResponse {
    let not_found = || {
        Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header(CACHE_CONTROL, "no-store")
            .body(full_body(Bytes::new()))
            .unwrap_or_else(|_| empty_response(StatusCode::NOT_FOUND))
    };
    let Some(current) = current_asset_revision() else {
        return not_found();
    };
    if current.revision != revision {
        return not_found();
    }
    let (Some((file, mime)), Some(expected)) = (
        reference_media_asset(route),
        current.assets.iter().find(|asset| asset.route == route),
    ) else {
        return not_found();
    };
    match std::fs::read(reference_media_asset_root().join(file)) {
        // Re-hash at serve time: an immutable URL never carries other bytes.
        Ok(bytes) if sha256_hex(&bytes) == expected.sha256_hex => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, mime)
            .header(CACHE_CONTROL, IMMUTABLE_ASSET_CACHE_CONTROL)
            .header("X-Content-Type-Options", "nosniff")
            .body(full_body(Bytes::from(bytes)))
            .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR)),
        _ => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "endpoint_media_integrity_mismatch",
            "Browser E2EE asset changed after its release revision was published",
        ),
    }
}

/// Import map (module remapping + SRI) and a non-executable JSON description
/// for the WASM binary, inserted at the top of `<head>` of an entry document.
fn asset_revision_head(revision: &AssetRevision) -> String {
    use sha2::{Digest as _, Sha256};
    let url = |route: &str| format!("{REVISIONED_ASSET_PREFIX}{}{route}", revision.revision);
    let mut imports = serde_json::Map::new();
    let mut integrity = serde_json::Map::new();
    let mut assets = serde_json::Map::new();
    for asset in &revision.assets {
        let target = url(asset.route);
        if asset.module {
            imports.insert(asset.route.to_owned(), target.clone().into());
            integrity.insert(target.clone(), asset.integrity.clone().into());
        }
        assets.insert(
            asset.route.to_owned(),
            serde_json::json!({"url": target, "integrity": asset.integrity}),
        );
    }
    // Shipped in the web binary alongside client.html.
    for (path, source) in [
        ("/peer_stats_reader.js", PEER_STATS_READER_JS),
        ("/media_diagnostics.js", MEDIA_DIAGNOSTICS_JS),
        ("/transport_leg_owner.js", TRANSPORT_LEG_OWNER_JS),
        ("/standby_transport.js", STANDBY_TRANSPORT_JS),
        ("/audio_playout_observer.js", AUDIO_PLAYOUT_OBSERVER_JS),
        ("/webrtc_session.js", WEBRTC_SESSION_JS),
        ("/client.js", CLIENT_JS),
        ("/rtp_stats_scope.js", RTP_STATS_SCOPE_JS),
        ("/media_arbiter.js", MEDIA_ARBITER_JS),
        ("/media_applier.js", MEDIA_APPLIER_JS),
        ("/video_controller.js", VIDEO_CONTROLLER_JS),
        ("/recovery_controller.js", RECOVERY_CONTROLLER_JS),
        ("/webcodecs_pipeline.js", WEBCODECS_PIPELINE_JS),
        ("/audio_denoise.js", DENOISE_JS),
        ("/audio_denoise_worklet.js", DENOISE_WORKLET_JS),
    ] {
        let digest = STANDARD.encode(Sha256::digest(source.as_bytes()));
        integrity.insert(path.to_owned(), format!("sha256-{digest}").into());
    }
    let map = serde_json::json!({"imports": imports, "integrity": integrity});
    let data = serde_json::json!({"revision": revision.revision, "sourceSha": revision.source_sha, "assets": assets});
    format!(
        "<script type=\"importmap\">{map}</script>\
         <script type=\"application/json\" id=\"ucr-asset-revision\">{data}</script>"
    )
}

fn with_asset_revision(html: &str) -> std::borrow::Cow<'_, str> {
    let Some(revision) = current_asset_revision() else {
        return std::borrow::Cow::Borrowed(html);
    };
    let Some(head) = html.find("<head>") else {
        return std::borrow::Cow::Borrowed(html);
    };
    let at = head + "<head>".len();
    let mut out = String::with_capacity(html.len() + 1024);
    out.push_str(&html[..at]);
    out.push_str(&asset_revision_head(&revision));
    out.push_str(&html[at..]);
    std::borrow::Cow::Owned(out)
}

/// CSP hash sources for inline executable scripts, including import maps.
fn inline_script_hashes(html: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hashes = String::new();
    for open_tag in ["<script>", "<script type=\"importmap\">"] {
        let mut rest = html;
        while let Some(open) = rest.find(open_tag) {
            let body_start = open + open_tag.len();
            let Some(close) = rest[body_start..].find("</script>") else {
                break;
            };
            let body = &rest[body_start..body_start + close];
            hashes.push_str(" 'sha256-");
            hashes.push_str(&STANDARD.encode(Sha256::digest(body.as_bytes()).as_slice()));
            hashes.push('\'');
            rest = &rest[body_start + close..];
        }
    }
    hashes
}

fn first_party_start_response() -> HttpResponse {
    let html = with_asset_revision(FIRST_PARTY_START_HTML).into_owned();
    // Only the server-generated import map is inline; it is hash-pinned.
    let csp = format!(
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'{}; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        inline_script_hashes(&html)
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header("Referrer-Policy", "no-referrer")
        .header("X-Content-Type-Options", "nosniff")
        .header("Content-Security-Policy", csp)
        .body(full_body(Bytes::from(html)))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn first_party_start_js_response() -> HttpResponse {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/javascript; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .body(full_body(Bytes::from_static(
            FIRST_PARTY_START_JS.as_bytes(),
        )))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn html_response(status: StatusCode, html: &'static str) -> HttpResponse {
    html_body_response(status, html.to_owned())
}

/// Hash the exact inline bootstrap scripts rather than enabling unsafe-inline.
/// Endpoint MLS needs wasm-unsafe-eval, but arbitrary script evaluation is denied.
/// Same-origin iframe embedding is the default; only operator-allowlisted
/// HTTPS origins can frame the call document. Invalid input fails closed.
fn frame_ancestor_policy(config: Option<&str>) -> (String, bool) {
    let mut sources = vec!["'self'".to_owned()];
    let Some(config) = config.filter(|value| !value.trim().is_empty()) else {
        return ("'self'".to_owned(), false);
    };
    if config.len() > 2048 {
        return ("'self'".to_owned(), false);
    }
    for origin in config.split_whitespace() {
        if sources.len() > 16 || !origin.starts_with("https://") {
            return ("'self'".to_owned(), false);
        }
        let Ok(uri) = origin.parse::<hyper::Uri>() else {
            return ("'self'".to_owned(), false);
        };
        if uri.scheme_str() != Some("https")
            || uri
                .authority()
                .is_none_or(|authority| authority.host().is_empty())
            || uri
                .path_and_query()
                .is_some_and(|path| path.as_str() != "/")
            || !origin[8..].bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
            })
        {
            return ("'self'".to_owned(), false);
        }
        if !sources.iter().any(|source| source == origin) {
            sources.push(origin.to_owned());
        }
    }
    let cross_origin = sources.len() > 1;
    (sources.join(" "), cross_origin)
}

fn call_document_csp(html: &str, frame_ancestors: &str) -> String {
    let hashes = inline_script_hashes(html);
    format!(
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'{hashes}; \
         style-src 'self' 'unsafe-inline'; img-src 'self' https: data: blob:; \
         media-src 'self' blob:; worker-src 'self' blob:; \
         connect-src 'self' http://127.0.0.1:* http://localhost:* http://[::1]:*; \
         object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors {frame_ancestors}"
    )
}

fn html_body_response(status: StatusCode, html: String) -> HttpResponse {
    let configured = std::env::var("UCR_REALTIME_WEB_FRAME_ANCESTORS").ok();
    html_body_response_with_policy(status, html, frame_ancestor_policy(configured.as_deref()))
}

fn html_body_response_with_policy(
    status: StatusCode,
    html: String,
    (ancestors, cross_origin): (String, bool),
) -> HttpResponse {
    let html = match with_asset_revision(&html) {
        std::borrow::Cow::Owned(revisioned) => revisioned,
        std::borrow::Cow::Borrowed(_) => html,
    };
    let csp = call_document_csp(&html, &ancestors);
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header("Referrer-Policy", "no-referrer")
        .header("X-Content-Type-Options", "nosniff")
        .header(
            "Permissions-Policy",
            "camera=(self), microphone=(self), display-capture=(self), geolocation=()",
        )
        .header("Content-Security-Policy", csp);
    // X-Frame-Options cannot express cross-origin allowlists.
    if !cross_origin {
        builder = builder.header("X-Frame-Options", "SAMEORIGIN");
    }
    builder
        .body(full_body(Bytes::from(html)))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn room_page() -> String {
    // The lobby and the call are one document. The sentinel reveals the form.
    // Conference routes keep the placeholder, so they have no lobby. The
    // browser posts room enrollment to this origin; the gateway forwards it.
    CLIENT_HTML.replace("\"%%UCR_ROOM_API%%\"", "\"same-origin\"")
}

fn optional_authorization(headers: &hyper::HeaderMap) -> Option<String> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    if !forwardable_authorization(value) {
        return None;
    }
    Some(value.to_owned())
}

fn forwarded_authorization(authorization: Option<&str>) -> String {
    let Some(value) = authorization else {
        return String::new();
    };
    if !forwardable_authorization(value) {
        return String::new();
    }
    format!("Authorization: {value}\r\n")
}

fn forwardable_authorization(value: &str) -> bool {
    value.len() <= MAX_BEARER_BYTES.saturating_add(7)
        && value.starts_with("Bearer ")
        && !value
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
}

fn chat_requires_room_moderation(call_id: &str) -> bool {
    !call_id.starts_with("fp-m-")
}

async fn admit_room_chat(state: &AppState, token: &str) -> Result<(), HttpResponse> {
    if token.is_empty() || token.len() > MAX_BEARER_BYTES || token.chars().any(char::is_whitespace)
    {
        return Ok(());
    }
    let authorization = format!("Bearer {token}");
    match tokio::time::timeout(
        ROOM_PROXY_TIMEOUT,
        read_room_proxy(
            state.room_api,
            "/v1/room/chat-admit",
            b"{}",
            Some(authorization.as_str()),
        ),
    )
    .await
    {
        Ok(Ok((status, _))) if status.is_success() => Ok(()),
        Ok(Ok((status, payload))) => Err(json_bytes_response(status, payload)),
        _ => Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "moderation_unavailable",
            "room moderation check unavailable",
        )),
    }
}

/// Room "viewing copies" are recordings of DECRYPTED call media made by the
/// local-room client. They are opt-in (`UCR_ROOM_VIEWING_COPIES=true`, default
/// off) and, when enabled, every route requires a room bearer that the room
/// API accepts; a copy can only be replaced by the bearer that created it and
/// the directory is bounded. Before this, the routes were public: anyone could
/// list and download every copy and write 32 MiB files without limit.
static VIEWING_STORAGE_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
const MAX_VIEWING_COPIES: usize = 64;
const MAX_VIEWING_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn room_viewing_copies_enabled() -> bool {
    std::env::var("UCR_ROOM_VIEWING_COPIES").is_ok_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

fn room_viewing_path(method: &Method, path: &str) -> bool {
    (method == Method::GET && (path == "/room/viewings" || path.starts_with("/room/viewings/")))
        || (method == Method::POST && path == "/v1/room/viewing")
}

fn viewing_owner(token: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(token.as_bytes());
    digest
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn viewing_quota_allows(directory: &std::path::Path, id: &str, incoming: usize) -> bool {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return false;
    };
    let mut copies = 0_usize;
    let mut total = 0_u64;
    let replacement = format!("{id}.webm");
    for entry in entries {
        let Ok(entry) = entry else { return false };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        if std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "webm")
        {
            let Ok(meta) = entry.metadata() else {
                return false;
            };
            if !meta.is_file() {
                return false;
            }
            if name != replacement {
                copies += 1;
                total = total.saturating_add(meta.len());
            }
        }
    }
    copies < MAX_VIEWING_COPIES && total.saturating_add(incoming as u64) <= MAX_VIEWING_TOTAL_BYTES
}

fn viewing_member_confirmed(payload: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    value.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
        && matches!(
            value.get("selfRole").and_then(serde_json::Value::as_str),
            Some("attendee" | "speaker" | "owner")
        )
        && value.get("selfActive").and_then(serde_json::Value::as_bool) == Some(true)
        && value
            .get("selfCallMatches")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && value
            .get("selfBlocked")
            .and_then(serde_json::Value::as_bool)
            == Some(false)
}

async fn admit_room_viewing(state: &AppState, token: &str) -> Result<(), HttpResponse> {
    let authorization = format!("Bearer {token}");
    match tokio::time::timeout(
        ROOM_PROXY_TIMEOUT,
        read_room_proxy(
            state.room_api,
            "/v1/room/roster",
            b"{}",
            Some(authorization.as_str()),
        ),
    )
    .await
    {
        Ok(Ok((status, payload))) if status.is_success() && viewing_member_confirmed(&payload) => {
            Ok(())
        }
        Ok(Ok((status, _))) if status.is_success() || status.is_client_error() => Err(api_error(
            StatusCode::FORBIDDEN,
            "viewing_forbidden",
            "room membership is required for viewing copies",
        )),
        _ => Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "viewing_unavailable",
            "room membership check unavailable",
        )),
    }
}

async fn handle_room_viewing(
    request: Request<Incoming>,
    state: &AppState,
    method: &Method,
    path: &str,
) -> HttpResponse {
    if !room_viewing_copies_enabled() {
        return api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "viewing copies are disabled",
        );
    }
    let token = match bearer_from_headers(request.headers()) {
        Ok(token) => token,
        Err(error) => return error.into_response(),
    };
    if let Err(response) = admit_room_viewing(state, &token).await {
        return response;
    }
    let owner = viewing_owner(&token);
    if *method == Method::GET {
        return match path.strip_prefix("/room/viewings/") {
            Some(id) => serve_viewing(id, &owner),
            None => list_viewings(&owner),
        };
    }
    let viewing_id = viewing_id_header(request.headers());
    match bounded_body_limit(request.into_body(), MAX_VIEWING_BYTES).await {
        Ok(body) => store_viewing(viewing_id.as_deref(), &owner, &body),
        Err(error) => error.into_response(),
    }
}

fn viewing_id_header(headers: &hyper::HeaderMap) -> Option<String> {
    let value = headers.get("x-ucr-viewing-id")?.to_str().ok()?;
    viewing_id(value).map(str::to_owned)
}

fn viewing_id(value: &str) -> Option<&str> {
    if (1..=80).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        Some(value)
    } else {
        None
    }
}

fn room_state_dir() -> std::path::PathBuf {
    if let Ok(value) = std::env::var("UCR_ROOM_STATE")
        && !value.is_empty()
        && !value.contains('\0')
    {
        return std::path::PathBuf::from(value);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return std::path::PathBuf::from(home).join(".local/share/ucr-room");
    }
    std::env::temp_dir().join("ucr-room-state")
}

fn viewing_directory() -> std::path::PathBuf {
    room_state_dir().join("viewing")
}

fn ensure_private_viewing_dir(directory: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private_viewing(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()
}

fn store_viewing(id: Option<&str>, owner: &str, body: &[u8]) -> HttpResponse {
    store_viewing_at(&viewing_directory(), id, owner, body)
}

fn store_viewing_at(
    directory: &std::path::Path,
    id: Option<&str>,
    owner: &str,
    body: &[u8],
) -> HttpResponse {
    let Some(id) = id.and_then(viewing_id) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_viewing",
            "viewing id is invalid",
        );
    };
    if body.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_viewing",
            "viewing copy is empty",
        );
    }
    let Ok(_guard) = VIEWING_STORAGE_GATE.lock() else {
        return empty_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    if ensure_private_viewing_dir(directory).is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "viewing_unavailable",
            "viewing copy could not be stored",
        );
    }
    // An existing copy may only be replaced by the bearer that created it.
    let webm = directory.join(format!("{id}.webm"));
    let metadata = directory.join(format!("{id}.json"));
    if (webm.exists() || metadata.exists()) && !viewing_owned_by(directory, id, owner) {
        return api_error(
            StatusCode::FORBIDDEN,
            "viewing_forbidden",
            "viewing copy belongs to another participant",
        );
    }
    if !viewing_quota_allows(directory, id, body.len()) {
        return api_error(
            StatusCode::INSUFFICIENT_STORAGE,
            "viewing_quota",
            "viewing storage quota exhausted",
        );
    }
    let temporary = directory.join(format!("{id}.webm.tmp"));
    if write_private_viewing(&temporary, body).is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "viewing_unavailable",
            "viewing copy could not be stored",
        );
    }
    if std::fs::rename(&temporary, &webm).is_err() {
        let _ = std::fs::remove_file(&temporary);
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "viewing_unavailable",
            "viewing copy could not be stored",
        );
    }
    let meta = serde_json::json!({
        "id": id,
        "bytes": body.len(),
        "updatedAt": unix_time_ms(),
        "owner": owner,
    });
    if write_private_viewing(
        &directory.join(format!("{id}.json")),
        meta.to_string().as_bytes(),
    )
    .is_err()
    {
        let _ = std::fs::remove_file(&webm);
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "viewing_unavailable",
            "viewing metadata could not be stored",
        );
    }
    json_response(StatusCode::OK, &serde_json::json!({"ok": true, "id": id}))
}

// Do not expose historical plaintext copies or other members' copies. The
// bearer is already verified by the canonical room owner before this check.
fn viewing_owned_by(directory: &std::path::Path, id: &str, owner: &str) -> bool {
    std::fs::read(directory.join(format!("{id}.json")))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_some_and(|meta| meta.get("owner").and_then(serde_json::Value::as_str) == Some(owner))
}

fn list_viewings(owner: &str) -> HttpResponse {
    list_viewings_at(&viewing_directory(), owner)
}

fn list_viewings_at(directory: &std::path::Path, owner: &str) -> HttpResponse {
    let Ok(_guard) = VIEWING_STORAGE_GATE.lock() else {
        return empty_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    let mut viewings = Vec::new();
    if let Ok(entries) = std::fs::read_dir(directory) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            if viewing_id(id).is_none() {
                continue;
            }
            let Ok(bytes) = std::fs::read(entry.path()) else {
                continue;
            };
            let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                continue;
            };
            if value.get("owner").and_then(serde_json::Value::as_str) != Some(owner) {
                continue;
            }
            viewings.push(serde_json::json!({
                "id": value.get("id").cloned().unwrap_or_default(),
                "bytes": value.get("bytes").cloned().unwrap_or_default(),
                "updatedAt": value.get("updatedAt").cloned().unwrap_or_default(),
            }));
        }
    }
    viewings.sort_by_key(|item| std::cmp::Reverse(viewing_time(item)));
    json_response(
        StatusCode::OK,
        &serde_json::json!({"ok": true, "viewings": viewings}),
    )
}

fn viewing_time(value: &serde_json::Value) -> i64 {
    value
        .get("updatedAt")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0)
}

fn serve_viewing(id: &str, owner: &str) -> HttpResponse {
    serve_viewing_at(&viewing_directory(), id, owner)
}

fn serve_viewing_at(directory: &std::path::Path, id: &str, owner: &str) -> HttpResponse {
    let Ok(_guard) = VIEWING_STORAGE_GATE.lock() else {
        return empty_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Some(id) = viewing_id(id) else {
        return api_error(StatusCode::NOT_FOUND, "not_found", "viewing copy not found");
    };
    if !viewing_owned_by(directory, id, owner) {
        return api_error(StatusCode::NOT_FOUND, "not_found", "viewing copy not found");
    }
    let path = directory.join(format!("{id}.webm"));
    match std::fs::read(&path) {
        Ok(bytes) if !bytes.is_empty() && bytes.len() <= MAX_VIEWING_BYTES => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "video/webm")
            .header(CACHE_CONTROL, "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .body(full_body(Bytes::from(bytes)))
            .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR)),
        _ => api_error(StatusCode::NOT_FOUND, "not_found", "viewing copy not found"),
    }
}

fn unix_time_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis()),
    )
    .unwrap_or(i64::MAX)
}

fn room_proxy_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/room/reserve"
            | "/v1/room/trust"
            | "/v1/room/inspect"
            | "/v1/room/join"
            | "/v1/room/enter"
            | "/v1/room/roster"
            | "/v1/room/moderate"
            | "/v1/room/chat-admit"
    )
}

fn room_api_socket() -> Result<SocketAddr, String> {
    parse_room_api_socket(&room_api_base())
}

fn parse_room_api_socket(base: &str) -> Result<SocketAddr, String> {
    let validated = validate_room_api_base(base)?;
    let rest = validated
        .strip_prefix("http://")
        .ok_or_else(|| "room API must be an http loopback URL".to_owned())?;
    let (ip, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or_else(|| "room API IPv6 address is incomplete".to_owned())?;
        if host != "::1" {
            return Err("room API host must be loopback".to_owned());
        }
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| "room API port is required".to_owned())?;
        (IpAddr::V6(Ipv6Addr::LOCALHOST), port)
    } else {
        let (host, port) = rest
            .split_once(':')
            .ok_or_else(|| "room API port is required".to_owned())?;
        if host != "127.0.0.1" && host != "localhost" {
            return Err("room API host must be loopback".to_owned());
        }
        (IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    };
    let port_number: u16 = port
        .parse()
        .map_err(|_| "room API port is invalid".to_owned())?;
    Ok(SocketAddr::new(ip, port_number))
}

async fn room_status_response(addr: SocketAddr) -> HttpResponse {
    if canonical_room_ready(addr).await {
        json_bytes_response(
            StatusCode::OK,
            br#"{"ok":true,"transport":"canonical-room-ready"}"#.to_vec(),
        )
    } else {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "room_backend_unavailable",
            "Эфир временно недоступен: production-сервис комнаты не готов",
        )
    }
}

async fn canonical_room_ready(addr: SocketAddr) -> bool {
    // A listening port is insufficient: ucr-dev --room owns an unrelated
    // SQLite store and grants, and must never be accepted as production.
    // Only a same-loopback adapter backed by the canonical runtime may
    // acknowledge this dedicated production contract. Do not infer E2EE
    // or signed-grant admission from generic /readyz.
    matches!(
        tokio::time::timeout(
            Duration::from_millis(900),
            read_room_proxy(addr, "/v1/room/capabilities", b"{}", None)
        ).await,
        Ok(Ok((status, payload))) if status == StatusCode::OK
            && serde_json::from_slice::<serde_json::Value>(&payload).ok().is_some_and(|value| {
                value.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
                    && value.get("owner").and_then(serde_json::Value::as_str)
                        == Some("canonical-ucr-runtime")
                    && value.get("capability").and_then(serde_json::Value::as_str)
                        == Some("production-room-enrollment-v1")
            })
    )
}

async fn proxy_room_post(
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    authorization: Option<&str>,
) -> HttpResponse {
    if !room_proxy_path(path) {
        return api_error(StatusCode::NOT_FOUND, "not_found", "room route not found");
    }
    match tokio::time::timeout(
        ROOM_PROXY_TIMEOUT,
        read_room_proxy(addr, path, body, authorization),
    )
    .await
    {
        Ok(Ok((status, payload))) => json_bytes_response(status, payload),
        Ok(Err(error)) => error.into_response(),
        Err(_) => api_error(
            StatusCode::GATEWAY_TIMEOUT,
            "room_timeout",
            "local room did not answer",
        ),
    }
}

async fn read_room_proxy(
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    authorization: Option<&str>,
) -> Result<(StatusCode, Vec<u8>), GatewayFailure> {
    let mut stream = TcpStream::connect(addr).await.map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        )
    })?;
    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
        forwarded_authorization(authorization),
        body.len()
    );
    stream.write_all(header.as_bytes()).await.map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        )
    })?;
    stream.write_all(body).await.map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        )
    })?;
    stream.flush().await.map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        )
    })?;
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        if let Some(parsed) = parse_room_proxy_response(&buffer)? {
            return Ok(parsed);
        }
        let read = stream.read(&mut chunk).await.map_err(|_| {
            GatewayFailure::new(
                StatusCode::BAD_GATEWAY,
                "room_unreachable",
                "local room did not answer",
            )
        })?;
        if read == 0 {
            return Err(GatewayFailure::new(
                StatusCode::BAD_GATEWAY,
                "room_unreachable",
                "local room did not answer",
            ));
        }
        if buffer.len().saturating_add(read) > MAX_ROOM_PROXY_RESPONSE_BYTES + 4096 {
            return Err(GatewayFailure::new(
                StatusCode::BAD_GATEWAY,
                "room_unreachable",
                "local room did not answer",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn parse_room_proxy_response(
    buffer: &[u8],
) -> Result<Option<(StatusCode, Vec<u8>)>, GatewayFailure> {
    let Some(split) = buffer.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Ok(None);
    };
    let header = std::str::from_utf8(&buffer[..split]).map_err(|_| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        )
    })?;
    let mut lines = header.lines();
    let status_line = lines.next().ok_or_else(|| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        )
    })?;
    let mut parts = status_line.split(' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        ));
    }
    let status = parts
        .next()
        .unwrap_or("")
        .parse::<u16>()
        .ok()
        .and_then(|code| StatusCode::from_u16(code).ok())
        .ok_or_else(|| {
            GatewayFailure::new(
                StatusCode::BAD_GATEWAY,
                "room_unreachable",
                "local room did not answer",
            )
        })?;
    let mut content_length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            content_length = Some(value.trim().parse::<usize>().map_err(|_| {
                GatewayFailure::new(
                    StatusCode::BAD_GATEWAY,
                    "room_unreachable",
                    "local room did not answer",
                )
            })?);
        }
    }
    let content_length = content_length.ok_or_else(|| {
        GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        )
    })?;
    if content_length > MAX_ROOM_PROXY_RESPONSE_BYTES {
        return Err(GatewayFailure::new(
            StatusCode::BAD_GATEWAY,
            "room_unreachable",
            "local room did not answer",
        ));
    }
    let body_start = split + 4;
    if buffer.len() < body_start + content_length {
        return Ok(None);
    }
    Ok(Some((
        status,
        buffer[body_start..body_start + content_length].to_vec(),
    )))
}

fn json_bytes_response(status: StatusCode, payload: Vec<u8>) -> HttpResponse {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::from(payload)))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn room_api_base() -> String {
    let configured =
        std::env::var("UCR_ROOM_API").unwrap_or_else(|_| "http://127.0.0.1:43123".to_owned());
    validate_room_api_base(&configured).unwrap_or_else(|error| {
        eprintln!("ucr-realtime-web: ignoring UCR_ROOM_API: {error}");
        "http://127.0.0.1:43123".to_owned()
    })
}

fn validate_room_api_base(value: &str) -> Result<String, String> {
    if value.len() > 128
        || value.chars().any(|character| {
            character.is_control() || matches!(character, '"' | '\\' | '<' | '>' | ' ' | '\'' | '`')
        })
    {
        return Err("room API address contains unsupported characters".to_owned());
    }
    let Some(rest) = value.strip_prefix("http://") else {
        return Err("room API must be an http loopback URL".to_owned());
    };
    let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let Some((host, after)) = bracketed.split_once(']') else {
            return Err("room API IPv6 address is incomplete".to_owned());
        };
        if host != "::1" {
            return Err("room API host must be loopback".to_owned());
        }
        let Some(port) = after.strip_prefix(':') else {
            return Err("room API port is required".to_owned());
        };
        ("[::1]", port)
    } else {
        let Some((host, port)) = rest.split_once(':') else {
            return Err("room API port is required".to_owned());
        };
        if host != "127.0.0.1" && host != "localhost" {
            return Err("room API host must be loopback".to_owned());
        }
        (host, port)
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) || port.len() > 5 {
        return Err("room API port is invalid".to_owned());
    }
    let port_number: u16 = port
        .parse()
        .map_err(|_| "room API port is invalid".to_owned())?;
    if port_number == 0 {
        return Err("room API port is invalid".to_owned());
    }
    Ok(format!("http://{host}:{port_number}"))
}

fn text_response(status: StatusCode, text: &'static str) -> HttpResponse {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::from_static(text.as_bytes())))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn full_body(bytes: Bytes) -> HttpBody {
    Full::new(bytes).boxed_unsync()
}

fn empty_response(status: StatusCode) -> HttpResponse {
    Response::builder()
        .status(status)
        .body(full_body(Bytes::new()))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}

#[cfg(test)]
mod tests {
    const CLIENT_SOURCE: &str = concat!(
        include_str!("../static/client.html"),
        include_str!("../static/media_diagnostics.js"),
        include_str!("../static/webcodecs_pipeline.js"),
        include_str!("../static/transport_leg_owner.js"),
        include_str!("../static/standby_transport.js"),
        include_str!("../static/webrtc_session.js"),
        include_str!("../static/client.js"),
    );

    fn viewing_test_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ucr-viewing-test-{tag}-{}-{}",
            std::process::id(),
            super::unix_time_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn room_viewing_copies_are_off_by_default_and_routes_are_exact() {
        if std::env::var_os("UCR_ROOM_VIEWING_COPIES").is_none() {
            assert!(!super::room_viewing_copies_enabled());
        }
        let get = hyper::Method::GET;
        let post = hyper::Method::POST;
        assert!(super::room_viewing_path(&get, "/room/viewings"));
        assert!(super::room_viewing_path(&get, "/room/viewings/abc"));
        assert!(super::room_viewing_path(&post, "/v1/room/viewing"));
        assert!(!super::room_viewing_path(&post, "/room/viewings"));
        assert!(!super::room_viewing_path(&get, "/v1/room/viewing"));
        assert_ne!(super::viewing_owner("a"), super::viewing_owner("b"));
        assert_eq!(super::viewing_owner("a").len(), 64);
    }

    #[test]
    fn viewing_copy_cannot_be_overwritten_by_another_bearer_and_list_hides_owner() {
        use hyper::StatusCode;
        let dir = viewing_test_dir("owner");
        let alice = super::viewing_owner("alice-token");
        let mallory = super::viewing_owner("mallory-token");
        assert_eq!(
            super::store_viewing_at(&dir, Some("v1"), &alice, b"one").status(),
            StatusCode::OK
        );
        assert_eq!(
            super::store_viewing_at(&dir, Some("v1"), &mallory, b"evil").status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(std::fs::read(dir.join("v1.webm")).unwrap(), b"one");
        assert_eq!(
            super::store_viewing_at(&dir, Some("v1"), &alice, b"two").status(),
            StatusCode::OK
        );
        assert_eq!(std::fs::read(dir.join("v1.webm")).unwrap(), b"two");
        let listed = futures_executor_block_on_list(&dir, &alice);
        assert!(!futures_executor_block_on_list(&dir, &mallory).contains("\"v1\""));
        assert_eq!(
            super::serve_viewing_at(&dir, "v1", &mallory).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            super::serve_viewing_at(&dir, "v1", &alice).status(),
            StatusCode::OK
        );
        assert!(listed.contains("\"v1\""), "{listed}");
        assert!(!listed.contains(&alice), "owner digest leaked: {listed}");
        assert!(!listed.contains("owner"), "{listed}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn viewing_admission_requires_explicit_active_unblocked_membership() {
        for payload in [
            r#"{"ok":true,"selfRole":"","people":[]}"#,
            r#"{"ok":true,"selfRole":"attendee"}"#,
            r#"{"ok":true,"selfRole":"attendee","selfActive":false,"selfCallMatches":true,"selfBlocked":false}"#,
            r#"{"ok":true,"selfRole":"attendee","selfActive":true,"selfCallMatches":true,"selfBlocked":true}"#,
            r#"{"ok":false,"selfRole":"speaker","selfActive":true,"selfCallMatches":true,"selfBlocked":false}"#,
            r#"{"ok":true,"selfRole":"attendee","selfActive":true,"selfCallMatches":false,"selfBlocked":false}"#,
            r#"{"ok":true,"selfRole":"attendee","selfActive":true,"selfBlocked":false}"#,
        ] {
            assert!(!super::viewing_member_confirmed(payload.as_bytes()));
        }
        assert!(super::viewing_member_confirmed(
            br#"{"ok":true,"selfRole":"attendee","selfActive":true,"selfCallMatches":true,"selfBlocked":false}"#
        ));
    }

    #[test]
    fn viewing_legacy_or_orphaned_copy_cannot_be_read_or_claimed() {
        use hyper::StatusCode;
        let dir = viewing_test_dir("legacy");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("legacy.webm"), b"legacy").unwrap();
        std::fs::write(dir.join("legacy.json"), br#"{"id":"legacy","bytes":6}"#).unwrap();
        std::fs::write(dir.join("orphan.webm"), b"orphan").unwrap();
        let owner = super::viewing_owner("owner");
        for id in ["legacy", "orphan"] {
            assert_eq!(
                super::serve_viewing_at(&dir, id, &owner).status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                super::store_viewing_at(&dir, Some(id), &owner, b"replace").status(),
                StatusCode::FORBIDDEN
            );
        }
        assert!(!futures_executor_block_on_list(&dir, &owner).contains("legacy"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn viewing_replacement_counts_against_total_bytes() {
        let dir = viewing_test_dir("byte-quota");
        std::fs::create_dir_all(&dir).unwrap();
        // Sparse files avoid actually allocating gigabytes in CI.
        std::fs::File::create(dir.join("other.webm"))
            .unwrap()
            .set_len(super::MAX_VIEWING_TOTAL_BYTES - 2)
            .unwrap();
        std::fs::write(dir.join("mine.webm"), b"x").unwrap();
        assert!(super::viewing_quota_allows(&dir, "mine", 2));
        assert!(!super::viewing_quota_allows(&dir, "mine", 3));
        assert!(!super::viewing_quota_allows(
            &dir.join("missing"),
            "mine",
            1
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn viewing_storage_is_bounded_by_copy_count() {
        use hyper::StatusCode;
        let dir = viewing_test_dir("quota");
        let owner = super::viewing_owner("owner");
        for index in 0..super::MAX_VIEWING_COPIES {
            assert_eq!(
                super::store_viewing_at(&dir, Some(&format!("c{index}")), &owner, b"x").status(),
                StatusCode::OK
            );
        }
        assert_eq!(
            super::store_viewing_at(&dir, Some("overflow"), &owner, b"x").status(),
            StatusCode::INSUFFICIENT_STORAGE
        );
        // Replacing an owned copy is not a new allocation.
        assert_eq!(
            super::store_viewing_at(&dir, Some("c0"), &owner, b"y").status(),
            StatusCode::OK
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn futures_executor_block_on_list(dir: &std::path::Path, owner: &str) -> String {
        use http_body_util::BodyExt as _;
        let response = super::list_viewings_at(dir, owner);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let bytes = runtime
            .block_on(response.into_body().collect())
            .unwrap()
            .to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn embedded_media_assets_use_strict_mime_and_pinned_model() {
        use base64::Engine as _;
        use sha2::{Digest as _, Sha256};

        for path in [
            "/peer_stats_reader.js",
            "/media_diagnostics.js",
            "/transport_leg_owner.js",
            "/standby_transport.js",
            "/audio_playout_observer.js",
            "/webrtc_session.js",
            "/client.js",
            "/rtp_stats_scope.js",
            "/media_arbiter.js",
            "/media_applier.js",
            "/video_controller.js",
            "/recovery_controller.js",
            "/webcodecs_pipeline.js",
            "/audio_denoise.js",
            "/audio_denoise_worklet.js",
            "/rnnoise.wasm",
        ] {
            let response = super::first_party_static_response(path).unwrap();
            let mime = match path {
                "/rnnoise.wasm" => "application/wasm",
                "/client.js"
                | "/peer_stats_reader.js"
                | "/media_diagnostics.js"
                | "/transport_leg_owner.js"
                | "/standby_transport.js"
                | "/audio_playout_observer.js"
                | "/webrtc_session.js"
                | "/webcodecs_pipeline.js" => "application/javascript; charset=utf-8",
                _ => "text/javascript; charset=utf-8",
            };
            assert_eq!(response.headers()["content-type"], mime);
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        let hash = super::STANDARD.encode(Sha256::digest(super::RNNOISE_WASM));
        assert!(super::DENOISE_JS.contains(&format!("sha256-{hash}")));
    }

    #[test]
    fn client_viewing_requests_carry_the_room_bearer() {
        let html = CLIENT_SOURCE;
        assert!(!html.contains("fetch(\"/room/viewings\");"));
        assert!(!html.contains("video.src=\"/room/viewings/\""));
        assert!(html.contains("fetch(\"/room/viewings\",{headers:auth})"));
    }

    #[test]
    fn client_build_identifies_the_viewing_admission_probe_revision() {
        // #421 changed client.html (viewing admission probe) after
        // 2026-12-10-arch-audit-r2; dumps must tell the two clients apart.
        let html = CLIENT_SOURCE;
        assert!(html.contains("const permission=await fetch(\"/room/viewings\""));
        assert!(!html.contains("UCR_CLIENT_BUILD=\"2026-12-10-arch-audit-r2\""));
        assert!(!html.contains("UCR_CLIENT_BUILD=\"2026-12-10-main-421-r1\""));
        // r6 (network switch + default microphone) changed client.html again.
        assert!(!html.contains("UCR_CLIENT_BUILD=\"2026-12-10-netswitch-r1\""));
        // r7 (exact system-default microphone, audio-verified ICE restart,
        // held level meters) changed client.html again.
        assert!(!html.contains("UCR_CLIENT_BUILD=\"2026-12-10-exactmic-r1\""));
        // r8 (sender sequence floor in the endpoint media bundle + anti-replay
        // rejection diagnostic) changed client.html again.
        // r9: suspended heartbeat outcomes and starved-video evidence are recorded.
        assert!(!html.contains("const UCR_CLIENT_BUILD=\"2026-12-11-seqfloor-r1\";"));
        // r10 audit: network re-probe while suspended, remote-silent ICE restart
        // keeps the transport, Leave persists a terminal media state.
        assert!(!html.contains("const UCR_CLIENT_BUILD=\"2026-12-14-r16media-r2\";"));
        // R15 adds the monotonic control-plane log to the same diagnostic report.
        assert!(!html.contains("const UCR_CLIENT_BUILD=\"2026-12-17-r14-r1\";"));
        assert!(html.contains("const UCR_CLIENT_BUILD=\"r17-session-diagnostics\";"));
        assert!(html.contains("controlPlane:ucrControlTraceSnapshot(),"));
        assert!(html.contains("function ucrReprobeSuspendedNow(reason){"));
        assert!(html.contains("own leg up, remote sender silent - transport kept, no rebuild"));
        assert!(html.contains("webrtc:ended?\"ended\":report.webrtc,"));
        assert!(html.contains("Heartbeat still failing while suspended: "));
        assert!(html.contains(" payload bytes) - keyframe only and no local rebuild"));
        assert!(html.contains("Inbound stale frames rejected by anti-replay"));
        assert!(html.contains("function ucrOwnLegAlive(s){"));
        // r7: Chrome's own mic preference overrides an ideal deviceId; the
        // system default is requested exactly when the browser exposes it.
        assert!(html.contains("deviceId:id?{exact:id}:ucrSystemDefaultMic===true?{exact:\"default\"}:{ideal:\"default\"}"));
    }

    #[test]
    fn client_reload_resumes_the_direct_call_only_through_start() {
        let html = CLIENT_SOURCE;
        assert!(html.contains("||ucrResumeFirstPartyCallAfterReload()))){"));
        assert!(html.contains("location.replace(\"/start\");\n    return true;"));
        assert!(html.contains("if(attempts>=3)return false;"));
        assert!(html.contains("if(!hint||hint.stopRequested||hint.callId!==callId"));
    }

    #[test]
    fn release_revision_matches_manifest_tool_and_paths_are_strict() {
        // Same vector as tools/verify_release_artifacts.py release_revision().
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let revision = super::browser_release_revision(&[
            (
                "endpoint-media/reference_browser_media_installer.js",
                &c,
                30,
            ),
            ("endpoint-wasm/ucr_endpoint_wasm.js", &a, 10),
            ("endpoint-wasm/ucr_endpoint_wasm_bg.wasm", &b, 20),
        ]);
        assert_eq!(revision, "eb9a0ae98f55bceaec00e6fe7a480ad9");
        let rev = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            super::revisioned_reference_media_asset(&format!(
                "/r/{rev}/endpoint-wasm/ucr_endpoint_wasm_bg.wasm"
            )),
            Some((rev, "/endpoint-wasm/ucr_endpoint_wasm_bg.wasm"))
        );
        for bad in [
            "/r/short/endpoint-wasm/ucr_endpoint_wasm.js".to_owned(),
            format!("/r/{rev}/endpoint-wasm/other.js"),
            format!("/r/{rev}/../endpoint-wasm/ucr_endpoint_wasm.js"),
            format!("/r/{rev}"),
            "/r/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/endpoint-wasm/ucr_endpoint_wasm.js".to_owned(),
        ] {
            assert_eq!(super::revisioned_reference_media_asset(&bad), None, "{bad}");
        }
    }

    #[test]
    fn revision_head_is_import_map_with_sri_and_hash_pinned_by_csp() {
        let revision = super::AssetRevision {
            revision: "0123456789abcdef0123456789abcdef".to_owned(),
            source_sha: Some("ab".repeat(20)),
            assets: super::REFERENCE_MEDIA_ASSETS
                .iter()
                .map(|(route, _, mime)| super::RevisionedAsset {
                    route,
                    module: mime.starts_with("text/javascript"),
                    sha256_hex: "00".repeat(32),
                    integrity: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                })
                .collect(),
        };
        let head = super::asset_revision_head(&revision);
        let open = "<script type=\"importmap\">";
        let map_start = head.find(open).expect("import map") + open.len();
        let map_end = map_start + head[map_start..].find("</script>").expect("end");
        let map: serde_json::Value = serde_json::from_str(&head[map_start..map_end]).expect("json");
        let target = "/r/0123456789abcdef0123456789abcdef/endpoint-wasm/ucr_endpoint_wasm.js";
        assert_eq!(
            map["imports"]["/endpoint-wasm/ucr_endpoint_wasm.js"],
            target
        );
        assert!(
            map["integrity"][target]
                .as_str()
                .is_some_and(|v| v.starts_with("sha256-"))
        );
        // The WASM binary is not a module: described by the JSON block only.
        assert!(
            map["imports"]
                .get("/endpoint-wasm/ucr_endpoint_wasm_bg.wasm")
                .is_none()
        );
        assert!(head.contains("id=\"ucr-asset-revision\""));
        assert!(head.contains(&format!("\"sourceSha\":\"{}\"", "ab".repeat(20))));
        let page = format!("<html><head>{head}</head></html>");
        let hashes = super::inline_script_hashes(&page);
        assert_eq!(
            hashes.matches("'sha256-").count(),
            1,
            "only the import map executes"
        );
    }

    #[test]
    fn call_document_stops_chat_timer_on_leave_and_pauses_hidden_ui_polling() {
        let html = CLIENT_SOURCE;
        let leave = html
            .find("sessionActive=false;mediaActive=false;handRaised=false;reactionCursor=0;")
            .expect("leave reset");
        let line_end = leave + html[leave..].find('\n').expect("eol");
        assert!(html[leave..line_end].contains("clearInterval(chatTimer);chatTimer=null;"));
        assert!(!html.contains("setInterval(ucrRenderDiagnostics,1500)"));
        for poll in ["pollChat", "pollReactions", "pollActiveSpeaker"] {
            let start = html
                .find(&format!("async function {poll}(){{"))
                .expect(poll);
            assert!(html[start..start + 200].contains("if(document.hidden)return;"));
        }
        assert!(html.contains("Private mode could not reach the TURN relay"));
    }

    #[test]
    fn call_document_has_strict_csp_and_security_headers() {
        use base64::Engine as _;
        use sha2::{Digest as _, Sha256};
        for response in [
            super::html_response(hyper::StatusCode::OK, super::CLIENT_HTML),
            super::html_body_response(hyper::StatusCode::OK, super::room_page()),
        ] {
            let headers = response.headers();
            assert_eq!(headers["Referrer-Policy"], "no-referrer");
            assert_eq!(headers["X-Content-Type-Options"], "nosniff");
            assert_eq!(headers["X-Frame-Options"], "SAMEORIGIN");
            let csp = headers["Content-Security-Policy"].to_str().expect("csp");
            assert!(csp.contains("frame-ancestors 'self'"));
            assert!(csp.contains("object-src 'none'"));
            assert!(!csp.contains("'unsafe-eval'"));
            assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
        }
        let html = super::room_page();
        assert!(!html.contains("<script>"));
        for (name, source) in [
            ("media_arbiter", super::MEDIA_ARBITER_JS),
            ("media_applier", super::MEDIA_APPLIER_JS),
            ("video_controller", super::VIDEO_CONTROLLER_JS),
            ("recovery_controller", super::RECOVERY_CONTROLLER_JS),
            ("webcodecs_pipeline", super::WEBCODECS_PIPELINE_JS),
            ("media_diagnostics", super::MEDIA_DIAGNOSTICS_JS),
            ("transport_leg_owner", super::TRANSPORT_LEG_OWNER_JS),
            ("standby_transport", super::STANDBY_TRANSPORT_JS),
            ("audio_playout_observer", super::AUDIO_PLAYOUT_OBSERVER_JS),
            ("webrtc_session", super::WEBRTC_SESSION_JS),
            ("client", super::CLIENT_JS),
            ("mobile-browser-probe", super::MOBILE_BROWSER_PROBE_JS),
        ] {
            let hash = super::STANDARD.encode(Sha256::digest(source.as_bytes()));
            assert!(
                html.contains(&format!(
                    r#"src="./{name}.js" defer integrity="sha256-{hash}""#
                )),
                "stale SRI for {name}, run node tools/update_client_integrity.mjs"
            );
        }
    }

    #[test]
    fn configured_iframe_allowlist_never_accepts_wildcards_or_http() {
        let (ancestors, cross_origin) = super::frame_ancestor_policy(Some(
            "https://embed.example.com https://another.example.org:8443",
        ));
        assert!(cross_origin);
        assert_eq!(
            ancestors,
            "'self' https://embed.example.com https://another.example.org:8443"
        );
        let response = super::html_body_response_with_policy(
            super::StatusCode::OK,
            super::CLIENT_HTML.to_owned(),
            (ancestors, cross_origin),
        );
        assert!(response.headers().get("X-Frame-Options").is_none());
        let csp = response.headers()["Content-Security-Policy"]
            .to_str()
            .expect("CSP");
        assert!(csp.contains(
            "frame-ancestors 'self' https://embed.example.com https://another.example.org:8443"
        ));
        assert!(csp.contains("img-src 'self' https: data: blob:"));
        for invalid in [
            "http://embed.example.com",
            "https://embed.example.com/path",
            "https://embed.example.com@evil.example",
            "https://*.example.com",
            "https://embed.example.com;script-src",
        ] {
            assert_eq!(
                super::frame_ancestor_policy(Some(invalid)),
                ("'self'".to_owned(), false),
                "{invalid}"
            );
        }
    }

    #[tokio::test]
    async fn bff_readiness_requires_scoped_bootstrap_http_200() {
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper::{Request, Response, StatusCode, service::service_fn};
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::convert::Infallible;
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            for expected in [StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK] {
                let (tcp, _) = listener.accept().await.unwrap();
                let service =
                    service_fn(move |request: Request<hyper::body::Incoming>| async move {
                        assert_eq!(request.uri().path(), "/v1/first-party/bootstrap");
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(expected)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    });
                hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await
                    .unwrap();
            }
        });
        assert_eq!(super::first_party_bootstrap_ready(addr).await, Ok(false));
        assert_eq!(super::first_party_bootstrap_ready(addr).await, Ok(true));
        task.abort();
    }

    #[tokio::test]
    async fn first_party_proxy_roundtrip_preserves_csrf_and_secure_session_cookie() {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;
        use hyper::{
            Request, Response, StatusCode,
            header::{COOKIE, ORIGIN, SET_COOKIE},
        };
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::convert::Infallible;
        use tokio::net::{TcpListener, TcpStream};

        let bff = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bff_address = bff.local_addr().unwrap();
        let bff_task = tokio::spawn(async move {
            let (tcp, _) = bff.accept().await.unwrap();
            let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                assert_eq!(req.uri().path(), "/v1/first-party/signup/begin");
                assert_eq!(req.method(), hyper::Method::POST);
                assert_eq!(req.headers()[ORIGIN], "https://calls.example.org");
                assert_eq!(req.headers()[COOKIE], "ucr_fp_session=testvalue");
                assert_eq!(req.headers()["X-UCR-First-Party-Request"], "v1");
                assert!(req.headers().get("X-Forwarded-For").is_none());
                let body = req.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body.as_ref(), b"{}");
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(
                            SET_COOKIE,
                            "ucr_fp_session=rotated; Secure; HttpOnly; SameSite=Strict; Path=/",
                        )
                        .header(hyper::header::CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                        .unwrap(),
                )
            });
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder
                .serve_connection(TokioIo::new(tcp), service)
                .await
                .unwrap();
        });

        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_address = gateway.local_addr().unwrap();
        let gateway_task = tokio::spawn(async move {
            let (tcp, _) = gateway.accept().await.unwrap();
            let service = service_fn(move |request| async move {
                Ok::<_, Infallible>(super::proxy_first_party(request, Some(bff_address)).await)
            });
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder
                .serve_connection(TokioIo::new(tcp), service)
                .await
                .unwrap();
        });

        let tcp = TcpStream::connect(gateway_address).await.unwrap();
        let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        let drive_client = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method("POST")
            .uri("/v1/first-party/signup/begin")
            .header(ORIGIN, "https://calls.example.org")
            .header(COOKIE, "ucr_fp_session=testvalue")
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .header("X-UCR-First-Party-Request", "v1")
            .header("X-Forwarded-For", "untrusted.example")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.send_request(request),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[SET_COOKIE],
            "ucr_fp_session=rotated; Secure; HttpOnly; SameSite=Strict; Path=/"
        );
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"{\"ok\":true}"
        );
        drop(client);
        drive_client.abort();
        gateway_task.abort();
        bff_task.abort();
    }

    #[test]
    fn browser_media_readiness_requires_all_pinned_files() {
        let root =
            std::env::temp_dir().join(format!("ucr-browser-media-ready-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (_, file, _) in super::REFERENCE_MEDIA_ASSETS {
            let destination = root.join(file);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            std::fs::write(destination, b"media-bundle-test").unwrap();
        }
        assert!(super::browser_media_assets_present_in(&root));
        std::fs::remove_file(root.join("endpoint-wasm/ucr_endpoint_wasm_bg.wasm")).unwrap();
        assert!(!super::browser_media_assets_present_in(&root));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn browser_media_manifest_rejects_tampering_and_source_mismatch() {
        use sha2::{Digest as _, Sha256};
        let root =
            std::env::temp_dir().join(format!("ucr-browser-manifest-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut assets = serde_json::Map::new();
        for (_, file, _) in super::REFERENCE_MEDIA_ASSETS {
            let destination = root.join(file);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            let data = format!("asset-owned:{file}").into_bytes();
            // The diagnostic feature pins the actual generated native SDK
            // and its exact source. A fabricated fixture cannot pass that
            // additional boundary, so exercise it with the generated bytes.
            #[cfg(feature = "field-trace")]
            let data = if super::FIELD_TRACE_NATIVE_BUNDLE_SHA != "none"
                && file == "endpoint-media/reference_browser_media_installer.js"
            {
                std::fs::read(
                    std::path::Path::new(env!("OUT_DIR"))
                        .join("field-trace/reference_browser_media_installer.js"),
                )
                .expect("exact native diagnostic bundle")
            } else {
                data
            };
            std::fs::write(destination, &data).unwrap();
            let mut hash = String::with_capacity(64);
            for byte in Sha256::digest(&data) {
                use std::fmt::Write as _;
                let _ = write!(&mut hash, "{byte:02x}");
            }
            assets.insert(
                file.to_owned(),
                serde_json::json!({"size": data.len(), "sha256": hash}),
            );
        }
        let sha = "a".repeat(40);
        #[cfg(feature = "field-trace")]
        let sha = if super::FIELD_TRACE_NATIVE_BUNDLE_SHA != "none" {
            super::FIELD_TRACE_BROWSER_SOURCE_SHA.to_owned()
        } else {
            sha
        };
        let manifest = root.join("release-manifest.json");
        std::fs::write(
            &manifest,
            serde_json::to_vec(&serde_json::json!({
                "schema": 1, "source_sha": sha, "files": assets
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(super::browser_media_assets_match_manifest(
            &root, &manifest, &sha
        ));
        assert!(!super::browser_media_assets_match_manifest(
            &root,
            &manifest,
            &"b".repeat(40)
        ));
        #[cfg(feature = "field-trace")]
        if super::FIELD_TRACE_NATIVE_BUNDLE_SHA != "none" {
            let native = "endpoint-media/reference_browser_media_installer.js";
            let original = std::fs::read(root.join(native)).unwrap();
            let original_manifest = std::fs::read(&manifest).unwrap();
            let mut forged: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
            let altered = b"wrong source native bundle";
            std::fs::write(root.join(native), altered).unwrap();
            forged["files"][native] = serde_json::json!({
                "size": altered.len(), "sha256": super::sha256_hex(altered)
            });
            std::fs::write(&manifest, serde_json::to_vec(&forged).unwrap()).unwrap();
            assert!(!super::browser_media_assets_match_manifest(
                &root, &manifest, &sha
            ));
            std::fs::write(root.join(native), original).unwrap();
            std::fs::write(&manifest, original_manifest).unwrap();
            assert!(super::browser_media_assets_match_manifest(
                &root, &manifest, &sha
            ));
        }
        std::fs::write(
            root.join("endpoint-wasm/ucr_endpoint_wasm_bg.wasm"),
            b"tampered",
        )
        .unwrap();
        assert!(!super::browser_media_assets_match_manifest(
            &root, &manifest, &sha
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn first_party_upstream_rejects_public_and_invalid_addresses() {
        assert!(super::parse_first_party_upstream("127.0.0.1:18081").is_ok());
        assert!(super::parse_first_party_upstream("[::1]:18081").is_ok());
        for address in [
            "0.0.0.0:18081",
            "192.168.1.2:18081",
            "https://example.org",
            "",
        ] {
            assert!(
                super::parse_first_party_upstream(address).is_err(),
                "{address}"
            );
        }
    }

    #[tokio::test]
    async fn first_party_body_is_bounded_before_forwarding() {
        use bytes::Bytes;
        use http_body_util::Full;
        let body = Full::new(Bytes::from_static(b"12345"));
        assert_eq!(
            super::collect_first_party_bounded(body, 4).await,
            Err(hyper::StatusCode::PAYLOAD_TOO_LARGE)
        );
    }

    #[test]
    fn first_party_entry_reports_missing_bundle_and_failed_session_instead_of_hanging() {
        let html = super::FIRST_PARTY_START_HTML;
        let js = super::FIRST_PARTY_START_JS;
        assert!(!js.contains("} from \"/endpoint-media/"));
        assert!(
            js.contains("await import(\"/endpoint-media/reference_browser_media_installer.js\")")
        );
        assert!(js.contains("Вход недоступен: браузерный пакет не установлен."));
        assert!(js.contains("function explainEntryFailure(error)"));
        assert!(js.contains("explainEntryFailure(error);"));
        assert!(!js.contains("void run(initialize);"));
        assert!(html.contains("section h2:not(:first-child){margin-top:28px"));
    }

    #[test]
    fn e2ee_failure_and_expired_renewal_revoke_capture() {
        let client = CLIENT_SOURCE;
        assert!(client.contains("Protected media activation failed ("));
        assert!(client.contains("void endUnverifiedMedia(generation,"));
        assert!(client.contains("if(renewLocalRoomGrant.busy)return;"));
        assert!(client.contains("Signed session renewal rejected; media capture stopped."));
        assert!(client.contains("Signed session expired without renewal; media capture stopped."));
    }

    #[test]
    fn renewed_join_preflight_rejection_stops_local_capture() {
        // The old peer is torn down before join() retries. A rejected Join
        // preflight returns normally without setting sessionActive, so the
        // browser must not retain the old camera/microphone preview.
        let client = CLIENT_SOURCE;
        let renewal = client
            .split("async function renewLocalRoomGrant(){")
            .nth(1)
            .expect("renewal coordinator")
            .split("function releaseRoomPresence(){")
            .next()
            .expect("renewal body");
        assert!(renewal.contains("try{\n      await join();\n    }finally{"));
        assert!(renewal.contains("await join();"));
        assert!(renewal.contains("if(!sessionActive&&"));
        assert!(renewal.contains("sessionLifecycleGeneration===handoff+1"));
        assert!(renewal.contains("stopLocalCapture();"));
        assert!(renewal.contains("Camera/microphone capture stopped pending fresh authorization."));
        assert!(renewal.contains("Renewal Join not authorized; local capture stopped"));
    }

    #[test]
    fn renewal_grant_issuance_stall_has_bounded_capture_lifetime() {
        let renewal = CLIENT_SOURCE
            .split("async function renewLocalRoomGrant(){")
            .nth(1)
            .expect("renewal coordinator")
            .split("function releaseRoomPresence(){")
            .next()
            .expect("renewal body");
        assert!(renewal.contains(
            "const preflightDeadlineMs=Math.max(0,Math.min(HEARTBEAT_AUTH_TIMEOUT_MS,remaining));"
        ));
        let preflight = renewal
            .split("const preflightWatchdog=setTimeout(()=>{")
            .nth(1)
            .expect("preflight watchdog")
            .split("},preflightDeadlineMs);")
            .next()
            .expect("preflight watchdog callback");
        assert!(preflight.contains("generation===sessionLifecycleGeneration&&sessionActive"));
        assert!(preflight.contains("void endUnverifiedMedia(generation,"));
        assert!(
            preflight
                .contains("Call renewal authorization timed out; local media capture stopped.")
        );
        assert!(
            renewal.contains("clearTimeout(preflightWatchdog);\n    ++sessionLifecycleGeneration;")
        );
        assert!(
            renewal
                .contains("clearTimeout(preflightWatchdog);\n    clearTimeout(handoffWatchdog);")
        );
        let settled = renewal
            .rsplit("}finally{")
            .next()
            .expect("renewal settlement guard");
        // Direct media has already joined and must not enter the renewal
        // coordinator. Legacy rooms still stop capture on expired authority.
        assert!(
            renewal
                .trim_start()
                .starts_with("if(joinedDirectMediaLifetime())return;")
        );
        assert!(
            settled.contains("claims&&!joinedDirectMediaLifetime()&&Date.now()>=claims.expires")
        );
        assert!(settled.contains("void endUnverifiedMedia(generation,"));
    }

    #[test]
    fn renewal_watchdog_revokes_pending_join_before_media_can_outlive_authority() {
        let client = CLIENT_SOURCE;
        let renewal = client
            .split("async function renewLocalRoomGrant(){")
            .nth(1)
            .expect("renewal coordinator")
            .split("function releaseRoomPresence(){")
            .next()
            .expect("renewal body");
        // A new Join can remain pending after the retiring grant expires.
        // Its watchdog must be capped by the old signed authority, not merely
        // by a fresh 12-second timeout after the handoff begins.
        assert!(renewal.contains(
            "const handoffDeadlineMs=Math.max(0,Math.min(HEARTBEAT_AUTH_TIMEOUT_MS,claims.expires-Date.now()));"
        ));
        let watchdog = renewal
            .split("handoffWatchdog=setTimeout(()=>{")
            .nth(1)
            .expect("renewal watchdog")
            .split("},handoffDeadlineMs);")
            .next()
            .expect("watchdog callback");
        assert!(watchdog.contains("sessionLifecycleGeneration!==handoff"));
        assert!(watchdog.contains("sessionLifecycleGeneration!==handoff+1"));
        assert!(watchdog.contains("token!==oldToken&&token!==next"));
        assert!(watchdog.contains("signedGrantRetired=true;"));
        assert!(watchdog.contains("void leave();"));
        assert!(watchdog.contains("Call renewal timed out; local media capture stopped."));
        // In particular, a pending join() is not yet sessionActive. The old
        // guard silently skipped this case and leaked physical capture.
        assert!(!watchdog.contains("if(sessionActive&&handoff==="));
    }

    #[test]
    fn renewal_handoff_transfers_old_expiry_only_after_canonical_trust() {
        let client = CLIENT_SOURCE;
        let join = client
            .split("async function join(){")
            .nth(1)
            .expect("canonical Join")
            .split("function scheduleEntryRetry(){")
            .next()
            .expect("Join body");
        let inspection = join
            .find("await prepareCanonicalDeviceAfterJoin(generation);")
            .expect("post-Join canonical Device/Trust inspection");
        let policy = join
            .find("await applyMediaPolicy(data.media_policy);")
            .expect("canonical media policy");
        let transfer = join
            .find("handoff.trusted=true;")
            .expect("trusted replacement handoff");
        assert!(inspection < policy && policy < transfer);
        assert!(join.contains("handoff.generation===generation&&handoff.token===token"));
        assert!(join.contains("HEARTBEAT_AUTH_TIMEOUT_MS,claims.expires-Date.now()"));
        assert!(
            join.contains("armMediaStartupWatchdog(generation,handoff.token,newGrantDeadlineMs);")
        );
        assert!(client.contains("cancelMediaStartupWatchdog(sessionGeneration,sessionToken);"));
        assert!(client.contains("if(pendingMediaStartupWatchdog!==watchdog)return;"));
        let compact_client = client.split_whitespace().collect::<String>();
        assert!(compact_client.contains(
            "sessionActive&&generation===sessionLifecycleGeneration&&token===grantToken"
        ));
        assert!(join.contains("void endUnverifiedMedia(generation,"));
        assert!(join.contains("if(!sessionActive||!mediaActive||e2eeAdapterReady)"));
        assert!(join.contains("cancelMediaStartupWatchdog(generation);"));
        assert!(client.contains("token===grantToken&&!e2eeAdapterReady"));
        // SDP completion alone does not prove the endpoint E2EE adapter is ready.
        assert!(join.contains("Renewed Join expired during media startup; local capture stopped."));

        let renewal = client
            .split("async function renewLocalRoomGrant(){")
            .nth(1)
            .expect("renewal coordinator")
            .split("function releaseRoomPresence(){")
            .next()
            .expect("renewal body");
        let watchdog = renewal
            .split("handoffWatchdog=setTimeout(()=>{")
            .nth(1)
            .expect("retiring grant watchdog")
            .split("},handoffDeadlineMs);")
            .next()
            .expect("watchdog body");
        assert!(renewal.contains("handoffState={generation:handoff+1,token:next,trusted:false};"));
        assert!(
            watchdog
                .contains("if(pendingRenewalHandoff!==handoffState||handoffState.trusted)return;")
        );
        assert!(
            renewal.contains("if(pendingRenewalHandoff===handoffState)pendingRenewalHandoff=null;")
        );
    }

    #[test]
    fn join_preflight_cannot_resurrect_a_retired_grant() {
        let join = CLIENT_SOURCE
            .split("async function join(){")
            .nth(1)
            .expect("canonical Join")
            .split("function scheduleEntryRetry(){")
            .next()
            .expect("Join body");
        assert!(join.contains(
            "const preflightGeneration=sessionLifecycleGeneration,preflightToken=token;"
        ));
        assert!(
            join.contains(
                "if(signedGrantRetired||preflightGeneration!==sessionLifecycleGeneration||"
            )
        );
        assert!(join.contains("preflightToken!==token)return;"));
        let fence = join
            .find("if(signedGrantRetired||preflightGeneration!==sessionLifecycleGeneration||")
            .expect("preflight fence");
        let admission = join
            .find("const generation=++sessionLifecycleGeneration;")
            .expect("Join admission generation");
        assert!(fence < admission);
    }

    #[test]
    fn first_party_auth_diagnostics_expose_only_stages_and_http_categories() {
        let page = super::FIRST_PARTY_START_HTML;
        let script = super::FIRST_PARTY_START_JS;
        assert!(page.contains("id=\"auth-diagnostics-report\""));
        assert!(page.contains("id=\"auth-diagnostics-save\""));
        assert!(script.contains("schema:\"ucr-session-diagnostics-v2\""));
        assert!(script.contains("authSchema:\"ucr-auth-diagnostics-v1\""));
        assert!(script.contains("authDiagnostics.length>60"));
        assert!(script.contains("HTTP_401_AUTHORITY_REJECTED"));
        assert!(script.contains("authTrace(\"resume_session\""));
        assert!(script.contains("authTrace(\"device_reauthentication\""));
        assert!(script.contains("authTrace(\"list_contacts\""));
        assert!(script.contains("authTrace(\"list_devices\""));
        assert!(script.contains("authTrace(\"incoming_calls\""));
        assert!(
            script.contains("const requestOf=()=>({callId,expectedRevision:live.call.revision})")
        );
        assert!(script.contains("\"mls_prepare\""));
        assert!(script.contains("mlsPhase"));
        assert!(script.contains("grantPresent"));
        assert!(!script.contains("authDiagnostics.push({error:"));
    }

    #[test]
    fn call_diagnostics_are_bounded_exportable_and_do_not_include_credentials() {
        let client = CLIENT_SOURCE;
        assert!(client.contains("id=\"ucr-diagnostics\""));
        assert!(client.contains("id=\"ucr-diagnostics-save\""));
        assert!(client.contains("id=\"ucr-diagnostics-copy\""));
        assert!(client.contains("ucrDiagnosticsEvents.length>80"));
        assert!(client.contains("schema:\"ucr-local-diagnostics-v1\""));
        assert!(client.contains("ucrSessionMediaDiagnostics"));
        assert!(client.contains("iceServerKinds"));
        assert!(client.contains("offeredIceServerKinds"));
        assert!(client.contains("lastFailure:ucrLastFailure"));
        assert!(client.contains("ucrOfferedIceKinds||\"pending\""));
        assert!(client.contains("localCandidateType"));
        assert!(client.contains("sdpComplete"));
        assert!(client.contains("grantPresent"));
        assert!(client.contains("hiddenRenderSkips"));
        assert!(client.contains("droppedStale:window.__ucrVideoCounters.droppedStale"));
        assert!(client.contains("lastRxAudio:window.__ucrMediaStageMetrics.lastRxAudio"));
        assert!(client.contains("replayRejected:window.__ucrMediaStageMetrics.replayRejected"));
        assert!(client.contains("videoVisibility:{"));
        assert!(client.contains("renderStallMs:document.hidden?null:"));
        assert!(client.contains("hiddenTotalMs:"));
        assert!(client.contains("visibleDecodeWithoutRenderMs:"));
        assert!(client.contains(
            "firstVisibleUnrenderedDecodeAt:window.__ucrVideoCounters.firstVisibleUnrenderedDecodeAt"
        ));
        assert!(!client.contains("lastDecodedAt>window.__ucrVideoCounters.lastRenderedAt"));
        assert!(client.contains("ucrDiagnosticReason(e?.message)"));
        assert!(client.contains("MLS_EPOCH_MISMATCH"));
        assert!(client.contains("MEDIA_CODEC_FAILURE"));
        assert!(client.contains("SESSION_CONFLICT"));
        assert!(client.contains("URL.revokeObjectURL(url)"));
    }

    #[test]
    fn expired_realtime_grant_and_session_conflict_fail_closed() {
        let client = CLIENT_SOURCE;
        assert!(client.contains("r.status===409&&sessionActive"));
        assert!(client.contains("\"/v1/realtime/audio-level\""));
        assert!(client.contains("\"/v1/realtime/active-speaker\""));
        assert!(client.contains("\"/v1/realtime/chat/list\""));
        assert!(client.contains("\"/v1/realtime/reactions/list\""));
        assert!(client.contains("api.retiringConflictGeneration=generation"));
        assert!(client.contains("Realtime session ended: audio/video stopped."));
        assert!(client.contains("Date.now()>=claims.expires"));
        assert!(client.contains("Signed session expired without renewal; media capture stopped."));
    }

    #[test]
    fn accepted_direct_call_renews_via_canonical_owner_and_audio_can_be_unlocked() {
        let client = CLIENT_SOURCE;
        let start = super::FIRST_PARTY_START_JS;
        assert!(start.contains("sessionStorage.setItem(\"ucrFirstPartyDirectCall\", callId)"));
        assert!(client.contains("host.getDirectCall(binding,directCallId)"));
        assert!(client.contains("window.ucrRefreshFirstPartyDeviceSession=async()=>"));
        assert!(client.contains("Device reauthentication changed first-party principal"));
        assert!(client.contains("Device signer is no longer trusted"));
        assert!(client.contains("nextClaims.device_id!==claims.device_id"));
        assert!(client.contains("nextClaims.call_id!==claims.call_id"));
        assert!(client.contains("host.issueSignedJoinForAcceptedCall(binding,"));
        assert!(client.contains("if(call.state!==\"active\""));
        assert!(client.contains("expectedRevision:call.revision"));
        assert!(client.contains("data.callId!==directCallId"));
        assert!(client.contains("if(!next||next===token)return"));
        assert!(client.contains("await join();"));
        assert!(client.contains("id=\"sound-unlock\""));
        assert!(client.contains("ui.soundUnlock.addEventListener(\"click\""));
        // The sound prompt now uses the current locale and reflects the
        // actual AudioContext. A running context must not advertise a button
        // requiring another click.
        assert!(
            client
                .contains("Encrypted video is connected, but audio playback is suspended. Click ")
        );
        assert!(client.contains(r#"tr("enableSound")"#));
        assert!(client.contains(r#"tr(running?"soundEnabled":"enableSound")"#));
    }

    #[test]
    fn first_party_device_authority_installs_the_shared_admission_resolver() {
        // Regression: with Device authority alone, every /start call stopped at
        // "Canonical Device signing/trust integration is unavailable".
        let client = CLIENT_SOURCE;
        assert_eq!(
            client
                .matches(
                    "window.ucrCanonicalMediaAdmissionResolver=createEndpointAdmissionResolver();"
                )
                .count(),
            2
        );
        assert!(client.contains("function createEndpointAdmissionResolver(){"));
    }

    #[test]
    fn client_page_declares_raised_hand_state_in_strict_mode() {
        assert!(CLIENT_SOURCE.contains("let handRaised=false,"));
    }

    #[test]
    fn favicon_is_answered_without_a_load_error() {
        // Regression: every page logged "Failed to load resource: 405".
        assert_eq!(
            super::favicon_response().status(),
            super::StatusCode::NO_CONTENT
        );
    }

    #[test]
    fn readiness_badge_claims_only_what_readyz_checks() {
        // Regression: "Медиашлюз готов" was shown although /readyz checks only
        // the BFF and the browser E2EE assets, never realtime gRPC, SFU or TURN.
        let js = super::FIRST_PARTY_READINESS_JS;
        assert!(!js.contains("Медиашлюз готов"));
        assert!(js.contains("Сервер входа и браузерные E2EE-модули доступны"));
    }

    #[test]
    fn client_page_scripts_are_served_with_nosniff() {
        assert!(super::CLIENT_HTML.contains("<script src=\"./mobile-browser-probe.js\" defer"));
        for response in [
            super::mobile_browser_probe_js_response(),
            super::first_party_readiness_js_response(),
        ] {
            assert_eq!(response.status(), super::StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get("X-Content-Type-Options")
                    .expect("nosniff header"),
                "nosniff"
            );
        }
    }

    #[test]
    fn first_party_contact_call_entry_has_complete_fail_closed_user_route() {
        let html = super::FIRST_PARTY_START_HTML;
        let js = super::FIRST_PARTY_START_JS;

        // A first-party account and a contact book are required before
        // the canonical owner will accept an outgoing or incoming call.
        assert!(html.contains("lang=\"ru\""));
        for element in [
            "id=\"who\"",
            "id=\"retry\"",
            "id=\"new-contact\"",
            "id=\"contact-name\"",
            "id=\"contact-peer\"",
            "id=\"contacts\"",
            "id=\"incoming\"",
            "id=\"call-state\"",
            "id=\"cancel\"",
            "id=\"status\"",
        ] {
            assert!(html.contains(element), "missing first-party UI: {element}");
        }
        assert!(html.contains("src=\"/start.js\""));
        assert!(html.contains("name=\"referrer\" content=\"no-referrer\""));
        assert!(html.contains("камера и микрофон не включаются"));

        // One existing endpoint-owned signer, authenticated HTTP bridge and
        // canonical Call coordinator. No manual grant, static Contact/Call
        // authority or parallel browser-side permission store.
        assert!(js.contains("createUcrBrowserProtectedDeviceVault()"));
        // Same single bridge; r6 bounds every canonical request (no hang
        // on a connection that died with the previous network).
        assert!(js.contains(
            "createUcrFirstPartyHttpHost(vault, {origin:location.origin,fetchImpl:ucrBoundedFetch})"
        ));
        assert!(js.contains("signal:AbortSignal.timeout(UCR_FIRST_PARTY_REQUEST_TIMEOUT_MS)"));
        assert!(js.contains("createUcrContactCallJourney(host,vault)"));
        // Recovery button only for a Call whose endpoint MLS state failed
        // integrity checks, never for an ordinary terminated Call; EN UI.
        assert!(js.contains("compromisedCalls().has(active.call.callId)"));
        assert!(js.contains("throw new MlsIntegrityError(\"Corrupt pending MLS Commit journal\")"));
        assert!(js.contains("function handleMlsIntegrityError(error)"));
        assert!(js.contains("if (!(error instanceof MlsIntegrityError) || !active) return false"));
        assert!(js.contains("if (handleMlsIntegrityError(error)) return"));
        assert!(js.contains("if (!handleMlsIntegrityError(error))"));
        assert!(js.contains("handleMlsIntegrityError(err)"));
        assert!(js.contains("\"Новый защищённый звонок\":\"New secure call\""));
        assert!(js.contains("await host.resumeAuthenticatedDevice()"));
        assert!(js.contains("await calls.contacts()"));
        assert!(js.contains("await calls.addContact(name,peer)"));
        assert!(js.contains("await calls.start(contact.id,media,requestId)"));
        assert!(js.contains("await authTrace(\"incoming_calls\",()=>calls.incoming())"));
        assert!(js.contains("await calls.signal(call.callId,\"accept\")"));
        assert!(js.contains("await calls.signal(call.callId,\"reject\")"));
        assert!(js.contains("await calls.signal(callId,action)"));
        assert!(js.contains("selected.terminating = true"));
        assert!(js.contains("active.terminating || active.call.callId"));
        assert!(
            js.contains(
                "await authTrace(\"inspect_call\",()=>calls.inspect(inspectedCall.callId))"
            )
        );
        assert!(js.contains("active !== inspected"));
        assert!(js.contains("activeCallLocator() !== inspectedLocator"));
        assert!(js.contains("if (accountScope !== principalScope(user))"));
        assert!(js.contains("idempotency.clear()"));
        assert!(js.contains("clearRetryKey(result)"));

        // Browser media navigation requires a server-issued, recipient-
        // accepted, exact-Call Join. It only enters the URL fragment and
        // cannot leak through a query string or a server request.
        let join = js
            .find("grant = await calls.join(callId)")
            .expect("media entry must be authorized by canonical Call");
        let bound = js
            .find("grant.callId !== callId")
            .expect("media Join must bind the exact selected Call");
        let fragment = js
            .find("next.hash = grant.joinFragment.slice(1)")
            .expect("the signed grant must remain in the URL fragment");
        let navigate = js
            .find("location.replace(next.href)")
            .expect("navigate only after canonical media authorization");
        assert!(join < bound && bound < fragment && fragment < navigate);
        assert!(js.contains("if (fresh.state === \"active\") {"));
        assert!(js.contains("await beginMedia(fresh.callId)"));
        // A public Device binding hint is not a login credential. It
        // permits re-authentication only by proving possession of the
        // canonical protected signer against the server after restart.
        assert!(js.contains("const HINT_KEY = \"ucr.first-party.last-device.v1\""));
        assert!(js.contains("tenantId:binding.tenantId,namespaceId:binding.namespaceId"));
        assert!(js.contains("participantId:binding.participantId,deviceId:binding.deviceId"));
        assert!(js.contains("localStorage.setItem(HINT_KEY,JSON.stringify(publicHint))"));
        assert!(js.contains("localStorage.removeItem(HINT_KEY)"));
        assert!(!js.contains("localStorage.setItem(HINT_KEY,JSON.stringify(binding))"));
        assert!(!js.contains("localStorage.setItem(HINT_KEY,JSON.stringify(result))"));
        for forbidden in [
            "createUcrFirstPartyCallEntry",
            "client_secret",
            "access_token",
            "Authorization: Bearer",
            "getUserMedia(",
            "getDisplayMedia(",
            "next.searchParams",
        ] {
            assert!(
                !js.contains(forbidden),
                "first-party entry must not expose credentials or capture media: {forbidden}"
            );
        }
    }

    #[test]
    fn first_party_contact_call_assets_are_no_store_and_refuse_cross_origin_embedding() {
        let html = super::first_party_start_response();
        assert_eq!(html.status(), super::StatusCode::OK);
        assert_eq!(
            html.headers()
                .get(super::CACHE_CONTROL)
                .expect("cache header"),
            "no-store"
        );
        assert_eq!(
            html.headers()
                .get("Referrer-Policy")
                .expect("referrer policy"),
            "no-referrer"
        );
        assert_eq!(
            html.headers()
                .get("X-Content-Type-Options")
                .expect("content sniffing policy"),
            "nosniff"
        );
        let csp = html
            .headers()
            .get("Content-Security-Policy")
            .expect("content security policy")
            .to_str()
            .expect("valid content security policy");
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("connect-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("base-uri 'none'"));
        // Endpoint MLS WASM compilation is allowed, but generic JS eval is not.
        assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval'"));
        assert!(!csp.contains("'unsafe-eval'"));
        assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
        assert!(!csp.contains("https:"));

        let js = super::first_party_start_js_response();
        assert_eq!(js.status(), super::StatusCode::OK);
        assert_eq!(
            js.headers()
                .get(super::CACHE_CONTROL)
                .expect("cache header"),
            "no-store"
        );
        assert_eq!(
            js.headers()
                .get("X-Content-Type-Options")
                .expect("content sniffing policy"),
            "nosniff"
        );
    }

    use super::*;

    #[test]
    fn room_page_uses_the_configured_loopback_api_port() {
        assert_eq!(
            validate_room_api_base("http://127.0.0.1:43999").expect("ipv4"),
            "http://127.0.0.1:43999"
        );
        assert_eq!(
            validate_room_api_base("http://localhost:43123").expect("localhost"),
            "http://localhost:43123"
        );
        assert_eq!(
            validate_room_api_base("http://[::1]:43123").expect("ipv6"),
            "http://[::1]:43123"
        );
        assert!(validate_room_api_base("http://192.168.1.10:43123").is_err());
        assert!(validate_room_api_base("https://127.0.0.1:43123").is_err());
        assert!(validate_room_api_base("http://127.0.0.1:43123/room").is_err());
        assert_eq!(
            parse_room_api_socket("http://127.0.0.1:43999").expect("socket"),
            "127.0.0.1:43999".parse::<SocketAddr>().expect("addr")
        );
        assert_eq!(
            parse_room_api_socket("http://localhost:43123").expect("localhost"),
            "127.0.0.1:43123".parse::<SocketAddr>().expect("addr")
        );
        assert_eq!(
            parse_room_api_socket("http://[::1]:43123").expect("ipv6"),
            "[::1]:43123".parse::<SocketAddr>().expect("addr")
        );
        assert!(parse_room_api_socket("http://192.168.1.10:43123").is_err());
        assert!(room_proxy_path("/v1/room/enter"));
        assert!(room_proxy_path("/v1/room/reserve"));
        assert!(room_proxy_path("/v1/room/roster"));
        assert!(room_proxy_path("/v1/room/moderate"));
        assert!(room_proxy_path("/v1/room/chat-admit"));
        assert!(!room_proxy_path("/v1/room/viewing"));
        assert!(!room_proxy_path("/v1/room/enter/"));
        assert!(!room_proxy_path("/v1/room/../enter"));
        assert!(!room_proxy_path("/v1/realtime/join"));
        let absolute = CLIENT_HTML.replace(
            "\"%%UCR_ROOM_API%%\"",
            &serde_json::to_string("http://127.0.0.1:43999").expect("json"),
        );
        assert!(absolute.contains("data-room-api=\"http://127.0.0.1:43999\""));
        let page = room_page() + CLIENT_JS;
        assert!(page.contains("data-room-api=\"same-origin\""));
        assert!(!page.contains("%%UCR_ROOM_API%%"));
        assert!(page.contains("/v1/room/enter"));
        assert!(page.contains("createUcrCanonicalDevicePreparation"));
        assert!(page.contains("id=\"room-people\""));
        assert!(page.contains("id=\"room-viewings\""));
        assert!(page.contains("Показать экран"));
        assert!(!page.contains("createUcrFirstPartyCallEntry"));
        assert!(!page.contains("fastCameraPreview"));
        assert!(page.contains("id=\"room-lobby\""));
        assert!(!page.contains("location.assign"));
        let upstream = b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\n{\"ok\":true}";
        let parsed = parse_room_proxy_response(upstream)
            .expect("parse")
            .expect("complete");
        assert_eq!(parsed.0, StatusCode::OK);
        assert_eq!(parsed.1, b"{\"ok\":true}");
        assert!(
            parse_room_proxy_response(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n")
                .expect("wait")
                .is_none()
        );
    }

    #[test]
    fn restart_and_close_address_an_exact_web_rtc_offer() {
        let body = br#"{"tenant_id":"t","namespace_id":"n","call_id":"c","session_id":"s",
                       "offer_id":"01234567890123456789012345678901234567890-_"}"#;
        let input = decode_json::<WebRtcOfferRequest>(body).expect("offer-scoped request");
        assert_eq!(input.session.tenant, "t");
        assert_eq!(input.session.namespace.as_deref(), Some("n"));
        assert_eq!(input.session.call, "c");
        assert_eq!(input.session.session, "s");
        assert_eq!(
            input.offer_id.unwrap(),
            "01234567890123456789012345678901234567890-_"
        );
        assert!(
            decode_json::<WebRtcOfferRequest>(
                br#"{"tenant_id":"t","call_id":"c","session_id":"s","offer_id":123}"#
            )
            .is_err()
        );
    }

    #[test]
    fn bounded_webrtc_signaling_rejects_malformed_or_oversized_inputs() {
        assert!(valid_sdp("v=0\r\n"));
        assert!(!valid_sdp(""));
        assert!(!valid_sdp(&"a".repeat(MAX_SIGNALING_SDP_BYTES + 1)));
        assert!(!valid_sdp("v=0\0"));
        assert!(valid_ice_candidate(
            "candidate:1 1 udp 1 127.0.0.1 1234 typ host",
            Some("0")
        ));
        assert!(!valid_ice_candidate("", None));
        assert!(!valid_ice_candidate(
            &"x".repeat(MAX_SIGNALING_ICE_CANDIDATE_BYTES + 1),
            None
        ));
        assert!(!valid_ice_candidate("candidate:1\nspoof", None));
        assert!(!valid_ice_candidate("candidate:1", Some("x\rspoof")));
        assert!(!valid_ice_candidate(
            "candidate:1",
            Some(&"x".repeat(MAX_SIGNALING_ICE_MID_BYTES + 1))
        ));
    }

    #[test]
    fn browser_privacy_modes_restrict_network_and_preserve_fragment_grant() {
        assert!(CLIENT_SOURCE.contains("id=\"privacy-mode\""));
        assert!(CLIENT_SOURCE.contains("iceTransportPolicy:mode===\"private\"?\"relay\":\"all\""));
        assert!(CLIENT_SOURCE.contains("Higher privacy requires configured TURN relay"));
        assert!(CLIENT_SOURCE.contains("ui.privacyMode.disabled=true"));
        assert!(CLIENT_SOURCE.contains("ui.privacyMode.disabled=false"));
        assert!(CLIENT_SOURCE.contains("token=params.get(\"ucr_join\")"));
        assert!(CLIENT_SOURCE.contains("window.history.replaceState("));
        assert!(CLIENT_SOURCE.contains("location.pathname+location.search"));
        // Grant decoding, camera-consent reset and expiry check are separate
        // canonical steps. Do not freeze their whitespace or statement order.
        assert!(
            CLIENT_SOURCE.contains("claims=readGrant(token);firstPartyAcceptedMediaKind=null;")
        );
        assert!(
            CLIENT_SOURCE.contains(
                "if(Date.now()>=claims.expires)throw new Error(\"Join grant has expired\")"
            )
        );

        assert!(CLIENT_SOURCE.contains("Independent privacy relay is not configured"));
        assert!(CLIENT_SOURCE.contains("adapter===e2eeManagedAdapter"));
        assert!(CLIENT_SOURCE.contains("delete window.ucrE2eeEndpoint"));
        assert!(CLIENT_SOURCE.contains("e2eeManagedAdapter=installed"));
        assert!(
            CLIENT_SOURCE
                .contains("const config=rtcNetworkConfiguration(offer.ice_servers||[],mode);")
        );
        assert!(CLIENT_SOURCE.contains("ucrResetIceGather(config,mode);"));
        // ICE refresh must keep the construction-time E2EE transform flag.
        // Both branches retain the privacy-filtered ICE configuration.
        assert!(CLIENT_SOURCE.contains(
            "pc.setConfiguration(typeof ucrNativeRtpMode!==\"undefined\"&&ucrNativeRtpMode?{...config,encodedInsertableStreams:true}:config);"
        ));
        assert!(CLIENT_SOURCE.contains("Endpoint E2EE adapter failed; encrypted transport closed"));
        // Closing the encrypted DataChannel is terminal for its old media
        // signer. A new peer and fresh canonical admission are required.
        // The previous single-line test rejected this stricter recovery path.
        for required in [
            "let terminalHandled=false;",
            "const recoverTerminalEncryptedChannel=()=>{",
            "if(terminalHandled||e2eeChannel!==channel)return;",
            "if(channel.readyState!==\"closed\"&&channel.readyState!==\"closing\")return;",
            "channel.onerror=()=>{",
            "channel.onclose=()=>{",
            "if(e2eeChannel!==channel||terminalHandled)return;",
            "if(sessionActive&&mediaActive){",
            "webrtcNeedsPeerRebuild=true;",
            "function detachE2eeChannel(){",
            "detachE2eeChannel();",
            "teardownPeer({keepAdapter:true})",
            "e2eeAdapterStarted&&e2eeAdapter()",
            "scheduleWebRtcRetry();",
            "if(webrtcNeedsPeerRebuild){await restartWebRtc(false);return;}",
            "webrtcNeedsPeerRebuild=false;webrtcRecoveryAttempt=0;",
        ] {
            assert!(
                CLIENT_SOURCE.contains(required),
                "secure E2EE DataChannel rebuild contract missing: {required}"
            );
        }
    }

    #[test]
    fn browser_e2ee_activation_rejects_stale_channels() {
        assert!(CLIENT_SOURCE.contains("e2eeActivationGeneration"));
        assert!(
            CLIENT_SOURCE.contains("Encrypted media session changed during adapter installation")
        );
        assert!(CLIENT_SOURCE.contains("Encrypted media session changed during startup"));
        assert!(CLIENT_SOURCE.contains("if(e2eeChannel!==channel)return;"));
    }

    #[test]
    fn browser_client_exposes_live_webrtc_media_and_reconnect_flow() {
        for required in [
            "navigator.mediaDevices.getUserMedia",
            "new RTCPeerConnection",
            "/v1/realtime/raised-hand",
            "id=\"hand-toggle\"",
            "toggleRaisedHand",
            "/v1/realtime/reactions/publish",
            "/v1/realtime/reactions/list",
            "id=\"reaction-send\"",
            "publishReaction",
            "pollReactions",
            "/v1/realtime/adaptive-media",
            "/v1/realtime/audio-level",
            "/v1/realtime/active-speaker",
            "startActiveSpeakerMonitoring",
            "createAnalyser",
            "id=\"active-speaker\"",
            "/v1/realtime/chat/send",
            "/v1/realtime/chat/list",
            "id=\"chat-input\"",
            "sendChat",
            "pollChat",
            "pendingChatPayload",
            "new Uint8Array(16)",
            "window.crypto.getRandomValues(bytes)",
            "/v1/realtime/webrtc/start",
            "/v1/realtime/webrtc/remote-description",
            "/v1/realtime/webrtc/ice",
            "/v1/realtime/webrtc/close",
            "scheduleWebRtcRetry",
            "remoteDescriptionAccepted",
            "pendingCandidates",
            "id=\"microphone\"",
            "id=\"camera\"",
            "id=\"mic-toggle\"",
            "id=\"camera-toggle\"",
            "devicechange",
            "handleMediaDeviceChange",
            "readyState===\"ended\"",
            "applyMediaPolicy",
            "policyAllows(\"audio\")",
            "policyAllows(\"camera\")",
            "policyAllows(\"screen\")",
            "Viewing mode does not request camera or microphone access.",
            "Conference access ended by host or server policy.",
        ] {
            assert!(
                CLIENT_SOURCE.contains(required),
                "missing browser WebRTC proof: {required}"
            );
        }
        assert!(!CLIENT_SOURCE.contains("UCR_WEBRTC_TURN_SECRET"));
        assert!(!CLIENT_SOURCE.contains("randomUUID"));
    }

    #[test]
    fn direct_chat_does_not_depend_on_legacy_room_moderator() {
        assert!(!super::chat_requires_room_moderation("fp-m-direct"));
        assert!(super::chat_requires_room_moderation("fp-room-webinar"));
        assert!(super::chat_requires_room_moderation("legacy-room"));
        assert!(super::chat_requires_room_moderation(""));
    }

    #[test]
    fn webrtc_domain_errors_preserve_http_semantics() {
        let cases = [
            (pb::ErrorCode::Unauthenticated, StatusCode::UNAUTHORIZED),
            (pb::ErrorCode::PermissionDenied, StatusCode::FORBIDDEN),
            (pb::ErrorCode::RateLimited, StatusCode::TOO_MANY_REQUESTS),
            (
                pb::ErrorCode::TemporarilyUnavailable,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (pb::ErrorCode::NotFound, StatusCode::NOT_FOUND),
            (pb::ErrorCode::Conflict, StatusCode::CONFLICT),
        ];
        for (code, expected) in cases {
            let response = webrtc_error(
                &pb::ErrorEnvelope {
                    code: code as i32,
                    retryable: false,
                    retry_after_ms: None,
                    diagnostic_domain: "ucr.grpc.binding".to_owned(),
                    extensions: Vec::new(),
                },
                "webrtc_rejected",
                "WebRTC request rejected",
            );
            assert_eq!(response.status(), expected);
        }
    }

    #[test]
    fn webrtc_offer_response_is_no_store() {
        let response = json_response(
            StatusCode::OK,
            &WebRtcOfferResponse {
                ok: true,
                code: "webrtc_offer",
                message: "WebRTC offer ready",
                sdp_type: "offer",
                sdp: "v=0\r\n".to_owned(),
                offer_id: Some("A".repeat(43)),
                ice_servers: vec![WebRtcIceServerResponse {
                    urls: vec!["turns:turn.example.test:5349?transport=tcp".to_owned()],
                    username: Some("ephemeral".to_owned()),
                    credential: Some("secret".to_owned()),
                }],
            },
        );
        assert_eq!(
            response.headers().get(CACHE_CONTROL),
            Some(&hyper::header::HeaderValue::from_static("no-store"))
        );
    }

    #[test]
    fn browser_media_assets_use_only_fixed_local_paths_and_correct_mime() {
        assert_eq!(
            reference_media_asset("/endpoint-wasm/ucr_endpoint_wasm_bg.wasm"),
            Some((
                "endpoint-wasm/ucr_endpoint_wasm_bg.wasm",
                "application/wasm"
            )),
        );
        assert_eq!(
            reference_media_asset("/endpoint-media/reference_browser_media_installer.js"),
            Some((
                "endpoint-media/reference_browser_media_installer.js",
                "text/javascript; charset=utf-8",
            )),
        );
        assert!(reference_media_asset("/endpoint-wasm/../private.key").is_none());
        assert!(reference_media_asset("/endpoint-media/signing-seed").is_none());
        assert!(reference_media_asset("/client.html").is_none());
    }

    #[test]
    fn browser_gateway_refuses_non_loopback_bind() {
        let local: SocketAddr = "127.0.0.1:8080".parse().expect("loopback");
        let remote: SocketAddr = "0.0.0.0:8080".parse().expect("remote");
        assert!(validate_loopback_bind(local).is_ok());
        assert!(validate_loopback_bind(remote).is_err());
    }

    #[test]
    fn allowed_origins_are_exact_and_wildcards_fail_closed() {
        let origins = parse_allowed_origins(
            "https://app.example.test, http://localhost:5173,https://app.example.test",
        )
        .expect("valid origins");
        assert_eq!(
            origins,
            vec![
                "https://app.example.test".to_owned(),
                "http://localhost:5173".to_owned()
            ]
        );
        assert!(parse_allowed_origins("*").is_err());
        assert!(parse_allowed_origins("http://example.test").is_err());
    }

    #[test]
    fn retryable_unavailable_join_maps_to_waiting_room() {
        let response = join_error(&pb::ErrorEnvelope {
            code: pb::ErrorCode::PolicyDenied as i32,
            retryable: true,
            retry_after_ms: Some(2_000),
            diagnostic_domain: "ucr.grpc.binding".to_owned(),
            extensions: Vec::new(),
        });
        assert_eq!(response.status(), StatusCode::TOO_EARLY);
    }

    #[test]
    fn browser_origin_must_match_allowlist_exactly() {
        let allowed = vec!["https://app.example.test".to_owned()];
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            ORIGIN,
            hyper::header::HeaderValue::from_static("https://app.example.test"),
        );
        assert_eq!(
            request_origin(&headers, &allowed).expect("allowed"),
            Some("https://app.example.test".to_owned())
        );
        headers.insert(
            ORIGIN,
            hyper::header::HeaderValue::from_static("https://evil.example.test"),
        );
        assert!(request_origin(&headers, &allowed).is_err());

        let mut same_origin = hyper::HeaderMap::new();
        same_origin.insert(
            ORIGIN,
            hyper::header::HeaderValue::from_static("http://127.0.0.1:8080"),
        );
        same_origin.insert(
            HOST,
            hyper::header::HeaderValue::from_static("127.0.0.1:8080"),
        );
        assert_eq!(
            request_origin(&same_origin, &[]).expect("same origin"),
            Some("http://127.0.0.1:8080".to_owned())
        );
        assert!(
            request_origin(&hyper::HeaderMap::new(), &allowed)
                .expect("non-browser request")
                .is_none()
        );
    }
}
