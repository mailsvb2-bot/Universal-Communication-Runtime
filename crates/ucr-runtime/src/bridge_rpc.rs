use std::{
    fmt,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::net::UnixStream;

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use ucr_bridge::{BridgeDriver, BridgeProvider, BridgeProviderFailure, BridgeProviderFailureKind};
use ucr_model::{
    BridgeAction, BridgeAttachmentPayload, BridgeAuthChallengeKind, BridgeAuthStartRequest,
    BridgeAuthStartResponse, BridgeAuthState, BridgeAuthSubmitRequest, BridgeAuthSubmitResponse,
    BridgeCapability, BridgeDataPermission, BridgeDegradation, BridgeDegradationReason,
    BridgeDialogPage, BridgeDialogSummary, BridgeEventCursor, BridgeEventPage,
    BridgeHistoryBackfillRequest, BridgeInboundEvent, BridgeProviderAcceptance,
    BridgeProviderManifest, BridgeRichEventPage, BridgeRichInboundEvent, BridgeSessionStatus,
    IntegrationId, NamespaceId, OpaqueId, PrincipalId, ProtocolExtension, ProtocolVersion,
    TenantId, TenantScope,
};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const DRIVER_ABI_VERSION: &str = "1";
const MAX_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_HMAC_SECRET_BYTES: usize = 32;

/// Strictly local-only transport for out-of-process bridge drivers.
/// External/non-loopback network endpoints are rejected fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcBridgeTransport {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    LoopbackTcp(SocketAddr),
}

impl RpcBridgeTransport {
    /// Parses a local-only driver endpoint URI:
    /// - `unix:///path/to/driver.sock` (Unix platforms)
    /// - `http://127.0.0.1:<port>` or `http://[::1]:<port>`
    ///
    /// # Errors
    /// Rejects any non-loopback host, HTTPS/external URL, relative Unix path, or invalid port.
    pub fn parse_local_endpoint(endpoint: &str) -> Result<Self, String> {
        let trimmed = endpoint.trim();
        #[cfg(unix)]
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            let path = PathBuf::from(rest);
            if !path.is_absolute() || rest.contains("..") {
                return Err("unix driver endpoint must be an absolute normalized path".to_owned());
            }
            return Ok(Self::UnixSocket(path));
        }
        if let Some(rest) = trimmed.strip_prefix("http://") {
            let host_port = rest.trim_end_matches('/');
            if host_port.contains('/') || host_port.contains('@') || host_port.contains('?') {
                return Err(
                    "loopback driver endpoint must not contain path or credentials".to_owned(),
                );
            }
            let addr: SocketAddr = host_port.parse().map_err(|_| {
                "loopback driver endpoint must be an IPv4/IPv6 loopback socket address".to_owned()
            })?;
            if !addr.ip().is_loopback() {
                return Err(
                    "bridge driver endpoint must be loopback-only (127.0.0.1 or [::1])".to_owned(),
                );
            }
            return Ok(Self::LoopbackTcp(addr));
        }
        Err(
            "bridge driver endpoint must use unix:// or loopback http://127.0.0.1:<port>"
                .to_owned(),
        )
    }
}

/// Local-only RPC client implementing `BridgeProvider` and `BridgeDriver` over
/// Driver ABI v1 (HTTP/1.1 JSON + HMAC-SHA256 over Unix domain socket or loopback TCP).
pub struct RpcBridgeProvider {
    provider_id: String,
    transport: RpcBridgeTransport,
    hmac_secret: Zeroizing<Vec<u8>>,
    timeout: Duration,
}

impl fmt::Debug for RpcBridgeProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RpcBridgeProvider")
            .field("provider_id", &self.provider_id)
            .field("transport", &self.transport)
            .field("hmac_secret", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl RpcBridgeProvider {
    /// Creates a new local-only RPC bridge driver client.
    ///
    /// # Errors
    /// Rejects non-loopback transports or short HMAC secrets (< 32 bytes).
    pub fn new(
        provider_id: String,
        transport: RpcBridgeTransport,
        hmac_secret: Zeroizing<Vec<u8>>,
    ) -> Result<Self, String> {
        if provider_id.trim().is_empty() {
            return Err("bridge driver provider_id must not be empty".to_owned());
        }
        if hmac_secret.len() < MIN_HMAC_SECRET_BYTES {
            return Err("bridge driver HMAC secret must be at least 32 bytes".to_owned());
        }
        if let RpcBridgeTransport::LoopbackTcp(addr) = &transport
            && !addr.ip().is_loopback()
        {
            return Err("bridge driver TCP transport must be loopback-only".to_owned());
        }
        Ok(Self {
            provider_id,
            transport,
            hmac_secret,
            timeout: DEFAULT_RPC_TIMEOUT,
        })
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn call_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        request: &Req,
        unknown_on_io_error: bool,
    ) -> Result<Resp, BridgeProviderFailure> {
        let body = serde_json::to_vec(request)
            .map_err(|_| BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected))?;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_millis());
        let ts_str = timestamp_ms.to_string();
        let signature = sign_driver_request(&self.hmac_secret, "POST", path, &ts_str, &body)
            .map_err(|_| BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected))?;

        let raw_request = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-UCR-Driver-Version: {DRIVER_ABI_VERSION}\r\nX-UCR-Driver-Timestamp: {ts_str}\r\nX-UCR-Driver-Signature: {signature}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );

        let raw_response = self
            .exchange(raw_request.as_bytes(), &body)
            .map_err(|kind| {
                if unknown_on_io_error {
                    BridgeProviderFailure::AcceptanceUnknown(kind)
                } else {
                    BridgeProviderFailure::NotAccepted(kind)
                }
            })?;

        let (status, resp_sig, resp_body) = parse_http_response(&raw_response).map_err(|_| {
            if unknown_on_io_error {
                BridgeProviderFailure::AcceptanceUnknown(BridgeProviderFailureKind::Unavailable)
            } else {
                BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Unavailable)
            }
        })?;

        let verified = resp_sig.as_deref().is_some_and(|sig_hex| {
            verify_driver_response(&self.hmac_secret, status, &signature, &resp_body, sig_hex)
                .is_ok()
        });
        if !verified {
            let kind = BridgeProviderFailureKind::Rejected;
            return Err(if unknown_on_io_error {
                BridgeProviderFailure::AcceptanceUnknown(kind)
            } else {
                BridgeProviderFailure::NotAccepted(kind)
            });
        }

        if status == 429 {
            return Err(BridgeProviderFailure::NotAccepted(
                BridgeProviderFailureKind::RateLimited,
            ));
        }
        if status == 503 {
            return Err(BridgeProviderFailure::NotAccepted(
                BridgeProviderFailureKind::Backpressure,
            ));
        }
        if status == 410 {
            return Err(BridgeProviderFailure::NotAccepted(
                BridgeProviderFailureKind::HistoryGap,
            ));
        }
        if !(200..300).contains(&status) {
            return Err(BridgeProviderFailure::NotAccepted(
                BridgeProviderFailureKind::Rejected,
            ));
        }

        serde_json::from_slice(&resp_body).map_err(|_| {
            if unknown_on_io_error {
                BridgeProviderFailure::AcceptanceUnknown(BridgeProviderFailureKind::Unavailable)
            } else {
                BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected)
            }
        })
    }

    fn exchange(&self, header: &[u8], body: &[u8]) -> Result<Vec<u8>, BridgeProviderFailureKind> {
        match &self.transport {
            #[cfg(unix)]
            RpcBridgeTransport::UnixSocket(path) => {
                let mut stream = UnixStream::connect(path)
                    .map_err(|_| BridgeProviderFailureKind::Unavailable)?;
                let _ = stream.set_read_timeout(Some(self.timeout));
                let _ = stream.set_write_timeout(Some(self.timeout));
                stream
                    .write_all(header)
                    .and_then(|()| stream.write_all(body))
                    .and_then(|()| stream.flush())
                    .map_err(|_| BridgeProviderFailureKind::Unavailable)?;
                read_bounded(&mut stream)
            }
            RpcBridgeTransport::LoopbackTcp(addr) => {
                if !addr.ip().is_loopback() {
                    return Err(BridgeProviderFailureKind::Rejected);
                }
                let mut stream = TcpStream::connect_timeout(addr, self.timeout)
                    .map_err(|_| BridgeProviderFailureKind::Unavailable)?;
                let _ = stream.set_read_timeout(Some(self.timeout));
                let _ = stream.set_write_timeout(Some(self.timeout));
                stream
                    .write_all(header)
                    .and_then(|()| stream.write_all(body))
                    .and_then(|()| stream.flush())
                    .map_err(|_| BridgeProviderFailureKind::Unavailable)?;
                read_bounded(&mut stream)
            }
        }
    }
}

fn read_bounded<R: Read>(reader: &mut R) -> Result<Vec<u8>, BridgeProviderFailureKind> {
    let mut out = Vec::new();
    let mut buf = [0_u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len().saturating_add(n) > MAX_RPC_RESPONSE_BYTES {
                    return Err(BridgeProviderFailureKind::Rejected);
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(_) => return Err(BridgeProviderFailureKind::Unavailable),
        }
    }
}

/// Computes hex-encoded HMAC-SHA256 for a Driver ABI v1 request.
///
/// # Errors
/// Returns an error if the HMAC key cannot be initialized.
pub fn sign_driver_request(
    secret: &[u8],
    method: &str,
    path: &str,
    timestamp_ms: &str,
    body: &[u8],
) -> Result<String, &'static str> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| "invalid hmac key")?;
    mac.update(b"UCR-BRIDGE-DRIVER-V1\n");
    mac.update(method.as_bytes());
    mac.update(b"\n");
    mac.update(path.as_bytes());
    mac.update(b"\n");
    mac.update(timestamp_ms.as_bytes());
    mac.update(b"\n");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    Ok(hex_encode(&tag))
}

/// Computes hex-encoded HMAC-SHA256 for a Driver ABI v1 response.
///
/// # Errors
/// Returns an error if the HMAC key cannot be initialized.
pub fn sign_driver_response(
    secret: &[u8],
    status: u16,
    request_signature: &str,
    body: &[u8],
) -> Result<String, &'static str> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| "invalid hmac key")?;
    mac.update(b"UCR-BRIDGE-DRIVER-RESP-V1\n");
    mac.update(request_signature.as_bytes());
    mac.update(b"\n");
    mac.update(status.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(body);
    Ok(hex_encode(&mac.finalize().into_bytes()))
}

fn verify_driver_response(
    secret: &[u8],
    status: u16,
    request_signature: &str,
    body: &[u8],
    provided_hex: &str,
) -> Result<(), &'static str> {
    let expected = sign_driver_response(secret, status, request_signature, body)?;
    if expected
        .as_bytes()
        .ct_eq(provided_hex.trim().as_bytes())
        .into()
    {
        Ok(())
    } else {
        Err("response signature mismatch")
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Option<String>, Vec<u8>), &'static str> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing http header separator")?;
    let header_str = std::str::from_utf8(&raw[..split]).map_err(|_| "invalid header utf8")?;
    let body = raw[split + 4..].to_vec();
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().ok_or("missing status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing status code")?
        .parse()
        .map_err(|_| "invalid status code")?;
    let mut sig = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("x-ucr-driver-signature")
        {
            sig = Some(v.trim().to_owned());
        }
    }
    Ok((status, sig, body))
}

fn b64_enc(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_dec(raw: &str) -> Result<Vec<u8>, BridgeProviderFailure> {
    base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|_| BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected))
}

#[derive(Serialize, Deserialize)]
struct WireScope {
    tenant_id: String,
    namespace_id: Option<String>,
}

impl From<&TenantScope> for WireScope {
    fn from(scope: &TenantScope) -> Self {
        Self {
            tenant_id: scope.tenant_id.as_opaque().as_str().to_owned(),
            namespace_id: scope
                .namespace_id
                .as_ref()
                .map(|n| n.as_opaque().as_str().to_owned()),
        }
    }
}

impl WireScope {
    fn into_model(self) -> Result<TenantScope, BridgeProviderFailure> {
        let tenant_id = TenantId::from_opaque(OpaqueId::new(self.tenant_id).map_err(|_| {
            BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected)
        })?);
        let namespace_id = self
            .namespace_id
            .map(|n| {
                OpaqueId::new(n).map(NamespaceId::from_opaque).map_err(|_| {
                    BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected)
                })
            })
            .transpose()?;
        Ok(TenantScope {
            tenant_id,
            namespace_id,
        })
    }
}

#[derive(Serialize)]
struct WireEmpty {}

#[derive(Deserialize)]
struct WireManifest {
    provider_id: String,
    sdk_min: [u32; 2],
    sdk_max: [u32; 2],
    protocol_min: [u32; 2],
    protocol_max: [u32; 2],
    capabilities: Vec<u8>,
    permissions: Vec<u8>,
    #[serde(default)]
    extensions: Vec<WireExtension>,
}

#[derive(Deserialize)]
struct WireExtension {
    name: String,
    critical: bool,
    payload_b64: String,
}

#[derive(Serialize, Deserialize)]
struct WireAttachment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_name: Option<String>,
    data_b64: String,
}

#[derive(Serialize)]
struct WireExecuteReq {
    action_id: String,
    scope: WireScope,
    integration_id: String,
    capability: u8,
    external_target_b64: String,
    canonical_message_id: Option<String>,
    provider_payload_b64: String,
    attachment_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<WireAttachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planned_external_message_id_b64: Option<String>,
}

#[derive(Deserialize)]
struct WireExecuteResp {
    external_message_id_b64: Option<String>,
    degradation: Option<WireDegradation>,
}

#[derive(Deserialize)]
struct WireDegradation {
    requested: u8,
    fallback: Option<u8>,
    reason: String,
}

#[derive(Serialize)]
struct WirePollReq {
    scope: WireScope,
    integration_id: String,
    cursor_b64: Option<String>,
    limit: usize,
}

#[derive(Deserialize)]
struct WireEventPage {
    events: Vec<WireInboundEvent>,
    next_cursor_b64: Option<String>,
}

#[derive(Deserialize)]
struct WireInboundEvent {
    scope: WireScope,
    integration_id: String,
    external_event_id_b64: String,
    external_conversation_id_b64: String,
    external_actor_id_b64: Option<String>,
    capability: u8,
    payload_b64: String,
    occurred_at_unix_ms: i64,
    #[serde(default)]
    attachments: Vec<WireAttachment>,
}

#[derive(Serialize)]
struct WireAuthStartReq {
    scope: WireScope,
    integration_id: String,
    owner_principal_id: String,
    preferred_method: Option<u8>,
}

#[derive(Deserialize)]
struct WireAuthStartResp {
    auth_state: String,
    challenge_kind: u8,
    challenge_payload: Option<String>,
    driver_session_blob_b64: Option<String>,
}

#[derive(Serialize)]
struct WireAuthSubmitReq {
    scope: WireScope,
    integration_id: String,
    owner_principal_id: String,
    step: u8,
    secret_input: String,
    driver_session_blob_b64: Option<String>,
}

#[derive(Deserialize)]
struct WireAuthSubmitResp {
    auth_state: String,
    next_challenge: u8,
    challenge_payload: Option<String>,
    driver_session_blob_b64: Option<String>,
    external_account_id_b64: Option<String>,
}

#[derive(Serialize)]
struct WireSessionReq {
    scope: WireScope,
    integration_id: String,
    owner_principal_id: String,
    driver_session_blob_b64: Option<String>,
}

#[derive(Deserialize)]
struct WireSessionStatusResp {
    auth_state: String,
    external_account_id_b64: Option<String>,
    detail: Option<String>,
}

#[derive(Deserialize)]
struct WireOkResp {
    #[serde(default)]
    revoked: bool,
}

#[derive(Serialize)]
struct WireDialogsListReq {
    scope: WireScope,
    integration_id: String,
    owner_principal_id: String,
    driver_session_blob_b64: Option<String>,
    cursor_b64: Option<String>,
    limit: usize,
}

#[derive(Deserialize)]
struct WireDialogPage {
    dialogs: Vec<WireDialogSummary>,
    next_cursor_b64: Option<String>,
}

#[derive(Deserialize)]
struct WireDialogSummary {
    external_conversation_id_b64: String,
    title: Option<String>,
    is_group: bool,
    last_activity_unix_ms: Option<i64>,
}

#[derive(Serialize)]
struct WireBackfillReq {
    scope: WireScope,
    integration_id: String,
    owner_principal_id: String,
    external_conversation_id_b64: String,
    driver_session_blob_b64: Option<String>,
    cursor_b64: Option<String>,
    limit: usize,
}

fn decode_execute_response(
    resp: WireExecuteResp,
) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
    let external_message_id = resp
        .external_message_id_b64
        .as_deref()
        .map(b64_dec)
        .transpose()
        .map_err(|_| {
            BridgeProviderFailure::AcceptanceUnknown(BridgeProviderFailureKind::Rejected)
        })?;
    let degradation = resp
        .degradation
        .map(|d| {
            let reason = match d.reason.as_str() {
                "unsupported_capability" => BridgeDegradationReason::UnsupportedCapability,
                "policy_restricted" => BridgeDegradationReason::PolicyRestricted,
                "provider_limited" => BridgeDegradationReason::ProviderLimited,
                _ => {
                    return Err(BridgeProviderFailure::NotAccepted(
                        BridgeProviderFailureKind::Rejected,
                    ));
                }
            };
            Ok(BridgeDegradation {
                requested: decode_capability(d.requested)?,
                fallback: d.fallback.map(decode_capability).transpose()?,
                reason,
            })
        })
        .transpose()
        .map_err(|_| {
            BridgeProviderFailure::AcceptanceUnknown(BridgeProviderFailureKind::Rejected)
        })?;
    Ok(BridgeProviderAcceptance {
        external_message_id,
        degradation,
    })
}

fn decode_capability(raw: u8) -> Result<BridgeCapability, BridgeProviderFailure> {
    match raw {
        1 => Ok(BridgeCapability::Text),
        2 => Ok(BridgeCapability::Edit),
        3 => Ok(BridgeCapability::Delete),
        4 => Ok(BridgeCapability::Reaction),
        5 => Ok(BridgeCapability::Files),
        6 => Ok(BridgeCapability::Audio),
        7 => Ok(BridgeCapability::Video),
        8 => Ok(BridgeCapability::Group),
        9 => Ok(BridgeCapability::Presence),
        10 => Ok(BridgeCapability::Typing),
        11 => Ok(BridgeCapability::Calls),
        12 => Ok(BridgeCapability::Threads),
        13 => Ok(BridgeCapability::Reply),
        _ => Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        )),
    }
}

fn decode_permission(raw: u8) -> Result<BridgeDataPermission, BridgeProviderFailure> {
    match raw {
        1 => Ok(BridgeDataPermission::MessageContent),
        2 => Ok(BridgeDataPermission::AttachmentReferences),
        3 => Ok(BridgeDataPermission::ExternalIdentityReferences),
        4 => Ok(BridgeDataPermission::InboundEvents),
        _ => Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        )),
    }
}

fn decode_auth_state_wire(raw: &str) -> Result<BridgeAuthState, BridgeProviderFailure> {
    match raw {
        "unlinked" => Ok(BridgeAuthState::Unlinked),
        "awaiting_phone" => Ok(BridgeAuthState::AwaitingPhone),
        "awaiting_qr" => Ok(BridgeAuthState::AwaitingQr),
        "awaiting_otp" => Ok(BridgeAuthState::AwaitingOtp),
        "awaiting_2fa" => Ok(BridgeAuthState::Awaiting2fa),
        "active" => Ok(BridgeAuthState::Active),
        "reauth_required" => Ok(BridgeAuthState::ReauthRequired),
        "revoked" => Ok(BridgeAuthState::Revoked),
        _ => Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        )),
    }
}

fn decode_challenge_kind(raw: u8) -> Result<BridgeAuthChallengeKind, BridgeProviderFailure> {
    match raw {
        0 => Ok(BridgeAuthChallengeKind::None),
        1 => Ok(BridgeAuthChallengeKind::Phone),
        2 => Ok(BridgeAuthChallengeKind::Qr),
        3 => Ok(BridgeAuthChallengeKind::Otp),
        4 => Ok(BridgeAuthChallengeKind::TwoFactor),
        _ => Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        )),
    }
}

fn decode_rich_event_page(
    wire: WireEventPage,
) -> Result<BridgeRichEventPage, BridgeProviderFailure> {
    let mut events = Vec::with_capacity(wire.events.len());
    for e in wire.events {
        if e.attachments.len() > ucr_protocol::MAX_BRIDGE_ATTACHMENTS {
            return Err(BridgeProviderFailure::NotAccepted(
                BridgeProviderFailureKind::Rejected,
            ));
        }
        let mut attachments = Vec::with_capacity(e.attachments.len());
        for a in e.attachments {
            let data = b64_dec(&a.data_b64)?;
            if data.len() > ucr_protocol::MAX_BRIDGE_ATTACHMENT_BYTES {
                return Err(BridgeProviderFailure::NotAccepted(
                    BridgeProviderFailureKind::Rejected,
                ));
            }
            attachments.push(BridgeAttachmentPayload {
                media_type: a.media_type,
                file_name: a.file_name,
                data,
            });
        }
        events.push(BridgeRichInboundEvent {
            event: BridgeInboundEvent {
                scope: e.scope.into_model()?,
                integration_id: IntegrationId::from_opaque(
                    OpaqueId::new(e.integration_id).map_err(|_| {
                        BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected)
                    })?,
                ),
                external_event_id: b64_dec(&e.external_event_id_b64)?,
                external_conversation_id: b64_dec(&e.external_conversation_id_b64)?,
                external_actor_id: e
                    .external_actor_id_b64
                    .as_deref()
                    .map(b64_dec)
                    .transpose()?,
                capability: decode_capability(e.capability)?,
                payload: b64_dec(&e.payload_b64)?,
                occurred_at_unix_ms: e.occurred_at_unix_ms,
            },
            attachments,
        });
    }
    let next_cursor = wire
        .next_cursor_b64
        .as_deref()
        .map(b64_dec)
        .transpose()?
        .map(|token| BridgeEventCursor { token });
    Ok(BridgeRichEventPage {
        events,
        next_cursor,
    })
}

fn decode_event_page(wire: WireEventPage) -> Result<BridgeEventPage, BridgeProviderFailure> {
    let mut events = Vec::with_capacity(wire.events.len());
    for e in wire.events {
        events.push(BridgeInboundEvent {
            scope: e.scope.into_model()?,
            integration_id: IntegrationId::from_opaque(OpaqueId::new(e.integration_id).map_err(
                |_| BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected),
            )?),
            external_event_id: b64_dec(&e.external_event_id_b64)?,
            external_conversation_id: b64_dec(&e.external_conversation_id_b64)?,
            external_actor_id: e
                .external_actor_id_b64
                .as_deref()
                .map(b64_dec)
                .transpose()?,
            capability: decode_capability(e.capability)?,
            payload: b64_dec(&e.payload_b64)?,
            occurred_at_unix_ms: e.occurred_at_unix_ms,
        });
    }
    let next_cursor = wire
        .next_cursor_b64
        .as_deref()
        .map(b64_dec)
        .transpose()?
        .map(|token| BridgeEventCursor { token });
    Ok(BridgeEventPage {
        events,
        next_cursor,
    })
}

impl BridgeProvider for RpcBridgeProvider {
    fn manifest(&self) -> BridgeProviderManifest {
        if let Ok(wire) =
            self.call_json::<_, WireManifest>("/v1/driver/manifest", &WireEmpty {}, false)
            && wire.provider_id == self.provider_id
            && let (Ok(capabilities), Ok(permissions), Ok(extensions)) = (
                wire.capabilities
                    .into_iter()
                    .map(decode_capability)
                    .collect::<Result<Vec<_>, _>>(),
                wire.permissions
                    .into_iter()
                    .map(decode_permission)
                    .collect::<Result<Vec<_>, _>>(),
                wire.extensions
                    .into_iter()
                    .map(|ext| {
                        Ok(ProtocolExtension {
                            name: ext.name,
                            critical: ext.critical,
                            payload: b64_dec(&ext.payload_b64)?,
                        })
                    })
                    .collect::<Result<Vec<_>, BridgeProviderFailure>>(),
            )
        {
            return BridgeProviderManifest {
                provider_id: wire.provider_id,
                sdk_min: ProtocolVersion::new(wire.sdk_min[0], wire.sdk_min[1]),
                sdk_max: ProtocolVersion::new(wire.sdk_max[0], wire.sdk_max[1]),
                protocol_min: ProtocolVersion::new(wire.protocol_min[0], wire.protocol_min[1]),
                protocol_max: ProtocolVersion::new(wire.protocol_max[0], wire.protocol_max[1]),
                capabilities,
                permissions,
                extensions,
            };
        }
        BridgeProviderManifest {
            provider_id: self.provider_id.clone(),
            sdk_min: ProtocolVersion::new(1, 0),
            sdk_max: ProtocolVersion::new(1, 0),
            protocol_min: ProtocolVersion::new(1, 0),
            protocol_max: ProtocolVersion::new(1, 0),
            capabilities: vec![],
            permissions: vec![],
            extensions: vec![],
        }
    }

    fn execute(
        &self,
        action: &BridgeAction,
    ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
        self.execute_with_planned_outbound_id(action, None)
    }

    fn execute_with_planned_outbound_id(
        &self,
        action: &BridgeAction,
        planned_external_message_id: Option<&[u8]>,
    ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
        let req = WireExecuteReq {
            action_id: action.action_id.as_opaque().as_str().to_owned(),
            scope: WireScope::from(&action.scope),
            integration_id: action.integration_id.as_opaque().as_str().to_owned(),
            capability: action.capability as u8,
            external_target_b64: b64_enc(&action.external_target),
            canonical_message_id: action
                .canonical_message_id
                .as_ref()
                .map(|m| m.as_opaque().as_str().to_owned()),
            provider_payload_b64: b64_enc(&action.provider_payload),
            attachment_ids: action
                .attachment_ids
                .iter()
                .map(|a| a.as_opaque().as_str().to_owned())
                .collect(),
            attachments: vec![],
            planned_external_message_id_b64: planned_external_message_id.map(b64_enc),
        };
        let resp: WireExecuteResp = self.call_json("/v1/driver/actions/execute", &req, true)?;
        decode_execute_response(resp)
    }

    fn poll_events(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        cursor: Option<&BridgeEventCursor>,
        limit: usize,
    ) -> Result<BridgeEventPage, BridgeProviderFailure> {
        let req = WirePollReq {
            scope: WireScope::from(scope),
            integration_id: integration_id.as_opaque().as_str().to_owned(),
            cursor_b64: cursor.map(|c| b64_enc(&c.token)),
            limit,
        };
        let resp: WireEventPage = self.call_json("/v1/driver/events/poll", &req, false)?;
        decode_event_page(resp)
    }
}

impl BridgeDriver for RpcBridgeProvider {
    fn driver_provider_id(&self) -> String {
        self.provider_id.clone()
    }

    fn auth_start(
        &self,
        request: &BridgeAuthStartRequest,
    ) -> Result<BridgeAuthStartResponse, BridgeProviderFailure> {
        let req = WireAuthStartReq {
            scope: WireScope::from(&request.scope),
            integration_id: request.integration_id.as_opaque().as_str().to_owned(),
            owner_principal_id: request.owner_principal_id.as_opaque().as_str().to_owned(),
            preferred_method: request.preferred_method.map(|m| m as u8),
        };
        let resp: WireAuthStartResp = self.call_json("/v1/driver/auth/start", &req, false)?;
        Ok(BridgeAuthStartResponse {
            auth_state: decode_auth_state_wire(&resp.auth_state)?,
            challenge_kind: decode_challenge_kind(resp.challenge_kind)?,
            challenge_payload: resp.challenge_payload,
            driver_session_blob: resp
                .driver_session_blob_b64
                .as_deref()
                .map(b64_dec)
                .transpose()?,
        })
    }

    fn auth_submit(
        &self,
        request: &BridgeAuthSubmitRequest,
    ) -> Result<BridgeAuthSubmitResponse, BridgeProviderFailure> {
        let req = WireAuthSubmitReq {
            scope: WireScope::from(&request.scope),
            integration_id: request.integration_id.as_opaque().as_str().to_owned(),
            owner_principal_id: request.owner_principal_id.as_opaque().as_str().to_owned(),
            step: request.step as u8,
            secret_input: request.secret_input.clone(),
            driver_session_blob_b64: request.driver_session_blob.as_deref().map(b64_enc),
        };
        let resp: WireAuthSubmitResp = self.call_json("/v1/driver/auth/submit", &req, false)?;
        Ok(BridgeAuthSubmitResponse {
            auth_state: decode_auth_state_wire(&resp.auth_state)?,
            next_challenge: decode_challenge_kind(resp.next_challenge)?,
            challenge_payload: resp.challenge_payload,
            driver_session_blob: resp
                .driver_session_blob_b64
                .as_deref()
                .map(b64_dec)
                .transpose()?,
            external_account_id: resp
                .external_account_id_b64
                .as_deref()
                .map(b64_dec)
                .transpose()?,
        })
    }

    fn session_status(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        owner_principal_id: &PrincipalId,
        driver_session_blob: Option<&[u8]>,
    ) -> Result<BridgeSessionStatus, BridgeProviderFailure> {
        let req = WireSessionReq {
            scope: WireScope::from(scope),
            integration_id: integration_id.as_opaque().as_str().to_owned(),
            owner_principal_id: owner_principal_id.as_opaque().as_str().to_owned(),
            driver_session_blob_b64: driver_session_blob.map(b64_enc),
        };
        let resp: WireSessionStatusResp =
            self.call_json("/v1/driver/session/status", &req, false)?;
        Ok(BridgeSessionStatus {
            auth_state: decode_auth_state_wire(&resp.auth_state)?,
            external_account_id: resp
                .external_account_id_b64
                .as_deref()
                .map(b64_dec)
                .transpose()?,
            detail: resp.detail,
        })
    }

    fn session_revoke(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        owner_principal_id: &PrincipalId,
        driver_session_blob: Option<&[u8]>,
    ) -> Result<(), BridgeProviderFailure> {
        let req = WireSessionReq {
            scope: WireScope::from(scope),
            integration_id: integration_id.as_opaque().as_str().to_owned(),
            owner_principal_id: owner_principal_id.as_opaque().as_str().to_owned(),
            driver_session_blob_b64: driver_session_blob.map(b64_enc),
        };
        let resp: WireOkResp = self.call_json("/v1/driver/session/revoke", &req, false)?;
        if resp.revoked {
            Ok(())
        } else {
            Err(BridgeProviderFailure::NotAccepted(
                BridgeProviderFailureKind::Rejected,
            ))
        }
    }

    fn list_dialogs(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        owner_principal_id: &PrincipalId,
        driver_session_blob: Option<&[u8]>,
        cursor: Option<&BridgeEventCursor>,
        limit: usize,
    ) -> Result<BridgeDialogPage, BridgeProviderFailure> {
        let req = WireDialogsListReq {
            scope: WireScope::from(scope),
            integration_id: integration_id.as_opaque().as_str().to_owned(),
            owner_principal_id: owner_principal_id.as_opaque().as_str().to_owned(),
            driver_session_blob_b64: driver_session_blob.map(b64_enc),
            cursor_b64: cursor.map(|c| b64_enc(&c.token)),
            limit,
        };
        let resp: WireDialogPage = self.call_json("/v1/driver/dialogs/list", &req, false)?;
        let mut dialogs = Vec::with_capacity(resp.dialogs.len());
        for d in resp.dialogs {
            dialogs.push(BridgeDialogSummary {
                external_conversation_id: b64_dec(&d.external_conversation_id_b64)?,
                title: d.title,
                is_group: d.is_group,
                last_activity_unix_ms: d.last_activity_unix_ms,
            });
        }
        let next_cursor = resp
            .next_cursor_b64
            .as_deref()
            .map(b64_dec)
            .transpose()?
            .map(|token| BridgeEventCursor { token });
        Ok(BridgeDialogPage {
            dialogs,
            next_cursor,
        })
    }

    fn history_backfill(
        &self,
        request: &BridgeHistoryBackfillRequest,
        owner_principal_id: &PrincipalId,
        driver_session_blob: Option<&[u8]>,
    ) -> Result<BridgeEventPage, BridgeProviderFailure> {
        let req = WireBackfillReq {
            scope: WireScope::from(&request.scope),
            integration_id: request.integration_id.as_opaque().as_str().to_owned(),
            owner_principal_id: owner_principal_id.as_opaque().as_str().to_owned(),
            external_conversation_id_b64: b64_enc(&request.external_conversation_id),
            driver_session_blob_b64: driver_session_blob.map(b64_enc),
            cursor_b64: request.cursor.as_ref().map(|c| b64_enc(&c.token)),
            limit: request.limit,
        };
        let resp: WireEventPage = self.call_json("/v1/driver/history/backfill", &req, false)?;
        decode_event_page(resp)
    }
    fn poll_events_with_attachments(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        cursor: Option<&BridgeEventCursor>,
        limit: usize,
    ) -> Result<BridgeRichEventPage, BridgeProviderFailure> {
        let req = WirePollReq {
            scope: WireScope::from(scope),
            integration_id: integration_id.as_opaque().as_str().to_owned(),
            cursor_b64: cursor.map(|c| b64_enc(&c.token)),
            limit,
        };
        let resp: WireEventPage = self.call_json("/v1/driver/events/poll", &req, false)?;
        decode_rich_event_page(resp)
    }

    fn execute_with_attachments(
        &self,
        action: &BridgeAction,
        attachments: &[BridgeAttachmentPayload],
    ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
        self.execute_with_attachments_and_planned_outbound_id(action, attachments, None)
    }

    fn execute_with_attachments_and_planned_outbound_id(
        &self,
        action: &BridgeAction,
        attachments: &[BridgeAttachmentPayload],
        planned_external_message_id: Option<&[u8]>,
    ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
        let wire_attachments = attachments
            .iter()
            .map(|a| WireAttachment {
                media_type: a.media_type.clone(),
                file_name: a.file_name.clone(),
                data_b64: b64_enc(&a.data),
            })
            .collect();
        let req = WireExecuteReq {
            action_id: action.action_id.as_opaque().as_str().to_owned(),
            scope: WireScope::from(&action.scope),
            integration_id: action.integration_id.as_opaque().as_str().to_owned(),
            capability: action.capability as u8,
            external_target_b64: b64_enc(&action.external_target),
            canonical_message_id: action
                .canonical_message_id
                .as_ref()
                .map(|m| m.as_opaque().as_str().to_owned()),
            provider_payload_b64: b64_enc(&action.provider_payload),
            attachment_ids: action
                .attachment_ids
                .iter()
                .map(|a| a.as_opaque().as_str().to_owned())
                .collect(),
            attachments: wire_attachments,
            planned_external_message_id_b64: planned_external_message_id.map(b64_enc),
        };
        let resp: WireExecuteResp = self.call_json("/v1/driver/actions/execute", &req, true)?;
        decode_execute_response(resp)
    }
}

#[cfg(test)]
mod execute_response_tests {
    use super::*;

    #[test]
    fn invalid_success_payload_is_acceptance_unknown() {
        for raw in [
            r#"{"external_message_id_b64":"!","degradation":null}"#,
            r#"{"degradation":{"requested":1,"fallback":null,"reason":"invalid"}}"#,
            r#"{"degradation":{"requested":255,"fallback":null,"reason":"provider_limited"}}"#,
            r#"{"degradation":{"requested":1,"fallback":255,"reason":"provider_limited"}}"#,
        ] {
            let response = serde_json::from_str::<WireExecuteResp>(raw).expect("wire response");
            assert!(matches!(
                decode_execute_response(response),
                Err(BridgeProviderFailure::AcceptanceUnknown(_))
            ));
        }
        let valid = serde_json::from_str::<WireExecuteResp>(
            r#"{"external_message_id_b64":"aWQ=","degradation":null}"#,
        )
        .expect("wire response");
        assert_eq!(
            decode_execute_response(valid)
                .expect("accepted")
                .external_message_id,
            Some(b"id".to_vec())
        );
    }
}
