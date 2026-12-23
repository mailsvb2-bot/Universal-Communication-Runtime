use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

type HmacSha256 = Hmac<Sha256>;

pub const DRIVER_ABI_VERSION: &str = "1";
pub const MAX_RPC_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_RPC_BODY_BYTES: usize = 2 * 1024 * 1024;

pub const CAPABILITY_TEXT: u8 = 1;
pub const CAPABILITY_FILES: u8 = 5;
pub const CAPABILITY_GROUP: u8 = 8;

pub const PERMISSION_MESSAGE_CONTENT: u8 = 1;
pub const PERMISSION_ATTACHMENT_REFERENCES: u8 = 2;
pub const PERMISSION_EXTERNAL_IDENTITY: u8 = 3;
pub const PERMISSION_INBOUND_EVENTS: u8 = 4;

pub const CHALLENGE_NONE: u8 = 0;
pub const CHALLENGE_PHONE: u8 = 1;
pub const CHALLENGE_QR: u8 = 2;
pub const CHALLENGE_OTP: u8 = 3;
pub const CHALLENGE_TWO_FACTOR: u8 = 4;

/// Parsed HTTP/1.1 request received over the local Driver ABI v1 transport.
#[derive(Clone)]
pub struct LocalHttpRequest {
    pub method: String,
    pub path: String,
    pub abi_version: Option<String>,
    pub timestamp_ms: Option<String>,
    pub signature_hex: Option<String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for LocalHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalHttpRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("abi_version", &self.abi_version)
            .field("timestamp_ms", &self.timestamp_ms)
            .field("signature_present", &self.signature_hex.is_some())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Computes hex-encoded HMAC-SHA256 for a Driver ABI v1 request.
///
/// # Errors
/// Returns an error if the HMAC key is invalid.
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
    Ok(hex_encode(&mac.finalize().into_bytes()))
}

/// Verifies ABI version, timestamp freshness window, and constant-time HMAC-SHA256 signature.
///
/// # Errors
/// Rejects missing/unsupported ABI version, expired/skewed timestamps, or invalid signatures.
pub fn verify_driver_request(
    secret: &[u8],
    req: &LocalHttpRequest,
    max_clock_skew_ms: u64,
) -> Result<(), &'static str> {
    if req.abi_version.as_deref() != Some(DRIVER_ABI_VERSION) {
        return Err("unsupported driver ABI version");
    }
    let ts_str = req
        .timestamp_ms
        .as_deref()
        .ok_or("missing driver timestamp")?;
    let ts_ms: u128 = ts_str.parse().map_err(|_| "invalid driver timestamp")?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_millis());
    let diff = now_ms.abs_diff(ts_ms);
    if diff > u128::from(max_clock_skew_ms) {
        return Err("driver request timestamp outside allowed replay window");
    }
    let provided_sig = req
        .signature_hex
        .as_deref()
        .ok_or("missing driver signature")?;
    let expected = sign_driver_request(secret, &req.method, &req.path, ts_str, &req.body)?;
    if expected
        .as_bytes()
        .ct_eq(provided_sig.trim().as_bytes())
        .into()
    {
        Ok(())
    } else {
        Err("driver request signature mismatch")
    }
}

/// Computes hex-encoded HMAC-SHA256 for a Driver ABI v1 response.
///
/// # Errors
/// Returns an error if the HMAC key is invalid.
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

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

/// Reads a single bounded HTTP/1.1 request from a local stream.
///
/// # Errors
/// Fails closed on oversized headers/body, malformed HTTP syntax, or premature EOF.
pub async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<LocalHttpRequest, &'static str> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_RPC_HEADER_BYTES {
            return Err("http headers exceed bound");
        }
        let n = reader.read(&mut chunk).await.map_err(|_| "io read error")?;
        if n == 0 {
            return Err("unexpected eof while reading headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| "invalid header utf8")?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing http method")?.to_owned();
    let path = parts.next().ok_or("missing http path")?.to_owned();

    let mut content_length: usize = 0;
    let mut abi_version = None;
    let mut timestamp_ms = None;
    let mut signature_hex = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().map_err(|_| "invalid content-length")?;
            } else if key.eq_ignore_ascii_case("x-ucr-driver-version") {
                abi_version = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("x-ucr-driver-timestamp") {
                timestamp_ms = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("x-ucr-driver-signature") {
                signature_hex = Some(val.to_owned());
            }
        }
    }

    if content_length > MAX_RPC_BODY_BYTES {
        return Err("http body exceeds bound");
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = reader
            .read(&mut chunk[..to_read])
            .await
            .map_err(|_| "io body read error")?;
        if n == 0 {
            return Err("unexpected eof while reading body");
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(LocalHttpRequest {
        method,
        path,
        abi_version,
        timestamp_ms,
        signature_hex,
        body,
    })
}

/// Writes an HMAC-signed HTTP/1.1 JSON response to a local stream.
///
/// # Errors
/// Returns an error if signing or socket writing fails.
pub async fn write_http_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    secret: &[u8],
    status: u16,
    request_signature: &str,
    body: &[u8],
) -> Result<(), &'static str> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let sig = sign_driver_response(secret, status, request_signature, body)?;
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nX-UCR-Driver-Version: {DRIVER_ABI_VERSION}\r\nX-UCR-Driver-Signature: {sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer
        .write_all(header.as_bytes())
        .await
        .map_err(|_| "io write header error")?;
    writer
        .write_all(body)
        .await
        .map_err(|_| "io write body error")?;
    writer.flush().await.map_err(|_| "io flush error")
}

#[must_use]
pub fn b64_enc(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decodes standard base64 bytes.
///
/// # Errors
/// Returns an error on malformed base64.
pub fn b64_dec(raw: &str) -> Result<Vec<u8>, &'static str> {
    base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|_| "invalid base64")
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WireScope {
    pub tenant_id: String,
    pub namespace_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WireManifest {
    pub provider_id: String,
    pub sdk_min: [u32; 2],
    pub sdk_max: [u32; 2],
    pub protocol_min: [u32; 2],
    pub protocol_max: [u32; 2],
    pub capabilities: Vec<u8>,
    pub permissions: Vec<u8>,
    pub extensions: Vec<WireExtension>,
}

#[derive(Debug, Serialize)]
pub struct WireExtension {
    pub name: String,
    pub critical: bool,
    pub payload_b64: String,
}

#[derive(Debug, Deserialize)]
pub struct WireAuthStartReq {
    pub scope: WireScope,
    pub integration_id: String,
    pub owner_principal_id: String,
    pub preferred_method: Option<u8>,
}

#[derive(Serialize)]
pub struct WireAuthStartResp {
    pub auth_state: String,
    pub challenge_kind: u8,
    pub challenge_payload: Option<String>,
    pub driver_session_blob_b64: Option<String>,
}

#[derive(Deserialize)]
pub struct WireAuthSubmitReq {
    pub scope: WireScope,
    pub integration_id: String,
    pub owner_principal_id: String,
    pub step: u8,
    pub secret_input: String,
    pub driver_session_blob_b64: Option<String>,
}

impl fmt::Debug for WireAuthSubmitReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireAuthSubmitReq")
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field("owner_principal_id", &self.owner_principal_id)
            .field("step", &self.step)
            .field("secret_input", &"<redacted>")
            .field("has_session_blob", &self.driver_session_blob_b64.is_some())
            .finish()
    }
}

#[derive(Serialize)]
pub struct WireAuthSubmitResp {
    pub auth_state: String,
    pub next_challenge: u8,
    pub challenge_payload: Option<String>,
    pub driver_session_blob_b64: Option<String>,
    pub external_account_id_b64: Option<String>,
}

#[derive(Deserialize)]
pub struct WireSessionReq {
    pub scope: WireScope,
    pub integration_id: String,
    pub owner_principal_id: String,
    pub driver_session_blob_b64: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WireSessionStatusResp {
    pub auth_state: String,
    pub external_account_id_b64: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WireOkResp {
    pub revoked: bool,
}

#[derive(Deserialize)]
pub struct WireDialogsListReq {
    pub scope: WireScope,
    pub integration_id: String,
    pub owner_principal_id: String,
    pub driver_session_blob_b64: Option<String>,
    pub cursor_b64: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Serialize)]
pub struct WireDialogPage {
    pub dialogs: Vec<WireDialogSummary>,
    pub next_cursor_b64: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WireDialogSummary {
    pub external_conversation_id_b64: String,
    pub title: Option<String>,
    pub is_group: bool,
    pub last_activity_unix_ms: Option<i64>,
}

#[derive(Deserialize)]
pub struct WireBackfillReq {
    pub scope: WireScope,
    pub integration_id: String,
    pub owner_principal_id: String,
    pub external_conversation_id_b64: String,
    pub driver_session_blob_b64: Option<String>,
    pub cursor_b64: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct WirePollReq {
    pub scope: WireScope,
    pub integration_id: String,
    pub cursor_b64: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Serialize)]
pub struct WireEventPage {
    pub events: Vec<WireInboundEvent>,
    pub next_cursor_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireAttachment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    pub data_b64: String,
}

#[derive(Debug, Serialize)]
pub struct WireInboundEvent {
    pub scope: WireScope,
    pub integration_id: String,
    pub external_event_id_b64: String,
    pub external_conversation_id_b64: String,
    pub external_actor_id_b64: Option<String>,
    pub capability: u8,
    pub payload_b64: String,
    pub occurred_at_unix_ms: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<WireAttachment>,
}

#[derive(Deserialize)]
pub struct WireExecuteReq {
    pub action_id: String,
    pub scope: WireScope,
    pub integration_id: String,
    pub capability: u8,
    pub external_target_b64: String,
    pub canonical_message_id: Option<String>,
    pub provider_payload_b64: String,
    pub attachment_ids: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<WireAttachment>,
    #[serde(default)]
    pub planned_external_message_id_b64: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WireExecuteResp {
    pub external_message_id_b64: Option<String>,
    pub degradation: Option<WireDegradation>,
}

#[derive(Debug, Serialize)]
pub struct WireDegradation {
    pub requested: u8,
    pub fallback: Option<u8>,
    pub reason: String,
}

impl fmt::Debug for WireAuthStartResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireAuthStartResp")
            .field("auth_state", &self.auth_state)
            .field("challenge_kind", &self.challenge_kind)
            .field("has_payload", &self.challenge_payload.is_some())
            .field("has_session_blob", &self.driver_session_blob_b64.is_some())
            .finish()
    }
}

impl fmt::Debug for WireAuthSubmitResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireAuthSubmitResp")
            .field("auth_state", &self.auth_state)
            .field("next_challenge", &self.next_challenge)
            .field("has_payload", &self.challenge_payload.is_some())
            .field("has_session_blob", &self.driver_session_blob_b64.is_some())
            .field(
                "has_external_account_id",
                &self.external_account_id_b64.is_some(),
            )
            .finish()
    }
}

impl fmt::Debug for WireSessionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireSessionReq")
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field("owner_principal_id", &self.owner_principal_id)
            .field("has_session_blob", &self.driver_session_blob_b64.is_some())
            .finish()
    }
}

impl fmt::Debug for WireDialogsListReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireDialogsListReq")
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field("owner_principal_id", &self.owner_principal_id)
            .field("has_session_blob", &self.driver_session_blob_b64.is_some())
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for WireBackfillReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireBackfillReq")
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field("owner_principal_id", &self.owner_principal_id)
            .field("has_session_blob", &self.driver_session_blob_b64.is_some())
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for WireExecuteReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireExecuteReq")
            .field("action_id", &self.action_id)
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field("capability", &self.capability)
            .field("attachment_count", &self.attachment_ids.len())
            .finish_non_exhaustive()
    }
}
