use std::{
    fmt, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use zeroize::Zeroizing;

pub const DEFAULT_PROVIDER_ID: &str = "vendor.telegram.personal";
pub const MIN_HMAC_SECRET_BYTES: usize = 32;
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_MAX_CLOCK_SKEW_MS: u64 = 300_000;

/// Strictly local-only bind endpoint for the Telegram personal sidecar driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    LoopbackTcp(SocketAddr),
}

impl ListenEndpoint {
    /// Parses a local-only bind endpoint:
    /// - `unix:///absolute/path/to/driver.sock` (Unix)
    /// - `http://127.0.0.1:<port>` or `http://[::1]:<port>`
    ///
    /// # Errors
    /// Rejects non-loopback hosts, relative Unix paths, path traversal, and malformed URIs.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        #[cfg(unix)]
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            let path = PathBuf::from(rest);
            if !path.is_absolute() || rest.contains("..") {
                return Err(
                    "unix listen_endpoint must be an absolute normalized path".to_owned(),
                );
            }
            return Ok(Self::UnixSocket(path));
        }
        if let Some(rest) = trimmed.strip_prefix("http://") {
            let host_port = rest.trim_end_matches('/');
            if host_port.contains('/') || host_port.contains('@') || host_port.contains('?') {
                return Err(
                    "loopback listen_endpoint must not contain path or credentials".to_owned(),
                );
            }
            let addr: SocketAddr = host_port.parse().map_err(|_| {
                "loopback listen_endpoint must be an IPv4/IPv6 loopback socket address".to_owned()
            })?;
            if !addr.ip().is_loopback() {
                return Err(
                    "listen_endpoint must be loopback-only (127.0.0.1 or [::1])".to_owned(),
                );
            }
            return Ok(Self::LoopbackTcp(addr));
        }
        Err(
            "listen_endpoint must use unix:// or loopback http://127.0.0.1:<port>".to_owned(),
        )
    }
}

/// Operator-supplied configuration for the Telegram personal sidecar driver.
/// All secrets (`api_hash`, `hmac_secret`) are zeroized on drop and redacted from `Debug`.
#[derive(Clone)]
pub struct TelegramDriverConfig {
    pub enabled: bool,
    pub provider_id: String,
    pub listen_endpoint: ListenEndpoint,
    pub hmac_secret: Zeroizing<Vec<u8>>,
    pub api_id: i32,
    pub api_hash: Zeroizing<String>,
    pub request_timeout: Duration,
    pub max_clock_skew_ms: u64,
}

impl fmt::Debug for TelegramDriverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramDriverConfig")
            .field("enabled", &self.enabled)
            .field("provider_id", &self.provider_id)
            .field("listen_endpoint", &self.listen_endpoint)
            .field("hmac_secret", &"<redacted>")
            .field("api_id", &self.api_id)
            .field("api_hash", &"<redacted>")
            .field("request_timeout", &self.request_timeout)
            .field("max_clock_skew_ms", &self.max_clock_skew_ms)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDriverConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_provider_id")]
    provider_id: String,
    listen_endpoint: String,
    hmac_secret_file: String,
    api_id: i32,
    api_hash_file: Option<String>,
    api_hash: Option<String>,
    #[serde(default = "default_timeout_ms")]
    request_timeout_ms: u64,
    #[serde(default = "default_clock_skew_ms")]
    max_clock_skew_ms: u64,
}

fn default_provider_id() -> String {
    DEFAULT_PROVIDER_ID.to_owned()
}

const fn default_timeout_ms() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_MS
}

const fn default_clock_skew_ms() -> u64 {
    DEFAULT_MAX_CLOCK_SKEW_MS
}

impl TelegramDriverConfig {
    /// Loads and validates sidecar configuration from a JSON file.
    ///
    /// # Errors
    /// Fails closed on missing/unreadable files, short HMAC secrets, invalid `api_id`/`api_hash`,
    /// or non-local endpoints.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw_bytes = fs::read(path)
            .map_err(|_| "failed to read telegram personal driver config file".to_owned())?;
        let raw: RawDriverConfig = serde_json::from_slice(&raw_bytes)
            .map_err(|_| "invalid JSON in telegram personal driver config file".to_owned())?;

        let env_enabled = env_flag_enabled("UCR_TELEGRAM_PERSONAL_ENABLED");
        let enabled = raw.enabled || env_enabled;

        let provider_id = raw.provider_id.trim().to_owned();
        if provider_id.is_empty() {
            return Err("provider_id must not be empty".to_owned());
        }
        let listen_endpoint = ListenEndpoint::parse(&raw.listen_endpoint)?;
        let hmac_secret = read_hmac_secret_file(Path::new(&raw.hmac_secret_file))?;
        if raw.api_id <= 0 {
            return Err("Telegram api_id must be a positive integer".to_owned());
        }
        let api_hash = if let Some(hash_file) = raw.api_hash_file.as_deref() {
            let content = fs::read_to_string(hash_file)
                .map_err(|_| "failed to read Telegram api_hash_file".to_owned())?;
            Zeroizing::new(content.trim().to_owned())
        } else if let Some(inline) = raw.api_hash {
            Zeroizing::new(inline.trim().to_owned())
        } else {
            return Err("Telegram api_hash_file or api_hash must be configured".to_owned());
        };
        if api_hash.is_empty() || api_hash.len() > 256 {
            return Err("Telegram api_hash must be non-empty and <= 256 chars".to_owned());
        }
        let timeout_ms = raw.request_timeout_ms.clamp(1_000, 120_000);
        let max_clock_skew_ms = raw.max_clock_skew_ms.clamp(5_000, 600_000);
        Ok(Self {
            enabled,
            provider_id,
            listen_endpoint,
            hmac_secret,
            api_id: raw.api_id,
            api_hash,
            request_timeout: Duration::from_millis(timeout_ms),
            max_clock_skew_ms,
        })
    }
}

/// Checks whether an environment feature flag is explicitly enabled (`1`/`true`/`yes`).
#[must_use]
pub fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Reads an HMAC secret file (raw >=32 bytes or >=64 hex characters).
///
/// # Errors
/// Fails closed if the file cannot be read or contains fewer than 32 secret bytes.
pub fn read_hmac_secret_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let raw = fs::read(path).map_err(|_| "failed to read HMAC secret file".to_owned())?;
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.len() >= MIN_HMAC_SECRET_BYTES * 2
            && trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(decoded) = decode_hex(trimmed)
            && decoded.len() >= MIN_HMAC_SECRET_BYTES
        {
            return Ok(Zeroizing::new(decoded));
        }
        let trimmed_bytes = trimmed.as_bytes();
        if trimmed_bytes.len() >= MIN_HMAC_SECRET_BYTES {
            return Ok(Zeroizing::new(trimmed_bytes.to_vec()));
        }
    }
    if raw.len() >= MIN_HMAC_SECRET_BYTES {
        return Ok(Zeroizing::new(raw));
    }
    Err("HMAC secret must be at least 32 bytes".to_owned())
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, ()> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}
