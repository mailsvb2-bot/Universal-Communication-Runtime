use std::{fmt, future::Future, pin::Pin};

use zeroize::Zeroizing;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error categories returned by a Telegram personal backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendError {
    InvalidInput,
    Unauthorized,
    RateLimited,
    Backpressure,
    Unavailable,
    Rejected,
}

impl BackendError {
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidInput | Self::Rejected => 400,
            Self::Unauthorized => 401,
            Self::RateLimited => 429,
            Self::Backpressure => 503,
            Self::Unavailable => 502,
        }
    }
}

/// Result of starting a QR login challenge.
pub struct QrStartResult {
    pub qr_uri: String,
    pub session_blob: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for QrStartResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrStartResult")
            .field("qr_uri", &"<redacted>")
            .field("session_blob_len", &self.session_blob.len())
            .finish()
    }
}

/// Outcome of polling/confirming a QR login challenge.
pub enum QrPollOutcome {
    Pending {
        qr_uri: String,
        session_blob: Zeroizing<Vec<u8>>,
    },
    PasswordRequired {
        hint: Option<String>,
        session_blob: Zeroizing<Vec<u8>>,
    },
    Authorized {
        external_account_id: Vec<u8>,
        session_blob: Zeroizing<Vec<u8>>,
    },
}

impl fmt::Debug for QrPollOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending { .. } => f.write_str("QrPollOutcome::Pending(<redacted>)"),
            Self::PasswordRequired { .. } => {
                f.write_str("QrPollOutcome::PasswordRequired(<redacted>)")
            }
            Self::Authorized { .. } => f.write_str("QrPollOutcome::Authorized(<redacted>)"),
        }
    }
}

/// Result of requesting an OTP login code for a phone number.
pub struct CodeRequestResult {
    pub session_blob: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for CodeRequestResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeRequestResult")
            .field("session_blob_len", &self.session_blob.len())
            .finish()
    }
}

/// Outcome of submitting an OTP login code.
pub enum CodeSignInOutcome {
    Authorized {
        external_account_id: Vec<u8>,
        session_blob: Zeroizing<Vec<u8>>,
    },
    PasswordRequired {
        hint: Option<String>,
        session_blob: Zeroizing<Vec<u8>>,
    },
}

impl fmt::Debug for CodeSignInOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authorized { .. } => f.write_str("CodeSignInOutcome::Authorized(<redacted>)"),
            Self::PasswordRequired { .. } => {
                f.write_str("CodeSignInOutcome::PasswordRequired(<redacted>)")
            }
        }
    }
}

/// Authorized Telegram session returned after 2FA password verification.
pub struct AuthorizedSession {
    pub external_account_id: Vec<u8>,
    pub session_blob: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for AuthorizedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedSession")
            .field("external_account_id_len", &self.external_account_id.len())
            .field("session_blob_len", &self.session_blob.len())
            .finish()
    }
}

/// Live session status returned by the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSessionStatus {
    pub authorized: bool,
    pub external_account_id: Option<Vec<u8>>,
    pub detail: Option<String>,
}

/// Dialog summary returned by the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendDialogSummary {
    pub external_conversation_id: Vec<u8>,
    pub title: Option<String>,
    pub is_group: bool,
    pub last_activity_unix_ms: Option<i64>,
}

/// Paginated dialog list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendDialogPage {
    pub dialogs: Vec<BackendDialogSummary>,
    pub next_cursor: Option<Vec<u8>>,
}

/// Bounded inline attachment payload carried by personal Telegram driver events/actions.
#[derive(Clone, PartialEq, Eq)]
pub struct BackendAttachment {
    pub media_type: Option<String>,
    pub file_name: Option<String>,
    pub data: Vec<u8>,
}

impl fmt::Debug for BackendAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendAttachment")
            .field("has_media_type", &self.media_type.is_some())
            .field("has_file_name", &self.file_name.is_some())
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// Normalized inbound/historical message event (text and/or bounded file attachments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendMessageEvent {
    pub external_event_id: Vec<u8>,
    pub external_conversation_id: Vec<u8>,
    pub external_actor_id: Option<Vec<u8>>,
    pub text: String,
    pub occurred_at_unix_ms: i64,
    pub attachments: Vec<BackendAttachment>,
}

/// Paginated event list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendEventPage {
    pub events: Vec<BackendMessageEvent>,
    pub next_cursor: Option<Vec<u8>>,
}

/// Abstraction over the live `grammers` `MTProto` backend and deterministic test backends.
pub trait TelegramBackend: Send + Sync {
    fn start_qr_login<'a>(
        &'a self,
        pending_key: &'a str,
    ) -> BoxFuture<'a, Result<QrStartResult, BackendError>>;

    fn poll_qr_login<'a>(
        &'a self,
        pending_key: &'a str,
        session_blob: &'a [u8],
    ) -> BoxFuture<'a, Result<QrPollOutcome, BackendError>>;

    fn request_login_code<'a>(
        &'a self,
        pending_key: &'a str,
        phone: &'a str,
    ) -> BoxFuture<'a, Result<CodeRequestResult, BackendError>>;

    fn sign_in_code<'a>(
        &'a self,
        pending_key: &'a str,
        session_blob: &'a [u8],
        code: &'a str,
    ) -> BoxFuture<'a, Result<CodeSignInOutcome, BackendError>>;

    fn check_password<'a>(
        &'a self,
        pending_key: &'a str,
        session_blob: &'a [u8],
        password: &'a str,
    ) -> BoxFuture<'a, Result<AuthorizedSession, BackendError>>;

    fn session_status<'a>(
        &'a self,
        session_blob: &'a [u8],
    ) -> BoxFuture<'a, Result<BackendSessionStatus, BackendError>>;

    fn session_revoke<'a>(
        &'a self,
        pending_key: &'a str,
        session_blob: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<(), BackendError>>;

    fn list_dialogs<'a>(
        &'a self,
        session_blob: &'a [u8],
        cursor: Option<&'a [u8]>,
        limit: usize,
    ) -> BoxFuture<'a, Result<BackendDialogPage, BackendError>>;

    fn history_backfill<'a>(
        &'a self,
        session_blob: &'a [u8],
        external_conversation_id: &'a [u8],
        cursor: Option<&'a [u8]>,
        limit: usize,
    ) -> BoxFuture<'a, Result<BackendEventPage, BackendError>>;

    fn poll_events<'a>(
        &'a self,
        session_blob: &'a [u8],
        cursor: Option<&'a [u8]>,
        limit: usize,
    ) -> BoxFuture<'a, Result<BackendEventPage, BackendError>>;

    fn send_text<'a>(
        &'a self,
        session_blob: &'a [u8],
        external_target: &'a [u8],
        text: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>>;

    fn send_with_attachments<'a>(
        &'a self,
        session_blob: &'a [u8],
        external_target: &'a [u8],
        text: &'a str,
        attachments: &'a [BackendAttachment],
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        if attachments.is_empty() {
            self.send_text(session_blob, external_target, text)
        } else {
            Box::pin(async { Err(BackendError::InvalidInput) })
        }
    }
}
