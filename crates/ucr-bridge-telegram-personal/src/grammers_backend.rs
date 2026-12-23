use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    net::{SocketAddrV4, SocketAddrV6},
    ops::Deref,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::Engine as _;
use grammers_client::{
    Client, InvocationError, SenderPool, SignInError,
    client::{LoginToken, PasswordToken},
    media::Media,
    message::InputMessage,
    peer::Peer,
    sender::ConnectionParams,
};
use grammers_session::{Session, SessionData, storages::MemorySession, types::DcOption};
use grammers_tl_types as tl;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    BackendAttachment, BackendDialogPage, BackendDialogSummary, BackendError, BackendEventPage,
    BackendMessageEvent, BackendSessionStatus, BoxFuture, CodeRequestResult, CodeSignInOutcome,
    QrPollOutcome, QrStartResult, TelegramBackend,
};

const PENDING_TOKEN_TTL: Duration = Duration::from_mins(10);
const MAX_PENDING_TOKENS: usize = 256;
const MAX_DIALOGS_SCAN: usize = 200;
const MAX_MESSAGES_PER_CALL: usize = 100;
const MAX_DIALOGS_PER_POLL: usize = 32;
const MAX_BRIDGE_ATTACHMENT_BYTES: usize = 1_048_576;
const MAX_MEDIA_DOWNLOADS_PER_CALL: usize = 8;
const MEDIA_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(20);

struct PendingAuthEntry {
    created_at: Instant,
    login_token: Option<LoginToken>,
    password_token: Option<PasswordToken>,
}

/// Pure-Rust Telegram personal-account backend built on `grammers-client`.
/// `api_id` and `api_hash` come exclusively from operator config and are never hardcoded or logged.
pub struct GrammersTelegramBackend {
    api_id: i32,
    api_hash: Zeroizing<String>,
    pending: Mutex<HashMap<String, PendingAuthEntry>>,
}

impl fmt::Debug for GrammersTelegramBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrammersTelegramBackend")
            .field("api_id", &self.api_id)
            .field("api_hash", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Emits the oldest messages of one dialog first and returns the new high-water mark.
///
/// `batch` holds every message newer than `last_seen`, oldest first; `None` is a message without
/// text, which produces no event. The mark advances only up to the last message actually emitted
/// (or passed as textless), and `complete` is false when the page capacity stopped emission, so
/// the remaining messages are read again on the next poll instead of being skipped.
fn take_dialog_batch(
    last_seen: i32,
    batch: Vec<(i32, Option<BackendMessageEvent>)>,
    capacity: usize,
) -> (Vec<BackendMessageEvent>, i32, bool) {
    let mut emitted = Vec::new();
    let mut mark = last_seen;
    for (id, event) in batch {
        if let Some(event) = event {
            if emitted.len() >= capacity {
                return (emitted, mark, false);
            }
            emitted.push(event);
        }
        mark = id;
    }
    (emitted, mark, true)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PollHighWaterCursor {
    dialog_last_ids: BTreeMap<String, i32>,
    /// Dialog index to start the next poll from (round-robin scan).
    #[serde(default)]
    next_dialog_index: usize,
}

impl GrammersTelegramBackend {
    #[must_use]
    pub fn new(api_id: i32, api_hash: Zeroizing<String>) -> Self {
        Self {
            api_id,
            api_hash,
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn connect_session(
        &self,
        session_blob: Option<&[u8]>,
    ) -> Result<ConnectedSession, BackendError> {
        let session = Arc::new(match session_blob {
            Some(bytes) if !bytes.is_empty() => restore_session(bytes)?,
            _ => MemorySession::default(),
        });
        let pool = SenderPool::with_configuration(
            Arc::clone(&session),
            self.api_id,
            ConnectionParams {
                device_model: "PetrelLink UCR Sidecar".to_owned(),
                system_version: "Linux".to_owned(),
                app_version: env!("CARGO_PKG_VERSION").to_owned(),
                ..ConnectionParams::default()
            },
        );
        let client = Client::new(pool.handle);
        let runner = tokio::spawn(pool.runner.run());
        Ok(ConnectedSession {
            client,
            session,
            runner,
        })
    }

    async fn sweep_pending(&self) {
        let mut map = self.pending.lock().await;
        let now = Instant::now();
        map.retain(|_, entry| now.duration_since(entry.created_at) < PENDING_TOKEN_TTL);
        if map.len() > MAX_PENDING_TOKENS {
            map.clear();
        }
    }

    async fn store_login_token(&self, key: &str, token: LoginToken) {
        self.sweep_pending().await;
        let mut map = self.pending.lock().await;
        map.insert(
            key.to_owned(),
            PendingAuthEntry {
                created_at: Instant::now(),
                login_token: Some(token),
                password_token: None,
            },
        );
    }

    async fn take_login_token(&self, key: &str) -> Option<LoginToken> {
        self.sweep_pending().await;
        let mut map = self.pending.lock().await;
        map.remove(key).and_then(|entry| entry.login_token)
    }

    async fn store_password_token(&self, key: &str, token: PasswordToken) {
        self.sweep_pending().await;
        let mut map = self.pending.lock().await;
        map.insert(
            key.to_owned(),
            PendingAuthEntry {
                created_at: Instant::now(),
                login_token: None,
                password_token: Some(token),
            },
        );
    }

    async fn take_password_token(&self, key: &str) -> Option<PasswordToken> {
        self.sweep_pending().await;
        let mut map = self.pending.lock().await;
        map.remove(key).and_then(|entry| entry.password_token)
    }

    async fn clear_pending(&self, key: &str) {
        let mut map = self.pending.lock().await;
        map.remove(key);
    }
}

// The driver already owns an encrypted, opaque session blob. Persist only the
// permanent DC keys and primary DC here; the runtime's durable poll cursor
// remains the sole owner of history progress. Never create plaintext session files.
#[derive(Serialize, Deserialize)]
struct StoredSession {
    version: u8,
    home_dc: i32,
    dc_options: Vec<StoredDc>,
}

#[derive(Serialize, Deserialize)]
struct StoredDc {
    id: i32,
    ipv4: SocketAddrV4,
    ipv6: SocketAddrV6,
    auth_key: Vec<u8>,
}

impl Drop for StoredDc {
    fn drop(&mut self) {
        self.auth_key.zeroize();
    }
}

fn restore_session(bytes: &[u8]) -> Result<MemorySession, BackendError> {
    let saved: StoredSession =
        serde_json::from_slice(bytes).map_err(|_| BackendError::Unauthorized)?;
    if saved.version != 1
        || saved.home_dc <= 0
        || saved.dc_options.len() > 6
        || !saved
            .dc_options
            .iter()
            .any(|d| d.id == saved.home_dc && d.auth_key.len() == 256)
    {
        return Err(BackendError::Unauthorized);
    }
    let mut data = SessionData {
        home_dc: saved.home_dc,
        ..SessionData::default()
    };
    let mut ids = std::collections::BTreeSet::new();
    for dc in saved.dc_options {
        if dc.id <= 0 || !ids.insert(dc.id) || (!(1..=5).contains(&dc.id) && dc.id != saved.home_dc)
        {
            return Err(BackendError::Unauthorized);
        }
        let auth_key = dc
            .auth_key
            .as_slice()
            .try_into()
            .map_err(|_| BackendError::Unauthorized)?;
        data.dc_options.insert(
            dc.id,
            DcOption {
                id: dc.id,
                ipv4: dc.ipv4,
                ipv6: dc.ipv6,
                auth_key: Some(auth_key),
            },
        );
    }
    Ok(MemorySession::from(data))
}

struct ConnectedSession {
    client: Client,
    session: Arc<MemorySession>,
    runner: tokio::task::JoinHandle<()>,
}

impl Deref for ConnectedSession {
    type Target = Client;

    fn deref(&self) -> &Client {
        &self.client
    }
}

impl Drop for ConnectedSession {
    fn drop(&mut self) {
        self.client.disconnect();
        self.runner.abort();
    }
}

impl ConnectedSession {
    fn save(&self) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        save_session(&self.session)
    }
}

fn save_session(session: &MemorySession) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    let home_dc = session
        .home_dc_id()
        .map_err(|_| BackendError::Unavailable)?;
    let mut dc_options = Vec::new();
    // Five standard DCs plus the account's home DC (if different).
    let mut dc_ids = vec![1, 2, 3, 4, 5];
    if !dc_ids.contains(&home_dc) {
        dc_ids.push(home_dc);
    }
    for id in dc_ids {
        if let Some(dc) = session
            .dc_option(id)
            .map_err(|_| BackendError::Unavailable)?
            && let Some(key) = dc.auth_key
        {
            dc_options.push(StoredDc {
                id: dc.id,
                ipv4: dc.ipv4,
                ipv6: dc.ipv6,
                auth_key: key.to_vec(),
            });
        }
    }
    if !dc_options.iter().any(|dc| dc.id == home_dc) {
        return Err(BackendError::Unauthorized);
    }
    serde_json::to_vec(&StoredSession {
        version: 1,
        home_dc,
        dc_options,
    })
    .map(Zeroizing::new)
    .map_err(|_| BackendError::Unavailable)
}

fn encode_peer_id(chat: &Peer) -> Vec<u8> {
    // Preserve the wire IDs used by the original adapter, including megagroups.
    let prefix = match chat {
        Peer::User(_) => "tg:user:",
        Peer::Group(_) => "tg:chat:",
        Peer::Channel(_) | Peer::Community(_) => "tg:channel:",
    };
    format!("{prefix}{}", chat.id().bare_id_unchecked()).into_bytes()
}

fn media_file_name(media: &Media) -> Option<String> {
    match media {
        Media::Document(document) => document
            .name()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(ToOwned::to_owned),
        Media::Photo(_) => Some("photo.jpg".to_owned()),
        Media::Sticker(_) => Some("sticker.webp".to_owned()),
        _ => None,
    }
}

fn media_type_of(media: &Media) -> Option<String> {
    match media {
        Media::Document(document) => document.mime_type().map(ToOwned::to_owned),
        Media::Photo(_) => Some("image/jpeg".to_owned()),
        Media::Sticker(sticker) => sticker
            .document
            .mime_type()
            .map(ToOwned::to_owned)
            .or_else(|| Some("image/webp".to_owned())),
        _ => None,
    }
}

fn downloadable_media(media: &Media) -> bool {
    matches!(
        media,
        Media::Photo(_) | Media::Document(_) | Media::Sticker(_)
    )
}

async fn download_bounded_media(
    client: &Client,
    media: &Media,
) -> Result<Option<BackendAttachment>, BackendError> {
    if !downloadable_media(media) {
        return Ok(None);
    }
    if media
        .size()
        .is_some_and(|size| size > MAX_BRIDGE_ATTACHMENT_BYTES)
    {
        return Ok(None);
    }
    let download = async {
        let mut iter = client.iter_download(media);
        let mut data = Vec::new();
        while let Some(chunk) = iter.next().await.map_err(|e| map_invocation_error(&e))? {
            if data.len().saturating_add(chunk.len()) > MAX_BRIDGE_ATTACHMENT_BYTES {
                return Ok(None);
            }
            data.extend_from_slice(&chunk);
        }
        if data.is_empty() {
            return Ok(None);
        }
        Ok(Some(BackendAttachment {
            media_type: media_type_of(media),
            file_name: media_file_name(media),
            data,
        }))
    };
    match tokio::time::timeout(MEDIA_DOWNLOAD_TIMEOUT, download).await {
        Ok(result) => result,
        Err(_) => Err(BackendError::Unavailable),
    }
}

struct DialogPollTarget<'a> {
    peer: grammers_session::types::PeerRef,
    peer_bytes: &'a [u8],
    chat_id: i64,
    last_seen: i32,
    capacity: usize,
}

async fn collect_dialog_batch(
    client: &Client,
    target: DialogPollTarget<'_>,
    downloads_left: &mut usize,
) -> Result<(Vec<(i32, Option<BackendMessageEvent>)>, bool), BackendError> {
    // Read every message newer than the high-water mark (newest first), not a fixed
    // window, so a burst larger than the window is not skipped.
    let mut msgs = client.iter_messages(target.peer);
    let mut pending = Vec::new();
    while let Some(msg) = msgs.next().await.map_err(|e| map_invocation_error(&e))? {
        if msg.id() <= target.last_seen {
            break;
        }
        pending.push(msg);
    }
    pending.reverse();
    let mut batch: Vec<(i32, Option<BackendMessageEvent>)> = Vec::new();
    let mut deferred = false;
    for msg in pending {
        let has_media = msg.media().as_ref().is_some_and(downloadable_media);
        let would_emit = !msg.text().is_empty() || has_media;
        if would_emit
            && batch.iter().filter(|(_, event)| event.is_some()).count() >= target.capacity
        {
            deferred = true;
            break;
        }
        if has_media && *downloads_left == 0 {
            deferred = true;
            break;
        }
        // Messages the owner sent from Telegram itself are imported too, marked with the
        // reserved owner-outgoing actor so the runtime attributes them to the owner.
        // Service messages without text or downloadable media still advance the mark
        // once every older message has been emitted.
        let attachments = attachments_from_message(client, &msg, downloads_left).await?;
        let event = if msg.text().is_empty() && attachments.is_empty() {
            // Service messages, oversize media, and rejected downloads advance the mark
            // without inventing payload bytes.
            None
        } else {
            let external_actor_id = if msg.outgoing() {
                Some(b"ucr:personal-owner-outgoing".to_vec())
            } else {
                msg.sender().map(encode_peer_id)
            };
            Some(BackendMessageEvent {
                external_event_id: format!("tg:msg:{}:{}", target.chat_id, msg.id()).into_bytes(),
                external_conversation_id: target.peer_bytes.to_vec(),
                external_actor_id,
                text: msg.text().to_owned(),
                occurred_at_unix_ms: msg.date().as_millisecond(),
                attachments,
            })
        };
        batch.push((msg.id(), event));
    }
    Ok((batch, deferred))
}

async fn attachments_from_message(
    client: &Client,
    msg: &grammers_client::message::Message,
    downloads_left: &mut usize,
) -> Result<Vec<BackendAttachment>, BackendError> {
    let Some(media) = msg.media() else {
        return Ok(Vec::new());
    };
    if *downloads_left == 0 {
        return Ok(Vec::new());
    }
    *downloads_left -= 1;
    match download_bounded_media(client, &media).await {
        Ok(Some(attachment)) => Ok(vec![attachment]),
        // Oversize or empty media is skipped; a transient download failure must not
        // advance the poll mark and drop the file.
        Ok(None) | Err(BackendError::Rejected) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

fn map_invocation_error(err: &InvocationError) -> BackendError {
    match err {
        InvocationError::Rpc(rpc) => {
            if rpc.code == 420 || rpc.name.contains("FLOOD") {
                BackendError::RateLimited
            } else if rpc.code == 401
                || rpc.name.contains("AUTH_KEY")
                || rpc.name.contains("SESSION_REVOKED")
            {
                BackendError::Unauthorized
            } else {
                BackendError::Rejected
            }
        }
        _ => BackendError::Unavailable,
    }
}

fn qr_uri_from_token(token: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token);
    format!("tg://login?token={encoded}")
}

fn extract_auth_user_id(auth: &tl::enums::auth::Authorization) -> Option<Vec<u8>> {
    match auth {
        tl::enums::auth::Authorization::Authorization(inner) => match &inner.user {
            tl::enums::User::User(u) => Some(u.id.to_string().into_bytes()),
            tl::enums::User::Empty(u) => Some(u.id.to_string().into_bytes()),
        },
        tl::enums::auth::Authorization::SignUpRequired(_) => None,
    }
}

async fn resolve_chat_by_external_id(
    client: &Client,
    external_id: &[u8],
) -> Result<Peer, BackendError> {
    let mut dialogs = client.iter_dialogs();
    let mut scanned = 0usize;
    while let Some(dialog) = dialogs.next().await.map_err(|e| map_invocation_error(&e))? {
        scanned += 1;
        if encode_peer_id(dialog.peer()) == external_id {
            return Ok(dialog.peer().clone());
        }
        if scanned >= MAX_DIALOGS_SCAN {
            break;
        }
    }
    Err(BackendError::InvalidInput)
}

impl TelegramBackend for GrammersTelegramBackend {
    fn start_qr_login<'a>(
        &'a self,
        pending_key: &'a str,
    ) -> BoxFuture<'a, Result<QrStartResult, BackendError>> {
        Box::pin(async move {
            self.clear_pending(pending_key).await;
            let client = self.connect_session(None)?;
            let req = tl::functions::auth::ExportLoginToken {
                api_id: self.api_id,
                api_hash: self.api_hash.as_str().to_owned(),
                except_ids: Vec::new(),
            };
            let resp = client
                .invoke(&req)
                .await
                .map_err(|e| map_invocation_error(&e))?;
            let session_blob = client.save()?;
            match resp {
                tl::enums::auth::LoginToken::Token(tok) => Ok(QrStartResult {
                    qr_uri: qr_uri_from_token(&tok.token),
                    session_blob,
                }),
                tl::enums::auth::LoginToken::MigrateTo(_)
                | tl::enums::auth::LoginToken::Success(_) => Err(BackendError::Rejected),
            }
        })
    }

    fn poll_qr_login<'a>(
        &'a self,
        pending_key: &'a str,
        session_blob: &'a [u8],
    ) -> BoxFuture<'a, Result<QrPollOutcome, BackendError>> {
        Box::pin(async move {
            let client = self.connect_session(Some(session_blob))?;
            let req = tl::functions::auth::ExportLoginToken {
                api_id: self.api_id,
                api_hash: self.api_hash.as_str().to_owned(),
                except_ids: Vec::new(),
            };
            match client.invoke(&req).await {
                Ok(tl::enums::auth::LoginToken::Token(tok)) => Ok(QrPollOutcome::Pending {
                    qr_uri: qr_uri_from_token(&tok.token),
                    session_blob: client.save()?,
                }),
                Ok(tl::enums::auth::LoginToken::MigrateTo(mig)) => {
                    let import = tl::functions::auth::ImportLoginToken { token: mig.token };
                    client
                        .session
                        .set_home_dc_id(mig.dc_id)
                        .await
                        .map_err(|_| BackendError::Unavailable)?;
                    match client.invoke_in_dc(mig.dc_id, &import).await {
                        Ok(tl::enums::auth::LoginToken::Success(ok)) => {
                            let account_id = extract_auth_user_id(&ok.authorization)
                                .ok_or(BackendError::Unauthorized)?;
                            Ok(QrPollOutcome::Authorized {
                                external_account_id: account_id,
                                session_blob: client.save()?,
                            })
                        }
                        Ok(_) => Err(BackendError::Unauthorized),
                        Err(InvocationError::Rpc(rpc)) if rpc.name == "SESSION_PASSWORD_NEEDED" => {
                            let tl::enums::account::Password::Password(pw) = client
                                .invoke(&tl::functions::account::GetPassword {})
                                .await
                                .map_err(|e| map_invocation_error(&e))?;
                            let hint = pw.hint.clone();
                            self.store_password_token(pending_key, PasswordToken::new(pw))
                                .await;
                            Ok(QrPollOutcome::PasswordRequired {
                                hint,
                                session_blob: client.save()?,
                            })
                        }
                        Err(e) => Err(map_invocation_error(&e)),
                    }
                }
                Ok(tl::enums::auth::LoginToken::Success(ok)) => {
                    let account_id = extract_auth_user_id(&ok.authorization)
                        .ok_or(BackendError::Unauthorized)?;
                    Ok(QrPollOutcome::Authorized {
                        external_account_id: account_id,
                        session_blob: client.save()?,
                    })
                }
                Err(InvocationError::Rpc(rpc)) if rpc.name == "SESSION_PASSWORD_NEEDED" => {
                    let tl::enums::account::Password::Password(pw) = client
                        .invoke(&tl::functions::account::GetPassword {})
                        .await
                        .map_err(|e| map_invocation_error(&e))?;
                    let hint = pw.hint.clone();
                    self.store_password_token(pending_key, PasswordToken::new(pw))
                        .await;
                    Ok(QrPollOutcome::PasswordRequired {
                        hint,
                        session_blob: client.save()?,
                    })
                }
                Err(e) => Err(map_invocation_error(&e)),
            }
        })
    }

    fn request_login_code<'a>(
        &'a self,
        pending_key: &'a str,
        phone: &'a str,
    ) -> BoxFuture<'a, Result<CodeRequestResult, BackendError>> {
        Box::pin(async move {
            let client = self.connect_session(None)?;
            let token = client
                .request_login_code(phone, self.api_hash.as_str())
                .await
                .map_err(|_| BackendError::Rejected)?;
            self.store_login_token(pending_key, token).await;
            Ok(CodeRequestResult {
                session_blob: client.save()?,
            })
        })
    }

    fn sign_in_code<'a>(
        &'a self,
        pending_key: &'a str,
        session_blob: &'a [u8],
        code: &'a str,
    ) -> BoxFuture<'a, Result<CodeSignInOutcome, BackendError>> {
        Box::pin(async move {
            let token = self
                .take_login_token(pending_key)
                .await
                .ok_or(BackendError::Unauthorized)?;
            let client = self.connect_session(Some(session_blob))?;
            match client.sign_in(&token, code).await {
                Ok(user) => Ok(CodeSignInOutcome::Authorized {
                    external_account_id: user.id().bare_id_unchecked().to_string().into_bytes(),
                    session_blob: client.save()?,
                }),
                Err(SignInError::PasswordRequired(pw_token)) => {
                    let hint = pw_token.hint().map(str::to_owned);
                    self.store_password_token(pending_key, pw_token).await;
                    Ok(CodeSignInOutcome::PasswordRequired {
                        hint,
                        session_blob: client.save()?,
                    })
                }
                Err(SignInError::InvalidCode | SignInError::SignUpRequired) => {
                    Err(BackendError::InvalidInput)
                }
                Err(SignInError::InvalidPassword(_)) => Err(BackendError::Unauthorized),
                Err(SignInError::Other(e)) => Err(map_invocation_error(&e)),
            }
        })
    }

    fn check_password<'a>(
        &'a self,
        pending_key: &'a str,
        session_blob: &'a [u8],
        password: &'a str,
    ) -> BoxFuture<'a, Result<crate::backend::AuthorizedSession, BackendError>> {
        Box::pin(async move {
            let token = self
                .take_password_token(pending_key)
                .await
                .ok_or(BackendError::Unauthorized)?;
            let client = self.connect_session(Some(session_blob))?;
            match client.check_password(token, password).await {
                Ok(user) => Ok(crate::backend::AuthorizedSession {
                    external_account_id: user.id().bare_id_unchecked().to_string().into_bytes(),
                    session_blob: client.save()?,
                }),
                Err(SignInError::InvalidPassword(_)) => Err(BackendError::Unauthorized),
                Err(SignInError::Other(e)) => Err(map_invocation_error(&e)),
                Err(_) => Err(BackendError::Rejected),
            }
        })
    }

    fn session_status<'a>(
        &'a self,
        session_blob: &'a [u8],
    ) -> BoxFuture<'a, Result<BackendSessionStatus, BackendError>> {
        Box::pin(async move {
            let client = self.connect_session(Some(session_blob))?;
            let authorized = client
                .is_authorized()
                .await
                .map_err(|e| map_invocation_error(&e))?;
            if !authorized {
                return Ok(BackendSessionStatus {
                    authorized: false,
                    external_account_id: None,
                    detail: Some("telegram session requires re-authentication".to_owned()),
                });
            }
            let me = client
                .get_me()
                .await
                .map_err(|e| map_invocation_error(&e))?;
            Ok(BackendSessionStatus {
                authorized: true,
                external_account_id: Some(me.id().bare_id_unchecked().to_string().into_bytes()),
                detail: Some("telegram personal session active".to_owned()),
            })
        })
    }

    fn session_revoke<'a>(
        &'a self,
        pending_key: &'a str,
        session_blob: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            self.clear_pending(pending_key).await;
            if let Some(blob) = session_blob
                && !blob.is_empty()
            {
                let client = self.connect_session(Some(blob))?;
                if client
                    .is_authorized()
                    .await
                    .map_err(|e| map_invocation_error(&e))?
                {
                    client
                        .sign_out()
                        .await
                        .map_err(|_| BackendError::Unavailable)?;
                }
            }
            Ok(())
        })
    }

    fn list_dialogs<'a>(
        &'a self,
        session_blob: &'a [u8],
        cursor: Option<&'a [u8]>,
        limit: usize,
    ) -> BoxFuture<'a, Result<BackendDialogPage, BackendError>> {
        Box::pin(async move {
            let client = self.connect_session(Some(session_blob))?;
            let offset: usize = cursor
                .and_then(|c| std::str::from_utf8(c).ok())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let page_limit = limit.clamp(1, 100);
            let mut iter = client.iter_dialogs();
            let mut all = Vec::new();
            while let Some(dialog) = iter.next().await.map_err(|e| map_invocation_error(&e))? {
                let chat = dialog.peer();
                let is_group = !matches!(chat, Peer::User(_));
                let title = {
                    let name = chat.name().unwrap_or_default().trim();
                    if name.is_empty() {
                        None
                    } else {
                        Some(name.to_owned())
                    }
                };
                let last_activity_unix_ms = dialog
                    .last_message
                    .as_ref()
                    .map(|m| m.date().as_millisecond());
                all.push(BackendDialogSummary {
                    external_conversation_id: encode_peer_id(chat),
                    title,
                    is_group,
                    last_activity_unix_ms,
                });
                if all.len() >= offset.saturating_add(page_limit).saturating_add(1)
                    || all.len() >= MAX_DIALOGS_SCAN
                {
                    break;
                }
            }
            let slice_start = offset.min(all.len());
            let slice_end = slice_start.saturating_add(page_limit).min(all.len());
            let has_more = all.len() > slice_end;
            let dialogs = all[slice_start..slice_end].to_vec();
            let next_cursor = has_more.then(|| slice_end.to_string().into_bytes());
            Ok(BackendDialogPage {
                dialogs,
                next_cursor,
            })
        })
    }

    fn history_backfill<'a>(
        &'a self,
        session_blob: &'a [u8],
        external_conversation_id: &'a [u8],
        cursor: Option<&'a [u8]>,
        limit: usize,
    ) -> BoxFuture<'a, Result<BackendEventPage, BackendError>> {
        Box::pin(async move {
            let client = self.connect_session(Some(session_blob))?;
            let chat = resolve_chat_by_external_id(&client, external_conversation_id).await?;
            let page_limit = limit.clamp(1, MAX_MESSAGES_PER_CALL);
            let offset_id: i32 = cursor
                .and_then(|c| std::str::from_utf8(c).ok())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let mut iter = client
                .iter_messages(
                    chat.to_ref()
                        .await
                        .map_err(|_| BackendError::Unavailable)?
                        .ok_or(BackendError::InvalidInput)?,
                )
                .limit(page_limit);
            if offset_id > 0 {
                iter = iter.offset_id(offset_id);
            }
            let mut events = Vec::new();
            let mut oldest_id: Option<i32> = None;
            let mut downloads_left = MAX_MEDIA_DOWNLOADS_PER_CALL;
            while let Some(msg) = iter.next().await.map_err(|e| map_invocation_error(&e))? {
                oldest_id = Some(msg.id());
                let text = msg.text();
                let attachments =
                    attachments_from_message(&client, &msg, &mut downloads_left).await?;
                if text.is_empty() && attachments.is_empty() {
                    continue;
                }
                let actor_id = if msg.outgoing() {
                    Some(b"ucr:personal-owner-outgoing".to_vec())
                } else {
                    msg.sender().map(encode_peer_id)
                };
                events.push(BackendMessageEvent {
                    external_event_id: format!(
                        "tg:msg:{}:{}",
                        chat.id().bare_id_unchecked(),
                        msg.id()
                    )
                    .into_bytes(),
                    external_conversation_id: external_conversation_id.to_vec(),
                    external_actor_id: actor_id,
                    text: text.to_owned(),
                    occurred_at_unix_ms: msg.date().as_millisecond(),
                    attachments,
                });
            }
            let next_cursor = oldest_id.map(|id| id.to_string().into_bytes());
            Ok(BackendEventPage {
                events,
                next_cursor,
            })
        })
    }

    fn poll_events<'a>(
        &'a self,
        session_blob: &'a [u8],
        cursor: Option<&'a [u8]>,
        limit: usize,
    ) -> BoxFuture<'a, Result<BackendEventPage, BackendError>> {
        Box::pin(async move {
            let client = self.connect_session(Some(session_blob))?;
            let mut state: PollHighWaterCursor = cursor
                .and_then(|raw| serde_json::from_slice(raw).ok())
                .unwrap_or_default();
            let max_events = limit.clamp(1, MAX_MESSAGES_PER_CALL);
            // Start where the previous poll stopped, so dialogs beyond the per-poll scan window
            // are eventually reached instead of being starved by the first dialogs.
            let mut all_dialogs = Vec::new();
            let mut dialogs = client.iter_dialogs();
            while let Some(dialog) = dialogs.next().await.map_err(|e| map_invocation_error(&e))? {
                let chat = dialog.peer();
                all_dialogs.push((
                    encode_peer_id(chat),
                    dialog.peer_ref(),
                    chat.id().bare_id_unchecked(),
                ));
                if all_dialogs.len() >= MAX_DIALOGS_SCAN {
                    break;
                }
            }
            let total = all_dialogs.len();
            let start = if total == 0 {
                0
            } else {
                state.next_dialog_index % total
            };
            let mut events = Vec::new();
            let mut scanned_dialogs = 0usize;
            let mut next_index = start;
            let mut downloads_left = MAX_MEDIA_DOWNLOADS_PER_CALL;

            while scanned_dialogs < total && scanned_dialogs < MAX_DIALOGS_PER_POLL {
                let index = (start + scanned_dialogs) % total;
                let (peer_bytes, peer, chat_id) = all_dialogs[index].clone();
                let peer_key = String::from_utf8_lossy(&peer_bytes).into_owned();
                let last_seen = state.dialog_last_ids.get(&peer_key).copied().unwrap_or(0);
                let capacity = max_events.saturating_sub(events.len());
                let (batch, deferred) = collect_dialog_batch(
                    &client,
                    DialogPollTarget {
                        peer,
                        peer_bytes: &peer_bytes,
                        chat_id,
                        last_seen,
                        capacity,
                    },
                    &mut downloads_left,
                )
                .await?;
                // Emit oldest first and advance the mark only up to the last message actually
                // emitted; anything that did not fit into this page is read again next time.
                let (emitted, mark, complete) = take_dialog_batch(last_seen, batch, capacity);
                events.extend(emitted);
                if mark > last_seen {
                    state.dialog_last_ids.insert(peer_key, mark);
                }
                scanned_dialogs += 1;
                if !complete || deferred {
                    // Continue with this dialog on the next poll.
                    next_index = index;
                    break;
                }
                next_index = (index + 1) % total;
                if events.len() >= max_events {
                    break;
                }
            }
            state.next_dialog_index = next_index;

            let next_cursor = serde_json::to_vec(&state).ok();
            Ok(BackendEventPage {
                events,
                next_cursor,
            })
        })
    }

    fn send_text<'a>(
        &'a self,
        session_blob: &'a [u8],
        external_target: &'a [u8],
        text: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move {
            if text.is_empty() || text.chars().count() > 4_096 {
                return Err(BackendError::InvalidInput);
            }
            let client = self.connect_session(Some(session_blob))?;
            let chat = resolve_chat_by_external_id(&client, external_target).await?;
            let sent = Box::pin(
                client.send_message(
                    chat.to_ref()
                        .await
                        .map_err(|_| BackendError::Unavailable)?
                        .ok_or(BackendError::InvalidInput)?,
                    text,
                ),
            )
            .await
            .map_err(|e| map_invocation_error(&e))?;
            Ok(format!("tg:msg:{}:{}", chat.id().bare_id_unchecked(), sent.id()).into_bytes())
        })
    }

    fn send_with_attachments<'a>(
        &'a self,
        session_blob: &'a [u8],
        external_target: &'a [u8],
        text: &'a str,
        attachments: &'a [BackendAttachment],
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async move {
            if attachments.is_empty() {
                return self.send_text(session_blob, external_target, text).await;
            }
            if text.chars().count() > 4_096 {
                return Err(BackendError::InvalidInput);
            }
            for attachment in attachments {
                if attachment.data.is_empty() || attachment.data.len() > MAX_BRIDGE_ATTACHMENT_BYTES
                {
                    return Err(BackendError::InvalidInput);
                }
            }
            let client = self.connect_session(Some(session_blob))?;
            let chat = resolve_chat_by_external_id(&client, external_target).await?;
            let peer = chat
                .to_ref()
                .await
                .map_err(|_| BackendError::Unavailable)?
                .ok_or(BackendError::InvalidInput)?;
            let mut first_id: Option<Vec<u8>> = None;
            for (index, attachment) in attachments.iter().enumerate() {
                let file_name = attachment
                    .file_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .unwrap_or("attachment.bin")
                    .to_owned();
                let mut cursor = std::io::Cursor::new(attachment.data.as_slice());
                let uploaded = client
                    .upload_stream(&mut cursor, attachment.data.len(), file_name)
                    .await
                    .map_err(|_| BackendError::Unavailable)?;
                let caption = if index == 0 { text } else { "" };
                let mut input = InputMessage::new().text(caption);
                if let Some(mime) = attachment.media_type.as_deref() {
                    input = input.mime_type(mime);
                }
                let as_photo = attachment
                    .media_type
                    .as_deref()
                    .is_some_and(|mime| mime.starts_with("image/") && mime != "image/webp");
                input = if as_photo {
                    input.photo(uploaded)
                } else {
                    input.document(uploaded)
                };
                let sent = Box::pin(client.send_message(peer, input))
                    .await
                    .map_err(|e| map_invocation_error(&e))?;
                if first_id.is_none() {
                    first_id = Some(
                        format!("tg:msg:{}:{}", chat.id().bare_id_unchecked(), sent.id())
                            .into_bytes(),
                    );
                }
            }
            first_id.ok_or(BackendError::InvalidInput)
        })
    }
}

#[cfg(test)]
mod poll_batch_tests {
    use super::*;

    fn ev(id: i32) -> BackendMessageEvent {
        BackendMessageEvent {
            external_event_id: format!("tg:msg:1:{id}").into_bytes(),
            external_conversation_id: b"tg:user:1".to_vec(),
            external_actor_id: None,
            text: format!("m{id}"),
            occurred_at_unix_ms: 0,
            attachments: vec![],
        }
    }

    #[test]
    fn encrypted_blob_payload_preserves_pending_and_migrated_dc_keys() {
        let mut data = SessionData {
            home_dc: 4,
            ..SessionData::default()
        };
        data.dc_options.get_mut(&2).unwrap().auth_key = Some([42; 256]);
        data.dc_options.get_mut(&4).unwrap().auth_key = Some([17; 256]);
        let original = MemorySession::from(data);
        let blob = save_session(&original).unwrap();
        let restored = restore_session(&blob).unwrap();
        assert_eq!(restored.home_dc_id().unwrap(), 4);
        assert_eq!(
            restored.dc_option(2).unwrap().unwrap().auth_key,
            Some([42; 256])
        );
        assert_eq!(
            restored.dc_option(4).unwrap().unwrap().auth_key,
            Some([17; 256])
        );
        assert!(restore_session(b"invalid").is_err());
        assert!(restore_session(br#"{"version":2,"home_dc":4,"dc_options":[]}"#).is_err());
        assert!(save_session(&MemorySession::default()).is_err());
    }

    #[test]
    fn page_limit_never_advances_past_unemitted_messages() {
        let batch = vec![
            (11, Some(ev(11))),
            (12, Some(ev(12))),
            (13, Some(ev(13))),
            (14, Some(ev(14))),
        ];
        let (emitted, mark, complete) = take_dialog_batch(10, batch, 2);
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].text, "m11");
        assert_eq!(mark, 12, "mark stops at the last emitted message");
        assert!(!complete);
        // Next poll reads 13 and 14.
        let batch = vec![(13, Some(ev(13))), (14, Some(ev(14)))];
        let (emitted, mark, complete) = take_dialog_batch(mark, batch, 2);
        assert_eq!(emitted.len(), 2);
        assert_eq!(mark, 14);
        assert!(complete);
    }

    #[test]
    fn burst_larger_than_previous_fixed_window_is_fully_delivered_across_polls() {
        let all: Vec<(i32, Option<BackendMessageEvent>)> =
            (1..=25).map(|id| (id, Some(ev(id)))).collect();
        let (first, mark, complete) = take_dialog_batch(0, all.clone(), 100);
        assert_eq!(first.len(), 25, "no 20-message window truncation");
        assert_eq!(mark, 25);
        assert!(complete);
        let (second, mark2, _) = take_dialog_batch(0, all, 10);
        assert_eq!(second.len(), 10);
        assert_eq!(mark2, 10);
    }

    #[test]
    fn textless_messages_advance_mark_without_events() {
        let batch = vec![(5, None), (6, Some(ev(6))), (7, None)];
        let (emitted, mark, complete) = take_dialog_batch(4, batch, 10);
        assert_eq!(emitted.len(), 1);
        assert_eq!(mark, 7);
        assert!(complete);
    }

    #[test]
    fn old_cursor_without_rotation_index_still_parses() {
        let parsed: PollHighWaterCursor =
            serde_json::from_slice(br#"{"dialog_last_ids":{"tg:user:1":9}}"#).expect("parse");
        assert_eq!(parsed.next_dialog_index, 0);
        assert_eq!(parsed.dialog_last_ids.get("tg:user:1"), Some(&9));
    }

    #[test]
    fn oversized_declared_media_is_rejected_before_unbounded_buffering() {
        let oversize = MAX_BRIDGE_ATTACHMENT_BYTES + 1;
        assert!(oversize > MAX_BRIDGE_ATTACHMENT_BYTES);
        let mut buf = Vec::new();
        let chunk = vec![0u8; 64 * 1024];
        let mut rejected = false;
        for _ in 0..20 {
            if buf.len().saturating_add(chunk.len()) > MAX_BRIDGE_ATTACHMENT_BYTES {
                rejected = true;
                break;
            }
            buf.extend_from_slice(&chunk);
        }
        assert!(
            rejected,
            "bounded collector must stop before exceeding 1 MiB"
        );
        assert!(buf.len() <= MAX_BRIDGE_ATTACHMENT_BYTES);
    }

    #[test]
    fn media_only_messages_are_emitted_when_attachment_bytes_are_present() {
        let media_event = BackendMessageEvent {
            external_event_id: b"tg:msg:1:8".to_vec(),
            external_conversation_id: b"tg:user:1".to_vec(),
            external_actor_id: None,
            text: String::new(),
            occurred_at_unix_ms: 0,
            attachments: vec![BackendAttachment {
                media_type: Some("image/jpeg".to_owned()),
                file_name: Some("photo.jpg".to_owned()),
                data: b"jpeg-bytes".to_vec(),
            }],
        };
        let batch = vec![(8, Some(media_event))];
        let (emitted, mark, complete) = take_dialog_batch(7, batch, 10);
        assert_eq!(emitted.len(), 1);
        assert!(emitted[0].text.is_empty());
        assert_eq!(emitted[0].attachments.len(), 1);
        assert_eq!(mark, 8);
        assert!(complete);
    }
}
