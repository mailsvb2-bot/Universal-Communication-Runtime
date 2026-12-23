use crate::backend::BackendAttachment;
use crate::wire::{PERMISSION_ATTACHMENT_REFERENCES, WireAttachment};
use std::{collections::HashMap, fmt, sync::Arc};

#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Mutex, oneshot},
};
use zeroize::Zeroizing;

use crate::{
    backend::{BackendError, CodeSignInOutcome, QrPollOutcome, TelegramBackend},
    config::{ListenEndpoint, TelegramDriverConfig},
    wire::{
        CAPABILITY_FILES, CAPABILITY_GROUP, CAPABILITY_TEXT, CHALLENGE_NONE, CHALLENGE_OTP,
        CHALLENGE_PHONE, CHALLENGE_QR, CHALLENGE_TWO_FACTOR, LocalHttpRequest,
        PERMISSION_EXTERNAL_IDENTITY, PERMISSION_INBOUND_EVENTS, PERMISSION_MESSAGE_CONTENT,
        WireAuthStartReq, WireAuthStartResp, WireAuthSubmitReq, WireAuthSubmitResp,
        WireBackfillReq, WireDegradation, WireDialogPage, WireDialogSummary, WireDialogsListReq,
        WireEventPage, WireExecuteReq, WireExecuteResp, WireInboundEvent, WireManifest, WireOkResp,
        WirePollReq, WireScope, WireSessionReq, WireSessionStatusResp, b64_dec, b64_enc,
        read_http_request, verify_driver_request, write_http_response,
    },
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionCacheKey {
    tenant: String,
    namespace: Option<String>,
    integration: String,
}

impl SessionCacheKey {
    fn new(scope: &WireScope, integration_id: &str) -> Self {
        Self {
            tenant: scope.tenant_id.clone(),
            namespace: scope.namespace_id.clone(),
            integration: integration_id.to_owned(),
        }
    }
}

fn pending_key(scope: &WireScope, integration_id: &str, owner_principal_id: &str) -> String {
    format!(
        "{}:{}:{}:{}",
        scope.tenant_id,
        scope.namespace_id.as_deref().unwrap_or(""),
        integration_id,
        owner_principal_id
    )
}

/// Sidecar Driver ABI v1 service backed by a `TelegramBackend`.
pub struct DriverService<B: TelegramBackend> {
    provider_id: String,
    hmac_secret: Zeroizing<Vec<u8>>,
    max_clock_skew_ms: u64,
    backend: Arc<B>,
    active_sessions: Mutex<HashMap<SessionCacheKey, Zeroizing<Vec<u8>>>>,
}

impl<B: TelegramBackend> fmt::Debug for DriverService<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriverService")
            .field("provider_id", &self.provider_id)
            .field("hmac_secret", &"<redacted>")
            .field("max_clock_skew_ms", &self.max_clock_skew_ms)
            .finish_non_exhaustive()
    }
}

impl<B: TelegramBackend + 'static> DriverService<B> {
    #[must_use]
    pub fn new(
        provider_id: String,
        hmac_secret: Zeroizing<Vec<u8>>,
        max_clock_skew_ms: u64,
        backend: Arc<B>,
    ) -> Self {
        Self {
            provider_id,
            hmac_secret,
            max_clock_skew_ms,
            backend,
            active_sessions: Mutex::new(HashMap::new()),
        }
    }

    async fn cache_session(&self, scope: &WireScope, integration_id: &str, blob: &[u8]) {
        if blob.is_empty() {
            return;
        }
        let mut map = self.active_sessions.lock().await;
        map.insert(
            SessionCacheKey::new(scope, integration_id),
            Zeroizing::new(blob.to_vec()),
        );
    }

    async fn cached_session(
        &self,
        scope: &WireScope,
        integration_id: &str,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let map = self.active_sessions.lock().await;
        map.get(&SessionCacheKey::new(scope, integration_id))
            .cloned()
    }

    async fn clear_cached_session(&self, scope: &WireScope, integration_id: &str) {
        let mut map = self.active_sessions.lock().await;
        map.remove(&SessionCacheKey::new(scope, integration_id));
    }

    /// Handles one local HTTP/1.1 connection after verifying HMAC-SHA256.
    pub async fn handle_stream<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: &mut S) {
        let Ok(req) = read_http_request(stream).await else {
            let _ = write_http_response(
                stream,
                &self.hmac_secret,
                400,
                "",
                br#"{"error":"bad_request"}"#,
            )
            .await;
            return;
        };
        let (status, body) = self.handle_request(&req).await;
        let _ = write_http_response(
            stream,
            &self.hmac_secret,
            status,
            req.signature_hex.as_deref().unwrap_or("").trim(),
            &body,
        )
        .await;
    }

    /// Verifies and dispatches a single Driver ABI v1 request.
    pub async fn handle_request(&self, req: &LocalHttpRequest) -> (u16, Vec<u8>) {
        if req.method != "POST" {
            return (405, br#"{"error":"method_not_allowed"}"#.to_vec());
        }
        if verify_driver_request(&self.hmac_secret, req, self.max_clock_skew_ms).is_err() {
            return (401, br#"{"error":"invalid_driver_signature"}"#.to_vec());
        }
        match req.path.as_str() {
            "/v1/driver/manifest" => self.handle_manifest(),
            "/v1/driver/auth/start" => self.handle_auth_start(&req.body).await,
            "/v1/driver/auth/submit" => self.handle_auth_submit(&req.body).await,
            "/v1/driver/session/status" => self.handle_session_status(&req.body).await,
            "/v1/driver/session/revoke" => self.handle_session_revoke(&req.body).await,
            "/v1/driver/dialogs/list" => self.handle_dialogs_list(&req.body).await,
            "/v1/driver/history/backfill" => self.handle_history_backfill(&req.body).await,
            "/v1/driver/events/poll" => self.handle_events_poll(&req.body).await,
            "/v1/driver/actions/execute" => self.handle_actions_execute(&req.body).await,
            _ => (404, br#"{"error":"not_found"}"#.to_vec()),
        }
    }

    fn handle_manifest(&self) -> (u16, Vec<u8>) {
        let manifest = WireManifest {
            provider_id: self.provider_id.clone(),
            sdk_min: [1, 0],
            sdk_max: [1, 0],
            protocol_min: [1, 0],
            protocol_max: [1, 0],
            capabilities: vec![CAPABILITY_TEXT, CAPABILITY_FILES, CAPABILITY_GROUP],
            permissions: vec![
                PERMISSION_MESSAGE_CONTENT,
                PERMISSION_ATTACHMENT_REFERENCES,
                PERMISSION_EXTERNAL_IDENTITY,
                PERMISSION_INBOUND_EVENTS,
            ],
            extensions: vec![],
        };
        json_ok(&manifest)
    }

    async fn handle_auth_start(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<WireAuthStartReq>(body) else {
            return (400, br#"{"error":"invalid_json"}"#.to_vec());
        };
        let key = pending_key(&req.scope, &req.integration_id, &req.owner_principal_id);
        match req.preferred_method {
            Some(CHALLENGE_QR) => match self.backend.start_qr_login(&key).await {
                Ok(qr) => json_ok(&WireAuthStartResp {
                    auth_state: "awaiting_qr".to_owned(),
                    challenge_kind: CHALLENGE_QR,
                    challenge_payload: Some(qr.qr_uri),
                    driver_session_blob_b64: Some(b64_enc(&qr.session_blob)),
                }),
                Err(e) => (e.http_status(), br#"{"error":"qr_start_failed"}"#.to_vec()),
            },
            None | Some(CHALLENGE_NONE | CHALLENGE_PHONE) => json_ok(&WireAuthStartResp {
                auth_state: "awaiting_phone".to_owned(),
                challenge_kind: CHALLENGE_PHONE,
                challenge_payload: None,
                driver_session_blob_b64: None,
            }),
            Some(_) => (400, br#"{"error":"unsupported_auth_method"}"#.to_vec()),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_auth_submit(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<WireAuthSubmitReq>(body) else {
            return (400, br#"{"error":"invalid_json"}"#.to_vec());
        };
        let key = pending_key(&req.scope, &req.integration_id, &req.owner_principal_id);
        let secret_input = Zeroizing::new(req.secret_input.trim().to_owned());
        let session_blob = match req.driver_session_blob_b64.as_deref() {
            Some(raw) => match b64_dec(raw) {
                Ok(b) => Some(Zeroizing::new(b)),
                Err(_) => return (400, br#"{"error":"invalid_session_blob"}"#.to_vec()),
            },
            None => None,
        };

        match req.step {
            CHALLENGE_PHONE => {
                if !is_plausible_phone(&secret_input) {
                    return (400, br#"{"error":"invalid_phone"}"#.to_vec());
                }
                match self.backend.request_login_code(&key, &secret_input).await {
                    Ok(res) => json_ok(&WireAuthSubmitResp {
                        auth_state: "awaiting_otp".to_owned(),
                        next_challenge: CHALLENGE_OTP,
                        challenge_payload: None,
                        driver_session_blob_b64: Some(b64_enc(&res.session_blob)),
                        external_account_id_b64: None,
                    }),
                    Err(e) => (
                        e.http_status(),
                        br#"{"error":"code_request_failed"}"#.to_vec(),
                    ),
                }
            }
            CHALLENGE_OTP => {
                if secret_input.is_empty() || secret_input.len() > 32 {
                    return (400, br#"{"error":"invalid_otp"}"#.to_vec());
                }
                let Some(blob) = session_blob.as_deref() else {
                    return (400, br#"{"error":"missing_session_blob"}"#.to_vec());
                };
                match self.backend.sign_in_code(&key, blob, &secret_input).await {
                    Ok(CodeSignInOutcome::Authorized {
                        external_account_id,
                        session_blob,
                    }) => {
                        self.cache_session(&req.scope, &req.integration_id, &session_blob)
                            .await;
                        json_ok(&WireAuthSubmitResp {
                            auth_state: "active".to_owned(),
                            next_challenge: CHALLENGE_NONE,
                            challenge_payload: None,
                            driver_session_blob_b64: Some(b64_enc(&session_blob)),
                            external_account_id_b64: Some(b64_enc(&external_account_id)),
                        })
                    }
                    Ok(CodeSignInOutcome::PasswordRequired { hint, session_blob }) => {
                        json_ok(&WireAuthSubmitResp {
                            auth_state: "awaiting_2fa".to_owned(),
                            next_challenge: CHALLENGE_TWO_FACTOR,
                            challenge_payload: hint,
                            driver_session_blob_b64: Some(b64_enc(&session_blob)),
                            external_account_id_b64: None,
                        })
                    }
                    Err(e) => (
                        e.http_status(),
                        br#"{"error":"otp_sign_in_failed"}"#.to_vec(),
                    ),
                }
            }
            CHALLENGE_TWO_FACTOR => {
                if secret_input.is_empty() || secret_input.len() > 512 {
                    return (400, br#"{"error":"invalid_2fa_password"}"#.to_vec());
                }
                let Some(blob) = session_blob.as_deref() else {
                    return (400, br#"{"error":"missing_session_blob"}"#.to_vec());
                };
                match self.backend.check_password(&key, blob, &secret_input).await {
                    Ok(auth) => {
                        let external_account_id = auth.external_account_id;
                        let updated_blob = auth.session_blob;
                        self.cache_session(&req.scope, &req.integration_id, &updated_blob)
                            .await;
                        json_ok(&WireAuthSubmitResp {
                            auth_state: "active".to_owned(),
                            next_challenge: CHALLENGE_NONE,
                            challenge_payload: None,
                            driver_session_blob_b64: Some(b64_enc(&updated_blob)),
                            external_account_id_b64: Some(b64_enc(&external_account_id)),
                        })
                    }
                    Err(e) => (e.http_status(), br#"{"error":"2fa_check_failed"}"#.to_vec()),
                }
            }
            CHALLENGE_QR => {
                let Some(blob) = session_blob.as_deref() else {
                    return (400, br#"{"error":"missing_session_blob"}"#.to_vec());
                };
                match self.backend.poll_qr_login(&key, blob).await {
                    Ok(QrPollOutcome::Pending {
                        qr_uri,
                        session_blob,
                    }) => json_ok(&WireAuthSubmitResp {
                        auth_state: "awaiting_qr".to_owned(),
                        next_challenge: CHALLENGE_QR,
                        challenge_payload: Some(qr_uri),
                        driver_session_blob_b64: Some(b64_enc(&session_blob)),
                        external_account_id_b64: None,
                    }),
                    Ok(QrPollOutcome::PasswordRequired { hint, session_blob }) => {
                        json_ok(&WireAuthSubmitResp {
                            auth_state: "awaiting_2fa".to_owned(),
                            next_challenge: CHALLENGE_TWO_FACTOR,
                            challenge_payload: hint,
                            driver_session_blob_b64: Some(b64_enc(&session_blob)),
                            external_account_id_b64: None,
                        })
                    }
                    Ok(QrPollOutcome::Authorized {
                        external_account_id,
                        session_blob,
                    }) => {
                        self.cache_session(&req.scope, &req.integration_id, &session_blob)
                            .await;
                        json_ok(&WireAuthSubmitResp {
                            auth_state: "active".to_owned(),
                            next_challenge: CHALLENGE_NONE,
                            challenge_payload: None,
                            driver_session_blob_b64: Some(b64_enc(&session_blob)),
                            external_account_id_b64: Some(b64_enc(&external_account_id)),
                        })
                    }
                    Err(e) => (e.http_status(), br#"{"error":"qr_poll_failed"}"#.to_vec()),
                }
            }
            _ => (400, br#"{"error":"unsupported_auth_step"}"#.to_vec()),
        }
    }

    async fn handle_session_status(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<WireSessionReq>(body) else {
            return (400, br#"{"error":"invalid_json"}"#.to_vec());
        };
        let Some(raw_b64) = req.driver_session_blob_b64.as_deref() else {
            return json_ok(&WireSessionStatusResp {
                auth_state: "unlinked".to_owned(),
                external_account_id_b64: None,
                detail: Some("no session blob".to_owned()),
            });
        };
        let Ok(blob) = b64_dec(raw_b64) else {
            return (400, br#"{"error":"invalid_session_blob"}"#.to_vec());
        };
        match self.backend.session_status(&blob).await {
            Ok(status) if status.authorized => {
                self.cache_session(&req.scope, &req.integration_id, &blob)
                    .await;
                json_ok(&WireSessionStatusResp {
                    auth_state: "active".to_owned(),
                    external_account_id_b64: status.external_account_id.as_deref().map(b64_enc),
                    detail: status.detail,
                })
            }
            Ok(status) => {
                self.clear_cached_session(&req.scope, &req.integration_id)
                    .await;
                json_ok(&WireSessionStatusResp {
                    auth_state: "reauth_required".to_owned(),
                    external_account_id_b64: None,
                    detail: status.detail,
                })
            }
            Err(e) => (e.http_status(), br#"{"error":"status_failed"}"#.to_vec()),
        }
    }

    async fn handle_session_revoke(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<WireSessionReq>(body) else {
            return (400, br#"{"error":"invalid_json"}"#.to_vec());
        };
        let key = pending_key(&req.scope, &req.integration_id, &req.owner_principal_id);
        let Ok(blob) = req
            .driver_session_blob_b64
            .as_deref()
            .map(b64_dec)
            .transpose()
        else {
            return (400, br#"{"error":"invalid_session_blob"}"#.to_vec());
        };
        match self.backend.session_revoke(&key, blob.as_deref()).await {
            Ok(()) => {
                self.clear_cached_session(&req.scope, &req.integration_id)
                    .await;
                json_ok(&WireOkResp { revoked: true })
            }
            Err(e) => (e.http_status(), br#"{"error":"revoke_failed"}"#.to_vec()),
        }
    }

    async fn handle_dialogs_list(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<WireDialogsListReq>(body) else {
            return (400, br#"{"error":"invalid_json"}"#.to_vec());
        };
        let Some(raw_b64) = req.driver_session_blob_b64.as_deref() else {
            return (401, br#"{"error":"missing_session_blob"}"#.to_vec());
        };
        let Ok(blob) = b64_dec(raw_b64) else {
            return (400, br#"{"error":"invalid_session_blob"}"#.to_vec());
        };
        let cursor = match req.cursor_b64.as_deref() {
            Some(c) => match b64_dec(c) {
                Ok(v) => Some(v),
                Err(_) => return (400, br#"{"error":"invalid_cursor"}"#.to_vec()),
            },
            None => None,
        };
        self.cache_session(&req.scope, &req.integration_id, &blob)
            .await;
        match self
            .backend
            .list_dialogs(&blob, cursor.as_deref(), req.limit)
            .await
        {
            Ok(page) => json_ok(&WireDialogPage {
                dialogs: page
                    .dialogs
                    .into_iter()
                    .map(|d| WireDialogSummary {
                        external_conversation_id_b64: b64_enc(&d.external_conversation_id),
                        title: d.title,
                        is_group: d.is_group,
                        last_activity_unix_ms: d.last_activity_unix_ms,
                    })
                    .collect(),
                next_cursor_b64: page.next_cursor.as_deref().map(b64_enc),
            }),
            Err(e) => (e.http_status(), br#"{"error":"dialogs_failed"}"#.to_vec()),
        }
    }

    async fn handle_history_backfill(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<WireBackfillReq>(body) else {
            return (400, br#"{"error":"invalid_json"}"#.to_vec());
        };
        let Some(raw_b64) = req.driver_session_blob_b64.as_deref() else {
            return (401, br#"{"error":"missing_session_blob"}"#.to_vec());
        };
        let Ok(blob) = b64_dec(raw_b64) else {
            return (400, br#"{"error":"invalid_session_blob"}"#.to_vec());
        };
        let Ok(conv_id) = b64_dec(&req.external_conversation_id_b64) else {
            return (400, br#"{"error":"invalid_conversation_id"}"#.to_vec());
        };
        let cursor = match req.cursor_b64.as_deref() {
            Some(c) => match b64_dec(c) {
                Ok(v) => Some(v),
                Err(_) => return (400, br#"{"error":"invalid_cursor"}"#.to_vec()),
            },
            None => None,
        };
        self.cache_session(&req.scope, &req.integration_id, &blob)
            .await;
        match self
            .backend
            .history_backfill(&blob, &conv_id, cursor.as_deref(), req.limit)
            .await
        {
            Ok(page) => json_ok(&WireEventPage {
                events: page
                    .events
                    .into_iter()
                    .map(|e| WireInboundEvent {
                        scope: req.scope.clone(),
                        integration_id: req.integration_id.clone(),
                        external_event_id_b64: b64_enc(&e.external_event_id),
                        external_conversation_id_b64: b64_enc(&e.external_conversation_id),
                        external_actor_id_b64: e.external_actor_id.as_deref().map(b64_enc),
                        capability: if e.attachments.is_empty() {
                            CAPABILITY_TEXT
                        } else {
                            CAPABILITY_FILES
                        },
                        payload_b64: b64_enc(e.text.as_bytes()),
                        occurred_at_unix_ms: e.occurred_at_unix_ms,
                        attachments: e
                            .attachments
                            .into_iter()
                            .map(|a| WireAttachment {
                                media_type: a.media_type,
                                file_name: a.file_name,
                                data_b64: b64_enc(&a.data),
                            })
                            .collect(),
                    })
                    .collect(),
                next_cursor_b64: page.next_cursor.as_deref().map(b64_enc),
            }),
            Err(e) => (e.http_status(), br#"{"error":"backfill_failed"}"#.to_vec()),
        }
    }

    async fn handle_events_poll(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<WirePollReq>(body) else {
            return (400, br#"{"error":"invalid_json"}"#.to_vec());
        };
        let Some(blob) = self.cached_session(&req.scope, &req.integration_id).await else {
            return (401, br#"{"error":"session_not_hydrated"}"#.to_vec());
        };
        let cursor = match req.cursor_b64.as_deref() {
            Some(c) => match b64_dec(c) {
                Ok(v) => Some(v),
                Err(_) => return (400, br#"{"error":"invalid_cursor"}"#.to_vec()),
            },
            None => None,
        };
        match self
            .backend
            .poll_events(&blob, cursor.as_deref(), req.limit)
            .await
        {
            Ok(page) => json_ok(&WireEventPage {
                events: page
                    .events
                    .into_iter()
                    .map(|e| WireInboundEvent {
                        scope: req.scope.clone(),
                        integration_id: req.integration_id.clone(),
                        external_event_id_b64: b64_enc(&e.external_event_id),
                        external_conversation_id_b64: b64_enc(&e.external_conversation_id),
                        external_actor_id_b64: e.external_actor_id.as_deref().map(b64_enc),
                        capability: if e.attachments.is_empty() {
                            CAPABILITY_TEXT
                        } else {
                            CAPABILITY_FILES
                        },
                        payload_b64: b64_enc(e.text.as_bytes()),
                        occurred_at_unix_ms: e.occurred_at_unix_ms,
                        attachments: e
                            .attachments
                            .into_iter()
                            .map(|a| WireAttachment {
                                media_type: a.media_type,
                                file_name: a.file_name,
                                data_b64: b64_enc(&a.data),
                            })
                            .collect(),
                    })
                    .collect(),
                next_cursor_b64: page.next_cursor.as_deref().map(b64_enc),
            }),
            Err(BackendError::Unauthorized) => {
                self.clear_cached_session(&req.scope, &req.integration_id)
                    .await;
                (401, br#"{"error":"session_unauthorized"}"#.to_vec())
            }
            Err(e) => (e.http_status(), br#"{"error":"poll_failed"}"#.to_vec()),
        }
    }

    async fn handle_actions_execute(&self, body: &[u8]) -> (u16, Vec<u8>) {
        let Ok(req) = serde_json::from_slice::<WireExecuteReq>(body) else {
            return (400, br#"{"error":"invalid_json"}"#.to_vec());
        };
        // Telegram random_id is mapped only in the send RPC response. Later history/poll
        // events expose the server message id, so a preassigned random_id cannot identify
        // the crash-window echo. Ignore any planned identifier and stay fail-open.
        let _ = req.planned_external_message_id_b64.as_deref();
        if req.capability != CAPABILITY_TEXT && req.capability != CAPABILITY_FILES {
            return json_ok(&WireExecuteResp {
                external_message_id_b64: None,
                degradation: Some(WireDegradation {
                    requested: req.capability,
                    fallback: None,
                    reason: "unsupported_capability".to_owned(),
                }),
            });
        }
        let Some(blob) = self.cached_session(&req.scope, &req.integration_id).await else {
            return (401, br#"{"error":"session_not_hydrated"}"#.to_vec());
        };
        let Ok(target) = b64_dec(&req.external_target_b64) else {
            return (400, br#"{"error":"invalid_target"}"#.to_vec());
        };
        let Ok(payload) = b64_dec(&req.provider_payload_b64) else {
            return (400, br#"{"error":"invalid_payload"}"#.to_vec());
        };
        let Ok(text) = std::str::from_utf8(&payload) else {
            return (400, br#"{"error":"payload_not_utf8"}"#.to_vec());
        };
        let mut decoded_attachments = Vec::with_capacity(req.attachments.len());
        for a in &req.attachments {
            let Ok(data) = b64_dec(&a.data_b64) else {
                return (400, br#"{"error":"invalid_attachment"}"#.to_vec());
            };
            if data.len() > 1_048_576 {
                return (413, br#"{"error":"attachment_too_large"}"#.to_vec());
            }
            decoded_attachments.push(BackendAttachment {
                media_type: a.media_type.clone(),
                file_name: a.file_name.clone(),
                data,
            });
        }
        let send_res = if decoded_attachments.is_empty() {
            self.backend.send_text(&blob, &target, text).await
        } else {
            self.backend
                .send_with_attachments(&blob, &target, text, &decoded_attachments)
                .await
        };
        match send_res {
            Ok(external_id) => json_ok(&WireExecuteResp {
                external_message_id_b64: Some(b64_enc(&external_id)),
                degradation: None,
            }),
            Err(e) => (e.http_status(), br#"{"error":"execute_failed"}"#.to_vec()),
        }
    }
}

fn json_ok<T: serde::Serialize>(value: &T) -> (u16, Vec<u8>) {
    serde_json::to_vec(value).map_or_else(
        |_| (500, br#"{"error":"serialize_failed"}"#.to_vec()),
        |bytes| (200, bytes),
    )
}

fn is_plausible_phone(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 7 || trimmed.len() > 24 {
        return false;
    }
    let digits: usize = trimmed.bytes().filter(u8::is_ascii_digit).count();
    digits >= 7
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b' ' | b'-' | b'(' | b')'))
}

/// Runs the strictly local Sidecar Driver ABI v1 server until `shutdown` resolves.
///
/// # Errors
/// Fails closed if the configured endpoint is non-local or cannot be bound.
pub async fn run_local_server<B: TelegramBackend + 'static>(
    config: &TelegramDriverConfig,
    backend: Arc<B>,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), String> {
    let service = Arc::new(DriverService::new(
        config.provider_id.clone(),
        config.hmac_secret.clone(),
        config.max_clock_skew_ms,
        backend,
    ));
    match &config.listen_endpoint {
        #[cfg(unix)]
        ListenEndpoint::UnixSocket(path) => {
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|_| "failed to create parent dir for unix socket".to_owned())?;
            }
            let listener = UnixListener::bind(path).map_err(|_| {
                "failed to bind unix socket for telegram personal driver".to_owned()
            })?;
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        let _ = std::fs::remove_file(path);
                        return Ok(());
                    }
                    accepted = listener.accept() => {
                        if let Ok((mut stream, _)) = accepted {
                            let svc = Arc::clone(&service);
                            tokio::spawn(async move {
                                svc.handle_stream(&mut stream).await;
                            });
                        }
                    }
                }
            }
        }
        ListenEndpoint::LoopbackTcp(addr) => {
            if !addr.ip().is_loopback() {
                return Err("refusing to bind non-loopback address".to_owned());
            }
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|_| "failed to bind loopback TCP listener".to_owned())?;
            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        return Ok(());
                    }
                    accepted = listener.accept() => {
                        if let Ok((mut stream, _)) = accepted {
                            let svc = Arc::clone(&service);
                            tokio::spawn(async move {
                                svc.handle_stream(&mut stream).await;
                            });
                        }
                    }
                }
            }
        }
    }
}
