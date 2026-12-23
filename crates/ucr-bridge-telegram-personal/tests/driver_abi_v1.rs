#![forbid(unsafe_code)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::sync::oneshot;
use ucr_bridge_telegram_personal::{
    backend::{
        AuthorizedSession, BackendDialogPage, BackendDialogSummary, BackendError, BackendEventPage,
        BackendMessageEvent, BackendSessionStatus, BoxFuture, CodeRequestResult, CodeSignInOutcome,
        QrPollOutcome, QrStartResult, TelegramBackend,
    },
    config::{ListenEndpoint, TelegramDriverConfig},
    server::{DriverService, run_local_server},
    wire::{
        CAPABILITY_TEXT, CHALLENGE_OTP, CHALLENGE_PHONE, CHALLENGE_QR, CHALLENGE_TWO_FACTOR,
        DRIVER_ABI_VERSION, LocalHttpRequest, b64_enc, sign_driver_request,
    },
};
use zeroize::Zeroizing;

#[derive(Default)]
struct FakeTelegramBackend {
    qr_polls: AtomicUsize,
    sent_count: AtomicUsize,
    revoked_count: AtomicUsize,
}

impl TelegramBackend for FakeTelegramBackend {
    fn start_qr_login<'a>(
        &'a self,
        _pending_key: &'a str,
    ) -> BoxFuture<'a, Result<QrStartResult, BackendError>> {
        Box::pin(async {
            Ok(QrStartResult {
                qr_uri: "tg://login?token=fake-qr-token".to_owned(),
                session_blob: Zeroizing::new(b"qr-pending-blob".to_vec()),
            })
        })
    }

    fn poll_qr_login<'a>(
        &'a self,
        _pending_key: &'a str,
        _session_blob: &'a [u8],
    ) -> BoxFuture<'a, Result<QrPollOutcome, BackendError>> {
        Box::pin(async {
            let n = self.qr_polls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(QrPollOutcome::Pending {
                    qr_uri: "tg://login?token=fake-qr-token-2".to_owned(),
                    session_blob: Zeroizing::new(b"qr-pending-blob-2".to_vec()),
                })
            } else {
                Ok(QrPollOutcome::Authorized {
                    external_account_id: b"tg-user-qr-42".to_vec(),
                    session_blob: Zeroizing::new(b"authorized-session-blob".to_vec()),
                })
            }
        })
    }

    fn request_login_code<'a>(
        &'a self,
        _pending_key: &'a str,
        _phone: &'a str,
    ) -> BoxFuture<'a, Result<CodeRequestResult, BackendError>> {
        Box::pin(async {
            Ok(CodeRequestResult {
                session_blob: Zeroizing::new(b"otp-pending-blob".to_vec()),
            })
        })
    }

    fn sign_in_code<'a>(
        &'a self,
        _pending_key: &'a str,
        _session_blob: &'a [u8],
        code: &'a str,
    ) -> BoxFuture<'a, Result<CodeSignInOutcome, BackendError>> {
        let code = code.to_owned();
        Box::pin(async move {
            if code == "99999" {
                return Err(BackendError::InvalidInput);
            }
            if code == "22222" {
                return Ok(CodeSignInOutcome::PasswordRequired {
                    hint: Some("pet-name".to_owned()),
                    session_blob: Zeroizing::new(b"2fa-pending-blob".to_vec()),
                });
            }
            Ok(CodeSignInOutcome::Authorized {
                external_account_id: b"tg-user-100".to_vec(),
                session_blob: Zeroizing::new(b"authorized-session-blob".to_vec()),
            })
        })
    }

    fn check_password<'a>(
        &'a self,
        _pending_key: &'a str,
        _session_blob: &'a [u8],
        password: &'a str,
    ) -> BoxFuture<'a, Result<AuthorizedSession, BackendError>> {
        let password = password.to_owned();
        Box::pin(async move {
            if password != "correct-2fa" {
                return Err(BackendError::Unauthorized);
            }
            Ok(AuthorizedSession {
                external_account_id: b"tg-user-2fa-101".to_vec(),
                session_blob: Zeroizing::new(b"authorized-2fa-blob".to_vec()),
            })
        })
    }

    fn session_status<'a>(
        &'a self,
        session_blob: &'a [u8],
    ) -> BoxFuture<'a, Result<BackendSessionStatus, BackendError>> {
        let ok = session_blob.starts_with(b"authorized-");
        Box::pin(async move {
            Ok(BackendSessionStatus {
                authorized: ok,
                external_account_id: ok.then(|| b"tg-user-2fa-101".to_vec()),
                detail: Some("fake-status".to_owned()),
            })
        })
    }

    fn session_revoke<'a>(
        &'a self,
        _pending_key: &'a str,
        _session_blob: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async {
            self.revoked_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }

    fn list_dialogs<'a>(
        &'a self,
        _session_blob: &'a [u8],
        _cursor: Option<&'a [u8]>,
        _limit: usize,
    ) -> BoxFuture<'a, Result<BackendDialogPage, BackendError>> {
        Box::pin(async {
            Ok(BackendDialogPage {
                dialogs: vec![BackendDialogSummary {
                    external_conversation_id: b"tg:user:555".to_vec(),
                    title: Some("Alice Telegram".to_owned()),
                    is_group: false,
                    last_activity_unix_ms: Some(1_700_000_000_000),
                }],
                next_cursor: None,
            })
        })
    }

    fn history_backfill<'a>(
        &'a self,
        _session_blob: &'a [u8],
        external_conversation_id: &'a [u8],
        _cursor: Option<&'a [u8]>,
        _limit: usize,
    ) -> BoxFuture<'a, Result<BackendEventPage, BackendError>> {
        let conv = external_conversation_id.to_vec();
        Box::pin(async move {
            Ok(BackendEventPage {
                events: vec![BackendMessageEvent {
                    external_event_id: b"tg:msg:555:1".to_vec(),
                    external_conversation_id: conv,
                    external_actor_id: Some(b"tg:user:555".to_vec()),
                    text: "Historical hello".to_owned(),
                    occurred_at_unix_ms: 1_700_000_000_100,
                    attachments: vec![],
                }],
                next_cursor: Some(b"1".to_vec()),
            })
        })
    }

    fn poll_events<'a>(
        &'a self,
        _session_blob: &'a [u8],
        _cursor: Option<&'a [u8]>,
        _limit: usize,
    ) -> BoxFuture<'a, Result<BackendEventPage, BackendError>> {
        Box::pin(async {
            Ok(BackendEventPage {
                events: vec![BackendMessageEvent {
                    external_event_id: b"tg:msg:555:2".to_vec(),
                    external_conversation_id: b"tg:user:555".to_vec(),
                    external_actor_id: Some(b"tg:user:555".to_vec()),
                    text: "Live inbound".to_owned(),
                    occurred_at_unix_ms: 1_700_000_000_200,
                    attachments: vec![],
                }],
                next_cursor: Some(b"cur-2".to_vec()),
            })
        })
    }

    fn send_text<'a>(
        &'a self,
        _session_blob: &'a [u8],
        _external_target: &'a [u8],
        _text: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        Box::pin(async {
            self.sent_count.fetch_add(1, Ordering::SeqCst);
            Ok(b"tg:msg:555:3".to_vec())
        })
    }
}

#[allow(clippy::needless_pass_by_value)]
fn signed_req(secret: &[u8], path: &str, body: serde_json::Value) -> LocalHttpRequest {
    let bytes = serde_json::to_vec(&body).expect("json");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis()
        .to_string();
    let sig = sign_driver_request(secret, "POST", path, &ts, &bytes).expect("sign");
    LocalHttpRequest {
        method: "POST".to_owned(),
        path: path.to_owned(),
        abi_version: Some(DRIVER_ABI_VERSION.to_owned()),
        timestamp_ms: Some(ts),
        signature_hex: Some(sig),
        body: bytes,
    }
}

#[test]
fn config_rejects_non_loopback_and_redacts_secrets_in_debug() {
    assert!(ListenEndpoint::parse("http://0.0.0.0:9000").is_err());
    assert!(ListenEndpoint::parse("https://127.0.0.1:9000").is_err());
    assert!(ListenEndpoint::parse("http://192.168.1.10:9000").is_err());
    assert!(ListenEndpoint::parse("unix://relative/path.sock").is_err());
    assert!(ListenEndpoint::parse("unix:///tmp/../evil.sock").is_err());
    assert!(ListenEndpoint::parse("http://127.0.0.1:9123").is_ok());

    let cfg = TelegramDriverConfig {
        enabled: false,
        provider_id: "vendor.telegram.personal".to_owned(),
        listen_endpoint: ListenEndpoint::parse("http://127.0.0.1:9123").expect("loopback"),
        hmac_secret: Zeroizing::new(b"super-secret-hmac-key-32-bytes!!".to_vec()),
        api_id: 12345,
        api_hash: Zeroizing::new("super-secret-api-hash-value".to_owned()),
        request_timeout: std::time::Duration::from_secs(10),
        max_clock_skew_ms: 300_000,
    };
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super-secret-hmac-key"));
    assert!(!dbg.contains("super-secret-api-hash-value"));
    assert!(dbg.contains("<redacted>"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn driver_service_full_phone_otp_2fa_qr_dialogs_poll_execute_and_hmac_guards() {
    let secret = b"0123456789abcdef0123456789abcdef".to_vec();
    let backend = Arc::new(FakeTelegramBackend::default());
    let svc = DriverService::new(
        "vendor.telegram.personal".to_owned(),
        Zeroizing::new(secret.clone()),
        300_000,
        Arc::clone(&backend),
    );

    // 1. Tampered HMAC and expired timestamp rejected
    let mut bad = signed_req(&secret, "/v1/driver/manifest", serde_json::json!({}));
    bad.signature_hex = Some("00".repeat(32));
    assert_eq!(svc.handle_request(&bad).await.0, 401);

    let mut stale = signed_req(&secret, "/v1/driver/manifest", serde_json::json!({}));
    stale.timestamp_ms = Some("1000".to_owned());
    stale.signature_hex = Some(
        sign_driver_request(&secret, "POST", "/v1/driver/manifest", "1000", &stale.body)
            .expect("sign"),
    );
    assert_eq!(svc.handle_request(&stale).await.0, 401);

    // 2. Manifest
    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/manifest",
            serde_json::json!({}),
        ))
        .await;
    assert_eq!(st, 200);
    let manifest: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(manifest["provider_id"], "vendor.telegram.personal");

    // 3. Phone -> OTP (invalid rejected) -> OTP -> 2FA (wrong password rejected) -> 2FA -> Active
    let scope = serde_json::json!({ "tenant_id": "t1", "namespace_id": null });
    let (st, _) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/start",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "preferred_method": CHALLENGE_PHONE
            }),
        ))
        .await;
    assert_eq!(st, 200);

    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/submit",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "step": CHALLENGE_PHONE,
                "secret_input": "+79001234567",
                "driver_session_blob_b64": null
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let otp_resp: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(otp_resp["auth_state"], "awaiting_otp");
    let pending_blob = otp_resp["driver_session_blob_b64"]
        .as_str()
        .expect("blob")
        .to_owned();

    // Invalid OTP fails closed
    let (st, _) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/submit",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "step": CHALLENGE_OTP,
                "secret_input": "99999",
                "driver_session_blob_b64": pending_blob
            }),
        ))
        .await;
    assert_eq!(st, 400);

    // Valid OTP requiring 2FA
    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/submit",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "step": CHALLENGE_OTP,
                "secret_input": "22222",
                "driver_session_blob_b64": pending_blob
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let twofa_resp: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(twofa_resp["auth_state"], "awaiting_2fa");
    assert_eq!(twofa_resp["challenge_payload"], "pet-name");
    let twofa_blob = twofa_resp["driver_session_blob_b64"]
        .as_str()
        .expect("blob")
        .to_owned();

    // Wrong 2FA rejected
    let (st, _) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/submit",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "step": CHALLENGE_TWO_FACTOR,
                "secret_input": "wrong-pass",
                "driver_session_blob_b64": twofa_blob
            }),
        ))
        .await;
    assert_eq!(st, 401);

    // Correct 2FA activates session
    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/submit",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "step": CHALLENGE_TWO_FACTOR,
                "secret_input": "correct-2fa",
                "driver_session_blob_b64": twofa_blob
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let active_resp: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(active_resp["auth_state"], "active");
    let active_blob = active_resp["driver_session_blob_b64"]
        .as_str()
        .expect("blob")
        .to_owned();

    // 4. Dialogs, backfill, poll, execute
    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/dialogs/list",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "driver_session_blob_b64": active_blob,
                "cursor_b64": null,
                "limit": 20
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let dlgs: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(dlgs["dialogs"].as_array().expect("arr").len(), 1);

    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/history/backfill",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "external_conversation_id_b64": b64_enc(b"tg:user:555"),
                "driver_session_blob_b64": active_blob,
                "cursor_b64": null,
                "limit": 20
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let bf: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(bf["events"].as_array().expect("arr").len(), 1);

    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/events/poll",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "cursor_b64": null,
                "limit": 20
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let poll: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(poll["events"].as_array().expect("arr").len(), 1);

    let (st, _) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/actions/execute",
            serde_json::json!({
                "action_id": "act-1",
                "scope": scope,
                "integration_id": "tg-1",
                "capability": CAPABILITY_TEXT,
                "external_target_b64": b64_enc(b"tg:user:555"),
                "canonical_message_id": null,
                "provider_payload_b64": b64_enc(b"Reply from UCR"),
                "attachment_ids": []
            }),
        ))
        .await;
    assert_eq!(st, 200);
    assert_eq!(backend.sent_count.load(Ordering::SeqCst), 1);

    // 5. Revoke clears cached session, poll fails closed, QR re-login works
    let (st, _) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/session/revoke",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "driver_session_blob_b64": active_blob
            }),
        ))
        .await;
    assert_eq!(st, 200);
    assert_eq!(backend.revoked_count.load(Ordering::SeqCst), 1);

    let (st, _) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/events/poll",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "cursor_b64": null,
                "limit": 20
            }),
        ))
        .await;
    assert_eq!(st, 401);

    // QR flow: start -> pending -> active
    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/start",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "preferred_method": CHALLENGE_QR
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let qr_start: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(qr_start["auth_state"], "awaiting_qr");
    let qr_blob = qr_start["driver_session_blob_b64"]
        .as_str()
        .expect("blob")
        .to_owned();

    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/submit",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "step": CHALLENGE_QR,
                "secret_input": "",
                "driver_session_blob_b64": qr_blob
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let qr1: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(qr1["auth_state"], "awaiting_qr");

    let (st, body) = svc
        .handle_request(&signed_req(
            &secret,
            "/v1/driver/auth/submit",
            serde_json::json!({
                "scope": scope,
                "integration_id": "tg-1",
                "owner_principal_id": "owner-1",
                "step": CHALLENGE_QR,
                "secret_input": "",
                "driver_session_blob_b64": qr1["driver_session_blob_b64"]
            }),
        ))
        .await;
    assert_eq!(st, 200);
    let qr2: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(qr2["auth_state"], "active");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_server_sets_0600_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let sock_path =
        std::env::temp_dir().join(format!("ucr-tg-personal-test-{}.sock", std::process::id()));
    let cfg = TelegramDriverConfig {
        enabled: true,
        provider_id: "vendor.telegram.personal".to_owned(),
        listen_endpoint: ListenEndpoint::UnixSocket(sock_path.clone()),
        hmac_secret: Zeroizing::new(b"0123456789abcdef0123456789abcdef".to_vec()),
        api_id: 1,
        api_hash: Zeroizing::new("hash".to_owned()),
        request_timeout: std::time::Duration::from_secs(5),
        max_clock_skew_ms: 300_000,
    };
    let (tx, rx) = oneshot::channel();
    let backend = Arc::new(FakeTelegramBackend::default());
    let handle = tokio::spawn(async move { run_local_server(&cfg, backend, rx).await });
    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let mode = std::fs::metadata(&sock_path)
        .expect("sock exists")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let _ = tx.send(());
    handle.await.expect("join").expect("server exit ok");
    assert!(!sock_path.exists());
}
