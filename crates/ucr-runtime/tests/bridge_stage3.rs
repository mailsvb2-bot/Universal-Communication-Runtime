#![forbid(unsafe_code)]

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use serde_json::{Value, json};
use ucr_core::{
    BridgeAccountSessionStore, BridgeRegistrationStore, DeviceLifecycleStore, GroupStore,
    IdentityStore, MessageStore, PrincipalIdentityBindingStore,
};
use ucr_crypto::BridgeSessionWrappingKey;
use ucr_model::{
    AccountMode, BridgeAuthChallengeKind, BridgeAuthState, DeviceDescriptor, DeviceId,
    DeviceLifecycleState, IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord,
    NamespaceId, OpaqueId, PrincipalId, PrincipalIdentityBinding, PrincipalKind, PrincipalRef,
    ScopedPrincipal, TenantId, TenantScope,
};
use ucr_protocol::{
    BRIDGE_PROVENANCE_BRIDGED_EXTERNAL, BRIDGE_PROVENANCE_EXTENSION_NAME,
    bridge_external_device_id, bridge_external_identity_id,
};
use ucr_runtime::{
    ProductionRuntime,
    bridge_registry::{BridgeDriverRegistry, ExternalDriverConfigEntry},
    bridge_rpc::{
        RpcBridgeProvider, RpcBridgeTransport, sign_driver_request, sign_driver_response,
    },
    bridge_supervisor::{
        PersonalBridgeSessionSupervisor, personal_dialog_unread, read_personal_dialog_messages,
    },
};
use ucr_storage_sqlite::SqliteLocalStore;
use zeroize::Zeroizing;

fn oid(raw: &str) -> OpaqueId {
    OpaqueId::new(raw).expect("valid opaque id")
}

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "ucr-stage3-{label}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn test_scope() -> TenantScope {
    TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-stage3")),
        namespace_id: Some(NamespaceId::from_opaque(oid("ns-stage3"))),
    }
}

// Cross-language ABI v1 HMAC-SHA256 vector shared with the Go WhatsApp sidecar tests.
#[test]
fn driver_abi_v1_hmac_vectors_match_go_whatsapp_sidecar() {
    let secret = b"0123456789abcdef0123456789abcdef";
    let req_sig = sign_driver_request(
        secret,
        "POST",
        "/v1/driver/manifest",
        "1700000000000",
        b"{}",
    )
    .expect("sign req");
    assert_eq!(
        req_sig,
        "a9238b0192931977942619a2c90dc15b70085659c0c973e66a64be2738b6df72"
    );
    let resp_sig =
        sign_driver_response(secret, 200, &req_sig, br#"{"ok":true}"#).expect("sign resp");
    assert_eq!(
        resp_sig,
        "b65dd5478d668a939c31a8026ee4d9788e354f43ce7af75b355742519d9fcd47"
    );
}

// Multi-messenger coexistence: both Telegram and WhatsApp personal sidecars register cleanly
// without any core changes, and both fail closed when personal bridges are disabled.
#[test]
fn registry_supports_telegram_and_whatsapp_personal_sidecars_simultaneously() {
    let dir = std::env::temp_dir().join(format!(
        "ucr-stage3-reg-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let tg_secret = dir.join("tg.hmac");
    let wa_secret = dir.join("wa.hmac");
    std::fs::write(&tg_secret, b"telegram-secret-32-bytes-1234567").expect("tg secret");
    std::fs::write(&wa_secret, b"whatsapp-secret-32-bytes-1234567").expect("wa secret");

    let tg_entry = ExternalDriverConfigEntry {
        provider_id: "vendor.telegram.personal".to_owned(),
        account_mode: "personal".to_owned(),
        endpoint: "http://127.0.0.1:49101".to_owned(),
        hmac_secret_file: tg_secret.to_string_lossy().into_owned(),
    };
    let wa_entry = ExternalDriverConfigEntry {
        provider_id: "vendor.whatsapp.personal".to_owned(),
        account_mode: "personal".to_owned(),
        endpoint: "http://127.0.0.1:49102".to_owned(),
        hmac_secret_file: wa_secret.to_string_lossy().into_owned(),
    };

    let mut disabled = BridgeDriverRegistry::new(false);
    assert!(disabled.register_external_entry(&tg_entry).is_err());
    assert!(disabled.register_external_entry(&wa_entry).is_err());

    let mut enabled = BridgeDriverRegistry::new(true);
    enabled
        .register_external_entry(&tg_entry)
        .expect("register telegram");
    enabled
        .register_external_entry(&wa_entry)
        .expect("register whatsapp");
    assert!(
        enabled
            .external_driver("vendor.telegram.personal")
            .is_some()
    );
    assert!(
        enabled
            .external_driver("vendor.whatsapp.personal")
            .is_some()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// Full Stage 3 end-to-end WhatsApp Linked Devices lifecycle over Driver ABI v1 without UCR core
// changes: auto personal registration, QR auth, AEAD session persistence & hydration, dialogs,
// automatic non-MLS binding, canonical ingress poll (peer + owner phone-sent), unread -> read,
// outbound reply with echo suppression, and session revoke.
#[test]
#[allow(clippy::too_many_lines)]
fn whatsapp_personal_sidecar_full_abi_v1_lifecycle_over_loopback_http_hmac() {
    let db_path = temp_db_path("wa-e2e");
    let _ = ProductionRuntime::initialize_database(&db_path).expect("init db");
    let store = SqliteLocalStore::open(&db_path).expect("open store");

    let scope = test_scope();
    let owner_id = PrincipalId::from_opaque(oid("person-sergei-wa"));
    let owner_ref = PrincipalRef {
        principal_id: owner_id.clone(),
        kind: PrincipalKind::Person,
    };
    let identity_id = IdentityId::from_opaque(oid("id-sergei-wa"));
    store
        .persist_identity(&IdentityRecord {
            scope: scope.clone(),
            identity_id: identity_id.clone(),
            evidence: IdentityEvidence::SelfAsserted,
            ownership: IdentityOwnership::PlatformManaged,
            expires_at_unix_ms: None,
        })
        .expect("identity");
    store
        .persist_principal_identity_binding(&PrincipalIdentityBinding {
            scope: scope.clone(),
            principal: owner_ref,
            identity_id: identity_id.clone(),
        })
        .expect("binding");
    let device_id = DeviceId::from_opaque(oid("dev-sergei-win10"));
    store
        .register_device(
            &scope,
            &DeviceDescriptor {
                device_id: device_id.clone(),
                identity_id: identity_id.clone(),
                state: DeviceLifecycleState::Active,
            },
        )
        .expect("device");

    let secret = b"whatsapp-stage3-e2e-hmac-32bytes".to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let secret_clone = secret.clone();
    let sent_texts = Arc::new(Mutex::new(Vec::<String>::new()));
    let sent_clone = Arc::clone(&sent_texts);
    let poll_calls = Arc::new(Mutex::new(0_usize));
    let poll_clone = Arc::clone(&poll_calls);
    let planned_echo = Arc::new(Mutex::new(None::<String>));
    let planned_echo_clone = Arc::clone(&planned_echo);

    let server = thread::spawn(move || {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        for _ in 0..64 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            let split = loop {
                let n = stream.read(&mut chunk).expect("read req");
                assert!(n > 0);
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            };
            let header_str = std::str::from_utf8(&raw[..split]).expect("utf8").to_owned();
            let content_len: usize = header_str
                .split("\r\n")
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while raw.len() < split + 4 + content_len {
                let n = stream.read(&mut chunk).expect("read body");
                assert!(n > 0);
                raw.extend_from_slice(&chunk[..n]);
            }
            let body = &raw[split + 4..split + 4 + content_len];
            let mut lines = header_str.split("\r\n");
            let req_line = lines.next().expect("req line");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().expect("method");
            let path = parts.next().expect("path").to_owned();
            let mut ts = String::new();
            let mut sig = String::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("x-ucr-driver-timestamp") {
                        ts = v.trim().to_owned();
                    } else if k.eq_ignore_ascii_case("x-ucr-driver-signature") {
                        sig = v.trim().to_owned();
                    }
                }
            }
            let expected =
                sign_driver_request(&secret_clone, method, &path, &ts, body).expect("sig");
            assert_eq!(sig, expected, "HMAC mismatch on {path}");
            let req_json: Value = serde_json::from_slice(body).expect("json");

            let resp_val = match path.as_str() {
                "/v1/driver/manifest" => json!({
                    "provider_id": "vendor.whatsapp.personal",
                    "sdk_min": [1, 0],
                    "sdk_max": [1, 0],
                    "protocol_min": [1, 0],
                    "protocol_max": [1, 0],
                    "capabilities": [1, 8],
                    "permissions": [1, 3, 4],
                    "extensions": []
                }),
                "/v1/driver/auth/start" => json!({
                    "auth_state": "awaiting_qr",
                    "challenge_kind": 2,
                    "challenge_payload": "2@whatsapp-qr-test-payload",
                    "driver_session_blob_b64": b64(b"pending-qr")
                }),
                "/v1/driver/auth/submit" => json!({
                    "auth_state": "active",
                    "next_challenge": 0,
                    "challenge_payload": null,
                    "driver_session_blob_b64": b64(b"authorized-wa-sqlite-blob"),
                    "external_account_id_b64": b64(b"wa:jid:79009998877@s.whatsapp.net")
                }),
                "/v1/driver/session/status" => json!({
                    "auth_state": "active",
                    "external_account_id_b64": b64(b"wa:jid:79009998877@s.whatsapp.net"),
                    "detail": "connected-mock"
                }),
                "/v1/driver/dialogs/list" => json!({
                    "dialogs": [{
                        "external_conversation_id_b64": b64(b"wa:jid:79001112233@s.whatsapp.net"),
                        "title": "Alice WhatsApp",
                        "is_group": false,
                        "last_activity_unix_ms": 1_700_000_000_000_i64
                    }],
                    "next_cursor_b64": null
                }),
                "/v1/driver/events/poll" => {
                    let mut c = poll_clone.lock().expect("lock");
                    let n = *c;
                    *c += 1;
                    drop(c);
                    let integration_id = req_json["integration_id"].as_str().unwrap_or("");
                    if n == 0 {
                        json!({
                            "events": [
                                {
                                    "scope": req_json["scope"],
                                    "integration_id": integration_id,
                                    "external_event_id_b64": b64(b"wa:msg:79001112233@s.whatsapp.net:IN1"),
                                    "external_conversation_id_b64": b64(b"wa:jid:79001112233@s.whatsapp.net"),
                                    "external_actor_id_b64": b64(b"wa:jid:79001112233@s.whatsapp.net"),
                                    "capability": 1,
                                    "payload_b64": b64("Привет из WhatsApp".as_bytes()),
                                    "occurred_at_unix_ms": 1_700_000_000_500_i64
                                },
                                {
                                    "scope": req_json["scope"],
                                    "integration_id": integration_id,
                                    "external_event_id_b64": b64(b"wa:msg:79001112233@s.whatsapp.net:OWN1"),
                                    "external_conversation_id_b64": b64(b"wa:jid:79001112233@s.whatsapp.net"),
                                    "external_actor_id_b64": b64(b"ucr:personal-owner-outgoing"),
                                    "capability": 1,
                                    "payload_b64": b64("С телефона в WhatsApp".as_bytes()),
                                    "occurred_at_unix_ms": 1_700_000_000_600_i64
                                }
                            ],
                            "next_cursor_b64": b64(b"cur-1")
                        })
                    } else {
                        let echo_id = planned_echo_clone
                            .lock()
                            .expect("lock")
                            .clone()
                            .unwrap_or_else(|| b64(b"wa:msg:79001112233@s.whatsapp.net:OUT1"));
                        json!({
                            "events": [{
                                "scope": req_json["scope"],
                                "integration_id": integration_id,
                                "external_event_id_b64": echo_id,
                                "external_conversation_id_b64": b64(b"wa:jid:79001112233@s.whatsapp.net"),
                                "external_actor_id_b64": b64(b"ucr:personal-owner-outgoing"),
                                "capability": 1,
                                "payload_b64": b64(b"echo-must-be-skipped"),
                                "occurred_at_unix_ms": 1_700_000_000_900_i64
                            }],
                            "next_cursor_b64": b64(b"cur-2")
                        })
                    }
                }
                "/v1/driver/actions/execute" => {
                    let payload_b64 = req_json["provider_payload_b64"].as_str().unwrap_or("");
                    let payload = base64::engine::general_purpose::STANDARD
                        .decode(payload_b64)
                        .expect("decode payload");
                    sent_clone
                        .lock()
                        .expect("lock")
                        .push(String::from_utf8(payload).expect("utf8"));
                    let planned = req_json["planned_external_message_id_b64"]
                        .as_str()
                        .expect("whatsapp execute must carry a pre-persisted client message id");
                    *planned_echo_clone.lock().expect("lock") = Some(planned.to_owned());
                    json!({
                        "external_message_id_b64": planned,
                        "degradation": null
                    })
                }
                "/v1/driver/session/revoke" => json!({ "revoked": true }),
                other => panic!("unexpected path: {other}"),
            };

            let resp_bytes = serde_json::to_vec(&resp_val).expect("encode resp");
            let resp_sig =
                sign_driver_response(&secret_clone, 200, &sig, &resp_bytes).expect("resp sig");
            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-UCR-Driver-Version: 1\r\nX-UCR-Driver-Signature: {resp_sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_bytes.len()
            );
            stream.write_all(http_resp.as_bytes()).expect("write hdr");
            stream.write_all(&resp_bytes).expect("write body");
            stream.flush().expect("flush");
            if path == "/v1/driver/session/revoke" {
                break;
            }
        }
    });

    let transport =
        RpcBridgeTransport::parse_local_endpoint(&format!("http://{addr}")).expect("ep");
    let driver = RpcBridgeProvider::new(
        "vendor.whatsapp.personal".to_owned(),
        transport,
        Zeroizing::new(secret),
    )
    .expect("driver");
    let supervisor = PersonalBridgeSessionSupervisor::new(
        BridgeSessionWrappingKey::import([0x77_u8; 32]).expect("key"),
        1,
    )
    .expect("supervisor");

    let owner_scoped = ScopedPrincipal {
        scope: scope.clone(),
        principal: PrincipalRef {
            principal_id: owner_id.clone(),
            kind: PrincipalKind::Person,
        },
    };
    let slot = ucr_model::IntegrationId::from_opaque(oid("wa-personal-primary"));
    let integration_id = supervisor
        .ensure_personal_integration(&store, &driver, &scope, &owner_scoped, &slot)
        .expect("ensure personal integration");
    let reg = store
        .bridge_registration(&scope, &integration_id)
        .expect("reg")
        .expect("exists");
    assert_eq!(reg.account_mode, AccountMode::Personal);
    assert_eq!(reg.manifest.provider_id, "vendor.whatsapp.personal");

    let started = supervisor
        .start_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            Some(BridgeAuthChallengeKind::Qr),
            1_700_000_000_100,
        )
        .expect("start qr");
    assert_eq!(started.0.auth_state, BridgeAuthState::AwaitingQr);
    assert_eq!(
        started.1.challenge_payload.as_deref(),
        Some("2@whatsapp-qr-test-payload")
    );

    let confirmed = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::Qr,
            String::new(),
            1_700_000_000_200,
        )
        .expect("confirm qr");
    assert_eq!(confirmed.0.auth_state, BridgeAuthState::Active);

    let saved = store
        .bridge_account_session(&scope, &owner_id, &integration_id)
        .expect("load session")
        .expect("session exists");
    assert_eq!(saved.auth_state, BridgeAuthState::Active);
    assert_ne!(saved.encrypted_session_blob, b"authorized-wa-sqlite-blob");

    let dialogs = supervisor
        .list_dialogs(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            None,
            20,
        )
        .expect("list dialogs");
    assert_eq!(dialogs.dialogs.len(), 1);
    let ext_conv = dialogs.dialogs[0].external_conversation_id.clone();
    assert_eq!(ext_conv, b"wa:jid:79001112233@s.whatsapp.net");

    let ingested = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll ingress");
    assert_eq!(ingested, Some(2));

    let group = store
        .group_for_bridge_mapping(&scope, &integration_id, &ext_conv)
        .expect("lookup")
        .expect("auto-bound group");
    assert!(group.crypto_state.capability_id.is_none());

    let unread_before =
        personal_dialog_unread(&store, &scope, &owner_id, &integration_id, &ext_conv)
            .expect("unread before");
    assert_eq!(unread_before.unread_count, 1);

    let msgs = read_personal_dialog_messages(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &ext_conv,
        None,
        50,
    )
    .expect("read messages");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0]["text"], "Привет из WhatsApp");
    assert_eq!(msgs[0]["provenance"], "BridgedExternal");
    assert_eq!(msgs[0]["authorDeviceIsExternalSentinel"], true);
    assert_eq!(msgs[1]["text"], "С телефона в WhatsApp");
    assert_eq!(msgs[1]["fromOwner"], true);

    let unread_after =
        personal_dialog_unread(&store, &scope, &owner_id, &integration_id, &ext_conv)
            .expect("unread after");
    assert_eq!(unread_after.unread_count, 0);

    let peer_msg_id = ucr_model::MessageId::from_opaque(
        OpaqueId::new(msgs[0]["messageId"].as_str().expect("id")).expect("oid"),
    );
    let peer_msg = store
        .message(&scope, &peer_msg_id)
        .expect("load msg")
        .expect("exists");
    assert_eq!(
        peer_msg.author_device.device_id,
        bridge_external_device_id(&integration_id)
    );
    assert_eq!(
        peer_msg.author_device.identity_id,
        bridge_external_identity_id(&integration_id)
    );
    assert!(peer_msg.signature.is_none());
    assert!(peer_msg.extensions.iter().any(|ext| {
        ext.name == BRIDGE_PROVENANCE_EXTENSION_NAME
            && ext.payload == BRIDGE_PROVENANCE_BRIDGED_EXTERNAL
    }));

    let owner_device = ucr_model::DeviceRef {
        device_id,
        identity_id,
    };
    let sent = supervisor
        .send_personal_text(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            &ext_conv,
            "Ответ из PetrelLink в WhatsApp",
            "wa-reply-1",
            None,
            Some(&owner_device),
        )
        .expect("send reply");
    assert!(!sent.replayed);
    assert_eq!(
        sent_texts.lock().expect("lock").as_slice(),
        ["Ответ из PetrelLink в WhatsApp"]
    );

    let _ = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll echo");
    let msgs_after_reply = read_personal_dialog_messages(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &ext_conv,
        None,
        50,
    )
    .expect("read after reply");
    assert_eq!(msgs_after_reply.len(), 3, "echo must not be duplicated");

    let revoked = supervisor
        .revoke_session(
            &store,
            Some(&driver),
            &scope,
            &owner_id,
            &integration_id,
            1_700_000_001_000,
        )
        .expect("revoke");
    assert_eq!(revoked.auth_state, BridgeAuthState::Revoked);

    server.join().expect("server thread");
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn personal_bridge_attachments_roundtrip_inbound_and_outbound_preserve_external_provenance() {
    use std::sync::Mutex;
    use ucr_bridge::{BridgeDriver, BridgeProvider, BridgeProviderFailure};
    use ucr_core::{BridgeAccountSessionStore as _, BridgeRegistrationStore as _};
    use ucr_crypto::BridgeSessionWrappingKey;
    use ucr_model::{
        AccountMode, BridgeAction, BridgeAttachmentPayload, BridgeAuthState, BridgeCapability,
        BridgeDataPermission, BridgeEventCursor, BridgeEventPage, BridgeInboundEvent,
        BridgeProviderAcceptance, BridgeProviderManifest, BridgeRegistration,
        BridgeRegistrationState, BridgeRichEventPage, BridgeRichInboundEvent, IntegrationId,
        OpaqueId, PrincipalId, ProtocolVersion, TenantId, TenantScope,
    };
    use ucr_runtime::bridge_supervisor::{
        PersonalBridgeSessionSupervisor, read_personal_dialog_attachment,
        read_personal_dialog_messages,
    };
    use ucr_storage_sqlite::SqliteLocalStore;

    #[derive(Debug)]
    struct AttachmentMockDriver {
        manifest: BridgeProviderManifest,
        inbound: Mutex<Vec<BridgeRichInboundEvent>>,
        sent_attachments: Mutex<Vec<Vec<BridgeAttachmentPayload>>>,
    }

    impl BridgeProvider for AttachmentMockDriver {
        fn manifest(&self) -> BridgeProviderManifest {
            self.manifest.clone()
        }
        fn execute(
            &self,
            _action: &BridgeAction,
        ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
            Ok(BridgeProviderAcceptance {
                external_message_id: Some(b"wa:msg:out:1".to_vec()),
                degradation: None,
            })
        }
        fn poll_events(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            _cursor: Option<&BridgeEventCursor>,
            _limit: usize,
        ) -> Result<BridgeEventPage, BridgeProviderFailure> {
            Ok(BridgeEventPage {
                events: vec![],
                next_cursor: None,
            })
        }
    }

    impl BridgeDriver for AttachmentMockDriver {
        fn session_status(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            _owner_principal_id: &PrincipalId,
            _driver_session_blob: Option<&[u8]>,
        ) -> Result<ucr_model::BridgeSessionStatus, BridgeProviderFailure> {
            Ok(ucr_model::BridgeSessionStatus {
                auth_state: BridgeAuthState::Active,
                external_account_id: Some(b"wa:jid:79990000000@s.whatsapp.net".to_vec()),
                detail: None,
            })
        }
        fn poll_events_with_attachments(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            _cursor: Option<&BridgeEventCursor>,
            _limit: usize,
        ) -> Result<BridgeRichEventPage, BridgeProviderFailure> {
            let events = std::mem::take(&mut *self.inbound.lock().unwrap());
            Ok(BridgeRichEventPage {
                events,
                next_cursor: Some(BridgeEventCursor {
                    token: b"cur-att-1".to_vec(),
                }),
            })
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
            _action: &BridgeAction,
            attachments: &[BridgeAttachmentPayload],
            planned_external_message_id: Option<&[u8]>,
        ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
            self.sent_attachments
                .lock()
                .unwrap()
                .push(attachments.to_vec());
            Ok(BridgeProviderAcceptance {
                external_message_id: Some(
                    planned_external_message_id
                        .unwrap_or(b"wa:msg:out:att-1")
                        .to_vec(),
                ),
                degradation: None,
            })
        }
    }

    let db_path = std::env::temp_dir().join(format!(
        "ucr-stage4-attachments-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);
    let store = SqliteLocalStore::open(&db_path).expect("open store");
    let scope = TenantScope {
        tenant_id: TenantId::from_opaque(OpaqueId::new("tenant-att").unwrap()),
        namespace_id: None,
    };
    let owner_id = PrincipalId::from_opaque(OpaqueId::new("person-att").unwrap());
    let integration_id = IntegrationId::from_opaque(OpaqueId::new("wa-att-1").unwrap());
    let manifest = BridgeProviderManifest {
        provider_id: "vendor.whatsapp.personal".to_owned(),
        sdk_min: ProtocolVersion { major: 1, minor: 0 },
        sdk_max: ProtocolVersion { major: 1, minor: 0 },
        protocol_min: ProtocolVersion { major: 1, minor: 0 },
        protocol_max: ProtocolVersion { major: 1, minor: 0 },
        capabilities: vec![
            BridgeCapability::Text,
            BridgeCapability::Files,
            BridgeCapability::Group,
        ],
        permissions: vec![
            BridgeDataPermission::MessageContent,
            BridgeDataPermission::AttachmentReferences,
            BridgeDataPermission::ExternalIdentityReferences,
            BridgeDataPermission::InboundEvents,
        ],
        extensions: vec![],
    };
    store
        .install_bridge_registration(&BridgeRegistration {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            manifest: manifest.clone(),
            state: BridgeRegistrationState::Active,
            generation: 1,
            account_mode: AccountMode::Personal,
            owner_principal_id: Some(owner_id.clone()),
        })
        .expect("install reg");
    store
        .upsert_bridge_account_session(
            &ucr_model::BridgeAccountSession {
                scope: scope.clone(),
                owner_principal_id: owner_id.clone(),
                integration_id: integration_id.clone(),
                account_mode: AccountMode::Personal,
                auth_state: BridgeAuthState::Active,
                key_version: 1,
                encrypted_session_blob: vec![],
                external_account_id: Some(b"wa:jid:79990000000@s.whatsapp.net".to_vec()),
                updated_at_unix_ms: 1_700_000_000_000,
                generation: 1,
            },
            None,
        )
        .expect("upsert session");

    let supervisor = PersonalBridgeSessionSupervisor::new(
        BridgeSessionWrappingKey::import([0x42; 32]).unwrap(),
        1,
    )
    .unwrap();
    let ext_conv_id = b"wa:jid:79991112233@s.whatsapp.net".to_vec();
    let inbound_bytes = b"PDF-CONTENT-SAMPLE-12345".to_vec();
    let driver = AttachmentMockDriver {
        manifest,
        inbound: Mutex::new(vec![BridgeRichInboundEvent {
            event: BridgeInboundEvent {
                scope: scope.clone(),
                integration_id: integration_id.clone(),
                external_event_id: b"wa:msg:in:att-1".to_vec(),
                external_conversation_id: ext_conv_id.clone(),
                external_actor_id: Some(b"wa:jid:79991112233@s.whatsapp.net".to_vec()),
                capability: BridgeCapability::Files,
                payload: b"See attached doc".to_vec(),
                occurred_at_unix_ms: 1_700_000_000_500,
            },
            attachments: vec![BridgeAttachmentPayload {
                media_type: Some("application/pdf".to_owned()),
                file_name: Some("report.pdf".to_owned()),
                data: inbound_bytes.clone(),
            }],
        }]),
        sent_attachments: Mutex::new(vec![]),
    };

    // 1. Poll inbound event with attachment -> persisted into canonical AttachmentStore + overlay!
    let ingested = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll");
    assert_eq!(ingested, Some(1));

    let msgs = read_personal_dialog_messages(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &ext_conv_id,
        None,
        50,
    )
    .expect("read messages");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["provenance"], "BridgedExternal");
    assert_eq!(msgs[0]["signed"], false);
    assert_eq!(msgs[0]["authorDeviceIsExternalSentinel"], true);
    let atts = msgs[0]["attachments"]
        .as_array()
        .expect("attachments array");
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0]["fileName"], "report.pdf");
    assert_eq!(atts[0]["mediaType"], "application/pdf");
    let att_id_str = atts[0]["attachmentId"].as_str().unwrap();
    let att_id = ucr_model::AttachmentId::from_opaque(OpaqueId::new(att_id_str).unwrap());

    // 2. Owner can fetch and SHA-256-verify the attachment; foreign owner fails closed!
    let fetched = read_personal_dialog_attachment(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &ext_conv_id,
        &att_id,
    )
    .expect("fetch attachment");
    assert_eq!(fetched.data, inbound_bytes);
    let stranger = PrincipalId::from_opaque(OpaqueId::new("person-stranger").unwrap());
    assert!(
        read_personal_dialog_attachment(
            &store,
            &scope,
            &stranger,
            &integration_id,
            &ext_conv_id,
            &att_id,
        )
        .is_err(),
        "foreign principal must not access attachment"
    );

    // 3. Outbound send with attachment -> persisted to AttachmentStore & forwarded to driver!
    let out_bytes = b"PNG-BYTES-OUTBOUND".to_vec();
    let out = supervisor
        .send_personal_message(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            &ext_conv_id,
            "Here is the image",
            &[BridgeAttachmentPayload {
                media_type: Some("image/png".to_owned()),
                file_name: Some("photo.png".to_owned()),
                data: out_bytes.clone(),
            }],
            "idem-att-out-1",
            None,
            None,
        )
        .expect("send with attachment");
    let accepted_id = out
        .acceptance
        .external_message_id
        .as_deref()
        .expect("accepted whatsapp id");
    assert!(
        accepted_id.starts_with(b"wa:msg:79991112233@s.whatsapp.net:3EB0"),
        "outbound attachment send must keep the preassigned WhatsApp client id"
    );
    let sent = driver.sent_attachments.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].len(), 1);
    assert_eq!(sent[0][0].data, out_bytes);

    let _ = std::fs::remove_file(&db_path);
}
