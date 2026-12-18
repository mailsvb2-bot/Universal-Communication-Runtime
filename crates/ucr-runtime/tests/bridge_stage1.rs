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
use ucr_bridge::{BridgeDriver, BridgeProvider, BridgeProviderFailure, BridgeRuntime};
use ucr_core::{
    BridgeAccountSessionStore, BridgeExternalContactStore, BridgeRegistrationStore,
    DeviceLifecycleStore, GroupStore, IdentityStore, MessageStore, PermissionGrantStore,
    PrincipalIdentityBindingStore, StorageProvider,
};
use ucr_crypto::{
    BridgeSessionWrappingKey, bridge_session_aad, open_bridge_session_blob,
    seal_bridge_session_blob,
};
use ucr_model::{
    AccountMode, BridgeAccountSession, BridgeAction, BridgeAuthChallengeKind, BridgeAuthState,
    BridgeCapability, BridgeDataPermission, BridgeEventCursor, BridgeEventPage,
    BridgeHistoryBackfillRequest, BridgeInboundEvent, BridgeProviderAcceptance,
    BridgeProviderManifest, BridgeRegistration, BridgeRegistrationState, ConversationId,
    ConversationKind, ConversationRecord, ConversationRef, DeliveryPolicy, DeviceDescriptor,
    DeviceId, DeviceLifecycleState, GroupBridgeMapping, GroupCryptoState, GroupHistoryPolicy,
    GroupId, GroupMediaState, GroupOwnership, GroupRecord, IdentityEvidence, IdentityId,
    IdentityOwnership, IdentityRecord, IntegrationId, NamespaceId, OpaqueId, PermissionGrant,
    PrincipalId, PrincipalIdentityBinding, PrincipalKind, PrincipalRef, ProtocolVersion,
    ScopedPrincipal, TenantId, TenantScope,
};
use ucr_protocol::{
    BRIDGE_EVENTS_READ_PERMISSION, BRIDGE_INGRESS_AUTHOR_PERMISSION,
    BRIDGE_PROVENANCE_BRIDGED_EXTERNAL, BRIDGE_PROVENANCE_EXTENSION_NAME,
    BRIDGE_REGISTRATION_MANAGE_PERMISSION, BRIDGE_REGISTRATION_READ_PERMISSION, BRIDGE_SDK_VERSION,
    DEVICE_READ_PERMISSION, EXTERNAL_IDENTITY_BINDING_READ_PERMISSION, GROUP_READ_PERMISSION,
    IDENTITY_READ_PERMISSION, MESSAGE_WRITE_PERMISSION,
};
use ucr_runtime::{
    ProductionRuntime,
    bridge_registry::{BridgeDriverRegistry, ExternalDriverConfigEntry},
    bridge_rpc::{
        RpcBridgeProvider, RpcBridgeTransport, sign_driver_request, sign_driver_response,
    },
    bridge_supervisor::PersonalBridgeSessionSupervisor,
};
use ucr_storage_sqlite::{SQLITE_SCHEMA_VERSION, SqliteLocalStore};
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
        "ucr-stage1-{label}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn test_scope() -> TenantScope {
    TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-stage1")),
        namespace_id: Some(NamespaceId::from_opaque(oid("ns-stage1"))),
    }
}

fn test_manifest(provider_id: &str) -> BridgeProviderManifest {
    BridgeProviderManifest {
        provider_id: provider_id.to_owned(),
        sdk_min: BRIDGE_SDK_VERSION,
        sdk_max: BRIDGE_SDK_VERSION,
        protocol_min: ProtocolVersion::new(1, 0),
        protocol_max: ProtocolVersion::new(1, 0),
        capabilities: vec![BridgeCapability::Text],
        permissions: vec![
            BridgeDataPermission::MessageContent,
            BridgeDataPermission::ExternalIdentityReferences,
            BridgeDataPermission::InboundEvents,
        ],
        extensions: vec![],
    }
}

fn grant(store: &SqliteLocalStore, principal: &ScopedPrincipal, permission: &str) {
    store
        .grant_permission(&PermissionGrant {
            scope: ucr_model::PermissionScope::Exact(principal.scope.clone()),
            grantee: principal.clone(),
            permission: permission.to_owned(),
        })
        .expect("install permission grant");
}

#[test]
fn aead_session_blob_is_isolated_by_tenant_owner_integration_and_key_version() {
    let key = BridgeSessionWrappingKey::import([0x42_u8; 32]).expect("valid key");
    let scope_a = test_scope();
    let scope_b = TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-other")),
        namespace_id: None,
    };
    let owner_a = PrincipalId::from_opaque(oid("user-alice"));
    let owner_b = PrincipalId::from_opaque(oid("user-bob"));
    let integ = IntegrationId::from_opaque(oid("integ-tg-personal"));

    let aad_a = bridge_session_aad(&scope_a, &owner_a, &integ, 1);
    let sealed = seal_bridge_session_blob(&key, 1, &aad_a, b"mtproto-secret-session-state")
        .expect("seal session");

    let opened = open_bridge_session_blob(&key, 1, &aad_a, &sealed).expect("open session");
    assert_eq!(opened.as_slice(), b"mtproto-secret-session-state");

    let aad_wrong_owner = bridge_session_aad(&scope_a, &owner_b, &integ, 1);
    assert!(open_bridge_session_blob(&key, 1, &aad_wrong_owner, &sealed).is_err());

    let aad_wrong_tenant = bridge_session_aad(&scope_b, &owner_a, &integ, 1);
    assert!(open_bridge_session_blob(&key, 1, &aad_wrong_tenant, &sealed).is_err());

    let aad_v2 = bridge_session_aad(&scope_a, &owner_a, &integ, 2);
    assert!(open_bridge_session_blob(&key, 2, &aad_v2, &sealed).is_err());

    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(open_bridge_session_blob(&key, 1, &aad_a, &tampered).is_err());
}

#[test]
fn rpc_transport_enforces_local_only_endpoints_and_registry_gates_personal_flag() {
    assert!(RpcBridgeTransport::parse_local_endpoint("http://127.0.0.1:19876").is_ok());
    assert!(RpcBridgeTransport::parse_local_endpoint("http://[::1]:19876").is_ok());
    #[cfg(unix)]
    assert!(RpcBridgeTransport::parse_local_endpoint("unix:///tmp/ucr-driver.sock").is_ok());

    assert!(RpcBridgeTransport::parse_local_endpoint("http://192.168.1.5:8080").is_err());
    assert!(RpcBridgeTransport::parse_local_endpoint("http://0.0.0.0:8080").is_err());
    assert!(RpcBridgeTransport::parse_local_endpoint("https://127.0.0.1:8080").is_err());
    assert!(RpcBridgeTransport::parse_local_endpoint("http://example.com:8080").is_err());
    assert!(RpcBridgeTransport::parse_local_endpoint("unix://relative.sock").is_err());
    assert!(RpcBridgeTransport::parse_local_endpoint("unix:///tmp/../etc/passwd").is_err());

    let secret_path = std::env::temp_dir().join(format!("ucr-hmac-{}.secret", std::process::id()));
    std::fs::write(&secret_path, "0123456789abcdef0123456789abcdef").expect("write secret");
    let entry = ExternalDriverConfigEntry {
        provider_id: "vendor.telegram.personal".to_owned(),
        account_mode: "personal".to_owned(),
        endpoint: "http://127.0.0.1:19876".to_owned(),
        hmac_secret_file: secret_path.to_string_lossy().into_owned(),
    };

    let mut reg_off = BridgeDriverRegistry::new(false);
    assert!(reg_off.register_external_entry(&entry).is_err());

    let mut reg_on = BridgeDriverRegistry::new(true);
    reg_on
        .register_external_entry(&entry)
        .expect("register personal driver");
    assert!(reg_on.external_driver("vendor.telegram.personal").is_some());

    let _ = std::fs::remove_file(secret_path);
}

#[derive(Debug)]
struct StaticPersonalProvider {
    manifest: BridgeProviderManifest,
    events: Vec<BridgeInboundEvent>,
}

impl BridgeProvider for StaticPersonalProvider {
    fn manifest(&self) -> BridgeProviderManifest {
        self.manifest.clone()
    }

    fn execute(
        &self,
        _action: &BridgeAction,
    ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
        Ok(BridgeProviderAcceptance {
            external_message_id: Some(b"ext-out-1".to_vec()),
            degradation: None,
        })
    }

    fn poll_events(
        &self,
        _scope: &TenantScope,
        _integration_id: &IntegrationId,
        cursor: Option<&BridgeEventCursor>,
        _limit: usize,
    ) -> Result<BridgeEventPage, BridgeProviderFailure> {
        if cursor.is_some() {
            return Ok(BridgeEventPage {
                events: vec![],
                next_cursor: cursor.cloned(),
            });
        }
        Ok(BridgeEventPage {
            events: self.events.clone(),
            next_cursor: Some(BridgeEventCursor {
                token: b"cursor-1".to_vec(),
            }),
        })
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn personal_ingress_allows_multi_device_owner_and_external_peer_without_ucr_account_and_marks_bridged_external()
 {
    let db_path = temp_db_path("personal-ingress");
    let _ = ProductionRuntime::initialize_database(&db_path).expect("init db");
    let runtime = ProductionRuntime::open_existing(&db_path).expect("open runtime");
    let store = SqliteLocalStore::open(&db_path).expect("open store");
    assert_eq!(store.schema_version(), Ok(SQLITE_SCHEMA_VERSION));

    let scope = test_scope();
    let owner_id = PrincipalId::from_opaque(oid("person-sergei"));
    let owner = ScopedPrincipal {
        scope: scope.clone(),
        principal: PrincipalRef {
            principal_id: owner_id.clone(),
            kind: PrincipalKind::Person,
        },
    };
    let poller = ScopedPrincipal {
        scope: scope.clone(),
        principal: PrincipalRef {
            principal_id: PrincipalId::from_opaque(oid("svc-bridge-poller")),
            kind: PrincipalKind::ServiceAccount,
        },
    };
    let integration_id = IntegrationId::from_opaque(oid("integ-tg-personal-1"));

    // Provision owner identity with TWO active devices (old code rejected > 1 device!).
    let identity_id = IdentityId::from_opaque(oid("id-sergei"));
    store
        .persist_identity(&IdentityRecord {
            scope: scope.clone(),
            identity_id: identity_id.clone(),
            evidence: IdentityEvidence::SelfAsserted,
            ownership: IdentityOwnership::PlatformManaged,
            expires_at_unix_ms: None,
        })
        .expect("install identity");
    store
        .persist_principal_identity_binding(&PrincipalIdentityBinding {
            scope: scope.clone(),
            principal: owner.principal.clone(),
            identity_id: identity_id.clone(),
        })
        .expect("bind principal to identity");
    for dev in ["dev-desktop", "dev-phone"] {
        store
            .register_device(
                &scope,
                &DeviceDescriptor {
                    device_id: DeviceId::from_opaque(oid(dev)),
                    identity_id: identity_id.clone(),
                    state: DeviceLifecycleState::Active,
                },
            )
            .expect("install device");
    }

    for perm in [
        BRIDGE_EVENTS_READ_PERMISSION,
        BRIDGE_REGISTRATION_READ_PERMISSION,
        EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
        IDENTITY_READ_PERMISSION,
        DEVICE_READ_PERMISSION,
    ] {
        grant(&store, &poller, perm);
    }
    for perm in [
        BRIDGE_EVENTS_READ_PERMISSION,
        BRIDGE_REGISTRATION_READ_PERMISSION,
        GROUP_READ_PERMISSION,
        MESSAGE_WRITE_PERMISSION,
        BRIDGE_INGRESS_AUTHOR_PERMISSION,
    ] {
        grant(&store, &owner, perm);
    }

    store
        .install_bridge_registration(&BridgeRegistration {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            manifest: test_manifest("vendor.telegram.personal"),
            state: BridgeRegistrationState::Active,
            generation: 1,
            account_mode: AccountMode::Personal,
            owner_principal_id: Some(owner_id.clone()),
        })
        .expect("install personal registration");

    let key = BridgeSessionWrappingKey::import([0x55_u8; 32]).expect("key");
    let aad = bridge_session_aad(&scope, &owner_id, &integration_id, 1);
    let sealed = seal_bridge_session_blob(&key, 1, &aad, b"driver-session-v1").expect("seal");
    store
        .upsert_bridge_account_session(
            &BridgeAccountSession {
                scope: scope.clone(),
                owner_principal_id: owner_id.clone(),
                integration_id: integration_id.clone(),
                account_mode: AccountMode::Personal,
                auth_state: BridgeAuthState::Active,
                key_version: 1,
                encrypted_session_blob: sealed,
                external_account_id: Some(b"tg-self-123".to_vec()),
                updated_at_unix_ms: 1_700_000_000_100,
                generation: 1,
            },
            None,
        )
        .expect("insert active session");

    let conversation = ConversationRef {
        conversation_id: ConversationId::from_opaque(oid("conv-tg-dm")),
        kind: ConversationKind::PrivateGroup,
    };
    store
        .create_group(
            &ConversationRecord {
                scope: scope.clone(),
                conversation: conversation.clone(),
                parent_conversation_id: None,
            },
            &GroupRecord {
                scope: scope.clone(),
                group_id: GroupId::from_opaque(oid("grp-tg-dm")),
                conversation: conversation.clone(),
                ownership: GroupOwnership::PersonOwned(owner.principal.clone()),
                history_policy: GroupHistoryPolicy::FullHistory,
                delivery_policy: DeliveryPolicy::Durable,
                crypto_state: GroupCryptoState {
                    capability_id: None,
                    epoch: 0,
                    state_ref: None,
                },
                public_policy: None,
                media_state: GroupMediaState::Idle,
                bridge_mappings: vec![GroupBridgeMapping {
                    integration_id: integration_id.clone(),
                    external_group_id: b"tg-chat-999".to_vec(),
                }],
                replication_generation: 0,
                revision: 0,
            },
            &owner,
        )
        .expect("create group");

    let inbound_event = BridgeInboundEvent {
        scope: scope.clone(),
        integration_id: integration_id.clone(),
        external_event_id: b"tg-msg-1".to_vec(),
        external_conversation_id: b"tg-chat-999".to_vec(),
        external_actor_id: Some(b"tg-peer-999".to_vec()),
        capability: BridgeCapability::Text,
        payload: b"hello from personal telegram".to_vec(),
        occurred_at_unix_ms: 1_700_000_000_200,
    };
    let expected_msg_id =
        ucr_protocol::bridge_inbound_message_id(&inbound_event).expect("message id");
    let provider = StaticPersonalProvider {
        manifest: test_manifest("vendor.telegram.personal"),
        events: vec![inbound_event],
    };

    // Feature flag OFF -> must fail closed!
    let denied = runtime.dispatch_bridge_ingress_once_with_personal_enabled(
        &poller,
        &integration_id,
        &provider,
        "telegram",
        false,
    );
    assert!(
        denied.is_err(),
        "personal ingress must fail closed when feature flag is off"
    );

    // Feature flag ON -> succeeds for multi-device owner and external peer with no UCR account!
    let accepted = runtime
        .dispatch_bridge_ingress_once_with_personal_enabled(
            &poller,
            &integration_id,
            &provider,
            "telegram",
            true,
        )
        .expect("personal ingress dispatch");
    assert_eq!(accepted, Some(1));

    let contact = store
        .bridge_external_contact(&scope, &owner_id, &integration_id, b"tg-peer-999")
        .expect("load external contact")
        .expect("external contact recorded");
    assert_eq!(contact.external_peer_id, b"tg-peer-999");

    let msg = store
        .message(&scope, &expected_msg_id)
        .expect("load message")
        .expect("persisted message");
    assert_eq!(msg.content, b"hello from personal telegram");
    assert!(msg.crypto_metadata.is_none());
    assert!(msg.signature.is_none());
    assert!(
        msg.extensions.iter().any(|ext| {
            ext.name == BRIDGE_PROVENANCE_EXTENSION_NAME
                && ext.payload == BRIDGE_PROVENANCE_BRIDGED_EXTERNAL
        }),
        "persisted message must carry BridgedExternal provenance extension"
    );

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn rpc_bridge_driver_full_interactive_lifecycle_over_loopback_http_hmac() {
    let secret = b"0123456789abcdef0123456789abcdef".to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let observed_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let paths_clone = Arc::clone(&observed_paths);
    let secret_clone = secret.clone();

    let server = thread::spawn(move || {
        for _ in 0..11 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            let split = loop {
                let n = stream.read(&mut chunk).expect("read req");
                assert!(n > 0, "eof before header");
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
                assert!(n > 0, "eof before full body");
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
            let expected_sig = sign_driver_request(&secret_clone, method, &path, &ts, body)
                .expect("sign expected");
            assert_eq!(sig, expected_sig, "HMAC signature must match on {path}");
            paths_clone.lock().expect("lock").push(path.clone());

            let req_json: Value = serde_json::from_slice(body).expect("json");
            let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
            let resp_val = match path.as_str() {
                "/v1/driver/manifest" => json!({
                    "provider_id": "vendor.telegram.personal",
                    "sdk_min": [1, 0],
                    "sdk_max": [1, 0],
                    "protocol_min": [1, 0],
                    "protocol_max": [1, 0],
                    "capabilities": [1],
                    "permissions": [1, 3, 4],
                    "extensions": []
                }),
                "/v1/driver/auth/start" => json!({
                    "auth_state": "awaiting_phone",
                    "challenge_kind": 1,
                    "challenge_payload": "enter-phone",
                    "driver_session_blob_b64": b64(b"blob-step0")
                }),
                "/v1/driver/auth/submit" => {
                    let step = req_json["step"].as_u64().unwrap_or(0);
                    match step {
                        1 => json!({
                            "auth_state": "awaiting_otp",
                            "next_challenge": 3,
                            "challenge_payload": "otp-sent",
                            "driver_session_blob_b64": b64(b"blob-step1"),
                            "external_account_id_b64": null
                        }),
                        3 => json!({
                            "auth_state": "awaiting_2fa",
                            "next_challenge": 4,
                            "challenge_payload": "hint-2fa",
                            "driver_session_blob_b64": b64(b"blob-step2"),
                            "external_account_id_b64": null
                        }),
                        4 => json!({
                            "auth_state": "active",
                            "next_challenge": 0,
                            "challenge_payload": null,
                            "driver_session_blob_b64": b64(b"blob-active-mtproto"),
                            "external_account_id_b64": b64(b"tg-uid-777")
                        }),
                        _ => panic!("unexpected auth step {step}"),
                    }
                }
                "/v1/driver/session/status" => json!({
                    "auth_state": "active",
                    "external_account_id_b64": b64(b"tg-uid-777"),
                    "detail": "connected"
                }),
                "/v1/driver/dialogs/list" => json!({
                    "dialogs": [{
                        "external_conversation_id_b64": b64(b"tg-chat-42"),
                        "title": "Alice",
                        "is_group": false,
                        "last_activity_unix_ms": 1_700_000_001_000_i64
                    }],
                    "next_cursor_b64": null
                }),
                "/v1/driver/history/backfill" => json!({
                    "events": [{
                        "scope": req_json["scope"],
                        "integration_id": req_json["integration_id"],
                        "external_event_id_b64": b64(b"hist-1"),
                        "external_conversation_id_b64": b64(b"tg-chat-42"),
                        "external_actor_id_b64": b64(b"tg-peer-alice"),
                        "capability": 1,
                        "payload_b64": b64(b"older message"),
                        "occurred_at_unix_ms": 1_700_000_000_500_i64
                    }],
                    "next_cursor_b64": b64(b"hist-cursor-2")
                }),
                "/v1/driver/session/revoke" => json!({ "revoked": true }),
                other => panic!("unexpected path {other}"),
            };
            let resp_body = serde_json::to_vec(&resp_val).expect("serialize");
            let resp_sig =
                sign_driver_response(&secret_clone, 200, &sig, &resp_body).expect("sign resp");
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-UCR-Driver-Signature: {resp_sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            stream.write_all(http.as_bytes()).expect("write hdr");
            stream.write_all(&resp_body).expect("write body");
            stream.flush().expect("flush");
        }
    });

    let db_path = temp_db_path("rpc-lifecycle");
    let _ = ProductionRuntime::initialize_database(&db_path).expect("init db");
    let store = SqliteLocalStore::open(&db_path).expect("open store");
    let scope = test_scope();
    let owner_id = PrincipalId::from_opaque(oid("person-sergei"));
    let admin = ScopedPrincipal {
        scope: scope.clone(),
        principal: PrincipalRef {
            principal_id: PrincipalId::from_opaque(oid("svc-admin")),
            kind: PrincipalKind::ServiceAccount,
        },
    };
    grant(&store, &admin, BRIDGE_REGISTRATION_MANAGE_PERMISSION);
    let integration_id = IntegrationId::from_opaque(oid("integ-rpc-tg"));

    let driver = RpcBridgeProvider::new(
        "vendor.telegram.personal".to_owned(),
        RpcBridgeTransport::LoopbackTcp(addr),
        Zeroizing::new(secret),
    )
    .expect("rpc driver");

    BridgeRuntime::new(&store, &store)
        .register_personal(&admin, &integration_id, owner_id.clone(), &driver)
        .expect("register personal");

    let key = BridgeSessionWrappingKey::import([0x77_u8; 32]).expect("key");
    let supervisor = PersonalBridgeSessionSupervisor::new(key, 1).expect("supervisor");

    let wrong_driver = RpcBridgeProvider::new(
        "vendor.vk.personal".to_owned(),
        RpcBridgeTransport::LoopbackTcp(addr),
        Zeroizing::new(vec![0x42; 32]),
    )
    .expect("wrong provider");
    assert!(
        supervisor
            .start_auth(
                &store,
                &wrong_driver,
                &scope,
                &owner_id,
                &integration_id,
                None,
                1
            )
            .expect_err("wrong provider must fail before RPC")
            .contains("does not match registered provider")
    );

    let (s1, start_resp) = supervisor
        .start_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            Some(BridgeAuthChallengeKind::Phone),
            1_700_000_001_000,
        )
        .expect("auth.start");
    assert_eq!(s1.auth_state, BridgeAuthState::AwaitingPhone);
    assert_eq!(start_resp.challenge_kind, BridgeAuthChallengeKind::Phone);
    assert!(!s1.encrypted_session_blob.is_empty());

    let (s2, _) = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::Phone,
            "+79990001122".to_owned(),
            1_700_000_002_000,
        )
        .expect("submit phone");
    assert_eq!(s2.auth_state, BridgeAuthState::AwaitingOtp);

    // An expired OTP must not strand the owner in the old durable challenge state.
    let (restarted, _) = supervisor
        .start_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            Some(BridgeAuthChallengeKind::Phone),
            1_700_000_002_100,
        )
        .expect("restart expired OTP");
    assert_eq!(restarted.auth_state, BridgeAuthState::AwaitingPhone);
    assert!(restarted.generation > s2.generation);
    let (new_otp, _) = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::Phone,
            "+79990001122".to_owned(),
            1_700_000_002_200,
        )
        .expect("submit fresh phone challenge");
    assert_eq!(new_otp.auth_state, BridgeAuthState::AwaitingOtp);

    let (s3, _) = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::Otp,
            "12345".to_owned(),
            1_700_000_003_000,
        )
        .expect("submit otp");
    assert_eq!(s3.auth_state, BridgeAuthState::Awaiting2fa);

    let (s4, _) = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::TwoFactor,
            "my-2fa-pass".to_owned(),
            1_700_000_004_000,
        )
        .expect("submit 2fa");
    assert_eq!(s4.auth_state, BridgeAuthState::Active);
    assert_eq!(
        s4.external_account_id.as_deref(),
        Some(b"tg-uid-777".as_slice())
    );

    let (stored_opt, live_opt) = supervisor
        .session_status(&store, Some(&driver), &scope, &owner_id, &integration_id)
        .expect("session status");
    assert_eq!(
        stored_opt.expect("stored").auth_state,
        BridgeAuthState::Active
    );
    assert_eq!(live_opt.expect("live").auth_state, BridgeAuthState::Active);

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
    assert_eq!(dialogs.dialogs[0].title.as_deref(), Some("Alice"));

    let hist = driver
        .history_backfill(
            &BridgeHistoryBackfillRequest {
                scope: scope.clone(),
                integration_id: integration_id.clone(),
                external_conversation_id: b"tg-chat-42".to_vec(),
                cursor: None,
                limit: 10,
            },
            &owner_id,
            Some(b"blob-active-mtproto"),
        )
        .expect("history backfill");
    assert_eq!(hist.events.len(), 1);
    assert_eq!(hist.events[0].payload, b"older message");

    assert!(
        supervisor
            .session_status(
                &store,
                Some(&wrong_driver),
                &scope,
                &owner_id,
                &integration_id
            )
            .is_err()
    );
    assert!(
        supervisor
            .revoke_session(
                &store,
                None,
                &scope,
                &owner_id,
                &integration_id,
                1_700_000_005_000
            )
            .is_err()
    );

    // Administrative disable must block all live uses, without preventing credential revocation.
    store
        .transition_bridge_registration(
            &scope,
            &integration_id,
            1,
            BridgeRegistrationState::Disabled,
        )
        .expect("disable registration");
    assert!(
        supervisor
            .list_dialogs(
                &store,
                &driver,
                &scope,
                &owner_id,
                &integration_id,
                None,
                20
            )
            .expect_err("disabled registration cannot list")
            .contains("registration is not active")
    );
    assert!(
        supervisor
            .start_auth(&store, &driver, &scope, &owner_id, &integration_id, None, 1)
            .expect_err("disabled registration cannot start")
            .contains("registration is not active")
    );
    assert!(
        supervisor
            .submit_auth(
                &store,
                &driver,
                &scope,
                &owner_id,
                &integration_id,
                BridgeAuthChallengeKind::Otp,
                "12345".to_owned(),
                1,
            )
            .expect_err("disabled registration cannot submit")
            .contains("registration is not active")
    );
    assert!(
        supervisor
            .hydrate_driver_session(&store, &driver, &scope, &owner_id, &integration_id)
            .expect_err("disabled registration cannot hydrate")
            .contains("registration is not active")
    );
    store
        .transition_bridge_registration(
            &scope,
            &integration_id,
            2,
            BridgeRegistrationState::Revoked,
        )
        .expect("revoke registration");
    assert!(
        supervisor
            .session_status(&store, Some(&driver), &scope, &owner_id, &integration_id)
            .expect_err("revoked registration cannot query live status")
            .contains("registration is not active")
    );

    let revoked = supervisor
        .revoke_session(
            &store,
            Some(&driver),
            &scope,
            &owner_id,
            &integration_id,
            1_700_000_005_000,
        )
        .expect("revoke session");
    assert_eq!(revoked.auth_state, BridgeAuthState::Revoked);
    assert!(revoked.encrypted_session_blob.is_empty());

    server.join().expect("mock server thread");
    assert_eq!(observed_paths.lock().expect("lock").len(), 11);

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));
}

/// Bot path: an external sender bound to a UCR person is imported regardless of how many active
/// devices that person has, and the imported message never names one of those devices. An
/// unbound (unknown) sender is still rejected and no account is created for it.
#[test]
#[allow(clippy::too_many_lines)]
fn bot_ingress_imports_bound_sender_with_several_devices_without_attributing_a_device() {
    use ucr_core::ExternalIdentityBindingStore as _;
    use ucr_model::ExternalIdentityBinding;
    let db_path = temp_db_path("bot-ingress-multidevice");
    let _ = ProductionRuntime::initialize_database(&db_path).expect("init db");
    let runtime = ProductionRuntime::open_existing(&db_path).expect("open runtime");
    let store = SqliteLocalStore::open(&db_path).expect("open store");

    let scope = test_scope();
    let sender_id = PrincipalId::from_opaque(oid("person-bot-peer"));
    let sender = ScopedPrincipal {
        scope: scope.clone(),
        principal: PrincipalRef {
            principal_id: sender_id.clone(),
            kind: PrincipalKind::Person,
        },
    };
    let poller = ScopedPrincipal {
        scope: scope.clone(),
        principal: PrincipalRef {
            principal_id: PrincipalId::from_opaque(oid("svc-bot-poller")),
            kind: PrincipalKind::ServiceAccount,
        },
    };
    let integration_id = IntegrationId::from_opaque(oid("integ-tg-bot-1"));

    let identity_id = IdentityId::from_opaque(oid("id-bot-peer"));
    store
        .persist_identity(&IdentityRecord {
            scope: scope.clone(),
            identity_id: identity_id.clone(),
            evidence: IdentityEvidence::ExternalProviderVerified,
            ownership: IdentityOwnership::PlatformManaged,
            expires_at_unix_ms: None,
        })
        .expect("install external identity");
    store
        .persist_principal_identity_binding(&PrincipalIdentityBinding {
            scope: scope.clone(),
            principal: sender.principal.clone(),
            identity_id: identity_id.clone(),
        })
        .expect("bind principal to identity");
    let device_ids: Vec<DeviceId> = ["dev-bot-desktop", "dev-bot-phone", "dev-bot-tablet"]
        .iter()
        .map(|dev| DeviceId::from_opaque(oid(dev)))
        .collect();
    for device_id in &device_ids {
        store
            .register_device(
                &scope,
                &DeviceDescriptor {
                    device_id: device_id.clone(),
                    identity_id: identity_id.clone(),
                    state: DeviceLifecycleState::Active,
                },
            )
            .expect("install device");
    }
    store
        .persist_external_identity_binding(&ExternalIdentityBinding {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            external_namespace: "vendor.telegram".to_owned(),
            external_entity_id: b"tg-user-777".to_vec(),
            identity_id: identity_id.clone(),
        })
        .expect("bind external sender");

    for perm in [
        BRIDGE_EVENTS_READ_PERMISSION,
        BRIDGE_REGISTRATION_READ_PERMISSION,
        EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
        IDENTITY_READ_PERMISSION,
        DEVICE_READ_PERMISSION,
    ] {
        grant(&store, &poller, perm);
    }
    for perm in [
        BRIDGE_EVENTS_READ_PERMISSION,
        GROUP_READ_PERMISSION,
        MESSAGE_WRITE_PERMISSION,
        BRIDGE_INGRESS_AUTHOR_PERMISSION,
    ] {
        grant(&store, &sender, perm);
    }

    store
        .install_bridge_registration(&BridgeRegistration {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            manifest: test_manifest("vendor.telegram.bot"),
            state: BridgeRegistrationState::Active,
            generation: 1,
            account_mode: AccountMode::Bot,
            owner_principal_id: None,
        })
        .expect("install bot registration");

    let conversation = ConversationRef {
        conversation_id: ConversationId::from_opaque(oid("conv-bot-dm")),
        kind: ConversationKind::PrivateGroup,
    };
    store
        .create_group(
            &ConversationRecord {
                scope: scope.clone(),
                conversation: conversation.clone(),
                parent_conversation_id: None,
            },
            &GroupRecord {
                scope: scope.clone(),
                group_id: GroupId::from_opaque(oid("grp-bot-dm")),
                conversation: conversation.clone(),
                ownership: GroupOwnership::PersonOwned(sender.principal.clone()),
                history_policy: GroupHistoryPolicy::FullHistory,
                delivery_policy: DeliveryPolicy::Durable,
                crypto_state: GroupCryptoState {
                    capability_id: None,
                    epoch: 0,
                    state_ref: None,
                },
                public_policy: None,
                media_state: GroupMediaState::Idle,
                bridge_mappings: vec![GroupBridgeMapping {
                    integration_id: integration_id.clone(),
                    external_group_id: b"tg-bot-chat-777".to_vec(),
                }],
                replication_generation: 0,
                revision: 0,
            },
            &sender,
        )
        .expect("create group");

    let bound_event = BridgeInboundEvent {
        scope: scope.clone(),
        integration_id: integration_id.clone(),
        external_event_id: b"tg-bot-msg-1".to_vec(),
        external_conversation_id: b"tg-bot-chat-777".to_vec(),
        external_actor_id: Some(b"tg-user-777".to_vec()),
        capability: BridgeCapability::Text,
        payload: b"hello from bound sender with three devices".to_vec(),
        occurred_at_unix_ms: 1_700_000_000_300,
    };
    let expected_msg_id =
        ucr_protocol::bridge_inbound_message_id(&bound_event).expect("message id");
    let provider = StaticPersonalProvider {
        manifest: test_manifest("vendor.telegram.bot"),
        events: vec![bound_event],
    };
    let accepted = runtime
        .dispatch_bridge_ingress_once(&poller, &integration_id, &provider, "vendor.telegram")
        .expect("bot ingress dispatch");
    assert_eq!(
        accepted,
        Some(1),
        "bound sender with 3 devices must be imported"
    );

    let msg = store
        .message(&scope, &expected_msg_id)
        .expect("load message")
        .expect("persisted message");
    assert_eq!(msg.author.actor_id.as_opaque(), sender_id.as_opaque());
    assert_eq!(
        msg.author_device.device_id,
        ucr_protocol::bridge_external_device_id(&integration_id),
        "external message must not be attributed to a UCR device"
    );
    assert_eq!(
        msg.author_device.identity_id,
        ucr_protocol::bridge_external_identity_id(&integration_id)
    );
    assert!(!device_ids.contains(&msg.author_device.device_id));
    assert!(msg.signature.is_none());

    let _ = std::fs::remove_file(&db_path);
}

/// Bot path: an unknown external sender without an explicit binding is still rejected, even
/// though device count no longer matters.
#[test]
#[allow(clippy::too_many_lines)]
fn bot_ingress_still_rejects_unknown_sender_without_binding() {
    let db_path = temp_db_path("bot-ingress-unknown");
    let _ = ProductionRuntime::initialize_database(&db_path).expect("init db");
    let runtime = ProductionRuntime::open_existing(&db_path).expect("open runtime");
    let store = SqliteLocalStore::open(&db_path).expect("open store");
    let scope = test_scope();
    let poller = ScopedPrincipal {
        scope: scope.clone(),
        principal: PrincipalRef {
            principal_id: PrincipalId::from_opaque(oid("svc-bot-poller")),
            kind: PrincipalKind::ServiceAccount,
        },
    };
    let integration_id = IntegrationId::from_opaque(oid("integ-tg-bot-2"));
    for perm in [
        BRIDGE_EVENTS_READ_PERMISSION,
        BRIDGE_REGISTRATION_READ_PERMISSION,
        EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
        IDENTITY_READ_PERMISSION,
        DEVICE_READ_PERMISSION,
    ] {
        grant(&store, &poller, perm);
    }
    store
        .install_bridge_registration(&BridgeRegistration {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            manifest: test_manifest("vendor.telegram.bot"),
            state: BridgeRegistrationState::Active,
            generation: 1,
            account_mode: AccountMode::Bot,
            owner_principal_id: None,
        })
        .expect("install bot registration");
    let unknown_event = BridgeInboundEvent {
        scope: scope.clone(),
        integration_id: integration_id.clone(),
        external_event_id: b"tg-bot-msg-unknown".to_vec(),
        external_conversation_id: b"tg-bot-chat-unknown".to_vec(),
        external_actor_id: Some(b"tg-user-unknown".to_vec()),
        capability: BridgeCapability::Text,
        payload: b"hello from stranger".to_vec(),
        occurred_at_unix_ms: 1_700_000_000_400,
    };
    let expected_msg_id =
        ucr_protocol::bridge_inbound_message_id(&unknown_event).expect("message id");
    let provider = StaticPersonalProvider {
        manifest: test_manifest("vendor.telegram.bot"),
        events: vec![unknown_event],
    };
    let result = runtime.dispatch_bridge_ingress_once(
        &poller,
        &integration_id,
        &provider,
        "vendor.telegram",
    );
    assert!(
        result.is_err(),
        "unknown sender must fail closed: {result:?}"
    );
    assert!(
        store
            .message(&scope, &expected_msg_id)
            .expect("load")
            .is_none()
    );
    let _ = std::fs::remove_file(&db_path);
}
