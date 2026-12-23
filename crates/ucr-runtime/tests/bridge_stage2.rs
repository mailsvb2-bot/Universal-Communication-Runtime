#![forbid(unsafe_code)]

use std::{
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::sync::oneshot;
use ucr_bridge::{BridgeError, BridgeRuntime};
use ucr_bridge_telegram_personal::{
    backend::{
        AuthorizedSession, BackendDialogPage, BackendDialogSummary, BackendError, BackendEventPage,
        BackendMessageEvent, BackendSessionStatus, BoxFuture, CodeRequestResult, CodeSignInOutcome,
        QrPollOutcome, QrStartResult, TelegramBackend,
    },
    config::{ListenEndpoint, TelegramDriverConfig},
    server::run_local_server,
};
use ucr_core::{BridgeAccountSessionStore, GroupStore, MessageStore, PermissionGrantStore};
use ucr_crypto::BridgeSessionWrappingKey;
use ucr_model::{
    BridgeAuthChallengeKind, BridgeAuthState, BridgeCapability, ConversationId, ConversationKind,
    ConversationRecord, ConversationRef, DeliveryPolicy, GroupCryptoState, GroupHistoryPolicy,
    GroupId, GroupMediaState, GroupOwnership, GroupRecord, IntegrationId, NamespaceId, OpaqueId,
    PermissionGrant, PrincipalId, PrincipalKind, PrincipalRef, ScopedPrincipal, TenantId,
    TenantScope,
};
use ucr_protocol::{
    BRIDGE_EVENTS_READ_PERMISSION, BRIDGE_EXECUTE_PERMISSION, BRIDGE_INGRESS_AUTHOR_PERMISSION,
    BRIDGE_PROVENANCE_BRIDGED_EXTERNAL, BRIDGE_PROVENANCE_EXTENSION_NAME,
    BRIDGE_REGISTRATION_MANAGE_PERMISSION, BRIDGE_REGISTRATION_READ_PERMISSION,
    DEVICE_READ_PERMISSION, EXTERNAL_IDENTITY_BINDING_READ_PERMISSION, GROUP_MANAGE_PERMISSION,
    GROUP_READ_PERMISSION, IDENTITY_READ_PERMISSION, MESSAGE_WRITE_PERMISSION,
    bridge_external_actor_id, bridge_external_device_id, bridge_external_identity_id,
    bridge_inbound_message_id,
};
use ucr_runtime::{
    ProductionRuntime,
    bridge_rpc::{RpcBridgeProvider, RpcBridgeTransport},
    bridge_supervisor::PersonalBridgeSessionSupervisor,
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
        "ucr-stage2-{label}-{}-{nanos}.sqlite",
        std::process::id()
    ))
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

#[derive(Default)]
struct E2eFakeTelegramBackend {
    sent_texts: std::sync::Mutex<Vec<String>>,
    polled: AtomicUsize,
}

impl TelegramBackend for E2eFakeTelegramBackend {
    fn start_qr_login<'a>(
        &'a self,
        _pending_key: &'a str,
    ) -> BoxFuture<'a, Result<QrStartResult, BackendError>> {
        Box::pin(async {
            Ok(QrStartResult {
                qr_uri: "tg://login?token=relogin-qr".to_owned(),
                session_blob: Zeroizing::new(b"qr-pending".to_vec()),
            })
        })
    }

    fn poll_qr_login<'a>(
        &'a self,
        _pending_key: &'a str,
        _session_blob: &'a [u8],
    ) -> BoxFuture<'a, Result<QrPollOutcome, BackendError>> {
        Box::pin(async {
            Ok(QrPollOutcome::Authorized {
                external_account_id: b"tg-relogin-77".to_vec(),
                session_blob: Zeroizing::new(b"authorized-qr-blob".to_vec()),
            })
        })
    }

    fn request_login_code<'a>(
        &'a self,
        _pending_key: &'a str,
        _phone: &'a str,
    ) -> BoxFuture<'a, Result<CodeRequestResult, BackendError>> {
        Box::pin(async {
            Ok(CodeRequestResult {
                session_blob: Zeroizing::new(b"otp-pending".to_vec()),
            })
        })
    }

    fn sign_in_code<'a>(
        &'a self,
        _pending_key: &'a str,
        _session_blob: &'a [u8],
        _code: &'a str,
    ) -> BoxFuture<'a, Result<CodeSignInOutcome, BackendError>> {
        Box::pin(async {
            Ok(CodeSignInOutcome::PasswordRequired {
                hint: Some("hint-2fa".to_owned()),
                session_blob: Zeroizing::new(b"2fa-pending".to_vec()),
            })
        })
    }

    fn check_password<'a>(
        &'a self,
        _pending_key: &'a str,
        _session_blob: &'a [u8],
        _password: &'a str,
    ) -> BoxFuture<'a, Result<AuthorizedSession, BackendError>> {
        Box::pin(async {
            Ok(AuthorizedSession {
                external_account_id: b"tg-owner-900".to_vec(),
                session_blob: Zeroizing::new(b"authorized-secret-mtproto-blob".to_vec()),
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
                external_account_id: ok.then(|| b"tg-owner-900".to_vec()),
                detail: Some("active-mock".to_owned()),
            })
        })
    }

    fn session_revoke<'a>(
        &'a self,
        _pending_key: &'a str,
        _session_blob: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async { Ok(()) })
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
                    external_conversation_id: b"tg:user:4242".to_vec(),
                    title: Some("Bob Telegram".to_owned()),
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
        _external_conversation_id: &'a [u8],
        _cursor: Option<&'a [u8]>,
        _limit: usize,
    ) -> BoxFuture<'a, Result<BackendEventPage, BackendError>> {
        Box::pin(async {
            Ok(BackendEventPage {
                events: vec![],
                next_cursor: None,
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
            let n = self.polled.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(BackendEventPage {
                    events: vec![BackendMessageEvent {
                        external_event_id: b"tg:msg:4242:10".to_vec(),
                        external_conversation_id: b"tg:user:4242".to_vec(),
                        external_actor_id: Some(b"tg:user:4242".to_vec()),
                        text: "Hello from Telegram Bob".to_owned(),
                        occurred_at_unix_ms: 1_700_000_000_500,
                        attachments: vec![],
                    }],
                    next_cursor: Some(b"cur-10".to_vec()),
                })
            } else {
                Ok(BackendEventPage {
                    events: vec![],
                    next_cursor: Some(b"cur-10".to_vec()),
                })
            }
        })
    }

    fn send_text<'a>(
        &'a self,
        _session_blob: &'a [u8],
        _external_target: &'a [u8],
        text: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, BackendError>> {
        let text = text.to_owned();
        Box::pin(async move {
            self.sent_texts.lock().expect("lock").push(text);
            Ok(b"tg:msg:4242:11".to_vec())
        })
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn personal_telegram_sidecar_e2e_overlay_bind_honest_authorship_outbound_idempotency_and_loop_guard()
 {
    // Pick a free loopback port and spawn the real DriverService sidecar on a background tokio runtime.
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let addr = probe.local_addr().expect("local addr");
    drop(probe);

    let secret = b"stage2-hmac-secret-32-bytes-long!".to_vec();
    let backend = Arc::new(E2eFakeTelegramBackend::default());
    let backend_for_server = Arc::clone(&backend);
    let cfg = TelegramDriverConfig {
        enabled: true,
        provider_id: "vendor.telegram.personal".to_owned(),
        listen_endpoint: ListenEndpoint::LoopbackTcp(addr),
        hmac_secret: Zeroizing::new(secret.clone()),
        api_id: 99999,
        api_hash: Zeroizing::new("test-api-hash".to_owned()),
        request_timeout: Duration::from_secs(5),
        max_clock_skew_ms: 300_000,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle =
        rt.spawn(async move { run_local_server(&cfg, backend_for_server, shutdown_rx).await });

    // Wait briefly for loopback listener to come up.
    for _ in 0..50 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let db_path = temp_db_path("e2e");
    let _ = ProductionRuntime::initialize_database(&db_path).expect("init db");
    let store = SqliteLocalStore::open(&db_path).expect("open sqlite");

    let scope = TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-s2")),
        namespace_id: Some(NamespaceId::from_opaque(oid("ns-s2"))),
    };
    let owner_id = PrincipalId::from_opaque(oid("user-sergei"));
    let owner = ScopedPrincipal {
        scope: scope.clone(),
        principal: PrincipalRef {
            principal_id: owner_id.clone(),
            kind: PrincipalKind::Person,
        },
    };
    let integration_id = IntegrationId::from_opaque(oid("tg-personal-1"));

    for perm in [
        BRIDGE_REGISTRATION_MANAGE_PERMISSION,
        BRIDGE_REGISTRATION_READ_PERMISSION,
        BRIDGE_EVENTS_READ_PERMISSION,
        BRIDGE_EXECUTE_PERMISSION,
        BRIDGE_INGRESS_AUTHOR_PERMISSION,
        EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
        IDENTITY_READ_PERMISSION,
        DEVICE_READ_PERMISSION,
        GROUP_MANAGE_PERMISSION,
        GROUP_READ_PERMISSION,
        MESSAGE_WRITE_PERMISSION,
    ] {
        grant(&store, &owner, perm);
    }

    let driver = RpcBridgeProvider::new(
        "vendor.telegram.personal".to_owned(),
        RpcBridgeTransport::LoopbackTcp(addr),
        Zeroizing::new(secret),
    )
    .expect("rpc driver");

    // Register personal integration via BridgeRuntime::register_personal
    BridgeRuntime::new(&store, &store)
        .register_personal(&owner, &integration_id, owner_id.clone(), &driver)
        .expect("register personal telegram integration");

    // Create canonical non-E2EE overlay group
    let group_id = GroupId::from_opaque(oid("group-tg-bob"));
    let conversation = ConversationRef {
        conversation_id: ConversationId::from_opaque(oid("conv-tg-bob")),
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
                group_id: group_id.clone(),
                conversation,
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
                bridge_mappings: vec![],
                replication_generation: 0,
                revision: 0,
            },
            &owner,
        )
        .expect("create overlay group");

    let supervisor = PersonalBridgeSessionSupervisor::new(
        BridgeSessionWrappingKey::import([0x77_u8; 32]).expect("key"),
        1,
    )
    .expect("supervisor");

    // 1. Phone -> OTP -> 2FA -> Active
    let (s, _) = supervisor
        .start_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            Some(BridgeAuthChallengeKind::Phone),
            1_700_000_000_001,
        )
        .expect("start phone auth");
    assert_eq!(s.auth_state, BridgeAuthState::AwaitingPhone);

    let (s, _) = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::Phone,
            "+79001234567".to_owned(),
            1_700_000_000_002,
        )
        .expect("submit phone");
    assert_eq!(s.auth_state, BridgeAuthState::AwaitingOtp);

    let (s, resp_2fa) = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::Otp,
            "12345".to_owned(),
            1_700_000_000_003,
        )
        .expect("submit otp");
    assert_eq!(s.auth_state, BridgeAuthState::Awaiting2fa);
    assert_eq!(resp_2fa.challenge_payload.as_deref(), Some("hint-2fa"));

    let (s, _) = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::TwoFactor,
            "secret-2fa".to_owned(),
            1_700_000_000_004,
        )
        .expect("submit 2fa");
    assert_eq!(s.auth_state, BridgeAuthState::Active);

    // Verify SQLite stores encrypted blob, NOT plaintext
    let stored = store
        .bridge_account_session(&scope, &owner_id, &integration_id)
        .expect("load session")
        .expect("session exists");
    assert!(
        !stored
            .encrypted_session_blob
            .windows(b"authorized-secret".len())
            .any(|w| w == b"authorized-secret")
    );

    // 2. List dialogs & bind external dialog to canonical ucr-overlay group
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
    let ext_conv_id = dialogs.dialogs[0].external_conversation_id.clone();

    PersonalBridgeSessionSupervisor::bind_personal_dialog(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &group_id,
        ext_conv_id.clone(),
    )
    .expect("bind dialog in ucr-overlay");

    // 3. Canonical lease-guarded ingress poll
    let ingested = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll personal ingress");
    assert_eq!(ingested, Some(1));

    // 4. Verify honest external authorship (no fake owner authorship, no arbitrary owner device!)
    let expected_event = ucr_model::BridgeInboundEvent {
        scope: scope.clone(),
        integration_id: integration_id.clone(),
        external_event_id: b"tg:msg:4242:10".to_vec(),
        external_conversation_id: ext_conv_id.clone(),
        external_actor_id: Some(b"tg:user:4242".to_vec()),
        capability: BridgeCapability::Text,
        payload: b"Hello from Telegram Bob".to_vec(),
        occurred_at_unix_ms: 1_700_000_000_500,
    };
    let expected_msg_id = bridge_inbound_message_id(&expected_event).expect("msg id");
    let persisted_msg = store
        .message(&scope, &expected_msg_id)
        .expect("read message")
        .expect("message persisted");

    assert_ne!(
        persisted_msg.author.actor_id.as_opaque().as_str(),
        owner_id.as_opaque().as_str()
    );
    assert_eq!(
        persisted_msg.author.actor_id,
        bridge_external_actor_id(&integration_id, Some(b"tg:user:4242"))
    );
    assert_eq!(persisted_msg.author.on_behalf_of, None);
    assert_eq!(
        persisted_msg.author_device.device_id,
        bridge_external_device_id(&integration_id)
    );
    assert_eq!(
        persisted_msg.author_device.identity_id,
        bridge_external_identity_id(&integration_id)
    );
    assert!(persisted_msg.crypto_metadata.is_none());
    assert!(persisted_msg.signature.is_none());
    assert!(persisted_msg.extensions.iter().any(|ext| {
        ext.name == BRIDGE_PROVENANCE_EXTENSION_NAME
            && ext.payload == BRIDGE_PROVENANCE_BRIDGED_EXTERNAL
    }));

    // 5. Loop & cross-channel echo protection
    assert!(ProductionRuntime::should_skip_bridge_outbound_for_loop(
        &persisted_msg,
        &integration_id
    ));
    let other_integration = IntegrationId::from_opaque(oid("vk-personal-2"));
    assert!(ProductionRuntime::should_skip_bridge_outbound_for_loop(
        &persisted_msg,
        &other_integration
    ));

    let loop_err = ProductionRuntime::dispatch_personal_bridge_outbound_text_with_flag(
        &store,
        &owner,
        &integration_id,
        &driver,
        &ext_conv_id,
        "Should never echo",
        "idem-loop-1",
        Some(&expected_msg_id),
        None,
        true,
    );
    assert!(matches!(
        loop_err,
        Err(BridgeError::ExternalBridgeForbidden)
    ));

    // 6. Feature flag off fails closed
    let disabled_err = ProductionRuntime::dispatch_personal_bridge_outbound_text_with_flag(
        &store,
        &owner,
        &integration_id,
        &driver,
        &ext_conv_id,
        "Blocked when disabled",
        "idem-disabled-1",
        None,
        None,
        false,
    );
    assert!(matches!(
        disabled_err,
        Err(BridgeError::ExternalBridgeForbidden)
    ));

    // 7. Outbound reply via BridgeRuntime::execute + bridge_actions idempotency
    let first = supervisor
        .send_personal_text(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            &ext_conv_id,
            "Hi Bob from PetrelLink!",
            "idem-reply-1",
            None,
            None,
        )
        .expect("send personal reply");
    assert!(!first.replayed);
    assert_eq!(backend.sent_texts.lock().expect("lock").len(), 1);

    let second = supervisor
        .send_personal_text(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            &ext_conv_id,
            "Hi Bob from PetrelLink!",
            "idem-reply-1",
            None,
            None,
        )
        .expect("idempotent replay");
    assert!(second.replayed);
    assert_eq!(backend.sent_texts.lock().expect("lock").len(), 1);

    // 8. Revoke & QR re-login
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
    assert!(
        supervisor
            .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
            .is_err()
    );

    let (re_qr, _) = supervisor
        .start_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            Some(BridgeAuthChallengeKind::Qr),
            1_700_000_001_100,
        )
        .expect("re-login qr start");
    assert_eq!(re_qr.auth_state, BridgeAuthState::AwaitingQr);
    let (re_active, _) = supervisor
        .submit_auth(
            &store,
            &driver,
            &scope,
            &owner_id,
            &integration_id,
            BridgeAuthChallengeKind::Qr,
            String::new(),
            1_700_000_001_200,
        )
        .expect("re-login qr confirm");
    assert_eq!(re_active.auth_state, BridgeAuthState::Active);

    let _ = shutdown_tx.send(());
    let _ = rt.block_on(server_handle);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
#[allow(clippy::too_many_lines)]
fn personal_outbound_crash_window_imports_echo_and_phone_repeats_without_content_binding() {
    use std::sync::Mutex;
    use ucr_bridge::{
        BridgeDriver, BridgeProvider, BridgeProviderFailure, BridgeProviderFailureKind,
    };
    use ucr_core::{BridgeAccountSessionStore as _, BridgeRegistrationStore as _};
    use ucr_model::{
        BridgeAction, BridgeDataPermission, BridgeEventCursor, BridgeEventPage, BridgeInboundEvent,
        BridgeProviderAcceptance, BridgeProviderManifest, ProtocolVersion,
    };

    #[derive(Debug)]
    struct CrashWindowDriver {
        manifest: BridgeProviderManifest,
        fail_send: Mutex<bool>,
        queued_events: Mutex<Vec<BridgeInboundEvent>>,
    }

    impl BridgeProvider for CrashWindowDriver {
        fn manifest(&self) -> BridgeProviderManifest {
            self.manifest.clone()
        }
        fn execute(
            &self,
            _action: &BridgeAction,
        ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
            if *self.fail_send.lock().unwrap() {
                return Err(BridgeProviderFailure::AcceptanceUnknown(
                    BridgeProviderFailureKind::Unavailable,
                ));
            }
            Ok(BridgeProviderAcceptance {
                external_message_id: Some(b"tg:msg:4242:999".to_vec()),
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
            let mut q = self.queued_events.lock().unwrap();
            let events = std::mem::take(&mut *q);
            let next_idx = cursor
                .and_then(|c| std::str::from_utf8(&c.token).ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                + events.len() as u64;
            Ok(BridgeEventPage {
                events,
                next_cursor: Some(BridgeEventCursor {
                    token: next_idx.to_string().into_bytes(),
                }),
            })
        }
    }

    impl BridgeDriver for CrashWindowDriver {
        fn session_status(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            _owner_principal_id: &PrincipalId,
            _driver_session_blob: Option<&[u8]>,
        ) -> Result<ucr_model::BridgeSessionStatus, BridgeProviderFailure> {
            Ok(ucr_model::BridgeSessionStatus {
                auth_state: BridgeAuthState::Active,
                external_account_id: Some(b"tg:user:100".to_vec()),
                detail: None,
            })
        }
    }

    let db_path = std::env::temp_dir().join(format!(
        "ucr-stage4-crash-window-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);
    let store = SqliteLocalStore::open(&db_path).expect("open store");
    let scope = TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-cw")),
        namespace_id: None,
    };
    let owner_id = PrincipalId::from_opaque(oid("person-cw"));
    let integration_id = IntegrationId::from_opaque(oid("tg-cw-1"));
    let manifest = BridgeProviderManifest {
        provider_id: "vendor.telegram.personal".to_owned(),
        sdk_min: ProtocolVersion { major: 1, minor: 0 },
        sdk_max: ProtocolVersion { major: 1, minor: 0 },
        protocol_min: ProtocolVersion { major: 1, minor: 0 },
        protocol_max: ProtocolVersion { major: 1, minor: 0 },
        capabilities: vec![BridgeCapability::Text, BridgeCapability::Group],
        permissions: vec![
            BridgeDataPermission::MessageContent,
            BridgeDataPermission::ExternalIdentityReferences,
            BridgeDataPermission::InboundEvents,
        ],
        extensions: vec![],
    };
    let registration = ucr_model::BridgeRegistration {
        scope: scope.clone(),
        integration_id: integration_id.clone(),
        manifest: manifest.clone(),
        state: ucr_model::BridgeRegistrationState::Active,
        generation: 1,
        account_mode: ucr_model::AccountMode::Personal,
        owner_principal_id: Some(owner_id.clone()),
    };
    store
        .install_bridge_registration(&registration)
        .expect("install reg");
    let supervisor = PersonalBridgeSessionSupervisor::new(
        BridgeSessionWrappingKey::import([0x5a; 32]).expect("key"),
        1,
    )
    .expect("supervisor");
    let session = ucr_model::BridgeAccountSession {
        scope: scope.clone(),
        owner_principal_id: owner_id.clone(),
        integration_id: integration_id.clone(),
        account_mode: ucr_model::AccountMode::Personal,
        auth_state: BridgeAuthState::Active,
        key_version: 1,
        encrypted_session_blob: vec![],
        external_account_id: Some(b"tg:user:100".to_vec()),
        updated_at_unix_ms: 1_700_000_000_000,
        generation: 1,
    };
    store
        .upsert_bridge_account_session(&session, None)
        .expect("upsert session");

    let ext_conv_id = b"tg:peer:user:4242".to_vec();
    let group_id = PersonalBridgeSessionSupervisor::ensure_personal_dialog_binding(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &ext_conv_id,
    )
    .expect("bind dialog");
    let conv_id = ConversationId::from_opaque(group_id.as_opaque().clone());

    let driver = CrashWindowDriver {
        manifest,
        fail_send: Mutex::new(true),
        queued_events: Mutex::new(vec![]),
    };

    // 1. Outbound send crashes / times out after provider accepted -> AcceptanceUnknown!
    let send_err = supervisor.send_personal_text(
        &store,
        &driver,
        &scope,
        &owner_id,
        &integration_id,
        &ext_conv_id,
        "ok",
        "idem-cw-1",
        None,
        None,
    );
    assert!(send_err.is_err(), "simulated crash window returns error");

    let before_msgs = store
        .conversation_messages(&scope, &conv_id, None, 50)
        .expect("list msgs");
    assert_eq!(before_msgs.len(), 1, "canonical owner message exists");

    // 2. Provider echoes back the accepted message with its external_event_id.
    let echo_at = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("millis");
    driver
        .queued_events
        .lock()
        .unwrap()
        .push(BridgeInboundEvent {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            external_event_id: b"tg:msg:4242:777".to_vec(),
            external_conversation_id: ext_conv_id.clone(),
            external_actor_id: Some(ucr_model::PERSONAL_BRIDGE_OWNER_OUTGOING_ACTOR.to_vec()),
            capability: BridgeCapability::Text,
            payload: b"ok".to_vec(),
            occurred_at_unix_ms: echo_at,
        });
    let _ = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll echo");

    let after_echo_msgs = store
        .conversation_messages(&scope, &conv_id, None, 50)
        .expect("list msgs after echo");
    assert_eq!(
        after_echo_msgs.len(),
        2,
        "crash-window echo without a recorded provider id must be imported rather than bound by content"
    );
    assert!(
        !store
            .bridge_action_accepted_external_message(&scope, &integration_id, b"tg:msg:4242:777")
            .expect("accepted lookup"),
        "unresolved action must not bind an echo solely by matching text or attachments"
    );

    // 3. A second identical text "ok" sent directly from the owner's phone MUST NOT be suppressed!
    driver
        .queued_events
        .lock()
        .unwrap()
        .push(BridgeInboundEvent {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            external_event_id: b"tg:msg:4242:778".to_vec(),
            external_conversation_id: ext_conv_id.clone(),
            external_actor_id: Some(ucr_model::PERSONAL_BRIDGE_OWNER_OUTGOING_ACTOR.to_vec()),
            capability: BridgeCapability::Text,
            payload: b"ok".to_vec(),
            occurred_at_unix_ms: echo_at + 100,
        });
    let _ = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll phone message");

    let after_phone_msgs = store
        .conversation_messages(&scope, &conv_id, None, 50)
        .expect("list msgs after phone");
    assert_eq!(
        after_phone_msgs.len(),
        3,
        "genuine phone-sent identical text after a crash-window echo must be imported"
    );

    let _ = std::fs::remove_file(&db_path);
}

#[test]
#[allow(clippy::too_many_lines)]
fn personal_outbound_crash_window_does_not_match_same_text_in_another_dialog() {
    use std::sync::Mutex;
    use ucr_bridge::{
        BridgeDriver, BridgeProvider, BridgeProviderFailure, BridgeProviderFailureKind,
    };
    use ucr_core::{BridgeAccountSessionStore as _, BridgeRegistrationStore as _};
    use ucr_model::{
        BridgeAction, BridgeDataPermission, BridgeEventCursor, BridgeEventPage, BridgeInboundEvent,
        BridgeProviderAcceptance, BridgeProviderManifest, ProtocolVersion,
    };

    #[derive(Debug)]
    struct CrashWindowDriver {
        manifest: BridgeProviderManifest,
        queued_events: Mutex<Vec<BridgeInboundEvent>>,
    }

    impl BridgeProvider for CrashWindowDriver {
        fn manifest(&self) -> BridgeProviderManifest {
            self.manifest.clone()
        }
        fn execute(
            &self,
            _action: &BridgeAction,
        ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
            Err(BridgeProviderFailure::AcceptanceUnknown(
                BridgeProviderFailureKind::Unavailable,
            ))
        }
        fn poll_events(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            cursor: Option<&BridgeEventCursor>,
            _limit: usize,
        ) -> Result<BridgeEventPage, BridgeProviderFailure> {
            let mut q = self.queued_events.lock().unwrap();
            let events = std::mem::take(&mut *q);
            let next_idx = cursor
                .and_then(|c| std::str::from_utf8(&c.token).ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                + events.len() as u64;
            Ok(BridgeEventPage {
                events,
                next_cursor: Some(BridgeEventCursor {
                    token: next_idx.to_string().into_bytes(),
                }),
            })
        }
    }

    impl BridgeDriver for CrashWindowDriver {
        fn session_status(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            _owner_principal_id: &PrincipalId,
            _driver_session_blob: Option<&[u8]>,
        ) -> Result<ucr_model::BridgeSessionStatus, BridgeProviderFailure> {
            Ok(ucr_model::BridgeSessionStatus {
                auth_state: BridgeAuthState::Active,
                external_account_id: Some(b"tg:user:100".to_vec()),
                detail: None,
            })
        }
    }

    let db_path = std::env::temp_dir().join(format!(
        "ucr-stage4-crash-window-other-dialog-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);
    let store = SqliteLocalStore::open(&db_path).expect("open store");
    let scope = TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-cw2")),
        namespace_id: None,
    };
    let owner_id = PrincipalId::from_opaque(oid("person-cw2"));
    let integration_id = IntegrationId::from_opaque(oid("tg-cw-2"));
    let manifest = BridgeProviderManifest {
        provider_id: "vendor.telegram.personal".to_owned(),
        sdk_min: ProtocolVersion { major: 1, minor: 0 },
        sdk_max: ProtocolVersion { major: 1, minor: 0 },
        protocol_min: ProtocolVersion { major: 1, minor: 0 },
        protocol_max: ProtocolVersion { major: 1, minor: 0 },
        capabilities: vec![BridgeCapability::Text, BridgeCapability::Group],
        permissions: vec![
            BridgeDataPermission::MessageContent,
            BridgeDataPermission::ExternalIdentityReferences,
            BridgeDataPermission::InboundEvents,
        ],
        extensions: vec![],
    };
    store
        .install_bridge_registration(&ucr_model::BridgeRegistration {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            manifest: manifest.clone(),
            state: ucr_model::BridgeRegistrationState::Active,
            generation: 1,
            account_mode: ucr_model::AccountMode::Personal,
            owner_principal_id: Some(owner_id.clone()),
        })
        .expect("install reg");
    let supervisor = PersonalBridgeSessionSupervisor::new(
        BridgeSessionWrappingKey::import([0x5a; 32]).expect("key"),
        1,
    )
    .expect("supervisor");
    store
        .upsert_bridge_account_session(
            &ucr_model::BridgeAccountSession {
                scope: scope.clone(),
                owner_principal_id: owner_id.clone(),
                integration_id: integration_id.clone(),
                account_mode: ucr_model::AccountMode::Personal,
                auth_state: BridgeAuthState::Active,
                key_version: 1,
                encrypted_session_blob: vec![],
                external_account_id: Some(b"tg:user:100".to_vec()),
                updated_at_unix_ms: 1_700_000_000_000,
                generation: 1,
            },
            None,
        )
        .expect("upsert session");

    let dialog_a = b"tg:peer:user:4242".to_vec();
    let dialog_b = b"tg:peer:user:4343".to_vec();
    let group_a = PersonalBridgeSessionSupervisor::ensure_personal_dialog_binding(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &dialog_a,
    )
    .expect("bind dialog a");
    let group_b = PersonalBridgeSessionSupervisor::ensure_personal_dialog_binding(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &dialog_b,
    )
    .expect("bind dialog b");
    let conv_a = ConversationId::from_opaque(group_a.as_opaque().clone());
    let conv_b = ConversationId::from_opaque(group_b.as_opaque().clone());

    let driver = CrashWindowDriver {
        manifest,
        queued_events: Mutex::new(vec![]),
    };
    assert!(
        supervisor
            .send_personal_text(
                &store,
                &driver,
                &scope,
                &owner_id,
                &integration_id,
                &dialog_a,
                "ok",
                "idem-cw-other-1",
                None,
                None,
            )
            .is_err()
    );

    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("millis");
    driver
        .queued_events
        .lock()
        .unwrap()
        .push(BridgeInboundEvent {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            external_event_id: b"tg:msg:4343:1".to_vec(),
            external_conversation_id: dialog_b.clone(),
            external_actor_id: Some(ucr_model::PERSONAL_BRIDGE_OWNER_OUTGOING_ACTOR.to_vec()),
            capability: BridgeCapability::Text,
            payload: b"ok".to_vec(),
            occurred_at_unix_ms: now,
        });
    let _ = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll other dialog");

    let msgs_a = store
        .conversation_messages(&scope, &conv_a, None, 50)
        .expect("list a");
    let msgs_b = store
        .conversation_messages(&scope, &conv_b, None, 50)
        .expect("list b");
    assert_eq!(msgs_a.len(), 1, "canonical outbound stays in dialog A");
    assert_eq!(
        msgs_b.len(),
        1,
        "same text sent from the phone in another dialog must be imported"
    );
    assert!(
        !store
            .bridge_action_accepted_external_message(&scope, &integration_id, b"tg:msg:4343:1")
            .expect("accepted lookup"),
        "unresolved action for dialog A must not bind the dialog B phone message"
    );

    let _ = std::fs::remove_file(&db_path);
}

#[test]
#[allow(clippy::too_many_lines)]
fn personal_outbound_crash_window_does_not_hide_same_dialog_phone_send_before_echo() {
    use std::sync::Mutex;
    use ucr_bridge::{
        BridgeDriver, BridgeProvider, BridgeProviderFailure, BridgeProviderFailureKind,
    };
    use ucr_core::{BridgeAccountSessionStore as _, BridgeRegistrationStore as _};
    use ucr_model::{
        BridgeAction, BridgeDataPermission, BridgeEventCursor, BridgeEventPage, BridgeInboundEvent,
        BridgeProviderAcceptance, BridgeProviderManifest, ProtocolVersion,
    };

    #[derive(Debug)]
    struct CrashWindowDriver {
        manifest: BridgeProviderManifest,
        queued_events: Mutex<Vec<BridgeInboundEvent>>,
    }

    impl BridgeProvider for CrashWindowDriver {
        fn manifest(&self) -> BridgeProviderManifest {
            self.manifest.clone()
        }
        fn execute(
            &self,
            _action: &BridgeAction,
        ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
            Err(BridgeProviderFailure::AcceptanceUnknown(
                BridgeProviderFailureKind::Unavailable,
            ))
        }
        fn poll_events(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            cursor: Option<&BridgeEventCursor>,
            _limit: usize,
        ) -> Result<BridgeEventPage, BridgeProviderFailure> {
            let mut q = self.queued_events.lock().unwrap();
            let events = std::mem::take(&mut *q);
            let next_idx = cursor
                .and_then(|c| std::str::from_utf8(&c.token).ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                + events.len() as u64;
            Ok(BridgeEventPage {
                events,
                next_cursor: Some(BridgeEventCursor {
                    token: next_idx.to_string().into_bytes(),
                }),
            })
        }
    }

    impl BridgeDriver for CrashWindowDriver {
        fn session_status(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            _owner_principal_id: &PrincipalId,
            _driver_session_blob: Option<&[u8]>,
        ) -> Result<ucr_model::BridgeSessionStatus, BridgeProviderFailure> {
            Ok(ucr_model::BridgeSessionStatus {
                auth_state: BridgeAuthState::Active,
                external_account_id: Some(b"tg:user:100".to_vec()),
                detail: None,
            })
        }
    }

    let db_path = std::env::temp_dir().join(format!(
        "ucr-stage4-crash-window-phone-first-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);
    let store = SqliteLocalStore::open(&db_path).expect("open store");
    let scope = TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-cw3")),
        namespace_id: None,
    };
    let owner_id = PrincipalId::from_opaque(oid("person-cw3"));
    let integration_id = IntegrationId::from_opaque(oid("tg-cw-3"));
    let manifest = BridgeProviderManifest {
        provider_id: "vendor.telegram.personal".to_owned(),
        sdk_min: ProtocolVersion { major: 1, minor: 0 },
        sdk_max: ProtocolVersion { major: 1, minor: 0 },
        protocol_min: ProtocolVersion { major: 1, minor: 0 },
        protocol_max: ProtocolVersion { major: 1, minor: 0 },
        capabilities: vec![BridgeCapability::Text, BridgeCapability::Group],
        permissions: vec![
            BridgeDataPermission::MessageContent,
            BridgeDataPermission::ExternalIdentityReferences,
            BridgeDataPermission::InboundEvents,
        ],
        extensions: vec![],
    };
    store
        .install_bridge_registration(&ucr_model::BridgeRegistration {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            manifest: manifest.clone(),
            state: ucr_model::BridgeRegistrationState::Active,
            generation: 1,
            account_mode: ucr_model::AccountMode::Personal,
            owner_principal_id: Some(owner_id.clone()),
        })
        .expect("install reg");
    let supervisor = PersonalBridgeSessionSupervisor::new(
        BridgeSessionWrappingKey::import([0x5a; 32]).expect("key"),
        1,
    )
    .expect("supervisor");
    store
        .upsert_bridge_account_session(
            &ucr_model::BridgeAccountSession {
                scope: scope.clone(),
                owner_principal_id: owner_id.clone(),
                integration_id: integration_id.clone(),
                account_mode: ucr_model::AccountMode::Personal,
                auth_state: BridgeAuthState::Active,
                key_version: 1,
                encrypted_session_blob: vec![],
                external_account_id: Some(b"tg:user:100".to_vec()),
                updated_at_unix_ms: 1_700_000_000_000,
                generation: 1,
            },
            None,
        )
        .expect("upsert session");

    let dialog = b"tg:peer:user:4242".to_vec();
    let group_id = PersonalBridgeSessionSupervisor::ensure_personal_dialog_binding(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &dialog,
    )
    .expect("bind dialog");
    let conv_id = ConversationId::from_opaque(group_id.as_opaque().clone());
    let driver = CrashWindowDriver {
        manifest,
        queued_events: Mutex::new(vec![]),
    };
    assert!(
        supervisor
            .send_personal_text(
                &store,
                &driver,
                &scope,
                &owner_id,
                &integration_id,
                &dialog,
                "ok",
                "idem-cw-phone-first",
                None,
                None,
            )
            .is_err()
    );

    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("millis");
    driver
        .queued_events
        .lock()
        .unwrap()
        .push(BridgeInboundEvent {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            external_event_id: b"tg:msg:4242:phone".to_vec(),
            external_conversation_id: dialog.clone(),
            external_actor_id: Some(ucr_model::PERSONAL_BRIDGE_OWNER_OUTGOING_ACTOR.to_vec()),
            capability: BridgeCapability::Text,
            payload: b"ok".to_vec(),
            occurred_at_unix_ms: now,
        });
    let _ = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll phone-first message");

    let after_phone = store
        .conversation_messages(&scope, &conv_id, None, 50)
        .expect("list after phone-first");
    assert_eq!(
        after_phone.len(),
        2,
        "a same-dialog phone send during the crash window must be imported"
    );
    assert!(
        !store
            .bridge_action_accepted_external_message(&scope, &integration_id, b"tg:msg:4242:phone")
            .expect("accepted lookup"),
        "phone message id must not be bound to the unresolved UCR action"
    );

    let _ = std::fs::remove_file(&db_path);
}

#[test]
#[allow(clippy::too_many_lines)]
fn personal_whatsapp_crash_window_matches_echo_by_preassigned_client_id() {
    use std::sync::Mutex;
    use ucr_bridge::{
        BridgeDriver, BridgeProvider, BridgeProviderFailure, BridgeProviderFailureKind,
    };
    use ucr_core::{BridgeAccountSessionStore as _, BridgeRegistrationStore as _};
    use ucr_crypto::BridgeSessionWrappingKey;
    use ucr_model::{
        BridgeAction, BridgeDataPermission, BridgeEventCursor, BridgeEventPage, BridgeInboundEvent,
        BridgeProviderAcceptance, BridgeProviderManifest, ProtocolVersion,
    };

    #[derive(Debug)]
    struct WhatsAppCrashDriver {
        manifest: BridgeProviderManifest,
        planned_id: Mutex<Option<Vec<u8>>>,
        queued_events: Mutex<Vec<BridgeInboundEvent>>,
    }

    impl BridgeProvider for WhatsAppCrashDriver {
        fn manifest(&self) -> BridgeProviderManifest {
            self.manifest.clone()
        }
        fn execute(
            &self,
            action: &BridgeAction,
        ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
            self.execute_with_planned_outbound_id(action, None)
        }
        fn execute_with_planned_outbound_id(
            &self,
            _action: &BridgeAction,
            planned_external_message_id: Option<&[u8]>,
        ) -> Result<BridgeProviderAcceptance, BridgeProviderFailure> {
            let planned = planned_external_message_id
                .expect("whatsapp send must receive a pre-persisted client message id");
            *self.planned_id.lock().unwrap() = Some(planned.to_vec());
            Err(BridgeProviderFailure::AcceptanceUnknown(
                BridgeProviderFailureKind::Unavailable,
            ))
        }
        fn poll_events(
            &self,
            _scope: &TenantScope,
            _integration_id: &IntegrationId,
            cursor: Option<&BridgeEventCursor>,
            _limit: usize,
        ) -> Result<BridgeEventPage, BridgeProviderFailure> {
            let mut queued = self.queued_events.lock().unwrap();
            let events = std::mem::take(&mut *queued);
            let next_idx = cursor
                .and_then(|value| std::str::from_utf8(&value.token).ok())
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0)
                + events.len();
            Ok(BridgeEventPage {
                events,
                next_cursor: Some(BridgeEventCursor {
                    token: next_idx.to_string().into_bytes(),
                }),
            })
        }
    }

    impl BridgeDriver for WhatsAppCrashDriver {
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
    }

    let db_path = std::env::temp_dir().join(format!(
        "ucr-stage4-wa-crash-window-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);
    let store = SqliteLocalStore::open(&db_path).expect("open store");
    let scope = TenantScope {
        tenant_id: TenantId::from_opaque(oid("tenant-wa-cw")),
        namespace_id: None,
    };
    let owner_id = PrincipalId::from_opaque(oid("person-wa-cw"));
    let integration_id = IntegrationId::from_opaque(oid("wa-cw-1"));
    let manifest = BridgeProviderManifest {
        provider_id: "vendor.whatsapp.personal".to_owned(),
        sdk_min: ProtocolVersion { major: 1, minor: 0 },
        sdk_max: ProtocolVersion { major: 1, minor: 0 },
        protocol_min: ProtocolVersion { major: 1, minor: 0 },
        protocol_max: ProtocolVersion { major: 1, minor: 0 },
        capabilities: vec![BridgeCapability::Text, BridgeCapability::Group],
        permissions: vec![
            BridgeDataPermission::MessageContent,
            BridgeDataPermission::ExternalIdentityReferences,
            BridgeDataPermission::InboundEvents,
        ],
        extensions: vec![],
    };
    store
        .install_bridge_registration(&ucr_model::BridgeRegistration {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            manifest: manifest.clone(),
            state: ucr_model::BridgeRegistrationState::Active,
            generation: 1,
            account_mode: ucr_model::AccountMode::Personal,
            owner_principal_id: Some(owner_id.clone()),
        })
        .expect("install reg");
    let supervisor = PersonalBridgeSessionSupervisor::new(
        BridgeSessionWrappingKey::import([0x5a; 32]).expect("key"),
        1,
    )
    .expect("supervisor");
    store
        .upsert_bridge_account_session(
            &ucr_model::BridgeAccountSession {
                scope: scope.clone(),
                owner_principal_id: owner_id.clone(),
                integration_id: integration_id.clone(),
                account_mode: ucr_model::AccountMode::Personal,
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

    let ext_conv_id = b"wa:jid:79001112233@s.whatsapp.net".to_vec();
    let group_id = PersonalBridgeSessionSupervisor::ensure_personal_dialog_binding(
        &store,
        &scope,
        &owner_id,
        &integration_id,
        &ext_conv_id,
    )
    .expect("bind dialog");
    let conv_id = ConversationId::from_opaque(group_id.as_opaque().clone());
    let driver = WhatsAppCrashDriver {
        manifest,
        planned_id: Mutex::new(None),
        queued_events: Mutex::new(vec![]),
    };

    let send_err = supervisor.send_personal_text(
        &store,
        &driver,
        &scope,
        &owner_id,
        &integration_id,
        &ext_conv_id,
        "ok",
        "idem-wa-cw-1",
        None,
        None,
    );
    assert!(send_err.is_err(), "simulated crash window returns error");
    let planned_id = driver
        .planned_id
        .lock()
        .unwrap()
        .clone()
        .expect("planned whatsapp id");
    assert!(
        store
            .bridge_action_accepted_external_message(&scope, &integration_id, &planned_id)
            .expect("planned lookup"),
        "pre-send WhatsApp client id must be durable before the echo arrives"
    );

    let echo_at = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("millis");
    driver
        .queued_events
        .lock()
        .unwrap()
        .push(BridgeInboundEvent {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            external_event_id: planned_id.clone(),
            external_conversation_id: ext_conv_id.clone(),
            external_actor_id: Some(ucr_model::PERSONAL_BRIDGE_OWNER_OUTGOING_ACTOR.to_vec()),
            capability: BridgeCapability::Text,
            payload: b"ok".to_vec(),
            occurred_at_unix_ms: echo_at,
        });
    let _ = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll echo");
    assert_eq!(
        store
            .conversation_messages(&scope, &conv_id, None, 50)
            .expect("list after echo")
            .len(),
        1,
        "crash-window WhatsApp echo must be matched by the preassigned client id"
    );

    driver
        .queued_events
        .lock()
        .unwrap()
        .push(BridgeInboundEvent {
            scope: scope.clone(),
            integration_id: integration_id.clone(),
            external_event_id: b"wa:msg:79001112233@s.whatsapp.net:3EB0PHONE0000000001".to_vec(),
            external_conversation_id: ext_conv_id.clone(),
            external_actor_id: Some(ucr_model::PERSONAL_BRIDGE_OWNER_OUTGOING_ACTOR.to_vec()),
            capability: BridgeCapability::Text,
            payload: b"ok".to_vec(),
            occurred_at_unix_ms: echo_at + 100,
        });
    let _ = supervisor
        .poll_personal_ingress_once(&store, &driver, &scope, &owner_id, &integration_id)
        .expect("poll phone message");
    assert_eq!(
        store
            .conversation_messages(&scope, &conv_id, None, 50)
            .expect("list after phone")
            .len(),
        2,
        "a same-text phone send with a different WhatsApp id must still be imported"
    );

    let _ = std::fs::remove_file(&db_path);
}
