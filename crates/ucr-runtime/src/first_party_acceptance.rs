//! Full in-process BFF -> durable canonical `SQLite` acceptance.
//! Not a simulated HTTP transport and not a real public TLS deployment.
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use ucr_core::{
    AuthorizationEvaluator, ConferenceJoinGrantStore, IdentityDeviceLookupStore,
    TrustedSigningKeyStore,
};
use ucr_crypto::{
    SigningKeyMaterial, open_endpoint_group_media_payload, open_endpoint_group_media_wire,
    seal_endpoint_group_media_wire,
};
use ucr_group_mls::{
    GroupMlsServerCustodyProbe, MlsDeviceAdmission, MlsTransitionInput, browser_memory_provider,
    create_device_key_package, create_group, export_group_media_secret, join_from_welcome,
    merge_pending, process_commit, stage_transition,
};
use ucr_model::AuthorizationRequest;
use ucr_model::{
    CryptoSuite, GroupId, GroupMediaE2eeContext, GroupMediaFrameHeader, KeyId, MediaKind,
    VideoSourceKind,
};
use ucr_realtime::JoinTokenKey;
use ucr_webrtc::WebRtcProvider;

static SEQUENCE: AtomicU64 = AtomicU64::new(600_000);

struct TestDb(PathBuf);

impl TestDb {
    fn new() -> Self {
        let n = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ucr-rt0-first-party-{}-{n}.sqlite3",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(self.0.with_extension("sqlite3-wal"));
        let _ = fs::remove_file(self.0.with_extension("sqlite3-shm"));
    }
}

fn state(path: &PathBuf) -> State {
    State {
        store: Arc::new(SqliteLocalStore::open(path).expect("canonical SQLite")),
        issuer: Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([9; 32]),
                "https://call.example.invalid/client.html",
            )
            .expect("test issuer"),
        ),
        realtime_service: None,
        origin: "https://call.example.invalid".to_owned(),
        registration_scope: Some(TenantScope {
            tenant_id: TenantId::from_opaque(OpaqueId::new("public-self-service").unwrap()),
            namespace_id: None,
        }),
        challenge_key: [7; 32],
        consumed: Mutex::new(Vec::new()),
        untrusted_consumed: Mutex::new(Vec::new()),
        recovery_consumed: Mutex::new(Vec::new()),
        sessions: Mutex::new(SessionLedger::default()),
        protected_actions: Mutex::new(HashMap::new()),
        call_wait_enabled: true,
        call_wake: tokio::sync::Notify::new(),
    }
}

fn proof(
    binding: &Binding,
    key_id: &str,
    signer: &SigningKey,
    challenge: &Value,
    domain: &str,
) -> Value {
    let public_key_base64_url = URL_SAFE_NO_PAD.encode(signer.verifying_key().to_bytes());
    let nonce = challenge["challengeBytesBase64Url"]
        .as_str()
        .expect("server challenge nonce");
    let challenge_id = challenge["challengeId"]
        .as_str()
        .expect("server challenge id");
    let signed_payload = encoded_proof(
        domain,
        &json!([
            binding.tenant_id,
            binding.namespace_id,
            binding.participant_id,
            binding.device,
            key_id,
            public_key_base64_url,
            challenge_id,
            nonce
        ]),
    )
    .expect("domain-scoped proof");
    json!({
        "binding": binding,
        "keyId": key_id,
        "publicKeyBase64Url": public_key_base64_url,
        "challengeId": challenge_id,
        "signatureBase64Url": URL_SAFE_NO_PAD.encode(signer.sign(signed_payload.as_bytes()).to_bytes())
    })
}

fn signup(state: &State, seed: u8) -> (Binding, SigningKey, String) {
    let (issued, _) = account_route(state, "/v1/first-party/signup/begin", b"{}")
        .expect("independent public signup challenge");
    let binding: Binding = serde_json::from_value(issued["binding"].clone()).unwrap();
    let signer = SigningKey::from_bytes(&[seed; 32]);
    let finish = proof(
        &binding,
        &format!("key-{seed}"),
        &signer,
        &issued,
        "ucr-first-party-signup.v1",
    );
    let (response, cookie) = account_route(
        state,
        "/v1/first-party/signup/finish",
        &serde_json::to_vec(&finish).unwrap(),
    )
    .expect("atomic canonical signup");
    assert!(cookie.unwrap().contains("HttpOnly; SameSite=Strict"));
    assert_eq!(
        serde_json::from_value::<Binding>(response["binding"].clone()).unwrap(),
        binding
    );
    (
        binding,
        signer,
        response["recoveryCode"].as_str().unwrap().to_owned(),
    )
}

fn recover(
    state: &State,
    account: &Binding,
    recovery_code: &str,
    device_name: &str,
    seed: u8,
) -> Result<(Binding, SigningKey, String), StatusCode> {
    let binding = Binding {
        device: device_name.to_owned(),
        ..account.clone()
    };
    let (issued, _) = account_route(
        state,
        "/v1/first-party/recover/begin",
        &serde_json::to_vec(&binding).unwrap(),
    )?;
    let signer = SigningKey::from_bytes(&[seed; 32]);
    let mut finish = proof(
        &binding,
        &format!("key-{seed}"),
        &signer,
        &issued,
        "ucr-first-party-recover.v1",
    );
    finish["recoveryCode"] = json!(recovery_code);
    let (response, cookie) = account_route(
        state,
        "/v1/first-party/recover/finish",
        &serde_json::to_vec(&finish).unwrap(),
    )?;
    assert!(cookie.unwrap().contains("Secure; HttpOnly"));
    Ok((
        binding,
        signer,
        response["recoveryCode"].as_str().unwrap().to_owned(),
    ))
}

fn signed_login(state: &State, binding: &Binding, signer: &SigningKey) {
    let (issued, _) = login_route(
        state,
        "/v1/first-party/login/challenge",
        &serde_json::to_vec(binding).unwrap(),
    )
    .expect("login challenge");
    let proof = signed_login_proof(binding, signer, &issued);
    let (response, cookie) = login_route(state, "/v1/first-party/login/verify", &proof)
        .expect("fresh independent canonical Device login");
    assert_eq!(
        serde_json::from_value::<Binding>(response).unwrap(),
        *binding
    );
    assert!(cookie.unwrap().contains("HttpOnly; SameSite=Strict"));
}

#[test]
fn anonymous_signup_replay_and_write_limits_preserve_existing_device_login() {
    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, alice_signer, recovery_code) = signup(&server, 61);

    // Even an attacker who can generate valid self-signed recovery/signup
    // proofs cannot consume the independently authenticated login replay pool.
    {
        let mut untrusted = server.untrusted_consumed.lock().unwrap();
        let expiry = Instant::now() + CHALLENGE_TTL;
        for n in 0..MAX_UNTRUSTED_CONSUMED {
            let mut tag = [0u8; 32];
            tag[..8].copy_from_slice(&(n as u64).to_be_bytes());
            untrusted.push((tag, expiry));
        }
    }
    signed_login(&server, &alice, &alice_signer);

    let (issued, _) = account_route(&server, "/v1/first-party/signup/begin", b"{}").unwrap();
    let blocked_binding: Binding = serde_json::from_value(issued["binding"].clone()).unwrap();
    let blocked_signer = SigningKey::from_bytes(&[62; 32]);
    let finish = proof(
        &blocked_binding,
        "key-62",
        &blocked_signer,
        &issued,
        "ucr-first-party-signup.v1",
    );
    assert_eq!(
        account_route(
            &server,
            "/v1/first-party/signup/finish",
            &serde_json::to_vec(&finish).unwrap()
        )
        .err(),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );
    assert!(
        server
            .store
            .identity(
                &scope(&blocked_binding).unwrap(),
                &identity(&blocked_binding).unwrap()
            )
            .unwrap()
            .is_none(),
        "a rejected anonymous signup must not persist an Identity"
    );

    server.untrusted_consumed.lock().unwrap().clear();
    let quota_now = now_unix_ms().unwrap();
    while server
        .store
        .admit_first_party_signup(
            quota_now,
            i64::try_from(SIGNUP_WINDOW.as_millis()).unwrap(),
            u32::try_from(MAX_SELF_SERVICE_SIGNUPS).unwrap(),
        )
        .unwrap()
    {}
    // The durable quota survives a BFF restart on the same SQLite file.
    assert_eq!(
        admit_signup(&state(&db.0)),
        Err(StatusCode::TOO_MANY_REQUESTS),
        "a restart must not reset the anonymous signup quota"
    );
    let (issued, _) = account_route(&server, "/v1/first-party/signup/begin", b"{}").unwrap();
    let denied_binding: Binding = serde_json::from_value(issued["binding"].clone()).unwrap();
    let denied_signer = SigningKey::from_bytes(&[63; 32]);
    let denied = proof(
        &denied_binding,
        "key-63",
        &denied_signer,
        &issued,
        "ucr-first-party-signup.v1",
    );
    assert_eq!(
        account_route(
            &server,
            "/v1/first-party/signup/finish",
            &serde_json::to_vec(&denied).unwrap()
        )
        .err(),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );
    signed_login(&server, &alice, &alice_signer);
    recover(&server, &alice, &recovery_code, "alice-second-device", 64)
        .expect("a signup quota must not disable canonical recovery");

    // Expired quota entries are removed; the process-local gate is not a
    // permanent lockout after a burst.
    let after_window = quota_now + i64::try_from(SIGNUP_WINDOW.as_millis()).unwrap() + 1_000;
    admit_signup_at(&server, after_window).expect("expired quota entries must be pruned");
    signup(&server, 65);
}

#[test]
fn guessed_recovery_credentials_cannot_exhaust_valid_recovery_capacity() {
    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, alice_signer, recovery_code) = signup(&server, 81);

    // Leave exactly one slot. An invalid but correctly self-signed proof
    // must not take it from a holder of the real canonical recovery code.
    {
        let mut untrusted = server.recovery_consumed.lock().unwrap();
        untrusted.clear();
        let expiry = Instant::now() + CHALLENGE_TTL;
        for n in 0..(MAX_RECOVERY_CONSUMED - 1) {
            let mut tag = [0u8; 32];
            tag[..8].copy_from_slice(&(n as u64).to_be_bytes());
            untrusted.push((tag, expiry));
        }
    }
    // Even a full anonymous signup replay pool must not disable recovery.
    {
        let mut signup = server.untrusted_consumed.lock().unwrap();
        let expiry = Instant::now() + CHALLENGE_TTL;
        for n in 0..MAX_UNTRUSTED_CONSUMED {
            let mut tag = [0u8; 32];
            tag[..8].copy_from_slice(&(n as u64).to_be_bytes());
            signup.push((tag, expiry));
        }
    }
    let guessed = URL_SAFE_NO_PAD.encode([99u8; 32]);
    assert_eq!(
        recover(&server, &alice, &guessed, "attacker-device", 82).err(),
        Some(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        server.recovery_consumed.lock().unwrap().len(),
        MAX_RECOVERY_CONSUMED - 1,
        "invalid recovery code must not spend a shared replay slot"
    );
    recover(&server, &alice, &recovery_code, "alice-recovered", 83)
        .expect("valid recovery must retain its replay capacity");
    assert_eq!(
        server.recovery_consumed.lock().unwrap().len(),
        MAX_RECOVERY_CONSUMED
    );
    signed_login(&server, &alice, &alice_signer);
}

#[test]
fn successful_recovery_challenge_cannot_be_replayed_with_rotated_code() {
    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, _signer, recovery_code) = signup(&server, 84);
    let binding = Binding {
        device: "recovered-once".to_owned(),
        ..alice
    };
    let (issued, _) = account_route(
        &server,
        "/v1/first-party/recover/begin",
        &serde_json::to_vec(&binding).unwrap(),
    )
    .expect("recovery challenge");
    let signer = SigningKey::from_bytes(&[85; 32]);
    let mut finish = proof(
        &binding,
        "key-85",
        &signer,
        &issued,
        "ucr-first-party-recover.v1",
    );
    finish["recoveryCode"] = json!(recovery_code);
    let (first, _) = account_route(
        &server,
        "/v1/first-party/recover/finish",
        &serde_json::to_vec(&finish).unwrap(),
    )
    .expect("first credential rotation");
    finish["recoveryCode"] = first["recoveryCode"].clone();
    assert_eq!(
        account_route(
            &server,
            "/v1/first-party/recover/finish",
            &serde_json::to_vec(&finish).unwrap(),
        )
        .err(),
        Some(StatusCode::UNAUTHORIZED),
        "a consumed challenge must not authorize another credential rotation"
    );
}

#[test]
fn recovery_returns_rotated_code_even_when_browser_session_capacity_is_exhausted() {
    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, _original_signer, old_code) = signup(&server, 90);

    // Fill the global session budget with other identities. The canonical
    // recovery CAS must not strand a rotated secret merely because an
    // unrelated identity consumed the last browser-session slot.
    {
        let mut sessions = server.sessions.lock().unwrap();
        let template = sessions.sessions[0].clone();
        sessions.sessions.clear();
        for n in 0..MAX_SESSIONS {
            let mut other = template.clone();
            other.binding.participant_id = format!("unrelated-{}", n / MAX_SESSIONS_PER_IDENTITY);
            sessions.sessions.push(other);
        }
    }
    let recovered = Binding {
        device: "new-recovery-device".to_owned(),
        ..alice.clone()
    };
    let (issued, _) = account_route(
        &server,
        "/v1/first-party/recover/begin",
        &serde_json::to_vec(&recovered).unwrap(),
    )
    .expect("recovery challenge");
    let signer = SigningKey::from_bytes(&[91; 32]);
    let mut finish = proof(
        &recovered,
        "key-91",
        &signer,
        &issued,
        "ucr-first-party-recover.v1",
    );
    finish["recoveryCode"] = json!(old_code);
    let (response, cookie) = account_route(
        &server,
        "/v1/first-party/recover/finish",
        &serde_json::to_vec(&finish).unwrap(),
    )
    .expect("committed recovery must still return the rotated secret");
    assert!(
        cookie.is_none(),
        "global session capacity must remain enforced"
    );
    let next_code = response["recoveryCode"]
        .as_str()
        .expect("the committed recovery code must be delivered")
        .to_owned();
    assert_ne!(next_code, old_code);

    // The endpoint owns the new signer; once session capacity is available it
    // can independently authenticate, and the returned code can recover again.
    server.sessions.lock().unwrap().sessions.clear();
    signed_login(&server, &recovered, &signer);
    recover(&server, &alice, &next_code, "subsequent-recovery", 92)
        .expect("returned recovery code remains usable");
}

#[test]
fn two_real_sqlite_accounts_two_devices_and_signed_login_after_server_restart() {
    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, alice_signer, alice_recovery) = signup(&server, 17);
    let (bob, bob_signer, bob_recovery) = signup(&server, 18);
    assert_ne!(alice.participant_id, bob.participant_id);
    assert_ne!(alice.device, bob.device);
    assert_ne!(alice_recovery, bob_recovery);

    let (alice_two, alice_second_signer, next_alice) =
        recover(&server, &alice, &alice_recovery, "alice-second-device", 19).unwrap();
    let (bob_two, bob_second_signer, _) =
        recover(&server, &bob, &bob_recovery, "bob-second-device", 20).unwrap();
    assert_eq!(
        recover(&server, &alice, &alice_recovery, "alice-replay-device", 21).err(),
        Some(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        recover(&server, &alice, &bob_recovery, "cross-user-device", 22).err(),
        Some(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        recover(&server, &alice, &next_alice, &alice.device, 23).err(),
        Some(StatusCode::FORBIDDEN),
        "revoked or existing Device ID must never be silently rebound"
    );
    for binding in [&alice, &bob] {
        assert_eq!(
            server
                .store
                .active_devices_for_identity(
                    &scope(binding).unwrap(),
                    &identity(binding).unwrap(),
                    64
                )
                .unwrap()
                .len(),
            2
        );
    }

    // Both public Identity and ALL four trusted Device keys live in the same
    // SQLite file. No first-party session or other server memory is retained.
    drop(server);
    let restarted = state(&db.0);
    for (binding, signer) in [
        (&alice, &alice_signer),
        (&bob, &bob_signer),
        (&alice_two, &alice_second_signer),
        (&bob_two, &bob_second_signer),
    ] {
        signed_login(&restarted, binding, signer);
        assert!(
            restarted
                .store
                .active_trusted_signing_key(&scope(binding).unwrap(), &device(binding).unwrap())
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(restarted.sessions.lock().unwrap().sessions.len(), 4);
    // Revoke B's recovered Device via the canonical owner, then verify that
    // its old signer is rejected even after another complete server restart.
    verify_revoked_device_stays_revoked(
        &db,
        restarted,
        &bob_two,
        &bob_second_signer,
        &alice,
        &alice_signer,
    );
}

fn verify_revoked_device_stays_revoked(
    db: &TestDb,
    restarted: State,
    bob_two: &Binding,
    bob_second_signer: &SigningKey,
    alice: &Binding,
    alice_signer: &SigningKey,
) {
    restarted
        .store
        .revoke_device(
            &scope(bob_two).unwrap(),
            &device(bob_two).unwrap(),
            &identity(bob_two).unwrap(),
        )
        .unwrap();
    drop(restarted);
    let revoked = state(&db.0);
    assert!(login_route(&revoked, "/v1/first-party/login/verify", b"{}").is_err());
    let (challenge, _) = login_route(
        &revoked,
        "/v1/first-party/login/challenge",
        &serde_json::to_vec(bob_two).unwrap(),
    )
    .unwrap();
    let signed_payload = encoded_proof(
        "ucr-first-party-device-login.v1",
        &json!([
            bob_two.tenant_id,
            bob_two.namespace_id,
            bob_two.participant_id,
            bob_two.device,
            challenge["challengeId"].as_str().unwrap(),
            challenge["challengeBytesBase64Url"].as_str().unwrap()
        ]),
    )
    .unwrap();
    let proof = json!({
        "binding": bob_two,
        "challengeId": challenge["challengeId"],
        "signatureBase64Url": URL_SAFE_NO_PAD.encode(
            bob_second_signer.sign(signed_payload.as_bytes()).to_bytes())
    });
    assert_eq!(
        login_route(
            &revoked,
            "/v1/first-party/login/verify",
            &serde_json::to_vec(&proof).unwrap()
        )
        .err(),
        Some(StatusCode::UNAUTHORIZED)
    );
    signed_login(&revoked, alice, alice_signer);
}

fn session_of(state: &State, binding: &Binding) -> Session {
    state
        .sessions
        .lock()
        .unwrap()
        .sessions
        .iter()
        .rev()
        .find(|session| session.binding == *binding)
        .cloned()
        .expect("authenticated first-party session")
}

fn call(state: &State, binding: &Binding, path: &str, body: &Value) -> Result<Value, StatusCode> {
    let session = session_of(state, binding);
    call_route(state, &session, path, &serde_json::to_vec(body).unwrap())
}

fn join_accepted(
    state: &State,
    binding: &Binding,
    call_id: &str,
    revision: u64,
) -> Result<Value, StatusCode> {
    call(
        state,
        binding,
        "/v1/first-party/call/join-accepted",
        &json!({"binding": binding, "callId": call_id, "expectedRevision": revision}),
    )
}

fn signal(
    state: &State,
    binding: &Binding,
    call_id: &str,
    revision: u64,
    action: &str,
) -> Result<Value, StatusCode> {
    call(
        state,
        binding,
        "/v1/first-party/call/signal",
        &json!({"binding": binding, "callId": call_id, "expectedRevision": revision, "action": action}),
    )
}

async fn signal_with_provider_cleanup(
    state: &State,
    binding: &Binding,
    call_id: &str,
    revision: u64,
    action: &str,
) -> Result<Value, StatusCode> {
    let session = session_of(state, binding);
    let body = serde_json::to_vec(&json!({
        "binding": binding,
        "callId": call_id,
        "expectedRevision": revision,
        "action": action,
    }))
    .unwrap();
    let (response, _) = dispatch_post_with_provider_cleanup(
        state,
        "/v1/first-party/call/signal",
        &body,
        Some(&session),
    )
    .await?;
    Ok(response)
}

fn realtime_join_request(
    claims: &ucr_realtime::RealtimeSessionClaims,
    token: &str,
) -> tonic::Request<ucr_api_grpc::pb::RealtimeJoinRequest> {
    use ucr_api_grpc::pb;
    let mut request = tonic::Request::new(pb::RealtimeJoinRequest {
        scope: Some(pb::TenantScope {
            tenant_id: Some(pb::OpaqueId {
                value: claims.scope.tenant_id.as_opaque().as_wire_bytes().to_vec(),
            }),
            namespace_id: claims
                .scope
                .namespace_id
                .as_ref()
                .map(|namespace| pb::OpaqueId {
                    value: namespace.as_opaque().as_wire_bytes().to_vec(),
                }),
        }),
        call_id: Some(pb::OpaqueId {
            value: claims.call_id.as_opaque().as_wire_bytes().to_vec(),
        }),
        session_id: Some(pb::OpaqueId {
            value: claims.session_id.as_opaque().as_wire_bytes().to_vec(),
        }),
    });
    request.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {token}").parse().unwrap(),
    );
    request
}

#[derive(Debug)]
struct FirstPartyWebRtcForwardSink {
    registry: Arc<ucr_realtime::RealtimeSessionRegistry>,
    provider: Arc<ucr_webrtc::LiveWebRtcProvider>,
    accepted: Arc<AtomicUsize>,
}

impl ucr_sfu::SfuForwardSink for FirstPartyWebRtcForwardSink {
    fn forward_encrypted(
        &self,
        target: &ucr_model::SfuForwardTarget,
        envelope: &ucr_model::SfuForwardEnvelope,
    ) -> Result<(), ucr_sfu::SfuForwardSinkError> {
        let now = now_unix_ms().map_err(|_| ucr_sfu::SfuForwardSinkError::Unavailable)?;
        let sessions = self
            .registry
            .active_session_ids_for_recipient(
                &envelope.frame.header.scope,
                &envelope.frame.header.call_id,
                &target.recipient,
                now,
            )
            .map_err(|_| ucr_sfu::SfuForwardSinkError::Unavailable)?;
        if sessions.is_empty() {
            return Err(ucr_sfu::SfuForwardSinkError::Unavailable);
        }
        let mut accepted = false;
        let mut backpressure = false;
        for session_id in sessions {
            match self.provider.send_e2ee_envelope(&session_id, envelope) {
                Ok(()) => {
                    accepted = true;
                    self.accepted.fetch_add(1, Ordering::SeqCst);
                }
                Err(ucr_webrtc::WebRtcProviderError::SessionUnavailable) => {}
                Err(ucr_webrtc::WebRtcProviderError::CapacityExceeded) => backpressure = true,
                Err(_) => return Err(ucr_sfu::SfuForwardSinkError::Unavailable),
            }
        }
        if accepted {
            Ok(())
        } else if backpressure {
            Err(ucr_sfu::SfuForwardSinkError::Backpressure)
        } else {
            Err(ucr_sfu::SfuForwardSinkError::Unavailable)
        }
    }
}

type TestRealtime = ucr_api_grpc::GrpcRealtimeService<
    ucr_core::SystemServiceQuotaClock,
    ucr_storage_sqlite::SqliteLocalStore,
    ucr_storage_sqlite::SqliteLocalStore,
>;

async fn first_party_webrtc_offer(
    realtime: &TestRealtime,
    claims: &ucr_realtime::RealtimeSessionClaims,
    token: &str,
) -> (
    ucr_api_grpc::pb::RealtimeJoinRequest,
    String,
    ucr_api_grpc::pb::WebRtcDescription,
) {
    use ucr_api_grpc::{
        REALTIME_AUTHORIZATION_METADATA_KEY, pb, pb::realtime_service_server::RealtimeService as _,
    };
    let lookup = realtime_join_request(claims, token).into_inner();
    let mut start = tonic::Request::new(pb::RealtimeStartWebRtcRequest {
        scope: lookup.scope.clone(),
        call_id: lookup.call_id.clone(),
        session_id: lookup.session_id.clone(),
    });
    start.metadata_mut().insert(
        REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {token}").parse().unwrap(),
    );
    let started = realtime
        .start_web_rtc(start)
        .await
        .expect("first-party WebRTC offer RPC")
        .into_inner();
    let offer = match started.result {
        Some(pb::realtime_start_web_rtc_response::Result::Offer(offer)) => offer,
        other => panic!("first-party WebRTC offer must be admitted: {other:?}"),
    };
    assert!(
        offer.ice_servers.is_empty(),
        "this loopback proof must not depend on an external STUN/TURN server"
    );
    let offer_id = offer.offer_id.expect("offer identity");
    let description = offer.description.expect("offer SDP");

    (lookup, offer_id, description)
}

async fn answer_first_party_offer(
    realtime: &TestRealtime,
    lookup: &ucr_api_grpc::pb::RealtimeJoinRequest,
    token: &str,
    peer: &webrtc::peer_connection::RTCPeerConnection,
    offer_id: &str,
    description: ucr_api_grpc::pb::WebRtcDescription,
) {
    use ucr_api_grpc::{
        REALTIME_AUTHORIZATION_METADATA_KEY, pb, pb::realtime_service_server::RealtimeService as _,
    };
    use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
    peer.set_remote_description(
        RTCSessionDescription::offer(description.sdp).expect("canonical server offer"),
    )
    .await
    .expect("apply server offer");
    let answer = peer
        .create_answer(None)
        .await
        .expect("create browser answer");
    let mut gathering = peer.gathering_complete_promise().await;
    peer.set_local_description(answer)
        .await
        .expect("set browser answer");
    tokio::time::timeout(std::time::Duration::from_secs(12), gathering.recv())
        .await
        .expect("browser ICE gathering deadline");

    let answer_sdp = peer
        .local_description()
        .await
        .expect("browser local answer")
        .sdp;
    let mut set_remote = tonic::Request::new(pb::RealtimeSetWebRtcRemoteDescriptionRequest {
        scope: lookup.scope.clone(),
        call_id: lookup.call_id.clone(),
        session_id: lookup.session_id.clone(),
        offer_id: Some(offer_id.to_owned()),
        description: Some(pb::WebRtcDescription {
            sdp_type: pb::WebRtcSdpType::Answer as i32,
            sdp: answer_sdp,
        }),
    });
    set_remote.metadata_mut().insert(
        REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {token}").parse().unwrap(),
    );
    let applied = realtime
        .set_web_rtc_remote_description(set_remote)
        .await
        .expect("offer-bound answer RPC")
        .into_inner();
    assert!(
        matches!(
            applied.result,
            Some(pb::realtime_set_web_rtc_remote_description_response::Result::Acknowledgement(_))
        ),
        "Realtime must accept only the answer for this exact offer: {applied:?}"
    );
}

// Keep both device admissions live. A delayed or invalid request must
// never mutate the newer authenticated transport of this same Join.
async fn restart_first_party_offer(
    realtime: &TestRealtime,
    lookup: &ucr_api_grpc::pb::RealtimeJoinRequest,
    token: &str,
    current: &str,
) -> (String, ucr_api_grpc::pb::WebRtcDescription) {
    use ucr_api_grpc::{
        REALTIME_AUTHORIZATION_METADATA_KEY, pb,
        pb::realtime_restart_web_rtc_response::Result as RestartResult,
        pb::realtime_service_server::RealtimeService as _,
    };
    let request = |offer_id| {
        let mut req = tonic::Request::new(pb::RealtimeRestartWebRtcRequest {
            scope: lookup.scope.clone(),
            call_id: lookup.call_id.clone(),
            session_id: lookup.session_id.clone(),
            offer_id,
        });
        req.metadata_mut().insert(
            REALTIME_AUTHORIZATION_METADATA_KEY,
            format!("Bearer {token}").parse().unwrap(),
        );
        req
    };
    for bad in [None, Some("short".to_owned()), Some("+".repeat(43))] {
        let status = realtime.restart_web_rtc(request(bad)).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }
    let restart = || realtime.restart_web_rtc(request(Some(current.to_owned())));
    let Some(RestartResult::Offer(offer)) = restart().await.unwrap().into_inner().result else {
        panic!("current first-party offer must admit an ICE restart");
    };
    let id = offer.offer_id.unwrap();
    let description = offer.description.unwrap();
    assert_ne!(id, current);
    assert_eq!(id, ucr_webrtc::webrtc_offer_id(&description.sdp));
    assert!(matches!(
        restart().await.unwrap().into_inner().result,
        Some(RestartResult::Error(error)) if error.code == pb::ErrorCode::NotFound as i32
    ));
    (id, description)
}

async fn first_party_browser_webrtc_peer(
    realtime: &TestRealtime,
    claims: &ucr_realtime::RealtimeSessionClaims,
    token: &str,
) -> (
    Arc<webrtc::peer_connection::RTCPeerConnection>,
    Arc<webrtc::data_channel::RTCDataChannel>,
    String,
) {
    use ucr_webrtc::WEBRTC_E2EE_DATA_CHANNEL_LABEL;
    use webrtc::{
        api::{
            APIBuilder, interceptor_registry::register_default_interceptors,
            media_engine::MediaEngine,
        },
        data_channel::data_channel_state::RTCDataChannelState,
        interceptor::registry::Registry,
        peer_connection::configuration::RTCConfiguration,
    };

    let (lookup, offer_id, description) = first_party_webrtc_offer(realtime, claims, token).await;

    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .expect("default codecs");
    let interceptors =
        register_default_interceptors(Registry::new(), &mut media_engine).expect("interceptors");
    let api = APIBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(interceptors)
        .build();
    let peer = Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .expect("independent browser peer"),
    );
    let (channel_tx, mut channel_rx) = tokio::sync::mpsc::channel(1);
    peer.on_data_channel(Box::new(move |channel| {
        let channel_tx = channel_tx.clone();
        Box::pin(async move {
            let _ = channel_tx.try_send(channel);
        })
    }));
    answer_first_party_offer(realtime, &lookup, token, &peer, &offer_id, description).await;

    let channel = match tokio::time::timeout(std::time::Duration::from_secs(15), channel_rx.recv())
        .await
    {
        Ok(Some(channel)) => channel,
        failed => {
            let candidate_count = |description: Option<
                webrtc::peer_connection::sdp::session_description::RTCSessionDescription,
            >| {
                description.map_or(0, |sdp| {
                    sdp.sdp
                        .lines()
                        .filter(|line| line.starts_with("a=candidate:"))
                        .count()
                })
            };
            // Only metadata: never log SDP, ICE credentials, addresses or tokens.
            panic!(
                "server-created E2EE DataChannel deadline: channel_closed={}, local_candidates={}, remote_candidates={}, ice={:?}, peer={:?}, dtls={:?}, sctp={:?}, signaling={:?}",
                matches!(failed, Ok(None)),
                candidate_count(peer.local_description().await),
                candidate_count(peer.remote_description().await),
                peer.ice_connection_state(),
                peer.connection_state(),
                peer.sctp().transport().state(),
                peer.sctp().state(),
                peer.signaling_state()
            );
        }
    };
    assert_eq!(channel.label(), WEBRTC_E2EE_DATA_CHANNEL_LABEL);
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        while channel.ready_state() != RTCDataChannelState::Open {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("E2EE DataChannel open deadline");
    let (rotated, fresh) = restart_first_party_offer(realtime, &lookup, token, &offer_id).await;
    answer_first_party_offer(realtime, &lookup, token, &peer, &rotated, fresh).await;
    assert_eq!(channel.ready_state(), RTCDataChannelState::Open);
    (peer, channel, rotated)
}

/// Regression: a first-party direct Call started through `/start` was refused
/// by Realtime with 401 "realtime join rejected" because Realtime admits only
/// Group Calls. Both accepted participants must now be admitted to the derived
/// media Group Call through the SAME issuer and canonical `SQLite` owner, while
/// a third party, an unaccepted callee and a hung-up Call stay refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // One end-to-end acceptance narrative.
async fn first_party_direct_call_reaches_bob_over_live_webrtc_and_revokes_cleanly() {
    use ucr_api_grpc::{
        GrpcRealtimeService, RealtimeWebRtcDependencies, pb,
        pb::realtime_service_server::RealtimeService as _,
    };
    use ucr_core::{CallStore, GroupStore, PermissionGrantStore};
    use ucr_model::{GroupMemberState, PermissionGrant, PermissionScope, PrincipalRef};
    use ucr_protocol::decode_sfu_forward_envelope;
    use ucr_webrtc::{
        LiveWebRtcProvider, WebRtcE2eeReassembler, WebRtcSessionConfigFactory,
        encode_webrtc_e2ee_chunks,
    };

    let db = TestDb::new();
    let mut server = state(&db.0);
    let (alice, alice_signer, alice_recovery) = signup(&server, 41);
    let (bob, bob_signer, _) = signup(&server, 42);
    let (carol, _, _) = signup(&server, 43);

    // The non-loginable media host is never a callable contact.
    assert_eq!(
        call(
            &server,
            &alice,
            "/v1/first-party/call/start",
            &json!({"binding": alice, "intent": {"peerIdentityId": "fp-media-host", "media": "video", "idempotencyKey": "host"}}),
        )
        .err(),
        Some(StatusCode::NOT_FOUND)
    );
    let started = call(
        &server,
        &alice,
        "/v1/first-party/call/start",
        &json!({"binding": alice, "intent": {"peerIdentityId": bob.participant_id, "media": "video", "idempotencyKey": "media-acceptance"}}),
    )
    .expect("canonical direct Call start");
    let call_id = started["callId"].as_str().unwrap().to_owned();
    let revision = started["revision"].as_u64().unwrap();

    // Endpoint-owned bootstrap is subject to the SAME canonical Join admission.
    for binding in [&alice, &bob, &carol] {
        assert_eq!(
            call(
                &server,
                binding,
                "/v1/first-party/call/mls-descriptor",
                &json!({"binding": binding, "callId": call_id, "expectedRevision": revision}),
            )
            .err(),
            Some(StatusCode::FORBIDDEN)
        );
    }

    // Before the callee accepted, nobody gets media authority.
    assert_eq!(
        join_accepted(&server, &alice, &call_id, revision).err(),
        Some(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        join_accepted(&server, &bob, &call_id, revision).err(),
        Some(StatusCode::FORBIDDEN)
    );
    let accepted = signal(&server, &bob, &call_id, revision, "accept").expect("callee accepts");
    assert_eq!(accepted["state"], "active");
    let revision = accepted["revision"].as_u64().unwrap();
    let descriptor = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-descriptor",
        &json!({"binding": alice, "callId": call_id, "expectedRevision": revision}),
    )
    .expect("authorized endpoint MLS descriptor");
    assert_eq!(descriptor["callId"], call_id);
    assert_eq!(descriptor["creatorPrincipalId"], alice.participant_id);
    assert_eq!(descriptor["peerPrincipalId"], bob.participant_id);
    assert_eq!(descriptor["deviceId"], alice.device);
    assert_eq!(descriptor["requiresEndpointOwnedCommit"], true);
    // Before the creator publishes an endpoint-owned Group, there is no
    // canonical Group CAS revision. Zero is a real revision, not absence.
    assert!(descriptor["groupRevision"].is_null());
    assert!(descriptor["cryptoEpoch"].is_null());
    assert!(descriptor["cryptoStateRef"].is_null());
    assert!(descriptor["expectedPeerDeviceId"].is_null());
    assert!(
        descriptor["groupId"]
            .as_str()
            .unwrap()
            .starts_with("fp-mg-")
    );
    assert_eq!(
        call(
            &server,
            &carol,
            "/v1/first-party/call/mls-descriptor",
            &json!({"binding": carol, "callId": call_id, "expectedRevision": revision})
        )
        .err(),
        Some(StatusCode::FORBIDDEN)
    );

    // Real browser-equivalent endpoint MLS progression: no server member,
    // no server private signing/HPKE or exported media secret.
    let scope = scope(&alice).expect("same canonical tenant scope");
    let group_id = GroupId::from_opaque(opaque(descriptor["groupId"].as_str().unwrap()).unwrap());
    let alice_id = device(&alice).unwrap();
    let bob_id = device(&bob).unwrap();
    let alice_provider = browser_memory_provider();
    let bob_provider = browser_memory_provider();
    let alice_pkg = create_device_key_package(&alice_provider, &scope, &alice_id).unwrap();
    let (mut alice_mls, first_state) = create_group(
        &alice_provider,
        &scope,
        &group_id,
        &alice_id,
        &alice_pkg.signer_public_key,
    )
    .unwrap();
    let first_ref = first_state.state_ref.as_ref().unwrap().as_str();
    let alice_session = session_of(&server, &alice);
    let bob_session = session_of(&server, &bob);
    let create_signature = alice_signer.sign(
        encoded_proof(
            "ucr-first-party-endpoint-mls-create.v1",
            &json!([
                alice.tenant_id,
                alice.namespace_id,
                alice.participant_id,
                alice.device,
                alice_session.signer_key_id,
                call_id,
                revision,
                descriptor["groupId"].as_str().unwrap(),
                0,
                first_ref,
            ]),
        )
        .unwrap()
        .as_bytes(),
    );
    call(
        &server,
        &alice,
        "/v1/first-party/call/mls-create",
        &json!({
            "binding": alice, "callId": call_id, "expectedRevision": revision,
            "cryptoStateRef": first_ref,
            "signatureBase64Url": URL_SAFE_NO_PAD.encode(create_signature.to_bytes()),
        }),
    )
    .expect("creator publishes signed endpoint-only MLS epoch zero");
    // A lost HTTP acknowledgement must allow an exact retry, but a second
    // independently signed epoch-zero fingerprint must never receive a
    // false success response for the already committed canonical Group.
    let exact_retry = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-create",
        &json!({
            "binding": alice, "callId": call_id, "expectedRevision": revision,
            "cryptoStateRef": first_ref,
            "signatureBase64Url": URL_SAFE_NO_PAD.encode(create_signature.to_bytes()),
        }),
    )
    .expect("identical creator publication retry");
    assert_eq!(exact_retry["cryptoStateRef"], first_ref);
    assert!(
        exact_retry.get("next").is_none(),
        "next step only on request"
    );
    // Piggyback: the committed create acknowledgement can carry the NEXT
    // step (fresh canonical descriptor + recipient offers), read through the
    // same CAS-fenced admission as the dedicated routes.
    let created_step = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-create",
        &json!({
            "binding": alice, "callId": call_id, "expectedRevision": revision,
            "cryptoStateRef": first_ref,
            "signatureBase64Url": URL_SAFE_NO_PAD.encode(create_signature.to_bytes()),
            "includeNext": true,
        }),
    )
    .expect("identical creator publication retry with next step");
    assert_eq!(created_step["next"]["descriptor"]["cryptoEpoch"], 0);
    assert_eq!(
        created_step["next"]["descriptor"]["cryptoStateRef"],
        first_ref
    );
    assert_eq!(created_step["next"]["offers"], json!([]));
    assert!(created_step["next"]["bootstrap"].is_null());
    let conflicting_ref = "forged-epoch-zero-fingerprint";
    let conflicting_signature = alice_signer.sign(
        encoded_proof(
            "ucr-first-party-endpoint-mls-create.v1",
            &json!([
                alice.tenant_id,
                alice.namespace_id,
                alice.participant_id,
                alice.device,
                alice_session.signer_key_id,
                call_id,
                revision,
                descriptor["groupId"].as_str().unwrap(),
                0,
                conflicting_ref,
            ]),
        )
        .unwrap()
        .as_bytes(),
    );
    assert_eq!(
        call(
            &server,
            &alice,
            "/v1/first-party/call/mls-create",
            &json!({
                "binding": alice, "callId": call_id, "expectedRevision": revision,
                "cryptoStateRef": conflicting_ref,
                "signatureBase64Url": URL_SAFE_NO_PAD.encode(conflicting_signature.to_bytes()),
            }),
        )
        .err(),
        Some(StatusCode::CONFLICT),
    );
    let created_descriptor = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-descriptor",
        &json!({"binding": alice, "callId": call_id, "expectedRevision": revision}),
    )
    .expect("read canonical MLS revision after creator publication");
    assert_eq!(created_descriptor["groupRevision"], 0);
    assert_eq!(created_descriptor["cryptoEpoch"], 0);
    assert_eq!(created_descriptor["cryptoStateRef"], first_ref);
    assert!(created_descriptor["expectedPeerDeviceId"].is_null());
    assert!(
        !server
            .store
            .server_possesses_mls_group(&scope, &group_id)
            .unwrap()
    );

    let bob_package = create_device_key_package(&bob_provider, &scope, &bob_id).unwrap();
    let package_digest = sha256_b64(&bob_package.bytes);
    let recipient_signature = bob_signer.sign(
        encoded_proof(
            "ucr-first-party-endpoint-mls-key-package.v1",
            &json!([
                bob.tenant_id,
                bob.namespace_id,
                bob.participant_id,
                bob.device,
                bob_session.signer_key_id,
                call_id,
                descriptor["groupId"].as_str().unwrap(),
                package_digest,
            ]),
        )
        .unwrap()
        .as_bytes(),
    );
    call(
        &server,
        &bob,
        "/v1/first-party/call/mls-offer",
        &json!({
            "binding": bob, "callId": call_id, "expectedRevision": revision,
            "recipientSignerKeyId": bob_session.signer_key_id,
            "recipientKeyPackageBase64Url": URL_SAFE_NO_PAD.encode(&bob_package.bytes),
            "recipientSignatureBase64Url": URL_SAFE_NO_PAD.encode(recipient_signature.to_bytes()),
        }),
    )
    .expect("Bob's trusted Device publishes public MLS package");
    let offered_step = call(
        &server,
        &bob,
        "/v1/first-party/call/mls-offer",
        &json!({
            "binding": bob, "callId": call_id, "expectedRevision": revision,
            "recipientSignerKeyId": bob_session.signer_key_id,
            "recipientKeyPackageBase64Url": URL_SAFE_NO_PAD.encode(&bob_package.bytes),
            "recipientSignatureBase64Url": URL_SAFE_NO_PAD.encode(recipient_signature.to_bytes()),
            "includeNext": true,
        }),
    )
    .expect("idempotent offer with next step");
    assert_eq!(offered_step["offerStored"], true);
    assert_eq!(offered_step["next"]["descriptor"]["deviceId"], bob.device);
    // The recipient never receives offers; no Welcome exists yet.
    assert!(offered_step["next"]["offers"].is_null());
    assert!(offered_step["next"]["bootstrap"].is_null());
    let offers = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-offers",
        &json!({
            "binding": alice, "callId": call_id, "expectedRevision": revision,
        }),
    )
    .expect("Alice may read only active Call's recipient offers");
    assert_eq!(offers["offers"].as_array().unwrap().len(), 1);
    assert_eq!(offers["offers"][0]["recipientDeviceId"], bob.device);
    let creator_step = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-descriptor",
        &json!({"binding": alice, "callId": call_id, "expectedRevision": revision, "includeNext": true}),
    )
    .expect("one read: descriptor + verified recipient offers");
    assert_eq!(creator_step["descriptor"], created_descriptor);
    assert_eq!(creator_step["offers"], offers["offers"]);
    assert!(creator_step["bootstrap"].is_null());
    // The piggybacked read keeps the Call-revision CAS and the participant fence.
    for (binding, expected) in [(&alice, revision + 1), (&carol, revision)] {
        assert_eq!(
            call(
                &server,
                binding,
                "/v1/first-party/call/mls-descriptor",
                &json!({"binding": binding, "callId": call_id, "expectedRevision": expected, "includeNext": true}),
            )
            .err(),
            Some(StatusCode::FORBIDDEN)
        );
    }
    // Routes without a next step still refuse unknown fields.
    assert!(
        call(
            &server,
            &alice,
            "/v1/first-party/call/mls-offers",
            &json!({"binding": alice, "callId": call_id, "expectedRevision": revision, "includeNext": true}),
        )
        .is_err()
    );

    let artifacts = stage_transition(
        &alice_provider,
        &mut alice_mls,
        &scope,
        &group_id,
        &MlsTransitionInput::Add(vec![MlsDeviceAdmission {
            device_id: bob_id.clone(),
            key_package: bob_package.bytes.clone(),
        }]),
    )
    .expect("local OpenMLS Add and Welcome");
    let event_id = "fp-endpoint-mls-acceptance-add-1";
    let next_ref = artifacts
        .next_crypto_state
        .state_ref
        .as_ref()
        .unwrap()
        .as_str();
    let welcome = artifacts.welcome.as_ref().expect("recipient Welcome");
    let sender_proof = encoded_proof(
        "ucr-first-party-endpoint-mls-add-peer.v1",
        &json!([
            alice.tenant_id,
            alice.namespace_id,
            alice.participant_id,
            alice.device,
            alice_session.signer_key_id,
            call_id,
            revision,
            descriptor["groupId"].as_str().unwrap(),
            0,
            event_id,
            artifacts.next_crypto_state.epoch,
            next_ref,
            bob.device,
            bob_session.signer_key_id,
            package_digest,
            sha256_b64(&artifacts.commit),
            sha256_b64(welcome),
        ]),
    )
    .unwrap();
    let sender_signature = alice_signer.sign(sender_proof.as_bytes());
    let add_peer_request = json!({
        "binding": alice, "callId": call_id, "expectedRevision": revision,
        "groupRevision": 0, "eventId": event_id,
        "cryptoEpoch": artifacts.next_crypto_state.epoch,
        "cryptoStateRef": next_ref, "recipientDeviceId": bob.device,
        "recipientSignerKeyId": bob_session.signer_key_id,
        "recipientKeyPackageBase64Url": URL_SAFE_NO_PAD.encode(&bob_package.bytes),
        "recipientSignatureBase64Url": URL_SAFE_NO_PAD.encode(recipient_signature.to_bytes()),
        "commitBase64Url": URL_SAFE_NO_PAD.encode(&artifacts.commit),
        "welcomeBase64Url": URL_SAFE_NO_PAD.encode(welcome),
        "signatureBase64Url": URL_SAFE_NO_PAD.encode(sender_signature.to_bytes()),
    });
    let persisted = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-add-peer",
        &add_peer_request,
    )
    .expect("server atomically records signed Commit/Welcome without opening MLS");
    // Simulate an HTTP acknowledgement lost AFTER SQLite committed. The
    // identical Device-signed event must be a durable duplicate, not 409.
    let retried = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-add-peer",
        &add_peer_request,
    )
    .expect("identical signed Commit retries after canonical epoch advance");
    assert_eq!(retried, persisted);
    let mut retried_with_next = add_peer_request.clone();
    retried_with_next["includeNext"] = json!(true);
    let committed_step = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-add-peer",
        &retried_with_next,
    )
    .expect("identical signed Commit retry with next step");
    assert_eq!(committed_step["welcomeStored"], true);
    assert_eq!(
        committed_step["next"]["descriptor"]["cryptoEpoch"],
        artifacts.next_crypto_state.epoch
    );
    assert_eq!(
        committed_step["next"]["descriptor"]["expectedPeerDeviceId"],
        bob.device
    );
    assert!(committed_step["next"]["offers"].is_null());
    assert!(committed_step["next"]["bootstrap"].is_null());
    // A different event ID with the old signature is NOT a retry. The
    // canonical Ed25519 verifier rejects the changed proof as UNAUTHORIZED,
    // before durable Group CAS or any other storage side effect.
    let mut forged = add_peer_request.clone();
    forged["eventId"] = json!("fp-endpoint-mls-forged-replay");
    assert_eq!(
        call(
            &server,
            &alice,
            "/v1/first-party/call/mls-add-peer",
            &forged
        ),
        Err(StatusCode::UNAUTHORIZED)
    );
    let after_forgery = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-descriptor",
        &json!({"binding": alice, "callId": call_id, "expectedRevision": revision}),
    )
    .expect("forged signed event cannot mutate canonical Group");
    assert_eq!(after_forgery["groupRevision"], 1);
    assert_eq!(after_forgery["cryptoStateRef"], next_ref);
    // Even a newly and correctly signed DIFFERENT event cannot reuse the
    // consumed Group revision. The durable CAS, not the HTTP precheck,
    // distinguishes exact idempotency from an unauthorized second Add.
    let stale_event_id = "fp-endpoint-mls-stale-second-add";
    let stale_proof = encoded_proof(
        "ucr-first-party-endpoint-mls-add-peer.v1",
        &json!([
            alice.tenant_id,
            alice.namespace_id,
            alice.participant_id,
            alice.device,
            alice_session.signer_key_id,
            call_id,
            revision,
            descriptor["groupId"].as_str().unwrap(),
            0,
            stale_event_id,
            artifacts.next_crypto_state.epoch,
            next_ref,
            bob.device,
            bob_session.signer_key_id,
            package_digest,
            sha256_b64(&artifacts.commit),
            sha256_b64(welcome),
        ]),
    )
    .unwrap();
    let mut stale = add_peer_request.clone();
    stale["eventId"] = json!(stale_event_id);
    stale["signatureBase64Url"] =
        json!(URL_SAFE_NO_PAD.encode(alice_signer.sign(stale_proof.as_bytes()).to_bytes()));
    assert_eq!(
        call(&server, &alice, "/v1/first-party/call/mls-add-peer", &stale),
        Err(StatusCode::CONFLICT)
    );
    let admitted_descriptor = call(
        &server,
        &alice,
        "/v1/first-party/call/mls-descriptor",
        &json!({"binding": alice, "callId": call_id, "expectedRevision": revision}),
    )
    .expect("read canonical MLS revision after endpoint Add");
    assert_eq!(admitted_descriptor["groupRevision"], 1);
    assert_eq!(
        admitted_descriptor["cryptoEpoch"],
        artifacts.next_crypto_state.epoch
    );
    assert_eq!(admitted_descriptor["cryptoStateRef"], next_ref);
    assert_eq!(admitted_descriptor["expectedPeerDeviceId"], bob.device);
    assert_eq!(
        server
            .store
            .endpoint_mls_direct_call_device_pair(&scope, &group_id)
            .unwrap(),
        Some((alice.device.clone(), bob.device.clone()))
    );
    let recipient_descriptor = call(
        &server,
        &bob,
        "/v1/first-party/call/mls-descriptor",
        &json!({"binding": bob, "callId": call_id, "expectedRevision": revision}),
    )
    .expect("recipient independently reads exact committed creator Device");
    assert_eq!(recipient_descriptor["expectedPeerDeviceId"], alice.device);

    merge_pending(
        &alice_provider,
        &mut alice_mls,
        &scope,
        &group_id,
        &artifacts.next_crypto_state,
    )
    .expect("sender merges locally after durable acceptance");
    let handoff = call(
        &server,
        &bob,
        "/v1/first-party/call/mls-bootstrap",
        &json!({
            "binding": bob, "callId": call_id, "expectedRevision": revision,
        }),
    )
    .expect("only Bob receives encrypted Welcome");
    assert_eq!(handoff["deviceId"], bob.device);
    let recipient_step = call(
        &server,
        &bob,
        "/v1/first-party/call/mls-descriptor",
        &json!({"binding": bob, "callId": call_id, "expectedRevision": revision, "includeNext": true}),
    )
    .expect("one read: committed descriptor + Bob's own Welcome");
    assert_eq!(recipient_step["descriptor"], recipient_descriptor);
    assert_eq!(recipient_step["bootstrap"], handoff);
    assert!(recipient_step["offers"].is_null());
    let delivered_welcome = URL_SAFE_NO_PAD
        .decode(handoff["welcomeBase64Url"].as_str().unwrap())
        .unwrap();
    let mut bob_mls = join_from_welcome(
        &bob_provider,
        &scope,
        &group_id,
        &delivered_welcome,
        &artifacts.next_crypto_state,
    )
    .expect("recipient decrypts Welcome using his own MLS private key");
    let alice_secret = export_group_media_secret(
        &alice_provider,
        &alice_mls,
        &scope,
        &group_id,
        &artifacts.next_crypto_state,
    )
    .unwrap();
    let bob_secret = export_group_media_secret(
        &bob_provider,
        &bob_mls,
        &scope,
        &group_id,
        &artifacts.next_crypto_state,
    )
    .unwrap();
    // A real authenticated media frame proves that the two endpoint-only
    // OpenMLS exporters interoperate. We intentionally do NOT implement
    // PartialEq on secret key material or leak its bytes into test output.
    let media_context = GroupMediaE2eeContext {
        scope: scope.clone(),
        call_id: CallId::from_opaque(opaque(&call_id).unwrap()),
        group_id: group_id.clone(),
        negotiation_ref: opaque("endpoint-mls-test-negotiation").unwrap(),
        negotiation_generation: 1,
        crypto_epoch: artifacts.next_crypto_state.epoch,
        crypto_state_ref: artifacts.next_crypto_state.state_ref.clone().unwrap(),
        crypto_suite: CryptoSuite::UcrV1,
    };
    let signing_key = SigningKeyMaterial::from_seed([71; 32]);
    let wire = seal_endpoint_group_media_wire(
        &alice_secret,
        &media_context,
        GroupMediaFrameHeader {
            scope: scope.clone(),
            call_id: media_context.call_id.clone(),
            group_id: group_id.clone(),
            stream_id: opaque("endpoint-mls-test-video").unwrap(),
            source: alice_session.subject.principal.clone(),
            source_device_id: alice_id.clone(),
            negotiation_ref: media_context.negotiation_ref.clone(),
            negotiation_generation: media_context.negotiation_generation,
            crypto_epoch: media_context.crypto_epoch,
            crypto_state_ref: media_context.crypto_state_ref.clone(),
            crypto_suite: media_context.crypto_suite,
            header_version: ucr_protocol::SFU_FORWARD_WIRE_VERSION,
            media_kind: MediaKind::Video,
            video_source_kind: Some(VideoSourceKind::Camera),
            sequence: 1,
            media_timestamp: 90_000,
            keyframe: true,
        },
        b"only recipient OpenMLS endpoints can decrypt this video",
        KeyId::from_opaque(opaque("endpoint-mls-test-signature").unwrap()),
        &signing_key,
    )
    .expect("endpoint encrypts authenticated video");
    assert_eq!(
        open_endpoint_group_media_wire(
            &bob_secret,
            &media_context,
            &wire,
            signing_key.verifying_key(),
        )
        .expect("peer decrypts the same video with a distinct local MLS provider"),
        b"only recipient OpenMLS endpoints can decrypt this video",
    );

    // Self-service accounts own NO tenant-wide media permissions. Joining an
    // accepted direct Call must nevertheless succeed end-to-end (signup -> call
    // -> join -> media) through durable grants bound to exactly the derived
    // media Call, and must never mint tenant-wide media grants as a side effect.
    let subjects = [&alice, &bob].map(|binding| session_of(&server, binding).subject);
    let media_permission_free = |grants: &[PermissionGrant]| {
        grants.iter().all(|grant| {
            !first_party_media::FIRST_PARTY_MEDIA_PERMISSIONS.contains(&grant.permission.as_str())
        })
    };
    for subject in &subjects {
        assert!(media_permission_free(
            &server.store.permission_grants_for(subject).unwrap()
        ));
    }
    let derived_media_call_id = first_party_media::media_runtime_ids(
        &scope,
        &CallId::from_opaque(opaque(&call_id).unwrap()),
    )
    .unwrap()
    .call_id;
    // A separate explicit grant must survive the entire Call lifecycle.
    server
        .store
        .grant_permission(&PermissionGrant {
            grantee: subjects[0].clone(),
            permission: ucr_protocol::CALL_OBSERVE_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope.clone()),
        })
        .unwrap();
    let grants_before_join = subjects
        .iter()
        .map(|subject| server.store.permission_grants_for(subject).unwrap())
        .collect::<Vec<_>>();
    let media_request = |subject: &ScopedPrincipal, permission: &str| AuthorizationRequest {
        subject: subject.clone(),
        permission: permission.to_owned(),
        resource_scope: subject.scope.clone(),
    };

    // A third person never sees nor joins the Call.
    assert!(join_accepted(&server, &carol, &call_id, revision).is_err());

    let grants = [&alice, &bob].map(|binding| {
        join_accepted(&server, binding, &call_id, revision).expect("accepted participant Join")
    });
    let tokens = grants.clone().map(|grant| {
        // The SDK contract is unchanged: the response names the direct Call.
        assert_eq!(grant["callId"], call_id.as_str());
        grant["joinFragment"]
            .as_str()
            .unwrap()
            .strip_prefix("#ucr_join=")
            .unwrap()
            .to_owned()
    });
    let claims = tokens.clone().map(|token| {
        server
            .issuer
            .verify_signed_claims(&token, now_unix_ms().unwrap())
            .expect("first-party grant signed by the realtime issuer")
    });
    // A separate BFF/realtime process cannot rely on the issuer's in-memory
    // grants. Both signed Joins must exist in the SAME canonical SQLite owner,
    // visible through an independent connection and verifiable after restart.
    let other_store = SqliteLocalStore::open(&db.0).expect("independent SQLite handle");
    let independent_issuer = JoinTokenIssuer::new(
        JoinTokenKey::from_bytes([9; 32]),
        "https://call.example.invalid/client.html",
    )
    .expect("independent issuer");
    for (claim, token) in claims.iter().zip(&tokens) {
        assert!(
            independent_issuer
                .verify(token, now_unix_ms().unwrap())
                .is_err(),
            "a new issuer has no process-local grant"
        );
        assert_eq!(
            independent_issuer
                .verify_signed_claims(token, now_unix_ms().unwrap())
                .expect("signed claims survive restart"),
            *claim
        );
        let durable = other_store
            .conference_join_grant(&claim.scope, &claim.session_id)
            .expect("canonical grant lookup")
            .expect("first-party Join must be durable");
        assert_eq!(durable.call_id, claim.call_id);
        assert_eq!(durable.participant, claim.participant);
        assert_eq!(durable.device_id, claim.device_id.clone().unwrap());
        assert_eq!(
            durable.integration_id.as_opaque().as_str(),
            "ucr-first-party-direct-media"
        );
        assert!(!durable.revoked);
    }
    // Both grants name ONE derived media Group Call, bound to the exact Device.
    assert_eq!(claims[0].call_id, claims[1].call_id);
    assert!(claims[0].call_id.as_opaque().as_str().starts_with("fp-m-"));
    assert_ne!(claims[0].call_id.as_opaque().as_str(), call_id);
    assert_eq!(
        claims[0].device_id.as_ref().map(|d| d.as_opaque().as_str()),
        Some(alice.device.as_str())
    );
    assert_eq!(
        claims[1].device_id.as_ref().map(|d| d.as_opaque().as_str()),
        Some(bob.device.as_str())
    );

    // Repeating the Join is idempotent and keeps the media Group exact.
    join_accepted(&server, &alice, &call_id, revision).expect("idempotent re-prepare");
    let media = server
        .store
        .call(&claims[0].scope, &claims[0].call_id)
        .unwrap()
        .expect("media Call");
    assert_eq!(media.participants.len(), 2);
    let group_id = first_party_media::media_runtime_ids(
        &claims[0].scope,
        &CallId::from_opaque(opaque(&call_id).unwrap()),
    )
    .unwrap()
    .group_id;
    let members = server
        .store
        .group_memberships(&claims[0].scope, &group_id, 16)
        .unwrap()
        .into_iter()
        .filter(|membership| membership.state == GroupMemberState::Active)
        .map(|membership| membership.member)
        .collect::<Vec<PrincipalRef>>();
    assert_eq!(
        members.len(),
        2,
        "only the two accepted endpoint participants: {members:?}"
    );
    assert!(members.contains(&claims[0].participant));
    assert!(members.contains(&claims[1].participant));

    // Realtime uses a SECOND SQLite connection, not the BFF's in-process
    // store handle. A Hangup committed by BFF must be observed by the
    // independently instantiated Realtime owner on its next authorization.
    let realtime_store =
        Arc::new(SqliteLocalStore::open(&db.0).expect("independent Realtime SQLite"));
    let realtime_registry = Arc::new(ucr_realtime::RealtimeSessionRegistry::new(16, 4));
    let (e2ee_ingress_tx, mut e2ee_ingress_rx) =
        tokio::sync::mpsc::channel(ucr_webrtc::LIVE_WEBRTC_E2EE_INGRESS_CAPACITY);
    let live_provider = Arc::new(
        LiveWebRtcProvider::with_e2ee_ingress(e2ee_ingress_tx)
            .expect("live first-party WebRTC provider"),
    );
    let provider: Arc<dyn WebRtcProvider> = live_provider.clone();
    let realtime = GrpcRealtimeService::with_webrtc(
        Arc::new(ucr_core::SystemServiceQuotaClock),
        Arc::clone(&realtime_store),
        Arc::clone(&realtime_store),
        Arc::clone(&server.issuer),
        Arc::clone(&realtime_registry),
        Arc::new(ucr_conference::ConferenceRuntimeState::new()),
        RealtimeWebRtcDependencies::new(provider, Arc::new(WebRtcSessionConfigFactory::default())),
    )
    .with_mls_admission_store(Arc::clone(&realtime_store));
    // The BFF and gRPC surface share the exact provider, registry and close
    // retry queue. A terminal BFF response must await this owner's close ack.
    server.realtime_service = Some(realtime.clone());
    let mut generations = Vec::new();
    for (claim, token) in claims.iter().zip(&tokens) {
        let joined = realtime
            .join_realtime(realtime_join_request(claim, token))
            .await
            .unwrap()
            .into_inner();
        match joined.result {
            Some(pb::realtime_join_response::Result::Session(session)) => {
                assert_eq!(
                    session.admission_state,
                    pb::RealtimeAdmissionState::Admitted as i32
                );
                generations.push(session.session_sequence);
            }
            other => panic!("direct-call participant was not admitted: {other:?}"),
        }
    }
    // The live browser explicitly installs its receive selections after Join.
    // A successful Join is not an implicit Conference subscription: exercise
    // the same canonical SFU subscription RPC the production client uses,
    // rather than weakening the SFU's opt-in recipient boundary.
    let bob_lookup = realtime_join_request(&claims[1], &tokens[1]).into_inner();
    let alice_source = pb::PrincipalRef {
        principal_id: Some(pb::OpaqueId {
            value: claims[0]
                .participant
                .principal_id
                .as_opaque()
                .as_wire_bytes()
                .to_vec(),
        }),
        kind: pb::PrincipalKind::Person as i32,
    };
    let mut subscribe = tonic::Request::new(pb::RealtimeSetSubscriptionsRequest {
        scope: bob_lookup.scope,
        call_id: bob_lookup.call_id,
        session_id: bob_lookup.session_id,
        subscriptions: [pb::MediaKind::Audio, pb::MediaKind::Video]
            .into_iter()
            .map(|media_kind| pb::ConferenceMediaSubscription {
                source: Some(alice_source.clone()),
                media_kind: media_kind as i32,
                stream_id: None,
            })
            .collect(),
    });
    subscribe.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[1]).parse().unwrap(),
    );
    let subscribed = realtime
        .set_subscriptions(subscribe)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            subscribed.result.as_ref(),
            Some(pb::realtime_set_subscriptions_response::Result::Acknowledgement(_))
        ),
        "Bob must explicitly authorize the canonical encrypted receive path: {subscribed:?}"
    );

    // Heartbeat keeps the Join generation fence.
    for ((claim, token), generation) in claims.iter().zip(&tokens).zip(&generations) {
        let join = realtime_join_request(claim, token).into_inner();
        // Zero is forbidden for direct-call media, and an obsolete Join
        // generation cannot refresh the newer session's liveness.
        for (sequence, ok) in [(*generation, true), (generation + 1, false), (0, false)] {
            let mut beat = tonic::Request::new(pb::RealtimeHeartbeatRequest {
                scope: join.scope.clone(),
                call_id: join.call_id.clone(),
                session_id: join.session_id.clone(),
                expected_session_sequence: sequence,
            });
            beat.metadata_mut().insert(
                ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
                format!("Bearer {token}").parse().unwrap(),
            );
            let result = realtime
                .heartbeat_realtime(beat)
                .await
                .unwrap()
                .into_inner()
                .result;
            assert_eq!(
                matches!(
                    result,
                    Some(pb::realtime_heartbeat_response::Result::Acknowledgement(_))
                ),
                ok,
                "heartbeat sequence {sequence}: {result:?}"
            );
        }
    }

    // A plain media Group Call has no Universal mute policy: a speaking level
    // is accepted (regression: every level > 0 was refused with 409).
    let audio = |claim: &ucr_realtime::RealtimeSessionClaims, token: &str| {
        let join = realtime_join_request(claim, token).into_inner();
        let mut request = tonic::Request::new(pb::RealtimeReportAudioLevelRequest {
            scope: join.scope,
            call_id: join.call_id,
            session_id: join.session_id,
            level: 42,
        });
        request.metadata_mut().insert(
            ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
            format!("Bearer {token}").parse().unwrap(),
        );
        request
    };
    let level = realtime
        .report_audio_level(audio(&claims[0], &tokens[0]))
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            level.result,
            Some(pb::realtime_report_audio_level_response::Result::Acknowledgement(_))
        ),
        "{level:?}"
    );

    // Media authority exists ONLY inside the derived media Call: it authorizes
    // the SFU/conference per-call checks, but never tenant-wide nor another Call.
    let other_call = CallId::from_opaque(opaque("fp-m-unrelated-call").unwrap());
    for subject in &subjects {
        for permission in first_party_media::FIRST_PARTY_MEDIA_PERMISSIONS {
            let request = media_request(subject, permission);
            server
                .store
                .authorize_in_call(&request, &derived_media_call_id)
                .expect("call-scoped media permission inside the media Call");
            assert!(
                server.store.authorize(&request).is_err(),
                "never tenant-wide"
            );
            assert!(
                server
                    .store
                    .authorize_in_call(&request, &other_call)
                    .is_err(),
                "never another Call"
            );
        }
        assert!(media_permission_free(
            &server.store.permission_grants_for(subject).unwrap()
        ));
    }
    // A third person cannot borrow the participants' call-scoped grants.
    let carol_subject = session_of(&server, &carol).subject;
    assert!(
        server
            .store
            .authorize_in_call(
                &media_request(&carol_subject, ucr_protocol::AUDIO_SEND_PERMISSION),
                &derived_media_call_id
            )
            .is_err()
    );

    // An Identity may own several independently trusted active Devices.
    // Enrollment of a second Alice Device must not replace the exact Alice
    // Device committed into the endpoint-owned MLS Group or deny the Call.
    // This exercises real canonical SQLite Device/Trust state across BFF and
    // Realtime connections, not a fabricated trust map.
    let (alice_extra, _, _) = recover(
        &server,
        &alice,
        &alice_recovery,
        "alice-extra-active-device",
        44,
    )
    .expect("independently authenticated second Alice Device");
    assert_eq!(
        server
            .store
            .active_devices_for_identity(&scope, &identity(&alice).unwrap(), 8)
            .unwrap()
            .len(),
        2
    );

    // The same already-admitted Device can inspect MLS while the Call is live.
    // This positive control prevents a post-Hangup denial from passing merely
    // because the RPC was never wired or the bearer was always invalid.
    let mls_lookup = realtime_join_request(&claims[0], &tokens[0]).into_inner();
    let mut live_mls = tonic::Request::new(pb::RealtimeGetMlsAdmissionContextRequest {
        scope: mls_lookup.scope.clone(),
        call_id: mls_lookup.call_id.clone(),
        session_id: mls_lookup.session_id.clone(),
    });
    live_mls.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[0]).parse().unwrap(),
    );
    let live_mls = realtime
        .get_mls_admission_context(live_mls)
        .await
        .unwrap()
        .into_inner();
    let Some(pb::realtime_get_mls_admission_context_response::Result::Context(context)) =
        live_mls.result.as_ref()
    else {
        panic!("active accepted Call must admit the Device MLS context: {live_mls:?}");
    };
    assert!(context.media_negotiation_ref.is_some());
    assert!(context.media_negotiation_generation > 0);
    assert!(context.group_crypto_epoch > 0);
    assert_eq!(
        context.trusted_device_keys.len(),
        2,
        "first-party media must bind both independently trusted endpoint Devices"
    );
    assert_ne!(
        context.trusted_device_keys[0].device_id, context.trusted_device_keys[1].device_id,
        "a single Device cannot impersonate both media endpoints"
    );
    // The realtime trust roster must match the canonical endpoint MLS Add,
    // not just any currently active Device of each Identity.
    let committed = realtime_store
        .endpoint_mls_direct_call_device_pair(&claims[0].scope, &group_id)
        .unwrap()
        .expect("committed endpoint-owned Add Device pair");
    assert_eq!(committed.0, alice.device);
    assert_eq!(committed.1, bob.device);
    assert!(
        context.trusted_device_keys.iter().all(|key| {
            key.device_id
                .as_ref()
                .is_some_and(|device| device.value.as_slice() != alice_extra.device.as_bytes())
        }),
        "an additional trusted Device must not replace or join the committed MLS pair"
    );
    for expected in [&committed.0, &committed.1] {
        assert!(
            context.trusted_device_keys.iter().any(|key| {
                key.device_id
                    .as_ref()
                    .is_some_and(|device| device.value.as_slice() == expected.as_bytes())
            }),
            "the committed endpoint Device must be present in realtime trust"
        );
    }

    // Exercise the complete repo-local first-party media path with two independent
    // LiveWebRtcProvider peers. This is real loopback WebRTC/DataChannel transport,
    // not a browser mock, but it intentionally does not claim physical devices,
    // camera/microphone capture, public TURN or production NAT traversal.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (alice_peer, alice_channel, alice_offer_id) =
        first_party_browser_webrtc_peer(&realtime, &claims[0], &tokens[0]).await;
    let (bob_peer, bob_channel, bob_offer_id) =
        first_party_browser_webrtc_peer(&realtime, &claims[1], &tokens[1]).await;
    assert_ne!(alice_offer_id, bob_offer_id);
    assert_eq!(
        live_provider
            .session_offer_id(&claims[0].session_id)
            .unwrap(),
        alice_offer_id
    );
    assert_eq!(
        live_provider
            .session_offer_id(&claims[1].session_id)
            .unwrap(),
        bob_offer_id
    );

    let (delivered_tx, mut delivered_rx) = tokio::sync::mpsc::channel(2);
    let bob_reassembler = Arc::new(tokio::sync::Mutex::new(WebRtcE2eeReassembler::new()));
    bob_channel.on_message(Box::new(move |message| {
        let delivered_tx = delivered_tx.clone();
        let bob_reassembler = Arc::clone(&bob_reassembler);
        Box::pin(async move {
            if message.is_string {
                let _ = delivered_tx
                    .send(Err("unexpected text on the E2EE DataChannel".to_owned()))
                    .await;
                return;
            }
            let mut reassembler = bob_reassembler.lock().await;
            match reassembler.push_chunk(message.data.as_ref()) {
                Ok(Some(envelope)) => {
                    let _ = delivered_tx.send(Ok(envelope)).await;
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = delivered_tx.send(Err(format!("{error:?}"))).await;
                }
            }
        })
    }));

    // Bind the media frame to the actual derived Call, its durable negotiation
    // generation and the endpoint-owned MLS epoch, not the parent contact Call.
    let media_call_record = realtime_store
        .call(&claims[0].scope, &claims[0].call_id)
        .unwrap()
        .expect("canonical derived media Call");
    let live_negotiation_ref = media_call_record
        .media_negotiation_ref
        .clone()
        .expect("canonical media negotiation reference");
    assert!(media_call_record.media_negotiation_generation > 0);
    let live_media_context = GroupMediaE2eeContext {
        scope: claims[0].scope.clone(),
        call_id: claims[0].call_id.clone(),
        group_id: group_id.clone(),
        negotiation_ref: live_negotiation_ref,
        negotiation_generation: media_call_record.media_negotiation_generation,
        crypto_epoch: artifacts.next_crypto_state.epoch,
        crypto_state_ref: artifacts
            .next_crypto_state
            .state_ref
            .clone()
            .expect("committed endpoint MLS state reference"),
        crypto_suite: CryptoSuite::UcrV1,
    };
    let canonical_media_signer = SigningKeyMaterial::from_seed([41; 32]);
    assert_eq!(
        canonical_media_signer.verifying_key().0,
        alice_signer.verifying_key().to_bytes(),
        "media frames must use Alice's canonical trusted Device signing key"
    );
    let live_wire = seal_endpoint_group_media_wire(
        &alice_secret,
        &live_media_context,
        GroupMediaFrameHeader {
            scope: live_media_context.scope.clone(),
            call_id: live_media_context.call_id.clone(),
            group_id: live_media_context.group_id.clone(),
            stream_id: opaque("first-party-live-webrtc-video").unwrap(),
            source: alice_session.subject.principal.clone(),
            source_device_id: alice_id.clone(),
            negotiation_ref: live_media_context.negotiation_ref.clone(),
            negotiation_generation: live_media_context.negotiation_generation,
            crypto_epoch: live_media_context.crypto_epoch,
            crypto_state_ref: live_media_context.crypto_state_ref.clone(),
            crypto_suite: live_media_context.crypto_suite,
            header_version: 2,
            media_kind: MediaKind::Video,
            video_source_kind: Some(VideoSourceKind::Camera),
            sequence: 1,
            media_timestamp: 90_000,
            keyframe: true,
        },
        b"first-party endpoint MLS media over live WebRTC",
        KeyId::from_opaque(opaque(&alice_session.signer_key_id).unwrap()),
        &canonical_media_signer,
    )
    .expect("seal canonical endpoint MLS media wire");
    let live_envelope =
        decode_sfu_forward_envelope(&live_wire).expect("decode canonical SFU envelope");
    for chunk in encode_webrtc_e2ee_chunks(&live_envelope, 100).expect("chunk E2EE envelope") {
        alice_channel
            .send(&bytes::Bytes::from(chunk))
            .await
            .expect("Alice sends encrypted media over live WebRTC");
    }

    let ingress = tokio::time::timeout(std::time::Duration::from_secs(8), e2ee_ingress_rx.recv())
        .await
        .expect("live provider ingress deadline")
        .expect("live provider must emit Alice's reassembled E2EE envelope");
    assert_eq!(ingress.session_id, claims[0].session_id);
    assert_eq!(ingress.envelope, live_envelope);
    let ingress_claims = realtime_registry
        .active_claims_for_ingress(
            &ingress.session_id,
            &ingress.envelope.frame.header.scope,
            &ingress.envelope.frame.header.call_id,
            now_unix_ms().unwrap(),
        )
        .expect("bind DataChannel ingress to Alice's active signed Join");
    assert_eq!(ingress_claims.session_id, claims[0].session_id);
    assert_eq!(ingress_claims.device_id, claims[0].device_id);

    let sink_accepted = Arc::new(AtomicUsize::new(0));
    let sink = FirstPartyWebRtcForwardSink {
        registry: Arc::clone(&realtime_registry),
        provider: Arc::clone(&live_provider),
        accepted: Arc::clone(&sink_accepted),
    };
    let accepted = tokio::task::block_in_place(|| {
        realtime.forward_authenticated_e2ee_media(&ingress_claims, &ingress.envelope, &sink)
    });
    assert_eq!(
        accepted,
        Ok(1),
        "canonical SFU path must accept one Bob recipient"
    );
    let received = tokio::time::timeout(std::time::Duration::from_secs(8), delivered_rx.recv())
        .await
        .expect("Bob DataChannel receive deadline")
        .expect("Bob must receive the forwarded E2EE envelope")
        .expect("Bob DataChannel must receive canonical binary chunks");
    assert_eq!(received, ingress.envelope);
    let plaintext = open_endpoint_group_media_payload(
        &bob_secret,
        &live_media_context,
        &received.frame,
        canonical_media_signer.verifying_key(),
    )
    .expect("Bob decrypts with his independently exported endpoint MLS secret");
    assert_eq!(
        plaintext,
        b"first-party endpoint MLS media over live WebRTC"
    );
    assert_eq!(sink_accepted.load(Ordering::SeqCst), 1);
    assert!(
        delivered_rx.try_recv().is_err(),
        "one source envelope must not be duplicated to Bob"
    );

    // A second BFF process can revoke Alice's durable Join while the parent
    // and derived media Calls are STILL ACTIVE. This is a stronger regression
    // than a denial after Hangup: the live Call cannot mask a missing grant
    // recheck, and Bob's independent grant must remain usable.
    other_store
        .revoke_conference_join_grant(&claims[0].scope, &claims[0].session_id)
        .expect("cross-connection active Call revoke");
    assert!(
        server
            .store
            .conference_join_grant(&claims[0].scope, &claims[0].session_id)
            .unwrap()
            .unwrap()
            .revoked,
        "revoke must be visible through the original SQLite handle"
    );
    let mut revoked_mls = tonic::Request::new(pb::RealtimeGetMlsAdmissionContextRequest {
        scope: mls_lookup.scope.clone(),
        call_id: mls_lookup.call_id.clone(),
        session_id: mls_lookup.session_id.clone(),
    });
    revoked_mls.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[0]).parse().unwrap(),
    );
    let revoked_mls = realtime
        .get_mls_admission_context(revoked_mls)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            revoked_mls.result,
            Some(pb::realtime_get_mls_admission_context_response::Result::Error(_))
        ),
        "revoked Alice must lose MLS admission before Hangup: {revoked_mls:?}"
    );
    let revoked_media_forward = tokio::task::block_in_place(|| {
        realtime.forward_authenticated_e2ee_media(&ingress_claims, &ingress.envelope, &sink)
    });
    assert!(
        revoked_media_forward.is_err(),
        "a cross-process Join tombstone must stop the live WebRTC→SFU media path while the Call remains active"
    );
    assert_eq!(
        sink_accepted.load(Ordering::SeqCst),
        1,
        "revoked Alice must be denied before another recipient sink acceptance"
    );
    // A revoked Join must also lose its active media-operation authority,
    // not merely access to MLS descriptors. Audio-level reporting is an
    // authenticated Realtime operation, NOT proof of physical audio transport.
    let revoked_audio = realtime
        .report_audio_level(audio(&claims[0], &tokens[0]))
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            revoked_audio.result,
            Some(pb::realtime_report_audio_level_response::Result::Error(_))
        ),
        "revoked Alice must lose active media-operation authority: {revoked_audio:?}"
    );
    // The same cross-process tombstone must fence all MLS mutation/read
    // surfaces and the active lease, not just the admission descriptor. The
    // direct Call remains ACTIVE throughout these checks, so its eventual
    // Hangup cannot accidentally explain the denial.
    let mut revoked_register = tonic::Request::new(pb::RealtimeRegisterMlsKeyPackageRequest {
        scope: mls_lookup.scope.clone(),
        call_id: mls_lookup.call_id.clone(),
        session_id: mls_lookup.session_id.clone(),
        key_package: vec![0xA5],
    });
    revoked_register.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[0]).parse().unwrap(),
    );
    let revoked_register = realtime
        .register_mls_key_package(revoked_register)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            revoked_register.result,
            Some(pb::realtime_register_mls_key_package_response::Result::Error(_))
        ),
        "cross-process revoke must deny active-Call MLS KeyPackage writes: {revoked_register:?}"
    );
    let mut revoked_bootstrap = tonic::Request::new(pb::RealtimeGetMlsBootstrapRequest {
        scope: mls_lookup.scope.clone(),
        call_id: mls_lookup.call_id.clone(),
        session_id: mls_lookup.session_id.clone(),
    });
    revoked_bootstrap.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[0]).parse().unwrap(),
    );
    let revoked_bootstrap = realtime
        .get_mls_bootstrap(revoked_bootstrap)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            revoked_bootstrap.result,
            Some(pb::realtime_get_mls_bootstrap_response::Result::Error(_))
        ),
        "cross-process revoke must deny active-Call MLS bootstrap: {revoked_bootstrap:?}"
    );
    let mut revoked_heartbeat = tonic::Request::new(pb::RealtimeHeartbeatRequest {
        scope: mls_lookup.scope.clone(),
        call_id: mls_lookup.call_id.clone(),
        session_id: mls_lookup.session_id.clone(),
        expected_session_sequence: generations[0],
    });
    revoked_heartbeat.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[0]).parse().unwrap(),
    );
    let revoked_heartbeat = realtime
        .heartbeat_realtime(revoked_heartbeat)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            revoked_heartbeat.result,
            Some(pb::realtime_heartbeat_response::Result::Error(_))
        ),
        "cross-process revoke must not refresh the active Join lease: {revoked_heartbeat:?}"
    );

    let bob_audio = realtime
        .report_audio_level(audio(&claims[1], &tokens[1]))
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            bob_audio.result,
            Some(pb::realtime_report_audio_level_response::Result::Acknowledgement(_))
        ),
        "revoking Alice must not deny Bob's independent media operation: {bob_audio:?}"
    );
    let bob_lookup = realtime_join_request(&claims[1], &tokens[1]).into_inner();
    let mut bob_live_mls = tonic::Request::new(pb::RealtimeGetMlsAdmissionContextRequest {
        scope: bob_lookup.scope,
        call_id: bob_lookup.call_id,
        session_id: bob_lookup.session_id,
    });
    bob_live_mls.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[1]).parse().unwrap(),
    );
    let bob_live_mls = realtime
        .get_mls_admission_context(bob_live_mls)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            bob_live_mls.result,
            Some(pb::realtime_get_mls_admission_context_response::Result::Context(_))
        ),
        "revoking Alice must not revoke Bob's independently admitted Device: {bob_live_mls:?}"
    );

    // Exercise a second real endpoint epoch transition (Rekey), then remove
    // Bob. The old recipient exporter and an isolated relay leaf must not
    // derive the current epoch's media key after either transition.
    let rekey_artifacts = stage_transition(
        &alice_provider,
        &mut alice_mls,
        &scope,
        &group_id,
        &MlsTransitionInput::Rekey,
    )
    .expect("endpoint-only MLS rekey");
    process_commit(
        &bob_provider,
        &mut bob_mls,
        &scope,
        &group_id,
        &rekey_artifacts.commit,
        &rekey_artifacts.next_crypto_state,
    )
    .expect("remaining endpoint processes rekey commit");
    merge_pending(
        &alice_provider,
        &mut alice_mls,
        &scope,
        &group_id,
        &rekey_artifacts.next_crypto_state,
    )
    .expect("sender merges rekey after local commit");
    let alice_rekey_secret = export_group_media_secret(
        &alice_provider,
        &alice_mls,
        &scope,
        &group_id,
        &rekey_artifacts.next_crypto_state,
    )
    .unwrap();
    let bob_rekey_secret = export_group_media_secret(
        &bob_provider,
        &bob_mls,
        &scope,
        &group_id,
        &rekey_artifacts.next_crypto_state,
    )
    .unwrap();
    let mut rekey_context = media_context.clone();
    rekey_context.crypto_epoch = rekey_artifacts.next_crypto_state.epoch;
    rekey_context.crypto_state_ref = rekey_artifacts.next_crypto_state.state_ref.clone().unwrap();
    let rekey_wire = seal_endpoint_group_media_wire(
        &alice_rekey_secret,
        &rekey_context,
        GroupMediaFrameHeader {
            scope: scope.clone(),
            call_id: media_context.call_id.clone(),
            group_id: group_id.clone(),
            stream_id: opaque("endpoint-mls-test-video").unwrap(),
            source: alice_session.subject.principal.clone(),
            source_device_id: alice_id.clone(),
            negotiation_ref: rekey_context.negotiation_ref.clone(),
            negotiation_generation: rekey_context.negotiation_generation,
            crypto_epoch: rekey_context.crypto_epoch,
            crypto_state_ref: rekey_context.crypto_state_ref.clone(),
            crypto_suite: rekey_context.crypto_suite,
            header_version: ucr_protocol::SFU_FORWARD_WIRE_VERSION,
            media_kind: MediaKind::Video,
            video_source_kind: Some(VideoSourceKind::Camera),
            sequence: 2,
            media_timestamp: 180_000,
            keyframe: true,
        },
        b"rekeyed endpoint-only video",
        KeyId::from_opaque(opaque("endpoint-mls-test-signature").unwrap()),
        &signing_key,
    )
    .expect("sender encrypts at the rekeyed epoch");
    assert_eq!(
        open_endpoint_group_media_wire(
            &bob_rekey_secret,
            &rekey_context,
            &rekey_wire,
            signing_key.verifying_key(),
        )
        .expect("remaining endpoint decrypts rekeyed media"),
        b"rekeyed endpoint-only video",
    );

    let remove_artifacts = stage_transition(
        &alice_provider,
        &mut alice_mls,
        &scope,
        &group_id,
        &MlsTransitionInput::Remove(vec![bob_id.clone()]),
    )
    .expect("endpoint-only MLS Remove for revoked Bob Device");
    merge_pending(
        &alice_provider,
        &mut alice_mls,
        &scope,
        &group_id,
        &remove_artifacts.next_crypto_state,
    )
    .expect("remaining endpoint merges Remove after canonical revoke");
    let alice_after_remove_secret = export_group_media_secret(
        &alice_provider,
        &alice_mls,
        &scope,
        &group_id,
        &remove_artifacts.next_crypto_state,
    )
    .unwrap();
    let mut revoked_context = media_context.clone();
    revoked_context.crypto_epoch = remove_artifacts.next_crypto_state.epoch;
    revoked_context.crypto_state_ref = remove_artifacts
        .next_crypto_state
        .state_ref
        .clone()
        .unwrap();
    let revoked_wire = seal_endpoint_group_media_wire(
        &alice_after_remove_secret,
        &revoked_context,
        GroupMediaFrameHeader {
            scope: scope.clone(),
            call_id: media_context.call_id.clone(),
            group_id: group_id.clone(),
            stream_id: opaque("endpoint-mls-test-video").unwrap(),
            source: alice_session.subject.principal.clone(),
            source_device_id: alice_id.clone(),
            negotiation_ref: revoked_context.negotiation_ref.clone(),
            negotiation_generation: revoked_context.negotiation_generation,
            crypto_epoch: revoked_context.crypto_epoch,
            crypto_state_ref: revoked_context.crypto_state_ref.clone(),
            crypto_suite: revoked_context.crypto_suite,
            header_version: ucr_protocol::SFU_FORWARD_WIRE_VERSION,
            media_kind: MediaKind::Video,
            video_source_kind: Some(VideoSourceKind::Camera),
            sequence: 3,
            media_timestamp: 270_000,
            keyframe: true,
        },
        b"post-revoke endpoint-only video",
        KeyId::from_opaque(opaque("endpoint-mls-test-signature").unwrap()),
        &signing_key,
    )
    .expect("remaining endpoint encrypts after member removal");
    assert_eq!(
        open_endpoint_group_media_wire(
            &alice_after_remove_secret,
            &revoked_context,
            &revoked_wire,
            signing_key.verifying_key(),
        )
        .expect("remaining endpoint opens post-revoke media"),
        b"post-revoke endpoint-only video",
    );
    assert!(
        open_endpoint_group_media_wire(
            &bob_rekey_secret,
            &revoked_context,
            &revoked_wire,
            signing_key.verifying_key(),
        )
        .is_err(),
        "removed Device's previous epoch exporter cannot decrypt post-revoke media"
    );
    assert!(
        !server
            .store
            .server_possesses_mls_group(&scope, &group_id)
            .unwrap(),
        "server OpenMLS custody remains empty after endpoint rekey and Remove"
    );
    // Exercise a separate server-side OpenMLS provider, not a fabricated
    // zero exporter. The server may know the public Group ID and signed
    // Commit/Welcome bytes, but it has no endpoint KeyPackage private state.
    // A same-ID group created with the reserved relay Device is unrelated and
    // cannot process the endpoint-only Add or derive the recipient's exporter.
    let server_provider = browser_memory_provider();
    let server_device = ucr_model::DeviceId::from_opaque(opaque("fp-media-host-device").unwrap());
    let server_key_package =
        create_device_key_package(&server_provider, &scope, &server_device).unwrap();
    assert!(
        join_from_welcome(
            &server_provider,
            &scope,
            &group_id,
            &delivered_welcome,
            &artifacts.next_crypto_state,
        )
        .is_err(),
        "the relay's independent Device KeyPackage cannot consume Bob's recipient-only Welcome"
    );
    let (mut server_group, server_state) = create_group(
        &server_provider,
        &scope,
        &group_id,
        &server_device,
        &server_key_package.signer_public_key,
    )
    .expect("isolated relay provider can only create its own unrelated MLS group");
    let server_secret = export_group_media_secret(
        &server_provider,
        &server_group,
        &scope,
        &group_id,
        &server_state,
    )
    .expect("relay can export only its unrelated epoch-zero group secret");
    assert!(
        process_commit(
            &server_provider,
            &mut server_group,
            &scope,
            &group_id,
            &artifacts.commit,
            &artifacts.next_crypto_state,
        )
        .is_err(),
        "server-held relay provider must not process the endpoint-only MLS Add"
    );
    assert!(
        process_commit(
            &server_provider,
            &mut server_group,
            &scope,
            &group_id,
            &rekey_artifacts.commit,
            &rekey_artifacts.next_crypto_state,
        )
        .is_err(),
        "server-held relay provider must not process the endpoint-only MLS Rekey"
    );
    assert!(
        process_commit(
            &server_provider,
            &mut server_group,
            &scope,
            &group_id,
            &remove_artifacts.commit,
            &remove_artifacts.next_crypto_state,
        )
        .is_err(),
        "server-held relay provider must not process the endpoint-only MLS Remove"
    );
    assert!(
        open_endpoint_group_media_wire(
            &server_secret,
            &media_context,
            &wire,
            signing_key.verifying_key(),
        )
        .is_err(),
        "server-held relay provider must not decrypt the authenticated endpoint video wire"
    );
    assert!(
        open_endpoint_group_media_wire(
            &server_secret,
            &rekey_context,
            &rekey_wire,
            signing_key.verifying_key(),
        )
        .is_err(),
        "server-held relay provider must not derive the rekeyed endpoint exporter"
    );
    assert!(
        open_endpoint_group_media_wire(
            &server_secret,
            &revoked_context,
            &revoked_wire,
            signing_key.verifying_key(),
        )
        .is_err(),
        "server-held relay provider must not derive the post-revoke endpoint exporter"
    );
    // The durable media epoch is not a decryption key. Even with the
    // authentic captured ciphertext and sender signature, a caller using
    // a different MLS epoch cannot open the frame. Keep this negative
    // cryptographic assertion in the same real Call/Join acceptance test.
    let mut wrong_epoch_context = media_context.clone();
    wrong_epoch_context.crypto_epoch = media_context.crypto_epoch + 1;
    assert!(
        open_endpoint_group_media_wire(
            &bob_secret,
            &wrong_epoch_context,
            &wire,
            signing_key.verifying_key(),
        )
        .is_err(),
        "media ciphertext must remain bound to the admitted MLS epoch"
    );

    // Hang-up ends the media Call too; no new Join grant and no re-admission.
    let hung = signal_with_provider_cleanup(&server, &bob, &call_id, revision, "hangup")
        .await
        .expect("hangup waits for the shared Realtime provider-close boundary");
    assert_eq!(hung["state"], "terminated");
    assert!(
        live_provider
            .session_offer_id(&claims[0].session_id)
            .is_err(),
        "BFF Hangup must close Alice's actual live WebRTC provider session"
    );
    assert!(
        live_provider
            .session_offer_id(&claims[1].session_id)
            .is_err(),
        "BFF Hangup must close Bob's actual live WebRTC provider session"
    );
    for channel in [&alice_channel, &bob_channel] {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while channel.ready_state()
                != webrtc::data_channel::data_channel_state::RTCDataChannelState::Closed
            {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Hangup must close both remote E2EE DataChannels");
    }
    alice_peer.close().await.expect("close Alice browser peer");
    bob_peer.close().await.expect("close Bob browser peer");
    assert!(
        realtime_registry
            .pending_webrtc_closes()
            .unwrap()
            .is_empty(),
        "BFF must not confirm terminal Direct Call while a local provider close remains pending"
    );
    assert!(
        realtime_registry.active_claims_at(0).unwrap().is_empty(),
        "terminal BFF signal must retire both accepted Realtime sessions before success"
    );
    assert!(
        !server
            .store
            .server_possesses_mls_group(&scope, &group_id)
            .unwrap(),
        "Hangup/revoke must not leave target Group private state in the server OpenMLS provider"
    );
    let media = server
        .store
        .call(&claims[0].scope, &claims[0].call_id)
        .unwrap()
        .unwrap();
    assert_eq!(media.signalling_state, CallSignallingState::Terminated);
    // The actual server SQLite OpenMLS provider must remain empty after the
    // cross-process Join revoke and terminal Call transaction. Check through
    // both independent BFF handles, not only the writer's in-memory view.
    assert!(
        !server
            .store
            .server_possesses_mls_group(&claims[0].scope, &group_id)
            .unwrap(),
        "server OpenMLS provider must not gain endpoint Group state after Hangup"
    );
    assert!(
        !other_store
            .server_possesses_mls_group(&claims[0].scope, &group_id)
            .unwrap(),
        "an independent SQLite/BFF connection must observe the same server-blind custody result"
    );
    // Hangup must atomically revoke BOTH already-issued durable bearers,
    // not merely depend on a later Realtime read of the terminal media Call.
    // A separate SQLite connection must see the tombstones immediately.
    for (index, claim) in claims.iter().enumerate() {
        let durable = other_store
            .conference_join_grant(&claim.scope, &claim.session_id)
            .unwrap()
            .expect("canonical first-party Join tombstone");
        assert!(durable.revoked, "Hangup must revoke each Device's Join");
        // Model an HTTP issuer that signed before Hangup but persisted late.
        // It must not resurrect authorization after the terminal transaction.
        let mut late = durable;
        late.session_id = ucr_model::SessionId::from_opaque(
            opaque(&format!("post-hangup-media-join-{index}")).unwrap(),
        );
        late.revoked = false;
        late.redeemed = false;
        assert_eq!(
            other_store.persist_conference_join_grant(&late),
            Err(ucr_core::DurableStoreError::PermissionDenied),
            "a delayed first-party Join cannot persist after Hangup"
        );
        assert!(
            other_store
                .conference_join_grant(&late.scope, &late.session_id)
                .unwrap()
                .is_none(),
            "rejected late bearer must not leave a durable grant"
        );
    }
    for (index, subject) in subjects.iter().enumerate() {
        assert_eq!(
            server.store.permission_grants_for(subject).unwrap(),
            grants_before_join[index],
            "Join and Hangup must neither mint nor revoke tenant-wide grants"
        );
        // Termination atomically revoked the call-scoped media grants.
        for permission in first_party_media::FIRST_PARTY_MEDIA_PERMISSIONS {
            assert!(
                server
                    .store
                    .authorize_in_call(&media_request(subject, permission), &derived_media_call_id)
                    .is_err(),
                "terminated media Call must revoke {permission}"
            );
        }
    }
    assert!(
        join_accepted(
            &server,
            &alice,
            &call_id,
            hung["revision"].as_u64().unwrap()
        )
        .is_err()
    );
    let rejoin = realtime
        .join_realtime(realtime_join_request(&claims[0], &tokens[0]))
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            rejoin.result,
            Some(pb::realtime_join_response::Result::Error(_))
        ),
        "ended direct Call must not be re-admitted: {rejoin:?}"
    );
    // A previously admitted sender must also lose the media-operation
    // authority immediately after Hangup, even with its original bearer.
    // Rejected heartbeat alone does not prove the realtime media fence.
    let after_audio = realtime
        .report_audio_level(audio(&claims[0], &tokens[0]))
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            after_audio.result,
            Some(pb::realtime_report_audio_level_response::Result::Error(_))
        ),
        "ended media Call must reject the previously authorized sender: {after_audio:?}"
    );
    // MLS is an authorization surface too: a terminal Call must not expose
    // fresh descriptors, accept a KeyPackage, or return encrypted Welcome to
    // a previously admitted Device. The BFF Hangup and gRPC Realtime share
    // canonical SQLite state but do not share a lifecycle mutex.
    let mut stale_mls = tonic::Request::new(pb::RealtimeGetMlsAdmissionContextRequest {
        scope: mls_lookup.scope.clone(),
        call_id: mls_lookup.call_id.clone(),
        session_id: mls_lookup.session_id.clone(),
    });
    stale_mls.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[0]).parse().unwrap(),
    );
    let stale_mls = realtime
        .get_mls_admission_context(stale_mls)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            stale_mls.result,
            Some(pb::realtime_get_mls_admission_context_response::Result::Error(_))
        ),
        "terminated Call must deny MLS admission descriptors: {stale_mls:?}"
    );
    let mut stale_register = tonic::Request::new(pb::RealtimeRegisterMlsKeyPackageRequest {
        scope: mls_lookup.scope.clone(),
        call_id: mls_lookup.call_id.clone(),
        session_id: mls_lookup.session_id.clone(),
        key_package: vec![0xA5],
    });
    stale_register.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[0]).parse().unwrap(),
    );
    let stale_register = realtime
        .register_mls_key_package(stale_register)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            stale_register.result,
            Some(pb::realtime_register_mls_key_package_response::Result::Error(_))
        ),
        "terminated Call must reject MLS KeyPackage registration: {stale_register:?}"
    );
    let mut stale_bootstrap = tonic::Request::new(pb::RealtimeGetMlsBootstrapRequest {
        scope: mls_lookup.scope,
        call_id: mls_lookup.call_id,
        session_id: mls_lookup.session_id,
    });
    stale_bootstrap.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[0]).parse().unwrap(),
    );
    let stale_bootstrap = realtime
        .get_mls_bootstrap(stale_bootstrap)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            stale_bootstrap.result,
            Some(pb::realtime_get_mls_bootstrap_response::Result::Error(_))
        ),
        "terminated Call must deny MLS bootstrap: {stale_bootstrap:?}"
    );

    // An already-open session of the ended Call cannot keep heartbeating.
    let join = realtime_join_request(&claims[1], &tokens[1]).into_inner();
    let mut beat = tonic::Request::new(pb::RealtimeHeartbeatRequest {
        scope: join.scope,
        call_id: join.call_id,
        session_id: join.session_id,
        expected_session_sequence: generations[1],
    });
    beat.metadata_mut().insert(
        ucr_api_grpc::REALTIME_AUTHORIZATION_METADATA_KEY,
        format!("Bearer {}", tokens[1]).parse().unwrap(),
    );
    let after = realtime
        .heartbeat_realtime(beat)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(
            after.result,
            Some(pb::realtime_heartbeat_response::Result::Error(_))
        ),
        "{after:?}"
    );
    // The cross-connection revocation tombstone must survive Hangup.
    assert!(
        server
            .store
            .conference_join_grant(&claims[0].scope, &claims[0].session_id)
            .unwrap()
            .unwrap()
            .revoked
    );
}

/// Regression: 512 anonymous challenge requests used to fill ONE global pending
/// pool and answer 429 to every user for 90 s. Challenges are now stateless
/// (MAC-sealed, bound to binding/purpose/key) and only verified proofs are
/// remembered, so a flood cannot lock anybody out, while replay, tampering
/// and cross-purpose use stay rejected.
#[test]
fn anonymous_challenge_flood_cannot_lock_out_signup_or_login() {
    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, alice_signer, _) = signup(&server, 51);
    for _ in 0..4096 {
        account_route(&server, "/v1/first-party/signup/begin", b"{}").expect("never 429");
        login_route(
            &server,
            "/v1/first-party/login/challenge",
            &serde_json::to_vec(&alice).unwrap(),
        )
        .expect("never 429");
    }
    assert!(server.consumed.lock().unwrap().len() <= 1);
    // Everybody can still sign up and log in.
    let (bob, _, _) = signup(&server, 52);
    signed_login(&server, &alice, &alice_signer);
    assert_ne!(alice.participant_id, bob.participant_id);

    let (issued, _) = login_route(
        &server,
        "/v1/first-party/login/challenge",
        &serde_json::to_vec(&alice).unwrap(),
    )
    .unwrap();
    let sign = |challenge_id: &str, nonce: &str| {
        let payload = encoded_proof(
            "ucr-first-party-device-login.v1",
            &json!([
                alice.tenant_id,
                alice.namespace_id,
                alice.participant_id,
                alice.device,
                challenge_id,
                nonce
            ]),
        )
        .unwrap();
        URL_SAFE_NO_PAD.encode(alice_signer.sign(payload.as_bytes()).to_bytes())
    };
    let id = issued["challengeId"].as_str().unwrap();
    let nonce = issued["challengeBytesBase64Url"].as_str().unwrap();
    let verify = |binding: &Binding, challenge_id: &str, signature: String| {
        login_route(
            &server,
            "/v1/first-party/login/verify",
            &serde_json::to_vec(&json!({"binding": binding, "challengeId": challenge_id, "signatureBase64Url": signature})).unwrap(),
        )
        .map(|_| ())
    };
    // A wrong signature does not spend the challenge...
    let mut bad = sign(id, nonce);
    bad.replace_range(0..2, if bad.starts_with("AA") { "BB" } else { "AA" });
    assert!(verify(&alice, id, bad).is_err());
    // ...a tampered id or another binding is refused...
    let mut tampered = URL_SAFE_NO_PAD.decode(id).unwrap();
    tampered[3] ^= 1;
    let tampered = URL_SAFE_NO_PAD.encode(tampered);
    assert_eq!(
        verify(&alice, &tampered, sign(&tampered, nonce)),
        Err(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        verify(&bob, id, sign(id, nonce)),
        Err(StatusCode::UNAUTHORIZED)
    );
    // ...a signup challenge never serves as a login challenge...
    let (signup_issued, _) = account_route(&server, "/v1/first-party/signup/begin", b"{}").unwrap();
    let signup_id = signup_issued["challengeId"].as_str().unwrap();
    assert_eq!(
        verify(
            &alice,
            signup_id,
            sign(
                signup_id,
                signup_issued["challengeBytesBase64Url"].as_str().unwrap()
            )
        ),
        Err(StatusCode::UNAUTHORIZED)
    );
    // ...the genuine proof succeeds exactly once.
    verify(&alice, id, sign(id, nonce)).expect("genuine login");
    assert_eq!(
        verify(&alice, id, sign(id, nonce)),
        Err(StatusCode::UNAUTHORIZED)
    );

    // Repeated logins of one Identity evict only its own oldest sessions.
    for _ in 0..(MAX_SESSIONS_PER_IDENTITY + 4) {
        signed_login(&server, &alice, &alice_signer);
    }
    let sessions = server.sessions.lock().unwrap();
    assert_eq!(
        sessions
            .sessions
            .iter()
            .filter(|s| s.binding.participant_id == alice.participant_id)
            .count(),
        MAX_SESSIONS_PER_IDENTITY
    );
    assert_eq!(
        sessions
            .sessions
            .iter()
            .filter(|s| s.binding.participant_id == bob.participant_id)
            .count(),
        1
    );
}

fn signed_login_proof(binding: &Binding, signer: &SigningKey, issued: &Value) -> Vec<u8> {
    let proof_bytes = encoded_proof(
        "ucr-first-party-device-login.v1",
        &json!([
            binding.tenant_id,
            binding.namespace_id,
            binding.participant_id,
            binding.device,
            issued["challengeId"],
            issued["challengeBytesBase64Url"],
        ]),
    )
    .unwrap();
    serde_json::to_vec(&json!({
        "binding": binding,
        "challengeId": issued["challengeId"],
        "signatureBase64Url": URL_SAFE_NO_PAD.encode(
            signer.sign(proof_bytes.as_bytes()).to_bytes()
        ),
    }))
    .unwrap()
}

fn verified_login_pending(
    state: &State,
    binding: &Binding,
    body: &[u8],
) -> (Pending, ScopedPrincipal, String, [u8; 32]) {
    let parsed: LoginProof = parse(body).unwrap();
    let pending = consume(state, binding, &parsed.challenge_id, "login", None).unwrap();
    let subject = subject_for(state, binding).unwrap();
    let (key_id, public_key) = trusted_key(state, binding).unwrap();
    let signed = encoded_proof(
        "ucr-first-party-device-login.v1",
        &json!([
            binding.tenant_id,
            binding.namespace_id,
            binding.participant_id,
            binding.device,
            pending.id,
            pending.nonce,
        ]),
    )
    .unwrap();
    verify_ed25519(public_key, &signed, &parsed.signature_base64_url).unwrap();
    spend(state, &pending).unwrap();
    (pending, subject, key_id, public_key)
}

fn assert_device_sessions_retired(server: &State, binding: &Binding) {
    assert_eq!(
        server
            .sessions
            .lock()
            .unwrap()
            .sessions
            .iter()
            .filter(|session| session.binding == *binding)
            .count(),
        0,
        "Logout must retire even a newer cookie issued before its completion"
    );
}

#[test]
fn logout_atomically_fences_old_login_verify_and_retires_all_device_cookies() {
    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, alice_signer, _) = signup(&server, 101);
    let (bob, bob_signer, _) = signup(&server, 102);
    signed_login(&server, &alice, &alice_signer);
    let old_session = session_of(&server, &alice);
    assert!(
        server
            .sessions
            .lock()
            .unwrap()
            .sessions
            .iter()
            .filter(|session| session.binding == alice)
            .count()
            >= 2
    );

    // Both challenges are issued BEFORE Alice logs out. A Device logout must
    // invalidate Alice's pending signed proof without locking out Bob.
    let (alice_challenge, _) = login_route(
        &server,
        "/v1/first-party/login/challenge",
        &serde_json::to_vec(&alice).unwrap(),
    )
    .unwrap();
    let (bob_challenge, _) = login_route(
        &server,
        "/v1/first-party/login/challenge",
        &serde_json::to_vec(&bob).unwrap(),
    )
    .unwrap();
    // Use a real Device signature, not a synthetic successful login response.
    let alice_proof = signed_login_proof(&alice, &alice_signer, &alice_challenge);
    let bob_proof = signed_login_proof(&bob, &bob_signer, &bob_challenge);

    // Deterministic concurrency interleaving: signature was verified and its
    // challenge consumed, but the response/cookie has NOT been issued yet.
    let (pending, subject, key_id, public_key) =
        verified_login_pending(&server, &alice, &alice_proof);

    let (response, clear_cookie) = dispatch_post(
        &server,
        "/v1/first-party/logout",
        &serde_json::to_vec(&json!({"binding": alice})).unwrap(),
        Some(&old_session),
    )
    .unwrap();
    assert_eq!(response["signedOut"], true);
    assert!(clear_cookie.unwrap().contains("Max-Age=0"));
    // Simulate a protected POST authenticated before its slow body completed.
    // The previously cloned session must not issue a signed Join after Logout,
    // even if its body arrives only after the cookie was revoked.
    let delayed_join = serde_json::to_vec(&json!({
        "binding": alice,
        "callId": "stale-call",
        "expectedRevision": 0,
    }))
    .unwrap();
    assert_eq!(
        dispatch_post(
            &server,
            "/v1/first-party/call/join-accepted",
            &delayed_join,
            Some(&old_session),
        )
        .err(),
        Some(StatusCode::UNAUTHORIZED),
        "a delayed protected POST must revalidate its session after Logout"
    );
    assert_device_sessions_retired(&server, &alice);

    assert_eq!(
        issue_session(
            &server,
            alice.clone(),
            subject,
            key_id,
            public_key,
            pending.login_generation,
        )
        .err(),
        Some(StatusCode::UNAUTHORIZED),
        "verified pre-Logout login must not issue a cookie after Logout"
    );
    assert_eq!(
        login_route(&server, "/v1/first-party/login/verify", &alice_proof).err(),
        Some(StatusCode::UNAUTHORIZED),
        "a signed pre-Logout challenge must fail even if verification starts late"
    );
    assert_eq!(
        dispatch_post(
            &server,
            "/v1/first-party/logout",
            &serde_json::to_vec(&json!({"binding": alice})).unwrap(),
            Some(&old_session),
        )
        .err(),
        Some(StatusCode::UNAUTHORIZED),
        "a retired cookie cannot execute a second Logout"
    );
    login_route(&server, "/v1/first-party/login/verify", &bob_proof)
        .expect("another Device's pre-Logout challenge must remain valid");
    signed_login(&server, &alice, &alice_signer);
}

#[test]
fn protected_action_gate_serializes_logout_and_rejects_stale_join() {
    let db = TestDb::new();
    let server = Arc::new(state(&db.0));
    let (alice, _, _) = signup(&server, 37);
    let old_session = server
        .sessions
        .lock()
        .unwrap()
        .sessions
        .iter()
        .find(|session| session.binding == alice)
        .unwrap()
        .clone();
    let gate = protected_action_gate(&server, &alice).unwrap();
    // Model a protected synchronous Call operation already admitted for this
    // Device. Logout must wait for its gate, never revoke in its middle.
    let in_flight = gate.lock().unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let logout_server = Arc::clone(&server);
    let logout_auth = old_session.clone();
    let logout_body = serde_json::to_vec(&json!({"binding": alice})).unwrap();
    let logout = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        dispatch_post(
            &logout_server,
            "/v1/first-party/logout",
            &logout_body,
            Some(&logout_auth),
        )
    });
    started_rx.recv().unwrap();
    assert!(
        !logout.is_finished(),
        "Logout cannot bypass the active Device gate"
    );
    drop(in_flight);
    let (response, _) = logout.join().unwrap().unwrap();
    assert_eq!(response["signedOut"], true);
    let stale_join = serde_json::to_vec(&json!({
        "binding": alice,
        "callId": "stale-call",
        "expectedRevision": 0,
    }))
    .unwrap();
    assert_eq!(
        dispatch_post(
            &server,
            "/v1/first-party/call/join-accepted",
            &stale_join,
            Some(&old_session),
        )
        .err(),
        Some(StatusCode::UNAUTHORIZED),
        "a post-Logout signed Join cannot reuse a pre-Logout Session"
    );
}

#[test]
fn cross_device_revoke_waits_for_target_protected_action_gate() {
    let db = TestDb::new();
    let server = Arc::new(state(&db.0));
    let (alice, _, _) = signup(&server, 74);
    let auth = session_of(&server, &alice);
    let target = Binding {
        device: "other-device".to_owned(),
        ..alice.clone()
    };
    let gate = protected_action_gate(&server, &target).unwrap();
    let in_flight = gate.lock().unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let revoke_server = Arc::clone(&server);
    let body = serde_json::to_vec(&json!({
        "binding": alice,
        "deviceId": target.device
    }))
    .unwrap();
    let revoke = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        dispatch_post(
            &revoke_server,
            "/v1/first-party/device/revoke",
            &body,
            Some(&auth),
        )
    });
    started_rx.recv().unwrap();
    assert!(
        !revoke.is_finished(),
        "revocation must wait for the target Device's admitted action"
    );
    drop(in_flight);
    assert_eq!(
        revoke.join().unwrap().err(),
        Some(StatusCode::FORBIDDEN),
        "an unregistered target remains forbidden after its gate is released"
    );
}

#[test]
fn logout_revocation_and_live_cookies_survive_server_restart() {
    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, alice_signer, _) = signup(&server, 111);
    let (bob, bob_signer, _) = signup(&server, 112);
    signed_login(&server, &alice, &alice_signer);
    signed_login(&server, &bob, &bob_signer);
    let alice_session = session_of(&server, &alice);
    let bob_session = session_of(&server, &bob);
    let (response, _) = dispatch_post(
        &server,
        "/v1/first-party/logout",
        &serde_json::to_vec(&json!({"binding": alice})).unwrap(),
        Some(&alice_session),
    )
    .unwrap();
    assert_eq!(response["signedOut"], true);
    drop(server);

    // A brand-new process on the same canonical SQLite file: the in-memory
    // ledger is empty, so only durable state decides.
    let restarted = state(&db.0);
    assert_eq!(
        authenticate_token(&restarted, &alice_session.token).err(),
        Some(StatusCode::UNAUTHORIZED),
        "a logged-out cookie must stay dead after a restart"
    );
    let bob_again = authenticate_token(&restarted, &bob_session.token)
        .expect("an unrevoked cookie survives a restart");
    assert_eq!(bob_again.binding, bob);
    assert_eq!(
        dispatch_post(
            &restarted,
            "/v1/first-party/logout",
            &serde_json::to_vec(&json!({"binding": alice})).unwrap(),
            Some(&alice_session),
        )
        .err(),
        Some(StatusCode::UNAUTHORIZED),
        "a stale cloned session cannot act after restart"
    );

    // Cross-process revocation: a second live process sharing the file sees
    // Bob's logout even though its own cache still holds the session.
    let peer = state(&db.0);
    authenticate_token(&peer, &bob_session.token).expect("peer caches Bob");
    dispatch_post(
        &restarted,
        "/v1/first-party/logout",
        &serde_json::to_vec(&json!({"binding": bob})).unwrap(),
        Some(&bob_again),
    )
    .unwrap();
    assert_eq!(
        authenticate_token(&peer, &bob_session.token).err(),
        Some(StatusCode::UNAUTHORIZED)
    );
    signed_login(&restarted, &alice, &alice_signer);
}

/// Item C6: the wake-up endpoint carries no Call data, fires on a real
/// incoming Call write, honours the default-off flag, and dies with Logout.
#[tokio::test]
async fn incoming_call_wait_wakes_on_new_call_and_stops_after_logout() {
    let db = TestDb::new();
    let mut server = state(&db.0);
    let (alice, _, _) = signup(&server, 121);
    let (bob, _, _) = signup(&server, 122);
    let bob_session = session_of(&server, &bob);

    let baseline = super::call_wait(&server, &bob_session, None).await.unwrap();
    assert_eq!(baseline["changed"], false);
    let since = baseline["revision"].as_str().unwrap().to_owned();
    assert_eq!(baseline.as_object().unwrap().len(), 2, "no Call data leaks");

    call(
        &server,
        &alice,
        "/v1/first-party/call/start",
        &json!({"binding": alice, "intent": {"peerIdentityId": bob.participant_id, "media": "audio", "idempotencyKey": "wake"}}),
    )
    .expect("Alice dials Bob");
    let woke = super::call_wait(&server, &bob_session, Some(since.as_str()))
        .await
        .unwrap();
    assert_eq!(woke["changed"], true, "incoming Call wakes the waiter");
    assert_eq!(woke.as_object().unwrap().len(), 2);
    assert_eq!(
        super::call_wait(&server, &bob_session, Some("x"))
            .await
            .err(),
        Some(StatusCode::BAD_REQUEST)
    );

    dispatch_post(
        &server,
        "/v1/first-party/logout",
        &serde_json::to_vec(&json!({"binding": bob})).unwrap(),
        Some(&bob_session),
    )
    .unwrap();
    assert_eq!(
        super::call_wait(&server, &bob_session, Some(since.as_str()))
            .await
            .err(),
        Some(StatusCode::UNAUTHORIZED)
    );

    server.call_wait_enabled = false;
    let alice_session = session_of(&server, &alice);
    assert_eq!(
        super::call_wait(&server, &alice_session, None).await.err(),
        Some(StatusCode::NOT_FOUND),
        "explicit opt-out (UCR_FIRST_PARTY_CALL_WAIT=0) keeps the endpoint absent"
    );
}

/// `call/wait` is on by default; only an explicit opt-out disables it.
#[test]
fn call_wait_is_default_on_with_explicit_opt_out() {
    use super::call_wait_enabled_from as enabled;
    assert!(enabled(None), "unset => on");
    for on in ["1", "true", "ON", " yes ", "", "garbage"] {
        assert!(enabled(Some(on)), "{on:?} keeps the default (on)");
    }
    for off in ["0", "false", "OFF", " no ", "Off"] {
        assert!(!enabled(Some(off)), "{off:?} opts out");
    }
}

/// Instant connect: a canonical write through the BFF wakes a held
/// `call/wait` at once instead of on the next 250 ms server poll step.
#[tokio::test(start_paused = true)]
async fn call_wait_wakes_immediately_after_bff_write() {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    let db = TestDb::new();
    let server = state(&db.0);
    let (alice, _, _) = signup(&server, 131);
    let (bob, _, _) = signup(&server, 132);
    let bob_session = session_of(&server, &bob);
    let since = super::call_wait(&server, &bob_session, None).await.unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut waiter = std::pin::pin!(super::call_wait(&server, &bob_session, Some(&since)));
    let mut cx = Context::from_waker(Waker::noop());
    // Poll explicitly to register the notification before the canonical write.
    assert!(waiter.as_mut().poll(&mut cx).is_pending());
    let body = serde_json::to_vec(&json!({"binding": alice, "intent": {"peerIdentityId": bob.participant_id, "media": "audio", "idempotencyKey": "instant-wake"}})).unwrap();
    let alice_session = session_of(&server, &alice);
    let before = tokio::time::Instant::now();
    super::dispatch_post_with_provider_cleanup(
        &server,
        "/v1/first-party/call/start",
        &body,
        Some(&alice_session),
    )
    .await
    .expect("Alice dials Bob");
    // No virtual time has passed: the 250 ms fallback cannot have fired.
    assert_eq!(tokio::time::Instant::now(), before);
    let Poll::Ready(woke) = waiter.as_mut().poll(&mut cx) else {
        panic!("held call/wait must wake on the write without advancing the poll timer");
    };
    assert_eq!(woke.unwrap()["changed"], true);
}

// ---- full first-party user path for personal bridges ----
use tokio::sync::oneshot;
use ucr_bridge_telegram_personal::backend::*;
use zeroize::Zeroizing;

#[derive(Default)]
struct UserPathFakeTelegramBackend {
    sent_texts: std::sync::Mutex<Vec<String>>,
    sent_ids: std::sync::Mutex<Vec<Vec<u8>>>,
    owner_outgoing: std::sync::Mutex<Option<String>>,
    polled: AtomicUsize,
}

impl TelegramBackend for UserPathFakeTelegramBackend {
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
            let mut events = Vec::new();
            if n == 0 {
                events.push(BackendMessageEvent {
                    external_event_id: b"tg:msg:4242:10".to_vec(),
                    external_conversation_id: b"tg:user:4242".to_vec(),
                    external_actor_id: Some(b"tg:user:4242".to_vec()),
                    text: "Hello from Telegram Bob".to_owned(),
                    occurred_at_unix_ms: 1_700_000_000_500,
                    attachments: vec![],
                });
            }
            // The echo of what UCR sent, as Telegram reports it back (outgoing).
            for (i, id) in self.sent_ids.lock().expect("lock").iter().enumerate() {
                events.push(BackendMessageEvent {
                    external_event_id: id.clone(),
                    external_conversation_id: b"tg:user:4242".to_vec(),
                    external_actor_id: Some(b"ucr:personal-owner-outgoing".to_vec()),
                    text: format!("echo-{i}"),
                    attachments: vec![],
                    occurred_at_unix_ms: 1_700_000_000_600,
                });
            }
            if let Some(text) = self.owner_outgoing.lock().expect("lock").clone() {
                events.push(BackendMessageEvent {
                    external_event_id: b"tg:msg:4242:20".to_vec(),
                    external_conversation_id: b"tg:user:4242".to_vec(),
                    external_actor_id: Some(b"ucr:personal-owner-outgoing".to_vec()),
                    text,
                    occurred_at_unix_ms: 1_700_000_000_700,
                    attachments: vec![],
                });
            }
            Ok(BackendEventPage {
                events,
                next_cursor: Some(format!("cur-{n}").into_bytes()),
            })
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
            let mut ids = self.sent_ids.lock().expect("lock");
            let id = format!("tg:msg:4242:{}", 11 + ids.len()).into_bytes();
            ids.push(id.clone());
            drop(ids);
            self.sent_texts.lock().expect("lock").push(text);
            Ok(id)
        })
    }
}

fn session_for(state: &State, binding: &Binding) -> Session {
    state
        .sessions
        .lock()
        .expect("sessions")
        .sessions
        .iter()
        .find(|s| s.binding == *binding)
        .map(|s| Session {
            token: s.token.clone(),
            binding: s.binding.clone(),
            subject: s.subject.clone(),
            signer_key_id: s.signer_key_id.clone(),
            signer_public_key: s.signer_public_key,
            until: s.until,
        })
        .expect("logged-in session")
}

fn binding_json(binding: &Binding) -> Value {
    json!({
        "tenantId": binding.tenant_id,
        "namespaceId": binding.namespace_id,
        "participantId": binding.participant_id,
        "deviceId": binding.device,
    })
}

/// Full first-party user path over the real BFF bridge routes and a real local driver sidecar
/// with a fake Telegram backend: signup + signed device login, own personal integration created
/// on first connect (no pre-created registration), phone/OTP/2FA, dialogs, automatic canonical
/// binding (no manual group id), server-side background receive, owner-only message reading,
/// reply through `BridgeRuntime::execute`, owner messages sent from Telegram imported without echo,
/// and a foreign user that can neither see nor take the integration.
#[test]
#[allow(clippy::too_many_lines)]
fn personal_bridge_full_user_path_without_preregistration_or_manual_group() {
    use base64::Engine as _;
    use ucr_bridge_telegram_personal::{
        config::{ListenEndpoint, TelegramDriverConfig},
        server::run_local_server,
    };
    use ucr_core::{BridgeRegistrationStore, GroupStore};
    let b64 = base64::engine::general_purpose::STANDARD;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let addr = probe.local_addr().expect("local addr");
    drop(probe);
    let secret = b"userpath-hmac-secret-32-bytes!!!".to_vec();
    let backend = Arc::new(UserPathFakeTelegramBackend::default());
    let backend_for_server = Arc::clone(&backend);
    let cfg = TelegramDriverConfig {
        enabled: true,
        provider_id: "vendor.telegram.personal".to_owned(),
        listen_endpoint: ListenEndpoint::LoopbackTcp(addr),
        hmac_secret: Zeroizing::new(secret.clone()),
        api_id: 99999,
        api_hash: Zeroizing::new("test-api-hash".to_owned()),
        request_timeout: std::time::Duration::from_secs(5),
        max_clock_skew_ms: 300_000,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let _server_handle =
        rt.spawn(async move { run_local_server(&cfg, backend_for_server, shutdown_rx).await });
    for _ in 0..100 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let dir = std::env::temp_dir().join(format!(
        "ucr-userpath-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    let db = dir.join("ucr.sqlite3");
    let _ = crate::ProductionRuntime::initialize_database(&db).expect("init db");
    let secret_file = dir.join("driver-hmac");
    fs::write(&secret_file, &secret).expect("secret file");
    let key_file = dir.join("session-key");
    fs::write(&key_file, [0x5a_u8; 32]).expect("key file");
    let drivers_file = dir.join("drivers.json");
    fs::write(
        &drivers_file,
        json!([{
            "provider_id": "vendor.telegram.personal",
            "account_mode": "personal",
            "endpoint": format!("http://{addr}"),
            "hmac_secret_file": secret_file,
        }])
        .to_string(),
    )
    .expect("drivers config");
    // SAFETY: this test owns these process env vars for its duration; other tests in this
    // module do not read bridge configuration.
    crate::bridge_registry::test_override::set(Some(
        crate::bridge_registry::test_override::BridgeTestConfig {
            personal_enabled: true,
            drivers_config_file: Some(drivers_file.clone()),
            session_key_file: Some(key_file.clone()),
        },
    ));

    let server = state(&db);
    let store = Arc::clone(&server.store);
    let (alice, alice_signer, _) = signup(&server, 41);
    let (mallory, mallory_signer, _) = signup(&server, 42);
    signed_login(&server, &alice, &alice_signer);
    signed_login(&server, &mallory, &mallory_signer);
    let alice_session = session_for(&server, &alice);
    let mallory_session = session_for(&server, &mallory);
    let provider = "vendor.telegram.personal";
    let slot = "tg-personal-primary";
    let call = |session: &Session, path: &str, body: Value| {
        bridge::dispatch(&server, session, path, &serde_json::to_vec(&body).unwrap())
    };

    // No registration exists before the first connect.
    let status = call(
        &alice_session,
        "/v1/first-party/bridge/session/status",
        json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot}),
    )
    .expect("status before connect");
    assert_eq!(status["authState"], "unlinked");

    let started = call(
        &alice_session,
        "/v1/first-party/bridge/session/start",
        json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot, "preferredMethod": "phone"}),
    )
    .expect("start phone auth creates own integration");
    assert_eq!(started["authState"], "awaiting_phone");
    let alice_scope = scope(&alice).unwrap();
    let alice_owner = alice_session.subject.principal.principal_id.clone();
    let derived = ucr_protocol::personal_bridge_integration_id(&alice_scope, &alice_owner, slot);
    assert_eq!(started["integrationId"], derived.as_opaque().as_str());
    let registration = store
        .bridge_registration(&alice_scope, &derived)
        .unwrap()
        .expect("personal registration created");
    assert_eq!(registration.owner_principal_id.as_ref(), Some(&alice_owner));

    for (step, value, expect) in [
        ("phone", "+79001234567", "awaiting_otp"),
        ("otp", "12345", "awaiting_2fa"),
        ("2fa", "pw", "active"),
    ] {
        let res = call(
            &alice_session,
            "/v1/first-party/bridge/session/submit",
            json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot, "step": step, "secretInput": value}),
        )
        .unwrap_or_else(|e| panic!("submit {step}: {e}"));
        assert_eq!(res["authState"], expect, "step {step}");
    }

    let dialogs = call(
        &alice_session,
        "/v1/first-party/bridge/dialogs/list",
        json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot}),
    )
    .expect("list dialogs");
    let ext = dialogs["dialogs"][0]["externalConversationIdB64"]
        .as_str()
        .expect("dialog")
        .to_owned();
    assert_eq!(b64.decode(&ext).unwrap(), b"tg:user:4242");

    // Selecting the dialog binds it automatically; no group id from the client.
    let bound = call(
        &alice_session,
        "/v1/first-party/bridge/dialogs/bind",
        json!({"binding": binding_json(&alice), "integrationId": slot, "externalConversationIdB64": ext}),
    )
    .expect("automatic bind");
    assert_eq!(bound["e2ee"], false);
    let group_id =
        ucr_model::GroupId::from_opaque(OpaqueId::new(bound["groupId"].as_str().unwrap()).unwrap());
    let group = store
        .group(&alice_scope, &group_id)
        .unwrap()
        .expect("group");
    assert!(
        group.crypto_state.capability_id.is_none(),
        "external dialog group is not MLS"
    );
    assert_eq!(group.bridge_mappings.len(), 1);
    let again = call(
        &alice_session,
        "/v1/first-party/bridge/dialogs/bind",
        json!({"binding": binding_json(&alice), "integrationId": slot, "externalConversationIdB64": ext}),
    )
    .expect("re-select finds same group");
    assert_eq!(again["groupId"], bound["groupId"]);

    // Server-side background receive (no UI poll), through the canonical lease-guarded path.
    let supervisor = crate::bridge_supervisor::PersonalBridgeSessionSupervisor::from_env().unwrap();
    let registry = crate::bridge_registry::BridgeDriverRegistry::from_env().unwrap();
    crate::bridge_supervisor::poll_active_personal_sessions_once(&store, &supervisor, &registry);

    let read = |session: &Session, binding: &Binding| {
        call(
            session,
            "/v1/first-party/bridge/dialogs/messages",
            json!({"binding": binding_json(binding), "integrationId": slot, "externalConversationIdB64": ext}),
        )
    };
    let messages = read(&alice_session, &alice).expect("owner reads messages");
    let list = messages["messages"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{messages}");
    assert_eq!(list[0]["text"], "Hello from Telegram Bob");
    assert_eq!(list[0]["provenance"], "BridgedExternal");
    assert_eq!(list[0]["fromOwner"], false);
    assert_eq!(list[0]["signed"], false);
    assert_eq!(list[0]["authorDeviceIsExternalSentinel"], true);

    // Reply from the verified session goes out through BridgeRuntime::execute.
    let sent = call(
        &alice_session,
        "/v1/first-party/bridge/messages/send",
        json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot, "externalConversationIdB64": ext, "text": "Hi Bob from PetrelLink", "idempotencyKey": "reply-1"}),
    )
    .expect("send reply");
    assert_eq!(sent["replayed"], false);
    assert_eq!(
        backend.sent_texts.lock().unwrap().as_slice(),
        ["Hi Bob from PetrelLink"]
    );
    let messages = read(&alice_session, &alice).expect("owner reads messages");
    let list = messages["messages"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{messages}");
    assert_eq!(list[1]["fromOwner"], true);
    assert_eq!(list[1]["signed"], false);
    assert_eq!(
        list[1]["authorDeviceIsExternalSentinel"], false,
        "owner reply records the owner's verified session device"
    );
    let reply_id = ucr_model::MessageId::from_opaque(
        OpaqueId::new(list[1]["messageId"].as_str().unwrap()).unwrap(),
    );
    let reply = ucr_core::MessageStore::message(store.as_ref(), &alice_scope, &reply_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        reply.author_device.device_id.as_opaque().as_str(),
        alice.device
    );

    // Owner writes from the Telegram app; the echo of the UCR reply must not be duplicated.
    *backend.owner_outgoing.lock().unwrap() = Some("Sent from my phone".to_owned());
    crate::bridge_supervisor::poll_active_personal_sessions_once(&store, &supervisor, &registry);
    let messages = read(&alice_session, &alice).expect("owner reads messages");
    let list = messages["messages"].as_array().unwrap();
    let texts: Vec<&str> = list.iter().map(|m| m["text"].as_str().unwrap()).collect();
    assert_eq!(
        texts,
        [
            "Hello from Telegram Bob",
            "Hi Bob from PetrelLink",
            "Sent from my phone"
        ],
        "{messages}"
    );
    assert_eq!(list[2]["fromOwner"], true);
    assert_eq!(list[2]["provenance"], "BridgedExternal");
    assert_eq!(
        backend.sent_texts.lock().unwrap().len(),
        1,
        "no echo back to Telegram"
    );

    // Foreign user: same slot name yields the foreign user's own integration, never Alice's.
    let m_status = call(
        &mallory_session,
        "/v1/first-party/bridge/session/status",
        json!({"binding": binding_json(&mallory), "providerId": provider, "integrationId": slot}),
    )
    .expect("mallory status");
    assert_eq!(m_status["authState"], "unlinked");
    assert!(
        call(
            &mallory_session,
            "/v1/first-party/bridge/dialogs/list",
            json!({"binding": binding_json(&mallory), "providerId": provider, "integrationId": slot}),
        )
        .is_err()
    );
    assert!(read(&mallory_session, &mallory).is_err());
    // Naming Alice's derived integration id directly does not grant access either.
    let direct = derived.as_opaque().as_str().to_owned();
    assert!(
        call(
            &mallory_session,
            "/v1/first-party/bridge/dialogs/messages",
            json!({"binding": binding_json(&mallory), "integrationId": direct, "externalConversationIdB64": ext}),
        )
        .is_err()
    );
    assert!(
        call(
            &mallory_session,
            "/v1/first-party/bridge/messages/send",
            json!({"binding": binding_json(&mallory), "providerId": provider, "integrationId": direct, "externalConversationIdB64": ext, "text": "hijack", "idempotencyKey": "m-1"}),
        )
        .is_err()
    );
    let m_start = call(
        &mallory_session,
        "/v1/first-party/bridge/session/start",
        json!({"binding": binding_json(&mallory), "providerId": provider, "integrationId": direct, "preferredMethod": "phone"}),
    )
    .expect("mallory gets her own integration");
    assert_ne!(
        m_start["integrationId"], direct,
        "foreign user cannot occupy Alice's integration"
    );
    let after = store
        .bridge_registration(&alice_scope, &derived)
        .unwrap()
        .unwrap();
    assert_eq!(after.owner_principal_id.as_ref(), Some(&alice_owner));
    assert_eq!(backend.sent_texts.lock().unwrap().len(), 1);

    crate::bridge_registry::test_override::set(None);
    let _ = shutdown_tx.send(());
    let _ = fs::remove_dir_all(&dir);
}

fn stage2b_user_path_setup(
    label: &str,
    backend: Arc<UserPathFakeTelegramBackend>,
) -> (
    std::path::PathBuf,
    tokio::sync::oneshot::Sender<()>,
    tokio::runtime::Runtime,
) {
    use ucr_bridge_telegram_personal::{
        config::{ListenEndpoint, TelegramDriverConfig},
        server::run_local_server,
    };
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let addr = probe.local_addr().expect("local addr");
    drop(probe);
    let secret = b"stage2b-hmac-secret-32-bytes!!!!".to_vec();
    let cfg = TelegramDriverConfig {
        enabled: true,
        provider_id: "vendor.telegram.personal".to_owned(),
        listen_endpoint: ListenEndpoint::LoopbackTcp(addr),
        hmac_secret: Zeroizing::new(secret.clone()),
        api_id: 99999,
        api_hash: Zeroizing::new("test-api-hash".to_owned()),
        request_timeout: std::time::Duration::from_secs(5),
        max_clock_skew_ms: 300_000,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let _server_handle =
        rt.spawn(async move { run_local_server(&cfg, backend, shutdown_rx).await });
    for _ in 0..100 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let dir = std::env::temp_dir().join(format!(
        "ucr-{label}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    crate::ProductionRuntime::initialize_database(dir.join("ucr.sqlite3")).expect("init db");
    let secret_file = dir.join("driver-hmac");
    fs::write(&secret_file, &secret).expect("secret file");
    let key_file = dir.join("session-key");
    fs::write(&key_file, [0x5a_u8; 32]).expect("key file");
    let drivers_file = dir.join("drivers.json");
    fs::write(
        &drivers_file,
        json!([{
            "provider_id": "vendor.telegram.personal",
            "account_mode": "personal",
            "endpoint": format!("http://{addr}"),
            "hmac_secret_file": secret_file,
        }])
        .to_string(),
    )
    .expect("drivers config");
    crate::bridge_registry::test_override::set(Some(
        crate::bridge_registry::test_override::BridgeTestConfig {
            personal_enabled: true,
            drivers_config_file: Some(drivers_file),
            session_key_file: Some(key_file),
        },
    ));
    (dir, shutdown_tx, rt)
}

/// Connects the signed-in user `session` to its personal Telegram through the first-party routes.
fn stage2b_connect(server: &State, session: &Session, binding: &Binding) {
    let call = |path: &str, body: Value| {
        bridge::dispatch(server, session, path, &serde_json::to_vec(&body).unwrap())
    };
    let provider = "vendor.telegram.personal";
    let slot = "tg-personal-primary";
    call(
        "/v1/first-party/bridge/session/start",
        json!({"binding": binding_json(binding), "providerId": provider, "integrationId": slot, "preferredMethod": "phone"}),
    )
    .expect("start phone auth");
    for (step, value) in [("phone", "+79001234567"), ("otp", "12345"), ("2fa", "pw")] {
        call(
            "/v1/first-party/bridge/session/submit",
            json!({"binding": binding_json(binding), "providerId": provider, "integrationId": slot, "step": step, "secretInput": value}),
        )
        .unwrap_or_else(|e| panic!("submit {step}: {e}"));
    }
}

/// Unread marks: a message saved from a dialog the owner never opened is counted as unread in the
/// dialog list; opening the dialog clears it; the owner's own messages are never unread.
#[test]
#[allow(clippy::too_many_lines)]
fn personal_bridge_dialog_list_marks_unread_until_owner_opens_dialog() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let backend = Arc::new(UserPathFakeTelegramBackend::default());
    let (dir, shutdown_tx, _rt) = stage2b_user_path_setup("unread", Arc::clone(&backend));
    let server = state(&dir.join("ucr.sqlite3"));
    let store = Arc::clone(&server.store);
    let (alice, alice_signer, _) = signup(&server, 51);
    signed_login(&server, &alice, &alice_signer);
    let alice_session = session_for(&server, &alice);
    stage2b_connect(&server, &alice_session, &alice);
    let provider = "vendor.telegram.personal";
    let slot = "tg-personal-primary";
    let call = |path: &str, body: Value| {
        bridge::dispatch(
            &server,
            &alice_session,
            path,
            &serde_json::to_vec(&body).unwrap(),
        )
    };
    let list = || {
        call(
            "/v1/first-party/bridge/dialogs/list",
            json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot}),
        )
        .expect("list dialogs")
    };

    let dialogs = list();
    let ext = dialogs["dialogs"][0]["externalConversationIdB64"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(b64.decode(&ext).unwrap(), b"tg:user:4242");
    assert_eq!(dialogs["dialogs"][0]["unreadCount"], 0, "{dialogs}");

    // Background receive saves Bob's message although the owner never opened the dialog.
    let supervisor = crate::bridge_supervisor::PersonalBridgeSessionSupervisor::from_env().unwrap();
    let registry = crate::bridge_registry::BridgeDriverRegistry::from_env().unwrap();
    crate::bridge_supervisor::poll_active_personal_sessions_once(&store, &supervisor, &registry);
    let dialogs = list();
    assert_eq!(dialogs["dialogs"][0]["unreadCount"], 1, "{dialogs}");
    assert_eq!(dialogs["dialogs"][0]["bound"], true);

    // Owner replies; own messages do not add unread.
    call(
        "/v1/first-party/bridge/dialogs/bind",
        json!({"binding": binding_json(&alice), "integrationId": slot, "externalConversationIdB64": ext}),
    )
    .expect("bind");
    call(
        "/v1/first-party/bridge/messages/send",
        json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot, "externalConversationIdB64": ext, "text": "reply", "idempotencyKey": "u-1"}),
    )
    .expect("send");
    assert_eq!(list()["dialogs"][0]["unreadCount"], 1);

    // Opening the dialog (reading the newest page) marks it read.
    call(
        "/v1/first-party/bridge/dialogs/messages",
        json!({"binding": binding_json(&alice), "integrationId": slot, "externalConversationIdB64": ext}),
    )
    .expect("read");
    assert_eq!(list()["dialogs"][0]["unreadCount"], 0);

    // Marker survives reopening the store and never moves backwards.
    let scope = scope(&alice).unwrap();
    let owner = alice_session.subject.principal.principal_id.clone();
    let derived = ucr_protocol::personal_bridge_integration_id(&scope, &owner, slot);
    store
        .mark_personal_bridge_dialog_read(&scope, &owner, &derived, b"tg:user:4242", 0, 1)
        .expect("older marker ignored");
    assert_eq!(list()["dialogs"][0]["unreadCount"], 0);

    crate::bridge_registry::test_override::set(None);
    let _ = shutdown_tx.send(());
    let _ = fs::remove_dir_all(&dir);
}

/// Echo race: while an owner reply holds the integration ingress lease, no ingress poll of that
/// integration runs, so the echo cannot be imported before the action is `accepted`. A poll that
/// arrives meanwhile is skipped (lease busy) and retried later, when the echo is recognised.
#[test]
#[allow(clippy::too_many_lines)]
fn personal_bridge_outbound_holds_ingress_lease_until_acceptance_recorded() {
    use ucr_core::GroupStore as _;
    let backend = Arc::new(UserPathFakeTelegramBackend::default());
    let (dir, shutdown_tx, _rt) = stage2b_user_path_setup("echorace", Arc::clone(&backend));
    let server = state(&dir.join("ucr.sqlite3"));
    let store = Arc::clone(&server.store);
    let (alice, alice_signer, _) = signup(&server, 52);
    signed_login(&server, &alice, &alice_signer);
    let alice_session = session_for(&server, &alice);
    stage2b_connect(&server, &alice_session, &alice);
    let provider = "vendor.telegram.personal";
    let slot = "tg-personal-primary";
    let call = |path: &str, body: Value| {
        bridge::dispatch(
            &server,
            &alice_session,
            path,
            &serde_json::to_vec(&body).unwrap(),
        )
    };
    let ext_b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(b"tg:user:4242")
    };
    call(
        "/v1/first-party/bridge/dialogs/bind",
        json!({"binding": binding_json(&alice), "integrationId": slot, "externalConversationIdB64": ext_b64}),
    )
    .expect("bind");
    let scope = scope(&alice).unwrap();
    let owner = alice_session.subject.principal.principal_id.clone();
    let derived = ucr_protocol::personal_bridge_integration_id(&scope, &owner, slot);

    // A concurrent ingress poll owns the lease: the reply waits and sends nothing meanwhile.
    let lease_kind = ucr_storage_sqlite::bridge_ingress_worker_kind(&scope, &derived);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    assert!(
        store
            .try_acquire_runtime_worker_lease(&lease_kind, "test-poller", now, 600_000)
            .unwrap()
    );
    let supervisor = crate::bridge_supervisor::PersonalBridgeSessionSupervisor::from_env().unwrap();
    let registry = crate::bridge_registry::BridgeDriverRegistry::from_env().unwrap();
    let driver = registry.external_driver(provider).unwrap();
    let busy = supervisor.send_personal_text(
        &store,
        driver.as_ref(),
        &scope,
        &owner,
        &derived,
        b"tg:user:4242",
        "blocked reply",
        "race-0",
        None,
        None,
    );
    // Waiting is bounded (30 s); the lease is still held by the simulated poller.
    assert!(
        busy.is_err(),
        "send must report busy while the ingress lease is held"
    );
    assert!(
        backend.sent_texts.lock().unwrap().is_empty(),
        "nothing sent while busy"
    );
    assert!(
        store
            .release_runtime_worker_lease(&lease_kind, "test-poller")
            .unwrap()
    );

    // Normal reply: after it returns, the lease is free again and the echo is recognised.
    call(
        "/v1/first-party/bridge/messages/send",
        json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot, "externalConversationIdB64": ext_b64, "text": "Hi Bob", "idempotencyKey": "race-1"}),
    )
    .expect("send");
    assert!(
        store.runtime_worker_lease(&lease_kind).unwrap().is_none(),
        "lease released after send"
    );
    crate::bridge_supervisor::poll_active_personal_sessions_once(&store, &supervisor, &registry);
    let messages = call(
        "/v1/first-party/bridge/dialogs/messages",
        json!({"binding": binding_json(&alice), "integrationId": slot, "externalConversationIdB64": ext_b64}),
    )
    .expect("read");
    let texts: Vec<String> = messages["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["text"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        texts.iter().filter(|t| *t == "Hi Bob").count(),
        1,
        "{messages}"
    );
    assert!(
        !texts.iter().any(|t| t.starts_with("echo-")),
        "echo not imported: {messages}"
    );
    let _ = store
        .group_for_bridge_mapping(&scope, &derived, b"tg:user:4242")
        .unwrap()
        .expect("bound");

    crate::bridge_registry::test_override::set(None);
    let _ = shutdown_tx.send(());
    let _ = fs::remove_dir_all(&dir);
}

/// Echo imported before the action became `accepted` (crash window) is hidden from the owner's
/// view once the action is accepted, matched by external id; a message the owner really sent from
/// Telegram stays visible.
#[test]
#[allow(clippy::too_many_lines)]
fn personal_bridge_late_echo_of_ucr_send_is_hidden_but_real_telegram_owner_message_stays() {
    let backend = Arc::new(UserPathFakeTelegramBackend::default());
    let (dir, shutdown_tx, _rt) = stage2b_user_path_setup("lateecho", Arc::clone(&backend));
    let db = dir.join("ucr.sqlite3");
    let server = state(&db);
    let store = Arc::clone(&server.store);
    let (alice, alice_signer, _) = signup(&server, 53);
    signed_login(&server, &alice, &alice_signer);
    let alice_session = session_for(&server, &alice);
    stage2b_connect(&server, &alice_session, &alice);
    let provider = "vendor.telegram.personal";
    let slot = "tg-personal-primary";
    let call = |path: &str, body: Value| {
        bridge::dispatch(
            &server,
            &alice_session,
            path,
            &serde_json::to_vec(&body).unwrap(),
        )
    };
    let ext_b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(b"tg:user:4242")
    };
    call(
        "/v1/first-party/bridge/dialogs/bind",
        json!({"binding": binding_json(&alice), "integrationId": slot, "externalConversationIdB64": ext_b64}),
    )
    .expect("bind");
    let supervisor = crate::bridge_supervisor::PersonalBridgeSessionSupervisor::from_env().unwrap();
    let registry = crate::bridge_registry::BridgeDriverRegistry::from_env().unwrap();
    // First background poll imports Bob's message.
    crate::bridge_supervisor::poll_active_personal_sessions_once(&store, &supervisor, &registry);

    call(
        "/v1/first-party/bridge/messages/send",
        json!({"binding": binding_json(&alice), "providerId": provider, "integrationId": slot, "externalConversationIdB64": ext_b64, "text": "Hi Bob", "idempotencyKey": "late-1"}),
    )
    .expect("send");
    let sent_id = backend.sent_ids.lock().unwrap()[0].clone();

    // Simulate the crash window: the ledger has not recorded the acceptance yet.
    let raw = rusqlite::Connection::open(&db).expect("raw db");
    let changed = raw
        .execute(
            "UPDATE bridge_actions SET state='in_flight', external_message_id=NULL WHERE state='accepted'",
            [],
        )
        .expect("rewind action");
    assert_eq!(changed, 1);
    *backend.owner_outgoing.lock().unwrap() = Some("Sent from my phone".to_owned());
    crate::bridge_supervisor::poll_active_personal_sessions_once(&store, &supervisor, &registry);
    let scope = scope(&alice).unwrap();
    let owner = alice_session.subject.principal.principal_id.clone();
    let derived = ucr_protocol::personal_bridge_integration_id(&scope, &owner, slot);
    let group = {
        use ucr_core::GroupStore as _;
        store
            .group_for_bridge_mapping(&scope, &derived, b"tg:user:4242")
            .unwrap()
            .unwrap()
    };
    let stored = store
        .conversation_messages(&scope, &group.conversation.conversation_id, None, 100)
        .unwrap();
    assert_eq!(
        stored.len(),
        4,
        "echo was imported during the simulated crash window"
    );

    // The action is later recorded as accepted with the provider's external id.
    raw.execute(
        "UPDATE bridge_actions SET state='accepted', external_message_id=?1 WHERE state='in_flight'",
        rusqlite::params![sent_id],
    )
    .expect("accept action");
    let messages = call(
        "/v1/first-party/bridge/dialogs/messages",
        json!({"binding": binding_json(&alice), "integrationId": slot, "externalConversationIdB64": ext_b64}),
    )
    .expect("read");
    let texts: Vec<String> = messages["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["text"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        texts,
        ["Hello from Telegram Bob", "Hi Bob", "Sent from my phone"],
        "{messages}"
    );

    crate::bridge_registry::test_override::set(None);
    let _ = shutdown_tx.send(());
    let _ = fs::remove_dir_all(&dir);
}
