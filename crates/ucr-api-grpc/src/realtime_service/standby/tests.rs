use super::*;
use ucr_model::OpaqueId;

fn session() -> SessionId {
    SessionId::from_opaque(OpaqueId::new("standby-api-fixture").unwrap())
}
fn a() -> String {
    "A".repeat(43)
}
fn b() -> String {
    "B".repeat(43)
}
#[test]
fn standby_operations_have_exact_noninterchangeable_offer_fences() {
    let id = session();
    let prepare = || Some(Operation::Prepare(pb::WebRtcStandbyMarker {}));
    let promote = || Some(Operation::Promote(pb::WebRtcStandbyMarker {}));
    assert!(validate_operation(&id, a(), None, prepare()).is_ok());
    assert!(validate_operation(&id, a(), Some(b()), prepare()).is_err());
    assert!(validate_operation(&id, a(), None, promote()).is_err());
    assert!(validate_operation(&id, a(), Some(a()), promote()).is_err());
    assert!(validate_operation(&id, a(), Some("bad".into()), promote()).is_err());
    assert!(validate_operation(&id, "bad".into(), Some(b()), promote()).is_err());
    assert!(validate_operation(&id, a(), Some(b()), None).is_err());
    assert!(matches!(
        validate_operation(&id, a(), Some(b()), promote())
            .unwrap()
            .operation,
        ValidatedOperation::Promote
    ));
    let answer = |type_| {
        Some(Operation::Answer(pb::WebRtcDescription {
            sdp_type: type_,
            sdp: "fixture".into(),
        }))
    };
    assert!(
        validate_operation(&id, a(), Some(b()), answer(pb::WebRtcSdpType::Offer as i32)).is_err()
    );
    let result = validate_operation(
        &id,
        a(),
        Some(b()),
        answer(pb::WebRtcSdpType::Answer as i32),
    )
    .unwrap();
    assert!(matches!(result.operation,ValidatedOperation::Answer(ref desc) if desc.session_id==id));
    let candidate = |index| {
        Some(Operation::Ice(pb::WebRtcStandbyIceCandidate {
            candidate: "fixture".into(),
            sdp_mid: None,
            sdp_mline_index: Some(index),
        }))
    };
    assert!(validate_operation(&id, a(), Some(b()), candidate(65536)).is_err());
    assert!(
        matches!(validate_operation(&id,a(),Some(b()),candidate(1)).unwrap().operation,ValidatedOperation::Ice(ref ice) if ice.session_id==id)
    );
}

#[derive(Debug)]
struct Deny;
impl AuthorizationEvaluator for Deny {
    fn authorize(&self, _: &ucr_model::AuthorizationRequest) -> Result<(), CanonicalError> {
        Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied))
    }
}

#[tokio::test]
async fn standby_rpc_refuses_even_signed_join_without_durable_direct_authority() {
    use pb::realtime_service_server::RealtimeService as _;
    use ucr_core::ServiceQuotaClock;
    use ucr_model::{
        CallId, DeviceId, PrincipalId, PrincipalKind, PrincipalRef, TenantId, TenantScope,
    };
    use ucr_realtime::{JoinTokenIssuer, JoinTokenKey, RealtimeSessionRegistry};
    let clock = Arc::new(ucr_core::SystemServiceQuotaClock);
    let now = clock.now_unix_ms().unwrap();
    let issuer = Arc::new(
        JoinTokenIssuer::new(
            JoinTokenKey::from_bytes([93; 32]),
            "https://example.test/join",
        )
        .unwrap(),
    );
    let scope = TenantScope {
        tenant_id: TenantId::from_opaque(OpaqueId::new("standby-api-tenant").unwrap()),
        namespace_id: None,
    };
    let call = CallId::from_opaque(OpaqueId::new("fp-m-standby-api-test").unwrap());
    let participant = PrincipalRef {
        principal_id: PrincipalId::from_opaque(OpaqueId::new("standby-api-participant").unwrap()),
        kind: PrincipalKind::Person,
    };
    let grant = issuer
        .issue(
            scope.clone(),
            call.clone(),
            participant,
            Some(DeviceId::from_opaque(
                OpaqueId::new("standby-api-device").unwrap(),
            )),
            120,
            now,
        )
        .unwrap();
    let token = grant.join_url.split_once("#ucr_join=").unwrap().1;
    let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
    registry.join(grant.claims.clone(), now).unwrap();
    let service = GrpcRealtimeService::new(
        clock,
        Arc::new(Deny),
        Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
        issuer,
        registry,
        Arc::new(ucr_conference::ConferenceRuntimeState::new()),
    );
    use crate::{REALTIME_AUTHORIZATION_METADATA_KEY, pb_opaque, pb_scope};
    let body = || pb::RealtimeStandbyWebRtcRequest {
        scope: Some(pb_scope(&scope)),
        call_id: Some(pb_opaque(call.as_opaque())),
        session_id: Some(pb_opaque(grant.claims.session_id.as_opaque())),
        active_offer_id: a(),
        standby_offer_id: Some(b()),
        operation: Some(Operation::Promote(pb::WebRtcStandbyMarker {})),
    };
    for bearer in ["not-a-token", token] {
        let mut request = Request::new(body());
        request.metadata_mut().insert(
            REALTIME_AUTHORIZATION_METADATA_KEY,
            format!("Bearer {bearer}").parse().unwrap(),
        );
        let result = service
            .standby_web_rtc(request)
            .await
            .unwrap()
            .into_inner()
            .result;
        assert_eq!(
            result,
            Some(StandbyResult::Error(crate::pb_error(CanonicalError::new(
                CanonicalErrorCode::Unauthenticated
            ))))
        );
    }
}
