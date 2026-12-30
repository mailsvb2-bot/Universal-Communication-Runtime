use std::{fmt, fmt::Write as _, sync::Arc};

use super::{
    GRPC_MAX_DECODING_MESSAGE_SIZE, GRPC_MAX_ENCODING_MESSAGE_SIZE,
    conference_service::{map_conference_error, prepared_conference_runtime},
    decode_opaque, decode_scope, invalid_argument,
    machine_api_auth::{
        MachineApiAuthentication, MachineBearerConfig, admit_machine_api,
        decode_machine_api_authentication,
    },
    mutation_idempotency::{
        accept_mutation_receipt_with_legacy_reservation, validate_mutation_idempotency_key,
    },
    pb, pb_acknowledgement, pb_error, pb_opaque, pb_scope,
};
use prost::Message;
use sha2::{Digest as _, Sha256};
use tonic::{Request, Response, Status, metadata::MetadataMap};
use ucr_conference::ConferenceRuntimeState;
use ucr_core::{
    AuthorizationEvaluator, CallPermissionGrantStore, CallStore, CommandAcceptanceStore,
    ConferenceJoinGrantStore, DeviceLifecycleStore, DurableStoreError, EventJournalStore,
    ExternalIdentityBindingStore, GroupCallLookupStore, GroupStore, IdentityDeviceLookupStore,
    IdentityStore, PermissionGrantStore, PrincipalIdentityBindingStore,
    PrincipalIdentityLookupStore, ServiceAuditStore, ServiceCredentialStore, ServiceQuotaClock,
    ServiceQuotaStore, TrustedSigningKeyStore, UniversalConferenceStore,
};
use ucr_crypto::{MachineTokenPolicy, MachineTokenPublicKeySet, TrustedSigningKeyResolver};
use ucr_group_mls::{GroupMlsAtomicStore, GroupMlsServerCustodyProbe, GroupMlsStoreError};
use ucr_model::{
    ActorId, ActorKind, ActorRef, CallId, CallParticipant, CallParticipantState,
    CallParticipantUpdateKind, CallSession, CallSignal, CallSignalKind, CallSignallingState,
    CommandId, ConferenceJoinGrantRecord, ConferenceJoinGrantUsePolicy,
    ConferenceMediaSubscription, ConferenceParticipantRole, ConferenceScheduleMetadata,
    ConferenceSubscriptionSet, ConversationId, ConversationKind, ConversationRecord,
    ConversationRef, CorrelationContext, DeliveryPolicy, DeviceDescriptor, DeviceId,
    DeviceLifecycleState, DeviceRef, EventEnvelope, EventId, ExternalIdentityBinding, GroupChange,
    GroupChangeKind, GroupCryptoState, GroupHistoryPolicy, GroupId, GroupMediaState,
    GroupOwnership, GroupRecord, GroupRole, IdentityEvidence, IdentityId, IdentityOwnership,
    IdentityRecord, IntegrationId, MediaKind, OpaqueId, PermissionGrant, PermissionScope,
    PrincipalId, PrincipalIdentityBinding, PrincipalKind, PrincipalRef, ProtocolVersion,
    ScopedPrincipal, SessionId, TenantScope, UniversalConferenceLifecycle,
    UniversalConferenceMetadataEntry, UniversalConferenceMode,
    UniversalConferenceParticipantProfile, UniversalConferenceProfile,
};
use ucr_protocol::{
    AUDIO_MEDIA_CAPABILITY, AUDIO_RECEIVE_PERMISSION, AUDIO_SEND_PERMISSION,
    CALL_OBSERVE_PERMISSION, CONFERENCE_ATTENDANCE_READ_PERMISSION, CONFERENCE_CREATE_PERMISSION,
    CONFERENCE_JOIN_ISSUE_PERMISSION, CONFERENCE_MANAGE_PERMISSION,
    CONFERENCE_PARTICIPANT_ENSURE_PERMISSION, CONFERENCE_PARTICIPANT_MANAGE_PERMISSION,
    CONFERENCE_READ_PERMISSION, CONFERENCE_SUBSCRIBE_PERMISSION, CanonicalError,
    CanonicalErrorCode, CapabilityMaturity, DEVICE_REGISTER_PERMISSION, GROUP_MLS_CAPABILITY,
    H264_VIDEO_CODEC_CAPABILITY, MAX_CALL_PARTICIPANTS, MAX_CONFERENCE_SUBSCRIPTIONS_PER_RECIPIENT,
    OPUS_AUDIO_CODEC_CAPABILITY, SCREEN_SHARE_SEND_PERMISSION, SCREEN_SHARE_VIDEO_CAPABILITY,
    VIDEO_MEDIA_CAPABILITY, VIDEO_RECEIVE_PERMISSION, VIDEO_SEND_PERMISSION, acknowledgement_for,
    broadcast_capabilities, canonical_capabilities, phase20_audio_capabilities,
    phase21_video_capabilities, phase22_media_e2ee_capabilities, phase29_sfu_capabilities,
    phase30_conference_capabilities,
};
use ucr_realtime::{
    JoinGrantUsePolicy as RealtimeJoinGrantUsePolicy, JoinTokenError, JoinTokenIssuer,
    RealtimeSessionClaims,
};
type UniversalConferenceMachineBearer = MachineBearerConfig;
type UniversalConferenceAuthentication = MachineApiAuthentication;

fn decode_universal_conference_authentication(
    metadata: &MetadataMap,
) -> Result<UniversalConferenceAuthentication, CanonicalError> {
    decode_machine_api_authentication(metadata)
}

const MAX_EXTERNAL_CONFERENCE_ID_BYTES: usize = 512;
const MAX_TIMEZONE_BYTES: usize = 128;
const MAX_JOIN_WINDOW_SECONDS: u32 = 31_536_000;
const MAX_ACTIVE_PARTICIPANT_SCAN_ITEMS: usize = MAX_CALL_PARTICIPANTS + 1;
const UNIVERSAL_IDEMPOTENCY_DOMAIN: &[u8] = b"UCR-UNIVERSAL-INTEGRATION-IDEMPOTENCY-V1\0";

fn integration_scoped_idempotency_key(
    integration_id: &IntegrationId,
    command_type: &str,
    idempotency_key: &str,
) -> Result<String, CanonicalError> {
    validate_mutation_idempotency_key(idempotency_key)?;

    let mut hasher = Sha256::new();
    hasher.update(UNIVERSAL_IDEMPOTENCY_DOMAIN);
    update_idempotency_hash_field(&mut hasher, integration_id.as_opaque().as_wire_bytes())?;
    update_idempotency_hash_field(&mut hasher, command_type.as_bytes())?;
    update_idempotency_hash_field(&mut hasher, idempotency_key.as_bytes())?;

    let digest = hasher.finalize();
    let mut derived = String::with_capacity(7 + digest.len() * 2);
    derived.push_str("ucri-v1-");
    for byte in digest {
        write!(&mut derived, "{byte:02x}")
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?;
    }
    Ok(derived)
}

fn update_idempotency_hash_field(hasher: &mut Sha256, value: &[u8]) -> Result<(), CanonicalError> {
    let length = u64::try_from(value.len())
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?;
    hasher.update(length.to_be_bytes());
    hasher.update(value);
    Ok(())
}

fn accept_integration_mutation_receipt<S: CommandAcceptanceStore>(
    store: &S,
    scope: &TenantScope,
    integration_id: &IntegrationId,
    command_type: &str,
    idempotency_key: &str,
    payload: Vec<u8>,
) -> Result<super::mutation_idempotency::AcceptedMutation, CanonicalError> {
    let key = integration_scoped_idempotency_key(integration_id, command_type, idempotency_key)?;
    accept_mutation_receipt_with_legacy_reservation(
        store,
        scope,
        command_type,
        &key,
        idempotency_key,
        payload,
    )
}

fn accept_integration_mutation_id<S: CommandAcceptanceStore>(
    store: &S,
    scope: &TenantScope,
    integration_id: &IntegrationId,
    command_type: &str,
    idempotency_key: &str,
    payload: Vec<u8>,
) -> Result<CommandId, CanonicalError> {
    accept_integration_mutation_receipt(
        store,
        scope,
        integration_id,
        command_type,
        idempotency_key,
        payload,
    )
    .map(|accepted| accepted.command_id)
}

fn accept_integration_mutation<S: CommandAcceptanceStore>(
    store: &S,
    scope: &TenantScope,
    integration_id: &IntegrationId,
    command_type: &str,
    idempotency_key: &str,
    payload: Vec<u8>,
) -> Result<(), CanonicalError> {
    accept_integration_mutation_id(
        store,
        scope,
        integration_id,
        command_type,
        idempotency_key,
        payload,
    )
    .map(|_| ())
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UniversalConferenceRuntimeCapabilities {
    pub browser_realtime_gateway: bool,
    pub production_webrtc: bool,
    pub turn: bool,
    pub recording: bool,
    pub horizontal_sfu: bool,
}

impl UniversalConferenceRuntimeCapabilities {
    #[must_use]
    pub const fn none() -> Self {
        Self {
            browser_realtime_gateway: false,
            production_webrtc: false,
            turn: false,
            recording: false,
            horizontal_sfu: false,
        }
    }
}

/// Exact journal session identity passed to the existing realtime authority.
#[derive(Debug)]
pub struct AttendanceLiveSession<'a> {
    pub scope: &'a TenantScope,
    pub participant: &'a PrincipalRef,
    pub call_id: &'a CallId,
    pub session_id: &'a SessionId,
    pub joined_at_unix_ms: i64,
    pub sequence: u64,
    pub now_unix_ms: i64,
}

/// Internal read-only bridge to the canonical realtime owner, not an RPC or
/// a replacement attendance store. An unknown session must remain unknown.
pub trait ConferenceAttendanceLiveReader: Send + Sync {
    /// Returns the last authenticated observation for this exact live session.
    ///
    /// # Errors
    /// Fails for missing, stale, revoked, mismatched or unavailable authority.
    fn authenticated_last_seen(
        &self,
        session: &AttendanceLiveSession<'_>,
    ) -> Result<i64, CanonicalError>;
}

pub struct GrpcUniversalConferenceService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
    state: Arc<ConferenceRuntimeState>,
    join_issuer: Option<Arc<JoinTokenIssuer>>,
    machine_bearer: Option<Arc<UniversalConferenceMachineBearer>>,
    runtime_capabilities: UniversalConferenceRuntimeCapabilities,
    attendance_reader: Option<Arc<dyn ConferenceAttendanceLiveReader>>,
}

impl<C, A, S> GrpcUniversalConferenceService<C, A, S> {
    #[must_use]
    pub fn new(clock: Arc<C>, authorization: Arc<A>, store: Arc<S>) -> Self {
        Self {
            clock,
            authorization,
            store,
            state: Arc::new(ConferenceRuntimeState::new()),
            join_issuer: None,
            machine_bearer: None,
            runtime_capabilities: UniversalConferenceRuntimeCapabilities::none(),
            attendance_reader: None,
        }
    }

    #[must_use]
    pub fn with_join_issuer(
        clock: Arc<C>,
        authorization: Arc<A>,
        store: Arc<S>,
        join_issuer: Arc<JoinTokenIssuer>,
    ) -> Self {
        Self {
            clock,
            authorization,
            store,
            state: Arc::new(ConferenceRuntimeState::new()),
            join_issuer: Some(join_issuer),
            machine_bearer: None,
            runtime_capabilities: UniversalConferenceRuntimeCapabilities::none(),
            attendance_reader: None,
        }
    }

    #[must_use]
    pub const fn with_state(
        clock: Arc<C>,
        authorization: Arc<A>,
        store: Arc<S>,
        state: Arc<ConferenceRuntimeState>,
    ) -> Self {
        Self {
            clock,
            authorization,
            store,
            state,
            join_issuer: None,
            machine_bearer: None,
            runtime_capabilities: UniversalConferenceRuntimeCapabilities::none(),
            attendance_reader: None,
        }
    }

    #[must_use]
    pub const fn with_state_and_join_issuer(
        clock: Arc<C>,
        authorization: Arc<A>,
        store: Arc<S>,
        state: Arc<ConferenceRuntimeState>,
        join_issuer: Arc<JoinTokenIssuer>,
    ) -> Self {
        Self {
            clock,
            authorization,
            store,
            state,
            join_issuer: Some(join_issuer),
            machine_bearer: None,
            runtime_capabilities: UniversalConferenceRuntimeCapabilities::none(),
            attendance_reader: None,
        }
    }

    #[must_use]
    pub const fn with_state_join_issuer_and_runtime_capabilities(
        clock: Arc<C>,
        authorization: Arc<A>,
        store: Arc<S>,
        state: Arc<ConferenceRuntimeState>,
        join_issuer: Arc<JoinTokenIssuer>,
        runtime_capabilities: UniversalConferenceRuntimeCapabilities,
    ) -> Self {
        Self {
            clock,
            authorization,
            store,
            state,
            join_issuer: Some(join_issuer),
            machine_bearer: None,
            runtime_capabilities,
            attendance_reader: None,
        }
    }

    /// Installs the same realtime authority that serves the runtime. Never
    /// substitute a journal-only approximation for open attendance.
    #[must_use]
    pub fn with_attendance_reader(
        mut self,
        reader: Arc<dyn ConferenceAttendanceLiveReader>,
    ) -> Self {
        self.attendance_reader = Some(reader);
        self
    }

    /// Enables machine Bearer admission for the Universal Conference gRPC ingress.
    #[must_use]
    pub fn with_machine_bearer_auth(
        mut self,
        verification_keys: Arc<MachineTokenPublicKeySet>,
        policy: MachineTokenPolicy,
    ) -> Self {
        self.machine_bearer = Some(Arc::new(UniversalConferenceMachineBearer::static_keys(
            verification_keys,
            policy,
        )));
        self
    }

    /// Enables dynamically reloaded machine Bearer verification for Universal Conference ingress.
    #[must_use]
    pub fn with_machine_bearer_auth_provider(
        mut self,
        provider: Arc<dyn super::MachineTokenVerificationKeyProvider>,
        policy: MachineTokenPolicy,
    ) -> Self {
        self.machine_bearer = Some(Arc::new(UniversalConferenceMachineBearer::provider(
            provider, policy,
        )));
        self
    }
}

impl<C, A, S> Clone for GrpcUniversalConferenceService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
            state: Arc::clone(&self.state),
            join_issuer: self.join_issuer.as_ref().map(Arc::clone),
            machine_bearer: self.machine_bearer.as_ref().map(Arc::clone),
            runtime_capabilities: self.runtime_capabilities,
            attendance_reader: self.attendance_reader.as_ref().map(Arc::clone),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcUniversalConferenceService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcUniversalConferenceService")
            .finish_non_exhaustive()
    }
}

impl<C, A, S> GrpcUniversalConferenceService<C, A, S>
where
    C: ServiceQuotaClock,
    A: AuthorizationEvaluator,
    S: ServiceCredentialStore + ServiceQuotaStore + ServiceAuditStore,
{
    fn admit(
        &self,
        scope: &TenantScope,
        authentication: UniversalConferenceAuthentication,
        permission: &str,
    ) -> Result<ScopedPrincipal, CanonicalError> {
        admit_machine_api(
            &*self.clock,
            &*self.authorization,
            &*self.store,
            self.machine_bearer.as_deref(),
            scope,
            authentication,
            permission,
        )
    }

    fn admit_integration(
        &self,
        scope: &TenantScope,
        authentication: UniversalConferenceAuthentication,
        integration_id: &IntegrationId,
        permission: &str,
    ) -> Result<ScopedPrincipal, CanonicalError> {
        let actor = self.admit(scope, authentication, permission)?;
        if actor.principal.kind != PrincipalKind::ServiceAccount
            || actor.principal.principal_id.as_opaque() != integration_id.as_opaque()
        {
            return Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied));
        }
        Ok(actor)
    }
}

#[must_use]
pub fn universal_conference_service_server<C, A, S>(
    service: GrpcUniversalConferenceService<C, A, S>,
) -> pb::universal_conference_service_server::UniversalConferenceServiceServer<
    GrpcUniversalConferenceService<C, A, S>,
>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore
        + ServiceQuotaStore
        + ServiceAuditStore
        + UniversalConferenceStore
        + ConferenceJoinGrantStore
        + CommandAcceptanceStore
        + IdentityStore
        + ExternalIdentityBindingStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver
        + PrincipalIdentityLookupStore
        + IdentityDeviceLookupStore
        + DeviceLifecycleStore
        + PermissionGrantStore
        + GroupStore
        + GroupMlsAtomicStore
        + CallStore
        + GroupCallLookupStore
        + EventJournalStore
        + 'static,
{
    pb::universal_conference_service_server::UniversalConferenceServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<C, A, S> pb::universal_conference_service_server::UniversalConferenceService
    for GrpcUniversalConferenceService<C, A, S>
where
    C: ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: ServiceCredentialStore
        + ServiceQuotaStore
        + ServiceAuditStore
        + UniversalConferenceStore
        + ConferenceJoinGrantStore
        + CommandAcceptanceStore
        + IdentityStore
        + ExternalIdentityBindingStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver
        + PrincipalIdentityLookupStore
        + IdentityDeviceLookupStore
        + DeviceLifecycleStore
        + PermissionGrantStore
        + GroupStore
        + GroupMlsAtomicStore
        + CallStore
        + GroupCallLookupStore
        + EventJournalStore
        + 'static,
{
    async fn create_conference(
        &self,
        request: Request<pb::UniversalCreateConferenceRequest>,
    ) -> Result<Response<pb::UniversalCreateConferenceResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let command_payload = body.encode_to_vec();
        let decoded = decode_create(body);
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    CONFERENCE_CREATE_PERMISSION,
                )
                .and_then(|_| create_or_resolve(&*self.store, input, command_payload)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::UniversalCreateConferenceResponse {
            result: Some(match result {
                Ok(conference) => pb::universal_create_conference_response::Result::Conference(
                    pb_conference(&conference),
                ),
                Err(error) => {
                    pb::universal_create_conference_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn resolve_conference(
        &self,
        request: Request<pb::UniversalResolveConferenceRequest>,
    ) -> Result<Response<pb::UniversalResolveConferenceResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let decoded = decode_resolve(request.into_inner());
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok((scope, integration_id, external_id))) => self
                .admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_READ_PERMISSION,
                )
                .and_then(|_| {
                    self.store
                        .universal_conference_profile_for_external(
                            &scope,
                            &integration_id,
                            &external_id,
                        )
                        .map_err(map_store_error)?
                        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };

        Ok(Response::new(pb::UniversalResolveConferenceResponse {
            result: Some(match result {
                Ok(conference) => pb::universal_resolve_conference_response::Result::Conference(
                    pb_conference(&conference),
                ),
                Err(error) => {
                    pb::universal_resolve_conference_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_conference(
        &self,
        request: Request<pb::UniversalGetConferenceRequest>,
    ) -> Result<Response<pb::UniversalGetConferenceResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let decoded = decode_get_conference(request.into_inner());
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok((scope, conference_id, integration_id))) => self
                .admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_READ_PERMISSION,
                )
                .and_then(|_| {
                    conference_for_integration(
                        &*self.store,
                        &scope,
                        &conference_id,
                        &integration_id,
                    )
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalGetConferenceResponse {
            result: Some(match result {
                Ok(conference) => pb::universal_get_conference_response::Result::Conference(
                    pb_conference(&conference),
                ),
                Err(error) => pb::universal_get_conference_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn transition_conference(
        &self,
        request: Request<pb::UniversalConferenceLifecycleRequest>,
    ) -> Result<Response<pb::UniversalConferenceLifecycleResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_lifecycle_request(body);
        let result = match (authentication, decoded) {
            (
                Ok(authentication),
                Ok((scope, conference_id, integration_id, target, idempotency_key)),
            ) => self
                .admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_MANAGE_PERMISSION,
                )
                .and_then(|_| {
                    let stable_command_id = accept_integration_mutation_id(
                        &*self.store,
                        &scope,
                        &integration_id,
                        "ucr.conference.lifecycle.v1",
                        &idempotency_key,
                        payload,
                    )?;
                    let current = conference_for_integration(
                        &*self.store,
                        &scope,
                        &conference_id,
                        &integration_id,
                    )?;
                    if current.lifecycle == target {
                        return Ok(current);
                    }
                    let now_unix_ms = if lifecycle_event_type(target).is_some() {
                        Some(self.clock.now_unix_ms().map_err(|_| {
                            CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
                        })?)
                    } else {
                        None
                    };
                    let event = lifecycle_event(
                        &current,
                        target,
                        &stable_command_id,
                        &idempotency_key,
                        now_unix_ms,
                    )?;
                    let next_entry_open = lifecycle_entry_open(target, current.entry_open);
                    self.store
                        .transition_universal_conference_with_event(
                            &scope,
                            &conference_id,
                            current.revision,
                            target,
                            next_entry_open,
                            event.as_ref(),
                        )
                        .map_err(map_store_error)
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalConferenceLifecycleResponse {
            result: Some(match result {
                Ok(conference) => pb::universal_conference_lifecycle_response::Result::Conference(
                    pb_conference(&conference),
                ),
                Err(error) => {
                    pb::universal_conference_lifecycle_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn set_entry_open(
        &self,
        request: Request<pb::UniversalSetEntryOpenRequest>,
    ) -> Result<Response<pb::UniversalSetEntryOpenResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_entry_request(body);
        let result = match (authentication, decoded) {
            (
                Ok(authentication),
                Ok((scope, conference_id, integration_id, entry_open, idempotency_key)),
            ) => self
                .admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_MANAGE_PERMISSION,
                )
                .and_then(|_| {
                    accept_integration_mutation(
                        &*self.store,
                        &scope,
                        &integration_id,
                        "ucr.conference.entry.v1",
                        &idempotency_key,
                        payload,
                    )?;
                    let current = conference_for_integration(
                        &*self.store,
                        &scope,
                        &conference_id,
                        &integration_id,
                    )?;
                    if entry_open
                        && matches!(
                            current.lifecycle,
                            UniversalConferenceLifecycle::Ending
                                | UniversalConferenceLifecycle::Ended
                        )
                    {
                        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
                    }
                    if current.entry_open == entry_open {
                        return Ok(current);
                    }
                    self.store
                        .transition_universal_conference(
                            &scope,
                            &conference_id,
                            current.revision,
                            current.lifecycle,
                            entry_open,
                        )
                        .map_err(map_store_error)
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalSetEntryOpenResponse {
            result: Some(match result {
                Ok(conference) => pb::universal_set_entry_open_response::Result::Conference(
                    pb_conference(&conference),
                ),
                Err(error) => pb::universal_set_entry_open_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn set_conference_metadata(
        &self,
        request: Request<pb::UniversalSetConferenceMetadataRequest>,
    ) -> Result<Response<pb::UniversalSetConferenceMetadataResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_set_conference_metadata(body);
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    CONFERENCE_MANAGE_PERMISSION,
                )
                .and_then(|_| set_conference_metadata(&*self.store, &input, payload)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalSetConferenceMetadataResponse {
            result: Some(match result {
                Ok(conference) => {
                    pb::universal_set_conference_metadata_response::Result::Conference(
                        pb_conference(&conference),
                    )
                }
                Err(error) => {
                    pb::universal_set_conference_metadata_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn ensure_participant(
        &self,
        request: Request<pb::UniversalEnsureParticipantRequest>,
    ) -> Result<Response<pb::UniversalEnsureParticipantResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_ensure_participant(body);
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    CONFERENCE_PARTICIPANT_ENSURE_PERMISSION,
                )
                .and_then(|_| ensure_participant(&*self.store, input, payload)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalEnsureParticipantResponse {
            result: Some(match result {
                Ok(participant) => pb::universal_ensure_participant_response::Result::Participant(
                    pb_participant(&participant),
                ),
                Err(error) => {
                    pb::universal_ensure_participant_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn ensure_participant_device(
        &self,
        request: Request<pb::UniversalEnsureParticipantDeviceRequest>,
    ) -> Result<Response<pb::UniversalEnsureParticipantDeviceResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_ensure_participant_device(body);
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    DEVICE_REGISTER_PERMISSION,
                )
                .and_then(|_| ensure_participant_device(&*self.store, &input, payload)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(
            pb::UniversalEnsureParticipantDeviceResponse {
                result: Some(match result {
                    Ok(device) => {
                        pb::universal_ensure_participant_device_response::Result::Device(device)
                    }
                    Err(error) => pb::universal_ensure_participant_device_response::Result::Error(
                        pb_error(error),
                    ),
                }),
            },
        ))
    }

    async fn update_participant(
        &self,
        request: Request<pb::UniversalUpdateParticipantRequest>,
    ) -> Result<Response<pb::UniversalUpdateParticipantResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_update_participant(body);
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    CONFERENCE_PARTICIPANT_MANAGE_PERMISSION,
                )
                .and_then(|_| update_participant(&*self.store, &input, payload)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalUpdateParticipantResponse {
            result: Some(match result {
                Ok(participant) => pb::universal_update_participant_response::Result::Participant(
                    pb_participant(&participant),
                ),
                Err(error) => {
                    pb::universal_update_participant_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn remove_participant(
        &self,
        request: Request<pb::UniversalRemoveParticipantRequest>,
    ) -> Result<Response<pb::UniversalRemoveParticipantResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_remove_participant(body);
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    CONFERENCE_PARTICIPANT_MANAGE_PERMISSION,
                )
                .and_then(|_| remove_participant(&*self.store, &input, payload)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalRemoveParticipantResponse {
            result: Some(match result {
                Ok(command_id) => {
                    pb::universal_remove_participant_response::Result::Acknowledgement(
                        pb_acknowledgement(acknowledgement_for(command_id.as_opaque().clone())),
                    )
                }
                Err(error) => {
                    pb::universal_remove_participant_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn list_participants(
        &self,
        request: Request<pb::UniversalListParticipantsRequest>,
    ) -> Result<Response<pb::UniversalListParticipantsResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let decoded = decode_list_participants(request.into_inner());
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok((scope, conference_id, integration_id, max_items))) => self
                .admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_READ_PERMISSION,
                )
                .and_then(|_| {
                    list_participants(
                        &*self.store,
                        &scope,
                        &conference_id,
                        &integration_id,
                        max_items,
                    )
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalListParticipantsResponse {
            result: Some(match result {
                Ok(participants) => pb::universal_list_participants_response::Result::Participants(
                    pb::UniversalParticipantList {
                        participants: participants.iter().map(pb_participant).collect(),
                    },
                ),
                Err(error) => {
                    pb::universal_list_participants_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn list_raised_hands(
        &self,
        request: Request<pb::UniversalListRaisedHandsRequest>,
    ) -> Result<Response<pb::UniversalListRaisedHandsResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let decoded = decode_list_raised_hands(request.into_inner());
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok((scope, conference_id, integration_id, max_items))) => self
                .admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_READ_PERMISSION,
                )
                .and_then(|_| {
                    list_raised_hands(self, &scope, &conference_id, &integration_id, max_items)
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalListRaisedHandsResponse {
            result: Some(match result {
                Ok(external_user_ids) => {
                    pb::universal_list_raised_hands_response::Result::RaisedHands(
                        pb::UniversalRaisedHandList { external_user_ids },
                    )
                }
                Err(error) => {
                    pb::universal_list_raised_hands_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn set_subscriptions(
        &self,
        request: Request<pb::UniversalSetSubscriptionsRequest>,
    ) -> Result<Response<pb::UniversalSetSubscriptionsResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let decoded = decode_set_subscriptions(request.into_inner());
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    CONFERENCE_MANAGE_PERMISSION,
                )
                .and_then(|_| set_universal_subscriptions(self, &input)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalSetSubscriptionsResponse {
            result: Some(match result {
                Ok(conference_id) => {
                    pb::universal_set_subscriptions_response::Result::Acknowledgement(
                        pb_acknowledgement(acknowledgement_for(conference_id.as_opaque().clone())),
                    )
                }
                Err(error) => {
                    pb::universal_set_subscriptions_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn prepare_conference_runtime(
        &self,
        request: Request<pb::UniversalPrepareConferenceRuntimeRequest>,
    ) -> Result<Response<pb::UniversalPrepareConferenceRuntimeResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_prepare_conference_runtime(body);
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    CONFERENCE_MANAGE_PERMISSION,
                )
                .and_then(|_| prepare_conference_runtime(&*self.store, &input, payload)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(
            pb::UniversalPrepareConferenceRuntimeResponse {
                result: Some(match result {
                    Ok(runtime) => {
                        pb::universal_prepare_conference_runtime_response::Result::Runtime(runtime)
                    }
                    Err(error) => pb::universal_prepare_conference_runtime_response::Result::Error(
                        pb_error(error),
                    ),
                }),
            },
        ))
    }

    async fn issue_join_grant(
        &self,
        request: Request<pb::UniversalIssueJoinGrantRequest>,
    ) -> Result<Response<pb::UniversalIssueJoinGrantResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_issue_join_grant(body);
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok(input)) => self
                .admit_integration(
                    &input.scope,
                    authentication,
                    &input.integration_id,
                    CONFERENCE_JOIN_ISSUE_PERMISSION,
                )
                .and_then(|_| {
                    let issuer = self.join_issuer.as_deref().ok_or_else(|| {
                        CanonicalError::new(CanonicalErrorCode::CapabilityMismatch)
                    })?;
                    let now_unix_ms = self.clock.now_unix_ms().map_err(|_| {
                        CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
                    })?;
                    issue_join_grant(&*self.store, issuer, input, payload, now_unix_ms)
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalIssueJoinGrantResponse {
            result: Some(match result {
                Ok(grant) => pb::universal_issue_join_grant_response::Result::Grant(grant),
                Err(error) => {
                    pb::universal_issue_join_grant_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn revoke_join_grant(
        &self,
        request: Request<pb::UniversalRevokeJoinGrantRequest>,
    ) -> Result<Response<pb::UniversalRevokeJoinGrantResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let body = request.into_inner();
        let payload = body.encode_to_vec();
        let decoded = decode_revoke_join_grant(body);
        let result = match (authentication, decoded) {
            (
                Ok(authentication),
                Ok((scope, conference_id, integration_id, session_id, idempotency_key)),
            ) => self
                .admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_JOIN_ISSUE_PERMISSION,
                )
                .and_then(|_| {
                    revoke_join_grant(
                        &*self.store,
                        &scope,
                        &conference_id,
                        &integration_id,
                        &session_id,
                        &idempotency_key,
                        payload,
                    )?;
                    Ok(session_id)
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalRevokeJoinGrantResponse {
            result: Some(match result {
                Ok(session_id) => {
                    pb::universal_revoke_join_grant_response::Result::Acknowledgement(
                        pb_acknowledgement(acknowledgement_for(session_id.as_opaque().clone())),
                    )
                }
                Err(error) => {
                    pb::universal_revoke_join_grant_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_participant_attendance(
        &self,
        request: Request<pb::UniversalGetParticipantAttendanceRequest>,
    ) -> Result<Response<pb::UniversalGetParticipantAttendanceResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let decoded = decode_participant_attendance(request.into_inner());
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok((scope, conference_id, integration_id, external_user_id))) => {
                self.admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_ATTENDANCE_READ_PERMISSION,
                )
                .and_then(|_| {
                    let now_unix_ms = self.clock.now_unix_ms().map_err(|_| {
                        CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
                    })?;
                    participant_attendance(
                        &*self.store,
                        &scope,
                        &conference_id,
                        &integration_id,
                        &external_user_id,
                        now_unix_ms,
                        self.attendance_reader.as_deref(),
                    )
                })
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(
            pb::UniversalGetParticipantAttendanceResponse {
                result: Some(match result {
                    Ok(attendance) => {
                        pb::universal_get_participant_attendance_response::Result::Attendance(
                            attendance,
                        )
                    }
                    Err(error) => pb::universal_get_participant_attendance_response::Result::Error(
                        pb_error(error),
                    ),
                }),
            },
        ))
    }

    async fn get_capabilities(
        &self,
        request: Request<pb::UniversalGetCapabilitiesRequest>,
    ) -> Result<Response<pb::UniversalGetCapabilitiesResponse>, Status> {
        let authentication = decode_universal_conference_authentication(request.metadata());
        let decoded = decode_capabilities_request(request.into_inner());
        let result = match (authentication, decoded) {
            (Ok(authentication), Ok((scope, integration_id))) => self
                .admit_integration(
                    &scope,
                    authentication,
                    &integration_id,
                    CONFERENCE_READ_PERMISSION,
                )
                .and_then(|_| universal_capabilities(self.runtime_capabilities)),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::UniversalGetCapabilitiesResponse {
            result: Some(match result {
                Ok(capabilities) => {
                    pb::universal_get_capabilities_response::Result::Capabilities(capabilities)
                }
                Err(error) => {
                    pb::universal_get_capabilities_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }
}

struct ExternalMediaSubscriptionInput {
    source_external_user_id: Vec<u8>,
    media_kind: MediaKind,
}

struct SetSubscriptionsInput {
    scope: TenantScope,
    conference_id: GroupId,
    integration_id: IntegrationId,
    external_user_id: Vec<u8>,
    subscriptions: Vec<ExternalMediaSubscriptionInput>,
}

struct EnsureParticipantInput {
    scope: TenantScope,
    conference_id: GroupId,
    integration_id: IntegrationId,
    external_user_id: Vec<u8>,
    role: ConferenceParticipantRole,
    idempotency_key: String,
}

struct EnsureParticipantDeviceInput {
    scope: TenantScope,
    conference_id: GroupId,
    integration_id: IntegrationId,
    external_user_id: Vec<u8>,
    idempotency_key: String,
}

struct UpdateParticipantInput {
    scope: TenantScope,
    conference_id: GroupId,
    integration_id: IntegrationId,
    external_user_id: Vec<u8>,
    role: Option<ConferenceParticipantRole>,
    audio_muted: Option<bool>,
    camera_allowed: Option<bool>,
    publish_audio_allowed: Option<bool>,
    publish_video_allowed: Option<bool>,
    screen_share_allowed: Option<bool>,
    idempotency_key: String,
}

struct SetConferenceMetadataInput {
    scope: TenantScope,
    conference_id: GroupId,
    integration_id: IntegrationId,
    metadata: Vec<UniversalConferenceMetadataEntry>,
    idempotency_key: String,
}

struct RemoveParticipantInput {
    scope: TenantScope,
    conference_id: GroupId,
    integration_id: IntegrationId,
    external_user_id: Vec<u8>,
    idempotency_key: String,
}

struct PrepareConferenceRuntimeInput {
    scope: TenantScope,
    conference_id: GroupId,
    integration_id: IntegrationId,
    idempotency_key: String,
}

struct IssueJoinGrantInput {
    scope: TenantScope,
    conference_id: GroupId,
    integration_id: IntegrationId,
    external_user_id: Vec<u8>,
    ttl_seconds: u32,
    use_policy: RealtimeJoinGrantUsePolicy,
    not_before_unix_ms: Option<i64>,
    not_after_unix_ms: Option<i64>,
    idempotency_key: String,
}

struct CreateInput {
    scope: TenantScope,
    integration_id: IntegrationId,
    external_conference_id: Vec<u8>,
    idempotency_key: String,
    mode: UniversalConferenceMode,
    schedule: ConferenceScheduleMetadata,
    metadata: Vec<UniversalConferenceMetadataEntry>,
}

fn decode_create(
    value: pb::UniversalCreateConferenceRequest,
) -> Result<CreateInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_external_id(&value.external_conference_id)?;
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    let mode = decode_mode(value.mode)?;
    let schedule = decode_schedule(value.schedule.ok_or_else(invalid_argument)?)?;
    let metadata = decode_conference_metadata(value.metadata)?;
    Ok(CreateInput {
        scope,
        integration_id,
        external_conference_id: value.external_conference_id,
        idempotency_key: value.idempotency_key,
        mode,
        schedule,
        metadata,
    })
}

fn decode_conference_metadata(
    values: Vec<pb::UniversalConferenceMetadataEntry>,
) -> Result<Vec<UniversalConferenceMetadataEntry>, CanonicalError> {
    let metadata = values
        .into_iter()
        .map(|value| UniversalConferenceMetadataEntry {
            key: value.key,
            value: value.value,
        })
        .collect::<Vec<_>>();
    ucr_core::canonical_conference_metadata(&metadata).map_err(|error| {
        let code = match error {
            ucr_core::ConferenceMetadataError::InvalidKey
            | ucr_core::ConferenceMetadataError::DuplicateKey => {
                CanonicalErrorCode::InvalidArgument
            }
            ucr_core::ConferenceMetadataError::TooManyEntries
            | ucr_core::ConferenceMetadataError::ValueTooLarge
            | ucr_core::ConferenceMetadataError::TotalTooLarge => {
                CanonicalErrorCode::ResourceExhausted
            }
        };
        CanonicalError::new(code)
    })
}

fn decode_set_conference_metadata(
    value: pb::UniversalSetConferenceMetadataRequest,
) -> Result<SetConferenceMetadataInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    let metadata = decode_conference_metadata(value.metadata)?;
    Ok(SetConferenceMetadataInput {
        scope,
        conference_id,
        integration_id,
        metadata,
        idempotency_key: value.idempotency_key,
    })
}

fn decode_ensure_participant(
    value: pb::UniversalEnsureParticipantRequest,
) -> Result<EnsureParticipantInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_external_user_id(&value.external_user_id)?;
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    let role = decode_participant_role(value.role)?;
    Ok(EnsureParticipantInput {
        scope,
        conference_id,
        integration_id,
        external_user_id: value.external_user_id,
        role,
        idempotency_key: value.idempotency_key,
    })
}

fn decode_ensure_participant_device(
    value: pb::UniversalEnsureParticipantDeviceRequest,
) -> Result<EnsureParticipantDeviceInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_external_user_id(&value.external_user_id)?;
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    Ok(EnsureParticipantDeviceInput {
        scope,
        conference_id,
        integration_id,
        external_user_id: value.external_user_id,
        idempotency_key: value.idempotency_key,
    })
}

fn decode_participant_role(value: i32) -> Result<ConferenceParticipantRole, CanonicalError> {
    match pb::ConferenceParticipantRole::try_from(value).map_err(|_| invalid_argument())? {
        pb::ConferenceParticipantRole::Unspecified => Err(invalid_argument()),
        pb::ConferenceParticipantRole::Owner => Ok(ConferenceParticipantRole::Owner),
        pb::ConferenceParticipantRole::Host => Ok(ConferenceParticipantRole::Host),
        pb::ConferenceParticipantRole::Moderator => Ok(ConferenceParticipantRole::Moderator),
        pb::ConferenceParticipantRole::Speaker => Ok(ConferenceParticipantRole::Speaker),
        pb::ConferenceParticipantRole::Attendee => Ok(ConferenceParticipantRole::Attendee),
    }
}

fn decode_update_participant(
    value: pb::UniversalUpdateParticipantRequest,
) -> Result<UpdateParticipantInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_external_user_id(&value.external_user_id)?;
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    let role = value.role.map(decode_participant_role).transpose()?;
    Ok(UpdateParticipantInput {
        scope,
        conference_id,
        integration_id,
        external_user_id: value.external_user_id,
        role,
        audio_muted: value.audio_muted,
        camera_allowed: value.camera_allowed,
        publish_audio_allowed: value.publish_audio_allowed,
        publish_video_allowed: value.publish_video_allowed,
        screen_share_allowed: value.screen_share_allowed,
        idempotency_key: value.idempotency_key,
    })
}

fn decode_remove_participant(
    value: pb::UniversalRemoveParticipantRequest,
) -> Result<RemoveParticipantInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_external_user_id(&value.external_user_id)?;
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    Ok(RemoveParticipantInput {
        scope,
        conference_id,
        integration_id,
        external_user_id: value.external_user_id,
        idempotency_key: value.idempotency_key,
    })
}

fn decode_list_participants(
    value: pb::UniversalListParticipantsRequest,
) -> Result<(TenantScope, GroupId, IntegrationId, usize), CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    let max_items = if value.max_items == 0 {
        256
    } else {
        usize::try_from(value.max_items).map_err(|_| invalid_argument())?
    };
    if max_items > 1024 {
        return Err(invalid_argument());
    }
    Ok((scope, conference_id, integration_id, max_items))
}

fn decode_list_raised_hands(
    value: pb::UniversalListRaisedHandsRequest,
) -> Result<(TenantScope, GroupId, IntegrationId, usize), CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    let max_items = if value.max_items == 0 {
        256
    } else {
        usize::try_from(value.max_items).map_err(|_| invalid_argument())?
    };
    if max_items > 1024 {
        return Err(invalid_argument());
    }
    Ok((scope, conference_id, integration_id, max_items))
}

fn decode_set_subscriptions(
    value: pb::UniversalSetSubscriptionsRequest,
) -> Result<SetSubscriptionsInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_external_user_id(&value.external_user_id)?;
    if value.subscriptions.len() > MAX_CONFERENCE_SUBSCRIPTIONS_PER_RECIPIENT {
        return Err(CanonicalError::new(CanonicalErrorCode::ResourceExhausted));
    }
    let subscriptions = value
        .subscriptions
        .into_iter()
        .map(|subscription| {
            validate_external_user_id(&subscription.source_external_user_id)?;
            Ok(ExternalMediaSubscriptionInput {
                source_external_user_id: subscription.source_external_user_id,
                media_kind: decode_universal_media_kind(subscription.media_kind)?,
            })
        })
        .collect::<Result<Vec<_>, CanonicalError>>()?;
    Ok(SetSubscriptionsInput {
        scope,
        conference_id,
        integration_id,
        external_user_id: value.external_user_id,
        subscriptions,
    })
}

fn decode_universal_media_kind(value: i32) -> Result<MediaKind, CanonicalError> {
    match pb::MediaKind::try_from(value).map_err(|_| invalid_argument())? {
        pb::MediaKind::Unspecified => Err(invalid_argument()),
        pb::MediaKind::Audio => Ok(MediaKind::Audio),
        pb::MediaKind::Video => Ok(MediaKind::Video),
    }
}

fn decode_prepare_conference_runtime(
    value: pb::UniversalPrepareConferenceRuntimeRequest,
) -> Result<PrepareConferenceRuntimeInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    Ok(PrepareConferenceRuntimeInput {
        scope,
        conference_id,
        integration_id,
        idempotency_key: value.idempotency_key,
    })
}

fn decode_issue_join_grant(
    value: pb::UniversalIssueJoinGrantRequest,
) -> Result<IssueJoinGrantInput, CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_external_user_id(&value.external_user_id)?;
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    let use_policy =
        match pb::JoinGrantUsePolicy::try_from(value.use_policy).map_err(|_| invalid_argument())? {
            pb::JoinGrantUsePolicy::Unspecified => return Err(invalid_argument()),
            pb::JoinGrantUsePolicy::SingleUse => RealtimeJoinGrantUsePolicy::SingleUse,
            pb::JoinGrantUsePolicy::Reusable => RealtimeJoinGrantUsePolicy::Reusable,
        };
    Ok(IssueJoinGrantInput {
        scope,
        conference_id,
        integration_id,
        external_user_id: value.external_user_id,
        ttl_seconds: value.ttl_seconds,
        use_policy,
        not_before_unix_ms: value.not_before_unix_ms,
        not_after_unix_ms: value.not_after_unix_ms,
        idempotency_key: value.idempotency_key,
    })
}

fn decode_revoke_join_grant(
    value: pb::UniversalRevokeJoinGrantRequest,
) -> Result<(TenantScope, GroupId, IntegrationId, SessionId, String), CanonicalError> {
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        GroupId::from_opaque(decode_opaque(value.conference_id)?),
        IntegrationId::from_opaque(decode_opaque(value.integration_id)?),
        SessionId::from_opaque(decode_opaque(value.session_id)?),
        value.idempotency_key,
    ))
}

fn decode_participant_attendance(
    value: pb::UniversalGetParticipantAttendanceRequest,
) -> Result<(TenantScope, GroupId, IntegrationId, Vec<u8>), CanonicalError> {
    validate_external_user_id(&value.external_user_id)?;
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        GroupId::from_opaque(decode_opaque(value.conference_id)?),
        IntegrationId::from_opaque(decode_opaque(value.integration_id)?),
        value.external_user_id,
    ))
}

fn decode_capabilities_request(
    value: pb::UniversalGetCapabilitiesRequest,
) -> Result<(TenantScope, IntegrationId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        IntegrationId::from_opaque(decode_opaque(value.integration_id)?),
    ))
}

fn decode_lifecycle_request(
    value: pb::UniversalConferenceLifecycleRequest,
) -> Result<
    (
        TenantScope,
        GroupId,
        IntegrationId,
        UniversalConferenceLifecycle,
        String,
    ),
    CanonicalError,
> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    let target = match pb::UniversalConferenceLifecycle::try_from(value.target)
        .map_err(|_| invalid_argument())?
    {
        pb::UniversalConferenceLifecycle::Unspecified => return Err(invalid_argument()),
        pb::UniversalConferenceLifecycle::Scheduled => UniversalConferenceLifecycle::Scheduled,
        pb::UniversalConferenceLifecycle::Waiting => UniversalConferenceLifecycle::Waiting,
        pb::UniversalConferenceLifecycle::Live => UniversalConferenceLifecycle::Live,
        pb::UniversalConferenceLifecycle::Ending => UniversalConferenceLifecycle::Ending,
        pb::UniversalConferenceLifecycle::Ended => UniversalConferenceLifecycle::Ended,
    };
    Ok((
        scope,
        conference_id,
        integration_id,
        target,
        value.idempotency_key,
    ))
}

fn decode_entry_request(
    value: pb::UniversalSetEntryOpenRequest,
) -> Result<(TenantScope, GroupId, IntegrationId, bool, String), CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let conference_id = GroupId::from_opaque(decode_opaque(value.conference_id)?);
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_mutation_idempotency_key(&value.idempotency_key)?;
    Ok((
        scope,
        conference_id,
        integration_id,
        value.entry_open,
        value.idempotency_key,
    ))
}

fn decode_resolve(
    value: pb::UniversalResolveConferenceRequest,
) -> Result<(TenantScope, IntegrationId, Vec<u8>), CanonicalError> {
    let scope = decode_scope(value.scope.ok_or_else(invalid_argument)?)?;
    let integration_id = IntegrationId::from_opaque(decode_opaque(value.integration_id)?);
    validate_external_id(&value.external_conference_id)?;
    Ok((scope, integration_id, value.external_conference_id))
}

fn decode_get_conference(
    value: pb::UniversalGetConferenceRequest,
) -> Result<(TenantScope, GroupId, IntegrationId), CanonicalError> {
    Ok((
        decode_scope(value.scope.ok_or_else(invalid_argument)?)?,
        GroupId::from_opaque(decode_opaque(value.conference_id)?),
        IntegrationId::from_opaque(decode_opaque(value.integration_id)?),
    ))
}

fn decode_mode(value: i32) -> Result<UniversalConferenceMode, CanonicalError> {
    match pb::UniversalConferenceMode::try_from(value).map_err(|_| invalid_argument())? {
        pb::UniversalConferenceMode::Unspecified => Err(invalid_argument()),
        pb::UniversalConferenceMode::Meeting => Ok(UniversalConferenceMode::Meeting),
        pb::UniversalConferenceMode::Webinar => Ok(UniversalConferenceMode::Webinar),
        pb::UniversalConferenceMode::Broadcast => Ok(UniversalConferenceMode::Broadcast),
        pb::UniversalConferenceMode::AudioRoom => Ok(UniversalConferenceMode::AudioRoom),
    }
}

fn decode_schedule(
    value: pb::ConferenceScheduleMetadata,
) -> Result<ConferenceScheduleMetadata, CanonicalError> {
    if value
        .planned_end_unix_ms
        .is_some_and(|end| end < value.starts_at_unix_ms)
        || value.join_before_seconds > MAX_JOIN_WINDOW_SECONDS
        || value.join_after_seconds > MAX_JOIN_WINDOW_SECONDS
        || value
            .timezone
            .as_ref()
            .is_some_and(|timezone| timezone.is_empty() || timezone.len() > MAX_TIMEZONE_BYTES)
    {
        return Err(invalid_argument());
    }
    Ok(ConferenceScheduleMetadata {
        starts_at_unix_ms: value.starts_at_unix_ms,
        planned_end_unix_ms: value.planned_end_unix_ms,
        join_before_seconds: value.join_before_seconds,
        join_after_seconds: value.join_after_seconds,
        timezone: value.timezone,
    })
}

const EXTERNAL_PARTICIPANT_NAMESPACE: &str = "ucr.conference.participant.v1";

fn resolve_external_participant_identity<S>(
    store: &S,
    input: &EnsureParticipantInput,
    stable_command_id: &CommandId,
) -> Result<ExternalIdentityBinding, CanonicalError>
where
    S: IdentityStore + ExternalIdentityBindingStore,
{
    if let Some(binding) = store
        .external_identity_binding(
            &input.scope,
            &input.integration_id,
            EXTERNAL_PARTICIPANT_NAMESPACE,
            &input.external_user_id,
        )
        .map_err(map_store_error)?
    {
        return Ok(binding);
    }

    let identity_id = IdentityId::from_opaque(derived_id("identity", stable_command_id)?);
    let identity = IdentityRecord {
        scope: input.scope.clone(),
        identity_id: identity_id.clone(),
        ownership: IdentityOwnership::PlatformManaged,
        evidence: IdentityEvidence::Unverified,
        expires_at_unix_ms: None,
    };
    store.persist_identity(&identity).map_err(map_store_error)?;
    let binding = ExternalIdentityBinding {
        scope: input.scope.clone(),
        integration_id: input.integration_id.clone(),
        external_namespace: EXTERNAL_PARTICIPANT_NAMESPACE.to_owned(),
        external_entity_id: input.external_user_id.clone(),
        identity_id,
    };
    match store.persist_external_identity_binding(&binding) {
        Ok(_) => Ok(binding),
        Err(DurableStoreError::Conflict) => store
            .external_identity_binding(
                &input.scope,
                &input.integration_id,
                EXTERNAL_PARTICIPANT_NAMESPACE,
                &input.external_user_id,
            )
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Conflict)),
        Err(error) => Err(map_store_error(error)),
    }
}

fn resolve_person_principal<S>(
    store: &S,
    scope: &TenantScope,
    identity_id: &IdentityId,
    stable_command_id: &CommandId,
) -> Result<PrincipalRef, CanonicalError>
where
    S: IdentityStore + PrincipalIdentityBindingStore + PrincipalIdentityLookupStore,
{
    if store
        .identity(scope, identity_id)
        .map_err(map_store_error)?
        .is_none()
    {
        return Err(CanonicalError::new(CanonicalErrorCode::Internal));
    }
    let mut person_principals = store
        .principal_identity_bindings_for_identity_kind(scope, identity_id, PrincipalKind::Person, 2)
        .map_err(map_store_error)?
        .into_iter();
    match (person_principals.next(), person_principals.next()) {
        (Some(existing), None) => Ok(existing.principal),
        (Some(_), Some(_)) => Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
        (None, _) => {
            let principal = PrincipalRef {
                principal_id: PrincipalId::from_opaque(derived_id("principal", stable_command_id)?),
                kind: PrincipalKind::Person,
            };
            store
                .persist_principal_identity_binding(&PrincipalIdentityBinding {
                    scope: scope.clone(),
                    principal: principal.clone(),
                    identity_id: identity_id.clone(),
                })
                .map_err(map_store_error)?;
            Ok(principal)
        }
    }
}

fn active_conference_participants<S>(
    store: &S,
    scope: &TenantScope,
    conference_id: &GroupId,
) -> Result<Vec<UniversalConferenceParticipantProfile>, CanonicalError>
where
    S: UniversalConferenceStore,
{
    let participants = store
        .active_universal_conference_participants(
            scope,
            conference_id,
            MAX_ACTIVE_PARTICIPANT_SCAN_ITEMS,
        )
        .map_err(map_store_error)?;
    if participants.len() > MAX_CALL_PARTICIPANTS {
        Err(CanonicalError::new(CanonicalErrorCode::ResourceExhausted))
    } else {
        Ok(participants)
    }
}

fn enforce_owner_role_transition<S>(
    store: &S,
    scope: &TenantScope,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
    external_user_id: &[u8],
    current: Option<&UniversalConferenceParticipantProfile>,
    requested_role: ConferenceParticipantRole,
) -> Result<(), CanonicalError>
where
    S: UniversalConferenceStore,
{
    if current.is_some_and(|profile| {
        profile.role != requested_role
            && (profile.role == ConferenceParticipantRole::Owner
                || requested_role == ConferenceParticipantRole::Owner)
    }) {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    if requested_role != ConferenceParticipantRole::Owner || current.is_some() {
        return Ok(());
    }

    let participants = active_conference_participants(store, scope, conference_id)?;
    let mut owners = participants.iter().filter(|participant| {
        participant.active && participant.role == ConferenceParticipantRole::Owner
    });
    match (owners.next(), owners.next()) {
        (None, _) => Ok(()),
        (Some(owner), None)
            if &owner.integration_id == integration_id
                && owner.external_user_id.as_slice() == external_user_id =>
        {
            Ok(())
        }
        _ => Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
    }
}

fn enforce_ensure_owner_role_transition<S>(
    store: &S,
    input: &EnsureParticipantInput,
) -> Result<(), CanonicalError>
where
    S: UniversalConferenceStore,
{
    let current = store
        .universal_conference_participant_for_external(
            &input.scope,
            &input.conference_id,
            &input.integration_id,
            &input.external_user_id,
        )
        .map_err(map_store_error)?;
    enforce_owner_role_transition(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
        &input.external_user_id,
        current.as_ref(),
        input.role,
    )?;
    if !current.as_ref().is_some_and(|profile| profile.active)
        && active_conference_participants(store, &input.scope, &input.conference_id)?.len()
            >= MAX_CALL_PARTICIPANTS
    {
        return Err(CanonicalError::new(CanonicalErrorCode::ResourceExhausted));
    }
    Ok(())
}

fn ensure_participant<S>(
    store: &S,
    input: EnsureParticipantInput,
    payload: Vec<u8>,
) -> Result<UniversalConferenceParticipantProfile, CanonicalError>
where
    S: UniversalConferenceStore
        + CommandAcceptanceStore
        + IdentityStore
        + ExternalIdentityBindingStore
        + PrincipalIdentityBindingStore
        + PrincipalIdentityLookupStore
        + PermissionGrantStore,
{
    let conference = store
        .universal_conference_profile(&input.scope, &input.conference_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
    if conference.integration_id != input.integration_id
        || conference.lifecycle == UniversalConferenceLifecycle::Ended
    {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    enforce_ensure_owner_role_transition(store, &input)?;

    let stable_command_id = accept_integration_mutation_id(
        store,
        &input.scope,
        &input.integration_id,
        "ucr.conference.participant.ensure.v1",
        &input.idempotency_key,
        payload,
    )?;

    let binding = resolve_external_participant_identity(store, &input, &stable_command_id)?;
    let participant = resolve_person_principal(
        store,
        &input.scope,
        &binding.identity_id,
        &stable_command_id,
    )?;

    let (
        audio_muted,
        camera_allowed,
        publish_audio_allowed,
        publish_video_allowed,
        screen_share_allowed,
    ) = participant_defaults(conference.mode, input.role);
    let desired = UniversalConferenceParticipantProfile {
        scope: input.scope.clone(),
        conference_id: input.conference_id.clone(),
        integration_id: input.integration_id,
        external_user_id: input.external_user_id,
        participant: participant.clone(),
        role: input.role,
        audio_muted,
        camera_allowed,
        publish_audio_allowed,
        publish_video_allowed,
        screen_share_allowed,
        active: true,
        revision: 1,
    };

    let profile = match store
        .universal_conference_participant(&input.scope, &input.conference_id, &participant)
        .map_err(map_store_error)?
    {
        None => {
            store
                .persist_universal_conference_participant(&desired)
                .map_err(map_store_error)?;
            desired
        }
        Some(current)
            if current.integration_id == desired.integration_id
                && current.external_user_id == desired.external_user_id
                && current.role == desired.role
                && current.audio_muted == desired.audio_muted
                && current.camera_allowed == desired.camera_allowed
                && current.publish_audio_allowed == desired.publish_audio_allowed
                && current.publish_video_allowed == desired.publish_video_allowed
                && current.screen_share_allowed == desired.screen_share_allowed
                && current.active =>
        {
            current
        }
        Some(current)
            if current.integration_id == desired.integration_id
                && current.external_user_id == desired.external_user_id =>
        {
            store
                .update_universal_conference_participant(
                    &input.scope,
                    &input.conference_id,
                    &participant,
                    current.revision,
                    desired.role,
                    desired.audio_muted,
                    desired.camera_allowed,
                    desired.publish_audio_allowed,
                    desired.publish_video_allowed,
                    desired.screen_share_allowed,
                    true,
                )
                .map_err(map_store_error)?
        }
        Some(_) => return Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
    };
    sync_participant_permissions(store, &profile, conference.mode)?;
    Ok(profile)
}

fn ensure_participant_device<S>(
    store: &S,
    input: &EnsureParticipantDeviceInput,
    payload: Vec<u8>,
) -> Result<pb::UniversalParticipantDeviceStatus, CanonicalError>
where
    S: UniversalConferenceStore
        + CommandAcceptanceStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + DeviceLifecycleStore,
{
    let conference = conference_for_integration(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
    )?;
    if conference.lifecycle == UniversalConferenceLifecycle::Ended {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    let participant = participant_for_external(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
        &input.external_user_id,
    )?;
    if !participant.active {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    let binding = store
        .principal_identity_binding(&input.scope, &participant.participant)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;

    let stable_command_id = accept_integration_mutation_id(
        store,
        &input.scope,
        &input.integration_id,
        "ucr.conference.participant.device.ensure.v1",
        &input.idempotency_key,
        payload,
    )?;
    let active = store
        .active_devices_for_identity(&input.scope, &binding.identity_id, 2)
        .map_err(map_store_error)?;
    match active.as_slice() {
        [_] => Ok(participant_device_status(&input.external_user_id)),
        [_, ..] => Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
        [] => {
            let has_device_history = !store
                .devices_for_identity(&input.scope, &binding.identity_id, 1)
                .map_err(map_store_error)?
                .is_empty();
            if has_device_history {
                return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
            }
            let device_id = DeviceId::from_opaque(derived_id("device", &stable_command_id)?);
            store
                .register_device(
                    &input.scope,
                    &DeviceDescriptor {
                        device_id,
                        identity_id: binding.identity_id,
                        state: DeviceLifecycleState::Active,
                    },
                )
                .map_err(map_store_error)?;
            Ok(participant_device_status(&input.external_user_id))
        }
    }
}

fn participant_device_status(external_user_id: &[u8]) -> pb::UniversalParticipantDeviceStatus {
    pb::UniversalParticipantDeviceStatus {
        external_user_id: external_user_id.to_vec(),
        active: true,
    }
}

fn update_participant<S>(
    store: &S,
    input: &UpdateParticipantInput,
    payload: Vec<u8>,
) -> Result<UniversalConferenceParticipantProfile, CanonicalError>
where
    S: UniversalConferenceStore + CommandAcceptanceStore + PermissionGrantStore,
{
    let conference = conference_for_integration(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
    )?;
    if conference.lifecycle == UniversalConferenceLifecycle::Ended {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    let current = participant_for_external(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
        &input.external_user_id,
    )?;
    let role = input.role.unwrap_or(current.role);
    enforce_owner_role_transition(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
        &input.external_user_id,
        Some(&current),
        role,
    )?;

    accept_integration_mutation(
        store,
        &input.scope,
        &input.integration_id,
        "ucr.conference.participant.update.v1",
        &input.idempotency_key,
        payload,
    )?;

    let (
        required_muted,
        camera_ceiling,
        audio_publish_ceiling,
        video_publish_ceiling,
        screen_share_ceiling,
    ) = participant_defaults(conference.mode, role);

    if input.audio_muted == Some(false) && required_muted
        || input.camera_allowed == Some(true) && !camera_ceiling
        || input.publish_audio_allowed == Some(true) && !audio_publish_ceiling
        || input.publish_video_allowed == Some(true) && !video_publish_ceiling
        || input.screen_share_allowed == Some(true) && !screen_share_ceiling
    {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }

    let audio_muted = input.audio_muted.unwrap_or(current.audio_muted) || required_muted;
    let camera_allowed = input.camera_allowed.unwrap_or(current.camera_allowed) && camera_ceiling;
    let publish_audio_allowed = input
        .publish_audio_allowed
        .unwrap_or(current.publish_audio_allowed)
        && audio_publish_ceiling;
    let publish_video_allowed = input
        .publish_video_allowed
        .unwrap_or(current.publish_video_allowed)
        && video_publish_ceiling;
    let screen_share_allowed = input
        .screen_share_allowed
        .unwrap_or(current.screen_share_allowed)
        && screen_share_ceiling;

    if publish_video_allowed && !camera_allowed {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }

    if current.role == role
        && current.audio_muted == audio_muted
        && current.camera_allowed == camera_allowed
        && current.publish_audio_allowed == publish_audio_allowed
        && current.publish_video_allowed == publish_video_allowed
        && current.screen_share_allowed == screen_share_allowed
        && current.active
    {
        sync_participant_permissions(store, &current, conference.mode)?;
        return Ok(current);
    }

    let updated = store
        .update_universal_conference_participant(
            &input.scope,
            &input.conference_id,
            &current.participant,
            current.revision,
            role,
            audio_muted,
            camera_allowed,
            publish_audio_allowed,
            publish_video_allowed,
            screen_share_allowed,
            true,
        )
        .map_err(map_store_error)?;
    sync_participant_permissions(store, &updated, conference.mode)?;
    Ok(updated)
}

fn remove_participant<S>(
    store: &S,
    input: &RemoveParticipantInput,
    payload: Vec<u8>,
) -> Result<CommandId, CanonicalError>
where
    S: UniversalConferenceStore
        + CommandAcceptanceStore
        + PermissionGrantStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + GroupStore
        + GroupMlsAtomicStore
        + CallStore
        + GroupCallLookupStore,
{
    let conference = conference_for_integration(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
    )?;
    if conference.lifecycle == UniversalConferenceLifecycle::Ended {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    let current = participant_for_external(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
        &input.external_user_id,
    )?;

    if current.role == ConferenceParticipantRole::Owner {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }

    let command_id = accept_integration_mutation_id(
        store,
        &input.scope,
        &input.integration_id,
        "ucr.conference.participant.remove.v1",
        &input.idempotency_key,
        payload,
    )?;

    let inactive = if current.active {
        store
            .update_universal_conference_participant(
                &input.scope,
                &input.conference_id,
                &current.participant,
                current.revision,
                current.role,
                true,
                false,
                false,
                false,
                false,
                false,
            )
            .map_err(map_store_error)?
    } else {
        current
    };
    sync_participant_permissions(store, &inactive, conference.mode)?;
    reconcile_removed_participant(store, &inactive)?;
    Ok(command_id)
}

fn reconcile_removed_participant<S>(
    store: &S,
    removed: &UniversalConferenceParticipantProfile,
) -> Result<(), CanonicalError>
where
    S: UniversalConferenceStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + GroupStore
        + GroupMlsAtomicStore
        + CallStore
        + GroupCallLookupStore,
{
    let Some(group) = store
        .group(&removed.scope, &removed.conference_id)
        .map_err(map_store_error)?
    else {
        return Ok(());
    };
    let participants =
        active_conference_participants(store, &removed.scope, &removed.conference_id)?;
    let mut owners = participants
        .into_iter()
        .filter(|participant| participant.role == ConferenceParticipantRole::Owner);
    let (Some(owner), None) = (owners.next(), owners.next()) else {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    };
    let owner_device_id = optional_single_active_device(store, &removed.scope, &owner.participant)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PolicyDenied))?;
    let owner_actor = ScopedPrincipal {
        scope: removed.scope.clone(),
        principal: owner.participant,
    };

    remove_participant_from_calls(store, &owner_actor, removed)?;
    let membership = store
        .group_membership(&removed.scope, &group.group_id, &removed.participant)
        .map_err(map_store_error)?;
    if !membership.is_some_and(|value| value.state == ucr_model::GroupMemberState::Active) {
        return Ok(());
    }
    let current = store
        .group(&removed.scope, &group.group_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let change = GroupChange {
        event_id: runtime_event_id("gr", current.revision, &removed.participant)?,
        scope: removed.scope.clone(),
        group_id: group.group_id,
        expected_revision: current.revision,
        kind: GroupChangeKind::RemoveMember {
            member: removed.participant.clone(),
        },
        next_crypto_state: None,
    };
    store
        .apply_mls_backed_group_change(&owner_actor, &owner_device_id, &change, &[])
        .map_err(|error| map_group_mls_error(&error))?;
    Ok(())
}

fn remove_participant_from_calls<S>(
    store: &S,
    owner: &ScopedPrincipal,
    removed: &UniversalConferenceParticipantProfile,
) -> Result<(), CanonicalError>
where
    S: CallStore + GroupCallLookupStore,
{
    let calls = store
        .active_calls_for_group(&removed.scope, &removed.conference_id, 2)
        .map_err(map_store_error)?;
    if calls.len() > 1 {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }
    for mut call in calls {
        let present = call.participants.iter().any(|participant| {
            participant.principal == removed.participant && participant.left_revision.is_none()
        });
        if !present {
            continue;
        }
        let signal = CallSignal {
            event_id: runtime_event_id("cr", call.revision, &removed.participant)?,
            scope: removed.scope.clone(),
            call_id: call.call_id.clone(),
            expected_revision: call.revision,
            kind: CallSignalKind::ParticipantUpdate {
                participant: removed.participant.clone(),
                kind: CallParticipantUpdateKind::Remove,
            },
        };
        store
            .apply_call_signal(owner, &signal)
            .map_err(map_store_error)?;
        call = store
            .call(&removed.scope, &call.call_id)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
        if call.participants.iter().any(|participant| {
            participant.principal == removed.participant && participant.left_revision.is_none()
        }) {
            return Err(CanonicalError::new(CanonicalErrorCode::Internal));
        }
    }
    Ok(())
}

const MANAGED_PARTICIPANT_PERMISSIONS: [&str; 7] = [
    CALL_OBSERVE_PERMISSION,
    CONFERENCE_SUBSCRIBE_PERMISSION,
    AUDIO_RECEIVE_PERMISSION,
    VIDEO_RECEIVE_PERMISSION,
    AUDIO_SEND_PERMISSION,
    VIDEO_SEND_PERMISSION,
    SCREEN_SHARE_SEND_PERMISSION,
];

fn sync_participant_permissions<S: PermissionGrantStore>(
    store: &S,
    profile: &UniversalConferenceParticipantProfile,
    mode: UniversalConferenceMode,
) -> Result<(), CanonicalError> {
    let grantee = ScopedPrincipal {
        scope: profile.scope.clone(),
        principal: profile.participant.clone(),
    };
    let mut desired = Vec::new();
    if profile.active {
        desired.push(CALL_OBSERVE_PERMISSION);
        desired.push(CONFERENCE_SUBSCRIBE_PERMISSION);
        desired.push(AUDIO_RECEIVE_PERMISSION);
        if mode != UniversalConferenceMode::AudioRoom {
            desired.push(VIDEO_RECEIVE_PERMISSION);
        }
        if profile.publish_audio_allowed {
            desired.push(AUDIO_SEND_PERMISSION);
        }
        if profile.publish_video_allowed {
            desired.push(VIDEO_SEND_PERMISSION);
        }
        if profile.screen_share_allowed {
            desired.push(SCREEN_SHARE_SEND_PERMISSION);
        }
    }
    let existing = store
        .permission_grants_for(&grantee)
        .map_err(map_store_error)?;
    for permission in MANAGED_PARTICIPANT_PERMISSIONS {
        let grant = PermissionGrant {
            grantee: grantee.clone(),
            permission: permission.to_owned(),
            scope: PermissionScope::Exact(profile.scope.clone()),
        };
        let has_exact = existing.iter().any(|candidate| candidate == &grant);
        let should_have = desired.contains(&permission);
        match (has_exact, should_have) {
            (false, true) => store.grant_permission(&grant).map_err(map_store_error)?,
            (true, false) => store.revoke_permission(&grant).map_err(map_store_error)?,
            _ => {}
        }
    }
    Ok(())
}

fn conference_for_integration<S: UniversalConferenceStore>(
    store: &S,
    scope: &TenantScope,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
) -> Result<UniversalConferenceProfile, CanonicalError> {
    let conference = store
        .universal_conference_profile(scope, conference_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
    if conference.integration_id != *integration_id {
        return Err(CanonicalError::new(CanonicalErrorCode::NotFound));
    }
    Ok(conference)
}

fn participant_for_external<S: UniversalConferenceStore>(
    store: &S,
    scope: &TenantScope,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
    external_user_id: &[u8],
) -> Result<UniversalConferenceParticipantProfile, CanonicalError> {
    store
        .universal_conference_participant_for_external(
            scope,
            conference_id,
            integration_id,
            external_user_id,
        )
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))
}

fn list_participants<S: UniversalConferenceStore>(
    store: &S,
    scope: &TenantScope,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
    max_items: usize,
) -> Result<Vec<UniversalConferenceParticipantProfile>, CanonicalError> {
    conference_for_integration(store, scope, conference_id, integration_id)?;
    store
        .universal_conference_participants(scope, conference_id, max_items)
        .map_err(map_store_error)
}

fn list_raised_hands<C, A, S>(
    service: &GrpcUniversalConferenceService<C, A, S>,
    scope: &TenantScope,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
    max_items: usize,
) -> Result<Vec<Vec<u8>>, CanonicalError>
where
    A: AuthorizationEvaluator,
    S: UniversalConferenceStore
        + GroupCallLookupStore
        + CallStore
        + GroupStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver,
{
    conference_for_integration(&*service.store, scope, conference_id, integration_id)?;
    let raised = prepared_conference_runtime(
        &*service.authorization,
        &*service.store,
        Arc::clone(&service.state),
    )
    .raised_hands(scope, conference_id)
    .map_err(|error| map_conference_error(&error))?;
    if raised.is_empty() {
        return Ok(Vec::new());
    }

    let participants = service
        .store
        .universal_conference_participants(scope, conference_id, MAX_CALL_PARTICIPANTS)
        .map_err(map_store_error)?;
    Ok(participants
        .into_iter()
        .filter(|participant| {
            participant.active
                && raised
                    .iter()
                    .any(|principal| principal == &participant.participant)
        })
        .take(max_items)
        .map(|participant| participant.external_user_id)
        .collect())
}

fn set_universal_subscriptions<C, A, S>(
    service: &GrpcUniversalConferenceService<C, A, S>,
    input: &SetSubscriptionsInput,
) -> Result<GroupId, CanonicalError>
where
    A: AuthorizationEvaluator,
    S: UniversalConferenceStore
        + GroupCallLookupStore
        + CallStore
        + GroupStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver,
{
    conference_for_integration(
        &*service.store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
    )?;
    let subscriber = participant_for_external(
        &*service.store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
        &input.external_user_id,
    )?;
    if !subscriber.active {
        return Err(CanonicalError::new(CanonicalErrorCode::NotFound));
    }
    let call_id = resolve_join_call(
        &*service.store,
        &input.scope,
        &input.conference_id,
        &subscriber.participant,
    )?;
    let mut subscriptions = Vec::with_capacity(input.subscriptions.len());
    for requested in &input.subscriptions {
        let source = participant_for_external(
            &*service.store,
            &input.scope,
            &input.conference_id,
            &input.integration_id,
            &requested.source_external_user_id,
        )?;
        if !source.active {
            return Err(CanonicalError::new(CanonicalErrorCode::NotFound));
        }
        subscriptions.push(ConferenceMediaSubscription {
            source: source.participant,
            media_kind: requested.media_kind,
            stream_id: None,
        });
    }
    let actor = ScopedPrincipal {
        scope: input.scope.clone(),
        principal: subscriber.participant,
    };
    prepared_conference_runtime(
        &*service.authorization,
        &*service.store,
        Arc::clone(&service.state),
    )
    .set_subscriptions(
        &actor,
        &ConferenceSubscriptionSet {
            scope: input.scope.clone(),
            call_id,
            subscriptions,
        },
    )
    .map_err(|error| map_conference_error(&error))?;
    Ok(input.conference_id.clone())
}

#[derive(Debug, Clone)]
struct RuntimeReadyParticipant {
    profile: UniversalConferenceParticipantProfile,
    device_id: DeviceId,
}

/// Reuses the canonical Universal Conference Call reconciler, but ONLY
/// after the Owner's browser endpoints have cryptographically committed every
/// participant to a server-blind MLS Group. This deliberately avoids the
/// legacy machine integration path that creates a server-custodied Group.
///
/// The caller must be an independently authenticated first-party owner. This
/// method neither trusts a browser roster nor generates MLS private keys.
///
/// # Errors
/// Refuses absent/foreign owners, server-custodied, incomplete or uncommitted
/// MLS Groups, missing enrolled Devices, changed conference state or Call CAS.
fn first_party_room_owner(
    participants: &[UniversalConferenceParticipantProfile],
    integration_id: &IntegrationId,
) -> Result<PrincipalRef, CanonicalError> {
    if participants
        .iter()
        .any(|participant| &participant.integration_id != integration_id)
    {
        return Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure));
    }
    let owners = participants
        .iter()
        .filter(|participant| participant.role == ConferenceParticipantRole::Owner)
        .collect::<Vec<_>>();
    let [owner] = owners.as_slice() else {
        return Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied));
    };
    if owner.participant.kind != PrincipalKind::Person {
        return Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied));
    }
    Ok(owner.participant.clone())
}

fn validate_first_party_room_group_owner<S>(
    store: &S,
    scope: &TenantScope,
    room_id: &GroupId,
    owner: &PrincipalRef,
    group: &GroupRecord,
) -> Result<(), CanonicalError>
where
    S: GroupMlsServerCustodyProbe,
{
    if group.scope != *scope
        || group.group_id != *room_id
        || group.ownership != GroupOwnership::PersonOwned(owner.clone())
        || group.conversation.kind != ConversationKind::PrivateGroup
        || group.history_policy != GroupHistoryPolicy::NoHistory
        || group.delivery_policy != DeliveryPolicy::NoExternalBridge
        || group.public_policy.is_some()
        || !group.bridge_mappings.is_empty()
        || group.crypto_state.capability_id.as_deref() != Some(GROUP_MLS_CAPABILITY)
        || group.crypto_state.epoch == 0
        || group.crypto_state.state_ref.is_none()
        || store
            .server_possesses_mls_group(scope, room_id)
            .map_err(|error| map_group_mls_error(&error))?
    {
        return Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure));
    }
    Ok(())
}

fn validate_first_party_room_group_member<S>(
    store: &S,
    scope: &TenantScope,
    room_id: &GroupId,
    participant: &UniversalConferenceParticipantProfile,
) -> Result<(), CanonicalError>
where
    S: GroupStore,
{
    let membership = store
        .group_membership(scope, room_id, &participant.participant)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Conflict))?;
    if membership.state != ucr_model::GroupMemberState::Active
        || membership.role != runtime_group_role(participant.role)
    {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }
    Ok(())
}

fn first_party_room_group_roster_matches(
    memberships: &[ucr_model::GroupMembership],
    participants: &[UniversalConferenceParticipantProfile],
) -> bool {
    let active = memberships
        .iter()
        .filter(|membership| membership.state == ucr_model::GroupMemberState::Active)
        .collect::<Vec<_>>();
    active.len() == participants.len()
        && participants.iter().all(|participant| {
            active.iter().any(|membership| {
                membership.member == participant.participant
                    && membership.role == runtime_group_role(participant.role)
            })
        })
}

fn validate_first_party_room_group_roster<S>(
    store: &S,
    scope: &TenantScope,
    room_id: &GroupId,
    participants: &[UniversalConferenceParticipantProfile],
) -> Result<(), CanonicalError>
where
    S: GroupStore,
{
    let memberships = store
        .group_memberships(scope, room_id, MAX_ACTIVE_PARTICIPANT_SCAN_ITEMS)
        .map_err(map_store_error)?;
    // A result at the scan ceiling may be truncated. Never authorize a partial
    // MLS roster: every active leaf must map to one current canonical attendee.
    if memberships.len() >= MAX_ACTIVE_PARTICIPANT_SCAN_ITEMS
        || !first_party_room_group_roster_matches(&memberships, participants)
    {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }
    Ok(())
}

/// Prepares the canonical media Call only after the Room roster and endpoint-owned
/// MLS Group have been independently validated.
///
/// # Errors
/// Rejects a closed or foreign Room, a server-custodied Group, an untrusted or
/// missing Device, incomplete MLS membership, or a conflicting Call mutation.
pub fn prepare_authenticated_first_party_room_call<S>(
    store: &S,
    scope: &TenantScope,
    room_id: &GroupId,
    owner: &PrincipalRef,
    idempotency_key: &str,
) -> Result<bool, CanonicalError>
where
    S: UniversalConferenceStore
        + CommandAcceptanceStore
        + GroupStore
        + GroupMlsServerCustodyProbe
        + CallStore
        + CallPermissionGrantStore
        + GroupCallLookupStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore,
{
    validate_mutation_idempotency_key(idempotency_key)?;
    let integration_id = IntegrationId::from_opaque(
        OpaqueId::new("ucr-first-party-room")
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
    );
    let input = PrepareConferenceRuntimeInput {
        scope: scope.clone(),
        conference_id: room_id.clone(),
        integration_id: integration_id.clone(),
        idempotency_key: idempotency_key.to_owned(),
    };
    let room = conference_for_integration(store, scope, room_id, &input.integration_id)?;
    if room.mode != UniversalConferenceMode::Webinar
        || !room.entry_open
        || !matches!(
            room.lifecycle,
            UniversalConferenceLifecycle::Waiting | UniversalConferenceLifecycle::Live
        )
    {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    let enrolled = active_conference_participants(store, scope, room_id)?;
    if first_party_room_owner(&enrolled, &integration_id)? != *owner {
        return Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied));
    }
    let group = store
        .group(scope, room_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::CapabilityMismatch))?;
    validate_first_party_room_group_owner(store, scope, room_id, owner, &group)?;
    validate_first_party_room_group_roster(store, scope, room_id, &enrolled)?;
    // Do not generate a Group change on the server. Every committed Device
    // must already be in the endpoint-controlled group transition ledger.
    let mut ready = Vec::new();
    for person in enrolled {
        let device_id = optional_single_active_device(store, scope, &person.participant)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PolicyDenied))?;
        validate_first_party_room_group_member(store, scope, room_id, &person)?;
        ready.push(RuntimeReadyParticipant {
            profile: person,
            device_id,
        });
    }
    if ready.len() < 2 {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }
    // As in the universal runtime: one accepted Command ID owns the stable
    // media Call identity. Duplicate attempts reconcile rather than fork Calls.
    let payload = pb::UniversalPrepareConferenceRuntimeRequest {
        scope: Some(pb_scope(scope)),
        conference_id: Some(pb_opaque(room_id.as_opaque())),
        integration_id: Some(pb_opaque(input.integration_id.as_opaque())),
        idempotency_key: idempotency_key.to_owned(),
    }
    .encode_to_vec();
    let command_id = accept_integration_mutation_id(
        store,
        scope,
        &input.integration_id,
        "ucr.conference.runtime.prepare.v1",
        idempotency_key,
        payload,
    )?;
    let actor = ScopedPrincipal {
        scope: scope.clone(),
        principal: owner.clone(),
    };
    let prepared = reconcile_runtime_call(store, &input, &command_id, &actor, &ready)?;
    if prepared {
        reconcile_first_party_room_call_permissions(store, scope, room_id, &ready)?;
    }
    Ok(prepared)
}

fn first_party_room_call_permissions(
    publish_audio_allowed: bool,
    publish_video_allowed: bool,
    screen_share_allowed: bool,
) -> Vec<&'static str> {
    let mut permissions = vec![
        CALL_OBSERVE_PERMISSION,
        CONFERENCE_SUBSCRIBE_PERMISSION,
        AUDIO_RECEIVE_PERMISSION,
        VIDEO_RECEIVE_PERMISSION,
    ];
    if publish_audio_allowed {
        permissions.push(AUDIO_SEND_PERMISSION);
    }
    if publish_video_allowed {
        permissions.push(VIDEO_SEND_PERMISSION);
    }
    if screen_share_allowed {
        permissions.push(SCREEN_SHARE_SEND_PERMISSION);
    }
    permissions
}

fn reconcile_first_party_room_call_permissions<S>(
    store: &S,
    scope: &TenantScope,
    room_id: &GroupId,
    participants: &[RuntimeReadyParticipant],
) -> Result<(), CanonicalError>
where
    S: CallPermissionGrantStore + GroupCallLookupStore,
{
    let calls = store
        .active_calls_for_group(scope, room_id, 2)
        .map_err(map_store_error)?;
    let [call] = calls.as_slice() else {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    };
    for participant in participants {
        let permissions = first_party_room_call_permissions(
            participant.profile.publish_audio_allowed,
            participant.profile.publish_video_allowed,
            participant.profile.screen_share_allowed,
        );
        store
            .grant_call_permissions(
                scope,
                &call.call_id,
                std::slice::from_ref(&participant.profile.participant),
                &permissions,
            )
            .map_err(map_store_error)?;
    }
    Ok(())
}

fn prepare_conference_runtime<S>(
    store: &S,
    input: &PrepareConferenceRuntimeInput,
    payload: Vec<u8>,
) -> Result<pb::UniversalConferenceRuntimeStatus, CanonicalError>
where
    S: UniversalConferenceStore
        + CommandAcceptanceStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + DeviceLifecycleStore
        + GroupStore
        + GroupMlsAtomicStore
        + CallStore
        + GroupCallLookupStore,
{
    let conference = conference_for_integration(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
    )?;
    if conference.lifecycle == UniversalConferenceLifecycle::Ended {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }

    let active = active_conference_participants(store, &input.scope, &input.conference_id)?;
    let owners = active
        .iter()
        .filter(|participant| participant.role == ConferenceParticipantRole::Owner)
        .cloned()
        .collect::<Vec<_>>();
    let [owner] = owners.as_slice() else {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    };
    if owner.participant.kind != PrincipalKind::Person {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }

    let mut ready = Vec::new();
    for participant in active {
        if let Some(device_id) =
            optional_single_active_device(store, &input.scope, &participant.participant)?
        {
            ready.push(RuntimeReadyParticipant {
                profile: participant,
                device_id,
            });
        }
    }
    ready.sort_by(|left, right| {
        left.profile
            .participant
            .principal_id
            .as_opaque()
            .as_wire_bytes()
            .cmp(
                right
                    .profile
                    .participant
                    .principal_id
                    .as_opaque()
                    .as_wire_bytes(),
            )
    });
    let owner_ready = ready
        .iter()
        .find(|participant| participant.profile.participant == owner.participant)
        .cloned()
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PolicyDenied))?;
    let owner_actor = ScopedPrincipal {
        scope: input.scope.clone(),
        principal: owner_ready.profile.participant.clone(),
    };
    let stable_command_id = accept_integration_mutation_id(
        store,
        &input.scope,
        &input.integration_id,
        "ucr.conference.runtime.prepare.v1",
        &input.idempotency_key,
        payload,
    )?;

    let group = ensure_runtime_group(
        store,
        input,
        &stable_command_id,
        &owner_actor,
        &owner_ready.device_id,
    )?;
    reconcile_runtime_group_members(store, &owner_actor, &owner_ready.device_id, &group, &ready)?;
    let call_ready =
        reconcile_runtime_call(store, input, &stable_command_id, &owner_actor, &ready)?;
    let admitted_participant_count = u32::try_from(ready.len())
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::ResourceExhausted))?;
    Ok(pb::UniversalConferenceRuntimeStatus {
        group_ready: true,
        call_ready,
        admitted_participant_count,
    })
}

fn optional_single_active_device<S>(
    store: &S,
    scope: &TenantScope,
    participant: &PrincipalRef,
) -> Result<Option<DeviceId>, CanonicalError>
where
    S: PrincipalIdentityBindingStore + IdentityDeviceLookupStore,
{
    let binding = store
        .principal_identity_binding(scope, participant)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let mut active = store
        .active_devices_for_identity(scope, &binding.identity_id, 2)
        .map_err(map_store_error)?
        .into_iter();
    match (active.next(), active.next()) {
        (None, _) => Ok(None),
        (Some(device), None) => Ok(Some(device.device_id)),
        (Some(_), Some(_)) => Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
    }
}

fn ensure_runtime_group<S>(
    store: &S,
    input: &PrepareConferenceRuntimeInput,
    stable_command_id: &CommandId,
    owner: &ScopedPrincipal,
    owner_device_id: &DeviceId,
) -> Result<GroupRecord, CanonicalError>
where
    S: GroupStore + GroupMlsAtomicStore,
{
    if let Some(group) = store
        .group(&input.scope, &input.conference_id)
        .map_err(map_store_error)?
    {
        validate_runtime_group(&group, owner)?;
        return Ok(group);
    }

    let conversation = ConversationRecord {
        scope: input.scope.clone(),
        conversation: ConversationRef {
            conversation_id: ConversationId::from_opaque(derived_id(
                "conversation",
                stable_command_id,
            )?),
            kind: ConversationKind::PrivateGroup,
        },
        parent_conversation_id: None,
    };
    let group = GroupRecord {
        scope: input.scope.clone(),
        group_id: input.conference_id.clone(),
        conversation: conversation.conversation.clone(),
        ownership: GroupOwnership::PersonOwned(owner.principal.clone()),
        history_policy: GroupHistoryPolicy::NoHistory,
        delivery_policy: DeliveryPolicy::NoExternalBridge,
        crypto_state: GroupCryptoState {
            capability_id: None,
            epoch: 0,
            state_ref: None,
        },
        public_policy: None,
        media_state: GroupMediaState::Idle,
        bridge_mappings: Vec::new(),
        replication_generation: 0,
        revision: 0,
    };
    let key_package = store
        .create_mls_device_key_package(&input.scope, owner_device_id)
        .map_err(|error| map_group_mls_error(&error))?;
    let (_, created) = store
        .create_mls_backed_group(&conversation, &group, owner, owner_device_id, &key_package)
        .map_err(|error| map_group_mls_error(&error))?;
    validate_runtime_group(&created, owner)?;
    Ok(created)
}

fn validate_runtime_group(
    group: &GroupRecord,
    owner: &ScopedPrincipal,
) -> Result<(), CanonicalError> {
    if group.scope != owner.scope
        || group.ownership != GroupOwnership::PersonOwned(owner.principal.clone())
        || group.conversation.kind != ConversationKind::PrivateGroup
        || group.crypto_state.capability_id.as_deref() != Some(GROUP_MLS_CAPABILITY)
        || group.crypto_state.state_ref.is_none()
    {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }
    Ok(())
}

fn reconcile_runtime_group_members<S>(
    store: &S,
    owner: &ScopedPrincipal,
    owner_device_id: &DeviceId,
    initial_group: &GroupRecord,
    ready: &[RuntimeReadyParticipant],
) -> Result<(), CanonicalError>
where
    S: GroupStore + GroupMlsAtomicStore,
{
    validate_runtime_group(initial_group, owner)?;
    for participant in ready {
        if participant.profile.participant == owner.principal {
            continue;
        }
        let membership = store
            .group_membership(
                &owner.scope,
                &initial_group.group_id,
                &participant.profile.participant,
            )
            .map_err(map_store_error)?;
        let desired_role = runtime_group_role(participant.profile.role);
        if let Some(membership) = membership
            && membership.state == ucr_model::GroupMemberState::Active
        {
            if membership.role != desired_role {
                let group = store
                    .group(&owner.scope, &initial_group.group_id)
                    .map_err(map_store_error)?
                    .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
                let change = GroupChange {
                    event_id: runtime_event_id(
                        "gc",
                        group.revision,
                        &participant.profile.participant,
                    )?,
                    scope: owner.scope.clone(),
                    group_id: group.group_id.clone(),
                    expected_revision: group.revision,
                    kind: GroupChangeKind::ChangeRole {
                        member: participant.profile.participant.clone(),
                        role: desired_role,
                    },
                    next_crypto_state: None,
                };
                store
                    .apply_mls_backed_group_change(owner, owner_device_id, &change, &[])
                    .map_err(|error| map_group_mls_error(&error))?;
            }
            continue;
        }
        // Principal-level admission must exist before the canonical Call can invite this
        // participant. Do not manufacture an endpoint KeyPackage here: an MLS Rekey advances the
        // existing Group epoch while the browser Device leaf is admitted later from its own
        // authenticated KeyPackage.
        let group = store
            .group(&owner.scope, &initial_group.group_id)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
        let change = GroupChange {
            event_id: runtime_event_id("ga", group.revision, &participant.profile.participant)?,
            scope: owner.scope.clone(),
            group_id: group.group_id.clone(),
            expected_revision: group.revision,
            kind: GroupChangeKind::AddMember {
                member: participant.profile.participant.clone(),
                role: desired_role,
            },
            next_crypto_state: None,
        };
        store
            .apply_mls_backed_group_change(owner, owner_device_id, &change, &[])
            .map_err(|error| map_group_mls_error(&error))?;
    }
    Ok(())
}

const fn runtime_group_role(role: ConferenceParticipantRole) -> GroupRole {
    match role {
        ConferenceParticipantRole::Owner => GroupRole::Owner,
        ConferenceParticipantRole::Host | ConferenceParticipantRole::Moderator => GroupRole::Admin,
        ConferenceParticipantRole::Speaker | ConferenceParticipantRole::Attendee => {
            GroupRole::Member
        }
    }
}

fn reconcile_runtime_call<S>(
    store: &S,
    input: &PrepareConferenceRuntimeInput,
    stable_command_id: &CommandId,
    owner: &ScopedPrincipal,
    ready: &[RuntimeReadyParticipant],
) -> Result<bool, CanonicalError>
where
    S: GroupStore + CallStore + GroupCallLookupStore,
{
    let mut live_calls = store
        .active_calls_for_group(&input.scope, &input.conference_id, 2)
        .map_err(map_store_error)?;
    if live_calls.len() > 1 {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }
    if let Some(call) = live_calls.pop() {
        return reconcile_existing_runtime_call(store, owner, call, ready);
    }
    if ready.len() < 2 {
        return Ok(false);
    }
    let group = store
        .group(&input.scope, &input.conference_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let mut participants = Vec::with_capacity(ready.len());
    participants.push(CallParticipant {
        principal: owner.principal.clone(),
        state: CallParticipantState::Accepted,
        joined_revision: 0,
        left_revision: None,
    });
    participants.extend(
        ready
            .iter()
            .filter(|participant| participant.profile.participant != owner.principal)
            .map(|participant| CallParticipant {
                principal: participant.profile.participant.clone(),
                state: CallParticipantState::Invited,
                joined_revision: 0,
                left_revision: None,
            }),
    );
    let call = CallSession {
        scope: input.scope.clone(),
        call_id: CallId::from_opaque(derived_id("call", stable_command_id)?),
        conversation: group.conversation,
        initiated_by: owner.principal.clone(),
        participants,
        signalling_state: CallSignallingState::Inviting,
        reconnecting_participant: None,
        media_negotiation_ref: None,
        media_negotiation_generation: 0,
        replication_generation: 0,
        revision: 0,
        termination_reason: None,
    };
    store.create_call(owner, &call).map_err(map_store_error)?;
    Ok(true)
}

fn reconcile_existing_runtime_call<S>(
    store: &S,
    owner: &ScopedPrincipal,
    mut call: CallSession,
    ready: &[RuntimeReadyParticipant],
) -> Result<bool, CanonicalError>
where
    S: CallStore,
{
    if call.initiated_by != owner.principal
        || !call.participants.iter().any(|participant| {
            participant.principal == owner.principal
                && participant.state == CallParticipantState::Accepted
                && participant.left_revision.is_none()
        })
    {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }
    for participant in ready {
        if participant.profile.participant == owner.principal
            || call.participants.iter().any(|candidate| {
                candidate.principal == participant.profile.participant
                    && matches!(
                        candidate.state,
                        CallParticipantState::Invited
                            | CallParticipantState::Ringing
                            | CallParticipantState::Accepted
                    )
                    && candidate.left_revision.is_none()
            })
        {
            continue;
        }
        let signal = CallSignal {
            event_id: runtime_event_id("ca", call.revision, &participant.profile.participant)?,
            scope: owner.scope.clone(),
            call_id: call.call_id.clone(),
            expected_revision: call.revision,
            kind: CallSignalKind::ParticipantUpdate {
                participant: participant.profile.participant.clone(),
                kind: CallParticipantUpdateKind::Add,
            },
        };
        store
            .apply_call_signal(owner, &signal)
            .map_err(map_store_error)?;
        call = store
            .call(&owner.scope, &call.call_id)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    }
    Ok(true)
}

fn runtime_event_id(
    prefix: &str,
    revision: u64,
    participant: &PrincipalRef,
) -> Result<EventId, CanonicalError> {
    OpaqueId::new(format!(
        "{prefix}-{revision}-{}",
        participant.principal_id.as_opaque().as_str()
    ))
    .map(EventId::from_opaque)
    .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
}

fn map_group_mls_error(error: &GroupMlsStoreError) -> CanonicalError {
    match error {
        GroupMlsStoreError::Durable(error) => map_store_error(*error),
        GroupMlsStoreError::ActorDeviceMismatch | GroupMlsStoreError::TargetDeviceMismatch => {
            CanonicalError::new(CanonicalErrorCode::PolicyDenied)
        }
        GroupMlsStoreError::InvalidBootstrap | GroupMlsStoreError::InvalidChangeMaterial => {
            CanonicalError::new(CanonicalErrorCode::Conflict)
        }
        GroupMlsStoreError::BootstrapTooLarge => {
            CanonicalError::new(CanonicalErrorCode::ResourceExhausted)
        }
        GroupMlsStoreError::Mls(_) => CanonicalError::new(CanonicalErrorCode::Internal),
    }
}

fn conference_join_window(
    conference: &UniversalConferenceProfile,
    now_unix_ms: i64,
) -> Result<(i64, Option<i64>), CanonicalError> {
    let join_before_ms = i64::from(conference.schedule.join_before_seconds)
        .checked_mul(1000)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let opens_at = conference
        .schedule
        .starts_at_unix_ms
        .checked_sub(join_before_ms)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let closes_at = conference
        .schedule
        .planned_end_unix_ms
        .map(|planned_end| {
            let join_after_ms = i64::from(conference.schedule.join_after_seconds)
                .checked_mul(1000)
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
            planned_end
                .checked_add(join_after_ms)
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))
        })
        .transpose()?;
    if now_unix_ms < opens_at || closes_at.is_some_and(|close| now_unix_ms >= close) {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    Ok((opens_at, closes_at))
}

fn resolve_join_participant<S>(
    store: &S,
    input: &IssueJoinGrantInput,
) -> Result<UniversalConferenceParticipantProfile, CanonicalError>
where
    S: UniversalConferenceStore,
{
    let participant = participant_for_external(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
        &input.external_user_id,
    )?;
    if !participant.active {
        return Err(CanonicalError::new(CanonicalErrorCode::NotFound));
    }
    Ok(participant)
}

fn resolve_join_device<S>(
    store: &S,
    scope: &TenantScope,
    participant: &PrincipalRef,
) -> Result<DeviceId, CanonicalError>
where
    S: PrincipalIdentityBindingStore + IdentityDeviceLookupStore,
{
    let identity_binding = store
        .principal_identity_binding(scope, participant)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
    let mut active_devices = store
        .active_devices_for_identity(scope, &identity_binding.identity_id, 2)
        .map_err(map_store_error)?
        .into_iter();
    match (active_devices.next(), active_devices.next()) {
        (Some(device), None) => Ok(device.device_id),
        (None, _) => Err(CanonicalError::new(CanonicalErrorCode::NotFound)),
        (Some(_), Some(_)) => Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
    }
}

fn resolve_join_call<S>(
    store: &S,
    scope: &TenantScope,
    conference_id: &GroupId,
    participant: &PrincipalRef,
) -> Result<CallId, CanonicalError>
where
    S: GroupCallLookupStore,
{
    let active_calls = store
        .active_calls_for_group(scope, conference_id, 2)
        .map_err(map_store_error)?;
    if active_calls.is_empty() {
        return Err(CanonicalError::new(CanonicalErrorCode::CapabilityMismatch));
    }
    if active_calls.len() > 1 {
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }
    let mut eligible = active_calls.into_iter().filter(|call| {
        call.participants.iter().any(|candidate| {
            &candidate.principal == participant
                && matches!(
                    candidate.state,
                    CallParticipantState::Invited
                        | CallParticipantState::Ringing
                        | CallParticipantState::Accepted
                )
                && candidate.left_revision.is_none()
        })
    });
    match (eligible.next(), eligible.next()) {
        (Some(call), None) => Ok(call.call_id),
        (None, _) => Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied)),
        (Some(_), Some(_)) => Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
    }
}

/// Replay key and clock for one canonical first-party Room Join attempt.
#[derive(Debug, Clone, Copy)]
pub struct FirstPartyRoomJoinAttempt<'a> {
    pub idempotency_key: &'a str,
    pub now_unix_ms: i64,
    pub signer_key_id: &'a str,
}

fn validate_first_party_room_call_member(
    call: &CallSession,
    owner: &PrincipalRef,
    participant: &PrincipalRef,
) -> Result<(), CanonicalError> {
    let accepted = |principal: &PrincipalRef| {
        call.participants.iter().any(|member| {
            &member.principal == principal
                && member.state == CallParticipantState::Accepted
                && member.left_revision.is_none()
        })
    };
    if call.signalling_state != CallSignallingState::Active
        || &call.initiated_by != owner
        || !accepted(owner)
        || !accepted(participant)
    {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    Ok(())
}

fn resolve_first_party_room_call<S>(
    store: &S,
    scope: &TenantScope,
    room_id: &GroupId,
    owner: &PrincipalRef,
    participant: &PrincipalRef,
) -> Result<CallId, CanonicalError>
where
    S: GroupCallLookupStore,
{
    let mut calls = store
        .active_calls_for_group(scope, room_id, 2)
        .map_err(map_store_error)?
        .into_iter();
    let call = match (calls.next(), calls.next()) {
        (Some(call), None) => call,
        (None, _) => return Err(CanonicalError::new(CanonicalErrorCode::CapabilityMismatch)),
        (Some(_), Some(_)) => return Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
    };
    validate_first_party_room_call_member(&call, owner, participant)?;
    Ok(call.call_id)
}

fn revoke_issued_room_join<S>(
    store: &S,
    issuer: &JoinTokenIssuer,
    scope: &TenantScope,
    grant: &pb::ConferenceJoinGrant,
) -> Result<(), CanonicalError>
where
    S: ConferenceJoinGrantStore,
{
    let session_id = SessionId::from_opaque(decode_opaque(grant.session_id.clone())?);
    store
        .revoke_conference_join_grant(scope, &session_id)
        .map_err(map_store_error)?;
    issuer
        .revoke(scope, &session_id)
        .map_err(map_join_token_error)?;
    Ok(())
}

struct FirstPartyRoomJoinSnapshot {
    room: UniversalConferenceProfile,
    owner: PrincipalRef,
    enrolled: UniversalConferenceParticipantProfile,
    group: GroupRecord,
    call_id: CallId,
}

fn validate_first_party_room_join<S>(
    store: &S,
    scope: &TenantScope,
    room_id: &GroupId,
    participant: &PrincipalRef,
    device_id: &DeviceId,
    signer_key_id: &str,
) -> Result<FirstPartyRoomJoinSnapshot, CanonicalError>
where
    S: UniversalConferenceStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + TrustedSigningKeyStore
        + GroupCallLookupStore
        + GroupStore
        + GroupMlsServerCustodyProbe,
{
    if participant.kind != PrincipalKind::Person {
        return Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied));
    }
    let integration_id = IntegrationId::from_opaque(
        OpaqueId::new("ucr-first-party-room")
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
    );
    let room = store
        .universal_conference_profile(scope, room_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
    if room.integration_id != integration_id
        || room.mode != UniversalConferenceMode::Webinar
        || !room.entry_open
        || room.lifecycle != UniversalConferenceLifecycle::Live
    {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    let participants = active_conference_participants(store, scope, room_id)?;
    let owner = first_party_room_owner(&participants, &integration_id)?;
    let enrolled = participants
        .iter()
        .find(|candidate| &candidate.participant == participant)
        .cloned()
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
    if enrolled.integration_id != integration_id {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    let group = store
        .group(scope, room_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::CapabilityMismatch))?;
    validate_first_party_room_group_owner(store, scope, room_id, &owner, &group)?;
    validate_first_party_room_group_roster(store, scope, room_id, &participants)?;
    validate_first_party_room_group_member(store, scope, room_id, &enrolled)?;
    let current_device = resolve_join_device(store, scope, participant)?;
    if &current_device != device_id {
        return Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied));
    }
    let active_key = store
        .active_trusted_signing_key(scope, device_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PermissionDenied))?;
    if active_key.key_id.as_opaque().as_str() != signer_key_id {
        return Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied));
    }
    let call_id = resolve_first_party_room_call(store, scope, room_id, &owner, participant)?;
    Ok(FirstPartyRoomJoinSnapshot {
        room,
        owner,
        enrolled,
        group,
        call_id,
    })
}

fn first_party_room_join_fence<S>(
    store: &S,
    scope: &TenantScope,
    room_id: &GroupId,
    participant: &PrincipalRef,
    device_id: &DeviceId,
    attempt: FirstPartyRoomJoinAttempt<'_>,
    snapshot: &FirstPartyRoomJoinSnapshot,
) -> Result<bool, CanonicalError>
where
    S: UniversalConferenceStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + TrustedSigningKeyStore
        + GroupCallLookupStore
        + GroupStore
        + GroupMlsServerCustodyProbe,
{
    let integration_id = IntegrationId::from_opaque(
        OpaqueId::new("ucr-first-party-room")
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
    );
    let current_room = store
        .universal_conference_profile(scope, room_id)
        .map_err(map_store_error)?;
    let current_participants = active_conference_participants(store, scope, room_id)?;
    let current_owner = first_party_room_owner(&current_participants, &integration_id)?;
    let current_enrolled = current_participants
        .iter()
        .find(|candidate| &candidate.participant == participant)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PermissionDenied))?;
    let current_device = resolve_join_device(store, scope, participant)?;
    let current_key = store
        .active_trusted_signing_key(scope, device_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PermissionDenied))?;
    let current_call =
        resolve_first_party_room_call(store, scope, room_id, &current_owner, participant)?;
    let current_group = store
        .group(scope, room_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::CapabilityMismatch))?;
    validate_first_party_room_group_owner(store, scope, room_id, &current_owner, &current_group)?;
    validate_first_party_room_group_roster(store, scope, room_id, &current_participants)?;
    validate_first_party_room_group_member(store, scope, room_id, current_enrolled)?;
    Ok(current_room.as_ref() == Some(&snapshot.room)
        && current_owner == snapshot.owner
        && current_enrolled == &snapshot.enrolled
        && current_device == *device_id
        && current_key.key_id.as_opaque().as_str() == attempt.signer_key_id
        && current_call == snapshot.call_id
        && current_group.revision == snapshot.group.revision
        && current_group.crypto_state == snapshot.group.crypto_state
        && current_group.ownership == snapshot.group.ownership)
}

/// Issues an authenticated first-party room Join through the canonical durable
/// conference issuer after independent first-party Device authorization.
///
/// # Errors
/// Rejects invalid trust, scope, lifecycle, replay keys or storage failure.
pub fn issue_authenticated_first_party_room_join<S>(
    store: &S,
    issuer: &JoinTokenIssuer,
    scope: &TenantScope,
    room_id: &GroupId,
    participant: &PrincipalRef,
    device_id: &DeviceId,
    attempt: FirstPartyRoomJoinAttempt<'_>,
) -> Result<pb::ConferenceJoinGrant, CanonicalError>
where
    S: UniversalConferenceStore
        + ConferenceJoinGrantStore
        + CommandAcceptanceStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + TrustedSigningKeyStore
        + GroupCallLookupStore
        + GroupStore
        + GroupMlsServerCustodyProbe,
{
    validate_mutation_idempotency_key(attempt.idempotency_key)?;
    let snapshot = validate_first_party_room_join(
        store,
        scope,
        room_id,
        participant,
        device_id,
        attempt.signer_key_id,
    )?;
    let integration_id = IntegrationId::from_opaque(
        OpaqueId::new("ucr-first-party-room")
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
    );
    let request = pb::UniversalIssueJoinGrantRequest {
        scope: Some(pb_scope(scope)),
        conference_id: Some(pb_opaque(room_id.as_opaque())),
        integration_id: Some(pb_opaque(integration_id.as_opaque())),
        external_user_id: snapshot.enrolled.external_user_id.clone(),
        ttl_seconds: 900,
        use_policy: pb::JoinGrantUsePolicy::Reusable as i32,
        not_before_unix_ms: None,
        not_after_unix_ms: None,
        idempotency_key: attempt.idempotency_key.to_owned(),
    };
    let payload = request.encode_to_vec();
    let grant = issue_join_grant(
        store,
        issuer,
        IssueJoinGrantInput {
            scope: scope.clone(),
            conference_id: room_id.clone(),
            integration_id,
            external_user_id: snapshot.enrolled.external_user_id.clone(),
            ttl_seconds: 900,
            use_policy: RealtimeJoinGrantUsePolicy::Reusable,
            not_before_unix_ms: None,
            not_after_unix_ms: None,
            idempotency_key: attempt.idempotency_key.to_owned(),
        },
        payload,
        attempt.now_unix_ms,
    )?;
    // Signing is not the authorization boundary. Re-read canonical state after
    // the durable grant write; any changed authority retires both grant copies.
    match first_party_room_join_fence(
        store,
        scope,
        room_id,
        participant,
        device_id,
        attempt,
        &snapshot,
    ) {
        Ok(true) => Ok(grant),
        result => {
            revoke_issued_room_join(store, issuer, scope, &grant)?;
            match result {
                Ok(false) => Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
                Err(error) => Err(error),
                Ok(true) => unreachable!("successful fence returned above"),
            }
        }
    }
}

fn issue_join_grant<S>(
    store: &S,
    issuer: &JoinTokenIssuer,
    input: IssueJoinGrantInput,
    payload: Vec<u8>,
    now_unix_ms: i64,
) -> Result<pb::ConferenceJoinGrant, CanonicalError>
where
    S: UniversalConferenceStore
        + ConferenceJoinGrantStore
        + CommandAcceptanceStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + GroupCallLookupStore,
{
    let stable_command_id = accept_integration_mutation_id(
        store,
        &input.scope,
        &input.integration_id,
        "ucr.conference.join.issue.v1",
        &input.idempotency_key,
        payload,
    )?;
    let session_id = SessionId::from_opaque(stable_command_id.as_opaque().clone());
    if let Some(existing) = store
        .conference_join_grant(&input.scope, &session_id)
        .map_err(map_store_error)?
    {
        return replay_existing_join_grant(
            issuer,
            &existing,
            &input.conference_id,
            &input.integration_id,
            now_unix_ms,
        );
    }

    let conference = store
        .universal_conference_profile(&input.scope, &input.conference_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
    if conference.integration_id != input.integration_id
        || !matches!(
            conference.lifecycle,
            UniversalConferenceLifecycle::Waiting | UniversalConferenceLifecycle::Live
        )
    {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }

    let (opens_at, closes_at) = conference_join_window(&conference, now_unix_ms)?;
    let participant = resolve_join_participant(store, &input)?;
    let device_id = resolve_join_device(store, &input.scope, &participant.participant)?;
    let call_id = resolve_join_call(
        store,
        &input.scope,
        &input.conference_id,
        &participant.participant,
    )?;

    validate_requested_join_window(&input, opens_at, closes_at, now_unix_ms)?;

    let signed_grant = issuer
        .issue_with_session_id(
            input.scope.clone(),
            call_id,
            participant.participant,
            Some(device_id.clone()),
            session_id.clone(),
            input.ttl_seconds,
            input.use_policy,
            input.not_before_unix_ms,
            input.not_after_unix_ms,
            now_unix_ms,
        )
        .map_err(map_join_token_error)?;
    let record = ConferenceJoinGrantRecord {
        scope: input.scope.clone(),
        conference_id: input.conference_id,
        integration_id: input.integration_id,
        call_id: signed_grant.claims.call_id.clone(),
        participant: signed_grant.claims.participant.clone(),
        device_id,
        session_id,
        issued_at_unix_ms: signed_grant.claims.issued_at_unix_ms,
        not_before_unix_ms: signed_grant.claims.not_before_unix_ms,
        expires_at_unix_ms: signed_grant.claims.expires_at_unix_ms,
        use_policy: durable_join_use_policy(input.use_policy),
        revoked: false,
        redeemed: false,
    };
    match store.persist_conference_join_grant(&record) {
        Ok(_) => pb_join_grant_from_record(issuer, &record),
        Err(DurableStoreError::Conflict) => {
            let existing = store
                .conference_join_grant(&input.scope, &record.session_id)
                .map_err(map_store_error)?
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Conflict))?;
            replay_existing_join_grant(
                issuer,
                &existing,
                &record.conference_id,
                &record.integration_id,
                now_unix_ms,
            )
        }
        Err(error) => Err(map_store_error(error)),
    }
}

// A grant must never exceed the canonical conference window. Keep the
// checked-expiry arithmetic identical for initial issuance and future callers.
fn validate_requested_join_window(
    input: &IssueJoinGrantInput,
    opens_at: i64,
    closes_at: Option<i64>,
    now_unix_ms: i64,
) -> Result<(), CanonicalError> {
    let ttl_ms = i64::from(input.ttl_seconds)
        .checked_mul(1000)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::InvalidArgument))?;
    let default_expiry = now_unix_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::InvalidArgument))?;
    let requested_expiry = input.not_after_unix_ms.unwrap_or(default_expiry);
    if input
        .not_before_unix_ms
        .is_some_and(|not_before| not_before < opens_at)
        || closes_at.is_some_and(|close| requested_expiry > close)
    {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    Ok(())
}

fn replay_existing_join_grant(
    issuer: &JoinTokenIssuer,
    existing: &ConferenceJoinGrantRecord,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
    now_unix_ms: i64,
) -> Result<pb::ConferenceJoinGrant, CanonicalError> {
    require_replayable_join_grant_context(existing, conference_id, integration_id, now_unix_ms)?;
    pb_join_grant_from_record(issuer, existing)
}

fn durable_join_use_policy(value: RealtimeJoinGrantUsePolicy) -> ConferenceJoinGrantUsePolicy {
    match value {
        RealtimeJoinGrantUsePolicy::SingleUse => ConferenceJoinGrantUsePolicy::SingleUse,
        RealtimeJoinGrantUsePolicy::Reusable => ConferenceJoinGrantUsePolicy::Reusable,
    }
}

fn realtime_join_use_policy(value: ConferenceJoinGrantUsePolicy) -> RealtimeJoinGrantUsePolicy {
    match value {
        ConferenceJoinGrantUsePolicy::SingleUse => RealtimeJoinGrantUsePolicy::SingleUse,
        ConferenceJoinGrantUsePolicy::Reusable => RealtimeJoinGrantUsePolicy::Reusable,
    }
}

/// An accepted issuance command cannot mint or return a signed credential
/// after expiry, revocation or consumption of a single-use admission.
/// An idempotency receipt is not a new authorization, and may never reveal
/// the bearer of an already-admitted private session.
fn require_replayable_join_grant_context(
    record: &ConferenceJoinGrantRecord,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
    now_unix_ms: i64,
) -> Result<(), CanonicalError> {
    if record.expires_at_unix_ms <= now_unix_ms
        || record.revoked
        || (record.use_policy == ConferenceJoinGrantUsePolicy::SingleUse && record.redeemed)
    {
        Err(CanonicalError::new(CanonicalErrorCode::Conflict))
    } else {
        require_join_grant_context(record, conference_id, integration_id)
    }
}

fn require_join_grant_context(
    record: &ConferenceJoinGrantRecord,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
) -> Result<(), CanonicalError> {
    if record.conference_id != *conference_id || record.integration_id != *integration_id {
        Err(CanonicalError::new(CanonicalErrorCode::Conflict))
    } else {
        Ok(())
    }
}

fn pb_join_grant_from_record(
    issuer: &JoinTokenIssuer,
    record: &ConferenceJoinGrantRecord,
) -> Result<pb::ConferenceJoinGrant, CanonicalError> {
    let claims = RealtimeSessionClaims {
        scope: record.scope.clone(),
        call_id: record.call_id.clone(),
        participant: record.participant.clone(),
        device_id: Some(record.device_id.clone()),
        session_id: record.session_id.clone(),
        issued_at_unix_ms: record.issued_at_unix_ms,
        not_before_unix_ms: record.not_before_unix_ms,
        expires_at_unix_ms: record.expires_at_unix_ms,
        use_policy: realtime_join_use_policy(record.use_policy),
    };
    issuer
        .signed_grant_for_claims(&claims)
        .map(|grant| pb::ConferenceJoinGrant {
            session_id: Some(pb_opaque(grant.claims.session_id.as_opaque())),
            join_url: grant.join_url,
            expires_at_unix_ms: grant.claims.expires_at_unix_ms,
        })
        .map_err(map_join_token_error)
}

fn revoke_join_grant<S>(
    store: &S,
    scope: &TenantScope,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
    session_id: &SessionId,
    idempotency_key: &str,
    payload: Vec<u8>,
) -> Result<(), CanonicalError>
where
    S: UniversalConferenceStore
        + ConferenceJoinGrantStore
        + CommandAcceptanceStore
        + GroupCallLookupStore,
{
    let accepted = accept_integration_mutation_receipt(
        store,
        scope,
        integration_id,
        "ucr.conference.join.revoke.v1",
        idempotency_key,
        payload,
    )?;
    conference_for_integration(store, scope, conference_id, integration_id)?;
    let record = store
        .conference_join_grant(scope, session_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
    // An exact duplicate of a previously accepted revoke may arrive after
    // sensitive grant fields are scrubbed. The canonical accepted command
    // authenticates scope/integration/payload; the still-durable session and
    // conference tombstone prove that the requested terminal state exists.
    // An initial request must still pass the unredacted context checks.
    if accepted.duplicate
        && record.conference_id == *conference_id
        && record.revoked
        && record.redeemed
    {
        return Ok(());
    }
    require_join_grant_context(&record, conference_id, integration_id)?;
    if !store
        .call_belongs_to_group(scope, conference_id, &record.call_id)
        .map_err(map_store_error)?
    {
        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
    }
    store
        .revoke_conference_join_grant(scope, session_id)
        .map(|_| ())
        .map_err(map_store_error)
}

fn universal_capabilities(
    runtime: UniversalConferenceRuntimeCapabilities,
) -> Result<pb::UniversalConferenceCapabilities, CanonicalError> {
    let mut capabilities = phase20_audio_capabilities();
    capabilities.extend(phase21_video_capabilities());
    capabilities.extend(phase22_media_e2ee_capabilities());
    capabilities.extend(phase29_sfu_capabilities());
    capabilities.extend(phase30_conference_capabilities());
    capabilities.extend(broadcast_capabilities());
    let capabilities = canonical_capabilities(&capabilities)
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let has_capability = |id: &str| capabilities.iter().any(|value| value.id == id);
    let codecs = [OPUS_AUDIO_CODEC_CAPABILITY, H264_VIDEO_CODEC_CAPABILITY]
        .into_iter()
        .filter(|id| has_capability(id))
        .map(str::to_owned)
        .collect();
    Ok(pb::UniversalConferenceCapabilities {
        capabilities: capabilities.iter().map(pb_capability).collect(),
        max_participants: u32::try_from(MAX_CALL_PARTICIPANTS)
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
        browser_realtime_gateway: runtime.browser_realtime_gateway,
        production_webrtc: runtime.production_webrtc,
        turn: runtime.turn,
        recording: runtime.recording,
        horizontal_sfu: runtime.horizontal_sfu,
        audio: has_capability(AUDIO_MEDIA_CAPABILITY),
        video: has_capability(VIDEO_MEDIA_CAPABILITY),
        screen_share: has_capability(SCREEN_SHARE_VIDEO_CAPABILITY),
        webinar: true,
        rtmp: false,
        codecs,
    })
}

fn pb_capability(value: &ucr_model::CapabilityDescriptor) -> pb::Capability {
    pb::Capability {
        id: value.id.clone(),
        maturity: (match value.maturity {
            CapabilityMaturity::Experimental => pb::CapabilityMaturity::Experimental,
            CapabilityMaturity::Prepared => pb::CapabilityMaturity::Prepared,
            CapabilityMaturity::Beta => pb::CapabilityMaturity::Beta,
            CapabilityMaturity::Production => pb::CapabilityMaturity::Production,
            CapabilityMaturity::Deprecated => pb::CapabilityMaturity::Deprecated,
            CapabilityMaturity::Disabled => pb::CapabilityMaturity::Disabled,
        }) as i32,
        extensions: value
            .extensions
            .iter()
            .map(|extension| pb::Extension {
                name: extension.name.clone(),
                critical: extension.critical,
                payload: extension.payload.clone(),
            })
            .collect(),
    }
}

const ATTENDANCE_EVENT_TYPES: [&str; 4] = [
    "ucr.conference.attendance.joined.v1",
    "ucr.conference.attendance.left.v1",
    "ucr.conference.attendance.reconnected.v1",
    "ucr.conference.attendance.media_ready.v1",
];
const MAX_ATTENDANCE_PROJECTION_EVENTS: usize = 16_384;

#[derive(Debug)]
struct AttendanceSessionProjection {
    call_id: CallId,
    session_id: SessionId,
    joined_at_unix_ms: i64,
    left_at_unix_ms: Option<i64>,
    last_sequence: u64,
    last_observed_at_unix_ms: i64,
}

#[derive(Debug, Default)]
struct AttendanceProjectionState {
    sessions: Vec<AttendanceSessionProjection>,
    first_join_at_unix_ms: Option<i64>,
    last_leave_at_unix_ms: Option<i64>,
    first_media_ready_at_unix_ms: Option<i64>,
    join_count: u32,
    reconnect_count: u32,
    media_ready_count: u32,
}

#[derive(Debug)]
struct AttendanceObservation {
    call_id: CallId,
    session_id: SessionId,
    kind: pb::ConferenceAttendanceKind,
    occurred_at_unix_ms: i64,
    session_sequence: u64,
}

fn participant_attendance<S>(
    store: &S,
    scope: &TenantScope,
    conference_id: &GroupId,
    integration_id: &IntegrationId,
    external_user_id: &[u8],
    now_unix_ms: i64,
    live_reader: Option<&dyn ConferenceAttendanceLiveReader>,
) -> Result<pb::UniversalParticipantAttendance, CanonicalError>
where
    S: UniversalConferenceStore + GroupCallLookupStore + EventJournalStore,
{
    if now_unix_ms < 0 {
        return Err(CanonicalError::new(
            CanonicalErrorCode::TemporarilyUnavailable,
        ));
    }
    conference_for_integration(store, scope, conference_id, integration_id)?;
    let participant = participant_for_external(
        store,
        scope,
        conference_id,
        integration_id,
        external_user_id,
    )?;
    let events = store
        .events_for_types_by_principal(
            scope,
            &ATTENDANCE_EVENT_TYPES,
            &participant.participant,
            MAX_ATTENDANCE_PROJECTION_EVENTS,
        )
        .map_err(map_store_error)?;
    if events.len() == MAX_ATTENDANCE_PROJECTION_EVENTS {
        return Err(CanonicalError::new(CanonicalErrorCode::ResourceExhausted));
    }

    let mut observations = Vec::with_capacity(events.len());
    let mut group_call_cache: Vec<(CallId, bool)> = Vec::new();
    for event in &events {
        if let Some(observation) =
            decode_attendance_observation(event, scope, &participant.participant)?
        {
            let belongs_to_conference = if let Some((_, belongs)) = group_call_cache
                .iter()
                .find(|(call_id, _)| call_id == &observation.call_id)
            {
                *belongs
            } else {
                let belongs = store
                    .call_belongs_to_group(scope, conference_id, &observation.call_id)
                    .map_err(map_store_error)?;
                group_call_cache.push((observation.call_id.clone(), belongs));
                belongs
            };
            if belongs_to_conference {
                observations.push(observation);
            }
        }
    }
    // A journal append may arrive late. Project only the exact contiguous
    // causal sequence within each session, never journal insertion order or
    // invented missing observations. Incomplete/conflicting histories fail.
    observations.sort_by(|left, right| {
        left.session_id
            .as_opaque()
            .as_str()
            .cmp(right.session_id.as_opaque().as_str())
            .then(left.session_sequence.cmp(&right.session_sequence))
    });
    let mut state = AttendanceProjectionState::default();
    for observation in observations {
        apply_attendance_observation(&mut state, observation)?;
    }
    finalize_attendance(external_user_id, state, now_unix_ms, |session| {
        let reader = live_reader
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
        reader.authenticated_last_seen(&AttendanceLiveSession {
            scope,
            participant: &participant.participant,
            call_id: &session.call_id,
            session_id: &session.session_id,
            joined_at_unix_ms: session.joined_at_unix_ms,
            sequence: session.last_sequence,
            now_unix_ms,
        })
    })
}

fn decode_attendance_observation(
    event: &ucr_model::EventEnvelope,
    scope: &TenantScope,
    participant: &PrincipalRef,
) -> Result<Option<AttendanceObservation>, CanonicalError> {
    let attendance = pb::ConferenceAttendanceEvent::decode(event.payload.as_slice())
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let event_scope = attendance
        .scope
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))
        .and_then(|value| {
            decode_scope(value).map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
        })?;
    let call_id = CallId::from_opaque(
        decode_opaque(attendance.call_id)
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
    );
    let event_participant = attendance
        .participant
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))
        .and_then(|value| {
            super::decode_principal_ref(value)
                .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
        })?;
    if event_scope != *scope || event_participant != *participant {
        return Ok(None);
    }
    if attendance.occurred_at_unix_ms < 0
        || attendance.occurred_at_unix_ms != event.wall_time_unix_ms
        || attendance.session_sequence == 0
        || attendance.session_sequence != event.logical_order
    {
        return Err(CanonicalError::new(CanonicalErrorCode::Internal));
    }
    let session_id = SessionId::from_opaque(
        decode_opaque(attendance.session_id)
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
    );
    if event.correlation.correlation_id != *session_id.as_opaque() {
        return Err(CanonicalError::new(CanonicalErrorCode::Internal));
    }
    let kind = pb::ConferenceAttendanceKind::try_from(attendance.kind)
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?;
    if kind != expected_attendance_kind(&event.event_type)? {
        return Err(CanonicalError::new(CanonicalErrorCode::Internal));
    }
    Ok(Some(AttendanceObservation {
        call_id,
        session_id,
        kind,
        occurred_at_unix_ms: attendance.occurred_at_unix_ms,
        session_sequence: attendance.session_sequence,
    }))
}

fn expected_attendance_kind(
    event_type: &str,
) -> Result<pb::ConferenceAttendanceKind, CanonicalError> {
    match event_type {
        "ucr.conference.attendance.joined.v1" => Ok(pb::ConferenceAttendanceKind::Joined),
        "ucr.conference.attendance.left.v1" => Ok(pb::ConferenceAttendanceKind::Left),
        "ucr.conference.attendance.reconnected.v1" => Ok(pb::ConferenceAttendanceKind::Reconnected),
        "ucr.conference.attendance.media_ready.v1" => Ok(pb::ConferenceAttendanceKind::MediaReady),
        _ => Err(CanonicalError::new(CanonicalErrorCode::Internal)),
    }
}

fn apply_attendance_observation(
    state: &mut AttendanceProjectionState,
    observation: AttendanceObservation,
) -> Result<(), CanonicalError> {
    match observation.kind {
        pb::ConferenceAttendanceKind::Joined => {
            if observation.session_sequence != 1
                || state
                    .sessions
                    .iter()
                    .any(|session| session.session_id == observation.session_id)
            {
                return Err(CanonicalError::new(CanonicalErrorCode::Internal));
            }
            state.sessions.push(AttendanceSessionProjection {
                call_id: observation.call_id,
                session_id: observation.session_id,
                joined_at_unix_ms: observation.occurred_at_unix_ms,
                left_at_unix_ms: None,
                last_sequence: observation.session_sequence,
                last_observed_at_unix_ms: observation.occurred_at_unix_ms,
            });
            state.join_count = checked_increment(state.join_count)?;
            state.first_join_at_unix_ms = Some(
                state
                    .first_join_at_unix_ms
                    .map_or(observation.occurred_at_unix_ms, |current| {
                        current.min(observation.occurred_at_unix_ms)
                    }),
            );
        }
        pb::ConferenceAttendanceKind::Left => {
            let session = advance_attendance_session(state, &observation)?;
            session.left_at_unix_ms = Some(observation.occurred_at_unix_ms);
            state.last_leave_at_unix_ms = Some(
                state
                    .last_leave_at_unix_ms
                    .map_or(observation.occurred_at_unix_ms, |current| {
                        current.max(observation.occurred_at_unix_ms)
                    }),
            );
        }
        pb::ConferenceAttendanceKind::Reconnected => {
            advance_attendance_session(state, &observation)?;
            state.reconnect_count = checked_increment(state.reconnect_count)?;
        }
        pb::ConferenceAttendanceKind::MediaReady => {
            advance_attendance_session(state, &observation)?;
            state.media_ready_count = checked_increment(state.media_ready_count)?;
            state.first_media_ready_at_unix_ms = Some(
                state
                    .first_media_ready_at_unix_ms
                    .map_or(observation.occurred_at_unix_ms, |current| {
                        current.min(observation.occurred_at_unix_ms)
                    }),
            );
        }
        pb::ConferenceAttendanceKind::Unspecified => {
            return Err(CanonicalError::new(CanonicalErrorCode::Internal));
        }
    }
    Ok(())
}

// A gap, duplicate or contradictory transition cannot be interpreted as
// verified attendance. The read model must fail closed until the existing
// canonical journal can supply a contiguous, monotonically timed lifecycle.
fn advance_attendance_session<'a>(
    state: &'a mut AttendanceProjectionState,
    observation: &AttendanceObservation,
) -> Result<&'a mut AttendanceSessionProjection, CanonicalError> {
    let session = state
        .sessions
        .iter_mut()
        .find(|session| session.session_id == observation.session_id)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    if session.left_at_unix_ms.is_some()
        || session.call_id != observation.call_id
        || observation.occurred_at_unix_ms < session.last_observed_at_unix_ms
        || session.last_sequence.checked_add(1) != Some(observation.session_sequence)
    {
        return Err(CanonicalError::new(CanonicalErrorCode::Internal));
    }
    session.last_sequence = observation.session_sequence;
    session.last_observed_at_unix_ms = observation.occurred_at_unix_ms;
    Ok(session)
}

fn checked_increment(value: u32) -> Result<u32, CanonicalError> {
    value
        .checked_add(1)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))
}

// Attendance is elapsed participant time, not the sum of overlapping devices.
// An open journal without exact live confirmation is unknown, never a zero
// duration, a fictitious Leave, or a connected interval extending to now.
fn union_duration_ms(mut intervals: Vec<(i64, i64)>) -> Result<u64, CanonicalError> {
    intervals.sort_unstable();
    let mut total = 0_u64;
    let mut merged: Option<(i64, i64)> = None;
    for (start, end) in intervals {
        if let Some((lower, upper)) = merged {
            if start <= upper {
                merged = Some((lower, upper.max(end)));
                continue;
            }
            total = total
                .checked_add(
                    u64::try_from(upper - lower)
                        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
                )
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
        }
        merged = Some((start, end));
    }
    if let Some((lower, upper)) = merged {
        total = total
            .checked_add(
                u64::try_from(upper - lower)
                    .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
            )
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    }
    Ok(total)
}

fn finalize_attendance(
    external_user_id: &[u8],
    state: AttendanceProjectionState,
    now_unix_ms: i64,
    live_last_seen: impl Fn(&AttendanceSessionProjection) -> Result<i64, CanonicalError>,
) -> Result<pb::UniversalParticipantAttendance, CanonicalError> {
    let mut total = Vec::new();
    let mut current = Vec::new();
    for session in state.sessions {
        let end = if let Some(left) = session.left_at_unix_ms {
            left
        } else {
            let seen = live_last_seen(&session)?;
            if seen < session.joined_at_unix_ms || seen > now_unix_ms {
                return Err(CanonicalError::new(
                    CanonicalErrorCode::TemporarilyUnavailable,
                ));
            }
            let latest = seen.max(session.last_observed_at_unix_ms);
            current.push((session.joined_at_unix_ms, latest));
            latest
        };
        if session.joined_at_unix_ms < 0 || end < session.joined_at_unix_ms || end > now_unix_ms {
            return Err(CanonicalError::new(CanonicalErrorCode::Internal));
        }
        total.push((session.joined_at_unix_ms, end));
    }
    let connected = !current.is_empty();
    let total_connected_ms = union_duration_ms(total)?;
    let current_connected_ms = union_duration_ms(current)?;
    Ok(pb::UniversalParticipantAttendance {
        external_user_id: external_user_id.to_vec(),
        first_join_at_unix_ms: state.first_join_at_unix_ms,
        last_leave_at_unix_ms: state.last_leave_at_unix_ms,
        first_media_ready_at_unix_ms: state.first_media_ready_at_unix_ms,
        total_connected_seconds: total_connected_ms / 1000,
        current_connected_seconds: current_connected_ms / 1000,
        join_count: state.join_count,
        reconnect_count: state.reconnect_count,
        media_ready_count: state.media_ready_count,
        connected,
    })
}

const fn map_join_token_error(error: JoinTokenError) -> CanonicalError {
    let code = match error {
        JoinTokenError::InvalidBaseUrl
        | JoinTokenError::InvalidTtl
        | JoinTokenError::InvalidWindow => CanonicalErrorCode::InvalidArgument,
        JoinTokenError::Malformed
        | JoinTokenError::InvalidSignature
        | JoinTokenError::NotYetValid
        | JoinTokenError::Expired
        | JoinTokenError::UnknownGrant
        | JoinTokenError::Revoked
        | JoinTokenError::AlreadyUsed => CanonicalErrorCode::Unauthenticated,
        JoinTokenError::CapacityExceeded => CanonicalErrorCode::ResourceExhausted,
        JoinTokenError::StateUnavailable | JoinTokenError::KeyUnavailable => {
            CanonicalErrorCode::TemporarilyUnavailable
        }
        JoinTokenError::ClockOverflow
        | JoinTokenError::RandomUnavailable
        | JoinTokenError::Internal => CanonicalErrorCode::Internal,
    };
    CanonicalError::new(code)
}

fn derived_id(prefix: &str, command_id: &CommandId) -> Result<OpaqueId, CanonicalError> {
    OpaqueId::new(format!("{prefix}-{}", command_id.as_opaque().as_str()))
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
}

const fn participant_defaults(
    mode: UniversalConferenceMode,
    role: ConferenceParticipantRole,
) -> (bool, bool, bool, bool, bool) {
    match role {
        ConferenceParticipantRole::Owner
        | ConferenceParticipantRole::Host
        | ConferenceParticipantRole::Moderator
        | ConferenceParticipantRole::Speaker => (
            false,
            !matches!(mode, UniversalConferenceMode::AudioRoom),
            true,
            !matches!(mode, UniversalConferenceMode::AudioRoom),
            !matches!(mode, UniversalConferenceMode::AudioRoom),
        ),
        ConferenceParticipantRole::Attendee => match mode {
            UniversalConferenceMode::Meeting => (false, true, true, true, true),
            UniversalConferenceMode::Webinar
            | UniversalConferenceMode::Broadcast
            | UniversalConferenceMode::AudioRoom => (true, false, false, false, false),
        },
    }
}

fn pb_participant(
    value: &UniversalConferenceParticipantProfile,
) -> pb::UniversalConferenceParticipant {
    pb::UniversalConferenceParticipant {
        external_user_id: value.external_user_id.clone(),
        role: (match value.role {
            ConferenceParticipantRole::Owner => pb::ConferenceParticipantRole::Owner,
            ConferenceParticipantRole::Host => pb::ConferenceParticipantRole::Host,
            ConferenceParticipantRole::Moderator => pb::ConferenceParticipantRole::Moderator,
            ConferenceParticipantRole::Speaker => pb::ConferenceParticipantRole::Speaker,
            ConferenceParticipantRole::Attendee => pb::ConferenceParticipantRole::Attendee,
        }) as i32,
        audio_muted: value.audio_muted,
        camera_allowed: value.camera_allowed,
        publish_audio_allowed: value.publish_audio_allowed,
        publish_video_allowed: value.publish_video_allowed,
        active: value.active,
        screen_share_allowed: value.screen_share_allowed,
    }
}

fn set_conference_metadata<S: UniversalConferenceStore + CommandAcceptanceStore>(
    store: &S,
    input: &SetConferenceMetadataInput,
    command_payload: Vec<u8>,
) -> Result<UniversalConferenceProfile, CanonicalError> {
    let accepted = accept_integration_mutation_receipt(
        store,
        &input.scope,
        &input.integration_id,
        "ucr.conference.metadata.v1",
        &input.idempotency_key,
        command_payload,
    )?;
    let current = conference_for_integration(
        store,
        &input.scope,
        &input.conference_id,
        &input.integration_id,
    )?;

    // A duplicate command has already won the durable idempotency identity. Never replay its
    // side effect against a newer Conference revision: later mutations must remain authoritative.
    if accepted.duplicate || current.metadata == input.metadata {
        return Ok(current);
    }

    store
        .replace_universal_conference_metadata(
            &input.scope,
            &input.conference_id,
            current.revision,
            &input.metadata,
        )
        .map_err(map_store_error)
}

fn create_or_resolve<S: UniversalConferenceStore + CommandAcceptanceStore>(
    store: &S,
    input: CreateInput,
    command_payload: Vec<u8>,
) -> Result<UniversalConferenceProfile, CanonicalError> {
    if let Some(existing) = store
        .universal_conference_profile_for_external(
            &input.scope,
            &input.integration_id,
            &input.external_conference_id,
        )
        .map_err(map_store_error)?
    {
        if existing.integration_id == input.integration_id
            && existing.external_conference_id == input.external_conference_id
            && existing.create_idempotency_key == input.idempotency_key
            && existing.mode == input.mode
            && existing.schedule == input.schedule
            && existing.metadata == input.metadata
        {
            return Ok(existing);
        }
        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
    }

    let stable_command_id = accept_integration_mutation_id(
        store,
        &input.scope,
        &input.integration_id,
        "ucr.conference.create.v1",
        &input.idempotency_key,
        command_payload,
    )?;
    let conference_id = GroupId::from_opaque(stable_command_id.as_opaque().clone());
    let profile = UniversalConferenceProfile {
        scope: input.scope,
        conference_id,
        integration_id: input.integration_id,
        external_conference_id: input.external_conference_id,
        create_idempotency_key: input.idempotency_key,
        mode: input.mode,
        lifecycle: UniversalConferenceLifecycle::Scheduled,
        schedule: input.schedule,
        metadata: input.metadata,
        entry_open: false,
        revision: 1,
    };
    store
        .persist_universal_conference_profile(&profile)
        .map_err(map_store_error)?;
    Ok(profile)
}

const fn lifecycle_entry_open(
    target: UniversalConferenceLifecycle,
    current_entry_open: bool,
) -> bool {
    if matches!(
        target,
        UniversalConferenceLifecycle::Ending | UniversalConferenceLifecycle::Ended
    ) {
        false
    } else {
        current_entry_open
    }
}

const fn pb_lifecycle(value: UniversalConferenceLifecycle) -> pb::UniversalConferenceLifecycle {
    match value {
        UniversalConferenceLifecycle::Scheduled => pb::UniversalConferenceLifecycle::Scheduled,
        UniversalConferenceLifecycle::Waiting => pb::UniversalConferenceLifecycle::Waiting,
        UniversalConferenceLifecycle::Live => pb::UniversalConferenceLifecycle::Live,
        UniversalConferenceLifecycle::Ending => pb::UniversalConferenceLifecycle::Ending,
        UniversalConferenceLifecycle::Ended => pb::UniversalConferenceLifecycle::Ended,
    }
}

const fn lifecycle_event_type(lifecycle: UniversalConferenceLifecycle) -> Option<&'static str> {
    match lifecycle {
        UniversalConferenceLifecycle::Live => Some("ucr.conference.started"),
        UniversalConferenceLifecycle::Ended => Some("ucr.conference.ended"),
        UniversalConferenceLifecycle::Scheduled
        | UniversalConferenceLifecycle::Waiting
        | UniversalConferenceLifecycle::Ending => None,
    }
}

/// Builds the exact canonical Conference lifecycle Event used by the
/// universal conference service. A first-party verified Person may use the
/// SAME event schema when cancelling a scheduled/waiting room. Callers must
/// authorize the owner and persist this event atomically with the lifecycle
/// CAS; creating an Event alone conveys no mutation authority.
///
/// # Errors
/// Returns a canonical error on invalid clock, command identity or encoding.
pub fn canonical_universal_conference_lifecycle_event(
    current: &UniversalConferenceProfile,
    target: UniversalConferenceLifecycle,
    command_id: &CommandId,
    idempotency_key: &str,
    occurred_at_unix_ms: i64,
) -> Result<Option<EventEnvelope>, CanonicalError> {
    lifecycle_event(
        current,
        target,
        command_id,
        idempotency_key,
        Some(occurred_at_unix_ms),
    )
}

fn lifecycle_event(
    current: &UniversalConferenceProfile,
    target: UniversalConferenceLifecycle,
    command_id: &CommandId,
    idempotency_key: &str,
    occurred_at_unix_ms: Option<i64>,
) -> Result<Option<EventEnvelope>, CanonicalError> {
    let Some(event_type) = lifecycle_event_type(target) else {
        return Ok(None);
    };
    let occurred_at_unix_ms = occurred_at_unix_ms
        .filter(|value| *value >= 0)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))?;
    let next_revision = current
        .revision
        .checked_add(1)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let payload = pb::UniversalConferenceLifecycleEvent {
        scope: Some(pb_scope(&current.scope)),
        conference_id: Some(pb_opaque(current.conference_id.as_opaque())),
        integration_id: Some(pb_opaque(current.integration_id.as_opaque())),
        external_conference_id: current.external_conference_id.clone(),
        previous: pb_lifecycle(current.lifecycle) as i32,
        current: pb_lifecycle(target) as i32,
        revision: next_revision,
        occurred_at_unix_ms,
    }
    .encode_to_vec();
    Ok(Some(EventEnvelope {
        event_id: EventId::from_opaque(derived_id("conference-lifecycle-event", command_id)?),
        scope: current.scope.clone(),
        event_type: event_type.to_owned(),
        payload,
        actor: ActorRef {
            actor_id: ActorId::from_opaque(derived_id("conference-lifecycle-actor", command_id)?),
            kind: ActorKind::System,
            on_behalf_of: Some(PrincipalId::from_opaque(
                current.integration_id.as_opaque().clone(),
            )),
        },
        source_device: DeviceRef {
            device_id: DeviceId::from_opaque(derived_id(
                "conference-lifecycle-device",
                command_id,
            )?),
            identity_id: IdentityId::from_opaque(derived_id(
                "conference-lifecycle-identity",
                command_id,
            )?),
        },
        wall_time_unix_ms: occurred_at_unix_ms,
        logical_order: next_revision,
        correlation: CorrelationContext {
            correlation_id: command_id.as_opaque().clone(),
            causation_id: Some(command_id.as_opaque().clone()),
            idempotency_key: Some(idempotency_key.to_owned()),
        },
        schema_version: ProtocolVersion::new(1, 0),
        integrity_metadata: Vec::new(),
        extensions: Vec::new(),
    }))
}

fn pb_conference(value: &UniversalConferenceProfile) -> pb::UniversalConferenceDescriptor {
    pb::UniversalConferenceDescriptor {
        scope: Some(pb_scope(&value.scope)),
        conference_id: Some(pb_opaque(value.conference_id.as_opaque())),
        integration_id: Some(pb_opaque(value.integration_id.as_opaque())),
        external_conference_id: value.external_conference_id.clone(),
        mode: (match value.mode {
            UniversalConferenceMode::Meeting => pb::UniversalConferenceMode::Meeting,
            UniversalConferenceMode::Webinar => pb::UniversalConferenceMode::Webinar,
            UniversalConferenceMode::Broadcast => pb::UniversalConferenceMode::Broadcast,
            UniversalConferenceMode::AudioRoom => pb::UniversalConferenceMode::AudioRoom,
        }) as i32,
        lifecycle: pb_lifecycle(value.lifecycle) as i32,
        schedule: Some(pb::ConferenceScheduleMetadata {
            starts_at_unix_ms: value.schedule.starts_at_unix_ms,
            planned_end_unix_ms: value.schedule.planned_end_unix_ms,
            join_before_seconds: value.schedule.join_before_seconds,
            join_after_seconds: value.schedule.join_after_seconds,
            timezone: value.schedule.timezone.clone(),
        }),
        entry_open: value.entry_open,
        revision: value.revision,
        metadata: value
            .metadata
            .iter()
            .map(|entry| pb::UniversalConferenceMetadataEntry {
                key: entry.key.clone(),
                value: entry.value.clone(),
            })
            .collect(),
    }
}

fn validate_external_user_id(value: &[u8]) -> Result<(), CanonicalError> {
    if value.is_empty() || value.len() > 512 {
        return Err(invalid_argument());
    }
    Ok(())
}

fn validate_external_id(value: &[u8]) -> Result<(), CanonicalError> {
    if value.is_empty() || value.len() > MAX_EXTERNAL_CONFERENCE_ID_BYTES {
        Err(invalid_argument())
    } else {
        Ok(())
    }
}

fn map_store_error(error: DurableStoreError) -> CanonicalError {
    let code = match error {
        DurableStoreError::InvalidRecord => CanonicalErrorCode::InvalidArgument,
        DurableStoreError::Conflict => CanonicalErrorCode::Conflict,
        DurableStoreError::Full => CanonicalErrorCode::ResourceExhausted,
        DurableStoreError::Unavailable => CanonicalErrorCode::TemporarilyUnavailable,
        DurableStoreError::PermissionDenied => CanonicalErrorCode::PermissionDenied,
        DurableStoreError::Corrupt
        | DurableStoreError::UnsupportedSchemaVersion
        | DurableStoreError::ForeignStore
        | DurableStoreError::Internal => CanonicalErrorCode::Internal,
    };
    CanonicalError::new(code)
}

#[cfg(test)]
mod bearer_ingress_tests {
    use std::sync::Arc;

    use tonic::Request;
    use ucr_core::{
        PermissionGrantStore, ServiceAuditStore, ServiceQuotaClock, ServiceQuotaClockError,
        ServiceQuotaStore,
    };
    use ucr_crypto::{
        AccessTokenIssueRequest, MAX_MACHINE_TOKEN_BYTES, MachineTokenPolicy,
        MachineTokenPublicKeySet, MachineTokenSigningKey, issue_machine_access_token,
    };
    use ucr_model::{
        IntegrationId, KeyId, NamespaceId, OpaqueId, PermissionGrant, PermissionScope, PrincipalId,
        PrincipalKind, PrincipalRef, ScopedPrincipal, ServiceAuthenticationRef,
        ServiceCredentialId, ServiceQuotaPolicy, TenantId, TenantScope,
        UniversalConferenceLifecycle,
    };
    use ucr_protocol::{CONFERENCE_READ_PERMISSION, CanonicalErrorCode};
    use ucr_storage_memory::MemoryLocalStore;

    use crate::machine_api_auth::AUTHORIZATION_METADATA_KEY;

    use super::{
        GrpcUniversalConferenceService, UniversalConferenceAuthentication,
        decode_universal_conference_authentication, lifecycle_entry_open,
    };

    #[derive(Debug, Clone, Copy)]
    struct FixedClock(i64);

    impl ServiceQuotaClock for FixedClock {
        fn now_unix_ms(&self) -> Result<i64, ServiceQuotaClockError> {
            Ok(self.0)
        }
    }

    #[test]
    fn ending_and_ended_force_entry_closed() {
        assert!(lifecycle_entry_open(
            UniversalConferenceLifecycle::Live,
            true
        ));
        assert!(!lifecycle_entry_open(
            UniversalConferenceLifecycle::Ending,
            true
        ));
        assert!(!lifecycle_entry_open(
            UniversalConferenceLifecycle::Ended,
            true
        ));
    }

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("opaque id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-conference-bearer")),
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-conference-bearer"))),
        }
    }

    fn integration_id() -> IntegrationId {
        IntegrationId::from_opaque(oid("integration-conference-bearer"))
    }

    fn subject() -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(integration_id().as_opaque().clone()),
                kind: PrincipalKind::ServiceAccount,
            },
        }
    }

    fn policy() -> MachineTokenPolicy {
        MachineTokenPolicy {
            issuer: "https://auth.ucr.example.test".to_owned(),
            audience: "ucr-api".to_owned(),
            max_ttl_seconds: 900,
        }
    }

    fn bearer() -> (String, Arc<MachineTokenPublicKeySet>, MachineTokenPolicy) {
        let key = MachineTokenSigningKey::from_seed(
            KeyId::from_opaque(oid("conference-bearer-key")),
            [0x45_u8; 32],
        );
        let policy = policy();
        let token_id = oid("conference-bearer-jti");
        let scopes = vec![ucr_machine_auth::MACHINE_SCOPE_CONFERENCE_READ.to_owned()];
        let token = issue_machine_access_token(
            &key,
            &policy,
            AccessTokenIssueRequest {
                subject: &subject(),
                token_id: &token_id,
                requested_scopes: &scopes,
                allowed_scopes: &scopes,
                issued_at_unix_s: 1_000,
                requested_ttl_seconds: Some(300),
            },
        )
        .expect("issue bearer");
        let keys = Arc::new(
            MachineTokenPublicKeySet::new(vec![key.public_key()]).expect("verification keys"),
        );
        (token.as_str().to_owned(), keys, policy)
    }

    #[test]
    fn conference_authentication_rejects_mixed_credential_and_bearer_metadata() {
        let mut request = Request::new(());
        crate::attach_service_credential(
            &mut request,
            &ServiceCredentialId::from_opaque(oid("credential-mixed")),
            &ucr_core::ServiceCredentialSecret::from_bytes([0x22_u8; 32]),
        );
        request.metadata_mut().insert(
            AUTHORIZATION_METADATA_KEY,
            "Bearer opaque-token"
                .parse()
                .expect("authorization metadata"),
        );

        let Err(error) = decode_universal_conference_authentication(request.metadata()) else {
            panic!("mixed authentication must fail closed")
        };
        assert_eq!(error.code, CanonicalErrorCode::Unauthenticated);
    }

    #[test]
    fn conference_authentication_rejects_oversized_bearer_before_copying_token() {
        let mut request = Request::new(());
        let value = format!("Bearer {}", "x".repeat(MAX_MACHINE_TOKEN_BYTES + 1));
        request.metadata_mut().insert(
            AUTHORIZATION_METADATA_KEY,
            value.parse().expect("oversized authorization metadata"),
        );

        let Err(error) = decode_universal_conference_authentication(request.metadata()) else {
            panic!("oversized Bearer must fail closed")
        };
        assert_eq!(error.code, CanonicalErrorCode::Unauthenticated);
    }

    #[test]
    fn conference_bearer_uses_canonical_permission_quota_and_audit() {
        let store = Arc::new(MemoryLocalStore::default());
        store
            .grant_permission(&PermissionGrant {
                grantee: subject(),
                permission: CONFERENCE_READ_PERMISSION.to_owned(),
                scope: PermissionScope::Exact(scope()),
            })
            .expect("grant read");
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject(),
                max_requests: 2,
                window_ms: 1_000,
            })
            .expect("quota");

        let (encoded, keys, policy) = bearer();
        let service = GrpcUniversalConferenceService::new(
            Arc::new(FixedClock(1_100_000)),
            Arc::clone(&store),
            Arc::clone(&store),
        )
        .with_machine_bearer_auth(keys, policy);

        let actor = service
            .admit_integration(
                &scope(),
                UniversalConferenceAuthentication::MachineBearer(encoded),
                &integration_id(),
                CONFERENCE_READ_PERMISSION,
            )
            .expect("admit Bearer");
        assert_eq!(actor, subject());

        let audit = store
            .service_audit_records(&scope(), 4)
            .expect("Bearer audit");
        assert_eq!(audit.len(), 1);
        assert!(matches!(
            &audit[0].authentication,
            ServiceAuthenticationRef::MachineAccessToken(token_id)
                if token_id.as_str() == "conference-bearer-jti"
        ));
    }
}

#[cfg(test)]
mod universal_runtime_tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    use ucr_core::{
        CallStore, CommandAcceptanceStore, ConferenceJoinGrantStore, DeviceLifecycleStore,
        EventJournalStore, GroupCallLookupStore, GroupStore, IdentityDeviceLookupStore,
        IdentityStore, PrincipalIdentityBindingStore, UniversalConferenceStore,
    };
    use ucr_group_mls::GroupMlsBootstrapStore;
    use ucr_model::{
        CallId, CallParticipant, CallParticipantState, CallSession, CallSignal, CallSignalKind,
        CallSignallingState, CallTerminationReason, CommandEnvelope, CommandId,
        ConferenceParticipantRole, ConferenceScheduleMetadata, CorrelationContext,
        DeviceDescriptor, DeviceLifecycleState, EventId, GroupMemberState, IdentityEvidence,
        IdentityId, IdentityOwnership, IdentityRecord, IntegrationId, OpaqueId, PrincipalId,
        PrincipalIdentityBinding, PrincipalKind, PrincipalRef, ProtocolVersion, ScopedPrincipal,
        TenantId, TenantScope, UniversalConferenceLifecycle, UniversalConferenceMetadataEntry,
        UniversalConferenceMode, UniversalConferenceParticipantProfile, UniversalConferenceProfile,
    };
    use ucr_protocol::{CanonicalErrorCode, CommandReceiptStatus};
    use ucr_realtime::{JoinGrantUsePolicy, JoinTokenIssuer, JoinTokenKey};
    use ucr_storage_sqlite::SqliteLocalStore;

    use super::{
        EnsureParticipantDeviceInput, EnsureParticipantInput, GROUP_MLS_CAPABILITY,
        IssueJoinGrantInput, PrepareConferenceRuntimeInput, SetConferenceMetadataInput,
        UpdateParticipantInput, accept_integration_mutation_id, conference_for_integration,
        ensure_participant, ensure_participant_device, issue_join_grant, lifecycle_event,
        participant_attendance, prepare_conference_runtime, resolve_join_call, resolve_join_device,
        resolve_person_principal, set_conference_metadata, update_participant,
    };

    #[test]
    fn universal_capabilities_expose_explicit_media_contract_without_false_rtmp_claim() {
        let capabilities =
            super::universal_capabilities(super::UniversalConferenceRuntimeCapabilities::none())
                .expect("capabilities");

        assert!(capabilities.audio);
        assert!(capabilities.video);
        assert!(capabilities.screen_share);
        assert!(capabilities.webinar);
        assert!(!capabilities.rtmp);
        assert!(!capabilities.recording);
        for id in [
            ucr_protocol::MEDIA_COMPOSITION_CAPABILITY,
            ucr_protocol::RTMP_BROADCAST_CAPABILITY,
            ucr_protocol::HLS_BROADCAST_CAPABILITY,
            ucr_protocol::DASH_BROADCAST_CAPABILITY,
        ] {
            let capability = capabilities
                .capabilities
                .iter()
                .find(|capability| capability.id == id)
                .expect("prepared broadcast capability");
            assert_eq!(
                capability.maturity,
                super::pb::CapabilityMaturity::Prepared as i32
            );
        }
        assert_eq!(
            capabilities.codecs,
            vec![
                "ucr.media.audio.opus".to_owned(),
                "ucr.media.video.h264".to_owned()
            ]
        );
        assert!(capabilities.max_participants > 0);
    }

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    struct TestDb(PathBuf);

    impl TestDb {
        fn new() -> Self {
            let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!(
                "ucr-universal-runtime-{}-{sequence}.sqlite3",
                std::process::id()
            )))
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
            let _ = fs::remove_file(format!("{}-wal", self.0.display()));
            let _ = fs::remove_file(format!("{}-shm", self.0.display()));
        }
    }

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-universal-runtime")),
            namespace_id: None,
        }
    }

    fn conference() -> UniversalConferenceProfile {
        UniversalConferenceProfile {
            scope: scope(),
            conference_id: ucr_model::GroupId::from_opaque(oid("conference-runtime")),
            integration_id: IntegrationId::from_opaque(oid("integration-runtime")),
            external_conference_id: b"external-conference-runtime".to_vec(),
            create_idempotency_key: "create-runtime".to_owned(),
            mode: UniversalConferenceMode::Webinar,
            lifecycle: UniversalConferenceLifecycle::Waiting,
            schedule: ConferenceScheduleMetadata {
                starts_at_unix_ms: 1_000_000,
                planned_end_unix_ms: Some(7_000_000),
                join_before_seconds: 900,
                join_after_seconds: 300,
                timezone: Some("UTC".to_owned()),
            },
            metadata: Vec::new(),
            entry_open: true,
            revision: 1,
        }
    }

    fn principal(value: &str) -> PrincipalRef {
        PrincipalRef {
            principal_id: PrincipalId::from_opaque(oid(value)),
            kind: PrincipalKind::Person,
        }
    }

    fn seed_participant(
        store: &SqliteLocalStore,
        principal: PrincipalRef,
        identity_id: &str,
        device_id: &str,
        external_user_id: &[u8],
        role: ConferenceParticipantRole,
    ) {
        let identity_id = IdentityId::from_opaque(oid(identity_id));
        store
            .persist_identity(&IdentityRecord {
                scope: scope(),
                identity_id: identity_id.clone(),
                ownership: IdentityOwnership::PlatformManaged,
                evidence: IdentityEvidence::Unverified,
                expires_at_unix_ms: None,
            })
            .expect("identity");
        store
            .persist_principal_identity_binding(&PrincipalIdentityBinding {
                scope: scope(),
                principal: principal.clone(),
                identity_id: identity_id.clone(),
            })
            .expect("principal identity");
        store
            .register_device(
                &scope(),
                &DeviceDescriptor {
                    device_id: ucr_model::DeviceId::from_opaque(oid(device_id)),
                    identity_id,
                    state: DeviceLifecycleState::Active,
                },
            )
            .expect("device");
        let (
            audio_muted,
            camera_allowed,
            publish_audio_allowed,
            publish_video_allowed,
            screen_share_allowed,
        ) = super::participant_defaults(UniversalConferenceMode::Webinar, role);
        store
            .persist_universal_conference_participant(&UniversalConferenceParticipantProfile {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: external_user_id.to_vec(),
                participant: principal,
                role,
                audio_muted,
                camera_allowed,
                publish_audio_allowed,
                publish_video_allowed,
                screen_share_allowed,
                active: true,
                revision: 1,
            })
            .expect("conference participant");
    }

    fn ensure_flow_device(
        store: &SqliteLocalStore,
        external_user_id: &[u8],
        idempotency_key: &str,
    ) {
        let status = ensure_participant_device(
            store,
            &EnsureParticipantDeviceInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: external_user_id.to_vec(),
                idempotency_key: idempotency_key.to_owned(),
            },
            format!("{idempotency_key}-payload").into_bytes(),
        )
        .expect("participant device");
        assert!(status.active);
        assert_eq!(status.external_user_id, external_user_id);
    }

    fn history_call(
        conversation: ucr_model::ConversationRef,
        call_id: CallId,
        owner: &PrincipalRef,
        attendee: &PrincipalRef,
    ) -> CallSession {
        CallSession {
            scope: scope(),
            call_id,
            conversation,
            initiated_by: owner.clone(),
            participants: vec![
                CallParticipant {
                    principal: owner.clone(),
                    state: CallParticipantState::Accepted,
                    joined_revision: 0,
                    left_revision: None,
                },
                CallParticipant {
                    principal: attendee.clone(),
                    state: CallParticipantState::Invited,
                    joined_revision: 0,
                    left_revision: None,
                },
            ],
            signalling_state: CallSignallingState::Inviting,
            reconnecting_participant: None,
            media_negotiation_ref: None,
            media_negotiation_generation: 0,
            replication_generation: 0,
            revision: 0,
            termination_reason: None,
        }
    }

    fn terminate_call(
        store: &SqliteLocalStore,
        actor: &ScopedPrincipal,
        call: &CallSession,
        event_id: EventId,
    ) {
        store
            .apply_call_signal(
                actor,
                &CallSignal {
                    event_id,
                    scope: scope(),
                    call_id: call.call_id.clone(),
                    expected_revision: call.revision,
                    kind: CallSignalKind::Terminate {
                        reason: CallTerminationReason::Completed,
                    },
                },
            )
            .expect("terminate call");
    }

    #[test]
    fn metadata_retry_never_overwrites_a_newer_successful_update() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        let initial = conference();
        store
            .persist_universal_conference_profile(&initial)
            .expect("conference");

        let update = |key: &str, value: &[u8], idempotency_key: &str| SetConferenceMetadataInput {
            scope: scope(),
            conference_id: initial.conference_id.clone(),
            integration_id: initial.integration_id.clone(),
            metadata: vec![UniversalConferenceMetadataEntry {
                key: key.to_owned(),
                value: value.to_vec(),
            }],
            idempotency_key: idempotency_key.to_owned(),
        };

        let first = update("com.example.crm.customer_id", b"x", "metadata-a");
        let first_result = set_conference_metadata(&store, &first, b"metadata-a-payload".to_vec())
            .expect("first metadata update");
        assert_eq!(first_result.revision, 2);

        let second = update("com.example.crm.customer_id", b"y", "metadata-b");
        let second_result =
            set_conference_metadata(&store, &second, b"metadata-b-payload".to_vec())
                .expect("second metadata update");
        assert_eq!(second_result.revision, 3);
        assert_eq!(second_result.metadata[0].value, b"y");

        let retry = set_conference_metadata(&store, &first, b"metadata-a-payload".to_vec())
            .expect("exact retry");
        assert_eq!(retry.revision, 3);
        assert_eq!(retry.metadata[0].value, b"y");

        let loaded = store
            .universal_conference_profile(&scope(), &initial.conference_id)
            .expect("load")
            .expect("conference");
        assert_eq!(loaded.revision, 3);
        assert_eq!(loaded.metadata[0].value, b"y");
    }

    #[test]
    fn integration_scoped_idempotency_allows_same_user_key_for_two_integrations() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        let integration_a = IntegrationId::from_opaque(oid("integration-a"));
        let integration_b = IntegrationId::from_opaque(oid("integration-b"));

        let first = accept_integration_mutation_id(
            &store,
            &scope(),
            &integration_a,
            "ucr.conference.entry.v1",
            "shared-user-key",
            b"integration-a-payload".to_vec(),
        )
        .expect("integration A accepted");
        let second = accept_integration_mutation_id(
            &store,
            &scope(),
            &integration_b,
            "ucr.conference.entry.v1",
            "shared-user-key",
            b"integration-b-payload".to_vec(),
        )
        .expect("integration B accepted");
        assert_ne!(first, second);

        let retry = accept_integration_mutation_id(
            &store,
            &scope(),
            &integration_a,
            "ucr.conference.entry.v1",
            "shared-user-key",
            b"integration-a-payload".to_vec(),
        )
        .expect("integration A retry");
        assert_eq!(retry, first);
    }

    #[test]
    fn integration_scoped_idempotency_preserves_legacy_receipts_after_upgrade() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        let integration = IntegrationId::from_opaque(oid("integration-legacy"));
        let legacy_command_id = CommandId::from_opaque(oid("legacy-command"));
        let legacy = CommandEnvelope {
            command_id: legacy_command_id.clone(),
            scope: scope(),
            command_type: "ucr.conference.entry.v1".to_owned(),
            payload: b"legacy-payload".to_vec(),
            correlation: CorrelationContext {
                correlation_id: oid("legacy-correlation"),
                causation_id: None,
                idempotency_key: Some("legacy-user-key".to_owned()),
            },
            schema_version: ProtocolVersion::new(1, 0),
            extensions: Vec::new(),
        };
        let receipt = store.accept_command(&legacy).expect("seed legacy receipt");
        assert_eq!(receipt.status, CommandReceiptStatus::Accepted);

        let retry = accept_integration_mutation_id(
            &store,
            &scope(),
            &integration,
            "ucr.conference.entry.v1",
            "legacy-user-key",
            b"legacy-payload".to_vec(),
        )
        .expect("legacy exact retry");
        assert_eq!(retry, legacy_command_id);

        let changed = accept_integration_mutation_id(
            &store,
            &scope(),
            &integration,
            "ucr.conference.entry.v1",
            "legacy-user-key",
            b"changed-payload".to_vec(),
        )
        .expect_err("legacy changed retry conflicts");
        assert_eq!(changed.code, CanonicalErrorCode::Conflict);

        let foreign = IntegrationId::from_opaque(oid("integration-legacy-foreign"));
        let cross_integration = accept_integration_mutation_id(
            &store,
            &scope(),
            &foreign,
            "ucr.conference.entry.v1",
            "legacy-user-key",
            b"foreign-payload".to_vec(),
        )
        .expect_err("legacy key must not become a foreign side effect");
        assert_eq!(cross_integration.code, CanonicalErrorCode::Conflict);
    }

    #[test]
    fn participant_owner_transitions_fail_closed_in_real_sqlite_store() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        store
            .persist_universal_conference_profile(&conference())
            .expect("conference profile");

        let owner = ensure_participant(
            &store,
            EnsureParticipantInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: b"owner-external".to_vec(),
                role: ConferenceParticipantRole::Owner,
                idempotency_key: "ensure-owner".to_owned(),
            },
            b"ensure-owner-payload".to_vec(),
        )
        .expect("first owner");
        assert_eq!(owner.role, ConferenceParticipantRole::Owner);

        let second_owner = ensure_participant(
            &store,
            EnsureParticipantInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: b"second-owner-external".to_vec(),
                role: ConferenceParticipantRole::Owner,
                idempotency_key: "ensure-second-owner".to_owned(),
            },
            b"ensure-second-owner-payload".to_vec(),
        )
        .expect_err("second owner must be rejected");
        assert_eq!(second_owner.code, CanonicalErrorCode::Conflict);

        let demote_owner = ensure_participant(
            &store,
            EnsureParticipantInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: b"owner-external".to_vec(),
                role: ConferenceParticipantRole::Attendee,
                idempotency_key: "demote-owner".to_owned(),
            },
            b"demote-owner-payload".to_vec(),
        )
        .expect_err("generic ensure must not demote owner");
        assert_eq!(demote_owner.code, CanonicalErrorCode::PolicyDenied);

        ensure_participant(
            &store,
            EnsureParticipantInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: b"attendee-external".to_vec(),
                role: ConferenceParticipantRole::Attendee,
                idempotency_key: "ensure-attendee".to_owned(),
            },
            b"ensure-attendee-payload".to_vec(),
        )
        .expect("attendee");

        let promote_attendee = update_participant(
            &store,
            &UpdateParticipantInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: b"attendee-external".to_vec(),
                role: Some(ConferenceParticipantRole::Owner),
                audio_muted: None,
                camera_allowed: None,
                publish_audio_allowed: None,
                publish_video_allowed: None,
                screen_share_allowed: None,
                idempotency_key: "promote-attendee".to_owned(),
            },
            b"promote-attendee-payload".to_vec(),
        )
        .expect_err("generic update must not promote owner");
        assert_eq!(promote_attendee.code, CanonicalErrorCode::PolicyDenied);
    }

    #[test]
    fn foreign_integration_cannot_read_issue_join_or_read_attendance() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        let owned = conference();
        store
            .persist_universal_conference_profile(&owned)
            .expect("conference");
        let foreign = IntegrationId::from_opaque(oid("integration-foreign"));

        let read = conference_for_integration(&store, &scope(), &owned.conference_id, &foreign)
            .expect_err("foreign integration cannot read conference");
        assert_eq!(read.code, CanonicalErrorCode::NotFound);

        let issuer = JoinTokenIssuer::new(
            JoinTokenKey::from_bytes([23_u8; 32]),
            "https://join.example.test/join",
        )
        .expect("join issuer");
        let join = issue_join_grant(
            &store,
            &issuer,
            IssueJoinGrantInput {
                scope: scope(),
                conference_id: owned.conference_id.clone(),
                integration_id: foreign.clone(),
                external_user_id: b"foreign-user".to_vec(),
                ttl_seconds: 300,
                use_policy: JoinGrantUsePolicy::SingleUse,
                not_before_unix_ms: None,
                not_after_unix_ms: None,
                idempotency_key: "foreign-join".to_owned(),
            },
            b"foreign-join-payload".to_vec(),
            1_000_000,
        )
        .expect_err("foreign integration cannot issue join");
        assert_eq!(join.code, CanonicalErrorCode::PolicyDenied);

        let attendance = participant_attendance(
            &store,
            &scope(),
            &owned.conference_id,
            &foreign,
            b"foreign-user",
            1_000_000,
            None,
        )
        .expect_err("foreign integration cannot read attendance");
        assert_eq!(attendance.code, CanonicalErrorCode::NotFound);
    }

    fn assert_expired_join_grant_is_not_reissued(
        store: &SqliteLocalStore,
        issuer: &JoinTokenIssuer,
        session_id: &ucr_model::SessionId,
    ) {
        // Deny expired accepted command replay before cleanup and after
        // the original metadata has been redacted. This is based on the
        // immutable expiry, never a user-controlled opaque ID sentinel.
        let originally_issued =
            ucr_core::ConferenceJoinGrantStore::conference_join_grant(store, &scope(), session_id)
                .expect("original grant store read")
                .expect("original grant");
        let before_cleanup = super::require_replayable_join_grant_context(
            &originally_issued,
            &conference().conference_id,
            &conference().integration_id,
            1_400_000,
        )
        .expect_err("expired original grant is not replayable");
        assert_eq!(before_cleanup.code, CanonicalErrorCode::Conflict);
        // The same accepted revoke must acknowledge a retry AFTER metadata
        // minimization without reopening authorization or losing idempotency.
        let original_revoke = || {
            super::revoke_join_grant(
                store,
                &scope(),
                &conference().conference_id,
                &conference().integration_id,
                session_id,
                "flow-revoke-late-retry",
                b"flow-revoke-late-retry-payload".to_vec(),
            )
        };
        original_revoke().expect("original revocation");
        // A replay of the original accepted issuance command must NEVER
        // mint a new live bearer after the expired grant's sensitive fields
        // have been sanitized. Its session tombstone remains authoritative.
        assert_eq!(
            ucr_core::ConferenceJoinGrantStore::prune_expired_conference_join_grants(
                store, 1_300_000
            ),
            Ok(1)
        );
        let tombstone =
            ucr_core::ConferenceJoinGrantStore::conference_join_grant(store, &scope(), session_id)
                .expect("read redacted grant")
                .expect("durable replay tombstone");
        assert_eq!(tombstone.integration_id.as_opaque().as_str(), "expired");
        // The redaction literal is itself a legal IntegrationId. Matching it
        // must NEVER make a terminal grant replayable or sign a response.
        let colliding = IntegrationId::from_opaque(oid("expired"));
        let collision = super::require_replayable_join_grant_context(
            &tombstone,
            &conference().conference_id,
            &colliding,
            1_400_000,
        )
        .expect_err("valid opaque ID redaction collision must reject replay");
        assert_eq!(collision.code, CanonicalErrorCode::Conflict);
        original_revoke().expect("identical revoked grant retry after redaction");
        let replay = issue_join_grant(
            store,
            issuer,
            IssueJoinGrantInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: b"flow-attendee".to_vec(),
                ttl_seconds: 300,
                use_policy: JoinGrantUsePolicy::SingleUse,
                not_before_unix_ms: None,
                not_after_unix_ms: None,
                idempotency_key: "flow-join".to_owned(),
            },
            b"flow-join-payload".to_vec(),
            1_400_000,
        )
        .expect_err("expired, already accepted join command must not resurrect access");
        assert_eq!(replay.code, CanonicalErrorCode::Conflict);
    }

    fn assert_single_use_grant_lifecycle(
        store: &SqliteLocalStore,
        issuer: &JoinTokenIssuer,
    ) -> ucr_realtime::RealtimeSessionClaims {
        let now_unix_ms = 1_000_000;
        let issue = |key: &str, now: i64| {
            issue_join_grant(
                store,
                issuer,
                IssueJoinGrantInput {
                    scope: scope(),
                    conference_id: conference().conference_id,
                    integration_id: conference().integration_id,
                    external_user_id: b"flow-attendee".to_vec(),
                    ttl_seconds: 300,
                    use_policy: JoinGrantUsePolicy::SingleUse,
                    not_before_unix_ms: None,
                    not_after_unix_ms: None,
                    idempotency_key: key.to_owned(),
                },
                format!("{key}-payload").into_bytes(),
                now,
            )
        };
        let grant = issue("flow-join", now_unix_ms).expect("join grant");
        let replay = issue("flow-join", now_unix_ms + 1).expect("lost acknowledgement");
        assert_eq!(replay, grant, "unconsumed admission retry is byte-exact");
        let revoked = issue("flow-join-revoked", now_unix_ms + 10_000).expect("second grant");
        let revoked_id = issuer
            .verify_signed_claims(
                revoked
                    .join_url
                    .strip_prefix("https://join.example.test/join#ucr_join=")
                    .expect("token"),
                now_unix_ms + 10_000,
            )
            .expect("second signed admission")
            .session_id;
        store
            .revoke_conference_join_grant(&scope(), &revoked_id)
            .expect("revoke unused admission");
        assert_eq!(
            issue("flow-join-revoked", now_unix_ms + 10_001)
                .expect_err("revoked credential must not be reissued")
                .code,
            CanonicalErrorCode::Conflict
        );

        let token = grant
            .join_url
            .strip_prefix("https://join.example.test/join#ucr_join=")
            .expect("public join url token");
        let claims = issuer
            .verify_signed_claims(token, now_unix_ms)
            .expect("verify durable join token");
        assert_eq!(grant.expires_at_unix_ms, 1_300_000);

        let consumed = store
            .redeem_conference_join_grant(&scope(), &claims.session_id)
            .expect("durable admission consumption");
        assert!(consumed.redeemed);
        assert_eq!(
            issue("flow-join", now_unix_ms + 10_002)
                .expect_err("consumed credential must not be reissued")
                .code,
            CanonicalErrorCode::Conflict
        );
        assert_eq!(
            store.conference_join_grant(&scope(), &claims.session_id),
            Ok(Some(consumed))
        );
        assert_expired_join_grant_is_not_reissued(store, issuer, &claims.session_id);
        claims
    }

    #[test]
    fn universal_flow_issues_join_grant_after_device_and_runtime_preparation() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        store
            .persist_universal_conference_profile(&conference())
            .expect("conference profile");

        let owner = ensure_participant(
            &store,
            EnsureParticipantInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: b"flow-owner".to_vec(),
                role: ConferenceParticipantRole::Owner,
                idempotency_key: "flow-owner".to_owned(),
            },
            b"flow-owner-payload".to_vec(),
        )
        .expect("owner");
        let attendee = ensure_participant(
            &store,
            EnsureParticipantInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                external_user_id: b"flow-attendee".to_vec(),
                role: ConferenceParticipantRole::Attendee,
                idempotency_key: "flow-attendee".to_owned(),
            },
            b"flow-attendee-payload".to_vec(),
        )
        .expect("attendee");

        ensure_flow_device(&store, b"flow-owner", "flow-owner-device");
        ensure_flow_device(&store, b"flow-attendee", "flow-attendee-device");

        let runtime = prepare_conference_runtime(
            &store,
            &PrepareConferenceRuntimeInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                idempotency_key: "flow-prepare".to_owned(),
            },
            b"flow-prepare-payload".to_vec(),
        )
        .expect("prepare runtime");
        assert!(runtime.group_ready);
        assert!(runtime.call_ready);
        assert_eq!(runtime.admitted_participant_count, 2);

        let closed = store
            .transition_universal_conference(
                &scope(),
                &conference().conference_id,
                conference().revision,
                UniversalConferenceLifecycle::Waiting,
                false,
            )
            .expect("close attendee entry before issuing grant");
        assert!(!closed.entry_open);

        let issuer = JoinTokenIssuer::new(
            JoinTokenKey::from_bytes([7_u8; 32]),
            "https://join.example.test/join",
        )
        .expect("join issuer");
        let claims = assert_single_use_grant_lifecycle(&store, &issuer);
        assert_eq!(claims.participant, attendee.participant);
        assert!(claims.device_id.is_some());
        assert_eq!(owner.role, ConferenceParticipantRole::Owner);
    }

    fn seed_attendance_claims(store: &SqliteLocalStore) -> ucr_realtime::RealtimeSessionClaims {
        store
            .persist_universal_conference_profile(&conference())
            .expect("conference");
        let owner = principal("owner-attendance");
        let attendee = principal("attendee-attendance");
        seed_participant(
            store,
            owner,
            "id-owner-attendance",
            "device-owner-attendance",
            b"attendance-owner",
            ConferenceParticipantRole::Owner,
        );
        seed_participant(
            store,
            attendee.clone(),
            "id-attendee-attendance",
            "device-attendee-attendance",
            b"attendance-attendee",
            ConferenceParticipantRole::Attendee,
        );
        prepare_conference_runtime(
            store,
            &PrepareConferenceRuntimeInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                idempotency_key: "attendance-prepare".to_owned(),
            },
            b"attendance-prepare-payload".to_vec(),
        )
        .expect("runtime");
        let call_id = store
            .calls_for_group(&scope(), &conference().conference_id, 8)
            .expect("calls")
            .into_iter()
            .next()
            .expect("call")
            .call_id;
        ucr_realtime::RealtimeSessionClaims {
            scope: scope(),
            call_id,
            participant: attendee,
            device_id: Some(ucr_model::DeviceId::from_opaque(oid(
                "device-attendee-attendance",
            ))),
            session_id: ucr_model::SessionId::from_opaque(oid("attendance-session")),
            issued_at_unix_ms: 1_000_000,
            not_before_unix_ms: 1_000_000,
            expires_at_unix_ms: 1_030_000,
            use_policy: JoinGrantUsePolicy::SingleUse,
        }
    }

    #[test]
    fn attendance_projection_waits_for_missing_sequence_and_recovers_exact_late_event() {
        use ucr_realtime::{AttendanceTransition, AttendanceTransitionKind};
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        let claims = seed_attendance_claims(&store);
        let event = |kind, sequence, at| {
            crate::realtime_service::attendance_event(
                &store,
                &AttendanceTransition {
                    kind,
                    claims: claims.clone(),
                    session_sequence: sequence,
                    occurred_at_unix_ms: at,
                },
            )
            .expect("canonical event")
        };
        let read = || {
            participant_attendance(
                &store,
                &scope(),
                &conference().conference_id,
                &conference().integration_id,
                b"attendance-attendee",
                1_020_000,
                None,
            )
        };
        let joined = event(AttendanceTransitionKind::Joined, 1, 1_001_000);
        let media = event(AttendanceTransitionKind::MediaReady, 2, 1_002_000);
        let left = event(AttendanceTransitionKind::Left, 3, 1_003_000);
        store.append_event(&joined).expect("joined");
        // A missing transition must never produce a complete attendance interval.
        store
            .append_event(&left)
            .expect("out of order persisted left");
        assert_eq!(
            read().expect_err("missing sequence").code,
            CanonicalErrorCode::Internal
        );
        store.append_event(&media).expect("late persisted media");
        let complete = read().expect("complete causal history despite late append");
        assert_eq!(complete.total_connected_seconds, 2);
        assert_eq!(complete.media_ready_count, 1);
        assert!(!complete.connected);
        // Replay remains exact; it cannot change the causal projection.
        assert_eq!(
            store.append_event(&media),
            Ok(ucr_core::EventAppendStatus::Duplicate)
        );
        assert_eq!(read().expect("duplicate readback"), complete);
        let bad = super::decode_attendance_observation(
            &ucr_model::EventEnvelope {
                logical_order: 7,
                ..media.clone()
            },
            &scope(),
            &claims.participant,
        );
        assert_eq!(
            bad.expect_err("payload sequence differs from journal sequence")
                .code,
            CanonicalErrorCode::Internal
        );
    }

    fn activate_attendance_fixture(
        store: &SqliteLocalStore,
    ) -> ucr_realtime::RealtimeSessionClaims {
        use ucr_model::{ConferenceJoinGrantRecord, ConferenceJoinGrantUsePolicy};
        let claims = seed_attendance_claims(store);
        let profile = store
            .universal_conference_participant(
                &scope(),
                &conference().conference_id,
                &claims.participant,
            )
            .expect("participant")
            .expect("profile");
        super::sync_participant_permissions(store, &profile, conference().mode)
            .expect("canonical participant permissions");
        store
            .transition_universal_conference(
                &scope(),
                &conference().conference_id,
                conference().revision,
                UniversalConferenceLifecycle::Live,
                true,
            )
            .expect("live");
        let call = store
            .call(&claims.scope, &claims.call_id)
            .expect("call")
            .expect("present");
        if call.participants.iter().any(|participant| {
            participant.principal == claims.participant
                && participant.state != CallParticipantState::Accepted
        }) {
            store
                .apply_call_signal(
                    &ScopedPrincipal {
                        scope: claims.scope.clone(),
                        principal: claims.participant.clone(),
                    },
                    &CallSignal {
                        event_id: EventId::from_opaque(oid("attendance-accept")),
                        scope: claims.scope.clone(),
                        call_id: claims.call_id.clone(),
                        expected_revision: call.revision,
                        kind: CallSignalKind::Accept,
                    },
                )
                .expect("canonical participant acceptance");
        }
        let grant = ConferenceJoinGrantRecord {
            scope: claims.scope.clone(),
            conference_id: conference().conference_id,
            integration_id: conference().integration_id,
            call_id: claims.call_id.clone(),
            participant: claims.participant.clone(),
            device_id: claims.device_id.clone().expect("device"),
            session_id: claims.session_id.clone(),
            issued_at_unix_ms: claims.issued_at_unix_ms,
            not_before_unix_ms: claims.not_before_unix_ms,
            expires_at_unix_ms: claims.expires_at_unix_ms,
            use_policy: ConferenceJoinGrantUsePolicy::SingleUse,
            revoked: false,
            redeemed: false,
        };
        store.persist_conference_join_grant(&grant).expect("grant");
        store
            .redeem_conference_join_grant(&scope(), &claims.session_id)
            .expect("redeem");
        claims
    }

    #[test]
    fn open_attendance_requires_actual_current_authority_and_uses_last_heartbeat() {
        use std::sync::Arc;
        use ucr_core::{ServiceQuotaClock, ServiceQuotaClockError};
        use ucr_realtime::RealtimeSessionRegistry;
        #[derive(Debug)]
        struct AttendanceClock;
        impl ServiceQuotaClock for AttendanceClock {
            fn now_unix_ms(&self) -> Result<i64, ServiceQuotaClockError> {
                Ok(1_020_000)
            }
        }
        let db = TestDb::new();
        let store = Arc::new(SqliteLocalStore::open(&db.0).expect("sqlite"));
        let claims = activate_attendance_fixture(&store);
        let registry = Arc::new(RealtimeSessionRegistry::new(4, 2));
        let join = registry.join(claims.clone(), 1_001_000).expect("join");
        let joined =
            crate::realtime_service::attendance_event(&*store, &join.transition).expect("event");
        store.append_event(&joined).expect("persist join");
        registry.heartbeat(&claims, 1_003_000).expect("heartbeat");
        let service = crate::GrpcRealtimeService::new(
            Arc::new(AttendanceClock),
            Arc::clone(&store),
            Arc::clone(&store),
            Arc::new(
                JoinTokenIssuer::new(
                    JoinTokenKey::from_bytes([7; 32]),
                    "https://join.example.test/join",
                )
                .expect("issuer"),
            ),
            Arc::clone(&registry),
            Arc::new(ucr_conference::ConferenceRuntimeState::new()),
        );
        let read = |reader: Option<&dyn super::ConferenceAttendanceLiveReader>| {
            participant_attendance(
                &*store,
                &scope(),
                &conference().conference_id,
                &conference().integration_id,
                b"attendance-attendee",
                1_020_000,
                reader,
            )
        };
        assert_eq!(
            read(None).expect_err("no live reader").code,
            CanonicalErrorCode::TemporarilyUnavailable
        );
        let live = read(Some(&service)).expect("exact live grant and registry");
        assert!(live.connected);
        assert_eq!(live.current_connected_seconds, 2);
        assert_eq!(live.total_connected_seconds, 2);
        // Read cannot renew the heartbeat; the current snapshot remains exact.
        assert_eq!(
            registry
                .observe_attendance_session(
                    &claims.scope,
                    &claims.call_id,
                    &claims.participant,
                    &claims.session_id,
                    1_020_000
                )
                .expect("registry")
                .expect("observation")
                .last_seen_unix_ms,
            1_003_000
        );
        let reconnect = registry.join(claims.clone(), 1_004_000).expect("reconnect");
        assert_eq!(
            read(Some(&service))
                .expect_err("missing durable transition")
                .code,
            CanonicalErrorCode::TemporarilyUnavailable
        );
        let event = crate::realtime_service::attendance_event(&*store, &reconnect.transition)
            .expect("reconnect event");
        store.append_event(&event).expect("persist exact reconnect");
        let recovered = read(Some(&service)).expect("causal readback recovered");
        assert_eq!(recovered.reconnect_count, 1);
        assert_eq!(recovered.current_connected_seconds, 3);
        store
            .revoke_conference_join_grant(&scope(), &claims.session_id)
            .expect("revoke");
        assert!(
            read(Some(&service)).is_err(),
            "stale registry must not override durable revoke"
        );
    }

    #[test]
    fn overlapping_attendance_is_counted_once_and_unknown_open_is_not_a_leave() {
        use super::{
            AttendanceObservation, AttendanceProjectionState, apply_attendance_observation,
            finalize_attendance, pb,
        };
        let build = |open| {
            let mut state = AttendanceProjectionState::default();
            for (name, start, end) in [
                ("session-a", 1_000, Some(4_000)),
                ("session-b", 2_000, if open { None } else { Some(5_000) }),
            ] {
                let event = |kind, sequence, at| AttendanceObservation {
                    call_id: CallId::from_opaque(oid("one-call")),
                    session_id: ucr_model::SessionId::from_opaque(oid(name)),
                    kind,
                    occurred_at_unix_ms: at,
                    session_sequence: sequence,
                };
                apply_attendance_observation(
                    &mut state,
                    event(pb::ConferenceAttendanceKind::Joined, 1, start),
                )
                .expect("join");
                if let Some(end) = end {
                    apply_attendance_observation(
                        &mut state,
                        event(pb::ConferenceAttendanceKind::Left, 2, end),
                    )
                    .expect("left");
                }
            }
            state
        };
        let closed = finalize_attendance(b"attendee", build(false), 10_000, |_| panic!("closed"))
            .expect("closed union");
        assert_eq!(closed.total_connected_seconds, 4);
        assert_eq!(closed.join_count, 2);
        assert!(!closed.connected);
        let live = finalize_attendance(b"attendee", build(true), 10_000, |_| Ok(5_000))
            .expect("live union");
        assert_eq!(live.total_connected_seconds, 4);
        assert_eq!(live.current_connected_seconds, 3);
        assert!(live.connected);
        assert_eq!(
            finalize_attendance(b"attendee", build(true), 10_000, |_| Err(
                ucr_protocol::CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
            ))
            .expect_err("unknown must not imply connected or left")
            .code,
            CanonicalErrorCode::TemporarilyUnavailable
        );
    }

    fn prove_ordered_attendance_handoff(commit_before_error: bool) {
        use crate::attendance_handoff::{AttendanceHandoff, AttendanceTarget};
        use crate::realtime_service::prepare_attendance_events;
        use std::cell::{Cell, RefCell};
        use ucr_protocol::CanonicalError;
        use ucr_realtime::{AttendanceTransitionKind, RealtimeSessionRegistry};
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("sqlite");
        let claims = seed_attendance_claims(&store);
        let registry = RealtimeSessionRegistry::new(4, 2);
        let join = registry
            .join(claims.clone(), 1_001_000)
            .expect("join")
            .transition;
        let media = registry
            .mark_media_ready(&claims, 1_002_000)
            .expect("media")
            .expect("first");
        let reconnect = registry
            .join(claims.clone(), 1_003_000)
            .expect("reattach")
            .transition;
        let handoff = AttendanceHandoff::new();
        let target = AttendanceTarget::for_transition(&join);
        let prepare = |transition: &ucr_realtime::AttendanceTransition| {
            prepare_attendance_events(&store, transition)
        };
        let persist = |events: &[ucr_model::EventEnvelope]| {
            store
                .append_events_atomically(events)
                .map(|_| ())
                .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
        };
        // A later actual observation cannot overtake the original durable
        // Join even if its call to the writer arrived first.
        handoff.submit(&media).expect("submit media first");
        assert_eq!(
            handoff
                .drain(&target, prepare, persist)
                .expect_err("missing predecessor")
                .code,
            CanonicalErrorCode::TemporarilyUnavailable
        );
        handoff.submit(&join).expect("submit earlier join");
        let first = Cell::new(true);
        let prepared = RefCell::new(None::<Vec<ucr_model::EventEnvelope>>);
        let failed_persist = |events: &[ucr_model::EventEnvelope]| {
            if events[0].logical_order == 2 && first.replace(false) {
                prepared.replace(Some(events.to_vec()));
                if commit_before_error {
                    persist(events)?;
                }
                return Err(CanonicalError::new(
                    CanonicalErrorCode::TemporarilyUnavailable,
                ));
            }
            persist(events)
        };
        assert_eq!(
            handoff
                .drain(&target, prepare, failed_persist)
                .expect_err("write fails before/after commit")
                .code,
            CanonicalErrorCode::TemporarilyUnavailable
        );
        assert!(handoff.has_pending(&target).expect("pending"));
        handoff.submit(&reconnect).expect("newer transition queued");
        let retry_prepare = |transition: &ucr_realtime::AttendanceTransition| {
            assert_ne!(
                transition.kind,
                AttendanceTransitionKind::MediaReady,
                "frozen event must not be reinterpreted"
            );
            prepare(transition)
        };
        let retry_persist = |events: &[ucr_model::EventEnvelope]| {
            if events[0].logical_order == 2 {
                assert_eq!(Some(events.to_vec()), *prepared.borrow());
            }
            persist(events)
        };
        handoff
            .drain(&target, retry_prepare, retry_persist)
            .expect("retry exact events in order");
        assert!(!handoff.has_pending(&target).expect("empty"));
        assert_ordered_attendance_journals(&store, &claims.participant);
    }

    fn assert_ordered_attendance_journals(store: &SqliteLocalStore, principal: &PrincipalRef) {
        let events = store
            .events_for_types_by_principal(&scope(), &super::ATTENDANCE_EVENT_TYPES, principal, 8)
            .expect("journal");
        assert_eq!(
            events
                .iter()
                .map(|event| event.logical_order)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        let integration = store
            .events_for_types(&scope(), &["ucr.conference.attendance.integration.v1"], 8)
            .expect("integration journal");
        assert_eq!(
            integration
                .iter()
                .map(|event| event.logical_order)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn ordered_handoff_retries_real_sqlite_before_commit_and_after_lost_ack() {
        prove_ordered_attendance_handoff(false);
        prove_ordered_attendance_handoff(true);
    }

    #[test]
    fn retired_device_can_record_only_exact_terminal_observation() {
        use crate::realtime_service::prepare_attendance_events;
        use ucr_realtime::{
            AttendanceTransition, AttendanceTransitionKind, RealtimeSessionRegistry,
        };
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("sqlite");
        let claims = seed_attendance_claims(&store);
        let registry = RealtimeSessionRegistry::new(4, 2);
        let joined = registry.join(claims.clone(), 1_001_000).expect("join");
        let events = prepare_attendance_events(&store, &joined.transition).expect("validated join");
        store
            .append_events_atomically(&events)
            .expect("canonical journal pair");
        let device = store
            .device(&scope(), claims.device_id.as_ref().expect("device"))
            .expect("device store")
            .expect("device");
        store
            .revoke_device(&scope(), &device.device_id, &device.identity_id)
            .expect("revoke exact device");
        let not_media = AttendanceTransition {
            kind: AttendanceTransitionKind::MediaReady,
            claims: claims.clone(),
            session_sequence: 2,
            occurred_at_unix_ms: 1_002_000,
        };
        assert_eq!(
            prepare_attendance_events(&store, &not_media)
                .expect_err("revoked cannot record new media")
                .code,
            CanonicalErrorCode::Unauthenticated
        );
        let left = registry
            .leave_if_sequence(&claims, joined.join_generation, 1_003_000)
            .expect("actual local retirement");
        let terminal = prepare_attendance_events(&store, &left)
            .expect("historical exact source for terminal event");
        assert_eq!(terminal[0].source_device, events[0].source_device);
        store
            .append_events_atomically(&terminal)
            .expect("terminal pair");
        let result = participant_attendance(
            &store,
            &scope(),
            &conference().conference_id,
            &conference().integration_id,
            b"attendance-attendee",
            1_020_000,
            None,
        )
        .expect("closed evidence");
        assert!(!result.connected);
        assert_eq!(result.total_connected_seconds, 2);
        assert_eq!(result.media_ready_count, 0);
    }

    #[test]
    fn contiguous_attendance_projection_preserves_valid_transport_observations() {
        use super::{
            AttendanceObservation, AttendanceProjectionState, apply_attendance_observation,
            finalize_attendance, pb,
        };
        let mut state = AttendanceProjectionState::default();
        let event = |kind, sequence, at| AttendanceObservation {
            call_id: CallId::from_opaque(oid("attendance-valid-call")),
            session_id: ucr_model::SessionId::from_opaque(oid("attendance-valid-session")),
            kind,
            occurred_at_unix_ms: at,
            session_sequence: sequence,
        };
        apply_attendance_observation(
            &mut state,
            event(pb::ConferenceAttendanceKind::Joined, 1, 1_000),
        )
        .expect("join");
        apply_attendance_observation(
            &mut state,
            event(pb::ConferenceAttendanceKind::Reconnected, 2, 2_000),
        )
        .expect("reconnect");
        assert!(
            apply_attendance_observation(
                &mut state,
                event(pb::ConferenceAttendanceKind::MediaReady, 3, 1_999)
            )
            .is_err()
        );
        assert!(
            apply_attendance_observation(
                &mut state,
                event(pb::ConferenceAttendanceKind::MediaReady, 4, 3_000)
            )
            .is_err()
        );
        let foreign_call = AttendanceObservation {
            call_id: CallId::from_opaque(oid("other-call")),
            ..event(pb::ConferenceAttendanceKind::MediaReady, 3, 3_000)
        };
        assert!(apply_attendance_observation(&mut state, foreign_call).is_err());
        apply_attendance_observation(
            &mut state,
            event(pb::ConferenceAttendanceKind::MediaReady, 3, 3_000),
        )
        .expect("ready");
        assert!(
            apply_attendance_observation(
                &mut state,
                event(pb::ConferenceAttendanceKind::MediaReady, 3, 3_000)
            )
            .is_err()
        );
        apply_attendance_observation(
            &mut state,
            event(pb::ConferenceAttendanceKind::Left, 4, 4_000),
        )
        .expect("left");
        assert!(
            apply_attendance_observation(
                &mut state,
                event(pb::ConferenceAttendanceKind::MediaReady, 5, 5_000)
            )
            .is_err()
        );
        let result = finalize_attendance(b"attendance-attendee", state, 10_000, |_| {
            panic!("closed session must not require live evidence")
        })
        .expect("projection");
        assert_eq!(result.total_connected_seconds, 3);
        assert_eq!(result.media_ready_count, 1);
        assert_eq!(result.reconnect_count, 1);
        assert!(!result.connected);
    }

    #[test]
    fn prepare_runtime_admits_principal_but_defers_endpoint_mls_device_leaf() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        store
            .persist_universal_conference_profile(&conference())
            .expect("conference profile");

        let owner = principal("owner-runtime");
        let attendee = principal("attendee-runtime");
        seed_participant(
            &store,
            owner.clone(),
            "identity-owner-runtime",
            "device-owner-runtime",
            b"external-owner",
            ConferenceParticipantRole::Owner,
        );
        seed_participant(
            &store,
            attendee.clone(),
            "identity-attendee-runtime",
            "device-attendee-runtime",
            b"external-attendee",
            ConferenceParticipantRole::Attendee,
        );

        let input = PrepareConferenceRuntimeInput {
            scope: scope(),
            conference_id: conference().conference_id,
            integration_id: conference().integration_id,
            idempotency_key: "prepare-runtime".to_owned(),
        };
        let payload = b"prepare-runtime-payload".to_vec();

        let first =
            prepare_conference_runtime(&store, &input, payload.clone()).expect("first prepare");
        assert!(first.group_ready);
        assert!(first.call_ready);
        assert_eq!(first.admitted_participant_count, 2);

        let group = store
            .group(&scope(), &conference().conference_id)
            .expect("group read")
            .expect("group");
        assert_eq!(
            group.crypto_state.capability_id.as_deref(),
            Some(GROUP_MLS_CAPABILITY)
        );
        assert!(group.crypto_state.state_ref.is_some());

        let owner_membership = store
            .group_membership(&scope(), &conference().conference_id, &owner)
            .expect("owner membership read")
            .expect("owner membership");
        assert_eq!(owner_membership.state, GroupMemberState::Active);
        let attendee_membership = store
            .group_membership(&scope(), &conference().conference_id, &attendee)
            .expect("attendee membership read")
            .expect("attendee principal membership");
        assert_eq!(attendee_membership.state, GroupMemberState::Active);
        assert!(
            store
                .mls_bootstrap_for_device(
                    &scope(),
                    &conference().conference_id,
                    &ucr_model::DeviceId::from_opaque(oid("device-attendee-runtime")),
                )
                .expect("attendee MLS bootstrap read")
                .is_none(),
            "principal admission must not create server-owned endpoint MLS bootstrap material"
        );

        let calls = store
            .calls_for_group(&scope(), &conference().conference_id, 8)
            .expect("calls");
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert!(call.participants.iter().any(|participant| {
            participant.principal == owner
                && participant.state == ucr_model::CallParticipantState::Accepted
                && participant.left_revision.is_none()
        }));
        assert!(call.participants.iter().any(|participant| {
            participant.principal == attendee
                && participant.state == ucr_model::CallParticipantState::Invited
                && participant.left_revision.is_none()
        }));
        let group_revision = group.revision;
        let call_id = call.call_id.clone();

        let repeated =
            prepare_conference_runtime(&store, &input, payload).expect("repeated prepare");
        assert!(repeated.group_ready);
        assert!(repeated.call_ready);
        assert_eq!(repeated.admitted_participant_count, 2);
        assert_eq!(
            store
                .group(&scope(), &conference().conference_id)
                .expect("group retry read")
                .expect("group retry")
                .revision,
            group_revision
        );
        let repeated_calls = store
            .calls_for_group(&scope(), &conference().conference_id, 8)
            .expect("calls after retry");
        assert_eq!(repeated_calls.len(), 1);
        assert_eq!(repeated_calls[0].call_id, call_id);
    }

    #[test]
    fn active_call_projection_ignores_more_than_sixty_four_terminated_calls() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        store
            .persist_universal_conference_profile(&conference())
            .expect("conference profile");

        let owner = principal("history-owner");
        let attendee = principal("history-attendee");
        seed_participant(
            &store,
            owner.clone(),
            "history-owner-identity",
            "history-owner-device",
            b"history-owner-external",
            ConferenceParticipantRole::Owner,
        );
        seed_participant(
            &store,
            attendee.clone(),
            "history-attendee-identity",
            "history-attendee-device",
            b"history-attendee-external",
            ConferenceParticipantRole::Attendee,
        );

        prepare_conference_runtime(
            &store,
            &PrepareConferenceRuntimeInput {
                scope: scope(),
                conference_id: conference().conference_id,
                integration_id: conference().integration_id,
                idempotency_key: "history-prepare".to_owned(),
            },
            b"history-prepare-payload".to_vec(),
        )
        .expect("prepare runtime");

        let group = store
            .group(&scope(), &conference().conference_id)
            .expect("group read")
            .expect("group");
        let owner_actor = ScopedPrincipal {
            scope: scope(),
            principal: owner.clone(),
        };
        let initial = store
            .active_calls_for_group(&scope(), &conference().conference_id, 2)
            .expect("initial active calls")
            .into_iter()
            .next()
            .expect("initial call");
        terminate_call(
            &store,
            &owner_actor,
            &initial,
            EventId::from_opaque(oid("history-end-initial")),
        );

        for index in 0..64_u32 {
            let call = history_call(
                group.conversation.clone(),
                CallId::from_opaque(oid(&format!("history-call-{index:03}"))),
                &owner,
                &attendee,
            );
            store
                .create_call(&owner_actor, &call)
                .expect("history call");
            terminate_call(
                &store,
                &owner_actor,
                &call,
                EventId::from_opaque(oid(&format!("history-end-{index:03}"))),
            );
        }

        let active_call_id = CallId::from_opaque(oid("zz-live-call"));
        let active_call = history_call(
            group.conversation,
            active_call_id.clone(),
            &owner,
            &attendee,
        );
        store
            .create_call(&owner_actor, &active_call)
            .expect("live call");

        assert_eq!(
            store
                .calls_for_group(&scope(), &conference().conference_id, 64)
                .expect("bounded history")
                .len(),
            64
        );
        let active = store
            .active_calls_for_group(&scope(), &conference().conference_id, 2)
            .expect("active projection");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].call_id, active_call_id);
        assert_eq!(
            resolve_join_call(&store, &scope(), &conference().conference_id, &attendee,)
                .expect("join resolves current call"),
            active_call_id
        );
    }

    #[test]
    fn first_party_room_join_requires_active_call_and_accepted_non_departed_member() {
        let owner = principal("room-join-owner");
        let attendee = principal("room-join-attendee");
        let conversation = ucr_model::ConversationRef {
            conversation_id: ucr_model::ConversationId::from_opaque(oid("room-join-conversation")),
            kind: ucr_model::ConversationKind::PrivateGroup,
        };
        let mut call = history_call(
            conversation,
            CallId::from_opaque(oid("room-join-call")),
            &owner,
            &attendee,
        );

        assert!(super::validate_first_party_room_call_member(&call, &owner, &attendee).is_err());
        call.signalling_state = CallSignallingState::Active;
        assert!(
            super::validate_first_party_room_call_member(&call, &owner, &attendee).is_err(),
            "an active Call does not admit an unaccepted attendee"
        );
        call.participants[1].state = CallParticipantState::Accepted;
        assert!(super::validate_first_party_room_call_member(&call, &owner, &attendee).is_ok());
        call.participants[1].left_revision = Some(2);
        assert!(
            super::validate_first_party_room_call_member(&call, &owner, &attendee).is_err(),
            "a departed attendee cannot renew a signed Join"
        );
        assert!(
            super::validate_first_party_room_call_member(
                &call,
                &owner,
                &principal("room-outsider")
            )
            .is_err(),
            "an unrelated Person cannot receive the Room Join"
        );
    }

    #[test]
    fn active_device_projection_ignores_sixty_four_revoked_devices() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        store
            .persist_universal_conference_profile(&conference())
            .expect("conference profile");

        let participant = principal("device-history-participant");
        let identity_id = IdentityId::from_opaque(oid("device-history-identity"));
        seed_participant(
            &store,
            participant.clone(),
            "device-history-identity",
            "zz-active-device",
            b"device-history-external",
            ConferenceParticipantRole::Attendee,
        );

        for index in 0..64_u32 {
            store
                .register_device(
                    &scope(),
                    &DeviceDescriptor {
                        device_id: ucr_model::DeviceId::from_opaque(oid(&format!(
                            "aa-revoked-{index:03}"
                        ))),
                        identity_id: identity_id.clone(),
                        state: DeviceLifecycleState::Revoked,
                    },
                )
                .expect("revoked history device");
        }

        assert_eq!(
            store
                .devices_for_identity(&scope(), &identity_id, 64)
                .expect("bounded device history")
                .len(),
            64
        );
        let active = store
            .active_devices_for_identity(&scope(), &identity_id, 2)
            .expect("active devices");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].device_id.as_opaque().as_str(), "zz-active-device");
        assert_eq!(
            resolve_join_device(&store, &scope(), &participant)
                .expect("join resolves active device")
                .as_opaque()
                .as_str(),
            "zz-active-device"
        );
    }

    #[test]
    fn conference_lifecycle_events_survive_sqlite_restart() {
        let db = TestDb::new();
        let started_command = CommandId::from_opaque(oid("lifecycle-start-command"));
        let ended_command = CommandId::from_opaque(oid("lifecycle-end-command"));
        {
            let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
            let initial = conference();
            store
                .persist_universal_conference_profile(&initial)
                .expect("conference profile");

            let started = lifecycle_event(
                &initial,
                UniversalConferenceLifecycle::Live,
                &started_command,
                "lifecycle-start-key",
                Some(1_500_000),
            )
            .expect("build started event")
            .expect("started event");
            let live = store
                .transition_universal_conference_with_event(
                    &scope(),
                    &initial.conference_id,
                    initial.revision,
                    UniversalConferenceLifecycle::Live,
                    initial.entry_open,
                    Some(&started),
                )
                .expect("atomic live transition");
            assert_eq!(live.lifecycle, UniversalConferenceLifecycle::Live);
            assert_eq!(live.revision, 2);

            let ending = store
                .transition_universal_conference_with_event(
                    &scope(),
                    &live.conference_id,
                    live.revision,
                    UniversalConferenceLifecycle::Ending,
                    live.entry_open,
                    None,
                )
                .expect("ending transition");
            let ended_event = lifecycle_event(
                &ending,
                UniversalConferenceLifecycle::Ended,
                &ended_command,
                "lifecycle-end-key",
                Some(2_000_000),
            )
            .expect("build ended event")
            .expect("ended event");
            let ended = store
                .transition_universal_conference_with_event(
                    &scope(),
                    &ending.conference_id,
                    ending.revision,
                    UniversalConferenceLifecycle::Ended,
                    ending.entry_open,
                    Some(&ended_event),
                )
                .expect("atomic ended transition");
            assert_eq!(ended.lifecycle, UniversalConferenceLifecycle::Ended);
            assert_eq!(ended.revision, 4);
        }

        let reopened = SqliteLocalStore::open(&db.0).expect("reopen sqlite store");
        let persisted = reopened
            .universal_conference_profile(&scope(), &conference().conference_id)
            .expect("conference read")
            .expect("conference");
        assert_eq!(persisted.lifecycle, UniversalConferenceLifecycle::Ended);
        assert_eq!(persisted.revision, 4);
        let events = reopened
            .events_for_types(
                &scope(),
                &["ucr.conference.started", "ucr.conference.ended"],
                8,
            )
            .expect("lifecycle events after restart");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, "ucr.conference.started");
        assert_eq!(events[1].event_type, "ucr.conference.ended");
    }

    #[test]
    fn conference_lifecycle_event_conflict_rolls_back_sqlite_transition() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open rollback sqlite store");
        let initial = conference();
        store
            .persist_universal_conference_profile(&initial)
            .expect("rollback conference profile");
        let started_command = CommandId::from_opaque(oid("lifecycle-start-command"));
        let expected = lifecycle_event(
            &initial,
            UniversalConferenceLifecycle::Live,
            &started_command,
            "lifecycle-start-key",
            Some(1_500_000),
        )
        .expect("build expected event")
        .expect("expected event");
        let mut conflicting = expected.clone();
        conflicting.payload = b"conflicting-lifecycle-payload".to_vec();
        store
            .append_event(&conflicting)
            .expect("seed conflicting event id");
        assert_eq!(
            store.transition_universal_conference_with_event(
                &scope(),
                &initial.conference_id,
                initial.revision,
                UniversalConferenceLifecycle::Live,
                initial.entry_open,
                Some(&expected),
            ),
            Err(ucr_core::DurableStoreError::Conflict)
        );
        let unchanged = store
            .universal_conference_profile(&scope(), &initial.conference_id)
            .expect("rollback profile read")
            .expect("rollback profile");
        assert_eq!(unchanged.lifecycle, UniversalConferenceLifecycle::Waiting);
        assert_eq!(unchanged.revision, 1);
    }

    #[test]
    fn person_principal_resolution_ignores_unrelated_principal_history() {
        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("open sqlite store");
        let identity_id = IdentityId::from_opaque(oid("principal-history-identity"));
        store
            .persist_identity(&IdentityRecord {
                scope: scope(),
                identity_id: identity_id.clone(),
                ownership: IdentityOwnership::PlatformManaged,
                evidence: IdentityEvidence::Unverified,
                expires_at_unix_ms: None,
            })
            .expect("identity");

        for index in 0..16_u32 {
            store
                .persist_principal_identity_binding(&PrincipalIdentityBinding {
                    scope: scope(),
                    principal: PrincipalRef {
                        principal_id: PrincipalId::from_opaque(oid(&format!(
                            "organization-history-{index:03}"
                        ))),
                        kind: PrincipalKind::Organization,
                    },
                    identity_id: identity_id.clone(),
                })
                .expect("organization binding");
        }

        let resolved = resolve_person_principal(
            &store,
            &scope(),
            &identity_id,
            &CommandId::from_opaque(oid("principal-history-command")),
        )
        .expect("person principal resolution");
        assert_eq!(resolved.kind, PrincipalKind::Person);

        let repeated = resolve_person_principal(
            &store,
            &scope(),
            &identity_id,
            &CommandId::from_opaque(oid("principal-history-command-2")),
        )
        .expect("person principal retry");
        assert_eq!(repeated, resolved);
    }

    #[test]
    fn first_party_room_join_rejects_public_history_and_external_bridge_groups() {
        use ucr_model::{
            ConversationId, ConversationKind, ConversationRef, DeliveryPolicy, GroupBridgeMapping,
            GroupCryptoState, GroupHistoryPolicy, GroupMediaState, GroupOwnership, GroupRecord,
            PublicGroupDiscovery, PublicGroupJoinPolicy, PublicGroupPolicy,
        };

        let db = TestDb::new();
        let store = SqliteLocalStore::open(&db.0).expect("canonical SQLite store");
        let scope = scope();
        let room_id = ucr_model::GroupId::from_opaque(oid("fp-room-policy-fence"));
        let owner = PrincipalRef {
            principal_id: PrincipalId::from_opaque(oid("fp-room-policy-owner")),
            kind: PrincipalKind::Person,
        };
        let group = GroupRecord {
            scope: scope.clone(),
            group_id: room_id.clone(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(oid("fp-room-policy-conversation")),
                kind: ConversationKind::PrivateGroup,
            },
            ownership: GroupOwnership::PersonOwned(owner.clone()),
            history_policy: GroupHistoryPolicy::NoHistory,
            delivery_policy: DeliveryPolicy::NoExternalBridge,
            crypto_state: GroupCryptoState {
                capability_id: Some(GROUP_MLS_CAPABILITY.to_owned()),
                epoch: 1,
                state_ref: Some(oid("fp-room-policy-state")),
            },
            public_policy: None,
            media_state: GroupMediaState::Idle,
            bridge_mappings: Vec::new(),
            replication_generation: 0,
            revision: 1,
        };

        assert!(
            super::validate_first_party_room_group_owner(&store, &scope, &room_id, &owner, &group)
                .is_ok()
        );

        let mut public = group.clone();
        public.public_policy = Some(PublicGroupPolicy {
            join_policy: PublicGroupJoinPolicy::InviteOnly,
            discovery: PublicGroupDiscovery::Unlisted,
            indexed: false,
        });
        assert!(
            super::validate_first_party_room_group_owner(&store, &scope, &room_id, &owner, &public)
                .is_err()
        );

        let mut historical = group.clone();
        historical.history_policy = GroupHistoryPolicy::FullHistory;
        assert!(
            super::validate_first_party_room_group_owner(
                &store,
                &scope,
                &room_id,
                &owner,
                &historical
            )
            .is_err()
        );

        let mut bridged = group.clone();
        bridged.bridge_mappings.push(GroupBridgeMapping {
            integration_id: IntegrationId::from_opaque(oid("fp-room-external-bridge")),
            external_group_id: b"external-room".to_vec(),
        });
        assert!(
            super::validate_first_party_room_group_owner(
                &store, &scope, &room_id, &owner, &bridged
            )
            .is_err()
        );

        let mut externally_delivered = group;
        externally_delivered.delivery_policy = DeliveryPolicy::BestEffort;
        assert!(
            super::validate_first_party_room_group_owner(
                &store,
                &scope,
                &room_id,
                &owner,
                &externally_delivered
            )
            .is_err()
        );
    }

    #[test]
    fn first_party_room_group_roster_rejects_unenrolled_active_leaves() {
        use ucr_model::{GroupMemberState, GroupMembership, GroupPermission, GroupRole};

        let room = conference();
        let participant = |id: &str, role| {
            let principal = principal(id);
            let (
                audio_muted,
                camera_allowed,
                publish_audio_allowed,
                publish_video_allowed,
                screen_share_allowed,
            ) = super::participant_defaults(UniversalConferenceMode::Webinar, role);
            UniversalConferenceParticipantProfile {
                scope: scope(),
                conference_id: room.conference_id.clone(),
                integration_id: room.integration_id.clone(),
                external_user_id: id.as_bytes().to_vec(),
                participant: principal,
                role,
                audio_muted,
                camera_allowed,
                publish_audio_allowed,
                publish_video_allowed,
                screen_share_allowed,
                active: true,
                revision: 1,
            }
        };
        let membership = |id: &str, role: GroupRole, state: GroupMemberState| GroupMembership {
            scope: scope(),
            group_id: room.conference_id.clone(),
            member: principal(id),
            role,
            permissions: Vec::<GroupPermission>::new(),
            state,
            joined_revision: 1,
            removed_revision: (state == GroupMemberState::Removed).then_some(2),
            history_floor_logical_order: 0,
        };
        let participants = vec![
            participant("room-roster-owner", ConferenceParticipantRole::Owner),
            participant("room-roster-attendee", ConferenceParticipantRole::Attendee),
        ];
        let exact = vec![
            membership(
                "room-roster-owner",
                GroupRole::Owner,
                GroupMemberState::Active,
            ),
            membership(
                "room-roster-attendee",
                GroupRole::Member,
                GroupMemberState::Active,
            ),
        ];
        assert!(super::first_party_room_group_roster_matches(
            &exact,
            &participants
        ));

        let mut outsider = exact.clone();
        outsider.push(membership(
            "room-roster-outsider",
            GroupRole::Member,
            GroupMemberState::Active,
        ));
        assert!(!super::first_party_room_group_roster_matches(
            &outsider,
            &participants
        ));

        let missing = vec![exact[0].clone()];
        assert!(!super::first_party_room_group_roster_matches(
            &missing,
            &participants
        ));

        let mut wrong_role = exact.clone();
        wrong_role[1].role = GroupRole::Admin;
        assert!(!super::first_party_room_group_roster_matches(
            &wrong_role,
            &participants
        ));

        let mut removed_history = exact;
        removed_history.push(membership(
            "room-roster-former",
            GroupRole::Member,
            GroupMemberState::Removed,
        ));
        assert!(super::first_party_room_group_roster_matches(
            &removed_history,
            &participants
        ));
    }
}

#[cfg(test)]
mod first_party_room_permission_tests {
    use super::first_party_room_call_permissions;
    use ucr_protocol::{
        AUDIO_RECEIVE_PERMISSION, AUDIO_SEND_PERMISSION, CALL_OBSERVE_PERMISSION,
        CONFERENCE_SUBSCRIBE_PERMISSION, SCREEN_SHARE_SEND_PERMISSION, VIDEO_RECEIVE_PERMISSION,
        VIDEO_SEND_PERMISSION,
    };

    #[test]
    fn room_speaker_and_attendee_permissions_are_minimal_and_role_bound() {
        assert_eq!(
            first_party_room_call_permissions(true, true, true),
            vec![
                CALL_OBSERVE_PERMISSION,
                CONFERENCE_SUBSCRIBE_PERMISSION,
                AUDIO_RECEIVE_PERMISSION,
                VIDEO_RECEIVE_PERMISSION,
                AUDIO_SEND_PERMISSION,
                VIDEO_SEND_PERMISSION,
                SCREEN_SHARE_SEND_PERMISSION,
            ]
        );
        assert_eq!(
            first_party_room_call_permissions(false, false, false),
            vec![
                CALL_OBSERVE_PERMISSION,
                CONFERENCE_SUBSCRIBE_PERMISSION,
                AUDIO_RECEIVE_PERMISSION,
                VIDEO_RECEIVE_PERMISSION,
            ]
        );
    }
}
