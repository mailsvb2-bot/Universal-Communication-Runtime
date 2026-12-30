use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use prost::Message as _;
use tokio_stream::{Stream, StreamExt, wrappers::ReceiverStream};
use tonic::{Request, Response, Status, metadata::MetadataMap};
use ucr_conference::{
    ConferenceError, ConferenceRuntime, ConferenceRuntimeState, PreparedConferenceCapabilities,
};
use ucr_core::{
    AuthorizationEvaluator, CallStore, ConferenceJoinGrantStore, DeviceLifecycleStore,
    DurableStoreError, EventJournalStore, GroupMessageStore, GroupStore, IdentityDeviceLookupStore,
    MAX_ACTIVE_RECORDINGS_PER_CALL, PrincipalIdentityBindingStore, RecordingStore,
    ServiceQuotaStore, TrustedSigningKeyStore, UniversalConferenceStore,
    recording_allows_realtime_participant,
};
use ucr_crypto::TrustedSigningKeyResolver;
use ucr_group_mls::{
    EndpointMlsCommittedDevicePairStore, GroupMlsAtomicStore, GroupMlsBootstrapStore,
    GroupMlsServerCustodyProbe, GroupMlsStoreError, MAX_MLS_KEY_PACKAGE_BYTES, MlsDeviceAdmission,
    MlsDeviceBootstrap,
};
use ucr_media_e2ee::PreparedGroupMediaE2eeCapabilities;
use ucr_model::{
    ActorId, ActorKind, ActorRef, AdaptiveMediaDecision, AdaptiveMediaPressure, AdaptiveMediaStage,
    AdaptiveMediaTelemetry, CallId, CallParticipantState, CallSignal, CallSignalKind,
    CallSignallingState, ConferenceJoinGrantRecord, ConferenceJoinGrantUsePolicy,
    ConferenceMediaSubscription, ConferenceParticipantRole, ConferenceSubscriptionSet,
    CorrelationContext, CryptoSuite, DeferredMediaFallback, DeliveryState, DeviceId,
    DeviceLifecycleState, DeviceRef, EncryptedGroupMediaFrame, EventEnvelope, EventId, GroupId,
    GroupMediaFrameHeader, GroupMediaSourceSignature, GroupOwnership, IceServerConfig, KeyId,
    MediaKind, MediaThermalState, MessageEnvelope, MessageId, OpaqueId, OriginRef, PrincipalId,
    PrincipalKind, ScopedPrincipal, SessionId, SfuForwardEnvelope, SfuForwardTarget, TenantScope,
    UniversalConferenceLifecycle, VideoSourceKind, WebRtcIceCandidate, WebRtcSdpType,
    WebRtcSessionDescription,
};
use ucr_protocol::{
    CanonicalError, CanonicalErrorCode, GROUP_MEDIA_FRAME_HEADER_V1, GROUP_MEDIA_FRAME_HEADER_V2,
    MAX_IDEMPOTENCY_KEY_LEN, RUNTIME_ENVELOPE_SCHEMA_V1, acknowledgement_for, canonical_event,
    encode_sfu_forward_envelope,
};
use ucr_realtime::{
    AttendanceTransition, AttendanceTransitionKind, JoinTokenError, JoinTokenIssuer,
    RealtimeJoinOutcome, RealtimeRegistryError, RealtimeSessionClaims, RealtimeSessionRegistry,
};
use ucr_sfu::{
    PreparedSfuCapabilities, PreparedSfuForward, SfuForwardOutcome, SfuForwardSink,
    SfuForwardSinkError, SfuValidatedForwardBatch, SfuValidatedSourceFrame,
    dispatch_validated_forward_batch_at_revision,
};
use ucr_webrtc::{
    PreparedWebRtcProvider, WebRtcProvider, WebRtcProviderError, WebRtcSessionConfigFactory,
};

use super::{
    GRPC_MAX_DECODING_MESSAGE_SIZE, GRPC_MAX_ENCODING_MESSAGE_SIZE, decode_opaque,
    decode_principal_ref, decode_scope, invalid_argument, pb, pb_acknowledgement, pb_actor_ref,
    pb_crypto_suite, pb_error, pb_opaque, pb_principal_ref, pb_scope,
};

// One provider-close execution path for terminal Leave and retry sweeps.
// A timeout bounds the caller's wait, NOT physical provider shutdown. The
// canonical pending-close queue is acknowledged only after a confirmed close.
// Keep a timed-out blocking attempt registered until it actually returns so
// retry sweeps cannot spawn unbounded overlapping closes for one Session.
const WEBRTC_PROVIDER_CLOSE_WAIT: Duration = Duration::from_secs(3);

struct PendingWebRtcCloseGuard {
    session_id: SessionId,
    in_flight: Arc<Mutex<HashSet<SessionId>>>,
}

impl Drop for PendingWebRtcCloseGuard {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.in_flight.lock() {
            pending.remove(&self.session_id);
        }
    }
}

async fn close_pending_webrtc_provider(
    provider: Arc<dyn WebRtcProvider>,
    session_id: SessionId,
    in_flight: Arc<Mutex<HashSet<SessionId>>>,
) -> Result<(), CanonicalError> {
    {
        let mut pending = in_flight
            .lock()
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?;
        if !pending.insert(session_id.clone()) {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
    }
    let guard = PendingWebRtcCloseGuard {
        session_id: session_id.clone(),
        in_flight,
    };
    let close = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        provider.close_session(&session_id)
    });
    match tokio::time::timeout(WEBRTC_PROVIDER_CLOSE_WAIT, close).await {
        Ok(Ok(Ok(()) | Err(WebRtcProviderError::SessionUnavailable))) => Ok(()),
        Ok(Ok(Err(error))) => Err(map_webrtc_provider_error(error)),
        Ok(Err(_)) => Err(CanonicalError::new(CanonicalErrorCode::Internal)),
        Err(_) => Err(CanonicalError::new(
            CanonicalErrorCode::TemporarilyUnavailable,
        )),
    }
}

// The blocking WebRTC worker, not the request future, owns the Join/Leave
// lifecycle gate. If a client disconnects while create/restart is blocked,
// cancelling the request cannot release the gate before the provider finishes.
// A concurrent Leave therefore waits and closes the completed provider peer.
async fn run_webrtc_lifecycle_operation<T: Send + 'static>(
    guard: tokio::sync::OwnedMutexGuard<()>,
    operation: impl FnOnce() -> Result<T, WebRtcProviderError> + Send + 'static,
) -> Result<T, CanonicalError> {
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        operation()
    })
    .await
    .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?
    .map_err(map_webrtc_provider_error)
}

// The blocking worker also owns the final canonical authority check and any
// provider rollback. Cancellation of the gRPC request must not skip that check,
// nor release the Join/Leave gate before a stale peer is closed or queued.
async fn run_webrtc_lifecycle_operation_with_recheck<T: Send + 'static>(
    guard: tokio::sync::OwnedMutexGuard<()>,
    operation: impl FnOnce() -> Result<T, WebRtcProviderError> + Send + 'static,
    recheck: impl FnOnce() -> Result<(), CanonicalError> + Send + 'static,
) -> Result<T, CanonicalError> {
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        // A provider may create or mutate a peer before reporting an error
        // (for example, an ICE restart can succeed before offer-id lookup
        // fails). Recheck canonical authority even on that error path, so a
        // concurrent cross-process revoke still closes the partial peer.
        let result = operation().map_err(map_webrtc_provider_error);
        recheck()?;
        result
    })
    .await
    .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?
}

pub const REALTIME_AUTHORIZATION_METADATA_KEY: &str = "authorization";
const REALTIME_BEARER_PREFIX: &str = "Bearer ";
const REALTIME_HEARTBEAT_INTERVAL_MS: u64 = 15_000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RealtimeCleanupSweep {
    pub inspected_calls: usize,
    pub closed_calls: usize,
    pub sessions_reaped: usize,
    pub ephemeral_entries_removed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeCallCleanupDecision {
    Keep,
    Cleanup,
}

#[derive(Debug)]
struct BandwidthQuotaSink<'a> {
    inner: &'a dyn SfuForwardSink,
    registry: &'a RealtimeSessionRegistry,
    owner: ScopedPrincipal,
    max_aggregate_bandwidth_bps: u64,
    wire_bytes: usize,
    now_unix_ms: i64,
    quota_error: Mutex<Option<RealtimeRegistryError>>,
}

impl BandwidthQuotaSink<'_> {
    fn quota_error(&self) -> Result<Option<RealtimeRegistryError>, CanonicalError> {
        self.quota_error
            .lock()
            .map(|error| *error)
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))
    }
}

impl BandwidthQuotaSink<'_> {
    fn charge(&self) -> Result<(), SfuForwardSinkError> {
        if let Err(error) = self.registry.charge_aggregate_bandwidth(
            &self.owner,
            self.max_aggregate_bandwidth_bps,
            self.wire_bytes,
            self.now_unix_ms,
        ) {
            if let Ok(mut quota_error) = self.quota_error.lock() {
                *quota_error = Some(error);
            }
            return Err(SfuForwardSinkError::Rejected);
        }
        Ok(())
    }
}

impl SfuForwardSink for BandwidthQuotaSink<'_> {
    fn forward_encrypted(
        &self,
        target: &SfuForwardTarget,
        envelope: &SfuForwardEnvelope,
    ) -> Result<(), SfuForwardSinkError> {
        self.charge()?;
        self.inner.forward_encrypted(target, envelope)
    }

    fn prepare_forward<'a>(
        &'a self,
        target: &'a SfuForwardTarget,
        envelope: &'a SfuForwardEnvelope,
    ) -> PreparedSfuForward<'a> {
        let accept = self.inner.prepare_forward(target, envelope);
        Box::new(move || {
            self.charge()?;
            accept()
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EffectiveRealtimeMediaPolicy {
    publish_audio_allowed: bool,
    publish_camera_allowed: bool,
    screen_share_allowed: bool,
}

#[derive(Clone)]
pub struct RealtimeWebRtcDependencies {
    provider: Arc<dyn WebRtcProvider>,
    config: Arc<WebRtcSessionConfigFactory>,
}

impl RealtimeWebRtcDependencies {
    #[must_use]
    pub fn new(provider: Arc<dyn WebRtcProvider>, config: Arc<WebRtcSessionConfigFactory>) -> Self {
        Self { provider, config }
    }

    #[must_use]
    pub fn prepared() -> Self {
        Self::new(
            Arc::new(PreparedWebRtcProvider),
            Arc::new(WebRtcSessionConfigFactory::default()),
        )
    }
}

impl fmt::Debug for RealtimeWebRtcDependencies {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealtimeWebRtcDependencies")
            .field("provider", &self.provider)
            .field("config", &self.config)
            .finish()
    }
}

/// Observer for one canonical source-authenticated encrypted media frame.
///
/// The observer runs after Conference/SFU source validation and before subscriber fan-out. It
/// receives ciphertext only and is intentionally independent from recipient selection so recording
/// or composition infrastructure cannot silently miss frames when there are no live subscribers.
pub trait RealtimeValidatedMediaObserver: fmt::Debug + Send + Sync {
    /// Observes one validated source frame without mutating its authenticated fields.
    ///
    /// # Errors
    /// Returns a canonical infrastructure/policy error. Failure prevents routing the frame so a
    /// configured mandatory observer cannot silently lose media while live delivery continues.
    fn observe_validated_media(
        &self,
        frame: &SfuValidatedSourceFrame,
    ) -> Result<(), CanonicalError>;
}

pub trait RealtimeMlsAdmissionStore:
    GroupStore
    + EndpointMlsCommittedDevicePairStore
    + GroupMlsAtomicStore
    + GroupMlsBootstrapStore
    + GroupMlsServerCustodyProbe
    + PrincipalIdentityBindingStore
    + IdentityDeviceLookupStore
    + Send
    + Sync
{
}

impl<T> RealtimeMlsAdmissionStore for T where
    T: GroupStore
        + EndpointMlsCommittedDevicePairStore
        + GroupMlsAtomicStore
        + GroupMlsBootstrapStore
        + GroupMlsServerCustodyProbe
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + Send
        + Sync
{
}

#[tonic::async_trait]
pub trait RealtimeSfuMediaRouter: fmt::Debug + Send + Sync {
    /// Forwards one already-canonicalized encrypted SFU batch through the configured horizontal
    /// data plane and returns only concrete destination-ingress acceptance.
    ///
    /// Implementations must not reinterpret participant authority or mutate the validated batch.
    async fn forward_validated_batch(
        &self,
        batch: &SfuValidatedForwardBatch,
    ) -> Result<SfuForwardOutcome, CanonicalError>;
}

#[tonic::async_trait]
pub trait RealtimeSfuPlacementLifecycle: Send + Sync {
    /// Ensures that the canonical Call has one sticky horizontal-SFU placement.
    ///
    /// Implementations must be idempotent for repeated joins/reconnects of the same Call.
    async fn ensure_call_placement(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
    ) -> Result<(), CanonicalError>;

    /// Releases the canonical Call placement when its final realtime session has left.
    ///
    /// Implementations must tolerate an already-absent placement so rollback/cleanup is idempotent.
    async fn release_call_placement(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
    ) -> Result<(), CanonicalError>;
}

/// Queues a Call for the placement sweep if admission is dropped mid-placement.
struct PlacementCancelGuard<'a> {
    registry: &'a RealtimeSessionRegistry,
    scope: &'a TenantScope,
    call_id: &'a CallId,
    armed: bool,
}

impl Drop for PlacementCancelGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self
                .registry
                .queue_call_cleanup_candidate(self.scope, self.call_id);
        }
    }
}

/// Lock stripes for the per-Call Join/Leave/peer-lifecycle gate.
const SFU_PLACEMENT_LOCK_STRIPES: usize = 64;

fn sfu_placement_stripe(scope: &TenantScope, call_id: &CallId) -> usize {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    scope.tenant_id.hash(&mut hasher);
    scope.namespace_id.hash(&mut hasher);
    call_id.hash(&mut hasher);
    // Truncation is intended: only the stripe index is needed.
    #[allow(clippy::cast_possible_truncation)]
    let index = hasher.finish() as usize;
    index % SFU_PLACEMENT_LOCK_STRIPES
}

use crate::attendance_handoff::{AttendanceHandoff, AttendanceTarget};

pub struct GrpcRealtimeService<C, A, S> {
    clock: Arc<C>,
    authorization: Arc<A>,
    store: Arc<S>,
    join_issuer: Arc<JoinTokenIssuer>,
    registry: Arc<RealtimeSessionRegistry>,
    conference_state: Arc<ConferenceRuntimeState>,
    webrtc_provider: Arc<dyn WebRtcProvider>,
    webrtc_config: Arc<WebRtcSessionConfigFactory>,
    webrtc_close_in_flight: Arc<Mutex<HashSet<SessionId>>>,
    sfu_placement_lifecycle: Option<Arc<dyn RealtimeSfuPlacementLifecycle>>,
    sfu_media_router: Option<Arc<dyn RealtimeSfuMediaRouter>>,
    validated_media_observer: Option<Arc<dyn RealtimeValidatedMediaObserver>>,
    mls_bootstrap_store: Option<Arc<dyn GroupMlsBootstrapStore + Send + Sync>>,
    mls_admission_store: Option<Arc<dyn RealtimeMlsAdmissionStore>>,
    sfu_placement_transition: Arc<[Arc<tokio::sync::Mutex<()>>]>,
    attendance_handoff: Arc<AttendanceHandoff>,
}

impl<C, A, S> GrpcRealtimeService<C, A, S> {
    #[must_use]
    pub fn new(
        clock: Arc<C>,
        authorization: Arc<A>,
        store: Arc<S>,
        join_issuer: Arc<JoinTokenIssuer>,
        registry: Arc<RealtimeSessionRegistry>,
        conference_state: Arc<ConferenceRuntimeState>,
    ) -> Self {
        Self::with_webrtc(
            clock,
            authorization,
            store,
            join_issuer,
            registry,
            conference_state,
            RealtimeWebRtcDependencies::prepared(),
        )
    }

    #[must_use]
    pub fn with_webrtc(
        clock: Arc<C>,
        authorization: Arc<A>,
        store: Arc<S>,
        join_issuer: Arc<JoinTokenIssuer>,
        registry: Arc<RealtimeSessionRegistry>,
        conference_state: Arc<ConferenceRuntimeState>,
        webrtc: RealtimeWebRtcDependencies,
    ) -> Self {
        Self {
            clock,
            authorization,
            store,
            join_issuer,
            registry,
            conference_state,
            webrtc_provider: webrtc.provider,
            webrtc_config: webrtc.config,
            webrtc_close_in_flight: Arc::new(Mutex::new(HashSet::new())),
            sfu_placement_lifecycle: None,
            sfu_media_router: None,
            validated_media_observer: None,
            mls_bootstrap_store: None,
            mls_admission_store: None,
            sfu_placement_transition: (0..SFU_PLACEMENT_LOCK_STRIPES)
                .map(|_| Arc::new(tokio::sync::Mutex::new(())))
                .collect(),
            attendance_handoff: Arc::new(AttendanceHandoff::new()),
        }
    }

    #[must_use]
    pub fn with_sfu_placement_lifecycle(
        mut self,
        lifecycle: Arc<dyn RealtimeSfuPlacementLifecycle>,
    ) -> Self {
        self.sfu_placement_lifecycle = Some(lifecycle);
        self
    }

    #[must_use]
    pub fn with_sfu_media_router(mut self, router: Arc<dyn RealtimeSfuMediaRouter>) -> Self {
        self.sfu_media_router = Some(router);
        self
    }

    #[must_use]
    pub fn has_sfu_media_router(&self) -> bool {
        self.sfu_media_router.is_some()
    }

    #[must_use]
    pub fn with_validated_media_observer(
        mut self,
        observer: Arc<dyn RealtimeValidatedMediaObserver>,
    ) -> Self {
        self.validated_media_observer = Some(observer);
        self
    }

    #[must_use]
    pub fn with_mls_bootstrap_store<B>(mut self, store: Arc<B>) -> Self
    where
        B: GroupMlsBootstrapStore + Send + Sync + 'static,
    {
        self.mls_bootstrap_store = Some(store);
        self
    }

    #[must_use]
    pub fn with_mls_admission_store<B>(mut self, store: Arc<B>) -> Self
    where
        B: RealtimeMlsAdmissionStore + 'static,
    {
        self.mls_admission_store = Some(store);
        self
    }

    // Serialize Join, terminal Leave and grant revocation even when SFU
    // placement management is disabled. Otherwise old reusable grants can
    // reconnect between a Leave's generation check and its revocation.
    //
    // The gate is PER CALL (lock striping by scope+Call): every invariant it
    // protects (grant generation, placement, peer lifecycle) is owned by one
    // Call, so a slow provider operation in one Call no longer blocks Join or
    // Leave of every other Call on the node. Callers never hold two stripes
    // at once, so striping cannot deadlock; a hash collision only shares a gate.
    async fn sfu_placement_transition_guard(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.sfu_placement_transition[sfu_placement_stripe(scope, call_id)])
            .lock_owned()
            .await
    }

    // Requests whose coordinates fail to decode perform no transition; they
    // still pass a (shared) gate so their error ordering is unchanged.
    async fn sfu_placement_transition_guard_for<E>(
        &self,
        lookup: &Result<(TenantScope, CallId, SessionId), E>,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let index = lookup.as_ref().map_or(0, |(scope, call_id, _)| {
            sfu_placement_stripe(scope, call_id)
        });
        Arc::clone(&self.sfu_placement_transition[index])
            .lock_owned()
            .await
    }

    // The pending shutdown coordinates are retained until the provider confirms
    // closure. Leave, terminal Call cleanup and subsequent sweeps MUST share
    // this exact acknowledgement boundary; an error cannot discard a retry.
    async fn confirm_pending_webrtc_close(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
        session_id: &SessionId,
    ) -> Result<(), CanonicalError>
    where
        S: ConferenceJoinGrantStore,
    {
        close_pending_webrtc_provider(
            Arc::clone(&self.webrtc_provider),
            session_id.clone(),
            Arc::clone(&self.webrtc_close_in_flight),
        )
        .await?;
        self.acknowledge_pending_webrtc_close(scope, call_id, session_id)
    }

    fn acknowledge_pending_webrtc_close(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
        session_id: &SessionId,
    ) -> Result<(), CanonicalError>
    where
        S: ConferenceJoinGrantStore,
    {
        if call_id.as_opaque().as_str().starts_with("fp-m-")
            && let Some(record) = self
                .store
                .conference_join_grant(scope, session_id)
                .map_err(map_store_error)?
            && record.call_id == *call_id
            && !record.revoked
        {
            self.store
                .revoke_conference_join_grant(scope, session_id)
                .map_err(map_store_error)?;
        }
        self.registry
            .acknowledge_webrtc_close(scope, call_id, session_id)
            .map_err(map_registry_error)
    }

    async fn ensure_sfu_call_placement(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        if let Some(lifecycle) = &self.sfu_placement_lifecycle {
            lifecycle
                .ensure_call_placement(&claims.scope, &claims.call_id)
                .await?;
        }
        Ok(())
    }

    async fn release_sfu_call_placement_if_inactive(
        &self,
        claims: &RealtimeSessionClaims,
        now_unix_ms: i64,
    ) -> Result<(), CanonicalError> {
        self.release_sfu_call_placement_for_call_if_inactive(
            &claims.scope,
            &claims.call_id,
            now_unix_ms,
        )
        .await
    }

    fn has_pending_webrtc_close_for_call(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
    ) -> Result<bool, CanonicalError> {
        Ok(self
            .registry
            .pending_webrtc_closes()
            .map_err(map_registry_error)?
            .iter()
            .any(|(pending_scope, pending_call, _)| {
                pending_scope == scope && pending_call == call_id
            }))
    }

    async fn release_sfu_call_placement_for_call_if_inactive(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
        now_unix_ms: i64,
    ) -> Result<(), CanonicalError> {
        let active = self
            .registry
            .active_call_session_count_at(scope, call_id, now_unix_ms)
            .map_err(map_registry_error)?;
        let pending = self.has_pending_webrtc_close_for_call(scope, call_id)?;
        if active == 0
            && !pending
            && let Some(lifecycle) = &self.sfu_placement_lifecycle
        {
            lifecycle.release_call_placement(scope, call_id).await?;
            // The same Call may have a queued expiry/terminal cleanup.
            // A successful release is its acknowledgement as well: otherwise
            // the later expiry sweep can release the placement a second time.
            self.registry
                .acknowledge_expired_call_cleanup(scope, call_id)
                .map_err(map_registry_error)?;
        }
        Ok(())
    }

    // The existing durable Join grant is the only cross-process authority.
    // Recheck after an awaited placement operation: another process can
    // revoke this grant while placement is being provisioned. This narrows
    // that race, but is NOT an atomic cross-process revoke/Join fence.
    fn require_live_canonical_join_grant(
        &self,
        claims: &RealtimeSessionClaims,
        now_unix_ms: i64,
    ) -> Result<(), CanonicalError>
    where
        S: ConferenceJoinGrantStore,
    {
        if let Some(record) = self
            .store
            .conference_join_grant(&claims.scope, &claims.session_id)
            .map_err(map_store_error)?
        {
            require_durable_grant_matches_claims(&record, claims)?;
            if record.revoked {
                return Err(map_join_token_error(JoinTokenError::Revoked));
            }
            // A placement may await another process. Durable grant presence
            // is not sufficient if the signed lease has become time-invalid.
            if now_unix_ms < record.not_before_unix_ms {
                return Err(map_join_token_error(JoinTokenError::NotYetValid));
            }
            if now_unix_ms >= record.expires_at_unix_ms {
                return Err(map_join_token_error(JoinTokenError::Expired));
            }
        } else {
            if requires_durable_first_party_join(claims) {
                return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
            }
            self.join_issuer
                .validate_live_claims(claims, now_unix_ms)
                .map_err(map_join_token_error)?;
        }
        Ok(())
    }

    #[cfg(test)]
    async fn admit_realtime_session_with_sfu_placement(
        &self,
        claims: RealtimeSessionClaims,
        now_unix_ms: i64,
    ) -> Result<RealtimeJoinOutcome, CanonicalError>
    where
        S: ConferenceJoinGrantStore,
    {
        self.admit_realtime_session_with_sfu_placement_clocked(claims, now_unix_ms, || {
            Ok(now_unix_ms)
        })
        .await
    }

    async fn admit_realtime_session_with_sfu_placement_clocked(
        &self,
        claims: RealtimeSessionClaims,
        now_unix_ms: i64,
        fresh_now: impl Fn() -> Result<i64, CanonicalError>,
    ) -> Result<RealtimeJoinOutcome, CanonicalError>
    where
        S: ConferenceJoinGrantStore,
    {
        let placement_guard = self
            .sfu_placement_transition_guard(&claims.scope, &claims.call_id)
            .await;
        // Redemption can precede this mutex. Recheck the SAME canonical
        // grant owner inside the gate, before resurrecting a retired session.
        self.require_live_canonical_join_grant(&claims, now_unix_ms)?;
        // If this future is cancelled (client disconnect) while placement is
        // being coordinated, the drop-guard queues the Call for the expired
        // placement sweep instead of leaking SFU capacity.
        let mut cancel_guard = PlacementCancelGuard {
            registry: &self.registry,
            scope: &claims.scope,
            call_id: &claims.call_id,
            armed: self.sfu_placement_lifecycle.is_some(),
        };
        self.ensure_sfu_call_placement(&claims).await?;
        // Placement may await remote coordination (seconds). Re-read the clock:
        // a grant that expired DURING placement must not be admitted with the
        // stale pre-placement timestamp.
        let now_unix_ms = fresh_now()?.max(now_unix_ms);
        // Placement may await remote coordination while another process
        // revokes the durable grant. Never admit that known-stale session.
        if let Err(error) = self.require_live_canonical_join_grant(&claims, now_unix_ms) {
            let _ = self
                .release_sfu_call_placement_if_inactive(&claims, now_unix_ms)
                .await;
            return Err(error);
        }
        let joined = self.registry.join(claims.clone(), now_unix_ms);
        match joined {
            Ok(outcome) => {
                // A concurrent process may revoke the grant after the
                // pre-Join read. This additional fence narrows that interval;
                // it does not claim atomic cross-process admission/revoke.
                let final_authority = fresh_now()
                    .map(|clock| clock.max(now_unix_ms))
                    .and_then(|clock| self.require_live_canonical_join_grant(&claims, clock));
                if let Err(error) = final_authority {
                    // A reconnect may have replaced an existing registry
                    // generation while its WebRTC provider is still alive.
                    // Queue shutdown BEFORE retiring that exact generation.
                    // The existing pending-close queue survives provider errors.
                    self.registry
                        .queue_webrtc_close(&claims)
                        .map_err(map_registry_error)?;
                    self.registry
                        .leave_if_sequence(&claims, outcome.join_generation, now_unix_ms)
                        .map_err(map_registry_error)?;
                    // Never await provider shutdown while holding the per-Call
                    // placement gate, and never release placement before peer
                    // closure is confirmed. If close or release fails (or the
                    // task is cancelled), PlacementCancelGuard queues a retry.
                    drop(placement_guard);
                    self.confirm_pending_webrtc_close(
                        &claims.scope,
                        &claims.call_id,
                        &claims.session_id,
                    )
                    .await?;
                    self.release_sfu_call_placement_if_inactive(&claims, now_unix_ms)
                        .await?;
                    cancel_guard.armed = false;
                    return Err(error);
                }
                cancel_guard.armed = false;
                Ok(outcome)
            }
            Err(error) => {
                let error = map_registry_error(error);
                // A placement acquired before registry Join must remain queued
                // for retry if release fails or is cancelled.
                self.release_sfu_call_placement_if_inactive(&claims, now_unix_ms)
                    .await?;
                cancel_guard.armed = false;
                Err(error)
            }
        }
    }

    async fn leave_realtime_session_with_sfu_placement(
        &self,
        claims: &RealtimeSessionClaims,
        now_unix_ms: i64,
        expected_session_sequence: u64,
    ) -> Result<(AttendanceTransition, Result<(), CanonicalError>), CanonicalError>
    where
        S: ConferenceJoinGrantStore,
    {
        let placement_guard = self
            .sfu_placement_transition_guard(&claims.scope, &claims.call_id)
            .await;
        // A stale Leave must not revoke a valid, newer connection grant.
        // The check, canonical revocation, and registry retirement share
        // the same Join/Leave gate, preventing a reset to sequence 1 (ABA).
        if expected_session_sequence == 0
            || self
                .registry
                .current_join_generation(claims, now_unix_ms)
                .map_err(map_registry_error)?
                != expected_session_sequence
        {
            return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
        }
        // A failing canonical store read/revoke MUST NOT strand an already
        // admitted local downlink or WebRTC provider. Keep the original revoke
        // error, but still retire the exact generation and attempt shutdown
        // under the same Join/Leave gate. Durable cross-process revocation is
        // NOT guaranteed by this node-local emergency cleanup.
        let revoke_result = match self
            .store
            .conference_join_grant(&claims.scope, &claims.session_id)
        {
            Ok(Some(record)) => {
                if let Err(error) = require_durable_grant_matches_claims(&record, claims) {
                    Err(error)
                } else {
                    self.store
                        .revoke_conference_join_grant(&claims.scope, &claims.session_id)
                        .map(|_| ())
                        .map_err(map_store_error)
                }
            }
            Ok(None) => self
                .join_issuer
                .revoke(&claims.scope, &claims.session_id)
                .map(|_| ())
                .map_err(map_join_token_error),
            Err(error) => Err(map_store_error(error)),
        };
        // Even if durable revocation failed, stop node-local delivery now.
        // Keeping a revoked session in the active registry would still allow an
        // existing subscriber to receive ciphertext while provider close fails.
        // Record exact shutdown coordinates BEFORE removing that session.
        // Provider retries do not repair a failed durable revocation: the
        // bearer may remain valid in another process until that is resolved.
        self.registry
            .queue_webrtc_close(claims)
            .map_err(map_registry_error)?;
        let transition = self
            .registry
            .leave_if_sequence(claims, expected_session_sequence, now_unix_ms)
            .map_err(map_registry_error)?;
        // The node-local downlink is retired under the Join/Leave gate.
        // A slow provider close must not block unrelated
        // Calls from revoking their own grants.
        drop(placement_guard);
        let close_result = self
            .confirm_pending_webrtc_close(&claims.scope, &claims.call_id, &claims.session_id)
            .await;
        // Recheck placement under the same Join/Leave gate: a new authorized
        // session may have joined while the provider was closing.
        let _placement_guard = self
            .sfu_placement_transition_guard(&claims.scope, &claims.call_id)
            .await;
        // Return the retirement transition even if provider shutdown failed.
        // The caller MUST persist attendance and clear ephemeral UI state,
        // then report the failed provider shutdown; the retry queue survives.
        let placement_cleanup = match close_result {
            Ok(()) => {
                self.release_sfu_call_placement_if_inactive(claims, now_unix_ms)
                    .await
            }
            Err(error) => Err(error),
        };
        // The caller receives the Left transition even on revoke failure, so
        // attendance/UI cleanup can proceed. Never report successful Leave
        // while the canonical grant may still be reusable in another process.
        Ok((transition, revoke_result.and(placement_cleanup)))
    }

    // A failed Join response must not leave a reusable grant or a live
    // WebRTC/downlink lease behind. Retire it through the SAME canonical Leave
    // owner as an explicit user Leave; never just delete the registry entry.
    // The generation fence prevents a late failure from evicting a newer Join.
    async fn retire_failed_realtime_join(
        &self,
        claims: &RealtimeSessionClaims,
        expected_join_generation: u64,
        now_unix_ms: i64,
        journal_submission_attempted: bool,
    ) -> Result<(), CanonicalError>
    where
        S: ConferenceJoinGrantStore,
    {
        let (transition, placement_cleanup) = self
            .leave_realtime_session_with_sfu_placement(
                claims,
                now_unix_ms,
                expected_join_generation,
            )
            .await?;
        // A Join whose final authority check failed was never submitted to
        // the journal. Never invent that admission on cleanup. If the
        // confirmed Join append failed ambiguously, keep its actual Left
        // for the retry worker even if the earlier observation was persisted
        // concurrently before this retirement completed.
        let attendance_result = if journal_submission_attempted {
            self.attendance_handoff.submit(&transition)
        } else {
            Ok(())
        };
        placement_cleanup.and(attendance_result)
    }

    /// Sanitizes expired participant/Device/Call associations but retains the
    /// exact session replay tombstone after their authorization expires.
    ///
    /// Reuses the canonical `ConferenceJoinGrantStore`; Call/Event history
    /// and unrelated server metadata are not erased.
    ///
    /// # Errors
    /// Returns an explicit store error on unavailable/corrupt persistence.
    pub fn prune_expired_join_grants_at(&self, now_unix_ms: i64) -> Result<usize, CanonicalError>
    where
        S: ConferenceJoinGrantStore,
    {
        self.store
            .prune_expired_conference_join_grants(now_unix_ms)
            .map_err(map_store_error)
    }

    /// Sweeps final-session expiry cleanup through the same serialized SFU placement transition.
    ///
    /// This prevents a cleanup release from racing between a fresh join's placement ensure and
    /// canonical realtime-session admission. Release failures remain pending for a later sweep.
    ///
    /// # Errors
    /// Returns bounded registry-state failures.
    pub async fn sweep_expired_sfu_placements_at(
        &self,
        now_unix_ms: i64,
    ) -> Result<usize, CanonicalError> {
        let Some(lifecycle) = self.sfu_placement_lifecycle.as_ref() else {
            return Ok(0);
        };
        let candidates = self
            .registry
            .expired_call_cleanup_candidates_at(now_unix_ms)
            .map_err(map_registry_error)?;
        let mut released = 0_usize;
        for (scope, call_id) in candidates {
            // Each candidate is re-evaluated under ITS OWN Call gate.
            let _guard = self.sfu_placement_transition_guard(&scope, &call_id).await;
            let active = self
                .registry
                .active_call_session_count_at(&scope, &call_id, now_unix_ms)
                .map_err(map_registry_error)?;
            if active != 0 {
                self.registry
                    .acknowledge_expired_call_cleanup(&scope, &call_id)
                    .map_err(map_registry_error)?;
                continue;
            }
            // A revoked realtime session is no longer on the live roster,
            // but its provider may still hold a peer. Never release its SFU
            // placement before all pending WebRTC shutdowns are acknowledged.
            if self.has_pending_webrtc_close_for_call(&scope, &call_id)? {
                continue;
            }
            if lifecycle
                .release_call_placement(&scope, &call_id)
                .await
                .is_ok()
            {
                self.registry
                    .acknowledge_expired_call_cleanup(&scope, &call_id)
                    .map_err(map_registry_error)?;
                released = released.saturating_add(1);
            }
        }
        Ok(released)
    }
}

impl<C, A, S> Clone for GrpcRealtimeService<C, A, S> {
    fn clone(&self) -> Self {
        Self {
            clock: Arc::clone(&self.clock),
            authorization: Arc::clone(&self.authorization),
            store: Arc::clone(&self.store),
            join_issuer: Arc::clone(&self.join_issuer),
            registry: Arc::clone(&self.registry),
            conference_state: Arc::clone(&self.conference_state),
            webrtc_provider: Arc::clone(&self.webrtc_provider),
            webrtc_config: Arc::clone(&self.webrtc_config),
            webrtc_close_in_flight: Arc::clone(&self.webrtc_close_in_flight),
            sfu_placement_lifecycle: self.sfu_placement_lifecycle.clone(),
            sfu_media_router: self.sfu_media_router.clone(),
            validated_media_observer: self.validated_media_observer.clone(),
            mls_bootstrap_store: self.mls_bootstrap_store.clone(),
            mls_admission_store: self.mls_admission_store.clone(),
            sfu_placement_transition: Arc::clone(&self.sfu_placement_transition),
            attendance_handoff: Arc::clone(&self.attendance_handoff),
        }
    }
}

impl<C, A, S> fmt::Debug for GrpcRealtimeService<C, A, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrpcRealtimeService")
            .finish_non_exhaustive()
    }
}

#[must_use]
pub fn realtime_service_server<C, A, S>(
    service: GrpcRealtimeService<C, A, S>,
) -> pb::realtime_service_server::RealtimeServiceServer<GrpcRealtimeService<C, A, S>>
where
    C: ucr_core::ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: CallStore
        + GroupMessageStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + TrustedSigningKeyStore
        + TrustedSigningKeyResolver
        + EventJournalStore
        + UniversalConferenceStore
        + ConferenceJoinGrantStore
        + ServiceQuotaStore
        + RecordingStore
        + 'static,
{
    pb::realtime_service_server::RealtimeServiceServer::new(service)
        .max_decoding_message_size(GRPC_MAX_DECODING_MESSAGE_SIZE)
        .max_encoding_message_size(GRPC_MAX_ENCODING_MESSAGE_SIZE)
}

#[tonic::async_trait]
impl<C, A, S> pb::realtime_service_server::RealtimeService for GrpcRealtimeService<C, A, S>
where
    C: ucr_core::ServiceQuotaClock + 'static,
    A: AuthorizationEvaluator + 'static,
    S: CallStore
        + GroupMessageStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + TrustedSigningKeyStore
        + TrustedSigningKeyResolver
        + EventJournalStore
        + UniversalConferenceStore
        + ConferenceJoinGrantStore
        + ServiceQuotaStore
        + RecordingStore
        + 'static,
{
    type SubscribeMediaStream =
        Pin<Box<dyn Stream<Item = Result<pb::RealtimeDownlinkMedia, Status>> + Send + 'static>>;

    async fn join_realtime(
        &self,
        request: Request<pb::RealtimeJoinRequest>,
    ) -> Result<Response<pb::RealtimeJoinResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let request = decode_realtime_lookup(request.into_inner());
        let result = match (token, request) {
            (Ok(token), Ok((scope, call_id, session_id))) => {
                async {
                    let now = self.now()?;
                    let claims = authenticate_realtime_bearer_claims(
                        &*self.store,
                        &self.join_issuer,
                        &token,
                        now,
                    )?;
                    if claims.scope != scope
                        || claims.call_id != call_id
                        || claims.session_id != session_id
                    {
                        return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
                    }
                    let admission = self.realtime_admission_state(&claims)?;
                    if admission == pb::RealtimeAdmissionState::Closed {
                        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
                    }
                    let reconnect = self
                        .registry
                        .contains_active_session(&claims, now)
                        .map_err(map_registry_error)?;
                    if !reconnect {
                        self.require_entry_open_for_join(&claims)?;
                    }
                    self.ensure_accepted_conference_participant_for_join(&claims)?;
                    require_recording_participant_admission(&*self.store, &claims)?;
                    let media_policy = self.effective_universal_media_policy(&claims)?;
                    let redeemed = self.redeemed_claims(&token, &scope, &call_id, &session_id)?;
                    if redeemed != claims {
                        return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
                    }
                    let outcome = self
                        .admit_realtime_session_with_sfu_placement_clocked(
                            claims.clone(),
                            now,
                            || self.now(),
                        )
                        .await?;
                    // The canonical Call may terminate after entry admission
                    // but before the realtime registry accepts this session.
                    // Do not return an active lease for that stale Call.
                    //
                    // Use the existing Leave owner rather than rollback: Leave
                    // revokes the grant, retires the downlink, queues provider
                    // shutdown and acknowledges closure only on provider success.
                    // A failed close stays pending for the normal retry sweep.
                    // Placement and registry admission may outlast the signed
                    // Join validity window. Recheck the canonical durable grant
                    // using a FRESH clock reading before returning the session.
                    // On expiry or cross-process revoke, retire through Leave.
                    let final_authority = self
                        .now()
                        .and_then(|current| {
                            self.require_live_canonical_join_grant(&claims, current)
                        })
                        .and_then(|()| self.require_accepted_conference_participant(&claims));
                    if let Err(error) = final_authority {
                        if self
                            .retire_failed_realtime_join(
                                &claims,
                                outcome.join_generation,
                                now,
                                false,
                            )
                            .await
                            .is_err()
                        {
                            return Err(CanonicalError::new(
                                CanonicalErrorCode::TemporarilyUnavailable,
                            ));
                        }
                        return Err(error);
                    }
                    if let Err(error) = self.append_attendance(&outcome.transition) {
                        // The journal failed AFTER registry admission. Merely
                        // rolling back the registry leaves the signed Join grant
                        // reusable and can orphan a WebRTC provider/downlink.
                        if self
                            .retire_failed_realtime_join(
                                &claims,
                                outcome.join_generation,
                                now,
                                true,
                            )
                            .await
                            .is_err()
                        {
                            return Err(CanonicalError::new(
                                CanonicalErrorCode::TemporarilyUnavailable,
                            ));
                        }
                        return Err(error);
                    }
                    Ok(pb_realtime_session(
                        &claims,
                        admission,
                        media_policy,
                        outcome.join_generation,
                    ))
                }
                .await
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeJoinResponse {
            result: Some(match result {
                Ok(session) => pb::realtime_join_response::Result::Session(session),
                Err(error) => pb::realtime_join_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn heartbeat_realtime(
        &self,
        request: Request<pb::RealtimeHeartbeatRequest>,
    ) -> Result<Response<pb::RealtimeHeartbeatResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let request = request.into_inner();
        let lookup =
            decode_realtime_lookup_fields(request.scope, request.call_id, request.session_id);
        let heartbeat_token = token.as_ref().ok().cloned();
        let heartbeat_lookup = lookup.as_ref().ok().cloned();
        let mut failure_reason = None;
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_heartbeat_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    let now = self.now()?;
                    // A first-party media Call must echo the exact Join lease.
                    // A zero generation is legacy compatibility only for other
                    // realtime Calls; it cannot bypass direct-call fencing.
                    if request.expected_session_sequence == 0 {
                        if claims.call_id.as_opaque().as_str().starts_with("fp-m-") {
                            return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
                        }
                        self.registry
                            .heartbeat(&claims, now)
                            .map_err(map_registry_error)?;
                    } else if self
                        .registry
                        .heartbeat_if_join_generation(
                            &claims,
                            request.expected_session_sequence,
                            now,
                        )
                        .map_err(|error| {
                            if claims.uses_joined_connection_lifetime()
                                && error == RealtimeRegistryError::HeartbeatSessionMissing
                            {
                                failure_reason =
                                    Some(pb::RealtimeHeartbeatFailureReason::SessionLost as i32);
                            }
                            map_registry_error(error)
                        })?
                        .is_none()
                    {
                        // Check and liveness update happen atomically in the
                        // canonical registry; a stale heartbeat cannot revive
                        // a newer Join's live receive roster.
                        if claims.uses_joined_connection_lifetime() {
                            failure_reason =
                                Some(pb::RealtimeHeartbeatFailureReason::JoinSuperseded as i32);
                        }
                        return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
                    }
                    let admission = self.realtime_admission_state(&claims)?;
                    let media_policy = self.effective_universal_media_policy(&claims)?;
                    Ok((
                        pb_acknowledgement(acknowledgement_for(
                            claims.session_id.as_opaque().clone(),
                        )),
                        admission,
                        media_policy,
                    ))
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        let (result, admission_state, media_policy) = match result {
            Ok((acknowledgement, admission, media_policy)) => (
                pb::realtime_heartbeat_response::Result::Acknowledgement(acknowledgement),
                admission as i32,
                media_policy.map(pb_realtime_media_policy),
            ),
            Err(error) => (
                pb::realtime_heartbeat_response::Result::Error(pb_error(error)),
                // The rejection itself is unchanged. Only when the exact
                // authenticated session's Call was explicitly ended is the
                // reason attached, so the peer stops instead of recovering.
                if self.call_explicitly_ended_for_bearer(
                    heartbeat_token.as_ref(),
                    heartbeat_lookup.as_ref(),
                ) {
                    pb::RealtimeAdmissionState::CallEnded as i32
                } else {
                    pb::RealtimeAdmissionState::Unspecified as i32
                },
                None,
            ),
        };
        Ok(Response::new(pb::RealtimeHeartbeatResponse {
            result: Some(result),
            admission_state,
            media_policy,
            failure_reason: if admission_state == pb::RealtimeAdmissionState::CallEnded as i32 {
                None
            } else {
                failure_reason
            },
        }))
    }

    async fn leave_realtime(
        &self,
        request: Request<pb::RealtimeLeaveRequest>,
    ) -> Result<Response<pb::RealtimeLeaveResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let input = request.into_inner();
        let expected_session_sequence = input.expected_session_sequence;
        let lookup = decode_realtime_lookup_fields(input.scope, input.call_id, input.session_id);
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => {
                async {
                    let claims =
                        self.authenticated_claims(&token, &scope, &call_id, &session_id)?;
                    let now = self.now()?;
                    let (transition, placement_cleanup) = self
                        .leave_realtime_session_with_sfu_placement(
                            &claims,
                            now,
                            expected_session_sequence,
                        )
                        .await?;
                    // Always record departure and clear ephemeral UI state,
                    // even when the provider close remains pending for retry.
                    let attendance_result = self.append_attendance(&transition);
                    conference_runtime(self)
                        .clear_raised_hand(&claims.scope, &claims.call_id, &claims.participant)
                        .map_err(|error| map_conference_error(&error))?;
                    conference_runtime(self)
                        .clear_audio_level(&claims.scope, &claims.call_id, &claims.participant)
                        .map_err(|error| map_conference_error(&error))?;
                    conference_runtime(self)
                        .clear_adaptive_media_session(
                            &claims.scope,
                            &claims.call_id,
                            &claims.participant,
                            &claims.session_id,
                        )
                        .map_err(|error| map_conference_error(&error))?;
                    placement_cleanup?;
                    attendance_result?;
                    Ok(pb_acknowledgement(acknowledgement_for(
                        claims.session_id.as_opaque().clone(),
                    )))
                }
                .await
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeLeaveResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::realtime_leave_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::realtime_leave_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn get_mls_admission_context(
        &self,
        request: Request<pb::RealtimeGetMlsAdmissionContextRequest>,
    ) -> Result<Response<pb::RealtimeGetMlsAdmissionContextResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    // Two Device-bound first-party Join requests race when
                    // the Call has just become Active. The initial Join may
                    // observe an accepted, not-yet-Active Call and therefore
                    // cannot create the media negotiation. Before projecting
                    // its MLS context, retry the SAME idempotent canonical
                    // negotiation event. No independent media or MLS state.
                    if claims.call_id.as_opaque().as_str().starts_with("fp-m-") {
                        self.ensure_canonical_media_negotiation(&claims)?;
                    }
                    let (group_id, mode) = self.mls_admission_context(&claims)?;
                    // A person may have multiple independently trusted Devices.
                    // Resolve the exact two committed MLS Devices BEFORE reading
                    // signing keys; selecting the sole active Device would deny
                    // legitimate calls or substitute a different trusted Device.
                    let committed_pair = if claims.call_id.as_opaque().as_str().starts_with("fp-m-")
                    {
                        Some(
                            self.mls_admission_store
                                .as_ref()
                                .ok_or_else(|| {
                                    CanonicalError::new(CanonicalErrorCode::CapabilityMismatch)
                                })?
                                .endpoint_mls_direct_call_device_pair(&claims.scope, &group_id)
                                .map_err(map_store_error)?
                                .ok_or_else(|| {
                                    CanonicalError::new(CanonicalErrorCode::IntegrityFailure)
                                })?,
                        )
                    } else {
                        None
                    };
                    let binding = self.live_media_binding(&claims, committed_pair.as_ref());
                    // No partial roster, substituted Device, or missing current
                    // negotiation may be exposed as an admissible MLS context.
                    if let Some(committed_pair) = committed_pair.as_ref() {
                        let authenticated_device = claims.device_id.as_ref().ok_or_else(|| {
                            CanonicalError::new(CanonicalErrorCode::Unauthenticated)
                        })?;
                        require_complete_first_party_media_binding(
                            binding.as_ref(),
                            authenticated_device,
                            committed_pair,
                        )?;
                    }
                    Ok(pb::RealtimeMlsAdmissionContext {
                        group_id: Some(pb_opaque(group_id.as_opaque())),
                        endpoint_state_mode: mode as i32,
                        media_negotiation_ref: binding
                            .as_ref()
                            .and_then(|value| value.negotiation_ref.clone())
                            .map(|value| pb_opaque(&value)),
                        media_negotiation_generation: binding
                            .as_ref()
                            .map_or(0, |value| value.negotiation_generation),
                        group_crypto_epoch: binding
                            .as_ref()
                            .map_or(0, |value| value.group_crypto_epoch),
                        group_crypto_state_ref: binding
                            .as_ref()
                            .map(|value| pb_opaque(&value.group_crypto_state_ref)),
                        trusted_device_keys: binding
                            .map(|value| value.trusted_device_keys)
                            .unwrap_or_default(),
                    })
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeGetMlsAdmissionContextResponse {
            result: Some(match result {
                Ok(context) => {
                    pb::realtime_get_mls_admission_context_response::Result::Context(context)
                }
                Err(error) => {
                    pb::realtime_get_mls_admission_context_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn register_mls_key_package(
        &self,
        request: Request<pb::RealtimeRegisterMlsKeyPackageRequest>,
    ) -> Result<Response<pb::RealtimeRegisterMlsKeyPackageResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    self.register_endpoint_mls_key_package(&claims, body.key_package)?;
                    Ok(pb_acknowledgement(acknowledgement_for(
                        claims.session_id.as_opaque().clone(),
                    )))
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeRegisterMlsKeyPackageResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::realtime_register_mls_key_package_response::Result::Acknowledgement(
                        acknowledgement,
                    )
                }
                Err(error) => {
                    pb::realtime_register_mls_key_package_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_mls_bootstrap(
        &self,
        request: Request<pb::RealtimeGetMlsBootstrapRequest>,
    ) -> Result<Response<pb::RealtimeGetMlsBootstrapResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    let bootstrap = self.device_bound_mls_bootstrap(&claims)?;
                    pb_mls_bootstrap(bootstrap)
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeGetMlsBootstrapResponse {
            result: Some(match result {
                Ok(bootstrap) => {
                    pb::realtime_get_mls_bootstrap_response::Result::Bootstrap(bootstrap)
                }
                Err(error) => {
                    pb::realtime_get_mls_bootstrap_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_receive_roster(
        &self,
        request: Request<pb::RealtimeGetReceiveRosterRequest>,
    ) -> Result<Response<pb::RealtimeGetReceiveRosterResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let fields = request.into_inner();
        let lookup = decode_realtime_lookup_fields(fields.scope, fields.call_id, fields.session_id);
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    let now = self.now()?;
                    if !self
                        .registry
                        .contains_active_session(&claims, now)
                        .map_err(map_registry_error)?
                    {
                        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
                    }
                    self.require_live_universal_conference(&claims)?;
                    self.require_accepted_conference_participant(&claims)?;
                    let snapshot = conference_runtime(self)
                        .snapshot(&actor_for(&claims), &scope, &call_id)
                        .map_err(|error| map_conference_error(&error))?;
                    let live = self
                        .registry
                        .connected_call_participants_at(&scope, &call_id, now)
                        .map_err(map_registry_error)?;
                    Ok(pb::RealtimeReceiveRoster {
                        call_revision: snapshot.call.revision,
                        accepted_sources: snapshot
                            .call
                            .participants
                            .iter()
                            .filter(|participant| {
                                participant.principal != claims.participant
                                    && participant.state == CallParticipantState::Accepted
                                    && participant.left_revision.is_none()
                                    && live.contains(&participant.principal.principal_id)
                            })
                            .map(|participant| pb_principal_ref(&participant.principal))
                            .collect(),
                    })
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeGetReceiveRosterResponse {
            result: Some(match result {
                Ok(roster) => pb::realtime_get_receive_roster_response::Result::Roster(roster),
                Err(error) => {
                    pb::realtime_get_receive_roster_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn set_subscriptions(
        &self,
        request: Request<pb::RealtimeSetSubscriptionsRequest>,
    ) -> Result<Response<pb::RealtimeSetSubscriptionsResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let subscriptions = body
            .subscriptions
            .into_iter()
            .map(decode_media_subscription)
            .collect::<Result<Vec<_>, _>>();
        let result = match (token, lookup, subscriptions) {
            (Ok(token), Ok((scope, call_id, session_id)), Ok(subscriptions)) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let actor = actor_for(&claims);
                    let set = ConferenceSubscriptionSet {
                        scope,
                        call_id,
                        subscriptions,
                    };
                    conference_runtime(self)
                        .set_subscriptions(&actor, &set)
                        .map_err(|error| map_conference_error(&error))?;
                    Ok(pb_acknowledgement(acknowledgement_for(
                        claims.session_id.as_opaque().clone(),
                    )))
                }),
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeSetSubscriptionsResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::realtime_set_subscriptions_response::Result::Acknowledgement(
                        acknowledgement,
                    )
                }
                Err(error) => {
                    pb::realtime_set_subscriptions_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn set_raised_hand(
        &self,
        request: Request<pb::RealtimeSetRaisedHandRequest>,
    ) -> Result<Response<pb::RealtimeSetRaisedHandResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let actor = actor_for(&claims);
                    conference_runtime(self)
                        .set_raised_hand(&actor, &scope, &call_id, body.raised)
                        .map_err(|error| map_conference_error(&error))?;
                    Ok(pb_acknowledgement(acknowledgement_for(
                        claims.session_id.as_opaque().clone(),
                    )))
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeSetRaisedHandResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::realtime_set_raised_hand_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::realtime_set_raised_hand_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn publish_reaction(
        &self,
        request: Request<pb::RealtimePublishReactionRequest>,
    ) -> Result<Response<pb::RealtimePublishReactionResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let actor = actor_for(&claims);
                    let sequence = conference_runtime(self)
                        .publish_reaction(&actor, &scope, &call_id, &body.reaction)
                        .map_err(|error| map_conference_error(&error))?;
                    Ok(pb::RealtimeReactionReceipt { sequence })
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimePublishReactionResponse {
            result: Some(match result {
                Ok(receipt) => pb::realtime_publish_reaction_response::Result::Receipt(receipt),
                Err(error) => {
                    pb::realtime_publish_reaction_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn list_reactions(
        &self,
        request: Request<pb::RealtimeListReactionsRequest>,
    ) -> Result<Response<pb::RealtimeListReactionsResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let max_items = if body.max_items == 0 {
            64
        } else {
            usize::try_from(body.max_items)
                .map_err(|_| Status::invalid_argument("realtime request rejected"))?
        };
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let actor = actor_for(&claims);
                    let reactions = conference_runtime(self)
                        .reactions_after(&actor, &scope, &call_id, body.after_sequence, max_items)
                        .map_err(|error| map_conference_error(&error))?;
                    Ok(pb::RealtimeReactionList {
                        reactions: reactions
                            .into_iter()
                            .map(|reaction| pb::RealtimeReaction {
                                sequence: reaction.sequence,
                                participant: Some(pb_principal_ref(&reaction.participant)),
                                reaction: reaction.value,
                            })
                            .collect(),
                    })
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeListReactionsResponse {
            result: Some(match result {
                Ok(reactions) => pb::realtime_list_reactions_response::Result::Reactions(reactions),
                Err(error) => pb::realtime_list_reactions_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn report_adaptive_media(
        &self,
        request: Request<pb::RealtimeReportAdaptiveMediaRequest>,
    ) -> Result<Response<pb::RealtimeReportAdaptiveMediaResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let telemetry = body
            .telemetry
            .ok_or_else(invalid_argument)
            .and_then(decode_adaptive_media_telemetry);
        let result = match (token, lookup, telemetry) {
            (Ok(token), Ok((scope, call_id, session_id)), Ok(telemetry)) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    let now = self.now()?;
                    self.registry
                        .require_active_session(&claims, now)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let actor = actor_for(&claims);
                    let decision = conference_runtime(self)
                        .observe_adaptive_media(
                            &actor,
                            &scope,
                            &call_id,
                            &claims.session_id,
                            &telemetry,
                        )
                        .map_err(|error| map_conference_error(&error))?;
                    self.registry
                        .set_adaptive_media_stage(&claims, decision.stage, now)
                        .map_err(map_registry_error)?;
                    Ok(pb_adaptive_media_decision(&decision))
                }),
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeReportAdaptiveMediaResponse {
            result: Some(match result {
                Ok(decision) => {
                    pb::realtime_report_adaptive_media_response::Result::Decision(decision)
                }
                Err(error) => {
                    pb::realtime_report_adaptive_media_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn report_audio_level(
        &self,
        request: Request<pb::RealtimeReportAudioLevelRequest>,
    ) -> Result<Response<pb::RealtimeReportAudioLevelResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    let now = self.now()?;
                    self.registry
                        .require_active_session(&claims, now)
                        .map_err(map_registry_error)?;
                    // Media operations must revalidate the durable Call, not only
                    // the cached session lease: Hangup revokes old bearer use.
                    self.require_accepted_conference_participant(&claims)?;
                    self.require_live_universal_conference(&claims)?;
                    // A Universal Conference may mute a participant. A plain
                    // MLS Group Call has no such profile: publication is then
                    // governed by canonical permissions in the SFU, exactly as
                    // `require_universal_publish_allowed` treats it.
                    if body.level > 0
                        && let Some(policy) = self.effective_universal_media_policy(&claims)?
                        && !policy.publish_audio_allowed
                    {
                        return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
                    }
                    let actor = actor_for(&claims);
                    conference_runtime(self)
                        .report_audio_level(&actor, &scope, &call_id, body.level, now)
                        .map_err(|error| map_conference_error(&error))?;
                    Ok(pb_acknowledgement(acknowledgement_for(
                        claims.session_id.as_opaque().clone(),
                    )))
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeReportAudioLevelResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::realtime_report_audio_level_response::Result::Acknowledgement(
                        acknowledgement,
                    )
                }
                Err(error) => {
                    pb::realtime_report_audio_level_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_active_speaker(
        &self,
        request: Request<pb::RealtimeGetActiveSpeakerRequest>,
    ) -> Result<Response<pb::RealtimeGetActiveSpeakerResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let lookup = decode_realtime_lookup(request.into_inner());
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    let now = self.now()?;
                    self.registry
                        .require_active_session(&claims, now)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let actor = actor_for(&claims);
                    let participant = conference_runtime(self)
                        .active_speaker(&actor, &scope, &call_id, now)
                        .map_err(|error| map_conference_error(&error))?;
                    Ok(pb::RealtimeActiveSpeaker {
                        participant: participant.as_ref().map(pb_principal_ref),
                    })
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeGetActiveSpeakerResponse {
            result: Some(match result {
                Ok(active_speaker) => {
                    pb::realtime_get_active_speaker_response::Result::ActiveSpeaker(active_speaker)
                }
                Err(error) => {
                    pb::realtime_get_active_speaker_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn send_chat_message(
        &self,
        request: Request<pb::RealtimeSendChatMessageRequest>,
    ) -> Result<Response<pb::RealtimeSendChatMessageResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(
            body.scope.clone(),
            body.call_id.clone(),
            body.session_id.clone(),
        );
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    let now = self.now()?;
                    self.registry
                        .require_active_session(&claims, now)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let message_id = MessageId::from_opaque(decode_opaque(body.message_id)?);
                    let correlation_id = decode_opaque(body.correlation_id)?;
                    if body.idempotency_key.as_ref().is_some_and(|value| {
                        value.is_empty() || value.len() > MAX_IDEMPOTENCY_KEY_LEN
                    }) {
                        return Err(invalid_argument());
                    }
                    validate_chat_text(&body.content)?;

                    let actor = actor_for(&claims);
                    let snapshot = conference_runtime(self)
                        .snapshot(&actor, &scope, &call_id)
                        .map_err(|error| map_conference_error(&error))?;
                    let group = self
                        .store
                        .group(&scope, &snapshot.group_id)
                        .map_err(map_store_error)?
                        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
                    let author_device = validate_device_claim(&*self.store, &claims)?;
                    let message = MessageEnvelope {
                        message_id: message_id.clone(),
                        scope: scope.clone(),
                        conversation: group.conversation,
                        author: attendance_actor(&claims),
                        author_device,
                        created_at_unix_ms: body.created_at_unix_ms,
                        logical_order: 0,
                        content: body.content,
                        attachment_ids: Vec::new(),
                        reply_to: None,
                        relations: Vec::new(),
                        crypto_metadata: None,
                        delivery_policy: group.delivery_policy,
                        delivery_state: DeliveryState::Created,
                        origin: OriginRef {
                            principal_id: Some(claims.participant.principal_id.clone()),
                            endpoint_id: None,
                            integration_id: None,
                        },
                        correlation: CorrelationContext {
                            correlation_id,
                            causation_id: None,
                            idempotency_key: body.idempotency_key,
                        },
                        extensions: Vec::new(),
                        external_mappings: Vec::new(),
                        signature: None,
                    };
                    let (_, persisted) = self
                        .store
                        .persist_group_message_with_next_logical_order(&actor, &message)
                        .map_err(map_store_error)?;
                    conference_runtime(self)
                        .notify_chat_message(&scope, &call_id, &persisted.message_id)
                        .map_err(|error| map_conference_error(&error))?;
                    Ok(pb::RealtimeChatMessageReceipt {
                        message_id: Some(pb_opaque(message_id.as_opaque())),
                    })
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeSendChatMessageResponse {
            result: Some(match result {
                Ok(receipt) => pb::realtime_send_chat_message_response::Result::Receipt(receipt),
                Err(error) => {
                    pb::realtime_send_chat_message_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn get_chat_message(
        &self,
        request: Request<pb::RealtimeGetChatMessageRequest>,
    ) -> Result<Response<pb::RealtimeGetChatMessageResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(
            body.scope.clone(),
            body.call_id.clone(),
            body.session_id.clone(),
        );
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let message_id = MessageId::from_opaque(decode_opaque(body.message_id)?);
                    let actor = actor_for(&claims);
                    let snapshot = conference_runtime(self)
                        .snapshot(&actor, &scope, &call_id)
                        .map_err(|error| map_conference_error(&error))?;
                    let group = self
                        .store
                        .group(&scope, &snapshot.group_id)
                        .map_err(map_store_error)?
                        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
                    let message = self
                        .store
                        .group_message(&actor, &scope, &message_id)
                        .map_err(map_store_error)?
                        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
                    if message.conversation != group.conversation {
                        return Err(CanonicalError::new(CanonicalErrorCode::NotFound));
                    }
                    Ok(pb::RealtimeChatMessage {
                        message_id: Some(pb_opaque(message.message_id.as_opaque())),
                        author: Some(pb_actor_ref(&message.author)),
                        created_at_unix_ms: message.created_at_unix_ms,
                        logical_order: message.logical_order,
                        content: message.content,
                    })
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeGetChatMessageResponse {
            result: Some(match result {
                Ok(message) => pb::realtime_get_chat_message_response::Result::Message(message),
                Err(error) => {
                    pb::realtime_get_chat_message_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn list_chat_messages(
        &self,
        request: Request<pb::RealtimeListChatMessagesRequest>,
    ) -> Result<Response<pb::RealtimeListChatMessagesResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let max_items = if body.max_items == 0 {
            64
        } else {
            usize::try_from(body.max_items)
                .map_err(|_| Status::invalid_argument("realtime request rejected"))?
        };
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => self
                .authenticated_claims(&token, &scope, &call_id, &session_id)
                .and_then(|claims| {
                    self.registry
                        .require_active_session(&claims, self.now()?)
                        .map_err(map_registry_error)?;
                    self.require_live_universal_conference(&claims)?;
                    let actor = actor_for(&claims);
                    let notifications = conference_runtime(self)
                        .chat_notifications_after(
                            &actor,
                            &scope,
                            &call_id,
                            body.after_sequence,
                            max_items,
                        )
                        .map_err(|error| map_conference_error(&error))?;
                    let next_sequence = notifications
                        .last()
                        .map_or(body.after_sequence, |notification| notification.sequence);
                    let mut messages = Vec::with_capacity(notifications.len());
                    for notification in notifications {
                        let Some(message) = self
                            .store
                            .group_message(&actor, &scope, &notification.message_id)
                            .map_err(map_store_error)?
                        else {
                            continue;
                        };
                        messages.push(pb::RealtimeSequencedChatMessage {
                            sequence: notification.sequence,
                            message: Some(pb_realtime_chat_message(&message)),
                        });
                    }
                    Ok(pb::RealtimeChatMessageList {
                        messages,
                        next_sequence,
                    })
                }),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeListChatMessagesResponse {
            result: Some(match result {
                Ok(messages) => {
                    pb::realtime_list_chat_messages_response::Result::Messages(messages)
                }
                Err(error) => {
                    pb::realtime_list_chat_messages_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn publish_media(
        &self,
        request: Request<pb::RealtimePublishMediaRequest>,
    ) -> Result<Response<pb::RealtimePublishMediaResponse>, Status> {
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let envelope = body
            .envelope
            .ok_or_else(invalid_argument)
            .and_then(decode_sfu_forward_envelope);
        let result = match (token, lookup, envelope) {
            (Ok(token), Ok((scope, call_id, session_id)), Ok(envelope)) => {
                match self.authenticated_claims(&token, &scope, &call_id, &session_id) {
                    Ok(claims) => self
                        .forward_authenticated_e2ee_media_via_configured_route(
                            &claims,
                            &envelope,
                            &*self.registry,
                        )
                        .await
                        .and_then(|accepted_recipients| {
                            let accepted_recipient_count = u32::try_from(accepted_recipients)
                                .map_err(|_| {
                                    CanonicalError::new(CanonicalErrorCode::ResourceExhausted)
                                })?;
                            Ok(pb::RealtimePublishMediaReceipt {
                                call_id: Some(pb_opaque(claims.call_id.as_opaque())),
                                session_id: Some(pb_opaque(claims.session_id.as_opaque())),
                                accepted_recipient_count,
                            })
                        }),
                    Err(error) => Err(error),
                }
            }
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimePublishMediaResponse {
            result: Some(match result {
                Ok(receipt) => pb::realtime_publish_media_response::Result::Receipt(receipt),
                Err(error) => pb::realtime_publish_media_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn subscribe_media(
        &self,
        request: Request<pb::RealtimeSubscribeMediaRequest>,
    ) -> Result<Response<Self::SubscribeMediaStream>, Status> {
        let token = decode_bearer_token(request.metadata()).map_err(status_from_canonical)?;
        let (scope, call_id, session_id) =
            decode_realtime_lookup(request.into_inner()).map_err(status_from_canonical)?;
        let claims = self
            .authenticated_claims(&token, &scope, &call_id, &session_id)
            .map_err(status_from_canonical)?;
        self.require_accepted_conference_participant(&claims)
            .map_err(status_from_canonical)?;
        self.require_live_universal_conference(&claims)
            .map_err(status_from_canonical)?;
        let attachment = self
            .registry
            .attach_downlink(&claims, self.now().map_err(status_from_canonical)?)
            .map_err(map_registry_error)
            .map_err(status_from_canonical)?;
        if let Some(transition) = &attachment.transition {
            self.append_attendance(transition)
                .map_err(status_from_canonical)?;
        }
        let stream = ReceiverStream::new(attachment.receiver).map(|envelope| {
            Ok(pb::RealtimeDownlinkMedia {
                envelope: Some(pb_sfu_forward_envelope(&envelope)),
            })
        });
        Ok(Response::new(Box::pin(stream)))
    }

    async fn start_web_rtc(
        &self,
        request: Request<pb::RealtimeStartWebRtcRequest>,
    ) -> Result<Response<pb::RealtimeStartWebRtcResponse>, Status> {
        // Serialize WebRTC peer creation and ICE restart with Join/Leave.
        // A provider operation completing late must not resurrect a retired lease.
        let token = decode_bearer_token(request.metadata());
        let lookup = decode_realtime_lookup(request.into_inner());
        // The gate is taken BEFORE any provider operation, keyed by this Call.
        let peer_lifecycle_guard = self.sfu_placement_transition_guard_for(&lookup).await;
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => {
                match self.authenticated_webrtc_claims(&token, &scope, &call_id, &session_id) {
                    Ok(claims) => {
                        let now_ms = self.now();
                        match now_ms.and_then(|value| {
                            u64::try_from(value.div_euclid(1_000))
                                .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
                        }) {
                            Ok(now_unix_seconds) => {
                                match webrtc_config_for_authenticated_claims(
                                    &self.webrtc_config,
                                    &claims,
                                    now_unix_seconds,
                                    ucr_webrtc::rtp_media_transport_enabled_from_env(),
                                ) {
                                    Ok(config) => {
                                        let ice_servers = config.ice_servers.clone();
                                        let provider = Arc::clone(&self.webrtc_provider);
                                        let validation_service = (*self).clone();
                                        let validation_claims = claims.clone();
                                        let validation_token = token.clone();
                                        match run_webrtc_lifecycle_operation_with_recheck(
                                            peer_lifecycle_guard,
                                            move || provider.create_session(&config),
                                            move || {
                                                validation_service
                                                    .require_post_provider_webrtc_authority(
                                                        &validation_token,
                                                        &validation_claims,
                                                    )
                                            },
                                        )
                                        .await
                                        {
                                            Ok(description) => Ok(pb::RealtimeWebRtcOffer {
                                                offer_id: Some(ucr_webrtc::webrtc_offer_id(
                                                    &description.sdp,
                                                )),
                                                description: Some(pb_webrtc_description(
                                                    &description,
                                                )),
                                                ice_servers: ice_servers
                                                    .iter()
                                                    .map(pb_webrtc_ice_server)
                                                    .collect(),
                                            }),
                                            Err(error) => Err(error),
                                        }
                                    }
                                    Err(error) => Err(error),
                                }
                            }
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeStartWebRtcResponse {
            result: Some(match result {
                Ok(offer) => pb::realtime_start_web_rtc_response::Result::Offer(offer),
                Err(error) => pb::realtime_start_web_rtc_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn set_web_rtc_remote_description(
        &self,
        request: Request<pb::RealtimeSetWebRtcRemoteDescriptionRequest>,
    ) -> Result<Response<pb::RealtimeSetWebRtcRemoteDescriptionResponse>, Status> {
        // SDP mutations must remain fenced against Leave even after request cancellation.
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let offer_id = body.offer_id.filter(|id| valid_webrtc_offer_id(id));
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        // The gate is taken BEFORE any provider operation, keyed by this Call.
        let peer_lifecycle_guard = self.sfu_placement_transition_guard_for(&lookup).await;
        let description = body
            .description
            .ok_or_else(invalid_argument)
            .and_then(decode_webrtc_description);
        let result = match (token, lookup, description) {
            (Ok(token), Ok((scope, call_id, session_id)), Ok(description)) => {
                match self.authenticated_webrtc_claims(&token, &scope, &call_id, &session_id) {
                    Ok(claims) => {
                        let offer_id = offer_id.ok_or_else(|| {
                            Status::invalid_argument("missing transport offer identity")
                        })?;
                        let description = WebRtcSessionDescription {
                            session_id: claims.session_id.clone(),
                            sdp_type: description.0,
                            sdp: description.1,
                        };
                        let provider = Arc::clone(&self.webrtc_provider);
                        let validation_service = (*self).clone();
                        let validation_claims = claims.clone();
                        let validation_token = token.clone();
                        // A different process can revoke the Join while the
                        // provider applies SDP. Recheck and close the peer even
                        // if the provider reports a partial mutation error.
                        match run_webrtc_lifecycle_operation_with_recheck(
                            peer_lifecycle_guard,
                            move || {
                                provider.set_remote_description_if_offer_matches(
                                    &description,
                                    &offer_id,
                                )
                            },
                            move || {
                                validation_service.require_post_provider_webrtc_authority(
                                    &validation_token,
                                    &validation_claims,
                                )
                            },
                        )
                        .await
                        {
                            Ok(()) => Ok(pb_acknowledgement(acknowledgement_for(
                                claims.session_id.as_opaque().clone(),
                            ))),
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeSetWebRtcRemoteDescriptionResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::realtime_set_web_rtc_remote_description_response::Result::Acknowledgement(
                        acknowledgement,
                    )
                }
                Err(error) => {
                    pb::realtime_set_web_rtc_remote_description_response::Result::Error(pb_error(
                        error,
                    ))
                }
            }),
        }))
    }

    async fn add_web_rtc_ice_candidate(
        &self,
        request: Request<pb::RealtimeAddWebRtcIceCandidateRequest>,
    ) -> Result<Response<pb::RealtimeAddWebRtcIceCandidateResponse>, Status> {
        // ICE mutations share the cancellable-request-safe Join/Leave gate.
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let offer_id = body.offer_id.filter(|id| valid_webrtc_offer_id(id));
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        // The gate is taken BEFORE any provider operation, keyed by this Call.
        let peer_lifecycle_guard = self.sfu_placement_transition_guard_for(&lookup).await;
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => {
                match self.authenticated_webrtc_claims(&token, &scope, &call_id, &session_id) {
                    Ok(claims) => {
                        let offer_id = offer_id.ok_or_else(|| {
                            Status::invalid_argument("missing transport offer identity")
                        })?;
                        let mline_index = body
                            .sdp_mline_index
                            .map(u16::try_from)
                            .transpose()
                            .map_err(|_| CanonicalError::new(CanonicalErrorCode::InvalidArgument));
                        match mline_index {
                            Ok(sdp_mline_index) => {
                                let candidate = WebRtcIceCandidate {
                                    session_id: claims.session_id.clone(),
                                    candidate: body.candidate,
                                    sdp_mid: body.sdp_mid,
                                    sdp_mline_index,
                                };
                                let provider = Arc::clone(&self.webrtc_provider);
                                let validation_service = (*self).clone();
                                let validation_claims = claims.clone();
                                let validation_token = token.clone();
                                // ICE may be accepted after a cross-process
                                // revoke. Never acknowledge stale signalling
                                // or leave its provider peer running.
                                match run_webrtc_lifecycle_operation_with_recheck(
                                    peer_lifecycle_guard,
                                    move || {
                                        provider.add_remote_candidate_if_offer_matches(
                                            &candidate, &offer_id,
                                        )
                                    },
                                    move || {
                                        validation_service.require_post_provider_webrtc_authority(
                                            &validation_token,
                                            &validation_claims,
                                        )
                                    },
                                )
                                .await
                                {
                                    Ok(()) => Ok(pb_acknowledgement(acknowledgement_for(
                                        claims.session_id.as_opaque().clone(),
                                    ))),
                                    Err(error) => Err(error),
                                }
                            }
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeAddWebRtcIceCandidateResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::realtime_add_web_rtc_ice_candidate_response::Result::Acknowledgement(
                        acknowledgement,
                    )
                }
                Err(error) => {
                    pb::realtime_add_web_rtc_ice_candidate_response::Result::Error(pb_error(error))
                }
            }),
        }))
    }

    async fn restart_web_rtc(
        &self,
        request: Request<pb::RealtimeRestartWebRtcRequest>,
    ) -> Result<Response<pb::RealtimeRestartWebRtcResponse>, Status> {
        // Serialize WebRTC peer creation and ICE restart with Join/Leave.
        // A provider operation completing late must not resurrect a retired lease.
        let token = decode_bearer_token(request.metadata());
        let body = request.into_inner();
        let expected = body.offer_id.filter(|id| valid_webrtc_offer_id(id));
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        // The gate is taken BEFORE any provider operation, keyed by this Call.
        let peer_lifecycle_guard = self.sfu_placement_transition_guard_for(&lookup).await;
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => {
                match self.authenticated_webrtc_claims(&token, &scope, &call_id, &session_id) {
                    Ok(claims) => {
                        let expected = expected.ok_or_else(|| {
                            Status::invalid_argument("missing transport offer identity")
                        })?;
                        let now_ms = self.now();
                        match now_ms.and_then(|value| {
                            u64::try_from(value.div_euclid(1_000))
                                .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
                        }) {
                            Ok(now_unix_seconds) => {
                                match webrtc_config_for_authenticated_claims(
                                    &self.webrtc_config,
                                    &claims,
                                    now_unix_seconds,
                                    ucr_webrtc::rtp_media_transport_enabled_from_env(),
                                ) {
                                    Ok(config) => {
                                        let ice_servers = config.ice_servers.clone();
                                        let provider = Arc::clone(&self.webrtc_provider);
                                        let validation_service = (*self).clone();
                                        let validation_claims = claims.clone();
                                        let validation_token = token.clone();
                                        match run_webrtc_lifecycle_operation_with_recheck(
                                            peer_lifecycle_guard,
                                            move || {
                                                provider.restart_session_if_offer_matches(
                                                    &config, &expected,
                                                )
                                            },
                                            move || {
                                                validation_service
                                                    .require_post_provider_webrtc_authority(
                                                        &validation_token,
                                                        &validation_claims,
                                                    )
                                            },
                                        )
                                        .await
                                        {
                                            Ok(description) => Ok(pb::RealtimeWebRtcOffer {
                                                offer_id: Some(ucr_webrtc::webrtc_offer_id(
                                                    &description.sdp,
                                                )),
                                                description: Some(pb_webrtc_description(
                                                    &description,
                                                )),
                                                ice_servers: ice_servers
                                                    .iter()
                                                    .map(pb_webrtc_ice_server)
                                                    .collect(),
                                            }),
                                            Err(error) => Err(error),
                                        }
                                    }
                                    Err(error) => Err(error),
                                }
                            }
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeRestartWebRtcResponse {
            result: Some(match result {
                Ok(offer) => pb::realtime_restart_web_rtc_response::Result::Offer(offer),
                Err(error) => pb::realtime_restart_web_rtc_response::Result::Error(pb_error(error)),
            }),
        }))
    }

    async fn close_web_rtc(
        &self,
        request: Request<pb::RealtimeCloseWebRtcRequest>,
    ) -> Result<Response<pb::RealtimeCloseWebRtcResponse>, Status> {
        // A cancelled close must not run after a newer Join/Start has passed the gate.
        let token = decode_bearer_token(request.metadata());
        let payload = request.into_inner();
        let offer_id = payload.offer_id;
        let lookup =
            decode_realtime_lookup_fields(payload.scope, payload.call_id, payload.session_id);
        // The gate is taken BEFORE any provider operation, keyed by this Call.
        let peer_lifecycle_guard = self.sfu_placement_transition_guard_for(&lookup).await;
        let result = match (token, lookup) {
            (Ok(token), Ok((scope, call_id, session_id))) => {
                match self.authenticated_webrtc_claims(&token, &scope, &call_id, &session_id) {
                    Ok(claims) => {
                        if !offer_id.as_deref().is_some_and(valid_webrtc_offer_id) {
                            return Ok(Response::new(pb::RealtimeCloseWebRtcResponse {
                                result: Some(pb::realtime_close_web_rtc_response::Result::Error(
                                    pb_error(CanonicalError::new(
                                        CanonicalErrorCode::InvalidArgument,
                                    )),
                                )),
                            }));
                        }
                        let provider = Arc::clone(&self.webrtc_provider);
                        let close_session_id = claims.session_id.clone();
                        let expected_offer_id = offer_id.expect("validated offer identifier");
                        match run_webrtc_lifecycle_operation(peer_lifecycle_guard, move || {
                            match provider.close_session_if_offer_matches(
                                &close_session_id,
                                &expected_offer_id,
                            ) {
                                Ok(()) | Err(WebRtcProviderError::SessionUnavailable) => Ok(()),
                                Err(error) => Err(error),
                            }
                        })
                        .await
                        {
                            Ok(()) => Ok(pb_acknowledgement(acknowledgement_for(
                                claims.session_id.as_opaque().clone(),
                            ))),
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        Ok(Response::new(pb::RealtimeCloseWebRtcResponse {
            result: Some(match result {
                Ok(acknowledgement) => {
                    pb::realtime_close_web_rtc_response::Result::Acknowledgement(acknowledgement)
                }
                Err(error) => pb::realtime_close_web_rtc_response::Result::Error(pb_error(error)),
            }),
        }))
    }
}

impl<C, A, S> crate::universal_conference_service::ConferenceAttendanceLiveReader
    for GrpcRealtimeService<C, A, S>
where
    C: ucr_core::ServiceQuotaClock,
    A: AuthorizationEvaluator,
    S: CallStore
        + GroupMessageStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + TrustedSigningKeyStore
        + TrustedSigningKeyResolver
        + EventJournalStore
        + UniversalConferenceStore
        + ConferenceJoinGrantStore
        + ServiceQuotaStore,
{
    fn authenticated_last_seen(
        &self,
        session: &crate::universal_conference_service::AttendanceLiveSession<'_>,
    ) -> Result<i64, CanonicalError> {
        let observe = || {
            self.registry
                .observe_attendance_session(
                    session.scope,
                    session.call_id,
                    session.participant,
                    session.session_id,
                    session.now_unix_ms,
                )
                .map_err(map_registry_error)?
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))
        };
        let before = observe()?;
        if before.joined_at_unix_ms != session.joined_at_unix_ms
            || before.sequence != session.sequence
        {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
        // Verify current canonical grant, Device, participant and Conference
        // through exactly the existing realtime transport authority. The
        // integration permission has already been checked by the reader.
        self.require_live_transport_claims(&before.claims)?;
        let after = observe()?;
        if before.claims != after.claims
            || before.join_generation != after.join_generation
            || before.joined_at_unix_ms != after.joined_at_unix_ms
            || before.sequence != after.sequence
            || after.last_seen_unix_ms < before.last_seen_unix_ms
        {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
        Ok(after.last_seen_unix_ms)
    }
}

impl<C, A, S> GrpcRealtimeService<C, A, S>
where
    C: ucr_core::ServiceQuotaClock,
    A: AuthorizationEvaluator,
    S: CallStore
        + GroupMessageStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + IdentityDeviceLookupStore
        + TrustedSigningKeyStore
        + TrustedSigningKeyResolver
        + EventJournalStore
        + UniversalConferenceStore
        + ConferenceJoinGrantStore
        + ServiceQuotaStore,
{
    /// Rotate a live direct-media bearer without joining a new transport.
    /// This internal owner is not a new HTTP admission route.
    ///
    /// # Errors
    /// Rejects invalid authority, stale generations and failed durable rotation.
    pub async fn renew_live_direct_media_grant<G>(
        &self,
        token: &str,
        expected_join_generation: u64,
        authorize: impl FnOnce(&RealtimeSessionClaims) -> Result<G, CanonicalError>,
    ) -> Result<ucr_realtime::IssuedJoinGrant, CanonicalError> {
        // Only this independently Device-authorized endpoint may recover a
        // lost rotation response. Ordinary media RPCs still require the exact
        // current durable bearer and reject all superseded credentials.
        let current = self
            .join_issuer
            .verify_signed_claims(token, self.now()?)
            .map_err(map_join_token_error)?;
        let _guard = self
            .sfu_placement_transition_guard(&current.scope, &current.call_id)
            .await;
        // Keep the independent Device authorization guard through rotation.
        let _device_authority = authorize(&current)?;
        let now = self.now()?;
        validate_device_claim(&*self.store, &current)?;
        self.require_accepted_conference_participant(&current)?;
        let record = self
            .store
            .conference_join_grant(&current.scope, &current.session_id)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
        // A retry after a committed rotation returns the current signed lease
        // without extending it again or changing the Join generation.
        let mut durable = current.clone();
        durable.issued_at_unix_ms = record.issued_at_unix_ms;
        durable.not_before_unix_ms = record.not_before_unix_ms;
        durable.expires_at_unix_ms = record.expires_at_unix_ms;
        require_durable_grant_matches_claims(&record, &durable)?;
        self.require_live_canonical_join_grant(&durable, now)?;
        if durable != current {
            if current.issued_at_unix_ms >= durable.issued_at_unix_ms
                || current.expires_at_unix_ms >= durable.expires_at_unix_ms
                || now >= current.expires_at_unix_ms
                || self
                    .registry
                    .current_join_generation(&durable, now)
                    .map_err(map_registry_error)?
                    != expected_join_generation
            {
                return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
            }
            return self
                .join_issuer
                .signed_grant_for_claims(&durable)
                .map_err(map_join_token_error);
        }
        if self
            .registry
            .current_join_generation(&current, now)
            .map_err(map_registry_error)?
            != expected_join_generation
        {
            return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
        }
        let mut next = current.clone();
        next.issued_at_unix_ms = now;
        next.not_before_unix_ms = now;
        // A bounded five-minute lease, not an unlimited transport permit.
        next.expires_at_unix_ms = now
            .checked_add(300_000)
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Internal))?;
        let signed = self
            .join_issuer
            .signed_grant_for_claims(&next)
            .map_err(map_join_token_error)?;
        self.store
            .renew_conference_join_grant(&record, now, next.expires_at_unix_ms, now)
            .map_err(map_store_error)?;
        // SQLite and the ephemeral registry cannot share one transaction.
        // On any failure after durable rotation, retire the credential rather
        // than restoring an obsolete grant or returning an unusable bearer.
        let result = self.complete_live_grant_rotation(&current, &next, expected_join_generation);
        if let Err(error) = result {
            self.store
                .revoke_conference_join_grant(&current.scope, &current.session_id)
                .map_err(map_store_error)?;
            return Err(error);
        }
        Ok(signed)
    }

    fn complete_live_grant_rotation(
        &self,
        current: &RealtimeSessionClaims,
        next: &RealtimeSessionClaims,
        expected_join_generation: u64,
    ) -> Result<(), CanonicalError> {
        let now = self.now()?;
        self.require_live_canonical_join_grant(next, now)?;
        self.require_accepted_conference_participant(next)?;
        validate_device_claim(&*self.store, next)?;
        self.registry
            .renew_live_claims(current, next, expected_join_generation, now)
            .map_err(map_registry_error)?;
        self.require_live_canonical_join_grant(next, self.now()?)?;
        Ok(())
    }

    fn prepare_observed_forward(
        &self,
        claims: &RealtimeSessionClaims,
        device_id: &DeviceId,
        envelope: &SfuForwardEnvelope,
    ) -> Result<Option<SfuValidatedForwardBatch>, CanonicalError> {
        let runtime = conference_runtime(self);
        let validated = runtime
            .validate_source_frame(&actor_for(claims), device_id, envelope)
            .map_err(|error| map_conference_error(&error))?;
        if let Some(observer) = self.validated_media_observer.as_ref() {
            observer.observe_validated_media(validated.media_frame())?;
        }
        runtime
            .prepare_forward_from_validated_source(validated)
            .map_err(|error| map_conference_error(&error))
    }

    /// Routes one already-encrypted endpoint media envelope through the exact canonical
    /// Conference/SFU path after revalidating long-lived session control and publish policy.
    ///
    /// This method is shared by gRPC media publication and the WebRTC E2EE `DataChannel` bridge.
    /// It never receives endpoint key material or media plaintext.
    ///
    /// # Errors
    /// Fails closed for revoked/expired sessions, invalid Device/source bindings, policy denial,
    /// malformed ciphertext, SFU validation failures or unavailable bounded routing state.
    /// Routes one already-encrypted endpoint media envelope through either the configured
    /// placement-aware horizontal data plane or the supplied local sink.
    ///
    /// Horizontal mode first performs the exact canonical Conference/SFU validation and derives one
    /// immutable validated forward batch. The complete bounded egress quota for that batch is
    /// charged before the first remote side effect so quota failure cannot create partial remote
    /// fan-out. The router then waits for concrete destination ingress receipts.
    ///
    /// # Errors
    /// Fails closed on the same canonical validation errors as the local path, quota exhaustion, or
    /// any placement/node routing failure.
    pub async fn forward_authenticated_e2ee_media_via_configured_route(
        &self,
        claims: &RealtimeSessionClaims,
        envelope: &SfuForwardEnvelope,
        local_sink: &dyn SfuForwardSink,
    ) -> Result<usize, CanonicalError> {
        let Some(router) = self.sfu_media_router.as_ref() else {
            return self.forward_authenticated_e2ee_media(claims, envelope, local_sink);
        };

        self.require_live_transport_claims(claims)?;
        self.registry
            .require_active_session(claims, self.now()?)
            .map_err(map_registry_error)?;
        let device_id = claims
            .device_id
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
        self.require_universal_publish_allowed(
            claims,
            envelope.frame.header.media_kind,
            envelope.frame.header.video_source_kind,
        )?;
        self.claim_universal_publisher_quota(claims)?;

        let bandwidth_quota = self.universal_bandwidth_quota(claims)?;
        let encoded_wire_bytes = if bandwidth_quota.is_some() {
            Some(
                encode_sfu_forward_envelope(envelope)
                    .map_err(|_| CanonicalError::new(CanonicalErrorCode::InvalidArgument))?
                    .len(),
            )
        } else {
            None
        };
        if let (Some((owner, max_aggregate_bandwidth_bps)), Some(wire_bytes)) =
            (&bandwidth_quota, encoded_wire_bytes)
        {
            self.registry
                .charge_aggregate_bandwidth(
                    owner,
                    *max_aggregate_bandwidth_bps,
                    wire_bytes,
                    self.now()?,
                )
                .map_err(map_registry_error)?;
        }
        let Some(batch) = self.prepare_observed_forward(claims, device_id, envelope)? else {
            return Ok(0);
        };

        if let (Some((owner, max_aggregate_bandwidth_bps)), Some(wire_bytes)) =
            (&bandwidth_quota, encoded_wire_bytes)
        {
            let egress_bytes = wire_bytes
                .checked_mul(batch.target_count())
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::ResourceExhausted))?;
            self.registry
                .charge_aggregate_bandwidth(
                    owner,
                    *max_aggregate_bandwidth_bps,
                    egress_bytes,
                    self.now()?,
                )
                .map_err(map_registry_error)?;
        }

        let outcome = router.forward_validated_batch(&batch).await?;
        // A destination receipt may arrive after a concurrent Hangup, Device revoke,
        // or session Leave. Remote ingress independently validates the media frame,
        // but a stale receipt must not restore media-ready state or report success.
        self.require_live_transport_claims(claims)?;
        self.registry
            .require_active_session(claims, self.now()?)
            .map_err(map_registry_error)?;
        if outcome.accepted_recipients > 0
            && let Some(transition) = self
                .registry
                .mark_media_ready(claims, self.now()?)
                .map_err(map_registry_error)?
        {
            self.append_attendance(&transition)?;
        }
        Ok(outcome.accepted_recipients)
    }

    /// Forwards one authenticated E2EE media envelope through the caller-provided SFU sink.
    ///
    /// # Errors
    /// Returns a canonical error when session/media validation, quota accounting, SFU forwarding,
    /// or attendance persistence fails.
    pub fn forward_authenticated_e2ee_media(
        &self,
        claims: &RealtimeSessionClaims,
        envelope: &SfuForwardEnvelope,
        sink: &dyn SfuForwardSink,
    ) -> Result<usize, CanonicalError> {
        // Snapshot before signed Join/Device/Call preflight. A revocation after this
        // point must invalidate the eventual recipient sink, not become a new baseline
        // when SfuRuntime first reads the revision after those checks.
        let expected_authorization_revision =
            self.authorization.authorization_revision().ok_or_else(|| {
                map_conference_error(&ConferenceError::Sfu(
                    ucr_sfu::SfuError::AuthorizationFenceUnavailable,
                ))
            })?;
        self.require_live_transport_claims(claims)?;
        self.registry
            .require_active_session(claims, self.now()?)
            .map_err(map_registry_error)?;
        let device_id = claims
            .device_id
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
        self.require_universal_publish_allowed(
            claims,
            envelope.frame.header.media_kind,
            envelope.frame.header.video_source_kind,
        )?;
        self.claim_universal_publisher_quota(claims)?;
        let bandwidth_quota = self.universal_bandwidth_quota(claims)?;
        let encoded_wire_bytes = if bandwidth_quota.is_some() {
            Some(
                encode_sfu_forward_envelope(envelope)
                    .map_err(|_| CanonicalError::new(CanonicalErrorCode::InvalidArgument))?
                    .len(),
            )
        } else {
            None
        };
        let now_unix_ms = self.now()?;
        if let (Some((owner, max_aggregate_bandwidth_bps)), Some(wire_bytes)) =
            (&bandwidth_quota, encoded_wire_bytes)
        {
            self.registry
                .charge_aggregate_bandwidth(
                    owner,
                    *max_aggregate_bandwidth_bps,
                    wire_bytes,
                    now_unix_ms,
                )
                .map_err(map_registry_error)?;
        }
        let Some(batch) = self.prepare_observed_forward(claims, device_id, envelope)? else {
            return Ok(0);
        };

        // Dispatch is an authorization boundary: revalidate each target at
        // actual sink emission, not only when the immutable batch was prepared.
        let sfu = ucr_sfu::SfuRuntime::new(
            &*self.authorization,
            &*self.store,
            &PreparedGroupMediaE2eeCapabilities,
            &PreparedSfuCapabilities,
        );
        let outcome = if let (Some((owner, max_aggregate_bandwidth_bps)), Some(wire_bytes)) =
            (bandwidth_quota, encoded_wire_bytes)
        {
            let quota_sink = BandwidthQuotaSink {
                inner: sink,
                registry: &self.registry,
                owner,
                max_aggregate_bandwidth_bps,
                wire_bytes,
                now_unix_ms,
                quota_error: Mutex::new(None),
            };
            // Session-scoped forwarding deliberately bypasses the optional authorization
            // cache: the revision snapshot predates Join admission and is held through
            // the actual sink acceptance.
            match dispatch_validated_forward_batch_at_revision(
                &sfu,
                &batch,
                expected_authorization_revision,
                &quota_sink,
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    if let Some(quota_error) = quota_sink.quota_error()? {
                        return Err(map_registry_error(quota_error));
                    }
                    return Err(map_conference_error(&ConferenceError::Sfu(error)));
                }
            }
        } else {
            dispatch_validated_forward_batch_at_revision(
                &sfu,
                &batch,
                expected_authorization_revision,
                sink,
            )
            .map_err(|error| map_conference_error(&ConferenceError::Sfu(error)))?
        };
        // The synchronous sink can finish after a concurrent Hangup, Device revoke,
        // or Leave. As with horizontal routing, never acknowledge stale delivery
        // or promote media-ready from a no-longer-authorized session.
        self.require_live_transport_claims(claims)?;
        self.registry
            .require_active_session(claims, self.now()?)
            .map_err(map_registry_error)?;
        if outcome.accepted_recipients > 0
            && let Some(transition) = self
                .registry
                .mark_media_ready(claims, self.now()?)
                .map_err(map_registry_error)?
        {
            self.append_attendance(&transition)?;
        }
        Ok(outcome.accepted_recipients)
    }

    // A redeemed direct-media grant identifies the already joined connection.
    // The durable record still owns revocation, and the registry owns liveness.
    fn require_joined_direct_authority(
        &self,
        claims: &RealtimeSessionClaims,
        now: i64,
    ) -> Result<(), CanonicalError> {
        self.registry
            .require_active_session(claims, now)
            .map_err(map_registry_error)?;
        self.require_redeemed_direct_claims(claims, now)
    }

    fn require_redeemed_direct_claims(
        &self,
        claims: &RealtimeSessionClaims,
        now: i64,
    ) -> Result<(), CanonicalError> {
        let record = self
            .store
            .conference_join_grant(&claims.scope, &claims.session_id)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
        require_durable_grant_matches_claims(&record, claims)?;
        if record.integration_id.as_opaque().as_str() != "ucr-first-party-direct-media"
            || record.revoked
            || !record.redeemed
            || now < record.not_before_unix_ms
        {
            return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
        }
        validate_device_claim(&*self.store, claims)?;
        self.require_accepted_conference_participant(claims)
    }

    /// PROTOTYPE (`UCR_MEDIA_TRANSPORT=rtp`): canonical publish authority for
    /// one encrypted RTP route, re-evaluated by the SFU at most every 250 ms.
    /// RTP packets carry no UCR frame header to authorize per frame, so the
    /// same live Join/Device/Call, session and publish-policy checks used by
    /// the `DataChannel` route are applied to the publishing session instead.
    ///
    /// # Errors
    /// Fails closed exactly where the `DataChannel` route would refuse media.
    pub fn authorize_encrypted_rtp_publish(
        &self,
        claims: &RealtimeSessionClaims,
        media_kind: MediaKind,
    ) -> Result<(), CanonicalError> {
        self.require_live_transport_claims(claims)?;
        self.registry
            .require_active_session(claims, self.now()?)
            .map_err(map_registry_error)?;
        let source = (media_kind == MediaKind::Video).then_some(VideoSourceKind::Camera);
        self.require_universal_publish_allowed(claims, media_kind, source)?;
        // The DataChannel route checks the same per-kind send permission in
        // SfuRuntime before validation and again before fan-out.
        self.authorize_encrypted_rtp_permission(claims, encrypted_rtp_permissions(media_kind).0)?;
        self.claim_universal_publisher_quota(claims)
    }

    /// r11 native RTP screen share: the same live Join/Device/Call, session,
    /// video send permission and publisher quota as the camera route, but the
    /// canonical screen-share policy (`screen_share_allowed`) instead of the
    /// camera policy. Frames on this route are still E2EE-sealed in WASM with
    /// video source kind `screen_share`; receivers reject cross-source frames.
    ///
    /// # Errors
    /// Fails closed exactly where the `DataChannel` screen route would refuse.
    pub fn authorize_encrypted_rtp_screen_publish(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        self.require_live_transport_claims(claims)?;
        self.registry
            .require_active_session(claims, self.now()?)
            .map_err(map_registry_error)?;
        self.require_universal_publish_allowed(
            claims,
            MediaKind::Video,
            Some(VideoSourceKind::ScreenShare),
        )?;
        self.authorize_encrypted_rtp_permission(
            claims,
            encrypted_rtp_permissions(MediaKind::Video).0,
        )?;
        self.claim_universal_publisher_quota(claims)
    }

    /// Resolve the durable bandwidth policy outside the packet loop. The returned
    /// meter charges the same registry window as the canonical `DataChannel` sink.
    ///
    /// # Errors
    /// Denies stale authority or unavailable policy.
    pub fn encrypted_rtp_bandwidth_charge(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<ucr_webrtc::RtpBandwidthCharge, CanonicalError>
    where
        C: 'static,
    {
        self.require_live_transport_claims(claims)?;
        let quota = self.universal_bandwidth_quota(claims)?;
        let clock = Arc::clone(&self.clock);
        let registry = Arc::clone(&self.registry);
        Ok(Arc::new(move |bytes| {
            let Some((owner, limit)) = &quota else {
                return true;
            };
            clock.now_unix_ms().is_ok_and(|now| {
                registry
                    .charge_aggregate_bandwidth(owner, *limit, bytes, now)
                    .is_ok()
            })
        }))
    }

    /// Recheck the receiving Device, live Call and per-kind receive permission
    /// before experimental RTP routing (the `DataChannel` fan-out checks the
    /// same receive permission for every recipient).
    ///
    /// # Errors
    /// Returns the canonical authorization rejection for a retired recipient or
    /// a recipient without the media-kind receive permission.
    pub fn authorize_encrypted_rtp_receive(
        &self,
        claims: &RealtimeSessionClaims,
        media_kind: MediaKind,
    ) -> Result<(), CanonicalError> {
        self.require_live_transport_claims(claims)?;
        self.registry
            .require_active_session(claims, self.now()?)
            .map_err(map_registry_error)?;
        self.authorize_encrypted_rtp_permission(claims, encrypted_rtp_permissions(media_kind).1)
    }

    fn authorize_encrypted_rtp_permission(
        &self,
        claims: &RealtimeSessionClaims,
        permission: &str,
    ) -> Result<(), CanonicalError> {
        self.authorization.authorize_in_call(
            &ucr_model::AuthorizationRequest {
                subject: actor_for(claims),
                permission: permission.to_owned(),
                resource_scope: claims.scope.clone(),
            },
            &claims.call_id,
        )
    }

    fn require_live_transport_claims(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        let now = self.now()?;
        // Direct media uses the joined connection fence plus current durable
        // revocation, Device and Call authority. Legacy conference grants retain
        // their original time-bound transport policy.
        if claims.uses_joined_connection_lifetime() {
            self.require_joined_direct_authority(claims, now)?;
        } else {
            self.require_live_canonical_join_grant(claims, now)?;
            validate_device_claim(&*self.store, claims)?;
            self.require_accepted_conference_participant(claims)?;
        }
        self.require_live_universal_conference(claims)
    }

    fn now(&self) -> Result<i64, CanonicalError> {
        self.clock
            .now_unix_ms()
            .map_err(|_| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))
    }

    // WebRTC and encrypted media admission must not renew connected presence.
    // The explicit generation-fenced Heartbeat RPC is the sole lease refresher.
    // This is a read-only membership check, not a substitute for a per-operation
    // Join-generation authorization fence (still required for stale-tab isolation).
    fn authenticated_webrtc_claims(
        &self,
        token: &str,
        scope: &TenantScope,
        call_id: &CallId,
        session_id: &SessionId,
    ) -> Result<RealtimeSessionClaims, CanonicalError> {
        let claims = self.authenticated_claims(token, scope, call_id, session_id)?;
        self.require_accepted_conference_participant(&claims)?;
        self.require_live_universal_conference(&claims)?;
        self.registry
            .require_active_session(&claims, self.now()?)
            .map_err(map_registry_error)?;
        Ok(claims)
    }

    // Cross-process revoke/Hangup may commit while create_session/restart_session
    // blocks. The same worker-owned Join/Leave guard must cover this fresh
    // canonical read AND the provider close; never return a stale SDP/TURN offer.
    fn require_post_provider_webrtc_authority(
        &self,
        token: &str,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        let authorization = self
            .authenticated_webrtc_claims(token, &claims.scope, &claims.call_id, &claims.session_id)
            .and_then(|current| {
                if current == *claims {
                    Ok(())
                } else {
                    Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated))
                }
            });
        if let Err(error) = authorization {
            // Preserve retry coordinates if the provider cannot close. A
            // failed close is never acknowledged as successful.
            self.registry
                .queue_webrtc_close(claims)
                .map_err(map_registry_error)?;
            match self.webrtc_provider.close_session(&claims.session_id) {
                Ok(()) | Err(WebRtcProviderError::SessionUnavailable) => {
                    self.acknowledge_pending_webrtc_close(
                        &claims.scope,
                        &claims.call_id,
                        &claims.session_id,
                    )?;
                }
                Err(_) => {
                    return Err(CanonicalError::new(
                        CanonicalErrorCode::TemporarilyUnavailable,
                    ));
                }
            }
            return Err(error);
        }
        Ok(())
    }

    fn redeemed_claims(
        &self,
        token: &str,
        scope: &TenantScope,
        call_id: &CallId,
        session_id: &SessionId,
    ) -> Result<RealtimeSessionClaims, CanonicalError> {
        let claims = self
            .join_issuer
            .verify_signed_claims(token, self.now()?)
            .map_err(map_join_token_error)?;
        if claims.scope != *scope || claims.call_id != *call_id || claims.session_id != *session_id
        {
            return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
        }
        if let Some(record) = self
            .store
            .conference_join_grant(scope, session_id)
            .map_err(map_store_error)?
        {
            require_durable_grant_matches_claims(&record, &claims)?;
            if record.revoked {
                return Err(map_join_token_error(JoinTokenError::Revoked));
            }
            if record.use_policy == ConferenceJoinGrantUsePolicy::SingleUse && record.redeemed {
                return Err(map_join_token_error(JoinTokenError::AlreadyUsed));
            }
            match self.store.redeem_conference_join_grant(scope, session_id) {
                Ok(_) => {}
                Err(DurableStoreError::PermissionDenied) => {
                    return Err(map_join_token_error(JoinTokenError::Revoked));
                }
                Err(DurableStoreError::Conflict) => {
                    return Err(map_join_token_error(JoinTokenError::AlreadyUsed));
                }
                Err(error) => return Err(map_store_error(error)),
            }
        } else {
            if requires_durable_first_party_join(&claims) {
                return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
            }
            let legacy = self
                .join_issuer
                .redeem(token, self.now()?)
                .map_err(map_join_token_error)?;
            if legacy != claims {
                return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
            }
        }
        validate_device_claim(&*self.store, &claims)?;
        Ok(claims)
    }

    fn authenticated_claims(
        &self,
        token: &str,
        scope: &TenantScope,
        call_id: &CallId,
        session_id: &SessionId,
    ) -> Result<RealtimeSessionClaims, CanonicalError> {
        let now = self.now()?;
        let claims = if call_id.as_opaque().as_str().starts_with("fp-m-") {
            let claims = self
                .join_issuer
                .authenticate_joined_connection(token, &self.registry, now)
                .map_err(map_join_token_error)?;
            self.require_joined_direct_authority(&claims, now)?;
            claims
        } else {
            authenticate_realtime_bearer_claims(&*self.store, &self.join_issuer, token, now)?
        };
        if claims.scope != *scope || claims.call_id != *call_id || claims.session_id != *session_id
        {
            return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
        }
        Ok(claims)
    }

    // Heartbeat still requires the live registry entry to *succeed*. Check
    // the same durable Call and Device permission first so only the exact
    // authorized caller can learn that its own entry no longer exists.
    fn authenticated_heartbeat_claims(
        &self,
        token: &str,
        scope: &TenantScope,
        call_id: &CallId,
        session_id: &SessionId,
    ) -> Result<RealtimeSessionClaims, CanonicalError> {
        if !call_id.as_opaque().as_str().starts_with("fp-m-") {
            let claims = self.authenticated_claims(token, scope, call_id, session_id)?;
            self.require_accepted_conference_participant(&claims)?;
            return Ok(claims);
        }
        let claims = self
            .join_issuer
            .verify_identity_for_terminal_reason(token)
            .map_err(map_join_token_error)?;
        if claims.scope != *scope || claims.call_id != *call_id || claims.session_id != *session_id
        {
            return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
        }
        self.require_redeemed_direct_claims(&claims, self.now()?)?;
        Ok(claims)
    }

    /// r11: true only if the bearer is a validly signed Join token for exactly
    /// this (scope, call, session), its durable Join grant was redeemed by that
    /// participant, and the canonical Call is Terminated with reason Completed
    /// (an explicit Hangup or host end). Heartbeat timeout, network loss and
    /// policy revocation never produce Completed. Read-only; no new storage.
    fn call_explicitly_ended_for_bearer(
        &self,
        token: Option<&String>,
        lookup: Option<&(TenantScope, CallId, SessionId)>,
    ) -> bool {
        let (Some(token), Some((scope, call_id, session_id))) = (token, lookup) else {
            return false;
        };
        let Ok(claims) = self.join_issuer.verify_identity_for_terminal_reason(token) else {
            return false;
        };
        if claims.scope != *scope || claims.call_id != *call_id || claims.session_id != *session_id
        {
            return false;
        }
        let Ok(Some(record)) = self.store.conference_join_grant(scope, session_id) else {
            return false;
        };
        if require_durable_grant_matches_claims(&record, &claims).is_err() || !record.redeemed {
            return false;
        }
        let Ok(snapshot) = conference_runtime(self).snapshot(&actor_for(&claims), scope, call_id)
        else {
            return false;
        };
        snapshot.call.signalling_state == CallSignallingState::Terminated
            && snapshot.call.termination_reason == Some(ucr_model::CallTerminationReason::Completed)
            && snapshot
                .call
                .participants
                .iter()
                .any(|participant| participant.principal == claims.participant)
    }

    fn ensure_accepted_conference_participant_for_join(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        const MAX_JOIN_ACCEPT_ATTEMPTS: usize = 4;
        let actor = actor_for(claims);
        for _ in 0..MAX_JOIN_ACCEPT_ATTEMPTS {
            let snapshot = conference_runtime(self)
                .snapshot(&actor, &claims.scope, &claims.call_id)
                .map_err(|error| map_conference_error(&error))?;
            // An ended Call is never (re-)admitted, even on a reconnect path
            // that skips the entry gate; the cleanup sweep is only eventual.
            if snapshot.call.signalling_state == CallSignallingState::Terminated {
                return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
            }
            let participant = snapshot
                .call
                .participants
                .iter()
                .find(|participant| {
                    participant.principal == claims.participant
                        && participant.left_revision.is_none()
                })
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PolicyDenied))?;
            match participant.state {
                CallParticipantState::Accepted => {
                    self.ensure_canonical_media_negotiation(claims)?;
                    return self.require_active_universal_participant(claims, &snapshot.group_id);
                }
                CallParticipantState::Invited | CallParticipantState::Ringing => {}
                CallParticipantState::Rejected
                | CallParticipantState::Busy
                | CallParticipantState::Left => {
                    return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
                }
            }
            self.require_active_universal_participant(claims, &snapshot.group_id)?;
            let event_id = EventId::from_opaque(
                OpaqueId::new(format!("rj-{}", claims.session_id.as_opaque().as_str()))
                    .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
            );
            let signal = CallSignal {
                event_id,
                scope: claims.scope.clone(),
                call_id: claims.call_id.clone(),
                expected_revision: snapshot.call.revision,
                kind: CallSignalKind::Accept,
            };
            match self.store.apply_call_signal(&actor, &signal) {
                Ok(_) => self.ensure_canonical_media_negotiation(claims)?,
                Err(DurableStoreError::Conflict) => {}
                Err(error) => return Err(map_store_error(error)),
            }
        }
        Err(CanonicalError::new(CanonicalErrorCode::Conflict))
    }

    fn require_accepted_conference_participant(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        let actor = actor_for(claims);
        let snapshot = conference_runtime(self)
            .snapshot(&actor, &claims.scope, &claims.call_id)
            .map_err(|error| map_conference_error(&error))?;
        let accepted = snapshot.call.signalling_state != CallSignallingState::Terminated
            && snapshot.call.participants.iter().any(|participant| {
                participant.principal == claims.participant
                    && participant.state == CallParticipantState::Accepted
                    && participant.left_revision.is_none()
            });
        if !accepted {
            return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
        }
        self.require_active_universal_participant(claims, &snapshot.group_id)
    }

    fn require_active_universal_participant(
        &self,
        claims: &RealtimeSessionClaims,
        group_id: &GroupId,
    ) -> Result<(), CanonicalError> {
        // A first-party direct-media Call is not a Universal Conference.
        // Its absence from universal_conference_profile must not bypass the
        // canonical Group membership gate after an endpoint MLS removal.
        // Recheck the current durable Group projection at every realtime
        // admission/publication boundary, including after Join was signed.
        if claims.call_id.as_opaque().as_str().starts_with("fp-m-") {
            let membership = self
                .store
                .group_membership(&claims.scope, group_id, &claims.participant)
                .map_err(map_store_error)?;
            if !membership.is_some_and(|member| member.state == ucr_model::GroupMemberState::Active)
            {
                return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
            }
        }
        let Some(_) = self
            .store
            .universal_conference_profile(&claims.scope, group_id)
            .map_err(map_store_error)?
        else {
            return Ok(());
        };
        let participant = self
            .store
            .universal_conference_participant(&claims.scope, group_id, &claims.participant)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PolicyDenied))?;
        if participant.active {
            Ok(())
        } else {
            Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied))
        }
    }

    fn realtime_admission_state(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<pb::RealtimeAdmissionState, CanonicalError> {
        let actor = actor_for(claims);
        let snapshot = conference_runtime(self)
            .snapshot(&actor, &claims.scope, &claims.call_id)
            .map_err(|error| map_conference_error(&error))?;
        // A terminated Call must never be reported as Admitted merely because
        // its Group has no Universal Conference profile. This state is used by
        // MLS admission and realtime transport authorization as well as Join.
        if snapshot.call.signalling_state == CallSignallingState::Terminated {
            return Ok(pb::RealtimeAdmissionState::Closed);
        }
        // A plain first-party media Group has no Universal Conference profile.
        // Enforce its current Group membership BEFORE the early Admitted return.
        self.require_active_universal_participant(claims, &snapshot.group_id)?;
        let Some(conference) = self
            .store
            .universal_conference_profile(&claims.scope, &snapshot.group_id)
            .map_err(map_store_error)?
        else {
            return Ok(pb::RealtimeAdmissionState::Admitted);
        };
        Ok(match conference.lifecycle {
            UniversalConferenceLifecycle::Waiting => pb::RealtimeAdmissionState::WaitingRoom,
            UniversalConferenceLifecycle::Live => pb::RealtimeAdmissionState::Admitted,
            UniversalConferenceLifecycle::Scheduled
            | UniversalConferenceLifecycle::Ending
            | UniversalConferenceLifecycle::Ended => pb::RealtimeAdmissionState::Closed,
        })
    }

    /// Binds an Active conference Call to one canonical media negotiation.
    ///
    /// Universal conference creation leaves negotiation empty. Encrypted SFU
    /// frames are rejected until the Call carries the exact reference and
    /// generation the endpoints will use. The initiator applies one idempotent
    /// `MediaRenegotiation` the first time the Call becomes Active.
    fn ensure_canonical_media_negotiation(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        for _ in 0..4 {
            let call = self
                .store
                .call(&claims.scope, &claims.call_id)
                .map_err(map_store_error)?
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
            if call.media_negotiation_ref.is_some() {
                return Ok(());
            }
            if call.signalling_state != CallSignallingState::Active {
                return Ok(());
            }
            let initiator = ScopedPrincipal {
                scope: claims.scope.clone(),
                principal: call.initiated_by.clone(),
            };
            let signal = CallSignal {
                event_id: EventId::from_opaque(canonical_negotiation_event_id(&call.call_id)?),
                scope: claims.scope.clone(),
                call_id: call.call_id.clone(),
                expected_revision: call.revision,
                kind: CallSignalKind::MediaRenegotiation {
                    negotiation_ref: canonical_negotiation_ref(&call.call_id)?,
                },
            };
            match self.store.apply_call_signal(&initiator, &signal) {
                Ok(_) => return Ok(()),
                Err(DurableStoreError::Conflict) => {}
                Err(error) => return Err(map_store_error(error)),
            }
        }
        Err(CanonicalError::new(CanonicalErrorCode::Conflict))
    }

    fn live_media_binding(
        &self,
        claims: &RealtimeSessionClaims,
        committed_devices: Option<&(String, String)>,
    ) -> Option<LiveMediaBinding> {
        let snapshot = conference_runtime(self)
            .snapshot(&actor_for(claims), &claims.scope, &claims.call_id)
            .ok()?;
        let negotiation_ref = snapshot.call.media_negotiation_ref.clone();
        let negotiation_generation = snapshot.call.media_negotiation_generation;
        let mut trusted_device_keys = Vec::new();
        for participant in &snapshot.call.participants {
            if participant.state != CallParticipantState::Accepted
                || participant.left_revision.is_some()
            {
                continue;
            }
            let Some(binding) = self
                .store
                .principal_identity_binding(&claims.scope, &participant.principal)
                .ok()
                .flatten()
            else {
                continue;
            };
            let device_id = if let Some((creator, recipient)) = committed_devices {
                // Only the canonical MLS Add pair is eligible. Resolve each
                // exact Device through the existing lifecycle owner and check
                // its Identity and active state, even if that Identity owns
                // additional active Devices. Never infer a key from a Join URL.
                let matches = [creator, recipient]
                    .iter()
                    .filter_map(|raw| {
                        let id = DeviceId::from_opaque(OpaqueId::new((*raw).clone()).ok()?);
                        let descriptor = self.store.device(&claims.scope, &id).ok()??;
                        (descriptor.identity_id == binding.identity_id
                            && descriptor.state == DeviceLifecycleState::Active)
                            .then_some(id)
                    })
                    .collect::<Vec<_>>();
                let [device_id] = matches.as_slice() else {
                    continue;
                };
                device_id.clone()
            } else {
                // Legacy non-first-party conference behaviour is unchanged.
                let Ok(devices) =
                    self.store
                        .active_devices_for_identity(&claims.scope, &binding.identity_id, 2)
                else {
                    continue;
                };
                let [device] = devices.as_slice() else {
                    continue;
                };
                device.device_id.clone()
            };
            let Some(key) = self
                .store
                .active_trusted_signing_key(&claims.scope, &device_id)
                .ok()
                .flatten()
            else {
                continue;
            };
            if key.public_key.len() != 32 {
                continue;
            }
            trusted_device_keys.push(pb::RealtimeEndpointTrustKey {
                device_id: Some(pb_opaque(device_id.as_opaque())),
                key_id: Some(pb_opaque(key.key_id.as_opaque())),
                public_key: key.public_key,
            });
        }
        Some(LiveMediaBinding {
            negotiation_ref,
            negotiation_generation,
            group_crypto_epoch: snapshot.group_crypto_epoch,
            group_crypto_state_ref: snapshot.group_crypto_state_ref,
            trusted_device_keys,
        })
    }

    fn mls_admission_context(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(GroupId, pb::RealtimeMlsEndpointStateMode), CanonicalError> {
        // A still-valid signed bearer and local registry lease are insufficient
        // after a different process terminates the canonical Call. Do not
        // expose MLS admission descriptors or register a KeyPackage for it.
        self.require_live_universal_conference(claims)?;
        let actor = actor_for(claims);
        let snapshot = conference_runtime(self)
            .snapshot(&actor, &claims.scope, &claims.call_id)
            .map_err(|error| map_conference_error(&error))?;
        self.require_active_universal_participant(claims, &snapshot.group_id)?;
        let device_id = claims
            .device_id
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
        let store = self
            .mls_admission_store
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::CapabilityMismatch))?;
        let membership = store
            .group_membership(&claims.scope, &snapshot.group_id, &claims.participant)
            .map_err(map_store_error)?;
        // First-party Calls use their endpoint-owned signed Add/Welcome
        // ledger, not the legacy realtime rkp- admission mechanism. Creator
        // has no Welcome; recipient's Welcome has a canonical fp- event.
        // Fail closed on a missing pair, stale membership/epoch or server
        // custody rather than re-registering or accepting server MLS.
        if claims.call_id.as_opaque().as_str().starts_with("fp-m-") {
            let active_member = membership
                .as_ref()
                .is_some_and(|member| member.state == ucr_model::GroupMemberState::Active);
            let device = claims
                .device_id
                .as_ref()
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
            let pair = store
                .endpoint_mls_direct_call_device_pair(&claims.scope, &snapshot.group_id)
                .map_err(map_store_error)?
                .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
            if !active_member
                || snapshot.group_crypto_epoch == 0
                || !snapshot.group_id.as_opaque().as_str().starts_with("fp-mg-")
                || !first_party_committed_device_matches_principal(
                    &snapshot.call,
                    &claims.participant,
                    device,
                    &pair,
                )
                || store
                    .server_possesses_mls_group(&claims.scope, &snapshot.group_id)
                    .map_err(|error| map_group_mls_store_error(&error))?
            {
                return Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure));
            }
            return Ok((snapshot.group_id, pb::RealtimeMlsEndpointStateMode::Restore));
        }
        let bootstrap = store
            .mls_bootstrap_for_device(&claims.scope, &snapshot.group_id, device_id)
            .map_err(|error| map_group_mls_store_error(&error))?;
        let mode = match (membership, bootstrap) {
            (None, _) | (Some(_), None) => pb::RealtimeMlsEndpointStateMode::Register,
            (Some(_), Some(bootstrap))
                if bootstrap
                    .admission_event_id
                    .as_opaque()
                    .as_str()
                    .starts_with("rkp-") =>
            {
                pb::RealtimeMlsEndpointStateMode::Restore
            }
            (Some(_), Some(_)) => pb::RealtimeMlsEndpointStateMode::LegacyServerOwned,
        };
        Ok((snapshot.group_id, mode))
    }

    fn register_endpoint_mls_key_package(
        &self,
        claims: &RealtimeSessionClaims,
        key_package: Vec<u8>,
    ) -> Result<(), CanonicalError> {
        if key_package.is_empty() || key_package.len() > MAX_MLS_KEY_PACKAGE_BYTES {
            return Err(CanonicalError::new(CanonicalErrorCode::InvalidArgument));
        }
        let device_id = claims
            .device_id
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
        let (group_id, mode) = self.mls_admission_context(claims)?;
        if mode != pb::RealtimeMlsEndpointStateMode::Register {
            return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
        }
        let store = self
            .mls_admission_store
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::CapabilityMismatch))?;
        // A Universal Conference additionally requires its active participant
        // profile. A plain MLS Group Call (e.g. the per-Call media Group of a
        // first-party direct Call) has no such profile; its authority is the
        // active Group membership checked immediately below.
        self.require_active_universal_participant(claims, &group_id)?;

        let membership = store
            .group_membership(&claims.scope, &group_id, &claims.participant)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PolicyDenied))?;
        if membership.state != ucr_model::GroupMemberState::Active {
            return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
        }

        let group = store
            .group(&claims.scope, &group_id)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
        let owner_principal = match &group.ownership {
            GroupOwnership::PersonOwned(owner) => owner.clone(),
            _ => return Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
        };
        let owner_binding = store
            .principal_identity_binding(&claims.scope, &owner_principal)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Conflict))?;
        let owner_devices = store
            .active_devices_for_identity(&claims.scope, &owner_binding.identity_id, 2)
            .map_err(map_store_error)?;
        let [owner_device] = owner_devices.as_slice() else {
            return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
        };
        let owner = ScopedPrincipal {
            scope: claims.scope.clone(),
            principal: owner_principal,
        };
        let event_id = EventId::from_opaque(
            OpaqueId::new(format!("rkp-{}", claims.session_id.as_opaque().as_str()))
                .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?,
        );
        store
            .admit_mls_device(
                &owner,
                &owner_device.device_id,
                &group_id,
                &claims.participant,
                &event_id,
                &MlsDeviceAdmission {
                    device_id: device_id.clone(),
                    key_package,
                },
            )
            .map_err(|error| map_group_mls_store_error(&error))?;
        Ok(())
    }

    fn device_bound_mls_bootstrap(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<MlsDeviceBootstrap, CanonicalError> {
        self.require_live_universal_conference(claims)?;
        let device_id = claims
            .device_id
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
        let actor = actor_for(claims);
        let snapshot = conference_runtime(self)
            .snapshot(&actor, &claims.scope, &claims.call_id)
            .map_err(|error| map_conference_error(&error))?;
        let store = self
            .mls_bootstrap_store
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::CapabilityMismatch))?;
        let bootstrap = store
            .mls_bootstrap_for_device(&claims.scope, &snapshot.group_id, device_id)
            .map_err(|error| map_group_mls_store_error(&error))?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::NotFound))?;
        let current_ref = bootstrap
            .current_crypto_state
            .state_ref
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
        if bootstrap.group_id != snapshot.group_id
            || bootstrap.current_crypto_state.epoch != snapshot.group_crypto_epoch
            || current_ref != &snapshot.group_crypto_state_ref
        {
            return Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure));
        }
        Ok(bootstrap)
    }

    fn require_live_universal_conference(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        match self.realtime_admission_state(claims)? {
            pb::RealtimeAdmissionState::Admitted => Ok(()),
            pb::RealtimeAdmissionState::WaitingRoom => {
                Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied).with_retry_after(2_000))
            }
            pb::RealtimeAdmissionState::Closed
            | pb::RealtimeAdmissionState::CallEnded
            | pb::RealtimeAdmissionState::Unspecified => {
                Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied))
            }
        }
    }

    fn require_entry_open_for_join(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        let actor = actor_for(claims);
        let snapshot = conference_runtime(self)
            .snapshot(&actor, &claims.scope, &claims.call_id)
            .map_err(|error| map_conference_error(&error))?;
        let Some(conference) = self
            .store
            .universal_conference_profile(&claims.scope, &snapshot.group_id)
            .map_err(map_store_error)?
        else {
            return Ok(());
        };
        let participant = self
            .store
            .universal_conference_participant(
                &claims.scope,
                &snapshot.group_id,
                &claims.participant,
            )
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PolicyDenied))?;
        if participant.role == ConferenceParticipantRole::Attendee && !conference.entry_open {
            Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied).with_retry_after(2_000))
        } else {
            Ok(())
        }
    }

    fn effective_universal_media_policy(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<Option<EffectiveRealtimeMediaPolicy>, CanonicalError> {
        let actor = actor_for(claims);
        let snapshot = conference_runtime(self)
            .snapshot(&actor, &claims.scope, &claims.call_id)
            .map_err(|error| map_conference_error(&error))?;
        let Some(_) = self
            .store
            .universal_conference_profile(&claims.scope, &snapshot.group_id)
            .map_err(map_store_error)?
        else {
            return Ok(None);
        };
        let participant = self
            .store
            .universal_conference_participant(
                &claims.scope,
                &snapshot.group_id,
                &claims.participant,
            )
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::PolicyDenied))?;
        if !participant.active {
            return Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied));
        }
        Ok(Some(EffectiveRealtimeMediaPolicy {
            publish_audio_allowed: !participant.audio_muted && participant.publish_audio_allowed,
            publish_camera_allowed: participant.camera_allowed && participant.publish_video_allowed,
            screen_share_allowed: participant.screen_share_allowed,
        }))
    }

    fn claim_universal_publisher_quota(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<(), CanonicalError> {
        let actor = actor_for(claims);
        let snapshot = conference_runtime(self)
            .snapshot(&actor, &claims.scope, &claims.call_id)
            .map_err(|error| map_conference_error(&error))?;
        let Some(conference) = self
            .store
            .universal_conference_profile(&claims.scope, &snapshot.group_id)
            .map_err(map_store_error)?
        else {
            return Ok(());
        };
        let owner = ScopedPrincipal {
            scope: claims.scope.clone(),
            principal: ucr_model::PrincipalRef {
                principal_id: PrincipalId::from_opaque(
                    conference.integration_id.as_opaque().clone(),
                ),
                kind: PrincipalKind::ServiceAccount,
            },
        };
        let Some(limit) = self
            .store
            .service_resource_quota_policy(&owner)
            .map_err(map_store_error)?
            .and_then(|policy| policy.max_concurrent_publishers)
        else {
            return Ok(());
        };
        self.registry
            .claim_publisher_slot(claims, &owner, limit, self.now()?)
            .map_err(map_registry_error)
    }

    fn universal_bandwidth_quota(
        &self,
        claims: &RealtimeSessionClaims,
    ) -> Result<Option<(ScopedPrincipal, u64)>, CanonicalError> {
        let actor = actor_for(claims);
        let snapshot = conference_runtime(self)
            .snapshot(&actor, &claims.scope, &claims.call_id)
            .map_err(|error| map_conference_error(&error))?;
        let Some(conference) = self
            .store
            .universal_conference_profile(&claims.scope, &snapshot.group_id)
            .map_err(map_store_error)?
        else {
            return Ok(None);
        };
        let owner = ScopedPrincipal {
            scope: claims.scope.clone(),
            principal: ucr_model::PrincipalRef {
                principal_id: PrincipalId::from_opaque(
                    conference.integration_id.as_opaque().clone(),
                ),
                kind: PrincipalKind::ServiceAccount,
            },
        };
        let limit = self
            .store
            .service_resource_quota_policy(&owner)
            .map_err(map_store_error)?
            .and_then(|policy| policy.max_aggregate_bandwidth_bps);
        Ok(limit.map(|limit| (owner, limit)))
    }

    fn require_universal_publish_allowed(
        &self,
        claims: &RealtimeSessionClaims,
        media_kind: MediaKind,
        video_source_kind: Option<VideoSourceKind>,
    ) -> Result<(), CanonicalError> {
        let Some(policy) = self.effective_universal_media_policy(claims)? else {
            return Ok(());
        };
        let allowed = match (media_kind, video_source_kind) {
            (MediaKind::Audio, None) => policy.publish_audio_allowed,
            (MediaKind::Video, Some(VideoSourceKind::Camera)) => policy.publish_camera_allowed,
            (MediaKind::Video, Some(VideoSourceKind::ScreenShare)) => policy.screen_share_allowed,
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied))
        }
    }

    /// Reaps local realtime/WebRTC and ephemeral Conference state whose durable authority has
    /// already ended.
    ///
    /// This sweep is intentionally node-local. Every realtime node runs it against the shared
    /// durable Conference/Call state, so a separate management API process never needs access to
    /// another node's in-memory registry. When horizontal SFU placement is enabled, the sweep uses
    /// the same serialized placement transition and bounded retry queue as ordinary expiry cleanup.
    ///
    /// # Errors
    /// Returns explicit durable-store, registry, WebRTC-provider, attendance-event, placement, or
    /// runtime-state failures. Placement release failures remain queued for retry; ephemeral Call
    /// state is cleared only after placement cleanup succeeds.
    /// Retires and closes every node-local realtime session for one already-terminal Call.
    ///
    /// Unlike the periodic global sweep, this targeted boundary is suitable for a
    /// first-party Hangup response: unrelated Calls cannot delay or fail this Call's
    /// provider acknowledgement. It uses the same canonical registry, per-Call Join/Leave
    /// gate, provider-close retry queue and configured SFU placement lifecycle as the
    /// background cleanup worker.
    ///
    /// # Errors
    /// Returns a canonical conflict if the Call is not terminal, or an explicit
    /// attendance, provider-close, placement, registry or durable-store failure. A
    /// failed provider close remains queued for the background retry worker.
    pub async fn close_terminated_call_sessions(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
    ) -> Result<usize, CanonicalError> {
        let now_unix_ms = self.now()?;
        let placement_guard = self.sfu_placement_transition_guard(scope, call_id).await;
        if self.cleanup_decision(scope, call_id)? != RuntimeCallCleanupDecision::Cleanup {
            return Err(CanonicalError::new(CanonicalErrorCode::Conflict));
        }
        if self.sfu_placement_lifecycle.is_some() {
            self.registry
                .queue_call_cleanup_candidate(scope, call_id)
                .map_err(map_registry_error)?;
        }
        let active_claims = self
            .registry
            .active_claims_at(now_unix_ms)
            .map_err(map_registry_error)?;
        let mut sweep = RealtimeCleanupSweep::default();
        let (_retired_sessions, attendance_error) = self.retire_closed_call_sessions(
            scope,
            call_id,
            &active_claims,
            now_unix_ms,
            &mut sweep,
        )?;
        drop(placement_guard);

        let mut first_error = None;
        // Include closes queued by an earlier failed Leave, not only sessions
        // retired by this request. Try every exact coordinate before returning.
        let pending = self
            .registry
            .pending_webrtc_closes()
            .map_err(map_registry_error)?;
        for (_, _, session_id) in pending
            .into_iter()
            .filter(|(pending_scope, pending_call, _)| {
                pending_scope == scope && pending_call == call_id
            })
        {
            if let Err(error) = self
                .confirm_pending_webrtc_close(scope, call_id, &session_id)
                .await
            {
                first_error.get_or_insert(error);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }

        let _placement_guard = self.sfu_placement_transition_guard(scope, call_id).await;
        if self.has_pending_webrtc_close_for_call(scope, call_id)? {
            return Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            ));
        }
        self.release_sfu_call_placement_for_call_if_inactive(scope, call_id, self.now()?)
            .await?;
        self.conference_state
            .clear_call_ephemeral_state(scope, call_id)
            .map_err(|error| map_conference_error(&error))?;
        attendance_error.map_or(Ok(sweep.sessions_reaped), Err)
    }

    /// Runs one bounded cleanup sweep for durable closed Calls and local realtime providers.
    ///
    /// Failed provider closes remain in the canonical retry queue; placement is not released
    /// until every targeted provider close has been acknowledged.
    ///
    /// # Errors
    /// Returns a canonical error when the clock, durable cleanup, provider close, attendance
    /// persistence, or SFU placement transition cannot be completed safely.
    pub async fn cleanup_closed_conferences_once(
        &self,
    ) -> Result<RealtimeCleanupSweep, CanonicalError> {
        let now_unix_ms = self.now()?;
        self.cleanup_closed_conferences_at(now_unix_ms).await
    }

    // A failing provider must not prevent the other revoked peers from being
    // closed. Every failed coordinate remains in the canonical registry's
    // shutdown-only queue; no live downlink is reauthorized on retry.
    async fn retry_pending_webrtc_closes(
        &self,
        now_unix_ms: i64,
        pending: Vec<(TenantScope, CallId, SessionId)>,
    ) -> Result<(), CanonicalError> {
        const MAX_PARALLEL_CLOSE_RETRIES: usize = 8;
        // Independent revoked Calls must not wait behind one blocked provider.
        // Bound concurrency, preserve the one canonical shutdown queue, and
        // serialize placement release with fresh Join only AFTER close.
        let mut pending = pending.into_iter();
        let mut in_flight = tokio::task::JoinSet::new();
        let mut first_error = None;
        loop {
            while in_flight.len() < MAX_PARALLEL_CLOSE_RETRIES {
                let Some((scope, call_id, session_id)) = pending.next() else {
                    break;
                };
                let provider = Arc::clone(&self.webrtc_provider);
                let close_in_flight = Arc::clone(&self.webrtc_close_in_flight);
                in_flight.spawn(async move {
                    let close = close_pending_webrtc_provider(
                        provider,
                        session_id.clone(),
                        close_in_flight,
                    )
                    .await;
                    (scope, call_id, session_id, close)
                });
            }
            let Some(completed) = in_flight.join_next().await else {
                break;
            };
            let Ok((scope, call_id, session_id, close)) = completed else {
                // A failed task cannot discard its canonical retry entry.
                first_error.get_or_insert(CanonicalError::new(CanonicalErrorCode::Internal));
                continue;
            };
            let result = match close
                .and_then(|()| self.acknowledge_pending_webrtc_close(&scope, &call_id, &session_id))
            {
                Ok(()) => {
                    let _placement_guard =
                        self.sfu_placement_transition_guard(&scope, &call_id).await;
                    self.release_sfu_call_placement_for_call_if_inactive(
                        &scope,
                        &call_id,
                        now_unix_ms,
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn retire_closed_call_sessions(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
        active_claims: &[RealtimeSessionClaims],
        now_unix_ms: i64,
        sweep: &mut RealtimeCleanupSweep,
    ) -> Result<(Vec<SessionId>, Option<CanonicalError>), CanonicalError> {
        let mut retired = Vec::new();
        let mut attendance_error = None;
        for claims in active_claims
            .iter()
            .filter(|claims| claims.scope == *scope && claims.call_id == *call_id)
        {
            let generation = match self.registry.current_join_generation(claims, now_unix_ms) {
                Ok(generation) => generation,
                Err(RealtimeRegistryError::SessionUnavailable) => continue,
                Err(error) => return Err(map_registry_error(error)),
            };
            self.registry
                .queue_webrtc_close(claims)
                .map_err(map_registry_error)?;
            let transition = self
                .registry
                .leave_if_sequence(claims, generation, now_unix_ms)
                .map_err(map_registry_error)?;
            if let Err(error) = self.append_attendance(&transition) {
                attendance_error.get_or_insert(error);
            }
            sweep.sessions_reaped = sweep.sessions_reaped.saturating_add(1);
            retired.push(claims.session_id.clone());
        }
        Ok((retired, attendance_error))
    }

    async fn cleanup_closed_conferences_at(
        &self,
        now_unix_ms: i64,
    ) -> Result<RealtimeCleanupSweep, CanonicalError> {
        let active_claims = self
            .registry
            .active_claims_at(now_unix_ms)
            .map_err(map_registry_error)?;
        let mut calls = BTreeMap::<Vec<u8>, (TenantScope, CallId)>::new();
        for claims in &active_claims {
            insert_cleanup_call(&mut calls, &claims.scope, &claims.call_id);
        }
        for (scope, call_id) in self
            .conference_state
            .tracked_calls()
            .map_err(|error| map_conference_error(&error))?
        {
            insert_cleanup_call(&mut calls, &scope, &call_id);
        }

        let mut sweep = RealtimeCleanupSweep {
            inspected_calls: calls.len(),
            ..RealtimeCleanupSweep::default()
        };
        // Snapshot older shutdowns before retiring newly terminated Calls.
        // A blocked provider retry must not delay another Call's SFU retirement.
        let previously_pending = self
            .registry
            .pending_webrtc_closes()
            .map_err(map_registry_error)?;
        let mut first_error = None;
        // Retire *every* terminated Call before awaiting any provider close.
        // A newly blocked provider must not leave a different terminated Call's
        // SFU downlinks active for the duration of its close timeout.
        let mut retired_calls = Vec::new();
        for (_, (scope, call_id)) in calls {
            if self.cleanup_decision(&scope, &call_id)? != RuntimeCallCleanupDecision::Cleanup {
                continue;
            }
            sweep.closed_calls = sweep.closed_calls.saturating_add(1);

            let placement_guard = self.sfu_placement_transition_guard(&scope, &call_id).await;
            if self.sfu_placement_lifecycle.is_some() {
                self.registry
                    .queue_call_cleanup_candidate(&scope, &call_id)
                    .map_err(map_registry_error)?;
            }

            let (retired_sessions, attendance_error) = self.retire_closed_call_sessions(
                &scope,
                &call_id,
                &active_claims,
                now_unix_ms,
                &mut sweep,
            )?;
            drop(placement_guard);
            retired_calls.push((scope, call_id, retired_sessions, attendance_error));
        }

        // Provider shutdown and placement release follow the complete SFU
        // retirement pass. Keep the existing per-Call retry/acknowledgement
        // fences: no placement is released until its closes are confirmed.
        for (scope, call_id, retired_sessions, attendance_error) in retired_calls {
            let mut first_cleanup_error = None;
            for session_id in retired_sessions {
                if let Err(error) = self
                    .confirm_pending_webrtc_close(&scope, &call_id, &session_id)
                    .await
                {
                    first_cleanup_error.get_or_insert(error);
                }
            }
            // A failed evidence write stays in the attendance handoff. It
            // must not delay actual transport/placement/ephemeral cleanup.
            if let Some(error) = attendance_error {
                first_error.get_or_insert(error);
            }
            // Serialize placement release with any concurrent fresh Join.
            let _placement_guard = self.sfu_placement_transition_guard(&scope, &call_id).await;
            if let Some(error) = first_cleanup_error {
                first_error.get_or_insert(error);
                continue;
            }

            // A prior Leave may have retired a different peer of this Call
            // before this sweep. If its provider close still lacks an
            // acknowledgement, do not release placement or erase the Call's
            // ephemeral cleanup coordinates. The retry queue remains the
            // canonical shutdown fence, even when no active peer remains.
            if self.has_pending_webrtc_close_for_call(&scope, &call_id)? {
                continue;
            }

            if let Some(lifecycle) = &self.sfu_placement_lifecycle {
                // A failed release is retryable through the existing Call
                // cleanup candidate. Do not starve unrelated terminated Calls.
                if let Err(error) = lifecycle.release_call_placement(&scope, &call_id).await {
                    first_error.get_or_insert(error);
                    continue;
                }
                self.registry
                    .acknowledge_expired_call_cleanup(&scope, &call_id)
                    .map_err(map_registry_error)?;
            }

            // Clearing one Call's ephemeral state must not starve the rest of
            // the terminated Call sweep after their downlinks were retired.
            match self
                .conference_state
                .clear_call_ephemeral_state(&scope, &call_id)
            {
                Ok(removed) => {
                    sweep.ephemeral_entries_removed =
                        sweep.ephemeral_entries_removed.saturating_add(removed);
                }
                Err(error) => {
                    first_error.get_or_insert(map_conference_error(&error));
                }
            }
        }
        // Newly queued shutdowns already had one close attempt above. Retry
        // only the preexisting queue, avoiding two attempts in one sweep.
        if let Err(error) = self
            .retry_pending_webrtc_closes(now_unix_ms, previously_pending)
            .await
        {
            first_error.get_or_insert(error);
        }
        let attendance_retry = self.retry_pending_attendance().map(|()| sweep);
        first_error.map_or(attendance_retry, Err)
    }

    fn cleanup_decision(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
    ) -> Result<RuntimeCallCleanupDecision, CanonicalError> {
        let Some(call) = self.store.call(scope, call_id).map_err(map_store_error)? else {
            return Ok(RuntimeCallCleanupDecision::Keep);
        };
        if call.signalling_state == CallSignallingState::Terminated {
            return Ok(RuntimeCallCleanupDecision::Cleanup);
        }
        let Some(group) = self
            .store
            .group_for_conversation(scope, &call.conversation.conversation_id)
            .map_err(map_store_error)?
        else {
            return Ok(RuntimeCallCleanupDecision::Keep);
        };
        let Some(conference) = self
            .store
            .universal_conference_profile(scope, &group.group_id)
            .map_err(map_store_error)?
        else {
            return Ok(RuntimeCallCleanupDecision::Keep);
        };
        if matches!(
            conference.lifecycle,
            UniversalConferenceLifecycle::Ending | UniversalConferenceLifecycle::Ended
        ) {
            Ok(RuntimeCallCleanupDecision::Cleanup)
        } else {
            Ok(RuntimeCallCleanupDecision::Keep)
        }
    }

    fn append_attendance(&self, transition: &AttendanceTransition) -> Result<(), CanonicalError> {
        self.attendance_handoff.submit(transition)?;
        self.flush_attendance(&AttendanceTarget::for_transition(transition))
    }

    fn flush_attendance(&self, target: &AttendanceTarget) -> Result<(), CanonicalError> {
        self.attendance_handoff.drain(
            target,
            |transition| prepare_attendance_events(&*self.store, transition),
            |events| {
                if let [event] = events {
                    self.store
                        .append_event(event)
                        .map(|_| ())
                        .map_err(map_store_error)
                } else {
                    self.store
                        .append_events_atomically(events)
                        .map(|_| ())
                        .map_err(map_store_error)
                }
            },
        )
    }

    fn retry_pending_attendance(&self) -> Result<(), CanonicalError> {
        let mut first_error = None;
        for target in self.attendance_handoff.targets()? {
            if let Err(error) = self.flush_attendance(&target) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

fn insert_cleanup_call(
    calls: &mut BTreeMap<Vec<u8>, (TenantScope, CallId)>,
    scope: &TenantScope,
    call_id: &CallId,
) {
    let mut key = Vec::new();
    key.extend_from_slice(scope.tenant_id.as_opaque().as_wire_bytes());
    key.push(0);
    if let Some(namespace_id) = scope.namespace_id.as_ref() {
        key.extend_from_slice(namespace_id.as_opaque().as_wire_bytes());
    }
    key.push(0);
    key.extend_from_slice(call_id.as_opaque().as_wire_bytes());
    calls
        .entry(key)
        .or_insert_with(|| (scope.clone(), call_id.clone()));
}

fn conference_runtime<C, A, S>(
    service: &GrpcRealtimeService<C, A, S>,
) -> ConferenceRuntime<
    '_,
    A,
    S,
    PreparedGroupMediaE2eeCapabilities,
    PreparedSfuCapabilities,
    PreparedConferenceCapabilities,
>
where
    A: AuthorizationEvaluator,
    S: CallStore
        + GroupMessageStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + TrustedSigningKeyResolver,
{
    static GROUP_MEDIA: PreparedGroupMediaE2eeCapabilities = PreparedGroupMediaE2eeCapabilities;
    static SFU: PreparedSfuCapabilities = PreparedSfuCapabilities;
    static CONFERENCE: PreparedConferenceCapabilities = PreparedConferenceCapabilities;
    ConferenceRuntime::with_state(
        &*service.authorization,
        &*service.store,
        &GROUP_MEDIA,
        &SFU,
        &CONFERENCE,
        Arc::clone(&service.conference_state),
    )
}

pub(crate) fn decode_bearer_token(metadata: &MetadataMap) -> Result<String, CanonicalError> {
    let value = metadata
        .get(REALTIME_AUTHORIZATION_METADATA_KEY)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?
        .to_str()
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
    let token = value
        .strip_prefix(REALTIME_BEARER_PREFIX)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
    if token.is_empty() {
        return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
    }
    Ok(token.to_owned())
}

fn decode_realtime_lookup(
    value: impl Into<RealtimeLookupFields>,
) -> Result<(TenantScope, CallId, SessionId), CanonicalError> {
    let value = value.into();
    decode_realtime_lookup_fields(value.scope, value.call_id, value.session_id)
}

struct RealtimeLookupFields {
    scope: Option<pb::TenantScope>,
    call_id: Option<pb::OpaqueId>,
    session_id: Option<pb::OpaqueId>,
}

impl From<pb::RealtimeJoinRequest> for RealtimeLookupFields {
    fn from(value: pb::RealtimeJoinRequest) -> Self {
        Self {
            scope: value.scope,
            call_id: value.call_id,
            session_id: value.session_id,
        }
    }
}

impl From<pb::RealtimeLeaveRequest> for RealtimeLookupFields {
    fn from(value: pb::RealtimeLeaveRequest) -> Self {
        Self {
            scope: value.scope,
            call_id: value.call_id,
            session_id: value.session_id,
        }
    }
}

impl From<pb::RealtimeGetActiveSpeakerRequest> for RealtimeLookupFields {
    fn from(value: pb::RealtimeGetActiveSpeakerRequest) -> Self {
        Self {
            scope: value.scope,
            call_id: value.call_id,
            session_id: value.session_id,
        }
    }
}

impl From<pb::RealtimeStartWebRtcRequest> for RealtimeLookupFields {
    fn from(value: pb::RealtimeStartWebRtcRequest) -> Self {
        Self {
            scope: value.scope,
            call_id: value.call_id,
            session_id: value.session_id,
        }
    }
}

impl From<pb::RealtimeRestartWebRtcRequest> for RealtimeLookupFields {
    fn from(value: pb::RealtimeRestartWebRtcRequest) -> Self {
        Self {
            scope: value.scope,
            call_id: value.call_id,
            session_id: value.session_id,
        }
    }
}

impl From<pb::RealtimeCloseWebRtcRequest> for RealtimeLookupFields {
    fn from(value: pb::RealtimeCloseWebRtcRequest) -> Self {
        Self {
            scope: value.scope,
            call_id: value.call_id,
            session_id: value.session_id,
        }
    }
}

impl From<pb::RealtimeSubscribeMediaRequest> for RealtimeLookupFields {
    fn from(value: pb::RealtimeSubscribeMediaRequest) -> Self {
        Self {
            scope: value.scope,
            call_id: value.call_id,
            session_id: value.session_id,
        }
    }
}

fn decode_realtime_lookup_fields(
    scope: Option<pb::TenantScope>,
    call_id: Option<pb::OpaqueId>,
    session_id: Option<pb::OpaqueId>,
) -> Result<(TenantScope, CallId, SessionId), CanonicalError> {
    Ok((
        decode_scope(scope.ok_or_else(invalid_argument)?)?,
        CallId::from_opaque(decode_opaque(call_id)?),
        SessionId::from_opaque(decode_opaque(session_id)?),
    ))
}

fn decode_adaptive_media_telemetry(
    value: pb::AdaptiveMediaTelemetry,
) -> Result<AdaptiveMediaTelemetry, CanonicalError> {
    let packet_loss_basis_points =
        u16::try_from(value.packet_loss_basis_points).map_err(|_| invalid_argument())?;
    let cpu_utilization_percent =
        u8::try_from(value.cpu_utilization_percent).map_err(|_| invalid_argument())?;
    let gpu_utilization_percent = value
        .gpu_utilization_percent
        .map(u8::try_from)
        .transpose()
        .map_err(|_| invalid_argument())?;
    let battery_percent = u8::try_from(value.battery_percent).map_err(|_| invalid_argument())?;
    let thermal_state = match pb::MediaThermalState::try_from(value.thermal_state)
        .map_err(|_| invalid_argument())?
    {
        pb::MediaThermalState::Nominal => MediaThermalState::Nominal,
        pb::MediaThermalState::Elevated => MediaThermalState::Elevated,
        pb::MediaThermalState::Serious => MediaThermalState::Serious,
        pb::MediaThermalState::Critical => MediaThermalState::Critical,
        pb::MediaThermalState::Unspecified => return Err(invalid_argument()),
    };
    Ok(AdaptiveMediaTelemetry {
        estimated_bandwidth_bps: value.estimated_bandwidth_bps,
        packet_loss_basis_points,
        jitter_ms: value.jitter_ms,
        rtt_ms: value.rtt_ms,
        cpu_utilization_percent,
        gpu_utilization_percent,
        battery_percent,
        external_power: value.external_power,
        thermal_state,
    })
}

fn pb_adaptive_media_decision(value: &AdaptiveMediaDecision) -> pb::AdaptiveMediaDecision {
    pb::AdaptiveMediaDecision {
        stage: match value.stage {
            AdaptiveMediaStage::Video1080p => pb::AdaptiveMediaStage::Video1080p,
            AdaptiveMediaStage::Video720p => pb::AdaptiveMediaStage::Video720p,
            AdaptiveMediaStage::Video480p => pb::AdaptiveMediaStage::Video480p,
            AdaptiveMediaStage::VideoLowFps => pb::AdaptiveMediaStage::VideoLowFps,
            AdaptiveMediaStage::Audio => pb::AdaptiveMediaStage::Audio,
            AdaptiveMediaStage::AudioLowBitrate => pb::AdaptiveMediaStage::AudioLowBitrate,
            AdaptiveMediaStage::EventualFallbackRequired => {
                pb::AdaptiveMediaStage::EventualFallbackRequired
            }
        } as i32,
        changed: value.changed,
        requires_media_renegotiation: value.requires_media_renegotiation,
        video: value.video.as_ref().map(|video| pb::VideoCodecConfig {
            codec_capability_id: video.codec_capability_id.clone(),
            width: video.width,
            height: video.height,
            frame_rate: video.frame_rate,
            target_bitrate_bps: video.target_bitrate_bps,
        }),
        opus_target_bitrate_bps: value.opus_target_bitrate_bps,
        deferred_fallbacks: value
            .deferred_fallbacks
            .iter()
            .map(|fallback| {
                (match fallback {
                    DeferredMediaFallback::VoiceMessage => pb::DeferredMediaFallback::VoiceMessage,
                    DeferredMediaFallback::Text => pb::DeferredMediaFallback::Text,
                    DeferredMediaFallback::StoreAndForward => {
                        pb::DeferredMediaFallback::StoreAndForward
                    }
                }) as i32
            })
            .collect(),
        pressures: value
            .pressures
            .iter()
            .map(|pressure| {
                (match pressure {
                    AdaptiveMediaPressure::Bandwidth => pb::AdaptiveMediaPressure::Bandwidth,
                    AdaptiveMediaPressure::PacketLoss => pb::AdaptiveMediaPressure::PacketLoss,
                    AdaptiveMediaPressure::Jitter => pb::AdaptiveMediaPressure::Jitter,
                    AdaptiveMediaPressure::Rtt => pb::AdaptiveMediaPressure::Rtt,
                    AdaptiveMediaPressure::Cpu => pb::AdaptiveMediaPressure::Cpu,
                    AdaptiveMediaPressure::Gpu => pb::AdaptiveMediaPressure::Gpu,
                    AdaptiveMediaPressure::Battery => pb::AdaptiveMediaPressure::Battery,
                    AdaptiveMediaPressure::Thermal => pb::AdaptiveMediaPressure::Thermal,
                }) as i32
            })
            .collect(),
    }
}

fn decode_media_subscription(
    value: pb::ConferenceMediaSubscription,
) -> Result<ConferenceMediaSubscription, CanonicalError> {
    Ok(ConferenceMediaSubscription {
        source: decode_principal_ref(value.source.ok_or_else(invalid_argument)?)?,
        media_kind: decode_media_kind(value.media_kind)?,
        stream_id: value
            .stream_id
            .map(|opaque| decode_opaque(Some(opaque)))
            .transpose()?,
    })
}

fn decode_media_kind(value: i32) -> Result<MediaKind, CanonicalError> {
    match pb::MediaKind::try_from(value).map_err(|_| invalid_argument())? {
        pb::MediaKind::Unspecified => Err(invalid_argument()),
        pb::MediaKind::Audio => Ok(MediaKind::Audio),
        pb::MediaKind::Video => Ok(MediaKind::Video),
    }
}

pub(crate) fn decode_sfu_forward_envelope(
    value: pb::SfuForwardEnvelope,
) -> Result<SfuForwardEnvelope, CanonicalError> {
    let frame = value.frame.ok_or_else(invalid_argument)?;
    let header = frame.header.ok_or_else(invalid_argument)?;
    let nonce: [u8; 24] = frame.nonce.try_into().map_err(|_| invalid_argument())?;
    let signature = frame.source_signature.ok_or_else(invalid_argument)?;
    let media_kind = decode_media_kind(header.media_kind)?;
    let header_version = decode_group_media_header_version(header.header_version)?;
    let video_source_kind =
        decode_group_media_video_source(header_version, media_kind, header.video_source_kind)?;
    Ok(SfuForwardEnvelope {
        frame: EncryptedGroupMediaFrame {
            header: GroupMediaFrameHeader {
                scope: decode_scope(header.scope.ok_or_else(invalid_argument)?)?,
                call_id: CallId::from_opaque(decode_opaque(header.call_id)?),
                group_id: GroupId::from_opaque(decode_opaque(header.group_id)?),
                stream_id: decode_opaque(header.stream_id)?,
                source: decode_principal_ref(header.source.ok_or_else(invalid_argument)?)?,
                source_device_id: DeviceId::from_opaque(decode_opaque(header.source_device_id)?),
                negotiation_ref: decode_opaque(header.negotiation_ref)?,
                negotiation_generation: header.negotiation_generation,
                crypto_epoch: header.crypto_epoch,
                crypto_state_ref: decode_opaque(header.crypto_state_ref)?,
                crypto_suite: decode_crypto_suite(header.crypto_suite)?,
                header_version,
                media_kind,
                video_source_kind,
                sequence: header.sequence,
                media_timestamp: header.media_timestamp,
                keyframe: header.keyframe,
            },
            nonce,
            ciphertext: frame.ciphertext,
            source_signature: GroupMediaSourceSignature {
                key_id: KeyId::from_opaque(decode_opaque(signature.key_id)?),
                algorithm_id: signature.algorithm_id,
                algorithm_version: signature.algorithm_version,
                signature: signature.signature,
            },
        },
    })
}

fn decode_group_media_header_version(value: u32) -> Result<u8, CanonicalError> {
    match value {
        0 | 1 => Ok(GROUP_MEDIA_FRAME_HEADER_V1),
        2 => Ok(GROUP_MEDIA_FRAME_HEADER_V2),
        _ => Err(invalid_argument()),
    }
}

fn decode_group_media_video_source(
    header_version: u8,
    media_kind: MediaKind,
    value: Option<i32>,
) -> Result<Option<VideoSourceKind>, CanonicalError> {
    match (header_version, media_kind, value) {
        (GROUP_MEDIA_FRAME_HEADER_V1 | GROUP_MEDIA_FRAME_HEADER_V2, MediaKind::Audio, None) => {
            Ok(None)
        }
        (GROUP_MEDIA_FRAME_HEADER_V1, MediaKind::Video, None) => Ok(Some(VideoSourceKind::Camera)),
        (
            GROUP_MEDIA_FRAME_HEADER_V1 | GROUP_MEDIA_FRAME_HEADER_V2,
            MediaKind::Video,
            Some(value),
        ) => match pb::VideoSourceKind::try_from(value).map_err(|_| invalid_argument())? {
            pb::VideoSourceKind::Camera => Ok(Some(VideoSourceKind::Camera)),
            pb::VideoSourceKind::ScreenShare if header_version == GROUP_MEDIA_FRAME_HEADER_V2 => {
                Ok(Some(VideoSourceKind::ScreenShare))
            }
            _ => Err(invalid_argument()),
        },
        _ => Err(invalid_argument()),
    }
}

fn decode_crypto_suite(value: i32) -> Result<CryptoSuite, CanonicalError> {
    match pb::CryptoSuite::try_from(value).map_err(|_| invalid_argument())? {
        pb::CryptoSuite::Unspecified => Err(invalid_argument()),
        pb::CryptoSuite::UcrV1 => Ok(CryptoSuite::UcrV1),
    }
}

pub(crate) fn pb_sfu_forward_envelope(value: &SfuForwardEnvelope) -> pb::SfuForwardEnvelope {
    pb::SfuForwardEnvelope {
        frame: Some(pb::EncryptedGroupMediaFrame {
            header: Some(pb::GroupMediaFrameHeader {
                scope: Some(pb_scope(&value.frame.header.scope)),
                call_id: Some(pb_opaque(value.frame.header.call_id.as_opaque())),
                group_id: Some(pb_opaque(value.frame.header.group_id.as_opaque())),
                stream_id: Some(pb_opaque(&value.frame.header.stream_id)),
                source: Some(pb_principal_ref(&value.frame.header.source)),
                source_device_id: Some(pb_opaque(value.frame.header.source_device_id.as_opaque())),
                negotiation_ref: Some(pb_opaque(&value.frame.header.negotiation_ref)),
                negotiation_generation: value.frame.header.negotiation_generation,
                crypto_epoch: value.frame.header.crypto_epoch,
                crypto_state_ref: Some(pb_opaque(&value.frame.header.crypto_state_ref)),
                crypto_suite: pb_crypto_suite(value.frame.header.crypto_suite),
                media_kind: (match value.frame.header.media_kind {
                    MediaKind::Audio => pb::MediaKind::Audio,
                    MediaKind::Video => pb::MediaKind::Video,
                }) as i32,
                sequence: value.frame.header.sequence,
                media_timestamp: value.frame.header.media_timestamp,
                keyframe: value.frame.header.keyframe,
                header_version: u32::from(value.frame.header.header_version),
                video_source_kind: value.frame.header.video_source_kind.map(|source| {
                    (match source {
                        VideoSourceKind::Camera => pb::VideoSourceKind::Camera,
                        VideoSourceKind::ScreenShare => pb::VideoSourceKind::ScreenShare,
                    }) as i32
                }),
            }),
            nonce: value.frame.nonce.to_vec(),
            ciphertext: value.frame.ciphertext.clone(),
            source_signature: Some(pb::GroupMediaSourceSignature {
                key_id: Some(pb_opaque(value.frame.source_signature.key_id.as_opaque())),
                algorithm_id: value.frame.source_signature.algorithm_id.clone(),
                algorithm_version: value.frame.source_signature.algorithm_version,
                signature: value.frame.source_signature.signature.clone(),
            }),
        }),
    }
}

fn validate_chat_text(content: &[u8]) -> Result<(), CanonicalError> {
    if content.is_empty() || std::str::from_utf8(content).is_err() {
        return Err(invalid_argument());
    }
    Ok(())
}

fn pb_realtime_chat_message(message: &MessageEnvelope) -> pb::RealtimeChatMessage {
    pb::RealtimeChatMessage {
        message_id: Some(pb_opaque(message.message_id.as_opaque())),
        author: Some(pb_actor_ref(&message.author)),
        created_at_unix_ms: message.created_at_unix_ms,
        logical_order: message.logical_order,
        content: message.content.clone(),
    }
}

fn pb_realtime_media_policy(policy: EffectiveRealtimeMediaPolicy) -> pb::RealtimeMediaPolicy {
    pb::RealtimeMediaPolicy {
        publish_audio_allowed: Some(policy.publish_audio_allowed),
        publish_camera_allowed: Some(policy.publish_camera_allowed),
        screen_share_allowed: Some(policy.screen_share_allowed),
    }
}

fn pb_mls_crypto_state(
    state: &ucr_model::GroupCryptoState,
) -> Result<pb::RealtimeMlsCryptoState, CanonicalError> {
    let state_ref = state
        .state_ref
        .as_ref()
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
    Ok(pb::RealtimeMlsCryptoState {
        crypto_epoch: state.epoch,
        crypto_state_ref: Some(pb_opaque(state_ref)),
    })
}

fn pb_mls_bootstrap(
    bootstrap: MlsDeviceBootstrap,
) -> Result<pb::RealtimeMlsBootstrap, CanonicalError> {
    let welcome_crypto_state = pb_mls_crypto_state(&bootstrap.welcome_crypto_state)?;
    let current_crypto_state = pb_mls_crypto_state(&bootstrap.current_crypto_state)?;
    let subsequent_commits = bootstrap
        .subsequent_commits
        .into_iter()
        .map(|commit| {
            Ok(pb::RealtimeMlsBootstrapCommit {
                commit: commit.commit,
                next_crypto_state: Some(pb_mls_crypto_state(&commit.next_crypto_state)?),
            })
        })
        .collect::<Result<Vec<_>, CanonicalError>>()?;
    Ok(pb::RealtimeMlsBootstrap {
        group_id: Some(pb_opaque(bootstrap.group_id.as_opaque())),
        welcome: bootstrap.welcome,
        welcome_crypto_state: Some(welcome_crypto_state),
        subsequent_commits,
        current_crypto_state: Some(current_crypto_state),
    })
}

fn pb_realtime_session(
    claims: &RealtimeSessionClaims,
    admission: pb::RealtimeAdmissionState,
    media_policy: Option<EffectiveRealtimeMediaPolicy>,
    session_sequence: u64,
) -> pb::RealtimeSession {
    pb::RealtimeSession {
        scope: Some(pb_scope(&claims.scope)),
        call_id: Some(pb_opaque(claims.call_id.as_opaque())),
        session_id: Some(pb_opaque(claims.session_id.as_opaque())),
        participant: Some(pb_principal_ref(&claims.participant)),
        device_id: claims
            .device_id
            .as_ref()
            .map(|device_id| pb_opaque(device_id.as_opaque())),
        expires_at_unix_ms: claims.expires_at_unix_ms,
        heartbeat_interval_ms: REALTIME_HEARTBEAT_INTERVAL_MS,
        admission_state: admission as i32,
        media_policy: media_policy.map(pb_realtime_media_policy),
        session_sequence,
    }
}

// First-party media Join is always issued through the canonical durable
// ConferenceJoinGrantStore. Never downgrade a missing/deleted record to an
// issuer-local compatibility grant after restart or on another process.
fn requires_durable_first_party_join(claims: &RealtimeSessionClaims) -> bool {
    claims.call_id.as_opaque().as_str().starts_with("fp-m-")
}

pub(crate) fn authenticate_realtime_bearer_claims<S>(
    store: &S,
    join_issuer: &JoinTokenIssuer,
    token: &str,
    now_unix_ms: i64,
) -> Result<RealtimeSessionClaims, CanonicalError>
where
    S: ConferenceJoinGrantStore + DeviceLifecycleStore + PrincipalIdentityBindingStore,
{
    let claims = join_issuer
        .verify_signed_claims(token, now_unix_ms)
        .map_err(map_join_token_error)?;
    if let Some(record) = store
        .conference_join_grant(&claims.scope, &claims.session_id)
        .map_err(map_store_error)?
    {
        require_durable_grant_matches_claims(&record, &claims)?;
        if record.revoked {
            return Err(map_join_token_error(JoinTokenError::Revoked));
        }
    } else {
        if requires_durable_first_party_join(&claims) {
            return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
        }
        let legacy = join_issuer
            .verify(token, now_unix_ms)
            .map_err(map_join_token_error)?;
        if legacy != claims {
            return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
        }
    }
    validate_device_claim(store, &claims)?;
    Ok(claims)
}

fn validate_device_claim<S>(
    store: &S,
    claims: &RealtimeSessionClaims,
) -> Result<DeviceRef, CanonicalError>
where
    S: DeviceLifecycleStore + PrincipalIdentityBindingStore,
{
    let device_id = claims
        .device_id
        .as_ref()
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
    let device = store
        .device(&claims.scope, device_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
    if device.state != DeviceLifecycleState::Active {
        return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
    }
    if claims.participant.kind == PrincipalKind::Device {
        if claims.participant.principal_id.as_opaque() != device_id.as_opaque() {
            return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
        }
    } else {
        let binding = store
            .principal_identity_binding(&claims.scope, &claims.participant)
            .map_err(map_store_error)?
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::Unauthenticated))?;
        if binding.identity_id != device.identity_id {
            return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
        }
    }
    Ok(DeviceRef {
        device_id: device.device_id,
        identity_id: device.identity_id,
    })
}

fn attendance_event_id(
    session_id: &SessionId,
    kind: AttendanceTransitionKind,
    sequence: u64,
) -> Result<EventId, CanonicalError> {
    OpaqueId::new(format!(
        "attendance-{}-{}-{}",
        session_id.as_opaque().as_str(),
        attendance_kind_slug(kind),
        sequence
    ))
    .map(EventId::from_opaque)
    .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
}

fn attendance_predecessor<S: EventJournalStore>(
    store: &S,
    transition: &AttendanceTransition,
) -> Result<Option<(EventEnvelope, AttendanceTransitionKind)>, CanonicalError> {
    let invalid = || CanonicalError::new(CanonicalErrorCode::IntegrityFailure);
    if transition.kind == AttendanceTransitionKind::Joined {
        return if transition.session_sequence == 1 {
            Ok(None)
        } else {
            Err(invalid())
        };
    }
    let previous = transition
        .session_sequence
        .checked_sub(1)
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    let mut matched = None;
    for kind in [
        AttendanceTransitionKind::Joined,
        AttendanceTransitionKind::Reconnected,
        AttendanceTransitionKind::MediaReady,
        AttendanceTransitionKind::Left,
    ] {
        let event_id = attendance_event_id(&transition.claims.session_id, kind, previous)?;
        if let Some(event) = store
            .event(&transition.claims.scope, &event_id)
            .map_err(map_store_error)?
        {
            if matched.is_some() || kind == AttendanceTransitionKind::Left {
                return Err(invalid());
            }
            let payload = pb::ConferenceAttendanceEvent::decode(event.payload.as_slice())
                .map_err(|_| invalid())?;
            if event.event_id != event_id
                || event.scope != transition.claims.scope
                || event.event_type != attendance_event_type(kind)
                || event.actor != attendance_actor(&transition.claims)
                || event.logical_order != previous
                || event.wall_time_unix_ms > transition.occurred_at_unix_ms
                || event.correlation.correlation_id != *transition.claims.session_id.as_opaque()
                || payload.scope != Some(pb_scope(&transition.claims.scope))
                || payload.call_id != Some(pb_opaque(transition.claims.call_id.as_opaque()))
                || payload.session_id != Some(pb_opaque(transition.claims.session_id.as_opaque()))
                || payload.participant != Some(pb_principal_ref(&transition.claims.participant))
                || payload.device_id
                    != transition
                        .claims
                        .device_id
                        .as_ref()
                        .map(|device| pb_opaque(device.as_opaque()))
                || transition.claims.device_id.as_ref() != Some(&event.source_device.device_id)
                || payload.kind != pb_attendance_kind(kind)
                || payload.session_sequence != previous
                || payload.occurred_at_unix_ms != event.wall_time_unix_ms
                || (kind == AttendanceTransitionKind::Joined) != (previous == 1)
            {
                return Err(invalid());
            }
            matched = Some((event, kind));
        }
    }
    matched
        .map(Some)
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable))
}

pub(crate) fn prepare_attendance_events<S>(
    store: &S,
    transition: &AttendanceTransition,
) -> Result<Vec<EventEnvelope>, CanonicalError>
where
    S: EventJournalStore
        + DeviceLifecycleStore
        + PrincipalIdentityBindingStore
        + CallStore
        + GroupMessageStore
        + UniversalConferenceStore,
{
    let predecessor = attendance_predecessor(store, transition)?;
    // A terminal retirement after Device revocation is still an observed
    // local Leave. Attribute it only to the exact earlier durable session;
    // never use that historical Device attribution for new media admission.
    let event = if transition.kind == AttendanceTransitionKind::Left {
        let (previous, _) = predecessor
            .as_ref()
            .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
        attendance_event_with_device(transition, previous.source_device.clone())?
    } else {
        attendance_event(store, transition)?
    };
    if predecessor
        .as_ref()
        .is_some_and(|(previous, _)| previous.source_device != event.source_device)
    {
        return Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure));
    }
    let integration = integration_attendance_event(store, transition, &event)?;
    if let Some((previous, kind)) = predecessor {
        let id = EventId::from_opaque(opaque_from_attendance_projection(
            "integration-attendance",
            &transition.claims.session_id,
            attendance_kind_slug(kind),
            previous.logical_order,
        )?);
        let prior = store
            .event(&transition.claims.scope, &id)
            .map_err(map_store_error)?;
        match (&integration, prior) {
            (None, None) => {}
            (Some(current), Some(old)) => {
                let invalid = || CanonicalError::new(CanonicalErrorCode::IntegrityFailure);
                let before = pb::UniversalConferenceAttendanceEvent::decode(old.payload.as_slice())
                    .map_err(|_| invalid())?;
                let after =
                    pb::UniversalConferenceAttendanceEvent::decode(current.payload.as_slice())
                        .map_err(|_| invalid())?;
                if old.event_type != "ucr.conference.attendance.integration.v1"
                    || old.event_id != id
                    || old.scope != transition.claims.scope
                    || old.logical_order != previous.logical_order
                    || old.wall_time_unix_ms != previous.wall_time_unix_ms
                    || old.correlation.causation_id != Some(previous.event_id.as_opaque().clone())
                    || before.scope != after.scope
                    || before.conference_id != after.conference_id
                    || before.integration_id != after.integration_id
                    || before.external_conference_id != after.external_conference_id
                    || before.external_user_id != after.external_user_id
                    || before.session_id != after.session_id
                    || before.kind != pb_attendance_kind(kind)
                    || before.session_sequence != previous.logical_order
                    || before.occurred_at_unix_ms != previous.wall_time_unix_ms
                {
                    return Err(invalid());
                }
            }
            _ => return Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure)),
        }
    }
    let mut events = vec![event];
    if let Some(integration) = integration {
        events.push(integration);
    }
    Ok(events)
}

pub(crate) fn attendance_event<S>(
    store: &S,
    transition: &AttendanceTransition,
) -> Result<EventEnvelope, CanonicalError>
where
    S: DeviceLifecycleStore + PrincipalIdentityBindingStore,
{
    let device = validate_device_claim(store, &transition.claims)?;
    attendance_event_with_device(transition, device)
}

fn attendance_event_with_device(
    transition: &AttendanceTransition,
    device: DeviceRef,
) -> Result<EventEnvelope, CanonicalError> {
    let event_type = attendance_event_type(transition.kind);
    let payload = pb::ConferenceAttendanceEvent {
        scope: Some(pb_scope(&transition.claims.scope)),
        call_id: Some(pb_opaque(transition.claims.call_id.as_opaque())),
        session_id: Some(pb_opaque(transition.claims.session_id.as_opaque())),
        participant: Some(pb_principal_ref(&transition.claims.participant)),
        device_id: transition
            .claims
            .device_id
            .as_ref()
            .map(|device_id| pb_opaque(device_id.as_opaque())),
        kind: pb_attendance_kind(transition.kind),
        occurred_at_unix_ms: transition.occurred_at_unix_ms,
        session_sequence: transition.session_sequence,
    }
    .encode_to_vec();
    let event_id = attendance_event_id(
        &transition.claims.session_id,
        transition.kind,
        transition.session_sequence,
    )?;
    let event = EventEnvelope {
        event_id,
        scope: transition.claims.scope.clone(),
        event_type: event_type.to_owned(),
        payload,
        actor: attendance_actor(&transition.claims),
        source_device: device,
        wall_time_unix_ms: transition.occurred_at_unix_ms,
        logical_order: transition.session_sequence,
        correlation: CorrelationContext {
            correlation_id: transition.claims.session_id.as_opaque().clone(),
            causation_id: None,
            idempotency_key: Some(format!(
                "attendance:{}:{}",
                attendance_kind_slug(transition.kind),
                transition.session_sequence
            )),
        },
        schema_version: RUNTIME_ENVELOPE_SCHEMA_V1,
        integrity_metadata: Vec::new(),
        extensions: Vec::new(),
    };
    canonical_event(&event).map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
}

fn integration_attendance_event<S>(
    store: &S,
    transition: &AttendanceTransition,
    participant_event: &EventEnvelope,
) -> Result<Option<EventEnvelope>, CanonicalError>
where
    S: CallStore + GroupMessageStore + UniversalConferenceStore,
{
    let call = store
        .call(&transition.claims.scope, &transition.claims.call_id)
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
    let Some(group) = store
        .group_for_conversation(&transition.claims.scope, &call.conversation.conversation_id)
        .map_err(map_store_error)?
    else {
        return Ok(None);
    };
    let Some(conference) = store
        .universal_conference_profile(&transition.claims.scope, &group.group_id)
        .map_err(map_store_error)?
    else {
        return Ok(None);
    };
    let participant = store
        .universal_conference_participant(
            &transition.claims.scope,
            &group.group_id,
            &transition.claims.participant,
        )
        .map_err(map_store_error)?
        .ok_or_else(|| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
    if participant.integration_id != conference.integration_id
        || participant.conference_id != conference.conference_id
    {
        return Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure));
    }

    let kind = attendance_kind_slug(transition.kind);
    let event_id = opaque_from_attendance_projection(
        "integration-attendance",
        &transition.claims.session_id,
        kind,
        transition.session_sequence,
    )?;
    let actor_id = opaque_from_attendance_projection(
        "integration-attendance-actor",
        &transition.claims.session_id,
        kind,
        transition.session_sequence,
    )?;
    let device_id = opaque_from_attendance_projection(
        "integration-attendance-device",
        &transition.claims.session_id,
        kind,
        transition.session_sequence,
    )?;
    let identity_id = opaque_from_attendance_projection(
        "integration-attendance-identity",
        &transition.claims.session_id,
        kind,
        transition.session_sequence,
    )?;
    let payload = pb::UniversalConferenceAttendanceEvent {
        scope: Some(pb_scope(&transition.claims.scope)),
        conference_id: Some(pb_opaque(conference.conference_id.as_opaque())),
        integration_id: Some(pb_opaque(conference.integration_id.as_opaque())),
        external_conference_id: conference.external_conference_id.clone(),
        external_user_id: participant.external_user_id,
        session_id: Some(pb_opaque(transition.claims.session_id.as_opaque())),
        kind: pb_attendance_kind(transition.kind),
        occurred_at_unix_ms: transition.occurred_at_unix_ms,
        session_sequence: transition.session_sequence,
    }
    .encode_to_vec();

    let event = EventEnvelope {
        event_id: EventId::from_opaque(event_id),
        scope: transition.claims.scope.clone(),
        event_type: "ucr.conference.attendance.integration.v1".to_owned(),
        payload,
        actor: ActorRef {
            actor_id: ActorId::from_opaque(actor_id),
            kind: ActorKind::System,
            on_behalf_of: Some(PrincipalId::from_opaque(
                conference.integration_id.as_opaque().clone(),
            )),
        },
        source_device: DeviceRef {
            device_id: DeviceId::from_opaque(device_id),
            identity_id: ucr_model::IdentityId::from_opaque(identity_id),
        },
        wall_time_unix_ms: transition.occurred_at_unix_ms,
        logical_order: transition.session_sequence,
        correlation: CorrelationContext {
            correlation_id: transition.claims.session_id.as_opaque().clone(),
            causation_id: Some(participant_event.event_id.as_opaque().clone()),
            idempotency_key: Some(format!(
                "integration-attendance:{kind}:{}",
                transition.session_sequence
            )),
        },
        schema_version: RUNTIME_ENVELOPE_SCHEMA_V1,
        integrity_metadata: Vec::new(),
        extensions: Vec::new(),
    };
    canonical_event(&event)
        .map(Some)
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
}

fn opaque_from_attendance_projection(
    prefix: &str,
    session_id: &SessionId,
    kind: &str,
    sequence: u64,
) -> Result<OpaqueId, CanonicalError> {
    OpaqueId::new(format!(
        "{prefix}-{}-{kind}-{sequence}",
        session_id.as_opaque().as_str()
    ))
    .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
}

fn attendance_actor(claims: &RealtimeSessionClaims) -> ActorRef {
    let (actor_id, kind, on_behalf_of) = match claims.participant.kind {
        PrincipalKind::Person => (
            ActorId::from_opaque(claims.participant.principal_id.as_opaque().clone()),
            ActorKind::Person,
            None,
        ),
        PrincipalKind::AiAgent => (
            ActorId::from_opaque(claims.participant.principal_id.as_opaque().clone()),
            ActorKind::AiAgent,
            None,
        ),
        PrincipalKind::Bot => (
            ActorId::from_opaque(claims.participant.principal_id.as_opaque().clone()),
            ActorKind::Bot,
            None,
        ),
        PrincipalKind::Organization => (
            ActorId::from_opaque(claims.participant.principal_id.as_opaque().clone()),
            ActorKind::Organization,
            None,
        ),
        PrincipalKind::Device
        | PrincipalKind::ServiceAccount
        | PrincipalKind::Automation
        | PrincipalKind::ExternalPlatform => (
            ActorId::from_opaque(claims.session_id.as_opaque().clone()),
            ActorKind::System,
            Some(claims.participant.principal_id.clone()),
        ),
    };
    ActorRef {
        actor_id,
        kind,
        on_behalf_of,
    }
}

struct LiveMediaBinding {
    negotiation_ref: Option<OpaqueId>,
    negotiation_generation: u64,
    group_crypto_epoch: u64,
    group_crypto_state_ref: OpaqueId,
    trusted_device_keys: Vec<pb::RealtimeEndpointTrustKey>,
}

// The signed endpoint MLS Add ledger records (creator Device, recipient
// Device) in that order. Merely accepting either Device for either Call
// principal would lose that binding at the realtime MLS authority boundary.
// Check the exact two-person roster from the canonical Call snapshot.
fn first_party_committed_device_matches_principal(
    call: &ucr_model::CallSession,
    principal: &ucr_model::PrincipalRef,
    device: &DeviceId,
    committed: &(String, String),
) -> bool {
    let [a, b] = call.participants.as_slice() else {
        return false;
    };
    if a.principal == b.principal || committed.0 == committed.1 {
        return false;
    }
    let recipient = if a.principal == call.initiated_by {
        &b.principal
    } else if b.principal == call.initiated_by {
        &a.principal
    } else {
        return false;
    };
    let expected = if principal == &call.initiated_by {
        &committed.0
    } else if principal == recipient {
        &committed.1
    } else {
        return false;
    };
    device.as_opaque().as_str() == expected.as_str()
}

fn require_complete_first_party_media_binding(
    binding: Option<&LiveMediaBinding>,
    authenticated_device_id: &DeviceId,
    committed_devices: &(String, String),
) -> Result<(), CanonicalError> {
    let current =
        binding.ok_or_else(|| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
    let keys = &current.trusted_device_keys;
    let authenticated_device = pb_opaque(authenticated_device_id.as_opaque());
    let committed_creator = OpaqueId::new(committed_devices.0.clone())
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
    let committed_recipient = OpaqueId::new(committed_devices.1.clone())
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::IntegrityFailure))?;
    let committed_creator = pb_opaque(&committed_creator);
    let committed_recipient = pb_opaque(&committed_recipient);
    // The initiator may complete its signed Join before the recipient joins.
    // Until both join, media negotiation is absent and the complete two-key
    // roster cannot be projected. This is ONLY a pending peer rendezvous, not
    // authorization: no MLS context or media capability is returned.
    if committed_creator != committed_recipient
        && current.negotiation_ref.is_none()
        && current.negotiation_generation == 0
        && current.group_crypto_epoch > 0
        && keys.len() == 1
        && keys[0].device_id.as_ref() == Some(&authenticated_device)
        && keys[0].key_id.is_some()
        && keys[0].public_key.len() == 32
        && (keys[0].device_id.as_ref() == Some(&committed_creator)
            || keys[0].device_id.as_ref() == Some(&committed_recipient))
    {
        return Err(CanonicalError::new(
            CanonicalErrorCode::TemporarilyUnavailable,
        ));
    }
    if committed_creator == committed_recipient
        || current.negotiation_ref.is_none()
        || current.negotiation_generation == 0
        || current.group_crypto_epoch == 0
        || keys.len() != 2
        || keys.iter().any(|key| {
            key.device_id.is_none() || key.key_id.is_none() || key.public_key.len() != 32
        })
        || keys[0].device_id == keys[1].device_id
        || !keys
            .iter()
            .any(|key| key.device_id.as_ref() == Some(&authenticated_device))
        || !keys
            .iter()
            .any(|key| key.device_id.as_ref() == Some(&committed_creator))
        || !keys
            .iter()
            .any(|key| key.device_id.as_ref() == Some(&committed_recipient))
    {
        return Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure));
    }
    Ok(())
}

#[cfg(test)]
mod first_party_media_binding_tests {
    use super::*;

    fn valid_binding() -> LiveMediaBinding {
        let endpoint = |device: &str, key: &str| pb::RealtimeEndpointTrustKey {
            device_id: Some(pb_opaque(&OpaqueId::new(device).unwrap())),
            key_id: Some(pb_opaque(&OpaqueId::new(key).unwrap())),
            public_key: vec![7; 32],
        };
        LiveMediaBinding {
            negotiation_ref: Some(OpaqueId::new("negotiation-1").unwrap()),
            negotiation_generation: 1,
            group_crypto_epoch: 1,
            group_crypto_state_ref: OpaqueId::new("state-1").unwrap(),
            trusted_device_keys: vec![endpoint("device-a", "key-a"), endpoint("device-b", "key-b")],
        }
    }

    fn admitted(
        binding: Option<&LiveMediaBinding>,
        device: &DeviceId,
        pair: &(String, String),
    ) -> bool {
        require_complete_first_party_media_binding(binding, device, pair).is_ok()
    }

    #[test]
    fn first_party_mls_admission_binds_committed_device_to_exact_call_principal() {
        use ucr_model::{
            CallParticipant, CallSession, ConversationId, ConversationKind, ConversationRef,
            PrincipalRef,
        };
        let principal = |name: &str| PrincipalRef {
            principal_id: PrincipalId::from_opaque(OpaqueId::new(name).unwrap()),
            kind: PrincipalKind::Person,
        };
        let alice = principal("alice");
        let bob = principal("bob");
        let mallory = principal("mallory");
        let call = CallSession {
            scope: TenantScope {
                tenant_id: ucr_model::TenantId::from_opaque(OpaqueId::new("tenant").unwrap()),
                namespace_id: None,
            },
            call_id: CallId::from_opaque(OpaqueId::new("call").unwrap()),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(OpaqueId::new("conv").unwrap()),
                kind: ConversationKind::PrivateGroup,
            },
            initiated_by: alice.clone(),
            participants: vec![
                CallParticipant {
                    principal: alice.clone(),
                    state: CallParticipantState::Accepted,
                    joined_revision: 0,
                    left_revision: None,
                },
                CallParticipant {
                    principal: bob.clone(),
                    state: CallParticipantState::Accepted,
                    joined_revision: 0,
                    left_revision: None,
                },
            ],
            signalling_state: CallSignallingState::Active,
            reconnecting_participant: None,
            media_negotiation_ref: None,
            media_negotiation_generation: 0,
            replication_generation: 0,
            revision: 2,
            termination_reason: None,
        };
        let device_a = DeviceId::from_opaque(OpaqueId::new("device-a").unwrap());
        let device_b = DeviceId::from_opaque(OpaqueId::new("device-b").unwrap());
        let pair = ("device-a".to_owned(), "device-b".to_owned());
        assert!(first_party_committed_device_matches_principal(
            &call, &alice, &device_a, &pair
        ));
        assert!(first_party_committed_device_matches_principal(
            &call, &bob, &device_b, &pair
        ));
        assert!(!first_party_committed_device_matches_principal(
            &call, &alice, &device_b, &pair
        ));
        assert!(!first_party_committed_device_matches_principal(
            &call, &bob, &device_a, &pair
        ));
        assert!(!first_party_committed_device_matches_principal(
            &call, &mallory, &device_a, &pair
        ));
        let duplicate_device_pair = ("device-a".to_owned(), "device-a".to_owned());
        assert!(!first_party_committed_device_matches_principal(
            &call,
            &alice,
            &device_a,
            &duplicate_device_pair
        ));
        let mut malformed = call.clone();
        malformed.participants[1].principal = alice.clone();
        assert!(!first_party_committed_device_matches_principal(
            &malformed, &alice, &device_a, &pair
        ));
        malformed.participants.pop();
        assert!(!first_party_committed_device_matches_principal(
            &malformed, &alice, &device_a, &pair
        ));
    }

    #[test]
    fn first_party_mls_context_requires_complete_independent_endpoint_trust() {
        let device_a = DeviceId::from_opaque(OpaqueId::new("device-a").unwrap());
        let device_c = DeviceId::from_opaque(OpaqueId::new("device-c").unwrap());
        let committed = ("device-a".to_owned(), "device-b".to_owned());
        assert!(!admitted(None, &device_a, &committed));
        let mut binding = valid_binding();
        assert!(admitted(Some(&binding), &device_a, &committed));
        assert!(!admitted(Some(&binding), &device_c, &committed));
        // An active replacement Device cannot silently substitute for the
        // endpoint MLS member committed to this Group.
        let wrong_pair = ("device-a".to_owned(), "device-c".to_owned());
        assert!(!admitted(Some(&binding), &device_a, &wrong_pair));
        let duplicate_pair = ("device-a".to_owned(), "device-a".to_owned());
        assert!(!admitted(Some(&binding), &device_a, &duplicate_pair));
        binding.trusted_device_keys.pop();
        assert!(!admitted(Some(&binding), &device_a, &committed));
        let mut binding = valid_binding();
        let first_device = binding.trusted_device_keys[0].device_id.clone();
        binding.trusted_device_keys[1].device_id = first_device;
        assert!(!admitted(Some(&binding), &device_a, &committed));
        let mut binding = valid_binding();
        binding.trusted_device_keys[1].public_key.clear();
        assert!(!admitted(Some(&binding), &device_a, &committed));
        let mut binding = valid_binding();
        binding.negotiation_ref = None;
        assert!(!admitted(Some(&binding), &device_a, &committed));
        // First Join has only its own trusted Device and no negotiation.
        // Retry later, but NEVER return an authorized MLS context yet.
        binding.negotiation_generation = 0;
        binding.trusted_device_keys.pop();
        assert!(matches!(
            require_complete_first_party_media_binding(Some(&binding), &device_a, &committed),
            Err(CanonicalError {
                code: CanonicalErrorCode::TemporarilyUnavailable,
                ..
            })
        ));
        let mut binding = valid_binding();
        binding.group_crypto_epoch = 0;
        assert!(!admitted(Some(&binding), &device_a, &committed));
    }
}

fn canonical_negotiation_ref(call_id: &CallId) -> Result<OpaqueId, CanonicalError> {
    negotiation_token("mn", call_id)
}

fn canonical_negotiation_event_id(call_id: &CallId) -> Result<OpaqueId, CanonicalError> {
    negotiation_token("mne", call_id)
}

fn negotiation_token(prefix: &str, call_id: &CallId) -> Result<OpaqueId, CanonicalError> {
    let suffix: String = call_id.as_opaque().as_str().chars().take(48).collect();
    OpaqueId::new(format!("{prefix}-{suffix}"))
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))
}

/// Both initial offer and replacement use the same authenticated Call
/// classification as the native RTP route authority. Conference grants
/// retain their original bounded TURN lease and E2EE envelope transport.
fn webrtc_config_for_authenticated_claims(
    factory: &WebRtcSessionConfigFactory,
    claims: &RealtimeSessionClaims,
    now_unix_seconds: u64,
    native_opt_in: bool,
) -> Result<ucr_webrtc::WebRtcSessionConfig, CanonicalError> {
    let expires_at_unix_seconds = u64::try_from(claims.expires_at_unix_ms.div_euclid(1_000))
        .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?;
    let direct = claims.uses_joined_connection_lifetime();
    let mut config = if direct {
        factory.session_config(&claims.session_id, now_unix_seconds)
    } else {
        factory.session_config_until(
            &claims.session_id,
            now_unix_seconds,
            expires_at_unix_seconds,
        )
    }
    .map_err(map_webrtc_provider_error)?;
    config.media_transport =
        ucr_webrtc::WebRtcMediaTransport::for_direct_call(direct, native_opt_in);
    Ok(config)
}

/// Canonical (send, receive) permissions of the experimental native RTP route.
/// The route forwards camera video only; screen share stays on `DataChannel`.
const fn encrypted_rtp_permissions(media_kind: MediaKind) -> (&'static str, &'static str) {
    match media_kind {
        MediaKind::Audio => (
            ucr_protocol::AUDIO_SEND_PERMISSION,
            ucr_protocol::AUDIO_RECEIVE_PERMISSION,
        ),
        MediaKind::Video => (
            ucr_protocol::VIDEO_SEND_PERMISSION,
            ucr_protocol::VIDEO_RECEIVE_PERMISSION,
        ),
    }
}

fn actor_for(claims: &RealtimeSessionClaims) -> ScopedPrincipal {
    ScopedPrincipal {
        scope: claims.scope.clone(),
        principal: claims.participant.clone(),
    }
}

const fn attendance_event_type(kind: AttendanceTransitionKind) -> &'static str {
    match kind {
        AttendanceTransitionKind::Joined => "ucr.conference.attendance.joined.v1",
        AttendanceTransitionKind::Left => "ucr.conference.attendance.left.v1",
        AttendanceTransitionKind::Reconnected => "ucr.conference.attendance.reconnected.v1",
        AttendanceTransitionKind::MediaReady => "ucr.conference.attendance.media_ready.v1",
    }
}

const fn attendance_kind_slug(kind: AttendanceTransitionKind) -> &'static str {
    match kind {
        AttendanceTransitionKind::Joined => "joined",
        AttendanceTransitionKind::Left => "left",
        AttendanceTransitionKind::Reconnected => "reconnected",
        AttendanceTransitionKind::MediaReady => "media-ready",
    }
}

const fn pb_attendance_kind(kind: AttendanceTransitionKind) -> i32 {
    match kind {
        AttendanceTransitionKind::Joined => pb::ConferenceAttendanceKind::Joined as i32,
        AttendanceTransitionKind::Left => pb::ConferenceAttendanceKind::Left as i32,
        AttendanceTransitionKind::Reconnected => pb::ConferenceAttendanceKind::Reconnected as i32,
        AttendanceTransitionKind::MediaReady => pb::ConferenceAttendanceKind::MediaReady as i32,
    }
}

fn require_durable_grant_matches_claims(
    record: &ConferenceJoinGrantRecord,
    claims: &RealtimeSessionClaims,
) -> Result<(), CanonicalError> {
    let use_policy_matches = matches!(
        (record.use_policy, claims.use_policy),
        (
            ConferenceJoinGrantUsePolicy::SingleUse,
            ucr_realtime::JoinGrantUsePolicy::SingleUse
        ) | (
            ConferenceJoinGrantUsePolicy::Reusable,
            ucr_realtime::JoinGrantUsePolicy::Reusable
        )
    );
    if record.scope != claims.scope
        || record.call_id != claims.call_id
        || record.participant != claims.participant
        || claims.device_id.as_ref() != Some(&record.device_id)
        || record.session_id != claims.session_id
        || record.issued_at_unix_ms != claims.issued_at_unix_ms
        || record.not_before_unix_ms != claims.not_before_unix_ms
        || record.expires_at_unix_ms != claims.expires_at_unix_ms
        || !use_policy_matches
    {
        return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
    }
    Ok(())
}

fn valid_webrtc_offer_id(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn pb_webrtc_description(description: &WebRtcSessionDescription) -> pb::WebRtcDescription {
    pb::WebRtcDescription {
        sdp_type: match description.sdp_type {
            WebRtcSdpType::Offer => pb::WebRtcSdpType::Offer as i32,
            WebRtcSdpType::Answer => pb::WebRtcSdpType::Answer as i32,
        },
        sdp: description.sdp.clone(),
    }
}

fn pb_webrtc_ice_server(server: &IceServerConfig) -> pb::WebRtcIceServer {
    pb::WebRtcIceServer {
        urls: server.urls.clone(),
        username: server.username.clone(),
        credential: server.credential.clone(),
    }
}

fn decode_webrtc_description(
    description: pb::WebRtcDescription,
) -> Result<(WebRtcSdpType, String), CanonicalError> {
    let sdp_type = match pb::WebRtcSdpType::try_from(description.sdp_type) {
        Ok(pb::WebRtcSdpType::Offer) => WebRtcSdpType::Offer,
        Ok(pb::WebRtcSdpType::Answer) => WebRtcSdpType::Answer,
        Ok(pb::WebRtcSdpType::Unspecified) | Err(_) => {
            return Err(CanonicalError::new(CanonicalErrorCode::InvalidArgument));
        }
    };
    Ok((sdp_type, description.sdp))
}

const fn map_webrtc_provider_error(error: WebRtcProviderError) -> CanonicalError {
    match error {
        WebRtcProviderError::InvalidProtocol(_) => {
            CanonicalError::new(CanonicalErrorCode::InvalidArgument)
        }
        WebRtcProviderError::SessionUnavailable => {
            CanonicalError::new(CanonicalErrorCode::NotFound)
        }
        WebRtcProviderError::Conflict => CanonicalError::new(CanonicalErrorCode::Conflict),
        WebRtcProviderError::CapacityExceeded => {
            CanonicalError::new(CanonicalErrorCode::ResourceExhausted)
        }
        WebRtcProviderError::TemporarilyUnavailable => {
            CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
        }
        WebRtcProviderError::Internal => CanonicalError::new(CanonicalErrorCode::Internal),
    }
}

fn map_join_token_error(error: JoinTokenError) -> CanonicalError {
    match error {
        JoinTokenError::Malformed
        | JoinTokenError::InvalidSignature
        | JoinTokenError::NotYetValid
        | JoinTokenError::Expired
        | JoinTokenError::UnknownGrant
        | JoinTokenError::Revoked
        | JoinTokenError::AlreadyUsed => CanonicalError::new(CanonicalErrorCode::Unauthenticated),
        JoinTokenError::InvalidBaseUrl
        | JoinTokenError::InvalidTtl
        | JoinTokenError::InvalidWindow => CanonicalError::new(CanonicalErrorCode::InvalidArgument),
        JoinTokenError::CapacityExceeded => {
            CanonicalError::new(CanonicalErrorCode::ResourceExhausted)
        }
        JoinTokenError::StateUnavailable | JoinTokenError::KeyUnavailable => {
            CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
        }
        JoinTokenError::ClockOverflow
        | JoinTokenError::RandomUnavailable
        | JoinTokenError::Internal => CanonicalError::new(CanonicalErrorCode::Internal),
    }
}

fn require_recording_participant_admission<S>(
    store: &S,
    claims: &RealtimeSessionClaims,
) -> Result<(), CanonicalError>
where
    S: RecordingStore,
{
    let recordings = store
        .active_recordings_for_call(
            &claims.scope,
            &claims.call_id,
            MAX_ACTIVE_RECORDINGS_PER_CALL,
        )
        .map_err(map_store_error)?;
    if recordings
        .iter()
        .all(|recording| recording_allows_realtime_participant(recording, &claims.participant))
    {
        Ok(())
    } else {
        Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied))
    }
}

fn map_group_mls_store_error(error: &GroupMlsStoreError) -> CanonicalError {
    match error {
        GroupMlsStoreError::Durable(error) => map_store_error(*error),
        GroupMlsStoreError::BootstrapTooLarge => {
            CanonicalError::new(CanonicalErrorCode::ResourceExhausted)
        }
        GroupMlsStoreError::ActorDeviceMismatch | GroupMlsStoreError::TargetDeviceMismatch => {
            CanonicalError::new(CanonicalErrorCode::PermissionDenied)
        }
        GroupMlsStoreError::InvalidBootstrap | GroupMlsStoreError::InvalidChangeMaterial => {
            CanonicalError::new(CanonicalErrorCode::InvalidArgument)
        }
        GroupMlsStoreError::Mls(_) => CanonicalError::new(CanonicalErrorCode::Internal),
    }
}

fn map_registry_error(error: RealtimeRegistryError) -> CanonicalError {
    match error {
        RealtimeRegistryError::Expired | RealtimeRegistryError::ClaimMismatch => {
            CanonicalError::new(CanonicalErrorCode::Unauthenticated)
        }
        RealtimeRegistryError::CapacityExceeded => {
            CanonicalError::new(CanonicalErrorCode::ResourceExhausted)
        }
        RealtimeRegistryError::ClockRollback
        | RealtimeRegistryError::HeartbeatBackendUnavailable => {
            CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
        }
        RealtimeRegistryError::SessionUnavailable
        | RealtimeRegistryError::HeartbeatSessionMissing => {
            CanonicalError::new(CanonicalErrorCode::NotFound)
        }
        RealtimeRegistryError::SequenceOverflow => {
            CanonicalError::new(CanonicalErrorCode::Internal)
        }
    }
}

fn map_conference_error(error: &ConferenceError) -> CanonicalError {
    match error {
        ConferenceError::Protocol(_) => CanonicalError::new(CanonicalErrorCode::InvalidArgument),
        ConferenceError::Authorization(error) => *error,
        ConferenceError::Store(error) => map_store_error(*error),
        ConferenceError::CapabilityUnavailable | ConferenceError::GroupCryptoUnavailable => {
            CanonicalError::new(CanonicalErrorCode::CapabilityMismatch)
        }
        ConferenceError::GroupUnavailable
        | ConferenceError::MembershipUnavailable
        | ConferenceError::CallUnavailable
        | ConferenceError::SourceUnavailable => CanonicalError::new(CanonicalErrorCode::NotFound),
        ConferenceError::GroupMismatch
        | ConferenceError::NotConference
        | ConferenceError::SubscriberNotAccepted => {
            CanonicalError::new(CanonicalErrorCode::PolicyDenied)
        }
        ConferenceError::SubscriptionStateUnavailable => {
            CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable)
        }
        ConferenceError::SubscriptionCapacityExceeded => {
            CanonicalError::new(CanonicalErrorCode::ResourceExhausted)
        }
        ConferenceError::InvalidAudioLevel | ConferenceError::Adaptive(_) => {
            CanonicalError::new(CanonicalErrorCode::InvalidArgument)
        }
        ConferenceError::Sfu(_) => CanonicalError::new(CanonicalErrorCode::TemporarilyUnavailable),
    }
}

const fn map_store_error(error: DurableStoreError) -> CanonicalError {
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

fn status_from_canonical(error: CanonicalError) -> Status {
    let code = match error.code {
        CanonicalErrorCode::Unauthenticated => tonic::Code::Unauthenticated,
        CanonicalErrorCode::PermissionDenied | CanonicalErrorCode::PolicyDenied => {
            tonic::Code::PermissionDenied
        }
        CanonicalErrorCode::NotFound => tonic::Code::NotFound,
        CanonicalErrorCode::Conflict => tonic::Code::Aborted,
        CanonicalErrorCode::RateLimited | CanonicalErrorCode::ResourceExhausted => {
            tonic::Code::ResourceExhausted
        }
        CanonicalErrorCode::TemporarilyUnavailable => tonic::Code::Unavailable,
        CanonicalErrorCode::DeadlineExceeded => tonic::Code::DeadlineExceeded,
        CanonicalErrorCode::Cancelled => tonic::Code::Cancelled,
        CanonicalErrorCode::InvalidArgument | CanonicalErrorCode::MalformedFrame => {
            tonic::Code::InvalidArgument
        }
        CanonicalErrorCode::CapabilityMismatch
        | CanonicalErrorCode::DowngradeRejected
        | CanonicalErrorCode::UnsupportedCriticalExtension => tonic::Code::FailedPrecondition,
        CanonicalErrorCode::IntegrityFailure => tonic::Code::DataLoss,
        CanonicalErrorCode::UnsupportedProtocolVersion => tonic::Code::Unimplemented,
        CanonicalErrorCode::Internal => tonic::Code::Internal,
    };
    Status::new(code, "realtime request rejected")
}

#[cfg(test)]
mod mls_bootstrap_projection_tests {
    use super::*;
    use ucr_group_mls::{MlsBootstrapCommit, MlsDeviceBootstrap};

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn crypto(epoch: u64, state_ref: &str) -> ucr_model::GroupCryptoState {
        ucr_model::GroupCryptoState {
            capability_id: Some(ucr_protocol::GROUP_MLS_CAPABILITY.to_owned()),
            epoch,
            state_ref: Some(id(state_ref)),
        }
    }

    #[test]
    fn protobuf_projection_preserves_exact_bootstrap_chain() {
        let bootstrap = MlsDeviceBootstrap {
            group_id: GroupId::from_opaque(id("bootstrap-group")),
            admission_event_id: EventId::from_opaque(id("rkp-bootstrap-session")),
            welcome: vec![1, 2, 3],
            welcome_crypto_state: crypto(7, "state-7"),
            subsequent_commits: vec![MlsBootstrapCommit {
                commit: vec![4, 5, 6],
                next_crypto_state: crypto(8, "state-8"),
            }],
            current_crypto_state: crypto(8, "state-8"),
        };

        let projected = pb_mls_bootstrap(bootstrap).expect("project bootstrap");
        assert_eq!(
            projected.group_id.expect("group id").value,
            b"bootstrap-group"
        );
        assert_eq!(projected.welcome, vec![1, 2, 3]);
        assert_eq!(
            projected
                .welcome_crypto_state
                .expect("welcome state")
                .crypto_epoch,
            7
        );
        assert_eq!(projected.subsequent_commits.len(), 1);
        assert_eq!(projected.subsequent_commits[0].commit, vec![4, 5, 6]);
        assert_eq!(
            projected
                .current_crypto_state
                .expect("current state")
                .crypto_epoch,
            8
        );
    }

    #[test]
    fn protobuf_projection_rejects_missing_state_reference() {
        let mut current = crypto(8, "state-8");
        current.state_ref = None;
        let bootstrap = MlsDeviceBootstrap {
            group_id: GroupId::from_opaque(id("bootstrap-group")),
            admission_event_id: EventId::from_opaque(id("rkp-bootstrap-session")),
            welcome: vec![1],
            welcome_crypto_state: crypto(7, "state-7"),
            subsequent_commits: Vec::new(),
            current_crypto_state: current,
        };
        assert_eq!(
            pb_mls_bootstrap(bootstrap),
            Err(CanonicalError::new(CanonicalErrorCode::IntegrityFailure))
        );
    }

    #[test]
    fn oversized_bootstrap_maps_to_resource_exhausted() {
        assert_eq!(
            map_group_mls_store_error(&GroupMlsStoreError::BootstrapTooLarge),
            CanonicalError::new(CanonicalErrorCode::ResourceExhausted)
        );
    }
}

#[cfg(test)]
mod sfu_placement_lifecycle_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use tokio::sync::Notify;
    use ucr_model::{NamespaceId, PrincipalRef, TenantId};
    use ucr_realtime::{JoinGrantUsePolicy, JoinTokenKey};

    #[tokio::test]
    async fn failed_provider_operation_still_checks_revoked_canonical_authority() {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let checks = Arc::new(AtomicUsize::new(0));
        let worker_checks = Arc::clone(&checks);
        let result: Result<(), CanonicalError> = run_webrtc_lifecycle_operation_with_recheck(
            gate.lock_owned().await,
            || Err(WebRtcProviderError::SessionUnavailable),
            move || {
                worker_checks.fetch_add(1, Ordering::SeqCst);
                Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated))
            },
        )
        .await;
        assert_eq!(
            result,
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "a partially completed provider operation must not bypass revoke cleanup"
        );
        assert_eq!(checks.load(Ordering::SeqCst), 1);
    }

    #[derive(Debug, Default)]
    struct RecordingPlacementLifecycle {
        ensures: AtomicUsize,
        releases: AtomicUsize,
    }

    #[tonic::async_trait]
    impl RealtimeSfuPlacementLifecycle for RecordingPlacementLifecycle {
        async fn ensure_call_placement(
            &self,
            _scope: &TenantScope,
            _call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            self.ensures.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn release_call_placement(
            &self,
            _scope: &TenantScope,
            _call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            self.releases.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn claims(session: &str, device: &str) -> RealtimeSessionClaims {
        RealtimeSessionClaims {
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(id("placement-tenant")),
                namespace_id: Some(NamespaceId::from_opaque(id("placement-namespace"))),
            },
            call_id: CallId::from_opaque(id("placement-call")),
            participant: PrincipalRef {
                principal_id: PrincipalId::from_opaque(id("placement-participant")),
                kind: PrincipalKind::Person,
            },
            device_id: Some(DeviceId::from_opaque(id(device))),
            session_id: SessionId::from_opaque(id(session)),
            issued_at_unix_ms: 1_000,
            not_before_unix_ms: 1_000,
            expires_at_unix_ms: 60_000,
            use_policy: JoinGrantUsePolicy::Reusable,
        }
    }

    #[test]
    fn authenticated_conference_grants_do_not_inherit_direct_rtp_opt_in() {
        use ucr_webrtc::WebRtcMediaTransport::{DataChannel, NativeRtp};
        let factory = WebRtcSessionConfigFactory::default();
        let mut conference = claims("apgic-grant", "apgic-device");
        conference.call_id = CallId::from_opaque(id("call-apgic-r3"));
        let mut direct = conference.clone();
        direct.call_id = CallId::from_opaque(id("fp-m-petrellink"));
        for (claim, expected) in [(&conference, DataChannel), (&direct, NativeRtp)] {
            let start =
                webrtc_config_for_authenticated_claims(&factory, claim, 1, true).expect("start");
            let restart =
                webrtc_config_for_authenticated_claims(&factory, claim, 2, true).expect("restart");
            assert_eq!(start.media_transport, expected);
            assert_eq!(restart.media_transport, expected);
            assert_eq!(start.session_id, claim.session_id);
            assert_eq!(
                webrtc_config_for_authenticated_claims(&factory, claim, 1, false)
                    .expect("opt-out")
                    .media_transport,
                DataChannel
            );
        }
    }

    fn service<L>(
        registry: Arc<RealtimeSessionRegistry>,
        lifecycle: Arc<L>,
    ) -> GrpcRealtimeService<
        ucr_core::SystemServiceQuotaClock,
        DenyTestAuthorization,
        ucr_storage_memory::MemoryLocalStore,
    >
    where
        L: RealtimeSfuPlacementLifecycle + 'static,
    {
        let join_issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([9_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("join issuer"),
        );
        let lifecycle: Arc<dyn RealtimeSfuPlacementLifecycle> = lifecycle;
        GrpcRealtimeService::new(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
            join_issuer,
            registry,
            Arc::new(ConferenceRuntimeState::new()),
        )
        .with_sfu_placement_lifecycle(lifecycle)
    }

    #[derive(Debug, Default)]
    struct RecordingRtpAuthorization {
        deny: Option<&'static str>,
        seen: Mutex<Vec<(String, String, String)>>,
    }

    impl AuthorizationEvaluator for RecordingRtpAuthorization {
        fn authorize(
            &self,
            _request: &ucr_model::AuthorizationRequest,
        ) -> Result<(), CanonicalError> {
            Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied))
        }

        fn authorize_in_call(
            &self,
            request: &ucr_model::AuthorizationRequest,
            call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            self.seen.lock().expect("seen").push((
                request
                    .subject
                    .principal
                    .principal_id
                    .as_opaque()
                    .as_str()
                    .to_owned(),
                request.permission.clone(),
                call_id.as_opaque().as_str().to_owned(),
            ));
            if self.deny == Some(request.permission.as_str()) {
                Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied))
            } else {
                Ok(())
            }
        }
    }

    fn rtp_permission_service(
        authorization: Arc<RecordingRtpAuthorization>,
    ) -> GrpcRealtimeService<
        ucr_core::SystemServiceQuotaClock,
        RecordingRtpAuthorization,
        ucr_storage_memory::MemoryLocalStore,
    > {
        let join_issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([9_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("join issuer"),
        );
        GrpcRealtimeService::new(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            authorization,
            Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
            join_issuer,
            Arc::new(RealtimeSessionRegistry::new(8, 2)),
            Arc::new(ConferenceRuntimeState::new()),
        )
    }

    #[test]
    fn encrypted_rtp_routes_use_canonical_per_kind_media_permissions() {
        assert_eq!(
            encrypted_rtp_permissions(MediaKind::Audio),
            (
                ucr_protocol::AUDIO_SEND_PERMISSION,
                ucr_protocol::AUDIO_RECEIVE_PERMISSION
            )
        );
        assert_eq!(
            encrypted_rtp_permissions(MediaKind::Video),
            (
                ucr_protocol::VIDEO_SEND_PERMISSION,
                ucr_protocol::VIDEO_RECEIVE_PERMISSION
            )
        );
        let authorization = Arc::new(RecordingRtpAuthorization {
            deny: Some(ucr_protocol::VIDEO_SEND_PERMISSION),
            ..RecordingRtpAuthorization::default()
        });
        let service = rtp_permission_service(Arc::clone(&authorization));
        let binding = claims("rtp-permission-session", "rtp-permission-device");
        assert!(
            service
                .authorize_encrypted_rtp_permission(&binding, ucr_protocol::AUDIO_SEND_PERMISSION)
                .is_ok()
        );
        assert_eq!(
            service
                .authorize_encrypted_rtp_permission(&binding, ucr_protocol::VIDEO_SEND_PERMISSION)
                .expect_err("revoked camera permission must close the RTP video route")
                .code,
            CanonicalErrorCode::PermissionDenied
        );
        let seen = authorization.seen.lock().expect("seen").clone();
        assert_eq!(
            seen,
            vec![
                (
                    "placement-participant".to_owned(),
                    ucr_protocol::AUDIO_SEND_PERMISSION.to_owned(),
                    "placement-call".to_owned()
                ),
                (
                    "placement-participant".to_owned(),
                    ucr_protocol::VIDEO_SEND_PERMISSION.to_owned(),
                    "placement-call".to_owned()
                ),
            ],
            "the route asks the canonical evaluator for the joined Call, never a cached grant"
        );
        // Stale or unknown sessions fail before any permission is consulted.
        authorization.seen.lock().expect("seen").clear();
        assert!(
            service
                .authorize_encrypted_rtp_receive(&binding, MediaKind::Audio)
                .is_err()
        );
        assert!(
            service
                .authorize_encrypted_rtp_publish(&binding, MediaKind::Video)
                .is_err()
        );
        assert!(authorization.seen.lock().expect("seen").is_empty());
    }

    #[derive(Debug, Default)]
    struct BlockingEnsurePlacementLifecycle {
        ensure_started: Notify,
        allow_ensure: Notify,
        releases: AtomicUsize,
    }

    #[tonic::async_trait]
    impl RealtimeSfuPlacementLifecycle for BlockingEnsurePlacementLifecycle {
        async fn ensure_call_placement(
            &self,
            _scope: &TenantScope,
            _call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            self.ensure_started.notify_one();
            self.allow_ensure.notified().await;
            Ok(())
        }

        async fn release_call_placement(
            &self,
            _scope: &TenantScope,
            _call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            self.releases.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    fn first_party_media_join_requires_durable_grant_even_when_issuer_knows_token() {
        let service = service(
            Arc::new(RealtimeSessionRegistry::new(8, 2)),
            Arc::new(BlockingEnsurePlacementLifecycle::default()),
        );
        let binding = claims("fp-durable-session", "fp-durable-device");
        let issued = service
            .join_issuer
            .issue(
                binding.scope.clone(),
                CallId::from_opaque(id("fp-m-durable-media-call")),
                binding.participant.clone(),
                binding.device_id.clone(),
                300,
                1_000,
            )
            .expect("issuer-local signed token");
        let claims = &issued.claims;
        assert!(
            service
                .require_live_canonical_join_grant(claims, 1_001)
                .is_err(),
            "a missing durable record must never fall back to local issuer state"
        );
        service
            .store
            .persist_conference_join_grant(&ConferenceJoinGrantRecord {
                scope: claims.scope.clone(),
                conference_id: GroupId::from_opaque(id("fp-durable-media-group")),
                // This test verifies the durable-token requirement only.
                // A first-party issuer is separately fenced by an ACTIVE
                // canonical derived Call and Group, covered by other tests.
                integration_id: ucr_model::IntegrationId::from_opaque(id(
                    "ucr-durable-grant-regression",
                )),
                call_id: claims.call_id.clone(),
                participant: claims.participant.clone(),
                device_id: claims.device_id.clone().expect("bound Device"),
                session_id: claims.session_id.clone(),
                issued_at_unix_ms: claims.issued_at_unix_ms,
                not_before_unix_ms: claims.not_before_unix_ms,
                expires_at_unix_ms: claims.expires_at_unix_ms,
                use_policy: ConferenceJoinGrantUsePolicy::Reusable,
                revoked: false,
                redeemed: false,
            })
            .expect("canonical durable grant");
        assert!(
            service
                .require_live_canonical_join_grant(claims, 1_001)
                .is_ok()
        );
        assert_eq!(
            service.require_live_canonical_join_grant(claims, claims.not_before_unix_ms - 1),
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "a durable Join cannot be used before its signed not-before time"
        );
        assert_eq!(
            service.require_live_canonical_join_grant(claims, claims.expires_at_unix_ms),
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "a durable Join must expire at its exact signed expiry boundary"
        );
        service
            .store
            .revoke_conference_join_grant(&claims.scope, &claims.session_id)
            .expect("canonical revoke");
        assert!(
            service
                .require_live_canonical_join_grant(claims, 1_001)
                .is_err(),
            "durable revoke must override a still-live issuer-local token"
        );
    }

    #[tokio::test]
    async fn post_join_authority_fence_removes_revoked_or_expired_generation() {
        // The second clock callback runs only after registry.join. A concurrent
        // canonical revoke (or lease expiry) must not produce an admitted Call.
        for revoke in [true, false] {
            let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
            let lifecycle = Arc::new(RecordingPlacementLifecycle::default());
            let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
            let binding = claims(
                if revoke {
                    "post-join-revoked"
                } else {
                    "post-join-expired"
                },
                "post-join-device",
            );
            let grant = service
                .join_issuer
                .issue(
                    binding.scope,
                    binding.call_id,
                    binding.participant,
                    binding.device_id,
                    300,
                    1_000,
                )
                .expect("issue canonical grant")
                .claims;
            service
                .store
                .persist_conference_join_grant(&ConferenceJoinGrantRecord {
                    scope: grant.scope.clone(),
                    conference_id: GroupId::from_opaque(id("post-join-conference")),
                    integration_id: ucr_model::IntegrationId::from_opaque(id(
                        "post-join-integration",
                    )),
                    call_id: grant.call_id.clone(),
                    participant: grant.participant.clone(),
                    device_id: grant.device_id.clone().expect("Device"),
                    session_id: grant.session_id.clone(),
                    issued_at_unix_ms: grant.issued_at_unix_ms,
                    not_before_unix_ms: grant.not_before_unix_ms,
                    expires_at_unix_ms: grant.expires_at_unix_ms,
                    use_policy: ConferenceJoinGrantUsePolicy::Reusable,
                    revoked: false,
                    redeemed: false,
                })
                .expect("persist canonical grant");
            let store = Arc::clone(&service.store);
            let callback_count = AtomicUsize::new(0);
            let final_expiry = grant.expires_at_unix_ms;
            let scope = grant.scope.clone();
            let session_id = grant.session_id.clone();
            let outcome = service
                .admit_realtime_session_with_sfu_placement_clocked(grant, 1_001, || {
                    let invocation = callback_count.fetch_add(1, Ordering::SeqCst);
                    if invocation == 1 {
                        if revoke {
                            store
                                .revoke_conference_join_grant(&scope, &session_id)
                                .expect("revoke between registry Join and final fence");
                        } else {
                            return Ok(final_expiry);
                        }
                    }
                    Ok(1_001)
                })
                .await;
            assert_eq!(callback_count.load(Ordering::SeqCst), 2);
            assert_eq!(
                outcome,
                Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
                "post-Join revocation or expiry must reject the response"
            );
            assert_eq!(registry.active_session_count(), 0);
            assert_eq!(
                lifecycle.releases.load(Ordering::Relaxed),
                1,
                "rejected generation must release the SFU placement"
            );
        }
    }

    #[tokio::test]
    async fn post_join_revoke_retains_failed_sfu_placement_release_for_retry() {
        let registry = Arc::new(RealtimeSessionRegistry::with_expired_call_cleanup(8, 2));
        let lifecycle = Arc::new(FailFirstReleasePlacementLifecycle::default());
        let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
        let binding = claims("post-join-retry-session", "post-join-retry-device");
        let grant = service
            .join_issuer
            .issue(
                binding.scope,
                binding.call_id,
                binding.participant,
                binding.device_id,
                300,
                1_000,
            )
            .expect("issue canonical grant")
            .claims;
        service
            .store
            .persist_conference_join_grant(&ConferenceJoinGrantRecord {
                scope: grant.scope.clone(),
                conference_id: GroupId::from_opaque(id("post-join-retry-conference")),
                integration_id: ucr_model::IntegrationId::from_opaque(id(
                    "post-join-retry-integration",
                )),
                call_id: grant.call_id.clone(),
                participant: grant.participant.clone(),
                device_id: grant.device_id.clone().expect("Device"),
                session_id: grant.session_id.clone(),
                issued_at_unix_ms: grant.issued_at_unix_ms,
                not_before_unix_ms: grant.not_before_unix_ms,
                expires_at_unix_ms: grant.expires_at_unix_ms,
                use_policy: ConferenceJoinGrantUsePolicy::Reusable,
                revoked: false,
                redeemed: false,
            })
            .expect("persist canonical grant");
        let store = Arc::clone(&service.store);
        let scope = grant.scope.clone();
        let call_id = grant.call_id.clone();
        let session_id = grant.session_id.clone();
        let callbacks = AtomicUsize::new(0);
        let result = service
            .admit_realtime_session_with_sfu_placement_clocked(grant, 1_001, || {
                if callbacks.fetch_add(1, Ordering::SeqCst) == 1 {
                    store
                        .revoke_conference_join_grant(&scope, &session_id)
                        .expect("revoke after registry admission");
                }
                Ok(1_001)
            })
            .await;
        assert_eq!(
            result,
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        assert_eq!(registry.active_session_count(), 0);
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("provider closes")
                .is_empty(),
            "confirmed provider close must precede placement release"
        );
        assert_eq!(lifecycle.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(
            registry
                .expired_call_cleanup_candidates_at(1_002)
                .expect("pending placement release"),
            vec![(scope.clone(), call_id.clone())],
            "release failure must remain retryable even with no active session"
        );
        service
            .sweep_expired_sfu_placements_at(1_002)
            .await
            .expect("retry placement release");
        assert_eq!(lifecycle.attempts.load(Ordering::SeqCst), 2);
        assert!(
            registry
                .expired_call_cleanup_candidates_at(1_003)
                .expect("acknowledged release")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn revoked_join_during_awaited_placement_never_enters_live_registry() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let lifecycle = Arc::new(BlockingEnsurePlacementLifecycle::default());
        let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
        let binding = claims("placement-revoked-session", "placement-revoked-device");
        let grant = service
            .join_issuer
            .issue(
                binding.scope,
                binding.call_id,
                binding.participant,
                binding.device_id,
                300,
                1_000,
            )
            .expect("issue existing canonical grant")
            .claims;
        // The second actor revokes through the existing canonical store,
        // independently of the Join service's local transition mutex.
        service
            .store
            .persist_conference_join_grant(&ConferenceJoinGrantRecord {
                scope: grant.scope.clone(),
                conference_id: GroupId::from_opaque(id("placement-revoke-conference")),
                integration_id: ucr_model::IntegrationId::from_opaque(id(
                    "placement-revoke-integration",
                )),
                call_id: grant.call_id.clone(),
                participant: grant.participant.clone(),
                device_id: grant.device_id.clone().expect("bound device"),
                session_id: grant.session_id.clone(),
                issued_at_unix_ms: grant.issued_at_unix_ms,
                not_before_unix_ms: grant.not_before_unix_ms,
                expires_at_unix_ms: grant.expires_at_unix_ms,
                use_policy: ConferenceJoinGrantUsePolicy::Reusable,
                revoked: false,
                redeemed: false,
            })
            .expect("persist canonical Join grant");
        service
            .store
            .redeem_conference_join_grant(&grant.scope, &grant.session_id)
            .expect("redeem canonical Join grant");
        let joining_service = service.clone();
        let joining_grant = grant.clone();
        let joining = tokio::spawn(async move {
            joining_service
                .admit_realtime_session_with_sfu_placement(joining_grant, 1_001)
                .await
        });
        lifecycle.ensure_started.notified().await;
        service
            .store
            .revoke_conference_join_grant(&grant.scope, &grant.session_id)
            .expect("revoke in canonical store while placement is pending");
        lifecycle.allow_ensure.notify_one();
        assert_eq!(
            joining.await.expect("join task"),
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "a grant revoked during placement cannot become a live session"
        );
        assert_eq!(registry.active_session_count(), 0);
        assert_eq!(
            lifecycle.releases.load(Ordering::Relaxed),
            1,
            "failed admission releases its unused placement"
        );
    }

    #[derive(Debug, Default)]
    struct BlockingReleasePlacementLifecycle {
        ensures: AtomicUsize,
        releases: AtomicUsize,
        release_started: Notify,
        allow_release: Notify,
    }

    #[tonic::async_trait]
    impl RealtimeSfuPlacementLifecycle for BlockingReleasePlacementLifecycle {
        async fn ensure_call_placement(
            &self,
            _scope: &TenantScope,
            _call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            self.ensures.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn release_call_placement(
            &self,
            _scope: &TenantScope,
            _call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            self.releases.fetch_add(1, Ordering::Relaxed);
            self.release_started.notify_one();
            self.allow_release.notified().await;
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct FailFirstReleasePlacementLifecycle {
        attempts: AtomicUsize,
        released_scopes: std::sync::Mutex<Vec<TenantScope>>,
    }

    #[tonic::async_trait]
    impl RealtimeSfuPlacementLifecycle for FailFirstReleasePlacementLifecycle {
        async fn ensure_call_placement(
            &self,
            _scope: &TenantScope,
            _call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            Ok(())
        }

        async fn release_call_placement(
            &self,
            scope: &TenantScope,
            _call_id: &CallId,
        ) -> Result<(), CanonicalError> {
            if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(CanonicalError::new(
                    CanonicalErrorCode::TemporarilyUnavailable,
                ));
            }
            self.released_scopes
                .lock()
                .expect("test release log")
                .push(scope.clone());
            Ok(())
        }
    }

    fn persist_valid_attendance_device(
        store: &ucr_storage_memory::MemoryLocalStore,
        claims: &RealtimeSessionClaims,
    ) {
        use ucr_core::{DeviceLifecycleStore, IdentityStore, PrincipalIdentityBindingStore};
        use ucr_model::{
            DeviceDescriptor, IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord,
            PrincipalIdentityBinding,
        };

        let identity_id =
            IdentityId::from_opaque(claims.participant.principal_id.as_opaque().clone());
        store
            .persist_identity(&IdentityRecord {
                scope: claims.scope.clone(),
                identity_id: identity_id.clone(),
                ownership: IdentityOwnership::UcrNative,
                evidence: IdentityEvidence::SelfAsserted,
                expires_at_unix_ms: None,
            })
            .expect("canonical identity for attendance");
        store
            .persist_principal_identity_binding(&PrincipalIdentityBinding {
                scope: claims.scope.clone(),
                principal: claims.participant.clone(),
                identity_id: identity_id.clone(),
            })
            .expect("canonical principal identity binding");
        store
            .register_device(
                &claims.scope,
                &DeviceDescriptor {
                    device_id: claims.device_id.clone().expect("device-bound session"),
                    identity_id,
                    state: DeviceLifecycleState::Active,
                },
            )
            .expect("active canonical attendance device");
    }

    #[tokio::test]
    async fn failed_call_placement_release_does_not_starve_other_terminated_calls() {
        let registry = Arc::new(RealtimeSessionRegistry::with_expired_call_cleanup(8, 2));
        let lifecycle = Arc::new(FailFirstReleasePlacementLifecycle::default());
        let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
        let first = claims("release-failure-session-a", "release-failure-device-a");
        let mut second = claims("release-failure-session-b", "release-failure-device-b");
        second.scope.tenant_id = TenantId::from_opaque(id("zz-placement-second-tenant"));
        second.scope.namespace_id =
            Some(NamespaceId::from_opaque(id("placement-second-namespace")));

        persist_terminated_cleanup_call(&service.store, &first);
        persist_terminated_cleanup_call(&service.store, &second);
        persist_valid_attendance_device(&service.store, &first);
        persist_valid_attendance_device(&service.store, &second);
        registry
            .join(first.clone(), 1_001)
            .expect("first live peer");
        registry
            .join(second.clone(), 1_001)
            .expect("second live peer");

        assert_eq!(
            service.cleanup_closed_conferences_at(1_002).await,
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        assert_eq!(registry.active_session_count(), 0);
        assert_eq!(lifecycle.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            *lifecycle.released_scopes.lock().expect("test release log"),
            vec![second.scope.clone()],
            "failure of the first Call must not starve placement release for the second"
        );
        assert_eq!(
            registry
                .expired_call_cleanup_candidates_at(1_002)
                .expect("retry candidates")
                .len(),
            1,
            "only the failed Call remains pending"
        );
        assert_eq!(
            service.sweep_expired_sfu_placements_at(1_003).await,
            Ok(1),
            "the first Call's release remains safely retryable"
        );
        assert_eq!(lifecycle.attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn expiry_cleanup_cannot_release_between_fresh_join_placement_and_admission() {
        let registry = Arc::new(RealtimeSessionRegistry::with_expired_call_cleanup(8, 2));
        let lifecycle = Arc::new(BlockingReleasePlacementLifecycle::default());
        let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
        let mut expired = claims("placement-expired-session", "placement-expired-device");
        expired.expires_at_unix_ms = 1_010;
        registry
            .join(expired.clone(), 1_001)
            .expect("expired seed join");

        let sweep_service = service.clone();
        let sweep = tokio::spawn(async move {
            sweep_service
                .sweep_expired_sfu_placements_at(1_010)
                .await
                .expect("expiry sweep")
        });
        lifecycle.release_started.notified().await;

        let fresh_device = claims("placement-fresh-session", "placement-fresh-device");
        // This admission is genuinely authorized by the existing legacy Join
        // owner; the service no longer admits fabricated, unissued claims.
        let fresh = service
            .join_issuer
            .issue(
                fresh_device.scope,
                fresh_device.call_id,
                fresh_device.participant,
                fresh_device.device_id,
                300,
                1_000,
            )
            .expect("issue canonical fresh Join")
            .claims;
        let join_service = service.clone();
        let join = tokio::spawn(async move {
            join_service
                .admit_realtime_session_with_sfu_placement(fresh, 1_011)
                .await
                .expect("fresh join")
        });
        tokio::task::yield_now().await;
        assert_eq!(
            lifecycle.ensures.load(Ordering::Relaxed),
            0,
            "fresh ensure must wait until the serialized release completes"
        );

        lifecycle.allow_release.notify_one();
        assert_eq!(sweep.await.expect("sweep task"), 1);
        join.await.expect("join task");
        assert_eq!(lifecycle.releases.load(Ordering::Relaxed), 1);
        assert_eq!(lifecycle.ensures.load(Ordering::Relaxed), 1);
        assert_eq!(registry.active_session_count(), 1);
    }

    #[tokio::test]
    async fn pending_provider_close_blocks_expired_sfu_placement_release() {
        let registry = Arc::new(RealtimeSessionRegistry::with_expired_call_cleanup(8, 2));
        let lifecycle = Arc::new(RecordingPlacementLifecycle::default());
        let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
        let pending = claims("pending-provider-close", "pending-device");

        service
            .ensure_sfu_call_placement(&pending)
            .await
            .expect("placement");
        registry
            .queue_call_cleanup_candidate(&pending.scope, &pending.call_id)
            .expect("queue placement cleanup");
        registry
            .queue_webrtc_close(&pending)
            .expect("queue exact provider shutdown");

        assert_eq!(
            service.sweep_expired_sfu_placements_at(1_002).await,
            Ok(0),
            "unconfirmed provider close must fence placement release"
        );
        assert_eq!(lifecycle.releases.load(Ordering::Relaxed), 0);
        assert_eq!(
            registry
                .expired_call_cleanup_candidates_at(1_003)
                .expect("pending placement")
                .len(),
            1,
            "placement retry remains queued while provider shutdown is pending"
        );

        registry
            .acknowledge_webrtc_close(&pending.scope, &pending.call_id, &pending.session_id)
            .expect("provider closure acknowledged");
        assert_eq!(service.sweep_expired_sfu_placements_at(1_004).await, Ok(1));
        assert_eq!(lifecycle.releases.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn first_party_media_rechecks_current_group_membership_without_universal_profile() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let service = service(registry, Arc::new(RecordingPlacementLifecycle::default()));
        let mut first_party = claims("first-party-member-check", "endpoint-device");
        first_party.call_id = CallId::from_opaque(id("fp-m-member-check"));
        let group_id = GroupId::from_opaque(id("fp-mg-member-check"));

        // No canonical membership means no media admission even though this
        // direct-media Group has no Universal Conference profile. A signed
        // Join cannot be used to re-enroll a removed endpoint.
        assert_eq!(
            service.require_active_universal_participant(&first_party, &group_id),
            Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied))
        );

        // Preserve the existing non-first-party behavior: a Group without a
        // Universal Conference profile is not rejected by this new gate.
        first_party.call_id = CallId::from_opaque(id("ordinary-group-call"));
        assert_eq!(
            service.require_active_universal_participant(&first_party, &group_id),
            Ok(())
        );
    }

    #[tokio::test]
    async fn admission_rechecks_grant_with_fresh_clock_after_placement() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([11_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let service = GrpcRealtimeService::new(
            Arc::new(()),
            Arc::new(()),
            Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
            Arc::clone(&issuer),
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
        );
        let binding = claims("fresh-clock", "fresh-clock-device");
        let active = issuer
            .issue(
                binding.scope.clone(),
                binding.call_id.clone(),
                binding.participant.clone(),
                binding.device_id.clone(),
                300,
                1_000,
            )
            .expect("issue grant")
            .claims;
        // The grant was live at entry but expired while placement awaited.
        let result = service
            .admit_realtime_session_with_sfu_placement_clocked(active.clone(), 1_001, || {
                Ok(i64::MAX / 2)
            })
            .await;
        assert!(result.is_err(), "stale-clock admission must be rejected");
        assert_eq!(registry.active_session_count(), 0);
        // A live fresh clock still admits.
        service
            .admit_realtime_session_with_sfu_placement_clocked(active, 1_001, || Ok(1_002))
            .await
            .expect("live admission");
        assert_eq!(registry.active_session_count(), 1);
    }

    #[tokio::test]
    async fn placement_gate_is_per_call_not_global() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let service = service(registry, Arc::new(RecordingPlacementLifecycle::default()));
        let first = claims("gate-a", "gate-device");
        let mut other = first.clone();
        let mut n = 0_u32;
        loop {
            other.call_id = CallId::from_opaque(id(&format!("gate-other-call-{n}")));
            if sfu_placement_stripe(&other.scope, &other.call_id)
                != sfu_placement_stripe(&first.scope, &first.call_id)
            {
                break;
            }
            n += 1;
        }
        let _held = service
            .sfu_placement_transition_guard(&first.scope, &first.call_id)
            .await;
        // Another Call is not blocked by a slow transition of the first.
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            service.sfu_placement_transition_guard(&other.scope, &other.call_id),
        )
        .await
        .expect("independent Call gate");
        // The SAME Call stays serialized.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                service.sfu_placement_transition_guard(&first.scope, &first.call_id),
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn terminal_leave_revokes_reusable_grant_and_rejects_sequence_aba() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([10_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let service = GrpcRealtimeService::new(
            Arc::new(()),
            Arc::new(()),
            Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
            Arc::clone(&issuer),
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
        );
        // With NO optional SFU placement owner, Join/Leave still serialize.
        let binding = claims("placeholder", "reusable-device");
        let granted = issuer
            .issue(
                binding.scope.clone(),
                binding.call_id.clone(),
                binding.participant.clone(),
                binding.device_id.clone(),
                300,
                1_000,
            )
            .expect("issue existing reusable grant");
        let active = granted.claims;
        let first = service
            .admit_realtime_session_with_sfu_placement(active.clone(), 1_001)
            .await
            .expect("initial join");
        let next = service
            .admit_realtime_session_with_sfu_placement(active.clone(), 1_002)
            .await
            .expect("live reconnect");
        assert!(
            next.join_generation > first.join_generation,
            "reconnect must have a newer generation"
        );
        assert_eq!(
            service
                .leave_realtime_session_with_sfu_placement(&active, 1_003, first.join_generation,)
                .await,
            Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
            "old Leave must not revoke newer connection"
        );
        assert!(
            issuer.validate_live_claims(&active, 1_003).is_ok(),
            "stale Leave must not revoke live grant"
        );
        let (_, placement_cleanup) = service
            .leave_realtime_session_with_sfu_placement(&active, 1_004, next.join_generation)
            .await
            .expect("terminal Leave revokes grant");
        placement_cleanup.expect("terminal placement cleanup");
        assert_eq!(registry.active_session_count(), 0);
        assert_eq!(
            issuer.validate_live_claims(&active, 1_005),
            Err(JoinTokenError::Revoked)
        );
        assert_eq!(
            service
                .admit_realtime_session_with_sfu_placement(active.clone(), 1_006)
                .await,
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "reused token must not recreate sequence 1 after terminal Leave"
        );
        assert_eq!(registry.active_session_count(), 0);

        // The only legal recovery is a separately authorized new grant.
        let next_grant = issuer
            .issue(
                active.scope.clone(),
                active.call_id.clone(),
                active.participant.clone(),
                active.device_id.clone(),
                300,
                1_006,
            )
            .expect("fresh grant")
            .claims;
        assert_ne!(next_grant.session_id, active.session_id);
        service
            .admit_realtime_session_with_sfu_placement(next_grant, 1_007)
            .await
            .expect("new grant joins normally");
        assert_eq!(registry.active_session_count(), 1);
    }

    #[derive(Debug)]
    struct DenyTestAuthorization;

    impl AuthorizationEvaluator for DenyTestAuthorization {
        fn authorize(
            &self,
            _request: &ucr_model::AuthorizationRequest,
        ) -> Result<(), CanonicalError> {
            Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied))
        }
    }

    #[derive(Debug, Default)]
    struct CloseFailsTwiceProvider {
        close_attempts: AtomicUsize,
    }

    impl WebRtcProvider for CloseFailsTwiceProvider {
        fn current_capabilities(&self) -> Vec<ucr_protocol::CapabilityDescriptor> {
            Vec::new()
        }

        fn create_session(
            &self,
            _config: &ucr_webrtc::WebRtcSessionConfig,
        ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
            Err(WebRtcProviderError::SessionUnavailable)
        }

        fn restart_session(
            &self,
            _config: &ucr_webrtc::WebRtcSessionConfig,
        ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
            Err(WebRtcProviderError::SessionUnavailable)
        }

        fn set_remote_description(
            &self,
            _description: &WebRtcSessionDescription,
        ) -> Result<(), WebRtcProviderError> {
            Err(WebRtcProviderError::SessionUnavailable)
        }

        fn add_remote_candidate(
            &self,
            _candidate: &WebRtcIceCandidate,
        ) -> Result<(), WebRtcProviderError> {
            Err(WebRtcProviderError::SessionUnavailable)
        }

        fn close_session(&self, _session_id: &SessionId) -> Result<(), WebRtcProviderError> {
            if self.close_attempts.fetch_add(1, Ordering::SeqCst) < 2 {
                Err(WebRtcProviderError::TemporarilyUnavailable)
            } else {
                Ok(())
            }
        }
    }

    #[derive(Debug)]
    struct BlockingCloseProvider {
        blocked_session: SessionId,
        entered: tokio::sync::Notify,
        release: (std::sync::Mutex<bool>, std::sync::Condvar),
    }

    impl BlockingCloseProvider {
        fn unblock(&self) {
            let (lock, condition) = &self.release;
            *lock.lock().expect("provider release lock") = true;
            condition.notify_all();
        }
    }

    impl WebRtcProvider for BlockingCloseProvider {
        fn current_capabilities(&self) -> Vec<ucr_protocol::CapabilityDescriptor> {
            Vec::new()
        }

        fn create_session(
            &self,
            _config: &ucr_webrtc::WebRtcSessionConfig,
        ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
            Err(WebRtcProviderError::SessionUnavailable)
        }

        fn restart_session(
            &self,
            _config: &ucr_webrtc::WebRtcSessionConfig,
        ) -> Result<WebRtcSessionDescription, WebRtcProviderError> {
            Err(WebRtcProviderError::SessionUnavailable)
        }

        fn set_remote_description(
            &self,
            _description: &WebRtcSessionDescription,
        ) -> Result<(), WebRtcProviderError> {
            Err(WebRtcProviderError::SessionUnavailable)
        }

        fn add_remote_candidate(
            &self,
            _candidate: &WebRtcIceCandidate,
        ) -> Result<(), WebRtcProviderError> {
            Err(WebRtcProviderError::SessionUnavailable)
        }

        fn close_session(&self, session_id: &SessionId) -> Result<(), WebRtcProviderError> {
            if session_id == &self.blocked_session {
                self.entered.notify_one();
                let (lock, condition) = &self.release;
                let mut released = lock.lock().expect("provider release lock");
                while !*released {
                    released = condition.wait(released).expect("provider release wait");
                }
            }
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_webrtc_operation_rechecks_revocation_before_releasing_gate() {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let guard = Arc::clone(&gate).lock_owned().await;
        let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let revoked_for_worker = Arc::clone(&revoked);
        let closed_for_worker = Arc::clone(&closed);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let request = tokio::spawn(run_webrtc_lifecycle_operation_with_recheck(
            guard,
            move || {
                let _ = entered_tx.send(());
                release_rx.recv().expect("provider released");
                Ok::<u64, WebRtcProviderError>(42)
            },
            move || {
                if revoked_for_worker.load(Ordering::SeqCst) {
                    closed_for_worker.store(true, Ordering::SeqCst);
                    return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
                }
                Ok(())
            },
        ));
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("provider entered")
            .expect("entry notification");
        // Simulates another independently running process revoking the durable
        // grant while this node's blocking provider operation is in flight.
        revoked.store(true, Ordering::SeqCst);
        release_tx.send(()).expect("release provider");
        assert_eq!(
            request.await.expect("worker completed"),
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "no stale offer may escape after a post-provider revoke"
        );
        assert!(closed.load(Ordering::SeqCst), "rollback must run");
        tokio::time::timeout(Duration::from_secs(2), gate.lock_owned())
            .await
            .expect("Join/Leave gate released after rollback");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_offer_bound_signalling_rechecks_revocation_after_provider_mutation() {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let guard = Arc::clone(&gate).lock_owned().await;
        let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let revoked_for_worker = Arc::clone(&revoked);
        let closed_for_worker = Arc::clone(&closed);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let request = tokio::spawn(run_webrtc_lifecycle_operation_with_recheck(
            guard,
            move || {
                let _ = entered_tx.send(());
                release_rx.recv().expect("release SDP/ICE provider");
                // The provider may mutate a peer before returning an error.
                Err::<(), WebRtcProviderError>(WebRtcProviderError::SessionUnavailable)
            },
            move || {
                if revoked_for_worker.load(Ordering::SeqCst) {
                    closed_for_worker.store(true, Ordering::SeqCst);
                    return Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated));
                }
                Ok(())
            },
        ));
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("provider entered")
            .expect("entry notification");
        revoked.store(true, Ordering::SeqCst);
        release_tx.send(()).expect("release provider");
        assert_eq!(
            request.await.expect("worker completed"),
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "revoked SDP/ICE mutation must not return the provider error instead of denying access"
        );
        assert!(
            closed.load(Ordering::SeqCst),
            "recheck must close stale peer"
        );
        tokio::time::timeout(Duration::from_secs(2), gate.lock_owned())
            .await
            .expect("Join/Leave gate released after cleanup");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_webrtc_request_keeps_lifecycle_gate_until_blocking_provider_finishes() {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let guard = Arc::clone(&gate).lock_owned().await;
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let request = tokio::spawn(run_webrtc_lifecycle_operation(guard, move || {
            entered_tx.send(()).expect("worker started");
            release_rx.recv().expect("worker released");
            Ok::<(), WebRtcProviderError>(())
        }));
        tokio::task::spawn_blocking(move || entered_rx.recv())
            .await
            .expect("entry observer")
            .expect("worker entered");
        // Simulate the HTTP/gRPC caller disappearing while create_session
        // or restart_session is still executing in a blocking thread.
        request.abort();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), Arc::clone(&gate).lock_owned(),)
                .await
                .is_err(),
            "Leave must not overtake a cancelled but still running provider operation"
        );
        release_tx.send(()).expect("release provider");
        tokio::time::timeout(Duration::from_secs(2), gate.lock_owned())
            .await
            .expect("provider completion must release the Join/Leave gate");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_offer_bound_signalling_worker_finishes_before_leave_gate() {
        // SDP, ICE and offer-bound Close use the same worker-owned lifecycle
        // gate as Create/Restart. Aborting a gRPC request cannot allow Leave
        // to finish before a previously authorized provider mutation returns.
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let guard = Arc::clone(&gate).lock_owned().await;
        let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let completed_worker = Arc::clone(&completed);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let request = tokio::spawn(run_webrtc_lifecycle_operation(guard, move || {
            let _ = entered_tx.send(());
            release_rx.recv().expect("release signalling provider");
            completed_worker.store(true, Ordering::SeqCst);
            Ok::<(), WebRtcProviderError>(())
        }));
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("signalling worker started")
            .expect("worker entry signal");
        request.abort();
        let premature_leave =
            tokio::time::timeout(Duration::from_millis(100), Arc::clone(&gate).lock_owned())
                .await
                .is_ok();
        release_tx.send(()).expect("release signalling worker");
        let _leave_guard = tokio::time::timeout(Duration::from_secs(2), gate.lock_owned())
            .await
            .expect("Leave can acquire gate after provider completes");
        assert!(!premature_leave, "Leave cannot overtake an aborted request");
        assert!(
            completed.load(Ordering::SeqCst),
            "provider mutation must finish before Leave acquires its gate"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_provider_close_has_bounded_wait_and_one_in_flight_attempt() {
        let blocked = claims("timeout-provider-session", "timeout-provider-device");
        let registry = RealtimeSessionRegistry::new(8, 2);
        registry
            .queue_webrtc_close(&blocked)
            .expect("record canonical pending provider shutdown");
        let provider = Arc::new(BlockingCloseProvider {
            blocked_session: blocked.session_id.clone(),
            entered: Notify::new(),
            release: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
        });
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let in_flight = Arc::new(Mutex::new(HashSet::new()));
        let entered = provider.entered.notified();
        let first = tokio::spawn(close_pending_webrtc_provider(
            Arc::clone(&provider_dyn),
            blocked.session_id.clone(),
            Arc::clone(&in_flight),
        ));
        entered.await;
        let first_result = tokio::time::timeout(Duration::from_secs(5), first)
            .await
            .expect("provider close must return within its bounded wait")
            .expect("close task must complete");
        assert_eq!(
            first_result
                .expect_err("blocked close cannot be acknowledged")
                .code,
            CanonicalErrorCode::TemporarilyUnavailable
        );
        assert!(
            in_flight
                .lock()
                .expect("in-flight guard")
                .contains(&blocked.session_id),
            "timed-out blocking provider call must still own its session guard"
        );
        let duplicate = close_pending_webrtc_provider(
            Arc::clone(&provider_dyn),
            blocked.session_id.clone(),
            Arc::clone(&in_flight),
        )
        .await;
        assert_eq!(
            duplicate.expect_err("no overlapping provider close").code,
            CanonicalErrorCode::TemporarilyUnavailable
        );
        assert_eq!(
            registry
                .pending_webrtc_closes()
                .expect("pending retry queue")
                .len(),
            1,
            "timeout cannot acknowledge or discard unconfirmed shutdown"
        );
        provider.unblock();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !in_flight
                    .lock()
                    .expect("in-flight guard")
                    .contains(&blocked.session_id)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completed blocking call must release its session guard");
        close_pending_webrtc_provider(provider_dyn, blocked.session_id.clone(), in_flight)
            .await
            .expect("a later retry can confirm idempotent provider shutdown");
        assert_eq!(
            registry
                .pending_webrtc_closes()
                .expect("pending retry queue")
                .len(),
            1,
            "only the canonical acknowledgement owner may remove the retry"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_close_for_one_call_cannot_delay_other_call_revoke() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([17_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let blocked = claims("blocked-provider-session", "blocked-provider-device");
        let provider = Arc::new(BlockingCloseProvider {
            blocked_session: blocked.session_id.clone(),
            entered: tokio::sync::Notify::new(),
            release: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
        });
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let service = GrpcRealtimeService::with_webrtc(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
            Arc::clone(&issuer),
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
            RealtimeWebRtcDependencies::new(
                provider_dyn,
                Arc::new(WebRtcSessionConfigFactory::default()),
            ),
        );
        let mut other = claims("independent-call-session", "independent-call-device");
        other.call_id = CallId::from_opaque(id("independent-call-id"));
        let other = issuer
            .issue(
                other.scope,
                other.call_id,
                other.participant,
                other.device_id,
                300,
                1_000,
            )
            .expect("canonical independent grant")
            .claims;
        let joined = service
            .admit_realtime_session_with_sfu_placement(other.clone(), 1_001)
            .await
            .expect("independent Join");
        registry
            .queue_webrtc_close(&blocked)
            .expect("queue unrelated provider shutdown");

        let entered = provider.entered.notified();
        let retry_service = service.clone();
        let pending = registry.pending_webrtc_closes().expect("pending shutdowns");
        let retry = tokio::spawn(async move {
            retry_service
                .retry_pending_webrtc_closes(1_002, pending)
                .await
        });
        entered.await;
        let leave = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            service.leave_realtime_session_with_sfu_placement(
                &other,
                1_003,
                joined.join_generation,
            ),
        )
        .await;
        // Always unblock the fixture before asserting, including on timeout.
        provider.unblock();
        let (_transition, cleanup) = leave
            .expect("unrelated Call must revoke while first provider is blocked")
            .expect("independent canonical Leave");
        cleanup.expect("independent provider shutdown");
        assert_eq!(registry.active_session_count(), 0);
        assert_eq!(
            issuer.validate_live_claims(&other, 1_004),
            Err(JoinTokenError::Revoked),
            "blocked unrelated provider must not delay durable revocation"
        );
        retry
            .await
            .expect("retry task")
            .expect("provider unblocked");
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("shutdown coordinates")
                .is_empty()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_pending_close_does_not_starve_other_revoked_calls() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let blocked = claims("blocked-sweep-session", "blocked-sweep-device");
        let mut other = claims("independent-sweep-session", "independent-sweep-device");
        other.call_id = CallId::from_opaque(id("independent-sweep-call"));
        let provider = Arc::new(BlockingCloseProvider {
            blocked_session: blocked.session_id.clone(),
            entered: tokio::sync::Notify::new(),
            release: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
        });
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let service = GrpcRealtimeService::with_webrtc(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
            Arc::new(
                JoinTokenIssuer::new(
                    JoinTokenKey::from_bytes([17_u8; 32]),
                    "https://conference.example.test/join",
                )
                .expect("issuer"),
            ),
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
            RealtimeWebRtcDependencies::new(
                provider_dyn,
                Arc::new(WebRtcSessionConfigFactory::default()),
            ),
        );
        registry
            .queue_webrtc_close(&blocked)
            .expect("blocked close");
        registry.queue_webrtc_close(&other).expect("other close");
        let entered = provider.entered.notified();
        let retry_service = service.clone();
        let pending = registry.pending_webrtc_closes().expect("pending shutdowns");
        let retry = tokio::spawn(async move {
            retry_service
                .retry_pending_webrtc_closes(1_002, pending)
                .await
        });
        entered.await;
        let independent_closed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let pending = registry.pending_webrtc_closes().expect("pending closes");
                if !pending
                    .iter()
                    .any(|(_, _, session)| session == &other.session_id)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        // Unblock even when the assertion fails: never strand the test runtime.
        provider.unblock();
        independent_closed.expect("blocked Call must not starve independent shutdown");
        retry
            .await
            .expect("retry task")
            .expect("all closes confirmed");
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("pending closes")
                .is_empty()
        );
    }

    fn assert_revoked_pending_downlink(
        registry: &RealtimeSessionRegistry,
        issuer: &JoinTokenIssuer,
        claims: &RealtimeSessionClaims,
        now_unix_ms: i64,
    ) {
        assert_eq!(
            registry.active_session_count(),
            0,
            "revoked downlink must not remain in the active SFU roster"
        );
        assert_eq!(
            registry
                .pending_webrtc_closes()
                .expect("pending close")
                .len(),
            1,
            "failed provider close must retain shutdown coordinates"
        );
        assert_eq!(
            issuer.validate_live_claims(claims, now_unix_ms),
            Err(JoinTokenError::Revoked),
            "failed close must never reauthorize a publisher"
        );
    }

    #[tokio::test]
    async fn pending_shutdown_failure_does_not_starve_other_revoked_sessions() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([13_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let provider = Arc::new(CloseFailsTwiceProvider::default());
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let service = GrpcRealtimeService::with_webrtc(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
            issuer,
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
            RealtimeWebRtcDependencies::new(
                provider_dyn,
                Arc::new(WebRtcSessionConfigFactory::default()),
            ),
        );
        registry
            .queue_webrtc_close(&claims("pending-a", "device-a"))
            .expect("queue first revoked peer");
        registry
            .queue_webrtc_close(&claims("pending-b", "device-b"))
            .expect("queue second revoked peer");

        assert_eq!(
            service.cleanup_closed_conferences_at(1_005).await,
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            )),
        );
        assert_eq!(
            provider.close_attempts.load(Ordering::SeqCst),
            2,
            "a failed first close must not prevent attempting the second"
        );
        assert_eq!(
            registry
                .pending_webrtc_closes()
                .expect("pending shutdowns")
                .len(),
            2
        );

        service
            .cleanup_closed_conferences_at(1_006)
            .await
            .expect("both pending closes eventually acknowledged");
        assert_eq!(provider.close_attempts.load(Ordering::SeqCst), 4);
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("pending shutdowns")
                .is_empty()
        );
    }

    fn persist_terminated_cleanup_call(
        store: &ucr_storage_memory::MemoryLocalStore,
        binding: &RealtimeSessionClaims,
    ) {
        use ucr_core::{CallStore, ConversationStore};
        use ucr_model::{
            CallParticipant, CallParticipantState, CallSession, CallSignal, CallSignalKind,
            CallSignallingState, ConversationId, ConversationKind, ConversationRecord,
            ConversationRef, EventId,
        };

        let caller = ScopedPrincipal {
            scope: binding.scope.clone(),
            principal: binding.participant.clone(),
        };
        let conversation = ConversationRef {
            conversation_id: ConversationId::from_opaque(id("closed-call-conversation")),
            kind: ConversationKind::Direct,
        };
        store
            .persist_conversation(&ConversationRecord {
                scope: binding.scope.clone(),
                conversation: conversation.clone(),
                parent_conversation_id: None,
            })
            .expect("canonical conversation");
        store
            .create_call(
                &caller,
                &CallSession {
                    scope: binding.scope.clone(),
                    call_id: binding.call_id.clone(),
                    conversation,
                    initiated_by: caller.principal.clone(),
                    participants: vec![
                        CallParticipant {
                            principal: caller.principal.clone(),
                            state: CallParticipantState::Accepted,
                            joined_revision: 0,
                            left_revision: None,
                        },
                        CallParticipant {
                            principal: PrincipalRef {
                                principal_id: PrincipalId::from_opaque(id("closed-call-peer")),
                                kind: PrincipalKind::Person,
                            },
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
                },
            )
            .expect("durable call");
        store
            .apply_call_signal(
                &caller,
                &CallSignal {
                    event_id: EventId::from_opaque(id("closed-call-cancel")),
                    scope: binding.scope.clone(),
                    call_id: binding.call_id.clone(),
                    expected_revision: 0,
                    kind: CallSignalKind::Cancel,
                },
            )
            .expect("durable termination");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_old_provider_close_does_not_delay_terminated_call_downlink_retirement() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([13_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let store = Arc::new(ucr_storage_memory::MemoryLocalStore::default());
        let binding = claims("newly-terminated-session", "newly-terminated-device");
        persist_terminated_cleanup_call(&store, &binding);
        let active = issuer
            .issue(
                binding.scope,
                binding.call_id,
                binding.participant,
                binding.device_id,
                300,
                1_000,
            )
            .expect("signed grant")
            .claims;
        let mut blocked = claims("old-pending-session", "old-pending-device");
        blocked.call_id = CallId::from_opaque(id("old-pending-call"));
        let provider = Arc::new(BlockingCloseProvider {
            blocked_session: blocked.session_id.clone(),
            entered: Notify::new(),
            release: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
        });
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let service = GrpcRealtimeService::with_webrtc(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            store,
            issuer,
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
            RealtimeWebRtcDependencies::new(
                provider_dyn,
                Arc::new(WebRtcSessionConfigFactory::default()),
            ),
        );
        service
            .admit_realtime_session_with_sfu_placement(active, 1_001)
            .await
            .expect("active downlink");
        registry
            .queue_webrtc_close(&blocked)
            .expect("older shutdown");
        let entered = provider.entered.notified();
        let cleanup =
            tokio::spawn(async move { service.cleanup_closed_conferences_at(1_005).await });
        let reached = tokio::time::timeout(Duration::from_secs(2), entered).await;
        let active_at_block = registry.active_session_count();
        // Always unblock the fixture, even when the assertion fails.
        provider.unblock();
        reached.expect("older provider close should be attempted");
        assert_eq!(
            active_at_block, 0,
            "a hung prior provider close must not delay another terminated Call's SFU revocation"
        );
        // This fixture intentionally has neither a canonical Device nor an
        // admitted journal predecessor. Missing evidence must remain unknown
        // without undoing SFU retirement or delaying physical provider shutdown.
        assert_eq!(
            cleanup.await.expect("cleanup task"),
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        assert_eq!(registry.active_session_count(), 0);
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("provider shutdown acknowledgements")
                .is_empty(),
            "the unblocked provider must close even when attendance is denied"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_new_provider_close_does_not_delay_other_terminated_call_downlink_retirement() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([13_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let store = Arc::new(ucr_storage_memory::MemoryLocalStore::default());
        let first = claims("new-blocked-session", "new-blocked-device");
        let mut second = claims("other-terminated-session", "other-terminated-device");
        second.scope.tenant_id = TenantId::from_opaque(id("zz-other-terminated-tenant"));
        second.scope.namespace_id =
            Some(NamespaceId::from_opaque(id("other-terminated-namespace")));
        persist_terminated_cleanup_call(&store, &first);
        persist_terminated_cleanup_call(&store, &second);
        persist_valid_attendance_device(&store, &first);
        persist_valid_attendance_device(&store, &second);
        let first_grant = issuer
            .issue(
                first.scope.clone(),
                first.call_id.clone(),
                first.participant.clone(),
                first.device_id.clone(),
                300,
                1_000,
            )
            .expect("first signed grant")
            .claims;
        let second_grant = issuer
            .issue(
                second.scope.clone(),
                second.call_id.clone(),
                second.participant.clone(),
                second.device_id.clone(),
                300,
                1_000,
            )
            .expect("second signed grant")
            .claims;
        let provider = Arc::new(BlockingCloseProvider {
            blocked_session: first_grant.session_id.clone(),
            entered: Notify::new(),
            release: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
        });
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let service = GrpcRealtimeService::with_webrtc(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            store,
            issuer,
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
            RealtimeWebRtcDependencies::new(
                provider_dyn,
                Arc::new(WebRtcSessionConfigFactory::default()),
            ),
        );
        let joined = service
            .admit_realtime_session_with_sfu_placement(first_grant, 1_001)
            .await
            .expect("first active downlink");
        service
            .append_attendance(&joined.transition)
            .expect("canonical Joined fixture");
        let joined = service
            .admit_realtime_session_with_sfu_placement(second_grant, 1_001)
            .await
            .expect("second active downlink");
        service
            .append_attendance(&joined.transition)
            .expect("canonical Joined fixture");
        assert_eq!(registry.active_session_count(), 2);
        let entered = provider.entered.notified();
        let cleanup =
            tokio::spawn(async move { service.cleanup_closed_conferences_at(1_005).await });
        let reached = tokio::time::timeout(Duration::from_secs(2), entered).await;
        let active_at_block = registry.active_session_count();
        // Unblock on failure too; never strand the test runtime.
        provider.unblock();
        reached.expect("first newly terminated Call close should block");
        assert_eq!(
            active_at_block, 0,
            "both terminated Calls must lose SFU downlinks before any provider close wait"
        );
        cleanup
            .await
            .expect("cleanup task")
            .expect("both providers confirmed closed");
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("shutdown acknowledgements")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn failed_pending_shutdown_does_not_keep_terminated_call_downlink_active() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([13_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let store = Arc::new(ucr_storage_memory::MemoryLocalStore::default());
        let binding = claims("closed-call-session", "closed-call-device");
        persist_terminated_cleanup_call(&store, &binding);
        persist_valid_attendance_device(&store, &binding);
        let active = issuer
            .issue(
                binding.scope,
                binding.call_id,
                binding.participant,
                binding.device_id,
                300,
                1_000,
            )
            .expect("signed grant")
            .claims;
        let provider = Arc::new(CloseFailsTwiceProvider::default());
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let service = GrpcRealtimeService::with_webrtc(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            store,
            issuer,
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
            RealtimeWebRtcDependencies::new(
                provider_dyn,
                Arc::new(WebRtcSessionConfigFactory::default()),
            ),
        );
        let joined = service
            .admit_realtime_session_with_sfu_placement(active.clone(), 1_001)
            .await
            .expect("active downlink");
        service
            .append_attendance(&joined.transition)
            .expect("canonical Joined fixture");
        let mut unrelated = claims("older-pending-close", "older-pending-device");
        unrelated.call_id = CallId::from_opaque(id("unrelated-pending-call"));
        registry
            .queue_webrtc_close(&unrelated)
            .expect("independent pending shutdown");

        assert_eq!(
            service.cleanup_closed_conferences_at(1_005).await,
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        assert_eq!(
            registry.active_session_count(),
            0,
            "unrelated pending provider failure must not keep a terminated Call receiving media"
        );
        assert_eq!(provider.close_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            registry
                .pending_webrtc_closes()
                .expect("pending closes")
                .len(),
            2,
            "both failed closes retain shutdown-only retry coordinates"
        );
        // Even with provider shutdown still failing, the canonical terminal
        // Call must deny the old sender before a single new media frame can
        // be forwarded. This checks the same authorization gate used by both
        // local and routed encrypted media publication.
        assert!(
            service.require_live_transport_claims(&active).is_err(),
            "Hangup must deny publication while physical WebRTC close is pending"
        );
        // The same existing retry queue owns eventual physical shutdown.
        // CloseFailsTwiceProvider succeeds on the third attempt; no fabricated
        // acknowledgement is allowed while a provider close is failing.
        service
            .cleanup_closed_conferences_at(1_006)
            .await
            .expect("third provider attempt confirms both pending closures");
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("pending close queue")
                .is_empty(),
            "confirmed provider shutdown must drain the retry coordinates"
        );
        assert_eq!(registry.active_session_count(), 0);
    }

    fn assert_pending_closes(registry: &RealtimeSessionRegistry, expected: usize) {
        assert_eq!(
            registry
                .pending_webrtc_closes()
                .expect("pending provider closes")
                .len(),
            expected
        );
    }

    #[tokio::test]
    async fn terminated_call_keeps_placement_until_all_prior_peer_closes_are_confirmed() {
        let registry = Arc::new(RealtimeSessionRegistry::with_expired_call_cleanup(8, 2));
        let lifecycle = Arc::new(RecordingPlacementLifecycle::default());
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([13_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let store = Arc::new(ucr_storage_memory::MemoryLocalStore::default());
        let binding = claims("active-terminated-session", "active-terminated-device");
        persist_terminated_cleanup_call(&store, &binding);
        persist_valid_attendance_device(&store, &binding);
        let active = issuer
            .issue(
                binding.scope,
                binding.call_id,
                binding.participant,
                binding.device_id,
                300,
                1_000,
            )
            .expect("signed grant")
            .claims;
        let provider = Arc::new(CloseFailsTwiceProvider::default());
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let service = GrpcRealtimeService::with_webrtc(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            store,
            issuer,
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
            RealtimeWebRtcDependencies::new(
                provider_dyn,
                Arc::new(WebRtcSessionConfigFactory::default()),
            ),
        )
        .with_sfu_placement_lifecycle(lifecycle.clone());
        let joined = service
            .admit_realtime_session_with_sfu_placement(active.clone(), 1_001)
            .await
            .expect("active downlink");
        service
            .append_attendance(&joined.transition)
            .expect("canonical Joined fixture");

        let mut older = claims("older-retired-session", "older-retired-device");
        older.scope = active.scope.clone();
        older.call_id = active.call_id.clone();
        registry
            .queue_webrtc_close(&older)
            .expect("earlier revoked peer still awaiting shutdown");
        // The second simulated provider failure belongs to the older peer;
        // the active peer closes successfully later in the same sweep.
        assert_eq!(
            provider.close_session(&older.session_id),
            Err(WebRtcProviderError::TemporarilyUnavailable)
        );
        assert_eq!(
            service.cleanup_closed_conferences_at(1_005).await,
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        assert_eq!(provider.close_attempts.load(Ordering::SeqCst), 3);
        assert_eq!(registry.active_session_count(), 0);
        assert_pending_closes(&registry, 1);
        assert_eq!(
            lifecycle.releases.load(Ordering::Relaxed),
            0,
            "a successful close of one peer must not release another pending peer's placement"
        );
        assert_eq!(
            registry
                .expired_call_cleanup_candidates_at(1_005)
                .expect("queued placement cleanup")
                .len(),
            1,
            "pending placement cleanup must remain retryable"
        );

        service
            .cleanup_closed_conferences_at(1_006)
            .await
            .expect("earlier peer eventually closes");
        service
            .sweep_expired_sfu_placements_at(1_007)
            .await
            .expect("release acknowledged placement");
        assert_pending_closes(&registry, 0);
        assert_eq!(
            lifecycle.releases.load(Ordering::Relaxed),
            1,
            "placement may be released exactly once after all closes are confirmed"
        );
    }

    #[tokio::test]
    async fn failed_leave_close_retires_downlink_and_sweep_confirms_provider_shutdown() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([13_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let provider = Arc::new(CloseFailsTwiceProvider::default());
        let provider_dyn: Arc<dyn WebRtcProvider> = provider.clone();
        let service = GrpcRealtimeService::with_webrtc(
            Arc::new(ucr_core::SystemServiceQuotaClock),
            Arc::new(DenyTestAuthorization),
            Arc::new(ucr_storage_memory::MemoryLocalStore::default()),
            Arc::clone(&issuer),
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
            RealtimeWebRtcDependencies::new(
                provider_dyn,
                Arc::new(WebRtcSessionConfigFactory::default()),
            ),
        );
        let binding = claims("close-retry-placeholder", "close-retry-device");
        let active = issuer
            .issue(
                binding.scope,
                binding.call_id,
                binding.participant,
                binding.device_id,
                300,
                1_000,
            )
            .expect("issue canonical grant")
            .claims;
        let joined = service
            .admit_realtime_session_with_sfu_placement(active.clone(), 1_001)
            .await
            .expect("join");

        let ordinary_sweep = service
            .cleanup_closed_conferences_at(1_002)
            .await
            .expect("live, authorized Call must not be reaped");
        assert_eq!(ordinary_sweep.sessions_reaped, 0);
        assert_eq!(provider.close_attempts.load(Ordering::SeqCst), 0);

        let (_, close_result) = service
            .leave_realtime_session_with_sfu_placement(&active, 1_003, joined.join_generation)
            .await
            .expect("revoke and retire the live downlink");
        assert_eq!(
            close_result,
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            ))
        );
        assert_eq!(provider.close_attempts.load(Ordering::SeqCst), 1);
        assert_revoked_pending_downlink(&registry, &issuer, &active, 1_004);
        assert_eq!(
            service
                .admit_realtime_session_with_sfu_placement(active.clone(), 1_004)
                .await,
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "revoked grant cannot reconnect while shutdown is pending"
        );

        assert_eq!(
            service.cleanup_closed_conferences_at(1_005).await,
            Err(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable
            )),
            "a second provider failure must remain retryable"
        );
        assert_eq!(provider.close_attempts.load(Ordering::SeqCst), 2);
        assert_revoked_pending_downlink(&registry, &issuer, &active, 1_005);

        let recovered = service
            .cleanup_closed_conferences_at(1_006)
            .await
            .expect("sweep retries provider close using revoked canonical grant");
        assert_eq!(
            recovered.sessions_reaped, 0,
            "the live downlink was already retired"
        );
        assert_eq!(recovered.closed_calls, 0);
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("pending after retry")
                .is_empty(),
            "only a confirmed provider shutdown acknowledges the retry"
        );
        assert_eq!(provider.close_attempts.load(Ordering::SeqCst), 3);
        assert_eq!(registry.active_session_count(), 0);
        assert_eq!(
            service
                .cleanup_closed_conferences_at(1_007)
                .await
                .expect("idempotent subsequent sweep")
                .sessions_reaped,
            0
        );
    }

    #[tokio::test]
    async fn terminal_leave_revokes_the_existing_durable_join_grant() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let issuer = Arc::new(
            JoinTokenIssuer::new(
                JoinTokenKey::from_bytes([11_u8; 32]),
                "https://conference.example.test/join",
            )
            .expect("issuer"),
        );
        let store = Arc::new(ucr_storage_memory::MemoryLocalStore::default());
        let service = GrpcRealtimeService::new(
            Arc::new(()),
            Arc::new(()),
            Arc::clone(&store),
            Arc::clone(&issuer),
            Arc::clone(&registry),
            Arc::new(ConferenceRuntimeState::new()),
        );
        let binding = claims("durable-placeholder", "durable-device");
        let granted = issuer
            .issue(
                binding.scope,
                binding.call_id,
                binding.participant,
                binding.device_id,
                300,
                1_000,
            )
            .expect("canonical issue");
        let active = granted.claims;
        store
            .persist_conference_join_grant(&ConferenceJoinGrantRecord {
                scope: active.scope.clone(),
                conference_id: GroupId::from_opaque(id("durable-conference")),
                integration_id: ucr_model::IntegrationId::from_opaque(id("durable-integration")),
                call_id: active.call_id.clone(),
                participant: active.participant.clone(),
                device_id: active.device_id.clone().expect("bound device"),
                session_id: active.session_id.clone(),
                issued_at_unix_ms: active.issued_at_unix_ms,
                not_before_unix_ms: active.not_before_unix_ms,
                expires_at_unix_ms: active.expires_at_unix_ms,
                use_policy: ConferenceJoinGrantUsePolicy::Reusable,
                revoked: false,
                redeemed: false,
            })
            .expect("persist in existing canonical grant store");
        store
            .redeem_conference_join_grant(&active.scope, &active.session_id)
            .expect("redeem authorized grant");
        let joined = service
            .admit_realtime_session_with_sfu_placement(active.clone(), 1_001)
            .await
            .expect("admit existing durable grant");
        let (_, placement_cleanup) = service
            .leave_realtime_session_with_sfu_placement(&active, 1_002, joined.join_generation)
            .await
            .expect("revoke and close durable grant");
        placement_cleanup.expect("durable grant placement cleanup");
        let saved = store
            .conference_join_grant(&active.scope, &active.session_id)
            .expect("canonical read")
            .expect("durable record");
        assert!(
            saved.revoked,
            "canonical owner must retain revocation tombstone"
        );
        assert_eq!(registry.active_session_count(), 0);
        assert_eq!(
            service
                .admit_realtime_session_with_sfu_placement(active.clone(), 1_003)
                .await,
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "reused signed grant must not restore an ended session"
        );
        assert_eq!(registry.active_session_count(), 0);
    }

    #[tokio::test]
    async fn call_placement_releases_only_after_last_realtime_session_leaves() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let lifecycle = Arc::new(RecordingPlacementLifecycle::default());
        let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
        let first = claims("placement-session-a", "placement-device-a");
        let second = claims("placement-session-b", "placement-device-b");

        service
            .ensure_sfu_call_placement(&first)
            .await
            .expect("first placement");
        registry.join(first.clone(), 1_001).expect("first join");
        service
            .ensure_sfu_call_placement(&second)
            .await
            .expect("sticky placement");
        registry.join(second.clone(), 1_002).expect("second join");
        assert_eq!(lifecycle.ensures.load(Ordering::Relaxed), 2);

        registry.leave(&first, 1_003).expect("first leave");
        service
            .release_sfu_call_placement_if_inactive(&first, 1_003)
            .await
            .expect("first cleanup");
        assert_eq!(lifecycle.releases.load(Ordering::Relaxed), 0);

        registry.leave(&second, 1_004).expect("second leave");
        service
            .release_sfu_call_placement_if_inactive(&second, 1_004)
            .await
            .expect("last cleanup");
        assert_eq!(lifecycle.releases.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn failed_join_retirement_closes_local_delivery_even_when_grant_revoke_fails() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let lifecycle = Arc::new(RecordingPlacementLifecycle::default());
        let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
        let orphan = claims("revoke-error-session", "revoke-error-device");
        service
            .ensure_sfu_call_placement(&orphan)
            .await
            .expect("placement for admitted session");
        // Seed a post-admission failure with no corresponding issuer/store
        // grant: the canonical revoke will return UnknownGrant. This tests
        // emergency local cleanup, NOT cross-process durable revocation.
        let joined = registry
            .join(orphan.clone(), 1_001)
            .expect("admitted session");
        assert_eq!(
            service
                .retire_failed_realtime_join(&orphan, joined.join_generation, 1_002, false)
                .await,
            Err(CanonicalError::new(CanonicalErrorCode::Unauthenticated)),
            "failed canonical revoke must be visible to the caller"
        );
        assert_eq!(
            registry.active_session_count(),
            0,
            "revoke failure must not leave an active downlink"
        );
        assert!(
            registry
                .pending_webrtc_closes()
                .expect("provider close queue")
                .is_empty(),
            "successful local provider close must be acknowledged"
        );
        assert_eq!(
            lifecycle.releases.load(Ordering::Relaxed),
            1,
            "local placement must be released after provider closure"
        );
    }

    #[tokio::test]
    async fn failed_join_retirement_revokes_grant_without_evicting_newer_join() {
        let registry = Arc::new(RealtimeSessionRegistry::new(8, 2));
        let lifecycle = Arc::new(RecordingPlacementLifecycle::default());
        let service = service(Arc::clone(&registry), Arc::clone(&lifecycle));
        let binding = claims("unused-session", "failed-join-device");
        let granted = service
            .join_issuer
            .issue(
                binding.scope.clone(),
                binding.call_id.clone(),
                binding.participant.clone(),
                binding.device_id.clone(),
                300,
                1_000,
            )
            .expect("canonical reusable Join grant");
        let active = granted.claims;
        let first = service
            .admit_realtime_session_with_sfu_placement(active.clone(), 1_001)
            .await
            .expect("first Join");
        let newer = service
            .admit_realtime_session_with_sfu_placement(active.clone(), 1_002)
            .await
            .expect("newer Join");
        assert_ne!(first.join_generation, newer.join_generation);

        assert_eq!(
            service
                .retire_failed_realtime_join(&active, first.join_generation, 1_003, false)
                .await,
            Err(CanonicalError::new(CanonicalErrorCode::Conflict)),
            "stale journal failure must not revoke a newer Join"
        );
        assert!(
            service
                .join_issuer
                .validate_live_claims(&active, 1_003)
                .is_ok()
        );
        assert_eq!(registry.active_session_count(), 1);
        assert_eq!(lifecycle.releases.load(Ordering::Relaxed), 0);

        service
            .retire_failed_realtime_join(&active, newer.join_generation, 1_004, false)
            .await
            .expect("failed Join must revoke grant and close provider");
        assert_eq!(registry.active_session_count(), 0);
        assert_eq!(lifecycle.releases.load(Ordering::Relaxed), 1);
        assert_eq!(
            service.join_issuer.validate_live_claims(&active, 1_005),
            Err(JoinTokenError::Revoked)
        );
        assert!(
            service
                .admit_realtime_session_with_sfu_placement(active, 1_006)
                .await
                .is_err(),
            "failed Join's signed grant must not be replayable"
        );
    }
}

#[cfg(test)]
mod recording_admission_tests {
    use super::*;
    use ucr_model::{
        NamespaceId, PrincipalRef, RecordingPolicy, RecordingSession, RecordingState, TenantId,
    };
    use ucr_realtime::JoinGrantUsePolicy;
    use ucr_storage_memory::MemoryLocalStore;

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn claims() -> RealtimeSessionClaims {
        RealtimeSessionClaims {
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(id("recording-gate-tenant")),
                namespace_id: Some(NamespaceId::from_opaque(id("recording-gate-namespace"))),
            },
            call_id: CallId::from_opaque(id("recording-gate-call")),
            participant: PrincipalRef {
                principal_id: PrincipalId::from_opaque(id("recording-gate-participant")),
                kind: PrincipalKind::Person,
            },
            device_id: None,
            session_id: SessionId::from_opaque(id("recording-gate-session")),
            issued_at_unix_ms: 1_000,
            not_before_unix_ms: 1_000,
            expires_at_unix_ms: 2_000,
            use_policy: JoinGrantUsePolicy::Reusable,
        }
    }

    #[test]
    fn realtime_recording_gate_allows_calls_without_active_recording() {
        let store = MemoryLocalStore::default();
        assert_eq!(
            require_recording_participant_admission(&store, &claims()),
            Ok(())
        );
    }

    #[test]
    fn realtime_recording_gate_denies_active_recording_without_consent_evidence() {
        let store = MemoryLocalStore::default();
        let claims = claims();
        let recording = RecordingSession {
            scope: claims.scope.clone(),
            recording_id: ucr_model::RecordingId::from_opaque(id("recording-gate-recording")),
            call_id: claims.call_id.clone(),
            requested_by: PrincipalRef {
                principal_id: PrincipalId::from_opaque(id("recording-gate-host")),
                kind: PrincipalKind::Person,
            },
            policy: RecordingPolicy {
                require_all_participant_consent: false,
                notify_all_participants: true,
                retention_seconds: 60,
                policy_reference: None,
            },
            state: RecordingState::Active,
            consents: Vec::new(),
            requested_at_unix_ms: 900,
            started_at_unix_ms: Some(950),
            stopped_at_unix_ms: None,
            expires_at_unix_ms: 60_900,
            revision: 2,
        };
        store
            .persist_recording(&recording)
            .expect("persist recording");

        assert_eq!(
            require_recording_participant_admission(&store, &claims),
            Err(CanonicalError::new(CanonicalErrorCode::PolicyDenied))
        );
    }
}

#[cfg(test)]
mod bandwidth_quota_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use ucr_model::{NamespaceId, PrincipalRef, TenantId};

    #[derive(Debug, Default)]
    struct CountingSink {
        accepted: AtomicUsize,
    }

    impl SfuForwardSink for CountingSink {
        fn forward_encrypted(
            &self,
            _target: &SfuForwardTarget,
            _envelope: &SfuForwardEnvelope,
        ) -> Result<(), SfuForwardSinkError> {
            self.accepted.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn envelope(scope: TenantScope) -> SfuForwardEnvelope {
        SfuForwardEnvelope {
            frame: EncryptedGroupMediaFrame {
                header: GroupMediaFrameHeader {
                    scope,
                    call_id: CallId::from_opaque(id("bandwidth-call")),
                    group_id: GroupId::from_opaque(id("bandwidth-group")),
                    stream_id: id("bandwidth-stream"),
                    source: PrincipalRef {
                        principal_id: PrincipalId::from_opaque(id("bandwidth-source")),
                        kind: PrincipalKind::Person,
                    },
                    source_device_id: DeviceId::from_opaque(id("bandwidth-device")),
                    negotiation_ref: id("bandwidth-negotiation"),
                    negotiation_generation: 1,
                    crypto_epoch: 1,
                    crypto_state_ref: id("bandwidth-crypto"),
                    crypto_suite: CryptoSuite::UcrV1,
                    header_version: GROUP_MEDIA_FRAME_HEADER_V1,
                    media_kind: MediaKind::Audio,
                    video_source_kind: None,
                    sequence: 1,
                    media_timestamp: 1,
                    keyframe: false,
                },
                nonce: [0_u8; 24],
                ciphertext: vec![1],
                source_signature: GroupMediaSourceSignature {
                    key_id: KeyId::from_opaque(id("bandwidth-key")),
                    algorithm_id: "test.signature".to_owned(),
                    algorithm_version: 1,
                    signature: vec![1],
                },
            },
        }
    }

    #[test]
    fn conference_chat_text_validation_rejects_empty_and_binary_payloads() {
        assert_eq!(validate_chat_text(b"hello"), Ok(()));
        assert_eq!(
            validate_chat_text(b""),
            Err(CanonicalError::new(CanonicalErrorCode::InvalidArgument))
        );
        assert_eq!(
            validate_chat_text(&[0xff, 0xfe]),
            Err(CanonicalError::new(CanonicalErrorCode::InvalidArgument))
        );
    }

    #[test]
    fn bandwidth_sink_stops_fanout_before_downstream_after_budget_is_exhausted() {
        let scope = TenantScope {
            tenant_id: TenantId::from_opaque(id("bandwidth-tenant")),
            namespace_id: Some(NamespaceId::from_opaque(id("bandwidth-namespace"))),
        };
        let owner = ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(id("bandwidth-service")),
                kind: PrincipalKind::ServiceAccount,
            },
        };
        let target = SfuForwardTarget {
            recipient: PrincipalRef {
                principal_id: PrincipalId::from_opaque(id("bandwidth-recipient")),
                kind: PrincipalKind::Person,
            },
        };
        let envelope = envelope(scope);
        let registry = RealtimeSessionRegistry::new(8, 2);
        registry
            .charge_aggregate_bandwidth(&owner, 16, 1, 1_000)
            .expect("reserve ingress");
        let inner = CountingSink::default();
        let sink = BandwidthQuotaSink {
            inner: &inner,
            registry: &registry,
            owner,
            max_aggregate_bandwidth_bps: 16,
            wire_bytes: 1,
            now_unix_ms: 1_000,
            quota_error: Mutex::new(None),
        };

        sink.forward_encrypted(&target, &envelope)
            .expect("first egress reaches exact budget");
        assert_eq!(
            sink.forward_encrypted(&target, &envelope),
            Err(SfuForwardSinkError::Rejected)
        );
        assert_eq!(inner.accepted.load(Ordering::Relaxed), 1);
        assert_eq!(
            sink.quota_error().expect("quota error state"),
            Some(RealtimeRegistryError::CapacityExceeded)
        );
    }
}
