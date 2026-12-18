#![forbid(unsafe_code)]

mod authorized_runtime;
mod call;
mod event_api;
mod group;
mod id;
mod integration_api;
mod mesh;
mod organization;
mod personal_node;
mod recording;
mod recovery_workflow;
mod service_auth;
mod service_request;
mod store_forward;
mod universal_conference;

use ucr_model::{
    BridgeAccountSession, BridgeExternalContact, PrincipalId,
    AntiEntropyCursor, AntiEntropyPage, AttachmentChunk, AttachmentDescriptor, AttachmentId,
    AuthorizationRequest, BridgeActionId, BridgeActionRecord, BridgeActionState,
    BridgeProviderAcceptance, BridgeRegistration, BridgeRegistrationState, CallId,
    CapabilityDescriptor, CommandEnvelope, CommandId, CommunicationIntent, ConversationId,
    ConversationRecord, DeliveryAttempt, DeliveryEvidence, DeliveryId, DeliveryState,
    DeviceDescriptor, DeviceId, EndpointAddress, EndpointId, EventConsumerCursor, EventDeadLetter,
    EventDeliveryFailureKind, EventEnvelope, EventId, EventPollResult, EventReconciliation,
    EventSubscription, EventSubscriptionId, EventSummary, ExternalIdentityBinding,
    FederationPeerRecord, FederationTrustState, IdentityId, IdentityRecord, IntegrationId,
    IntentId, KeyId, MessageEnvelope, MessageId, PermissionGrant, PrincipalIdentityBinding,
    PrincipalKind, PrincipalRef, PublicKeyDescriptor, RecoveryPlan, RecoveryPlanId,
    ScopedPrincipal, ServiceAuditOperationRef, ServiceAuditRecord, ServiceCredentialId,
    ServiceCredentialRecord, ServiceQuotaPolicy, ServiceRateLimitPolicy, ServiceRequestRateClass,
    ServiceResourceQuotaPolicy, SessionId, SyncCheckpoint, SyncSession, SyncState, TenantScope,
    TrustedSigningKeyRecord,
};
use ucr_protocol::{CanonicalError, CommandReceipt};

pub use authorized_runtime::AuthorizedDurableRuntime;
pub use call::{CallStore, GroupCallLookupStore};
pub use event_api::{
    EventApiIngress, EventCursorRejection, EventDeliveryClock, EventDeliveryClockError,
    EventWebhookDeliveryError, EventWebhookDispatcher, EventWebhookSink, SystemEventDeliveryClock,
    WebhookDispatchOutcome,
};
pub use group::{GroupMessageStore, GroupStore, OfflineGroupStore};
pub use id::{IdGenerationError, generate_opaque_id};
pub use integration_api::{
    ExternalIdentityBindingLookup, IntegrationCommandIngress, IntegrationIngress, SyncTransition,
};
pub use mesh::MeshGroupStore;
pub use organization::OrganizationModeStore;
pub use personal_node::PersonalNodeStore;
pub use recording::{
    MAX_ACTIVE_RECORDINGS_PER_CALL, MAX_RECORDING_PROVIDER_ATTEMPTS,
    MAX_RECORDING_PROVIDER_EXPORT_BYTES, MAX_RECORDING_PROVIDER_MEDIA_TYPE_BYTES,
    MAX_RECORDING_PROVIDER_OPERATION_BATCH, MAX_RECORDING_RETENTION_BATCH,
    RECORDING_PROVIDER_RETRY_BASE_MS, RECORDING_PROVIDER_RETRY_MAX_MS,
    RecordingConsentProviderStopRequest, RecordingMediaProvider, RecordingProviderCaptureContext,
    RecordingProviderCaptureIdentity, RecordingProviderDispatchSweep, RecordingProviderError,
    RecordingProviderExport, RecordingProviderHealth, RecordingProviderOperation,
    RecordingProviderOperationRecord, RecordingProviderOperationState,
    RecordingProviderOperationStore, RecordingProviderRequest, RecordingStore,
    dispatch_recording_provider_operations_once,
    dispatch_recording_provider_operations_with_ready_once, recording_allows_realtime_participant,
    recording_provider_retry_delay_ms, recover_recording_provider_ready_events_once,
};
pub use recovery_workflow::{
    DeviceReverificationGate, DeviceReverificationProof, DeviceReverificationVerificationError,
    DeviceReverificationVerifier, RecoveryAdmissionProof, RecoveryAuthorityVerificationError,
    RecoveryAuthorityVerifier, RecoveryDeviceStagingStore, RecoveryExecutionIngress,
    RecoveryPlanIngress, RecoveryRequestGate, ReverifiedDeviceActivationStore,
    authorize_and_activate_reverified_device, authorize_and_stage_recovered_device,
};
pub use service_auth::{
    ServiceAuthenticationError, ServiceCredentialIssueError, ServiceCredentialSecret,
    authenticate_service_principal, issue_service_credential,
};
pub use service_request::{
    ServicePrincipalAdmissionProof, ServicePrincipalRequestAuthorization,
    ServicePrincipalRequestGate, ServiceQuotaClock, ServiceQuotaClockError,
    SystemServiceQuotaClock,
};
pub use store_forward::StoreForwardStore;
pub use universal_conference::{
    ConferenceJoinGrantStore, ConferenceMetadataError, MAX_CONFERENCE_METADATA_ENTRIES,
    MAX_CONFERENCE_METADATA_KEY_BYTES, MAX_CONFERENCE_METADATA_TOTAL_BYTES,
    MAX_CONFERENCE_METADATA_VALUE_BYTES, UniversalConferenceStore, canonical_conference_metadata,
};

/// A route candidate is transient runtime state, never canonical identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCandidate {
    pub endpoint_id: EndpointId,
    pub transport_capability: String,
    pub address: EndpointAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportHealth {
    Healthy,
    Degraded,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalTransportError {
    Unavailable,
    Timeout,
    Rejected,
    PolicyDenied,
    UnsupportedCapability,
    ResourceExhausted,
    MalformedResponse,
    Internal,
}

/// Whether a failed transport invocation can prove that the encrypted envelope was never accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFailureDisposition {
    /// No application envelope could have been accepted by the peer. Cross-route failover may be safe.
    NotAccepted,
    /// Acceptance cannot be ruled out. Cross-route failover must stop to avoid duplicate effects.
    AcceptanceUnknown,
}

/// Canonical transport error plus the minimum evidence needed for duplicate-safe failover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassifiedTransportFailure {
    pub error: CanonicalTransportError,
    pub disposition: TransportFailureDisposition,
}

impl ClassifiedTransportFailure {
    #[must_use]
    pub const fn not_accepted(error: CanonicalTransportError) -> Self {
        Self {
            error,
            disposition: TransportFailureDisposition::NotAccepted,
        }
    }

    #[must_use]
    pub const fn acceptance_unknown(error: CanonicalTransportError) -> Self {
        Self {
            error,
            disposition: TransportFailureDisposition::AcceptanceUnknown,
        }
    }
}

/// Boundary implemented by a concrete communication transport.
///
/// It intentionally does not expose provider-specific canonical message or
/// identity types.
pub trait TransportProvider: core::fmt::Debug + Send + Sync {
    fn capabilities(&self) -> Vec<CapabilityDescriptor>;
    fn health(&self) -> TransportHealth;

    /// Attempts transport of an already-canonical encrypted envelope.
    ///
    /// # Errors
    /// Returns a canonical transport error. Provider-specific diagnostics must
    /// not replace canonical failure semantics.
    fn transmit(
        &self,
        scope: &TenantScope,
        route: &RouteCandidate,
        encrypted_envelope: &[u8],
    ) -> Result<(), CanonicalTransportError>;

    /// Attempts transport while classifying whether peer acceptance can be ruled out on failure.
    ///
    /// The default is deliberately conservative: providers that cannot prove non-acceptance return
    /// `AcceptanceUnknown`, so an orchestrator cannot safely switch to another route.
    ///
    /// # Errors
    /// Returns the canonical transport error plus conservative acceptance disposition.
    fn transmit_classified(
        &self,
        scope: &TenantScope,
        route: &RouteCandidate,
        encrypted_envelope: &[u8],
    ) -> Result<(), ClassifiedTransportFailure> {
        self.transmit(scope, route, encrypted_envelope)
            .map_err(ClassifiedTransportFailure::acceptance_unknown)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
    PendingNoAllowedRoute,
}

/// Policy is evaluated above transport selection and therefore survives route
/// changes.
pub trait PolicyEvaluator: core::fmt::Debug + Send + Sync {
    fn evaluate_intent(&self, intent: &CommunicationIntent) -> PolicyDecision;
}

/// Authorization is a separate runtime boundary from communication policy.
/// Implementations must preserve deny-by-default permission semantics.
pub trait AuthorizationEvaluator: core::fmt::Debug + Send + Sync {
    /// Evaluates one scoped permission request.
    ///
    /// # Errors
    /// Returns a canonical error; lack of authority is `PermissionDenied`.
    fn authorize(&self, request: &AuthorizationRequest) -> Result<(), CanonicalError>;

    /// Evaluates one permission request bound to exactly one Call.
    ///
    /// Tenant-scoped grants still apply. Implementations MAY additionally honour
    /// durable grants bound to `call_id` that are valid only while that Call is
    /// not terminated and the subject is its current participant. The default is the
    /// tenant-scoped evaluation only, so unaware evaluators stay deny-by-default.
    ///
    /// # Errors
    /// Returns a canonical error; lack of authority is `PermissionDenied`.
    fn authorize_in_call(
        &self,
        request: &AuthorizationRequest,
        call_id: &CallId,
    ) -> Result<(), CanonicalError> {
        let _ = call_id;
        self.authorize(request)
    }

    /// Returns the unforgeable Core-owned admission proof required when the subject is a
    /// Service Account. Ordinary authorization evaluators deliberately return `None`.
    #[must_use]
    fn service_principal_admission_proof(&self) -> Option<&ServicePrincipalAdmissionProof> {
        None
    }

    /// Monotonic revision of every durable fact this evaluator AND its backing
    /// store consult for authorization (permission and signed Join grants, Call
    /// participation, Group/MLS membership, Universal Conference lifecycle and
    /// participant policy, Devices, trusted keys, identity bindings).
    ///
    /// Contract: any change that could turn an `Ok` into an error MUST make a
    /// later call return a different value, and the change must be visible to
    /// readers no later than the new revision. `None` (the default) means
    /// "not cacheable": callers MUST re-evaluate every time. Wrappers that add
    /// their own policy must return `None` unless they fold that policy in.
    #[must_use]
    fn authorization_revision(&self) -> Option<u64> {
        None
    }

    /// Pins every durable fact represented by `authorization_revision` while one
    /// bounded infrastructure handoff is accepted.
    ///
    /// Implementations MUST hold the same transaction/lock used by every writer
    /// that can change an authorization outcome for the entire callback. A
    /// revision mismatch returns `Conflict` without invoking the callback; a
    /// matching revision invokes it exactly once. The callback MUST be bounded and MUST NOT re-enter this authorization
    /// store. Implementations without this atomic boundary fail closed.
    ///
    /// # Errors
    /// Returns `Conflict` for stale authorization, or an explicit store error.
    fn with_authorization_revision_fence(
        &self,
        _expected_revision: u64,
        _action: &mut dyn FnMut() -> Result<(), DurableStoreError>,
    ) -> Result<(), DurableStoreError> {
        Err(DurableStoreError::PermissionDenied)
    }
}

/// Durable owner of permissions bound to exactly one Call (never tenant-wide).
///
/// A Call-scoped grant authorizes only [`AuthorizationEvaluator::authorize_in_call`]
/// for that Call, only while the Call is not terminated and the grantee is a
/// current (not rejected/left) participant. Termination revokes it atomically.
pub trait CallPermissionGrantStore: StorageProvider {
    /// Grants `permissions` for `call_id` to each of `grantees`.
    ///
    /// # Errors
    /// `Conflict` unless the Call is not terminated and every grantee is a current participant.
    fn grant_call_permissions(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
        grantees: &[PrincipalRef],
        permissions: &[&str],
    ) -> Result<(), DurableStoreError>;

    /// Atomically replaces the *complete* permission set of this Call.
    ///
    /// The canonical first-party media owner uses this when an audio-only
    /// Direct Call must remove historic `VIDEO_SEND`/`VIDEO_RECEIVE` grants.
    /// It validates live Call membership before replacing: any failure rolls
    /// back and cannot erase rights of another Call or mint tenant-wide ones.
    ///
    /// # Errors
    /// Returns `Conflict` unless the Call and all grantees remain live;
    /// returns a durable storage error if the atomic replacement fails.
    fn replace_call_permissions(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
        grantees: &[PrincipalRef],
        permissions: &[&str],
    ) -> Result<(), DurableStoreError>;

    /// Removes every grant bound to `call_id`. Idempotent.
    ///
    /// # Errors
    /// Explicit storage failures.
    fn revoke_call_permissions(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
    ) -> Result<usize, DurableStoreError>;
}

/// Durable owner for explicit permission grants. Authentication credentials and
/// audit history deliberately remain separate capabilities.
pub trait PermissionGrantStore: StorageProvider {
    /// Adds one canonical grant. Repeating the identical grant is idempotent.
    ///
    /// # Errors
    /// Rejects malformed grants and explicit storage failures.
    fn grant_permission(&self, grant: &PermissionGrant) -> Result<(), DurableStoreError>;

    /// Removes one exact canonical grant. Repeating removal is idempotent.
    ///
    /// # Errors
    /// Rejects malformed grants and explicit storage failures.
    fn revoke_permission(&self, grant: &PermissionGrant) -> Result<(), DurableStoreError>;

    /// Returns all persisted grants for one exact scoped principal.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn permission_grants_for(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<Vec<PermissionGrant>, DurableStoreError>;
}

/// Durable authentication-credential lifecycle for canonical Service Account principals.
///
/// This capability stores only credential metadata and a one-way digest. Plaintext
/// authentication secrets are never persisted here and permission grants remain a
/// separate authorization capability.
pub trait ServiceCredentialStore: StorageProvider {
    /// Persists the first active credential record. Identical retries are idempotent.
    ///
    /// # Errors
    /// Rejects malformed records, ID reuse, or storage failures.
    fn provision_service_credential(
        &self,
        record: &ServiceCredentialRecord,
    ) -> Result<(), DurableStoreError>;

    /// Irreversibly revokes one expected credential. Repeating revocation is idempotent.
    ///
    /// # Errors
    /// Rejects scope mismatches or explicit storage failures.
    fn revoke_service_credential(
        &self,
        scope: &TenantScope,
        credential_id: &ServiceCredentialId,
    ) -> Result<(), DurableStoreError>;

    /// Resolves credential metadata for one exact scope. Absence is not an error.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn service_credential(
        &self,
        scope: &TenantScope,
        credential_id: &ServiceCredentialId,
    ) -> Result<Option<ServiceCredentialRecord>, DurableStoreError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceQuotaConsumeError {
    NotConfigured,
    RateLimited { retry_after_ms: u64 },
    ClockRollback,
    Store(DurableStoreError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceResourceQuotaConsumeError {
    NotConfigured,
    InvalidUsage,
    ResourceExhausted,
    Store(DurableStoreError),
}

/// Durable fixed-window quota policy and accounting for canonical Service Accounts.
pub trait ServiceQuotaStore: StorageProvider {
    /// Installs or replaces one explicit quota policy. Identical updates must not reset usage.
    ///
    /// # Errors
    /// Rejects malformed policy and explicit storage failures.
    fn set_service_quota_policy(
        &self,
        policy: &ServiceQuotaPolicy,
    ) -> Result<(), DurableStoreError>;

    /// Loads one exact Service Principal quota policy.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures; absence is not an error.
    fn service_quota_policy(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<Option<ServiceQuotaPolicy>, DurableStoreError>;

    /// Installs or replaces durable live-resource ceilings for one Service Account.
    ///
    /// # Errors
    /// Rejects malformed policy and explicit storage failures.
    fn set_service_resource_quota_policy(
        &self,
        policy: &ServiceResourceQuotaPolicy,
    ) -> Result<(), DurableStoreError>;

    /// Loads one exact Service Account live-resource quota policy.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures; absence is not an error.
    fn service_resource_quota_policy(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<Option<ServiceResourceQuotaPolicy>, DurableStoreError>;

    /// Atomically reserves accepted recording duration against the integration allowance.
    ///
    /// The duration is metered in exact milliseconds; the configured ceiling is expressed in
    /// recording minutes. Implementations must persist usage across restart and must not reset
    /// usage when the policy is updated.
    ///
    /// # Errors
    /// Fails closed for missing policy, invalid duration, exhaustion, or storage failure.
    fn consume_service_recording_duration(
        &self,
        subject: &ScopedPrincipal,
        duration_ms: u64,
    ) -> Result<(), ServiceResourceQuotaConsumeError>;

    /// Reads durable recording-duration usage in exact milliseconds.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn service_recording_usage_ms(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<u64, DurableStoreError>;

    /// Explicitly resets recording-duration usage for an externally owned allowance period.
    ///
    /// UCR intentionally owns no billing/calendar period semantics; callers decide when a new
    /// allowance period begins and must authorize this reset separately.
    ///
    /// # Errors
    /// Returns explicit validation/storage failures.
    fn reset_service_recording_usage(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<(), DurableStoreError>;

    /// Installs or replaces one explicit class-specific request-rate policy.
    ///
    /// # Errors
    /// Rejects malformed policy and explicit storage failures.
    fn set_service_rate_limit_policy(
        &self,
        policy: &ServiceRateLimitPolicy,
    ) -> Result<(), DurableStoreError>;

    /// Loads one exact class-specific request-rate policy.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures; absence is not an error.
    fn service_rate_limit_policy(
        &self,
        subject: &ScopedPrincipal,
        rate_class: ServiceRequestRateClass,
    ) -> Result<Option<ServiceRateLimitPolicy>, DurableStoreError>;

    /// Atomically consumes one request from one independent fixed-window class.
    ///
    /// # Errors
    /// Fails closed for missing policy, exhaustion, clock rollback, or storage failure.
    fn consume_service_request_for_class(
        &self,
        subject: &ScopedPrincipal,
        rate_class: ServiceRequestRateClass,
        now_unix_ms: i64,
    ) -> Result<(), ServiceQuotaConsumeError>;

    /// Backward-compatible management-class request consumption.
    ///
    /// # Errors
    /// Fails closed for missing policy, exhaustion, clock rollback, or storage failure.
    fn consume_service_request(
        &self,
        subject: &ScopedPrincipal,
        now_unix_ms: i64,
    ) -> Result<(), ServiceQuotaConsumeError> {
        self.consume_service_request_for_class(
            subject,
            ServiceRequestRateClass::Management,
            now_unix_ms,
        )
    }
}

/// Append-only metadata-only audit owner for Service Principal request admission.
pub trait ServiceAuditStore: StorageProvider {
    /// Appends one audit decision. The implementation must preserve append-only integrity.
    ///
    /// # Errors
    /// Rejects malformed records, conflicting IDs, or storage/integrity failures.
    fn append_service_audit(&self, record: &ServiceAuditRecord) -> Result<(), DurableStoreError>;

    /// Returns the newest bounded audit records for one presented scope.
    ///
    /// # Errors
    /// Rejects invalid limits or corrupt/inaccessible durable state.
    fn service_audit_records(
        &self,
        scope: &TenantScope,
        max_items: usize,
    ) -> Result<Vec<ServiceAuditRecord>, DurableStoreError>;

    /// Returns the newest bounded audit records for one exact operation reference and scope.
    ///
    /// # Errors
    /// Rejects invalid limits or malformed/corrupt durable state.
    fn service_audit_records_for_operation(
        &self,
        scope: &TenantScope,
        operation: &ServiceAuditOperationRef,
        max_items: usize,
    ) -> Result<Vec<ServiceAuditRecord>, DurableStoreError>;
}

/// Durable exact-scope owner for canonical Device lifecycle.
///
/// Device state is not copied into key or credential records. Revocation through
/// this owner is irreversible and must invalidate currently active device-bound
/// key material owned by the same durable runtime atomically.
pub trait DeviceLifecycleStore: StorageProvider {
    /// Registers one canonical Device descriptor for an exact scope. Identical
    /// retries are idempotent; an existing Device ID cannot be rebound to another
    /// Identity or lifecycle state through registration.
    ///
    /// # Errors
    /// Returns conflict for rebinding/state replacement and explicit storage failures.
    fn register_device(
        &self,
        scope: &TenantScope,
        descriptor: &DeviceDescriptor,
    ) -> Result<(), DurableStoreError>;

    /// Irreversibly revokes one exact Device and invalidates currently active
    /// device-bound trusted signing material in the same atomic durable action.
    ///
    /// # Errors
    /// Returns conflict for an unknown Device or Identity mismatch and explicit
    /// storage failures. Retrying the same completed revocation is idempotent.
    fn revoke_device(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_identity_id: &IdentityId,
    ) -> Result<(), DurableStoreError>;

    /// Resolves one exact scoped Device descriptor; absence is not an error.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn device(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
    ) -> Result<Option<DeviceDescriptor>, DurableStoreError>;
}

/// Read-only reverse lookup over the canonical Device lifecycle owner.
///
/// This does not create a second device registry. It exists so integration-facing flows can
/// resolve already-registered devices for one canonical Identity without exposing `DeviceId` to
/// external products.
pub trait IdentityDeviceLookupStore: StorageProvider {
    /// Lists a bounded set of exact-scope canonical Devices owned by one Identity.
    ///
    /// # Errors
    /// Rejects zero/unbounded limits and explicit durable-store failures.
    fn devices_for_identity(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        max_items: usize,
    ) -> Result<Vec<DeviceDescriptor>, DurableStoreError>;

    /// Lists only active canonical Devices owned by one Identity.
    ///
    /// Revoked and reverification-required history must not consume this bound. Integration-facing
    /// conference flows use this projection when they need the current device set rather than
    /// durable lifecycle history.
    ///
    /// # Errors
    /// Rejects zero/unbounded limits and explicit durable-store failures.
    fn active_devices_for_identity(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        max_items: usize,
    ) -> Result<Vec<DeviceDescriptor>, DurableStoreError>;
}

/// Storage health is explicit and never inferred from successful construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageHealth {
    Healthy,
    ReadOnly,
    Unavailable,
    Corrupt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableStoreError {
    InvalidRecord,
    Conflict,
    Full,
    Corrupt,
    Unavailable,
    PermissionDenied,
    UnsupportedSchemaVersion,
    ForeignStore,
    Internal,
}

/// Base boundary shared by local, memory-test, server, and future embedded stores.
/// Durable trust/lifecycle owner for public Ed25519 device signing keys.
///
/// This store owns key trust state only. Device lifecycle remains a separate
/// canonical owner and must not be duplicated here.
pub trait TrustedSigningKeyStore: StorageProvider {
    /// Provisions the first active trusted signing key for one exact scope/device.
    /// Repeating the identical active record is idempotent; a conflicting or
    /// previously revoked key cannot be silently adopted or reactivated.
    ///
    /// # Errors
    /// Returns validation, conflict, or storage failures.
    fn provision_trusted_signing_key(
        &self,
        scope: &TenantScope,
        descriptor: &PublicKeyDescriptor,
    ) -> Result<(), DurableStoreError>;

    /// Atomically revokes the expected active key and installs its replacement
    /// for the same exact scope/device.
    ///
    /// # Errors
    /// Returns conflict for stale expected state, scope/device/key reuse, or storage failures.
    fn rotate_trusted_signing_key(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_current: &KeyId,
        replacement: &PublicKeyDescriptor,
    ) -> Result<(), DurableStoreError>;

    /// Revokes the expected active key. Repeating the same revocation is idempotent.
    /// Revocation never reactivates an earlier key.
    ///
    /// # Errors
    /// Returns conflict for a different active key or explicit storage failures.
    fn revoke_trusted_signing_key(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_current: &KeyId,
    ) -> Result<(), DurableStoreError>;

    /// Loads one trusted key record, including revoked historical records.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures; absence is not an error.
    fn trusted_signing_key(
        &self,
        scope: &TenantScope,
        key_id: &KeyId,
    ) -> Result<Option<TrustedSigningKeyRecord>, DurableStoreError>;

    /// Loads the currently active trusted signing key for one exact scope/device.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures; absence is not an error.
    fn active_trusted_signing_key(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
    ) -> Result<Option<PublicKeyDescriptor>, DurableStoreError>;
}

/// Atomic first-party Device + trusted signer enrollment against the EXISTING
/// canonical `Device` and `TrustedSigningKey` stores. This is not a separate
/// identity/key registry or permission to self-authorize enrollment.
///
/// Callers MUST independently authenticate an Identity and verify an
/// unexpired, one-time, exact-scope Ed25519 possession challenge first.
/// Public HTTP clients never invoke this raw storage owner directly.
pub trait AtomicTrustedDeviceEnrollmentStore: StorageProvider {
    /// Registers a previously unknown ACTIVE Device for an already-existing
    /// canonical Identity and its verified signing key in ONE transaction.
    ///
    /// Identical retries succeed only when BOTH the Device and currently
    /// active trusted key still match exactly. A prior unkeyed, revoked, or
    /// reassigned Device is not an enrollment retry and MUST conflict.
    ///
    /// # Errors
    /// Rejects missing Identity, non-active Device, malformed/foreign key,
    /// revoked/conflicting history and any atomic storage failure.
    fn enroll_new_trusted_device(
        &self,
        scope: &TenantScope,
        device: &DeviceDescriptor,
        signing_key: &PublicKeyDescriptor,
    ) -> Result<(), DurableStoreError>;
}

/// Authorization-enforcing façade for trusted signing-key mutations.
///
/// Raw key storage remains an internal persistence capability. External/runtime
/// callers use this boundary with an already authenticated [`ScopedPrincipal`].
#[derive(Debug)]
pub struct AuthorizedTrustedSigningKeyMutations<'a, A, S> {
    authorization: &'a A,
    store: &'a S,
}

impl<'a, A, S> AuthorizedTrustedSigningKeyMutations<'a, A, S>
where
    A: AuthorizationEvaluator,
    S: TrustedSigningKeyStore,
{
    #[must_use]
    pub const fn new(authorization: &'a A, store: &'a S) -> Self {
        Self {
            authorization,
            store,
        }
    }

    /// Authorizes and provisions the first trusted signing key for the scope.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures; denied calls never reach storage.
    pub fn provision(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        descriptor: &PublicKeyDescriptor,
    ) -> Result<(), AuthorizedMutationError> {
        AuthorizedDurableRuntime::new(self.authorization, self.store)
            .provision_trusted_signing_key(subject, scope, descriptor)
    }

    /// Authorizes and atomically rotates the expected trusted signing key.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures; denied calls never reach storage.
    pub fn rotate(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_current: &KeyId,
        replacement: &PublicKeyDescriptor,
    ) -> Result<(), AuthorizedMutationError> {
        AuthorizedDurableRuntime::new(self.authorization, self.store).rotate_trusted_signing_key(
            subject,
            scope,
            device_id,
            expected_current,
            replacement,
        )
    }

    /// Authorizes and revokes the expected trusted signing key.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures; denied calls never reach storage.
    pub fn revoke(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_current: &KeyId,
    ) -> Result<(), AuthorizedMutationError> {
        AuthorizedDurableRuntime::new(self.authorization, self.store).revoke_trusted_signing_key(
            subject,
            scope,
            device_id,
            expected_current,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizedMutationError {
    Authorization(CanonicalError),
    Store(DurableStoreError),
}

/// Durable bridge registration security owner keyed by canonical `IntegrationId`.
pub trait BridgeRegistrationStore: StorageProvider {
    /// Installs or deduplicates one bridge registration. Changed semantics conflict.
    ///
    /// # Errors
    /// Returns explicit validation, conflict, permission, corruption, or storage failures.
    fn install_bridge_registration(
        &self,
        registration: &BridgeRegistration,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact bridge registration when present.
    ///
    /// # Errors
    /// Returns explicit storage or corruption failures.
    fn bridge_registration(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
    ) -> Result<Option<BridgeRegistration>, DurableStoreError>;

    /// Advances Active/Disabled/Revoked lifecycle using optimistic generation.
    ///
    /// # Errors
    /// Returns validation, conflict, permission, corruption, or storage failures.
    fn transition_bridge_registration(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        expected_generation: u64,
        next_state: BridgeRegistrationState,
    ) -> Result<DurableRecordStatus, DurableStoreError>;
}

/// Durable AEAD-encrypted session store for personal-account bridge integrations,
/// strictly isolated by `(scope, owner_principal_id, integration_id)`.
pub trait BridgeAccountSessionStore: StorageProvider {
    /// Inserts or updates a personal-account bridge session using optimistic generation.
    ///
    /// # Errors
    /// Returns validation, conflict, permission, or storage failures.
    fn upsert_bridge_account_session(
        &self,
        session: &BridgeAccountSession,
        expected_generation: Option<u64>,
    ) -> Result<BridgeAccountSession, DurableStoreError>;

    /// Loads one personal-account bridge session for the exact owner and integration.
    ///
    /// # Errors
    /// Returns storage or corruption failures.
    fn bridge_account_session(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
    ) -> Result<Option<BridgeAccountSession>, DurableStoreError>;

    /// Lists all personal-account bridge sessions owned by `owner_principal_id` in `scope`.
    ///
    /// # Errors
    /// Returns storage or corruption failures.
    fn list_bridge_account_sessions_for_owner(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
    ) -> Result<Vec<BridgeAccountSession>, DurableStoreError>;

    /// Lists bounded active personal-account sessions for the runtime session supervisor.
    ///
    /// # Errors
    /// Returns storage or corruption failures.
    fn list_active_personal_bridge_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<BridgeAccountSession>, DurableStoreError>;
}

/// Durable store of external peers observed through personal-account bridges, bound to the
/// UCR session owner without requiring a UCR account or device for the external peer.
pub trait BridgeExternalContactStore: StorageProvider {
    /// Upserts one external contact bound to `(scope, owner_principal_id, integration_id, external_peer_id)`.
    ///
    /// # Errors
    /// Returns validation, permission, or storage failures.
    fn upsert_bridge_external_contact(
        &self,
        contact: &BridgeExternalContact,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact external contact for the owner and integration.
    ///
    /// # Errors
    /// Returns storage or corruption failures.
    fn bridge_external_contact(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        external_peer_id: &[u8],
    ) -> Result<Option<BridgeExternalContact>, DurableStoreError>;

    /// Lists external contacts for one owner and integration, bounded by limit.
    ///
    /// # Errors
    /// Returns storage or corruption failures.
    fn list_bridge_external_contacts(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        limit: usize,
    ) -> Result<Vec<BridgeExternalContact>, DurableStoreError>;
}

/// Durable provider checkpoint and acknowledged-event identity ledger.
pub trait BridgeIngressStore: StorageProvider {
    /// Returns the durable position for one registered integration.
    /// # Errors
    /// Returns storage or registration errors.
    fn bridge_ingress_checkpoint(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
    ) -> Result<ucr_model::BridgeIngressCheckpoint, DurableStoreError>;
    /// Atomically acknowledges an already processed page and advances its cursor.
    /// Returns only newly admitted events. A gap requires an empty page.
    /// # Errors
    /// Returns conflict for a stale checkpoint or changed event identity, or storage errors.
    fn commit_bridge_ingress(
        &self,
        registration: &BridgeRegistration,
        expected: &ucr_model::BridgeIngressCheckpoint,
        page: &ucr_model::BridgeEventPage,
        history_gap: bool,
    ) -> Result<ucr_model::BridgeEventPage, DurableStoreError>;
    /// Record an operator-visible halt for a registered integration. Idempotent:
    /// an existing halt is kept (no write) so a halted poller cannot churn the disk.
    /// # Errors
    /// Returns conflict for a stale checkpoint, permission denial for an unknown integration,
    /// or storage errors.
    fn record_bridge_ingress_halt(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
        expected: &ucr_model::BridgeIngressCheckpoint,
        reason: ucr_model::BridgeIngressHaltReason,
        now_unix_ms: i64,
    ) -> Result<(), DurableStoreError>;
    /// Current halt, if any. Read-only.
    /// # Errors
    /// Returns permission denial for an unknown integration, or storage errors.
    fn bridge_ingress_halt(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
    ) -> Result<Option<ucr_model::BridgeIngressHalt>, DurableStoreError>;
}

/// Metadata-only crash/idempotency ledger for bridge provider side effects.
pub trait BridgeActionStore: StorageProvider {
    /// Persists or deduplicates a prepared action record. The record contains no provider plaintext.
    ///
    /// # Errors
    /// Returns validation, conflict, permission, corruption, or storage failures.
    fn prepare_bridge_action(
        &self,
        record: &BridgeActionRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact action ledger row.
    ///
    /// # Errors
    /// Returns explicit storage or corruption failures.
    fn bridge_action(
        &self,
        scope: &TenantScope,
        action_id: &BridgeActionId,
    ) -> Result<Option<BridgeActionRecord>, DurableStoreError>;

    /// Advances the action ledger using optimistic generation and explicit provider acceptance state.
    ///
    /// # Errors
    /// Returns validation, conflict, permission, corruption, or storage failures.
    fn transition_bridge_action(
        &self,
        scope: &TenantScope,
        action_id: &BridgeActionId,
        expected_generation: u64,
        expected_state: BridgeActionState,
        next_state: BridgeActionState,
        acceptance: Option<&BridgeProviderAcceptance>,
    ) -> Result<DurableRecordStatus, DurableStoreError>;
}

pub trait StorageProvider: core::fmt::Debug + Send + Sync {
    /// Returns the schema generation understood by this store.
    ///
    /// # Errors
    /// Returns an explicit storage failure when metadata cannot be read safely.
    fn schema_version(&self) -> Result<u32, DurableStoreError>;

    /// Performs a non-mutating health check.
    ///
    /// # Errors
    /// Returns an explicit storage failure if health cannot be established.
    fn health(&self) -> Result<StorageHealth, DurableStoreError>;
}

/// Durable canonical Attachment metadata + chunk persistence.
///
/// This is the storage owner for Attachment payload state. Message remains reference-only.
/// Equal retries deduplicate; the same scoped Attachment ID/chunk index cannot be redefined with
/// different bytes or metadata.
pub trait AttachmentStore: StorageProvider {
    /// Persists or deduplicates one immutable Attachment descriptor.
    ///
    /// # Errors
    /// Returns invalid/conflict/storage failures.
    fn persist_attachment_descriptor(
        &self,
        descriptor: &AttachmentDescriptor,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact scoped Attachment descriptor.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn attachment_descriptor(
        &self,
        scope: &TenantScope,
        attachment_id: &AttachmentId,
    ) -> Result<Option<AttachmentDescriptor>, DurableStoreError>;

    /// Persists or deduplicates one verified Attachment chunk.
    ///
    /// The descriptor must already exist and the chunk must satisfy the canonical integrity/layout
    /// contract for that descriptor.
    ///
    /// # Errors
    /// Returns invalid/conflict/storage failures.
    fn persist_attachment_chunk(
        &self,
        scope: &TenantScope,
        chunk: &AttachmentChunk,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact chunk for restart-safe resume/final verification.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn attachment_chunk(
        &self,
        scope: &TenantScope,
        attachment_id: &AttachmentId,
        index: u32,
    ) -> Result<Option<AttachmentChunk>, DurableStoreError>;
}

/// Durable recovery-plan capability. Recovery secrets are not part of this store.
pub trait RecoveryPlanStore: StorageProvider {
    /// Installs the first active plan for an identity.
    ///
    /// # Errors
    /// Fails on invalid plan or when another active plan already exists.
    fn install_recovery_plan(&self, plan: &RecoveryPlan) -> Result<(), DurableStoreError>;

    /// Atomically replaces one expected active plan.
    ///
    /// # Errors
    /// Fails if the expected plan is not active or scope/identity changes.
    fn rotate_recovery_plan(
        &self,
        expected_current: &RecoveryPlanId,
        replacement: &RecoveryPlan,
    ) -> Result<(), DurableStoreError>;

    /// Revokes the expected active recovery plan. Repeating the same revocation is idempotent.
    ///
    /// # Errors
    /// Fails when a different active plan exists or storage cannot commit safely.
    fn revoke_recovery_plan(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        expected_current: &RecoveryPlanId,
    ) -> Result<(), DurableStoreError>;

    /// Returns the currently active recovery plan for one scoped identity.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures; absence is not an error.
    fn active_recovery_plan(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
    ) -> Result<Option<RecoveryPlan>, DurableStoreError>;
}

/// Durable command-acceptance capability.
///
/// The implementation must atomically persist acceptance before returning an
/// Accepted receipt and must preserve deduplication across restart.
pub const LEGACY_IDEMPOTENCY_RESERVATION_COMMAND_TYPE: &str =
    "ucr.command.idempotency.reservation.v1";
pub const LEGACY_IDEMPOTENCY_RESERVATION_PAYLOAD: &[u8] = b"UCR-LEGACY-IDEMPOTENCY-RESERVATION-V1";

pub trait CommandAcceptanceStore: StorageProvider {
    /// Atomically protects one pre-upgrade raw idempotency key and accepts/deduplicates the
    /// supplied namespaced command.
    ///
    /// If a real legacy command already owns `legacy_idempotency_key`, implementations must
    /// preserve its exact duplicate/conflict semantics. Otherwise they durably reserve that raw
    /// key before accepting `command`, in the same lock/transaction, so an older process cannot
    /// concurrently accept the raw key and create a second side effect.
    ///
    /// The default fails closed so third-party stores cannot silently weaken rolling-upgrade
    /// idempotency safety.
    ///
    /// # Errors
    /// Returns explicit invalid/conflict/storage failures; failures never mean a new command was
    /// accepted.
    fn accept_command_with_legacy_reservation(
        &self,
        command: &CommandEnvelope,
        legacy_idempotency_key: &str,
    ) -> Result<CommandReceipt, DurableStoreError> {
        let _ = (command, legacy_idempotency_key);
        Err(DurableStoreError::Unavailable)
    }

    /// Atomically accepts or deduplicates one command.
    ///
    /// # Errors
    /// Returns explicit invalid/conflict/storage failures; failures never mean
    /// that a new command was accepted.
    fn accept_command(
        &self,
        command: &CommandEnvelope,
    ) -> Result<CommandReceipt, DurableStoreError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableRecordStatus {
    Persisted,
    Duplicate,
}

/// Durable provider-independent Communication Intent capability.
///
/// The scoped `IntentId` is the durable identity. Canonically equivalent retries
/// are duplicates; reusing the same scoped ID with changed semantics is a conflict.
pub trait CommunicationIntentStore: StorageProvider {
    /// Persists or deduplicates one canonical Communication Intent.
    ///
    /// # Errors
    /// Returns explicit validation, conflict, or storage failures.
    fn persist_communication_intent(
        &self,
        intent: &CommunicationIntent,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one scoped Communication Intent when present.
    ///
    /// # Errors
    /// Returns explicit storage or corrupt-state failures.
    fn communication_intent(
        &self,
        scope: &TenantScope,
        intent_id: &IntentId,
    ) -> Result<Option<CommunicationIntent>, DurableStoreError>;
}

/// Durable exact-scope owner for canonical Root Identity.
///
/// Identity is durable and independent from Address, Endpoint, Route, provider account,
/// display/profile data, and external business identifiers. Equal retries deduplicate; the same
/// scoped `IdentityId` cannot be silently redefined with different ownership/evidence/lifecycle data.
pub trait IdentityStore: StorageProvider {
    /// Persists or deduplicates one canonical Root Identity.
    ///
    /// # Errors
    /// Returns explicit validation, conflict, or storage failures.
    fn persist_identity(
        &self,
        identity: &IdentityRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact scoped Identity when present.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn identity(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
    ) -> Result<Option<IdentityRecord>, DurableStoreError>;
}

/// Durable provider-independent external-entity to canonical-Identity mapping capability.
///
/// The durable identity is the exact tuple `(TenantScope, IntegrationId, external_namespace,
/// external_entity_id bytes)`. Equal retries are duplicates; changing the canonical Identity for
/// an existing key is a conflict rather than an implicit relink.
/// Durable immutable association owner between a canonical Principal and Root Identity.
///
/// This store owns association evidence only. It is not a permission, delegation, Device, Group,
/// Call, or authentication owner. Equal retries deduplicate and conflicting relinks fail closed.
pub trait PrincipalIdentityBindingStore: StorageProvider {
    /// Persists one immutable explicit Principal→Identity association.
    ///
    /// # Errors
    /// Rejects invalid Device-principal aliases, missing target Identity, conflicting relinks or
    /// storage failures.
    fn persist_principal_identity_binding(
        &self,
        binding: &PrincipalIdentityBinding,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact scoped Principal association when present.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn principal_identity_binding(
        &self,
        scope: &TenantScope,
        principal: &PrincipalRef,
    ) -> Result<Option<PrincipalIdentityBinding>, DurableStoreError>;
}

/// Read-only reverse index over the canonical Principal→Identity association owner.
///
/// This does not create a second identity or principal registry. It exists for integration layers
/// that start from an already-resolved Identity and must reuse an existing Principal when present.
pub trait PrincipalIdentityLookupStore: StorageProvider {
    /// Lists bounded canonical Principal bindings for one exact Root Identity.
    ///
    /// # Errors
    /// Returns explicit invalid/storage/corrupt-state failures.
    fn principal_identity_bindings_for_identity(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        max_items: usize,
    ) -> Result<Vec<PrincipalIdentityBinding>, DurableStoreError>;

    /// Lists bounded canonical Principal bindings of one exact kind for one Identity.
    ///
    /// Bindings of unrelated Principal kinds must not consume this bound. This remains a read-only
    /// projection over the canonical Principal→Identity association owner.
    ///
    /// # Errors
    /// Returns explicit invalid/storage/corrupt-state failures.
    fn principal_identity_bindings_for_identity_kind(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        kind: PrincipalKind,
        max_items: usize,
    ) -> Result<Vec<PrincipalIdentityBinding>, DurableStoreError>;
}

pub trait ExternalIdentityBindingStore: StorageProvider {
    /// Persists or deduplicates one canonical external Identity binding.
    ///
    /// # Errors
    /// Returns explicit validation, conflict, or storage failures.
    fn persist_external_identity_binding(
        &self,
        binding: &ExternalIdentityBinding,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact scoped external Identity binding when present.
    ///
    /// # Errors
    /// Returns explicit validation, storage, or corrupt-state failures.
    fn external_identity_binding(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        external_namespace: &str,
        external_entity_id: &[u8],
    ) -> Result<Option<ExternalIdentityBinding>, DurableStoreError>;
}

/// Durable provider-independent Conversation capability.
pub trait ConversationStore: StorageProvider {
    /// Persists or deduplicates one canonical Conversation.
    ///
    /// # Errors
    /// Returns explicit validation, conflict, or storage failures.
    fn persist_conversation(
        &self,
        conversation: &ConversationRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one scoped Conversation when present.
    ///
    /// # Errors
    /// Returns explicit storage or corrupt-state failures.
    fn conversation(
        &self,
        scope: &TenantScope,
        conversation_id: &ConversationId,
    ) -> Result<Option<ConversationRecord>, DurableStoreError>;
}

/// Durable canonical Message capability. Delivery transitions after Persisted
/// belong to the Delivery Engine, not this storage boundary.
pub trait MessageStore: ConversationStore {
    /// Persists or deduplicates one canonical Message as local durable state.
    ///
    /// # Errors
    /// Returns explicit validation, conflict, or storage failures.
    fn persist_message(
        &self,
        message: &MessageEnvelope,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one scoped Message when present.
    ///
    /// # Errors
    /// Returns explicit storage or corrupt-state failures.
    fn message(
        &self,
        scope: &TenantScope,
        message_id: &MessageId,
    ) -> Result<Option<MessageEnvelope>, DurableStoreError>;
}

/// Durable Delivery Engine state/evidence capability.
pub trait DeliveryStore: MessageStore {
    /// Creates one `DeliveryAttempt` from already-persisted Message state.
    ///
    /// # Errors
    /// Returns validation, conflict, or storage failures.
    fn create_delivery_attempt(
        &self,
        attempt: &DeliveryAttempt,
        persisted_evidence: &DeliveryEvidence,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Atomically validates and advances one attempt.
    ///
    /// # Errors
    /// Returns conflict for stale expected state and explicit validation/storage failures otherwise.
    fn transition_delivery(
        &self,
        scope: &TenantScope,
        delivery_id: &DeliveryId,
        expected_state: DeliveryState,
        next_state: DeliveryState,
        evidence: Option<&DeliveryEvidence>,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Appends delivery evidence without changing state.
    ///
    /// # Errors
    /// Returns conflict for reused logical order with different evidence and explicit storage failures.
    fn record_delivery_evidence(
        &self,
        evidence: &DeliveryEvidence,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one scoped `DeliveryAttempt` when present.
    ///
    /// # Errors
    /// Returns explicit storage or corrupt-state failures.
    fn delivery_attempt(
        &self,
        scope: &TenantScope,
        delivery_id: &DeliveryId,
    ) -> Result<Option<DeliveryAttempt>, DurableStoreError>;

    /// Returns at most `limit` nonterminal dispatch attempts from canonical durable state.
    /// Empty/oversized limits are rejected. Ordering is stable by `DeliveryId`.
    /// No delivery receipt is inferred by enumerating this index.
    ///
    /// # Errors
    /// Returns invalid request, corrupt-state or storage errors without partial success.
    fn pending_delivery_attempts(
        &self,
        scope: &TenantScope,
        limit: usize,
    ) -> Result<Vec<DeliveryAttempt>, DurableStoreError>;
}

/// Durable provider-independent Sync session/checkpoint capability.
pub trait SyncStore: StorageProvider {
    /// Persists or deduplicates one canonical sync session in Prepared state.
    ///
    /// # Errors
    /// Returns explicit validation, conflict, or storage failures.
    fn create_sync_session(
        &self,
        session: &SyncSession,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Atomically advances one sync session by expected-state compare-and-swap.
    ///
    /// # Errors
    /// Returns conflict for stale expected state and explicit storage failures.
    fn transition_sync(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
        expected_state: SyncState,
        next_state: SyncState,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Appends one monotonic durable resume checkpoint.
    ///
    /// # Errors
    /// Returns conflict for stale/reused generation or explicit storage failures.
    fn record_sync_checkpoint(
        &self,
        checkpoint: &SyncCheckpoint,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one scoped sync session when present.
    ///
    /// # Errors
    /// Returns explicit storage or corrupt-state failures.
    fn sync_session(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<Option<SyncSession>, DurableStoreError>;

    /// Loads the latest checkpoint for one scoped sync session.
    ///
    /// # Errors
    /// Returns explicit storage or corrupt-state failures.
    fn latest_sync_checkpoint(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<Option<SyncCheckpoint>, DurableStoreError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventAppendStatus {
    Appended,
    Duplicate,
}

/// Durable canonical event journal capability.
pub const MAX_ATOMIC_EVENT_BATCH: usize = 16;

pub trait EventJournalStore: StorageProvider {
    /// Appends or deduplicates a canonical event.
    ///
    /// # Errors
    /// Returns explicit validation/conflict/storage failures. Reusing one
    /// scoped event ID with different semantics is a conflict.
    fn append_event(&self, event: &EventEnvelope) -> Result<EventAppendStatus, DurableStoreError>;

    /// Atomically appends or deduplicates one bounded set of canonical Events.
    ///
    /// This exists for one logical runtime observation that has multiple authorized projections,
    /// such as participant-owned attendance plus its integration-facing webhook projection. Stores
    /// must commit all fresh Events or none; a conflict/corruption failure may never leave a prefix
    /// visible. Exact already-persisted Events retain normal duplicate semantics.
    ///
    /// # Errors
    /// Rejects empty/oversized batches, conflicting Event identities, invalid Events, unsupported
    /// atomicity, and explicit storage failures.
    fn append_events_atomically(
        &self,
        events: &[EventEnvelope],
    ) -> Result<Vec<EventAppendStatus>, DurableStoreError> {
        let _ = events;
        Err(DurableStoreError::Unavailable)
    }

    /// Loads one exact canonical Event by scoped ID from the same append-only journal.
    ///
    /// This is a read-only identity lookup, not a second Event owner. It is used when callers need
    /// durable proof that a specific mutation Event committed atomically.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn event(
        &self,
        scope: &TenantScope,
        event_id: &EventId,
    ) -> Result<Option<EventEnvelope>, DurableStoreError> {
        let _ = (scope, event_id);
        Err(DurableStoreError::Unavailable)
    }

    /// Returns a bounded oldest-first projection of canonical events matching any requested type.
    ///
    /// This is a read-only view over the same append-only Event journal. Implementations must not
    /// create a second Event owner or expose private journal positions. Callers that require a
    /// complete projection must fail closed when the returned vector fills their requested bound.
    ///
    /// # Errors
    /// Rejects empty/unbounded requests and returns explicit storage/corruption failures.
    fn events_for_types(
        &self,
        scope: &TenantScope,
        event_types: &[&str],
        max_items: usize,
    ) -> Result<Vec<EventEnvelope>, DurableStoreError> {
        let _ = (scope, event_types, max_items);
        Err(DurableStoreError::Unavailable)
    }

    /// Returns a bounded oldest-first projection of matching canonical events attributed to one
    /// exact Principal.
    ///
    /// Principal attribution filtering must happen before `max_items` is applied so unrelated
    /// event history cannot exhaust a caller's bounded projection. This remains a read-only view
    /// over the same canonical Event journal and must not create a second event owner.
    ///
    /// # Errors
    /// Rejects invalid/unbounded requests and returns explicit storage/corruption failures.
    fn events_for_types_by_principal(
        &self,
        scope: &TenantScope,
        event_types: &[&str],
        principal: &PrincipalRef,
        max_items: usize,
    ) -> Result<Vec<EventEnvelope>, DurableStoreError> {
        let _ = (scope, event_types, principal, max_items);
        Err(DurableStoreError::Unavailable)
    }
}

/// Durable Phase-14 Event consumer state layered over the one canonical append-only Event journal.
///
/// Implementations may use private local ordering to maintain cursors. Raw storage positions never
/// become canonical Event ordering and are never exposed through this interface.
pub trait EventSubscriptionStore: EventJournalStore {
    /// Creates or deduplicates one canonical subscription.
    ///
    /// # Errors
    /// Returns validation, same-ID semantic conflict, or explicit storage failures.
    fn persist_event_subscription(
        &self,
        owner: &ScopedPrincipal,
        subscription: &EventSubscription,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads the durable owner of one exact subscription.
    ///
    /// Legacy subscriptions created before ownership binding may return `None` and must
    /// fail closed at authenticated Event API and webhook boundaries.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn event_subscription_owner(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
    ) -> Result<Option<ScopedPrincipal>, DurableStoreError>;

    /// Loads one exact scoped subscription when present.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures.
    fn event_subscription(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
    ) -> Result<Option<EventSubscription>, DurableStoreError>;

    /// Polls one bounded durable batch. An unacknowledged batch is redelivered with the same cursor.
    ///
    /// # Errors
    /// Returns validation, missing-subscription, cursor-state, or explicit storage failures.
    fn poll_event_subscription(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        max_items: usize,
        now_unix_ms: i64,
    ) -> Result<EventPollResult, DurableStoreError>;

    /// Acknowledges the exact active consumer cursor. Identical retries are idempotent.
    ///
    /// # Errors
    /// Returns conflict for stale/opposite cursor actions and explicit storage failures.
    fn acknowledge_event_cursor(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        cursor: &EventConsumerCursor,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Rejects the exact active batch, applying bounded retry or dead-letter policy atomically.
    /// Identical retries of the same cursor action are idempotent.
    ///
    /// # Errors
    /// Returns conflict for stale/opposite cursor actions and explicit storage failures.
    fn reject_event_cursor(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        cursor: &EventConsumerCursor,
        failure_kind: EventDeliveryFailureKind,
        now_unix_ms: i64,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Resets one subscription to the beginning for explicit replay. Replay ID makes retries
    /// idempotent and a new generation invalidates all prior cursors.
    ///
    /// # Errors
    /// Returns validation, missing-subscription, or explicit storage failures.
    fn replay_event_subscription(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        replay_id: &ucr_model::OpaqueId,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Returns a bounded dead-letter view for one exact subscription.
    ///
    /// # Errors
    /// Returns validation, missing-subscription, or explicit storage/corruption failures.
    fn event_dead_letters(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        max_items: usize,
    ) -> Result<Vec<EventDeadLetter>, DurableStoreError>;
}

/// Event-level Anti-Entropy capability bound to durable Sync sessions.
///
/// Implementations may use private local ordering to resume snapshots, but no
/// storage sequence is canonical or exposed through this interface.
pub trait AntiEntropyStore: EventJournalStore + SyncStore {
    /// Returns one snapshot-bound page of source Event summaries.
    ///
    /// # Errors
    /// Fails closed for invalid session state/selection, cursor binding, or storage errors.
    fn anti_entropy_summary_page(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
        cursor: Option<&AntiEntropyCursor>,
        max_items: usize,
    ) -> Result<AntiEntropyPage, DurableStoreError>;

    /// Classifies remote Event summaries as missing, matching, or damaged locally.
    ///
    /// # Errors
    /// Fails closed for invalid session binding or corrupt local Event state.
    fn classify_event_summaries(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
        summaries: &[EventSummary],
    ) -> Result<Vec<EventReconciliation>, DurableStoreError>;

    /// Applies one missing Event, suppresses an exact duplicate, and refuses to
    /// overwrite a damaged Event that reuses the same scoped `EventId`.
    ///
    /// # Errors
    /// Returns conflict for damaged state and explicit validation/storage failures otherwise.
    fn reconcile_event(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
        event: &EventEnvelope,
    ) -> Result<EventAppendStatus, DurableStoreError>;
}

/// Durable terminal-outcome linkage for accepted commands.
pub trait CommandOutcomeStore: EventJournalStore {
    /// Atomically appends/deduplicates a terminal Event and links it to one
    /// previously accepted Command. This records UCR processing state only; it
    /// does not prove an arbitrary external side effect happened exactly once.
    ///
    /// # Errors
    /// Fails if the command was not accepted in the same scope, causation does
    /// not reference that command, or a different terminal event already won.
    fn record_terminal_event(
        &self,
        scope: &TenantScope,
        command_id: &CommandId,
        event: &EventEnvelope,
    ) -> Result<EventAppendStatus, DurableStoreError>;

    /// Returns the terminal event linked to a command, if any.
    ///
    /// # Errors
    /// Returns explicit storage failures; absence is not an error.
    fn terminal_event(
        &self,
        scope: &TenantScope,
        command_id: &CommandId,
    ) -> Result<Option<EventId>, DurableStoreError>;
}

/// Durable local federation trust policy. This state never replaces canonical Device/key trust.
pub trait FederationPeerStore: StorageProvider {
    /// Installs one exact Known peer relationship or deduplicates an identical retry.
    ///
    /// # Errors
    /// Returns validation, conflict, capacity, corruption, permission, or storage failures.
    fn install_federation_peer(
        &self,
        record: &FederationPeerRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Loads one exact relationship keyed by local scope, remote scope and remote Endpoint.
    ///
    /// # Errors
    /// Returns explicit storage/corruption failures; absence is not an error.
    fn federation_peer(
        &self,
        local_scope: &TenantScope,
        remote_scope: &TenantScope,
        remote_endpoint_id: &EndpointId,
    ) -> Result<Option<FederationPeerRecord>, DurableStoreError>;

    /// Advances one trust state with optimistic generation.
    ///
    /// # Errors
    /// Returns invalid-transition, stale-generation, corruption, or storage failures.
    fn transition_federation_peer(
        &self,
        local_scope: &TenantScope,
        remote_scope: &TenantScope,
        remote_endpoint_id: &EndpointId,
        expected_generation: u64,
        next_state: FederationTrustState,
    ) -> Result<DurableRecordStatus, DurableStoreError>;

    /// Replaces expected peer Device/key material and resets trust to Known.
    ///
    /// Rotation is explicit and compare-and-swap guarded so a compromised credential cannot silently
    /// replace its own trust root.
    ///
    /// # Errors
    /// Returns invalid rotation, stale-state conflict, corruption, or storage failures.
    fn rotate_federation_peer_credential(
        &self,
        current: &FederationPeerRecord,
        replacement: &FederationPeerRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError>;
}

#[cfg(test)]
mod tests {
    use ucr_model::{EndpointAddress, EndpointId, OpaqueId};

    use super::RouteCandidate;

    #[test]
    fn route_debug_does_not_disclose_address_material() {
        let route = RouteCandidate {
            endpoint_id: EndpointId::from_opaque(OpaqueId::new("endpoint-a").expect("endpoint id")),
            transport_capability: "ucr.transport.test".to_owned(),
            address: EndpointAddress {
                scheme: "ucr.address.test".to_owned(),
                value: b"route-secret-address".to_vec(),
            },
        };

        let debug = format!("{route:?}");
        assert!(!debug.contains("route-secret-address"));
        assert!(debug.contains("<opaque>"));
    }
}
