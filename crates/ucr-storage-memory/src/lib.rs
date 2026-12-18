#![forbid(unsafe_code)]

mod call_store;
mod group_store;
mod organization_store;
mod personal_node_store;
mod store_forward_store;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::Mutex,
    sync::atomic::{AtomicU64, Ordering as AtomicOrdering},
};

use ucr_core::{
    AntiEntropyStore, AtomicTrustedDeviceEnrollmentStore, AttachmentStore, AuthorizationEvaluator,
    BridgeAccountSessionStore, BridgeActionStore, BridgeExternalContactStore,
    BridgeRegistrationStore, CommandAcceptanceStore, CommandOutcomeStore, CommunicationIntentStore,
    ConferenceJoinGrantStore, ConversationStore, DeliveryStore, DeviceLifecycleStore,
    DeviceReverificationProof, DurableRecordStatus, DurableStoreError, EventAppendStatus,
    EventJournalStore, EventSubscriptionStore, ExternalIdentityBindingStore, FederationPeerStore,
    IdentityDeviceLookupStore, IdentityStore, LEGACY_IDEMPOTENCY_RESERVATION_COMMAND_TYPE,
    LEGACY_IDEMPOTENCY_RESERVATION_PAYLOAD, MAX_ACTIVE_RECORDINGS_PER_CALL, MAX_ATOMIC_EVENT_BATCH,
    MAX_RECORDING_PROVIDER_OPERATION_BATCH, MAX_RECORDING_RETENTION_BATCH, MessageStore,
    PermissionGrantStore, PrincipalIdentityBindingStore, PrincipalIdentityLookupStore,
    RecordingConsentProviderStopRequest, RecordingProviderOperation,
    RecordingProviderOperationRecord, RecordingProviderOperationState,
    RecordingProviderOperationStore, RecordingProviderRequest, RecordingStore,
    RecoveryAdmissionProof, RecoveryDeviceStagingStore, RecoveryPlanStore,
    ReverifiedDeviceActivationStore, ServiceAuditStore, ServiceCredentialStore,
    ServiceQuotaConsumeError, ServiceQuotaStore, ServiceResourceQuotaConsumeError, StorageHealth,
    StorageProvider, SyncStore, TrustedSigningKeyStore, UniversalConferenceStore,
    generate_opaque_id,
};
use ucr_crypto::{
    ReplayError, ReplayProtector, TranscriptBinding, TrustedKeyResolutionError,
    TrustedSigningKeyResolver, VerifyingKeyBytes,
};
use ucr_model::{
    AntiEntropyCursor, AntiEntropyPage, AttachmentChunk, AttachmentDescriptor, AttachmentId,
    AuthorizationRequest, BridgeAccountSession, BridgeActionId, BridgeActionRecord,
    BridgeActionState, BridgeAuthState, BridgeExternalContact, BridgeProviderAcceptance,
    BridgeRegistration, BridgeRegistrationState, CallId, CallSession, CommandEnvelope, CommandId,
    CommunicationIntent, ConferenceJoinGrantRecord, ConferenceJoinGrantUsePolicy,
    ConferenceParticipantRole, ConversationId, ConversationRecord, DeliveryAttempt,
    DeliveryEvidence, DeliveryId, DeliveryState, DeviceDescriptor, DeviceId, DeviceLifecycleState,
    EndpointId, EventConsumerCursor, EventDeadLetter, EventDeliveryBatch, EventDeliveryFailureKind,
    EventEnvelope, EventId, EventPollResult, EventReconciliation, EventReplicaState,
    EventSubscription, EventSubscriptionId, EventSubscriptionStart, EventSummary,
    ExternalIdentityBinding, FederationPeerRecord, FederationTrustState, GroupMembership,
    GroupRecord, IdentityId, IdentityRecord, IntegrationId, IntentId, KeyId, MessageEnvelope,
    MessageId, OfflineGroupChangeReplica, OfflineGroupMessageReplica, OpaqueId,
    OrganizationManagedDeviceBinding, OrganizationManagedIdentityBinding, OrganizationModeProfile,
    PermissionGrant, PersonalNodeObject, PersonalNodeProfile, PrincipalId,
    PrincipalIdentityBinding, PrincipalKind, PrincipalRef, PublicKeyDescriptor,
    RecordingConsentState, RecordingId, RecordingSession, RecordingState, RecoveryPlan,
    RecoveryPlanId, ScopedPrincipal, ServiceAuditOperationRef, ServiceAuditRecord,
    ServiceCredentialId, ServiceCredentialRecord, ServiceCredentialState, ServiceQuotaPolicy,
    ServiceRateLimitPolicy, ServiceRequestRateClass, ServiceResourceQuotaPolicy, SessionId,
    StoreForwardId, StoreForwardJob, StoreForwardLeaseId, SyncCheckpoint, SyncSession, SyncState,
    TenantScope, TrustedSigningKeyRecord, TrustedSigningKeyState, UniversalConferenceLifecycle,
    UniversalConferenceParticipantProfile, UniversalConferenceProfile,
};
use ucr_protocol::{
    AntiEntropyError, CanonicalError, CanonicalErrorCode, CommandError, CommandReceipt, EventError,
    IdempotencyDecision, MAX_EVENT_DELIVERY_BATCH_BYTES, MAX_SERVICE_AUDIT_READ_ITEMS,
    RecordingProtocolError, accepted_command_receipt, anti_entropy_session_binding,
    apply_recording_consent, canonical_bridge_registration, canonical_command,
    canonical_communication_intent, canonical_event, canonical_event_subscription,
    canonical_federation_peer, canonical_message, canonical_recovery_plan, canonical_sync_session,
    compare_command_idempotency, delete_recording, device_allows_protected_access,
    duplicate_command_receipt, event_consumer_cursor_token, event_delivery_batch_next_size,
    event_delivery_size, event_fingerprint, event_matches_subscription, event_retry_delay_ms,
    expire_recording, service_audit_hash, start_recording, stop_recording,
    validate_anti_entropy_cursor, validate_anti_entropy_page_size, validate_anti_entropy_session,
    validate_anti_entropy_summary_count, validate_attachment_descriptor,
    validate_bridge_action_record, validate_bridge_action_transition,
    validate_bridge_registration_transition, validate_conversation,
    validate_conversation_parent_kind, validate_delivery_attempt, validate_delivery_evidence,
    validate_delivery_evidence_binding, validate_delivery_evidence_order,
    validate_delivery_transition, validate_event_batch_size, validate_event_consumer_cursor,
    validate_external_identity_binding, validate_external_identity_binding_key,
    validate_federation_credential_rotation, validate_federation_transition,
    validate_identity_record, validate_permission_grant, validate_principal_identity_binding,
    validate_recording_session, validate_service_audit_record, validate_service_quota_policy,
    validate_service_rate_limit_policy, validate_service_resource_quota_policy,
    validate_sync_checkpoint, validate_sync_transition, validate_trusted_signing_key_descriptor,
    verify_attachment_chunk,
};

const SCHEMA_VERSION: u32 = 12;
type ScopeKey = (String, Option<String>);
type CommandKey = (ScopeKey, String);
type CommandRefKey = (ScopeKey, String);
type EventKey = (ScopeKey, String);
type EventSubscriptionKey = (ScopeKey, String);
type ReplayKey = ([u8; 32], [u8; 32]);
type RecoveryIdentityKey = (ScopeKey, String);
type ConversationKey = (ScopeKey, String);
type CallKey = (ScopeKey, String);
type CallSignalKey = (ScopeKey, String);
type GroupKey = (ScopeKey, String);
type GroupMembershipKey = (ScopeKey, String, ucr_model::PrincipalRef);
type GroupChangeKey = (ScopeKey, String);
type MessageKey = (ScopeKey, String);
type AttachmentKey = (ScopeKey, String);
type AttachmentChunkKey = (ScopeKey, String, u32);
type IntentKey = (ScopeKey, String);
type BridgeRegistrationKey = (ScopeKey, String);
type BridgeActionKey = (ScopeKey, String);
type IdentityKey = (ScopeKey, String);
type ExternalIdentityBindingKey = (ScopeKey, String, String, Vec<u8>);
type PrincipalIdentityBindingKey = (ScopeKey, PrincipalRef);
type FederationPeerKey = (ScopeKey, ScopeKey, String);
type OrganizationProfileKey = (ScopeKey, PrincipalRef);
type OrganizationIdentityKey = (ScopeKey, String);
type OrganizationDeviceKey = (ScopeKey, String);
type PersonalNodeProfileKey = (ScopeKey, String);
type PersonalNodeObjectKey = (ScopeKey, String, String);
type DeliveryKey = (ScopeKey, String);
type StoreForwardKey = (ScopeKey, String);
type SyncKey = (ScopeKey, String);
type TrustedSigningKeyRef = (ScopeKey, String);
type TrustedSigningDeviceRef = (ScopeKey, String);
type DeviceKey = (ScopeKey, String);
type ServiceCredentialRef = (ScopeKey, String);
type ServicePrincipalKey = (ScopeKey, String);
type ServiceRateLimitKey = (ServicePrincipalKey, ServiceRequestRateClass);
type UniversalConferenceKey = (ScopeKey, String);
type UniversalConferenceExternalKey = (ScopeKey, String, Vec<u8>);
type UniversalConferenceIdempotencyKey = (ScopeKey, String, String);
type UniversalConferenceParticipantKey = (ScopeKey, String, PrincipalRef);
type ConferenceJoinGrantKey = (ScopeKey, String);
type RecordingKey = (ScopeKey, String);
type RecordingProviderOperationKey = (RecordingKey, u64, RecordingProviderOperation);

#[derive(Debug, Clone, Copy)]
struct MemoryQuotaUsage {
    window_start_unix_ms: i64,
    used_requests: u64,
    last_observed_unix_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryEventCursorAction {
    Acknowledge,
    Reject,
}

#[derive(Debug, Clone)]
struct MemoryEventActiveBatch {
    end_position: u64,
    attempt: u32,
    not_before_unix_ms: i64,
}

#[derive(Debug, Clone)]
struct MemoryEventSubscriptionState {
    subscription: EventSubscription,
    owner: ScopedPrincipal,
    committed_position: u64,
    generation: u64,
    active: Option<MemoryEventActiveBatch>,
    last_cursor_action: Option<(Vec<u8>, MemoryEventCursorAction)>,
    last_replay_id: Option<OpaqueId>,
    dead_letters: Vec<EventDeadLetter>,
}

#[derive(Debug, Clone)]
struct MemoryStoreForwardState {
    job: StoreForwardJob,
    fingerprint: [u8; 32],
    lease: Option<(StoreForwardLeaseId, i64)>,
}

#[derive(Default)]
struct MemoryState {
    accepted: HashMap<CommandKey, CommandEnvelope>,
    accepted_by_id: HashMap<CommandRefKey, CommandEnvelope>,
    events: HashMap<EventKey, EventEnvelope>,
    event_order: Vec<EventKey>,
    event_subscriptions: HashMap<EventSubscriptionKey, MemoryEventSubscriptionState>,
    terminal_events: HashMap<CommandRefKey, EventId>,
    seen_handshakes: HashSet<ReplayKey>,
    recovery_plans: HashMap<String, RecoveryPlan>,
    active_recovery_plans: HashMap<RecoveryIdentityKey, String>,
    conversations: HashMap<ConversationKey, ConversationRecord>,
    calls: HashMap<CallKey, CallSession>,
    call_creation_fingerprints: HashMap<CallKey, [u8; 32]>,
    call_signals: HashMap<CallSignalKey, (ucr_model::PrincipalRef, [u8; 32], u64)>,
    groups: HashMap<GroupKey, GroupRecord>,
    group_memberships: HashMap<GroupMembershipKey, GroupMembership>,
    group_changes: HashMap<GroupChangeKey, (ucr_model::PrincipalRef, [u8; 32])>,
    offline_group_change_replicas: Vec<(u64, OfflineGroupChangeReplica)>,
    offline_group_message_replicas: Vec<(u64, OfflineGroupMessageReplica)>,
    offline_group_next_sequence: u64,
    mesh_group_message_paths: HashMap<MessageKey, Vec<DeviceId>>,
    messages: HashMap<MessageKey, MessageEnvelope>,
    attachments: HashMap<AttachmentKey, AttachmentDescriptor>,
    attachment_chunks: HashMap<AttachmentChunkKey, AttachmentChunk>,
    intents: HashMap<IntentKey, CommunicationIntent>,
    bridge_registrations: HashMap<BridgeRegistrationKey, BridgeRegistration>,
    bridge_actions: HashMap<BridgeActionKey, BridgeActionRecord>,
    bridge_ingress: HashMap<BridgeRegistrationKey, ucr_model::BridgeIngressCheckpoint>,
    /// Hashed provider event key -> (fingerprint, first/last seen ms). Same
    /// bounded-retention contract as the `SQLite` v61 table.
    bridge_inbound: HashMap<(BridgeRegistrationKey, [u8; 32]), ([u8; 32], i64)>,
    bridge_ingress_halts: HashMap<BridgeRegistrationKey, ucr_model::BridgeIngressHalt>,
    bridge_account_sessions: HashMap<(BridgeRegistrationKey, PrincipalId), BridgeAccountSession>,
    bridge_external_contacts:
        HashMap<(BridgeRegistrationKey, PrincipalId, [u8; 32]), BridgeExternalContact>,
    identities: HashMap<IdentityKey, IdentityRecord>,
    external_identity_bindings: HashMap<ExternalIdentityBindingKey, ExternalIdentityBinding>,
    principal_identity_bindings: HashMap<PrincipalIdentityBindingKey, PrincipalIdentityBinding>,
    federation_peers: HashMap<FederationPeerKey, FederationPeerRecord>,
    organization_profiles: HashMap<OrganizationProfileKey, OrganizationModeProfile>,
    organization_identities: HashMap<OrganizationIdentityKey, OrganizationManagedIdentityBinding>,
    organization_devices: HashMap<OrganizationDeviceKey, OrganizationManagedDeviceBinding>,
    personal_node_profiles: HashMap<PersonalNodeProfileKey, PersonalNodeProfile>,
    personal_node_objects: HashMap<PersonalNodeObjectKey, PersonalNodeObject>,
    deliveries: HashMap<DeliveryKey, DeliveryAttempt>,
    delivery_evidence: HashMap<DeliveryKey, Vec<DeliveryEvidence>>,
    store_forward_jobs: HashMap<StoreForwardKey, MemoryStoreForwardState>,
    store_forward_tombstones: HashMap<StoreForwardKey, [u8; 32]>,
    sync_sessions: HashMap<SyncKey, SyncSession>,
    sync_checkpoints: HashMap<SyncKey, Vec<SyncCheckpoint>>,
    trusted_signing_keys: HashMap<TrustedSigningKeyRef, TrustedSigningKeyRecord>,
    active_trusted_signing_keys: HashMap<TrustedSigningDeviceRef, String>,
    devices: HashMap<DeviceKey, DeviceDescriptor>,
    permission_grants: Vec<PermissionGrant>,
    service_credentials: HashMap<ServiceCredentialRef, ServiceCredentialRecord>,
    service_quota_policies: HashMap<ServicePrincipalKey, ServiceQuotaPolicy>,
    service_resource_quota_policies: HashMap<ServicePrincipalKey, ServiceResourceQuotaPolicy>,
    service_recording_usage_ms: HashMap<ServicePrincipalKey, u64>,
    service_rate_limit_policies: HashMap<ServiceRateLimitKey, ServiceRateLimitPolicy>,
    service_rate_limit_usage: HashMap<ServiceRateLimitKey, MemoryQuotaUsage>,
    service_audit_records: Vec<(ServiceAuditRecord, [u8; 32])>,
    universal_conferences: HashMap<UniversalConferenceKey, UniversalConferenceProfile>,
    universal_conference_external: HashMap<UniversalConferenceExternalKey, UniversalConferenceKey>,
    universal_conference_idempotency:
        HashMap<UniversalConferenceIdempotencyKey, UniversalConferenceKey>,
    universal_conference_participants:
        HashMap<UniversalConferenceParticipantKey, UniversalConferenceParticipantProfile>,
    conference_join_grants: HashMap<ConferenceJoinGrantKey, ConferenceJoinGrantRecord>,
    // Exact in-memory redaction state; an OpaqueId may legitimately equal "expired".
    redacted_join_grants: HashSet<ConferenceJoinGrantKey>,
    recordings: HashMap<RecordingKey, RecordingSession>,
    recording_provider_operations:
        HashMap<RecordingProviderOperationKey, RecordingProviderOperationRecord>,
}

#[derive(Default)]
pub struct MemoryLocalStore {
    state: Mutex<MemoryState>,
    /// Bumped after EVERY mutable access, while the lock is still held, so a
    /// reader that observes revision `r` can never miss a mutation made
    /// before `r` became visible. Read-only accesses never bump it.
    authorization_revision: AtomicU64,
}

/// Mutable state guard that publishes a new authorization revision on drop.
struct RevisionedStateGuard<'a> {
    guard: std::sync::MutexGuard<'a, MemoryState>,
    revision: &'a AtomicU64,
}

impl core::ops::Deref for RevisionedStateGuard<'_> {
    type Target = MemoryState;
    fn deref(&self) -> &MemoryState {
        &self.guard
    }
}

impl core::ops::DerefMut for RevisionedStateGuard<'_> {
    fn deref_mut(&mut self) -> &mut MemoryState {
        &mut self.guard
    }
}

impl Drop for RevisionedStateGuard<'_> {
    fn drop(&mut self) {
        // Runs before `guard` is released: the bump is ordered after the
        // mutation and before any other thread can observe the new state.
        self.revision.fetch_add(1, AtomicOrdering::SeqCst);
    }
}

impl MemoryLocalStore {
    fn lock_state_mut(
        &self,
    ) -> Result<
        RevisionedStateGuard<'_>,
        std::sync::PoisonError<std::sync::MutexGuard<'_, MemoryState>>,
    > {
        Ok(RevisionedStateGuard {
            guard: self.state.lock()?,
            revision: &self.authorization_revision,
        })
    }
}

impl fmt::Debug for MemoryLocalStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryLocalStore")
            .field("state", &"<redacted>")
            .finish()
    }
}

impl StorageProvider for MemoryLocalStore {
    fn schema_version(&self) -> Result<u32, DurableStoreError> {
        Ok(SCHEMA_VERSION)
    }

    fn health(&self) -> Result<StorageHealth, DurableStoreError> {
        self.state
            .lock()
            .map(|_| StorageHealth::Healthy)
            .map_err(|_| DurableStoreError::Internal)
    }
}

impl AttachmentStore for MemoryLocalStore {
    fn persist_attachment_descriptor(
        &self,
        descriptor: &AttachmentDescriptor,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_attachment_descriptor(descriptor).map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = (
            scope_key(&descriptor.scope),
            descriptor.attachment_id.as_opaque().as_str().to_owned(),
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.attachments.get(&key) {
            return if existing == descriptor {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.attachments.insert(key, descriptor.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn attachment_descriptor(
        &self,
        scope: &TenantScope,
        attachment_id: &AttachmentId,
    ) -> Result<Option<AttachmentDescriptor>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .attachments
            .get(&(
                scope_key(scope),
                attachment_id.as_opaque().as_str().to_owned(),
            ))
            .cloned())
    }

    fn persist_attachment_chunk(
        &self,
        scope: &TenantScope,
        chunk: &AttachmentChunk,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let descriptor_key = (
            scope_key(scope),
            chunk.attachment_id.as_opaque().as_str().to_owned(),
        );
        let descriptor = state
            .attachments
            .get(&descriptor_key)
            .ok_or(DurableStoreError::InvalidRecord)?;
        if descriptor.scope != *scope {
            return Err(DurableStoreError::InvalidRecord);
        }
        verify_attachment_chunk(descriptor, chunk).map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = (
            scope_key(scope),
            chunk.attachment_id.as_opaque().as_str().to_owned(),
            chunk.index,
        );
        if let Some(existing) = state.attachment_chunks.get(&key) {
            return if existing == chunk {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.attachment_chunks.insert(key, chunk.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn attachment_chunk(
        &self,
        scope: &TenantScope,
        attachment_id: &AttachmentId,
        index: u32,
    ) -> Result<Option<AttachmentChunk>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .attachment_chunks
            .get(&(
                scope_key(scope),
                attachment_id.as_opaque().as_str().to_owned(),
                index,
            ))
            .cloned())
    }
}

impl PermissionGrantStore for MemoryLocalStore {
    fn grant_permission(&self, grant: &PermissionGrant) -> Result<(), DurableStoreError> {
        validate_permission_grant(grant).map_err(|_| DurableStoreError::InvalidRecord)?;
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !state.permission_grants.contains(grant) {
            state.permission_grants.push(grant.clone());
        }
        Ok(())
    }

    fn revoke_permission(&self, grant: &PermissionGrant) -> Result<(), DurableStoreError> {
        validate_permission_grant(grant).map_err(|_| DurableStoreError::InvalidRecord)?;
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        state.permission_grants.retain(|existing| existing != grant);
        Ok(())
    }

    fn permission_grants_for(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<Vec<PermissionGrant>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .permission_grants
            .iter()
            .filter(|grant| grant.grantee == *subject)
            .cloned()
            .collect())
    }
}

impl AuthorizationEvaluator for MemoryLocalStore {
    fn authorize(&self, request: &AuthorizationRequest) -> Result<(), CanonicalError> {
        let grants = self
            .permission_grants_for(&request.subject)
            .map_err(map_authorization_store_error)?;
        ucr_protocol::authorize(request, &grants).map_err(CanonicalError::from)
    }

    fn authorization_revision(&self) -> Option<u64> {
        Some(self.authorization_revision.load(AtomicOrdering::SeqCst))
    }

    fn with_authorization_revision_fence(
        &self,
        expected_revision: u64,
        action: &mut dyn FnMut() -> Result<(), DurableStoreError>,
    ) -> Result<(), DurableStoreError> {
        // Mutable MemoryLocalStore operations hold this mutex and publish their
        // revision before releasing it. Keep it held through sink acceptance.
        let _state = match self.state.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::WouldBlock) => {
                return Err(DurableStoreError::Unavailable);
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(DurableStoreError::Internal);
            }
        };
        if self.authorization_revision.load(AtomicOrdering::SeqCst) != expected_revision {
            return Err(DurableStoreError::Conflict);
        }
        action()
    }
}

impl ServiceCredentialStore for MemoryLocalStore {
    fn provision_service_credential(
        &self,
        record: &ServiceCredentialRecord,
    ) -> Result<(), DurableStoreError> {
        validate_service_credential_record(record)?;
        let key = service_credential_ref(&record.subject.scope, &record.credential_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.service_credentials.get(&key) {
            return if existing == record {
                Ok(())
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.service_credentials.insert(key, record.clone());
        Ok(())
    }

    fn revoke_service_credential(
        &self,
        scope: &TenantScope,
        credential_id: &ServiceCredentialId,
    ) -> Result<(), DurableStoreError> {
        let key = service_credential_ref(scope, credential_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(record) = state.service_credentials.get_mut(&key) {
            record.state = ServiceCredentialState::Revoked;
        }
        Ok(())
    }

    fn service_credential(
        &self,
        scope: &TenantScope,
        credential_id: &ServiceCredentialId,
    ) -> Result<Option<ServiceCredentialRecord>, DurableStoreError> {
        let key = service_credential_ref(scope, credential_id);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state.service_credentials.get(&key).cloned())
    }
}

impl ServiceQuotaStore for MemoryLocalStore {
    fn set_service_quota_policy(
        &self,
        policy: &ServiceQuotaPolicy,
    ) -> Result<(), DurableStoreError> {
        validate_service_quota_policy(policy).map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = service_principal_key(&policy.subject);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if state.service_quota_policies.get(&key) == Some(policy) {
            return Ok(());
        }
        state
            .service_quota_policies
            .insert(key.clone(), policy.clone());
        for rate_class in ServiceRequestRateClass::ALL {
            let rate_key = (key.clone(), rate_class);
            state.service_rate_limit_policies.insert(
                rate_key.clone(),
                ServiceRateLimitPolicy {
                    subject: policy.subject.clone(),
                    rate_class,
                    max_requests: policy.max_requests,
                    window_ms: policy.window_ms,
                },
            );
            state.service_rate_limit_usage.remove(&rate_key);
        }
        Ok(())
    }

    fn service_quota_policy(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<Option<ServiceQuotaPolicy>, DurableStoreError> {
        validate_service_subject(subject)?;
        let key = service_principal_key(subject);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state.service_quota_policies.get(&key).cloned())
    }

    fn set_service_resource_quota_policy(
        &self,
        policy: &ServiceResourceQuotaPolicy,
    ) -> Result<(), DurableStoreError> {
        validate_service_resource_quota_policy(policy)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = service_principal_key(&policy.subject);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        state
            .service_resource_quota_policies
            .insert(key, policy.clone());
        Ok(())
    }

    fn service_resource_quota_policy(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<Option<ServiceResourceQuotaPolicy>, DurableStoreError> {
        validate_service_subject(subject)?;
        let key = service_principal_key(subject);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state.service_resource_quota_policies.get(&key).cloned())
    }

    fn consume_service_recording_duration(
        &self,
        subject: &ScopedPrincipal,
        duration_ms: u64,
    ) -> Result<(), ServiceResourceQuotaConsumeError> {
        validate_service_subject(subject).map_err(ServiceResourceQuotaConsumeError::Store)?;
        if duration_ms == 0 {
            return Err(ucr_core::ServiceResourceQuotaConsumeError::InvalidUsage);
        }
        let key = service_principal_key(subject);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| ServiceResourceQuotaConsumeError::Store(DurableStoreError::Internal))?;
        let limit_minutes = state
            .service_resource_quota_policies
            .get(&key)
            .and_then(|policy| policy.max_recording_minutes)
            .ok_or(ServiceResourceQuotaConsumeError::NotConfigured)?;
        let limit_ms =
            limit_minutes
                .checked_mul(60_000)
                .ok_or(ServiceResourceQuotaConsumeError::Store(
                    DurableStoreError::Corrupt,
                ))?;
        let used = state
            .service_recording_usage_ms
            .get(&key)
            .copied()
            .unwrap_or(0);
        let next = used
            .checked_add(duration_ms)
            .ok_or(ServiceResourceQuotaConsumeError::ResourceExhausted)?;
        if next > limit_ms {
            return Err(ucr_core::ServiceResourceQuotaConsumeError::ResourceExhausted);
        }
        state.service_recording_usage_ms.insert(key, next);
        Ok(())
    }

    fn service_recording_usage_ms(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<u64, DurableStoreError> {
        validate_service_subject(subject)?;
        let key = service_principal_key(subject);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .service_recording_usage_ms
            .get(&key)
            .copied()
            .unwrap_or(0))
    }

    fn reset_service_recording_usage(
        &self,
        subject: &ScopedPrincipal,
    ) -> Result<(), DurableStoreError> {
        validate_service_subject(subject)?;
        let key = service_principal_key(subject);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        state.service_recording_usage_ms.remove(&key);
        Ok(())
    }

    fn set_service_rate_limit_policy(
        &self,
        policy: &ServiceRateLimitPolicy,
    ) -> Result<(), DurableStoreError> {
        validate_service_rate_limit_policy(policy).map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = (service_principal_key(&policy.subject), policy.rate_class);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if state.service_rate_limit_policies.get(&key) == Some(policy) {
            return Ok(());
        }
        state
            .service_rate_limit_policies
            .insert(key.clone(), policy.clone());
        state.service_rate_limit_usage.remove(&key);
        Ok(())
    }

    fn service_rate_limit_policy(
        &self,
        subject: &ScopedPrincipal,
        rate_class: ServiceRequestRateClass,
    ) -> Result<Option<ServiceRateLimitPolicy>, DurableStoreError> {
        validate_service_subject(subject)?;
        let key = (service_principal_key(subject), rate_class);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state.service_rate_limit_policies.get(&key).cloned())
    }

    fn consume_service_request_for_class(
        &self,
        subject: &ScopedPrincipal,
        rate_class: ServiceRequestRateClass,
        now_unix_ms: i64,
    ) -> Result<(), ServiceQuotaConsumeError> {
        validate_service_subject(subject).map_err(ServiceQuotaConsumeError::Store)?;
        if now_unix_ms < 0 {
            return Err(ServiceQuotaConsumeError::ClockRollback);
        }
        let key = (service_principal_key(subject), rate_class);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| ServiceQuotaConsumeError::Store(DurableStoreError::Internal))?;
        let policy = state
            .service_rate_limit_policies
            .get(&key)
            .cloned()
            .ok_or(ServiceQuotaConsumeError::NotConfigured)?;
        let window_ms = i64::try_from(policy.window_ms)
            .map_err(|_| ServiceQuotaConsumeError::Store(DurableStoreError::Corrupt))?;
        let window_start_unix_ms = now_unix_ms - now_unix_ms.rem_euclid(window_ms);
        let usage = state
            .service_rate_limit_usage
            .entry(key)
            .or_insert(MemoryQuotaUsage {
                window_start_unix_ms,
                used_requests: 0,
                last_observed_unix_ms: now_unix_ms,
            });
        if now_unix_ms < usage.last_observed_unix_ms
            || window_start_unix_ms < usage.window_start_unix_ms
        {
            return Err(ServiceQuotaConsumeError::ClockRollback);
        }
        if window_start_unix_ms > usage.window_start_unix_ms {
            usage.window_start_unix_ms = window_start_unix_ms;
            usage.used_requests = 0;
        }
        usage.last_observed_unix_ms = now_unix_ms;
        if usage.used_requests >= policy.max_requests {
            let window_end = window_start_unix_ms
                .checked_add(window_ms)
                .ok_or(ServiceQuotaConsumeError::Store(DurableStoreError::Corrupt))?;
            let retry_after_ms = u64::try_from(window_end.saturating_sub(now_unix_ms))
                .map_err(|_| ServiceQuotaConsumeError::Store(DurableStoreError::Corrupt))?;
            return Err(ServiceQuotaConsumeError::RateLimited { retry_after_ms });
        }
        usage.used_requests += 1;
        Ok(())
    }
}

impl ServiceAuditStore for MemoryLocalStore {
    fn append_service_audit(&self, record: &ServiceAuditRecord) -> Result<(), DurableStoreError> {
        validate_service_audit_record(record).map_err(|_| DurableStoreError::InvalidRecord)?;
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some((existing, _)) = state
            .service_audit_records
            .iter()
            .find(|(existing, _)| existing.audit_id == record.audit_id)
        {
            return if existing == record {
                Ok(())
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        let previous_hash = state
            .service_audit_records
            .last()
            .map_or([0_u8; 32], |(_, hash)| *hash);
        let record_hash = service_audit_hash(previous_hash, record);
        state
            .service_audit_records
            .push((record.clone(), record_hash));
        Ok(())
    }

    fn service_audit_records(
        &self,
        scope: &TenantScope,
        max_items: usize,
    ) -> Result<Vec<ServiceAuditRecord>, DurableStoreError> {
        if max_items == 0 || max_items > MAX_SERVICE_AUDIT_READ_ITEMS {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut records = state
            .service_audit_records
            .iter()
            .rev()
            .filter(|(record, _)| record.presented_scope == *scope)
            .take(max_items)
            .map(|(record, _)| record.clone())
            .collect::<Vec<_>>();
        records.reverse();
        Ok(records)
    }

    fn service_audit_records_for_operation(
        &self,
        scope: &TenantScope,
        operation: &ServiceAuditOperationRef,
        max_items: usize,
    ) -> Result<Vec<ServiceAuditRecord>, DurableStoreError> {
        if max_items == 0 || max_items > MAX_SERVICE_AUDIT_READ_ITEMS {
            return Err(DurableStoreError::InvalidRecord);
        }
        ucr_protocol::validate_service_audit_operation_ref(operation)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut records = state
            .service_audit_records
            .iter()
            .rev()
            .filter(|(record, _)| {
                record.presented_scope == *scope && record.operation.as_ref() == Some(operation)
            })
            .take(max_items)
            .map(|(record, _)| record.clone())
            .collect::<Vec<_>>();
        records.reverse();
        Ok(records)
    }
}

/// The in-memory canonical owner implements the SAME atomic enrollment
/// semantics as `SQLite`. One `Mutex` guards `Identity`, `Device` and `TrustedKey`
/// together so concurrent first-entry requests cannot observe partial state.
impl AtomicTrustedDeviceEnrollmentStore for MemoryLocalStore {
    fn enroll_new_trusted_device(
        &self,
        scope: &TenantScope,
        device: &DeviceDescriptor,
        signing_key: &PublicKeyDescriptor,
    ) -> Result<(), DurableStoreError> {
        if device.state != DeviceLifecycleState::Active || signing_key.device_id != device.device_id
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        validate_trusted_signing_key_descriptor(signing_key)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let device_ref = device_key(scope, &device.device_id);
        let signer_ref = trusted_key_ref(scope, &signing_key.key_id);
        let active_ref = trusted_device_ref(scope, &device.device_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !state
            .identities
            .contains_key(&identity_key(scope, &device.identity_id))
        {
            return Err(DurableStoreError::PermissionDenied);
        }
        if let Some(existing) = state.devices.get(&device_ref) {
            if existing != device {
                return Err(DurableStoreError::Conflict);
            }
            if state.active_trusted_signing_keys.get(&active_ref)
                != Some(&signing_key.key_id.as_opaque().as_str().to_owned())
            {
                return Err(DurableStoreError::Conflict);
            }
            let current = state
                .trusted_signing_keys
                .get(&signer_ref)
                .ok_or(DurableStoreError::Corrupt)?;
            return if current.state == TrustedSigningKeyState::Active
                && current.descriptor == *signing_key
            {
                Ok(())
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if state.trusted_signing_keys.contains_key(&signer_ref)
            || state.active_trusted_signing_keys.contains_key(&active_ref)
        {
            return Err(DurableStoreError::Conflict);
        }
        state.devices.insert(device_ref, device.clone());
        state.trusted_signing_keys.insert(
            signer_ref,
            TrustedSigningKeyRecord {
                scope: scope.clone(),
                descriptor: signing_key.clone(),
                state: TrustedSigningKeyState::Active,
            },
        );
        state.active_trusted_signing_keys.insert(
            active_ref,
            signing_key.key_id.as_opaque().as_str().to_owned(),
        );
        Ok(())
    }
}

impl DeviceLifecycleStore for MemoryLocalStore {
    fn register_device(
        &self,
        scope: &TenantScope,
        descriptor: &DeviceDescriptor,
    ) -> Result<(), DurableStoreError> {
        let key = device_key(scope, &descriptor.device_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.devices.get(&key) {
            return if existing == descriptor {
                Ok(())
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if !device_allows_protected_access(descriptor) {
            let trusted_ref = trusted_device_ref(scope, &descriptor.device_id);
            if let Some(active_key_id) =
                state.active_trusted_signing_keys.get(&trusted_ref).cloned()
            {
                let active_key_ref = (trusted_ref.0.clone(), active_key_id);
                let record = state
                    .trusted_signing_keys
                    .get_mut(&active_key_ref)
                    .ok_or(DurableStoreError::Corrupt)?;
                if record.state != TrustedSigningKeyState::Active
                    || record.descriptor.device_id != descriptor.device_id
                {
                    return Err(DurableStoreError::Corrupt);
                }
                record.state = TrustedSigningKeyState::Revoked;
                state.active_trusted_signing_keys.remove(&trusted_ref);
            }
        }
        state.devices.insert(key, descriptor.clone());
        Ok(())
    }

    fn revoke_device(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_identity_id: &IdentityId,
    ) -> Result<(), DurableStoreError> {
        let key = device_key(scope, device_id);
        let trusted_ref = trusted_device_ref(scope, device_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let device = state.devices.get(&key).ok_or(DurableStoreError::Conflict)?;
        if device.identity_id != *expected_identity_id {
            return Err(DurableStoreError::Conflict);
        }
        if device.state == DeviceLifecycleState::Revoked {
            return if state.active_trusted_signing_keys.contains_key(&trusted_ref) {
                Err(DurableStoreError::Corrupt)
            } else {
                Ok(())
            };
        }
        if let Some(active_key_id) = state.active_trusted_signing_keys.get(&trusted_ref).cloned() {
            let active_key_ref = (trusted_ref.0.clone(), active_key_id);
            let key_record = state
                .trusted_signing_keys
                .get(&active_key_ref)
                .ok_or(DurableStoreError::Corrupt)?;
            if key_record.state != TrustedSigningKeyState::Active
                || key_record.descriptor.device_id != *device_id
            {
                return Err(DurableStoreError::Corrupt);
            }
            state
                .trusted_signing_keys
                .get_mut(&active_key_ref)
                .ok_or(DurableStoreError::Corrupt)?
                .state = TrustedSigningKeyState::Revoked;
            state.active_trusted_signing_keys.remove(&trusted_ref);
        }
        state
            .devices
            .get_mut(&key)
            .ok_or(DurableStoreError::Corrupt)?
            .state = DeviceLifecycleState::Revoked;
        Ok(())
    }

    fn device(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
    ) -> Result<Option<DeviceDescriptor>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state.devices.get(&device_key(scope, device_id)).cloned())
    }
}

impl IdentityDeviceLookupStore for MemoryLocalStore {
    fn devices_for_identity(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        max_items: usize,
    ) -> Result<Vec<DeviceDescriptor>, DurableStoreError> {
        if max_items == 0 || max_items > 64 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let expected_scope = scope_key(scope);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .devices
            .iter()
            .filter(|((candidate_scope, _), descriptor)| {
                candidate_scope == &expected_scope && descriptor.identity_id == *identity_id
            })
            .map(|(_, descriptor)| descriptor.clone())
            .take(max_items)
            .collect())
    }

    fn active_devices_for_identity(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        max_items: usize,
    ) -> Result<Vec<DeviceDescriptor>, DurableStoreError> {
        if max_items == 0 || max_items > 64 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let expected_scope = scope_key(scope);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .devices
            .iter()
            .filter(|((candidate_scope, _), descriptor)| {
                candidate_scope == &expected_scope
                    && descriptor.identity_id == *identity_id
                    && descriptor.state == DeviceLifecycleState::Active
            })
            .map(|(_, descriptor)| descriptor.clone())
            .take(max_items)
            .collect())
    }
}

impl ReverifiedDeviceActivationStore for MemoryLocalStore {
    fn activate_reverified_device(
        &self,
        proof: &DeviceReverificationProof,
    ) -> Result<(), DurableStoreError> {
        let key = device_key(proof.scope(), proof.device_id());
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let device = state
            .devices
            .get_mut(&key)
            .ok_or(DurableStoreError::Conflict)?;
        if device.identity_id != *proof.identity_id()
            || device.state != DeviceLifecycleState::ReverificationRequired
        {
            return Err(DurableStoreError::Conflict);
        }
        device.state = DeviceLifecycleState::Active;
        Ok(())
    }
}

impl TrustedSigningKeyStore for MemoryLocalStore {
    fn provision_trusted_signing_key(
        &self,
        scope: &TenantScope,
        descriptor: &PublicKeyDescriptor,
    ) -> Result<(), DurableStoreError> {
        validate_trusted_signing_key_descriptor(descriptor)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key_ref = trusted_key_ref(scope, &descriptor.key_id);
        let device_ref = trusted_device_ref(scope, &descriptor.device_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !memory_device_allows_protected_access(&state, scope, &descriptor.device_id, None) {
            return Err(DurableStoreError::PermissionDenied);
        }

        if let Some(existing) = state.trusted_signing_keys.get(&key_ref) {
            return if existing.state == TrustedSigningKeyState::Active
                && existing.descriptor == *descriptor
                && state.active_trusted_signing_keys.get(&device_ref)
                    == Some(&descriptor.key_id.as_opaque().as_str().to_owned())
            {
                Ok(())
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if state.active_trusted_signing_keys.contains_key(&device_ref) {
            return Err(DurableStoreError::Conflict);
        }

        state.trusted_signing_keys.insert(
            key_ref,
            TrustedSigningKeyRecord {
                scope: scope.clone(),
                descriptor: descriptor.clone(),
                state: TrustedSigningKeyState::Active,
            },
        );
        state.active_trusted_signing_keys.insert(
            device_ref,
            descriptor.key_id.as_opaque().as_str().to_owned(),
        );
        Ok(())
    }

    fn rotate_trusted_signing_key(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_current: &KeyId,
        replacement: &PublicKeyDescriptor,
    ) -> Result<(), DurableStoreError> {
        validate_trusted_signing_key_descriptor(replacement)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        if replacement.device_id != *device_id || replacement.key_id == *expected_current {
            return Err(DurableStoreError::Conflict);
        }
        let device_ref = trusted_device_ref(scope, device_id);
        let expected_ref = trusted_key_ref(scope, expected_current);
        let replacement_ref = trusted_key_ref(scope, &replacement.key_id);
        let expected_id = expected_current.as_opaque().as_str();
        let replacement_id = replacement.key_id.as_opaque().as_str();
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !memory_device_allows_protected_access(&state, scope, device_id, None) {
            return Err(DurableStoreError::PermissionDenied);
        }

        match state.active_trusted_signing_keys.get(&device_ref) {
            Some(active) if active == replacement_id => {
                let old = state.trusted_signing_keys.get(&expected_ref);
                let new = state.trusted_signing_keys.get(&replacement_ref);
                return if old.is_some_and(|record| {
                    record.state == TrustedSigningKeyState::Revoked
                        && record.descriptor.device_id == *device_id
                }) && new.is_some_and(|record| {
                    record.state == TrustedSigningKeyState::Active
                        && record.descriptor == *replacement
                }) {
                    Ok(())
                } else {
                    Err(DurableStoreError::Conflict)
                };
            }
            Some(active) if active == expected_id => {}
            _ => return Err(DurableStoreError::Conflict),
        }
        if state.trusted_signing_keys.contains_key(&replacement_ref) {
            return Err(DurableStoreError::Conflict);
        }
        let current = state
            .trusted_signing_keys
            .get_mut(&expected_ref)
            .ok_or(DurableStoreError::Corrupt)?;
        if current.state != TrustedSigningKeyState::Active
            || current.descriptor.device_id != *device_id
        {
            return Err(DurableStoreError::Corrupt);
        }
        current.state = TrustedSigningKeyState::Revoked;
        state.trusted_signing_keys.insert(
            replacement_ref,
            TrustedSigningKeyRecord {
                scope: scope.clone(),
                descriptor: replacement.clone(),
                state: TrustedSigningKeyState::Active,
            },
        );
        state
            .active_trusted_signing_keys
            .insert(device_ref, replacement_id.to_owned());
        Ok(())
    }

    fn revoke_trusted_signing_key(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_current: &KeyId,
    ) -> Result<(), DurableStoreError> {
        let device_ref = trusted_device_ref(scope, device_id);
        let key_ref = trusted_key_ref(scope, expected_current);
        let expected_id = expected_current.as_opaque().as_str();
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        match state.active_trusted_signing_keys.get(&device_ref) {
            Some(active) if active == expected_id => {
                let current = state
                    .trusted_signing_keys
                    .get_mut(&key_ref)
                    .ok_or(DurableStoreError::Corrupt)?;
                if current.state != TrustedSigningKeyState::Active
                    || current.descriptor.device_id != *device_id
                {
                    return Err(DurableStoreError::Corrupt);
                }
                current.state = TrustedSigningKeyState::Revoked;
                state.active_trusted_signing_keys.remove(&device_ref);
                Ok(())
            }
            Some(_) => Err(DurableStoreError::Conflict),
            None => match state.trusted_signing_keys.get(&key_ref) {
                Some(record)
                    if record.state == TrustedSigningKeyState::Revoked
                        && record.descriptor.device_id == *device_id =>
                {
                    Ok(())
                }
                _ => Err(DurableStoreError::Conflict),
            },
        }
    }

    fn trusted_signing_key(
        &self,
        scope: &TenantScope,
        key_id: &KeyId,
    ) -> Result<Option<TrustedSigningKeyRecord>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .trusted_signing_keys
            .get(&trusted_key_ref(scope, key_id))
            .cloned())
    }

    fn active_trusted_signing_key(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
    ) -> Result<Option<PublicKeyDescriptor>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        if !memory_device_allows_protected_access(&state, scope, device_id, None) {
            return Ok(None);
        }
        let device_ref = trusted_device_ref(scope, device_id);
        let Some(key_id) = state.active_trusted_signing_keys.get(&device_ref) else {
            return Ok(None);
        };
        let key_ref = (device_ref.0.clone(), key_id.clone());
        let record = state
            .trusted_signing_keys
            .get(&key_ref)
            .ok_or(DurableStoreError::Corrupt)?;
        if record.state != TrustedSigningKeyState::Active
            || record.descriptor.device_id != *device_id
        {
            return Err(DurableStoreError::Corrupt);
        }
        Ok(Some(record.descriptor.clone()))
    }
}

impl TrustedSigningKeyResolver for MemoryLocalStore {
    fn resolve_active_signing_key(
        &self,
        scope: &TenantScope,
        device_id: &DeviceId,
        identity_id: Option<&IdentityId>,
        key_id: &KeyId,
    ) -> Result<PublicKeyDescriptor, TrustedKeyResolutionError> {
        let state = self
            .state
            .lock()
            .map_err(|_| TrustedKeyResolutionError::Internal)?;
        if !memory_device_allows_protected_access(&state, scope, device_id, identity_id) {
            return Err(TrustedKeyResolutionError::NotTrusted);
        }
        let device_ref = trusted_device_ref(scope, device_id);
        if state.active_trusted_signing_keys.get(&device_ref)
            != Some(&key_id.as_opaque().as_str().to_owned())
        {
            return Err(TrustedKeyResolutionError::NotTrusted);
        }
        let record = state
            .trusted_signing_keys
            .get(&trusted_key_ref(scope, key_id))
            .ok_or(TrustedKeyResolutionError::Corrupt)?;
        if record.state != TrustedSigningKeyState::Active
            || record.descriptor.device_id != *device_id
        {
            return Err(TrustedKeyResolutionError::Corrupt);
        }
        validate_trusted_signing_key_descriptor(&record.descriptor)
            .map_err(|_| TrustedKeyResolutionError::Corrupt)?;
        Ok(record.descriptor.clone())
    }
}

impl ReplayProtector for MemoryLocalStore {
    fn record_once(
        &self,
        peer_verifying_key: &VerifyingKeyBytes,
        binding: &TranscriptBinding,
    ) -> Result<(), ReplayError> {
        let mut state = self.lock_state_mut().map_err(|_| ReplayError::Internal)?;
        if !state
            .seen_handshakes
            .insert((peer_verifying_key.0, *binding.as_bytes()))
        {
            return Err(ReplayError::Replayed);
        }
        Ok(())
    }
}

impl RecoveryPlanStore for MemoryLocalStore {
    fn install_recovery_plan(&self, plan: &RecoveryPlan) -> Result<(), DurableStoreError> {
        let plan = canonical_recovery_plan(plan).map_err(|_| DurableStoreError::InvalidRecord)?;
        let plan_id = plan.plan_id.as_opaque().as_str().to_owned();
        let identity_key = recovery_identity_key(&plan.scope, &plan.identity_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.recovery_plans.get(&plan_id) {
            return if existing == &plan
                && state.active_recovery_plans.get(&identity_key) == Some(&plan_id)
            {
                Ok(())
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if state.active_recovery_plans.contains_key(&identity_key) {
            return Err(DurableStoreError::Conflict);
        }
        state.recovery_plans.insert(plan_id.clone(), plan);
        state.active_recovery_plans.insert(identity_key, plan_id);
        Ok(())
    }

    fn rotate_recovery_plan(
        &self,
        expected_current: &RecoveryPlanId,
        replacement: &RecoveryPlan,
    ) -> Result<(), DurableStoreError> {
        let replacement =
            canonical_recovery_plan(replacement).map_err(|_| DurableStoreError::InvalidRecord)?;
        let expected_id = expected_current.as_opaque().as_str();
        let replacement_id = replacement.plan_id.as_opaque().as_str().to_owned();
        let identity_key = recovery_identity_key(&replacement.scope, &replacement.identity_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .recovery_plans
            .get(expected_id)
            .ok_or(DurableStoreError::Conflict)?;
        if current.scope != replacement.scope || current.identity_id != replacement.identity_id {
            return Err(DurableStoreError::Conflict);
        }
        if state
            .active_recovery_plans
            .get(&identity_key)
            .map(String::as_str)
            != Some(expected_id)
        {
            return Err(DurableStoreError::Conflict);
        }
        if replacement_id == expected_id {
            return if current == &replacement {
                Ok(())
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if state.recovery_plans.contains_key(&replacement_id) {
            return Err(DurableStoreError::Conflict);
        }
        state
            .recovery_plans
            .insert(replacement_id.clone(), replacement);
        state
            .active_recovery_plans
            .insert(identity_key, replacement_id);
        Ok(())
    }

    fn revoke_recovery_plan(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        expected_current: &RecoveryPlanId,
    ) -> Result<(), DurableStoreError> {
        let expected_id = expected_current.as_opaque().as_str();
        let identity_key = recovery_identity_key(scope, identity_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        match state.active_recovery_plans.get(&identity_key) {
            Some(active) if active == expected_id => {
                state.active_recovery_plans.remove(&identity_key);
                Ok(())
            }
            Some(_) => Err(DurableStoreError::Conflict),
            None => match state.recovery_plans.get(expected_id) {
                Some(plan) if &plan.scope == scope && &plan.identity_id == identity_id => Ok(()),
                _ => Err(DurableStoreError::Conflict),
            },
        }
    }

    fn active_recovery_plan(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
    ) -> Result<Option<RecoveryPlan>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let Some(plan_id) = state
            .active_recovery_plans
            .get(&recovery_identity_key(scope, identity_id))
        else {
            return Ok(None);
        };
        state
            .recovery_plans
            .get(plan_id)
            .cloned()
            .map(Some)
            .ok_or(DurableStoreError::Corrupt)
    }
}

impl RecoveryDeviceStagingStore for MemoryLocalStore {
    fn stage_recovered_device(
        &self,
        proof: &RecoveryAdmissionProof,
    ) -> Result<(), DurableStoreError> {
        if proof.recovered_device_state() != DeviceLifecycleState::ReverificationRequired {
            return Err(DurableStoreError::InvalidRecord);
        }
        let identity_key = recovery_identity_key(proof.scope(), proof.identity_id());
        let expected_plan = proof.plan_id().as_opaque().as_str();
        let device_key = device_key(proof.scope(), proof.target_device_id());
        let descriptor = proof.recovered_device();
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if state
            .active_recovery_plans
            .get(&identity_key)
            .map(String::as_str)
            != Some(expected_plan)
        {
            return Err(DurableStoreError::PermissionDenied);
        }
        if let Some(existing) = state.devices.get(&device_key) {
            return if existing == &descriptor {
                Ok(())
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        let trusted_ref = trusted_device_ref(proof.scope(), proof.target_device_id());
        if let Some(active_key_id) = state.active_trusted_signing_keys.get(&trusted_ref).cloned() {
            let active_key_ref = (trusted_ref.0.clone(), active_key_id);
            let record = state
                .trusted_signing_keys
                .get_mut(&active_key_ref)
                .ok_or(DurableStoreError::Corrupt)?;
            if record.state != TrustedSigningKeyState::Active
                || record.descriptor.device_id != *proof.target_device_id()
            {
                return Err(DurableStoreError::Corrupt);
            }
            record.state = TrustedSigningKeyState::Revoked;
            state.active_trusted_signing_keys.remove(&trusted_ref);
        }
        state.devices.insert(device_key, descriptor);
        Ok(())
    }
}

fn recovery_identity_key(scope: &TenantScope, identity_id: &IdentityId) -> RecoveryIdentityKey {
    (
        scope_key(scope),
        identity_id.as_opaque().as_str().to_owned(),
    )
}

fn call_key(scope: &TenantScope, call_id: &ucr_model::CallId) -> CallKey {
    (scope_key(scope), call_id.as_opaque().as_str().to_owned())
}

fn call_signal_key(scope: &TenantScope, event_id: &str) -> CallSignalKey {
    (scope_key(scope), event_id.to_owned())
}

fn event_key_from_parts(scope: &TenantScope, event_id: &str) -> EventKey {
    (scope_key(scope), event_id.to_owned())
}

fn conversation_key(scope: &TenantScope, conversation_id: &ConversationId) -> ConversationKey {
    (
        scope_key(scope),
        conversation_id.as_opaque().as_str().to_owned(),
    )
}

fn message_key(scope: &TenantScope, message_id: &MessageId) -> MessageKey {
    (scope_key(scope), message_id.as_opaque().as_str().to_owned())
}

fn intent_key(scope: &TenantScope, intent_id: &IntentId) -> IntentKey {
    (scope_key(scope), intent_id.as_opaque().as_str().to_owned())
}

fn bridge_registration_key(
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> BridgeRegistrationKey {
    (
        scope_key(scope),
        integration_id.as_opaque().as_str().to_owned(),
    )
}

fn bridge_action_key(scope: &TenantScope, action_id: &BridgeActionId) -> BridgeActionKey {
    (scope_key(scope), action_id.as_opaque().as_str().to_owned())
}

fn identity_key(scope: &TenantScope, identity_id: &IdentityId) -> IdentityKey {
    (
        scope_key(scope),
        identity_id.as_opaque().as_str().to_owned(),
    )
}

fn principal_identity_binding_key(
    scope: &TenantScope,
    principal: &PrincipalRef,
) -> PrincipalIdentityBindingKey {
    (scope_key(scope), principal.clone())
}

fn external_identity_binding_key(
    scope: &TenantScope,
    integration_id: &IntegrationId,
    external_namespace: &str,
    external_entity_id: &[u8],
) -> ExternalIdentityBindingKey {
    (
        scope_key(scope),
        integration_id.as_opaque().as_str().to_owned(),
        external_namespace.to_owned(),
        external_entity_id.to_vec(),
    )
}

fn universal_conference_key(
    scope: &TenantScope,
    conference_id: &ucr_model::GroupId,
) -> UniversalConferenceKey {
    (
        scope_key(scope),
        conference_id.as_opaque().as_str().to_owned(),
    )
}

fn universal_conference_external_key(
    scope: &TenantScope,
    integration_id: &IntegrationId,
    external_conference_id: &[u8],
) -> UniversalConferenceExternalKey {
    (
        scope_key(scope),
        integration_id.as_opaque().as_str().to_owned(),
        external_conference_id.to_vec(),
    )
}

fn universal_conference_idempotency_key(
    scope: &TenantScope,
    integration_id: &IntegrationId,
    idempotency_key: &str,
) -> UniversalConferenceIdempotencyKey {
    (
        scope_key(scope),
        integration_id.as_opaque().as_str().to_owned(),
        idempotency_key.to_owned(),
    )
}

fn universal_conference_participant_key(
    scope: &TenantScope,
    conference_id: &ucr_model::GroupId,
    participant: &PrincipalRef,
) -> UniversalConferenceParticipantKey {
    (
        scope_key(scope),
        conference_id.as_opaque().as_str().to_owned(),
        participant.clone(),
    )
}

fn delivery_key(scope: &TenantScope, delivery_id: &DeliveryId) -> DeliveryKey {
    (
        scope_key(scope),
        delivery_id.as_opaque().as_str().to_owned(),
    )
}

fn store_forward_key(scope: &TenantScope, store_forward_id: &StoreForwardId) -> StoreForwardKey {
    (
        scope_key(scope),
        store_forward_id.as_opaque().as_str().to_owned(),
    )
}

fn sync_key(scope: &TenantScope, session_id: &SessionId) -> SyncKey {
    (scope_key(scope), session_id.as_opaque().as_str().to_owned())
}

impl IdentityStore for MemoryLocalStore {
    fn persist_identity(
        &self,
        identity: &IdentityRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_identity_record(identity).map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = identity_key(&identity.scope, &identity.identity_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.identities.get(&key) {
            return if existing == identity {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.identities.insert(key, identity.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn identity(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
    ) -> Result<Option<IdentityRecord>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .identities
            .get(&identity_key(scope, identity_id))
            .cloned())
    }
}

impl PrincipalIdentityBindingStore for MemoryLocalStore {
    fn persist_principal_identity_binding(
        &self,
        binding: &PrincipalIdentityBinding,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_principal_identity_binding(binding)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = principal_identity_binding_key(&binding.scope, &binding.principal);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.principal_identity_bindings.get(&key) {
            return if existing == binding {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if !state
            .identities
            .contains_key(&identity_key(&binding.scope, &binding.identity_id))
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        state
            .principal_identity_bindings
            .insert(key, binding.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn principal_identity_binding(
        &self,
        scope: &TenantScope,
        principal: &PrincipalRef,
    ) -> Result<Option<PrincipalIdentityBinding>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .principal_identity_bindings
            .get(&principal_identity_binding_key(scope, principal))
            .cloned())
    }
}

impl PrincipalIdentityLookupStore for MemoryLocalStore {
    fn principal_identity_bindings_for_identity(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        max_items: usize,
    ) -> Result<Vec<PrincipalIdentityBinding>, DurableStoreError> {
        if max_items == 0 || max_items > 64 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let expected_scope = scope_key(scope);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .principal_identity_bindings
            .values()
            .filter(|binding| {
                scope_key(&binding.scope) == expected_scope && binding.identity_id == *identity_id
            })
            .take(max_items)
            .cloned()
            .collect())
    }

    fn principal_identity_bindings_for_identity_kind(
        &self,
        scope: &TenantScope,
        identity_id: &IdentityId,
        kind: PrincipalKind,
        max_items: usize,
    ) -> Result<Vec<PrincipalIdentityBinding>, DurableStoreError> {
        if max_items == 0 || max_items > 64 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let expected_scope = scope_key(scope);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .principal_identity_bindings
            .values()
            .filter(|binding| {
                scope_key(&binding.scope) == expected_scope
                    && binding.identity_id == *identity_id
                    && binding.principal.kind == kind
            })
            .take(max_items)
            .cloned()
            .collect())
    }
}

impl ExternalIdentityBindingStore for MemoryLocalStore {
    fn persist_external_identity_binding(
        &self,
        binding: &ExternalIdentityBinding,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_external_identity_binding(binding)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = external_identity_binding_key(
            &binding.scope,
            &binding.integration_id,
            &binding.external_namespace,
            &binding.external_entity_id,
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.external_identity_bindings.get(&key) {
            return if existing == binding {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if !state
            .identities
            .contains_key(&identity_key(&binding.scope, &binding.identity_id))
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        state
            .external_identity_bindings
            .insert(key, binding.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn external_identity_binding(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        external_namespace: &str,
        external_entity_id: &[u8],
    ) -> Result<Option<ExternalIdentityBinding>, DurableStoreError> {
        validate_external_identity_binding_key(external_namespace, external_entity_id)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .external_identity_bindings
            .get(&external_identity_binding_key(
                scope,
                integration_id,
                external_namespace,
                external_entity_id,
            ))
            .cloned())
    }
}

impl FederationPeerStore for MemoryLocalStore {
    fn install_federation_peer(
        &self,
        record: &FederationPeerRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let canonical =
            canonical_federation_peer(record).map_err(|_| DurableStoreError::InvalidRecord)?;
        if canonical.state != FederationTrustState::Known || canonical.generation != 1 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let key = federation_peer_key(
            &canonical.local_scope,
            &canonical.remote_scope,
            &canonical.remote_endpoint_id,
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.federation_peers.get(&key) {
            return if existing == &canonical {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.federation_peers.insert(key, canonical);
        Ok(DurableRecordStatus::Persisted)
    }

    fn federation_peer(
        &self,
        local_scope: &TenantScope,
        remote_scope: &TenantScope,
        remote_endpoint_id: &EndpointId,
    ) -> Result<Option<FederationPeerRecord>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .federation_peers
            .get(&federation_peer_key(
                local_scope,
                remote_scope,
                remote_endpoint_id,
            ))
            .cloned())
    }

    fn transition_federation_peer(
        &self,
        local_scope: &TenantScope,
        remote_scope: &TenantScope,
        remote_endpoint_id: &EndpointId,
        expected_generation: u64,
        next_state: FederationTrustState,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let key = federation_peer_key(local_scope, remote_scope, remote_endpoint_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .federation_peers
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::Conflict)?;
        let next_generation = expected_generation
            .checked_add(1)
            .ok_or(DurableStoreError::InvalidRecord)?;
        if current.generation == next_generation && current.state == next_state {
            return Ok(DurableRecordStatus::Duplicate);
        }
        if current.generation != expected_generation {
            return Err(DurableStoreError::Conflict);
        }
        validate_federation_transition(current.state, next_state)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let mut next = current;
        next.state = next_state;
        next.generation = next_generation;
        let canonical =
            canonical_federation_peer(&next).map_err(|_| DurableStoreError::InvalidRecord)?;
        state.federation_peers.insert(key, canonical);
        Ok(DurableRecordStatus::Persisted)
    }

    fn rotate_federation_peer_credential(
        &self,
        current: &FederationPeerRecord,
        replacement: &FederationPeerRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let current =
            canonical_federation_peer(current).map_err(|_| DurableStoreError::InvalidRecord)?;
        let replacement =
            canonical_federation_peer(replacement).map_err(|_| DurableStoreError::InvalidRecord)?;
        validate_federation_credential_rotation(&current, &replacement)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = federation_peer_key(
            &current.local_scope,
            &current.remote_scope,
            &current.remote_endpoint_id,
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let persisted = state
            .federation_peers
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::Conflict)?;
        if persisted == replacement {
            return Ok(DurableRecordStatus::Duplicate);
        }
        if persisted != current {
            return Err(DurableStoreError::Conflict);
        }
        state.federation_peers.insert(key, replacement);
        Ok(DurableRecordStatus::Persisted)
    }
}

impl ConversationStore for MemoryLocalStore {
    fn persist_conversation(
        &self,
        conversation: &ConversationRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_conversation(conversation).map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = conversation_key(
            &conversation.scope,
            &conversation.conversation.conversation_id,
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(parent_id) = &conversation.parent_conversation_id {
            let parent = state
                .conversations
                .get(&conversation_key(&conversation.scope, parent_id))
                .ok_or(DurableStoreError::InvalidRecord)?;
            validate_conversation_parent_kind(
                conversation.conversation.kind,
                parent.conversation.kind,
            )
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        }
        if let Some(existing) = state.conversations.get(&key) {
            return if existing == conversation {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.conversations.insert(key, conversation.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn conversation(
        &self,
        scope: &TenantScope,
        conversation_id: &ConversationId,
    ) -> Result<Option<ConversationRecord>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .conversations
            .get(&conversation_key(scope, conversation_id))
            .cloned())
    }
}

impl BridgeRegistrationStore for MemoryLocalStore {
    fn install_bridge_registration(
        &self,
        registration: &BridgeRegistration,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let canonical = canonical_bridge_registration(registration)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        if canonical.state != BridgeRegistrationState::Active || canonical.generation != 1 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let key = bridge_registration_key(&canonical.scope, &canonical.integration_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.bridge_registrations.get(&key) {
            return if existing == &canonical {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.bridge_registrations.insert(key, canonical);
        Ok(DurableRecordStatus::Persisted)
    }

    fn bridge_registration(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
    ) -> Result<Option<BridgeRegistration>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .bridge_registrations
            .get(&bridge_registration_key(scope, integration_id))
            .cloned())
    }

    fn transition_bridge_registration(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        expected_generation: u64,
        next_state: BridgeRegistrationState,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let key = bridge_registration_key(scope, integration_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .bridge_registrations
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::Conflict)?;
        let next_generation = expected_generation
            .checked_add(1)
            .ok_or(DurableStoreError::InvalidRecord)?;
        if current.generation == next_generation && current.state == next_state {
            return Ok(DurableRecordStatus::Duplicate);
        }
        if current.generation != expected_generation {
            return Err(DurableStoreError::Conflict);
        }
        validate_bridge_registration_transition(current.state, next_state)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let mut next = current;
        next.state = next_state;
        next.generation = next_generation;
        canonical_bridge_registration(&next).map_err(|_| DurableStoreError::InvalidRecord)?;
        state.bridge_registrations.insert(key, next);
        Ok(DurableRecordStatus::Persisted)
    }
}

impl BridgeAccountSessionStore for MemoryLocalStore {
    fn upsert_bridge_account_session(
        &self,
        session: &BridgeAccountSession,
        expected_generation: Option<u64>,
    ) -> Result<BridgeAccountSession, DurableStoreError> {
        ucr_protocol::validate_bridge_account_session(session)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let reg_key = bridge_registration_key(&session.scope, &session.integration_id);
        let key = (reg_key.clone(), session.owner_principal_id.clone());
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !state.bridge_registrations.contains_key(&reg_key) {
            return Err(DurableStoreError::PermissionDenied);
        }
        let next = match (state.bridge_account_sessions.get(&key), expected_generation) {
            (None, None) => {
                if session.generation != 1 {
                    return Err(DurableStoreError::InvalidRecord);
                }
                session.clone()
            }
            (Some(existing), Some(expected)) => {
                if existing.generation != expected {
                    return Err(DurableStoreError::Conflict);
                }
                ucr_protocol::validate_bridge_auth_transition(
                    existing.auth_state,
                    session.auth_state,
                )
                .map_err(|_| DurableStoreError::InvalidRecord)?;
                let mut updated = session.clone();
                updated.generation = expected
                    .checked_add(1)
                    .ok_or(DurableStoreError::InvalidRecord)?;
                updated
            }
            (Some(_), None) | (None, Some(_)) => return Err(DurableStoreError::Conflict),
        };
        state.bridge_account_sessions.insert(key, next.clone());
        Ok(next)
    }

    fn bridge_account_session(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
    ) -> Result<Option<BridgeAccountSession>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .bridge_account_sessions
            .get(&(
                bridge_registration_key(scope, integration_id),
                owner_principal_id.clone(),
            ))
            .cloned())
    }

    fn list_bridge_account_sessions_for_owner(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
    ) -> Result<Vec<BridgeAccountSession>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut out: Vec<BridgeAccountSession> = state
            .bridge_account_sessions
            .values()
            .filter(|s| &s.scope == scope && &s.owner_principal_id == owner_principal_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.integration_id.cmp(&b.integration_id));
        Ok(out)
    }

    fn list_active_personal_bridge_sessions(
        &self,
        limit: usize,
    ) -> Result<Vec<BridgeAccountSession>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut out: Vec<BridgeAccountSession> = state
            .bridge_account_sessions
            .values()
            .filter(|s| {
                s.account_mode == ucr_model::AccountMode::Personal
                    && s.auth_state == BridgeAuthState::Active
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.scope
                .tenant_id
                .cmp(&b.scope.tenant_id)
                .then_with(|| a.owner_principal_id.cmp(&b.owner_principal_id))
                .then_with(|| a.integration_id.cmp(&b.integration_id))
        });
        out.truncate(limit);
        Ok(out)
    }
}

impl BridgeExternalContactStore for MemoryLocalStore {
    fn upsert_bridge_external_contact(
        &self,
        contact: &BridgeExternalContact,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        ucr_protocol::validate_bridge_external_contact(contact)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let reg_key = bridge_registration_key(&contact.scope, &contact.integration_id);
        let peer_key = ucr_protocol::bridge_external_peer_key(&contact.external_peer_id);
        let key = (
            reg_key.clone(),
            contact.owner_principal_id.clone(),
            peer_key,
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !state.bridge_registrations.contains_key(&reg_key) {
            return Err(DurableStoreError::PermissionDenied);
        }
        let status = if state.bridge_external_contacts.get(&key) == Some(contact) {
            DurableRecordStatus::Duplicate
        } else {
            state.bridge_external_contacts.insert(key, contact.clone());
            DurableRecordStatus::Persisted
        };
        Ok(status)
    }

    fn bridge_external_contact(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        external_peer_id: &[u8],
    ) -> Result<Option<BridgeExternalContact>, DurableStoreError> {
        let peer_key = ucr_protocol::bridge_external_peer_key(external_peer_id);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .bridge_external_contacts
            .get(&(
                bridge_registration_key(scope, integration_id),
                owner_principal_id.clone(),
                peer_key,
            ))
            .cloned())
    }

    fn list_bridge_external_contacts(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        limit: usize,
    ) -> Result<Vec<BridgeExternalContact>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut out: Vec<BridgeExternalContact> = state
            .bridge_external_contacts
            .values()
            .filter(|c| {
                &c.scope == scope
                    && &c.owner_principal_id == owner_principal_id
                    && &c.integration_id == integration_id
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.external_peer_id.cmp(&b.external_peer_id));
        out.truncate(limit);
        Ok(out)
    }
}

impl BridgeActionStore for MemoryLocalStore {
    fn prepare_bridge_action(
        &self,
        record: &BridgeActionRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_bridge_action_record(record).map_err(|_| DurableStoreError::InvalidRecord)?;
        if record.state != BridgeActionState::Prepared
            || record.generation != 1
            || record.acceptance.is_some()
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        let key = bridge_action_key(&record.scope, &record.action_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let registration = state
            .bridge_registrations
            .get(&bridge_registration_key(
                &record.scope,
                &record.integration_id,
            ))
            .ok_or(DurableStoreError::InvalidRecord)?;
        if registration.state != BridgeRegistrationState::Active
            || !ucr_protocol::bridge_manifest_supports(&registration.manifest, record.capability)
        {
            return Err(DurableStoreError::PermissionDenied);
        }
        if let Some(existing) = state.bridge_actions.get(&key) {
            return if existing == record {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.bridge_actions.insert(key, record.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn bridge_action(
        &self,
        scope: &TenantScope,
        action_id: &BridgeActionId,
    ) -> Result<Option<BridgeActionRecord>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .bridge_actions
            .get(&bridge_action_key(scope, action_id))
            .cloned())
    }

    fn transition_bridge_action(
        &self,
        scope: &TenantScope,
        action_id: &BridgeActionId,
        expected_generation: u64,
        expected_state: BridgeActionState,
        next_state: BridgeActionState,
        acceptance: Option<&BridgeProviderAcceptance>,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let key = bridge_action_key(scope, action_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .bridge_actions
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::Conflict)?;
        let next_generation = expected_generation
            .checked_add(1)
            .ok_or(DurableStoreError::InvalidRecord)?;
        let next_acceptance = acceptance.cloned();
        if current.generation == next_generation
            && current.state == next_state
            && current.acceptance == next_acceptance
        {
            return Ok(DurableRecordStatus::Duplicate);
        }
        if current.generation != expected_generation || current.state != expected_state {
            return Err(DurableStoreError::Conflict);
        }
        if next_state == BridgeActionState::InFlight {
            let registration = state
                .bridge_registrations
                .get(&bridge_registration_key(scope, &current.integration_id))
                .ok_or(DurableStoreError::InvalidRecord)?;
            if registration.state != BridgeRegistrationState::Active
                || !ucr_protocol::bridge_manifest_supports(
                    &registration.manifest,
                    current.capability,
                )
            {
                return Err(DurableStoreError::PermissionDenied);
            }
        }
        validate_bridge_action_transition(current.state, next_state)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let mut next = current;
        next.state = next_state;
        next.acceptance = next_acceptance;
        next.generation = next_generation;
        validate_bridge_action_record(&next).map_err(|_| DurableStoreError::InvalidRecord)?;
        state.bridge_actions.insert(key, next);
        Ok(DurableRecordStatus::Persisted)
    }
}

impl CommunicationIntentStore for MemoryLocalStore {
    fn persist_communication_intent(
        &self,
        intent: &CommunicationIntent,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let canonical =
            canonical_communication_intent(intent).map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = intent_key(&canonical.scope, &canonical.intent_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.intents.get(&key) {
            return if existing == &canonical {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.intents.insert(key, canonical);
        Ok(DurableRecordStatus::Persisted)
    }

    fn communication_intent(
        &self,
        scope: &TenantScope,
        intent_id: &IntentId,
    ) -> Result<Option<CommunicationIntent>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state.intents.get(&intent_key(scope, intent_id)).cloned())
    }
}

fn persist_message_in_state(
    state: &mut MemoryState,
    message: &MessageEnvelope,
) -> Result<DurableRecordStatus, DurableStoreError> {
    let mut persisted = canonical_message(message).map_err(|_| DurableStoreError::InvalidRecord)?;
    if !matches!(
        persisted.delivery_state,
        DeliveryState::Created | DeliveryState::Persisted
    ) {
        return Err(DurableStoreError::InvalidRecord);
    }
    let conversation_key =
        conversation_key(&persisted.scope, &persisted.conversation.conversation_id);
    let conversation = state
        .conversations
        .get(&conversation_key)
        .ok_or(DurableStoreError::InvalidRecord)?;
    if conversation.conversation != persisted.conversation {
        return Err(DurableStoreError::Conflict);
    }
    let key = message_key(&persisted.scope, &persisted.message_id);
    persisted.delivery_state = DeliveryState::Persisted;
    if let Some(existing) = state.messages.get(&key) {
        return if existing == &persisted {
            Ok(DurableRecordStatus::Duplicate)
        } else {
            Err(DurableStoreError::Conflict)
        };
    }
    state.messages.insert(key, persisted);
    Ok(DurableRecordStatus::Persisted)
}

impl MessageStore for MemoryLocalStore {
    fn persist_message(
        &self,
        message: &MessageEnvelope,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        persist_message_in_state(&mut state, message)
    }

    fn message(
        &self,
        scope: &TenantScope,
        message_id: &MessageId,
    ) -> Result<Option<MessageEnvelope>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state.messages.get(&message_key(scope, message_id)).cloned())
    }
}

impl DeliveryStore for MemoryLocalStore {
    fn create_delivery_attempt(
        &self,
        attempt: &DeliveryAttempt,
        persisted_evidence: &DeliveryEvidence,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_delivery_attempt(attempt).map_err(|_| DurableStoreError::InvalidRecord)?;
        validate_delivery_evidence(attempt, persisted_evidence, DeliveryState::Persisted)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = delivery_key(&attempt.scope, &attempt.delivery_id);
        let message_key = message_key(&attempt.scope, &attempt.message_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let message = state
            .messages
            .get(&message_key)
            .ok_or(DurableStoreError::InvalidRecord)?;
        if message.delivery_state != DeliveryState::Persisted {
            return Err(DurableStoreError::InvalidRecord);
        }
        if let Some(existing) = state.deliveries.get(&key) {
            if existing != attempt {
                return Err(DurableStoreError::Conflict);
            }
            let evidence = state
                .delivery_evidence
                .get(&key)
                .ok_or(DurableStoreError::Corrupt)?;
            return if evidence.first() == Some(persisted_evidence) {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.deliveries.insert(key.clone(), attempt.clone());
        state
            .delivery_evidence
            .insert(key, vec![persisted_evidence.clone()]);
        Ok(DurableRecordStatus::Persisted)
    }

    fn transition_delivery(
        &self,
        scope: &TenantScope,
        delivery_id: &DeliveryId,
        expected_state: DeliveryState,
        next_state: DeliveryState,
        evidence: Option<&DeliveryEvidence>,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let key = delivery_key(scope, delivery_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .deliveries
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::InvalidRecord)?;
        if current.state != expected_state {
            return Err(DurableStoreError::Conflict);
        }
        validate_delivery_transition(&current, next_state)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let proof_required = matches!(
            next_state,
            DeliveryState::Acknowledged | DeliveryState::Delivered | DeliveryState::Read
        );
        if proof_required && evidence.is_none() {
            return Err(DurableStoreError::InvalidRecord);
        }
        if let Some(evidence) = evidence {
            validate_delivery_evidence(&current, evidence, next_state)
                .map_err(|_| DurableStoreError::InvalidRecord)?;
            append_delivery_evidence(&mut state, &key, evidence)?;
        }
        let attempt = state
            .deliveries
            .get_mut(&key)
            .ok_or(DurableStoreError::Corrupt)?;
        attempt.state = next_state;
        Ok(DurableRecordStatus::Persisted)
    }

    fn record_delivery_evidence(
        &self,
        evidence: &DeliveryEvidence,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let key = delivery_key(&evidence.scope, &evidence.delivery_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .deliveries
            .get(&key)
            .ok_or(DurableStoreError::InvalidRecord)?;
        validate_delivery_evidence_binding(current, evidence)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        append_delivery_evidence(&mut state, &key, evidence)
    }

    fn delivery_attempt(
        &self,
        scope: &TenantScope,
        delivery_id: &DeliveryId,
    ) -> Result<Option<DeliveryAttempt>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .deliveries
            .get(&delivery_key(scope, delivery_id))
            .cloned())
    }

    fn pending_delivery_attempts(
        &self,
        scope: &TenantScope,
        limit: usize,
    ) -> Result<Vec<DeliveryAttempt>, DurableStoreError> {
        if limit == 0 || limit > 256 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        // Keep only the lowest `limit` IDs while scanning the canonical
        // store. Collecting and sorting every pending record would make this
        // bounded API allocate proportional to the entire offline backlog.
        let mut attempts: Vec<&DeliveryAttempt> = Vec::with_capacity(limit);
        for attempt in state.deliveries.values().filter(|attempt| {
            attempt.scope == *scope
                && matches!(
                    attempt.state,
                    DeliveryState::Queued | DeliveryState::RoutePlanned | DeliveryState::InFlight
                )
        }) {
            let position = attempts
                .binary_search_by(|current| {
                    current
                        .delivery_id
                        .as_opaque()
                        .as_str()
                        .cmp(attempt.delivery_id.as_opaque().as_str())
                })
                .unwrap_or_else(|position| position);
            if position < limit {
                if attempts.len() == limit {
                    attempts.pop();
                }
                attempts.insert(position, attempt);
            }
        }
        Ok(attempts.into_iter().cloned().collect())
    }
}

fn append_delivery_evidence(
    state: &mut MemoryState,
    key: &DeliveryKey,
    evidence: &DeliveryEvidence,
) -> Result<DurableRecordStatus, DurableStoreError> {
    let journal = state.delivery_evidence.entry(key.clone()).or_default();
    if let Some(existing) = journal
        .iter()
        .find(|item| item.logical_order == evidence.logical_order)
    {
        return if existing == evidence {
            Ok(DurableRecordStatus::Duplicate)
        } else {
            Err(DurableStoreError::Conflict)
        };
    }
    validate_delivery_evidence_order(
        journal.last().map(|last| last.logical_order),
        evidence.logical_order,
    )
    .map_err(|_| DurableStoreError::Conflict)?;
    journal.push(evidence.clone());
    Ok(DurableRecordStatus::Persisted)
}

impl SyncStore for MemoryLocalStore {
    fn create_sync_session(
        &self,
        session: &SyncSession,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let canonical = canonical_sync_session(session.clone())
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = sync_key(&canonical.scope, &canonical.session_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.sync_sessions.get(&key) {
            return if existing == &canonical {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.sync_sessions.insert(key, canonical);
        Ok(DurableRecordStatus::Persisted)
    }

    fn transition_sync(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
        expected_state: SyncState,
        next_state: SyncState,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let key = sync_key(scope, session_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let session = state
            .sync_sessions
            .get_mut(&key)
            .ok_or(DurableStoreError::InvalidRecord)?;
        if session.state != expected_state {
            return Err(DurableStoreError::Conflict);
        }
        if expected_state == next_state {
            return Ok(DurableRecordStatus::Duplicate);
        }
        validate_sync_transition(expected_state, next_state)
            .map_err(|_| DurableStoreError::Conflict)?;
        session.state = next_state;
        Ok(DurableRecordStatus::Persisted)
    }

    fn record_sync_checkpoint(
        &self,
        checkpoint: &SyncCheckpoint,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let key = sync_key(&checkpoint.scope, &checkpoint.session_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let session = state
            .sync_sessions
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::InvalidRecord)?;
        let journal = state.sync_checkpoints.entry(key).or_default();
        if let Some(existing) = journal
            .iter()
            .find(|item| item.generation == checkpoint.generation)
        {
            return if existing == checkpoint {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        validate_sync_checkpoint(&session, journal.last(), checkpoint).map_err(
            |error| match error {
                ucr_protocol::SyncError::InvalidCheckpointGeneration
                | ucr_protocol::SyncError::AppliedItemsRegression => DurableStoreError::Conflict,
                _ => DurableStoreError::InvalidRecord,
            },
        )?;
        journal.push(checkpoint.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn sync_session(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<Option<SyncSession>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .sync_sessions
            .get(&sync_key(scope, session_id))
            .cloned())
    }

    fn latest_sync_checkpoint(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<Option<SyncCheckpoint>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .sync_checkpoints
            .get(&sync_key(scope, session_id))
            .and_then(|journal| journal.last().cloned()))
    }
}

impl CommandAcceptanceStore for MemoryLocalStore {
    fn accept_command_with_legacy_reservation(
        &self,
        command: &CommandEnvelope,
        legacy_idempotency_key: &str,
    ) -> Result<CommandReceipt, DurableStoreError> {
        let command = canonical_command(command).map_err(map_command_error)?;
        let mut legacy_incoming = command.clone();
        legacy_incoming.correlation.idempotency_key = Some(legacy_idempotency_key.to_owned());
        let legacy_incoming = canonical_command(&legacy_incoming).map_err(map_command_error)?;
        let raw_key = command_key(&legacy_incoming)?;
        let command_key = command_key(&command)?;
        let command_ref = command_ref_key(&command.scope, &command.command_id);

        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;

        if let Some(original) = state.accepted.get(&raw_key) {
            if original.command_type != LEGACY_IDEMPOTENCY_RESERVATION_COMMAND_TYPE
                || original.payload.as_slice() != LEGACY_IDEMPOTENCY_RESERVATION_PAYLOAD
            {
                return receipt_for_existing(original, &legacy_incoming);
            }
        } else {
            let reservation_id = CommandId::from_opaque(
                generate_opaque_id().map_err(|_| DurableStoreError::Internal)?,
            );
            let mut reservation = legacy_incoming.clone();
            reservation.command_id = reservation_id.clone();
            LEGACY_IDEMPOTENCY_RESERVATION_COMMAND_TYPE.clone_into(&mut reservation.command_type);
            reservation.payload = LEGACY_IDEMPOTENCY_RESERVATION_PAYLOAD.to_vec();
            reservation.correlation.correlation_id = reservation_id.as_opaque().clone();
            reservation.correlation.causation_id = None;
            let reservation = canonical_command(&reservation).map_err(map_command_error)?;
            let reservation_ref = command_ref_key(&reservation.scope, &reservation.command_id);
            if state.accepted_by_id.contains_key(&reservation_ref) {
                return Err(DurableStoreError::Conflict);
            }
            state.accepted.insert(raw_key, reservation.clone());
            state.accepted_by_id.insert(reservation_ref, reservation);
        }

        if let Some(original) = state.accepted.get(&command_key) {
            return receipt_for_existing(original, &command);
        }
        if state.accepted_by_id.contains_key(&command_ref) {
            return Err(DurableStoreError::Conflict);
        }
        state.accepted.insert(command_key, command.clone());
        state.accepted_by_id.insert(command_ref, command.clone());
        Ok(accepted_command_receipt(command.command_id))
    }

    fn accept_command(
        &self,
        command: &CommandEnvelope,
    ) -> Result<CommandReceipt, DurableStoreError> {
        let command = canonical_command(command).map_err(map_command_error)?;
        let key = command_key(&command)?;
        let command_ref = command_ref_key(&command.scope, &command.command_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;

        if let Some(original) = state.accepted.get(&key) {
            return receipt_for_existing(original, &command);
        }
        if state.accepted_by_id.contains_key(&command_ref) {
            return Err(DurableStoreError::Conflict);
        }

        state.accepted.insert(key, command.clone());
        state.accepted_by_id.insert(command_ref, command.clone());
        Ok(accepted_command_receipt(command.command_id))
    }
}

const fn map_command_error(error: CommandError) -> DurableStoreError {
    match error {
        CommandError::IdempotencyConflict => DurableStoreError::Conflict,
        CommandError::InvalidCommandType
        | CommandError::MissingIdempotencyKey
        | CommandError::EmptyIdempotencyKey
        | CommandError::IdempotencyKeyTooLong
        | CommandError::PayloadTooLarge
        | CommandError::InvalidSchemaVersion
        | CommandError::InvalidExtension
        | CommandError::DuplicateExtension
        | CommandError::TooManyExtensions
        | CommandError::ExtensionPayloadTooLarge => DurableStoreError::InvalidRecord,
    }
}

const fn map_authorization_store_error(error: DurableStoreError) -> CanonicalError {
    let code = match error {
        DurableStoreError::Full => CanonicalErrorCode::ResourceExhausted,
        DurableStoreError::Unavailable => CanonicalErrorCode::TemporarilyUnavailable,
        DurableStoreError::PermissionDenied => CanonicalErrorCode::PermissionDenied,
        DurableStoreError::InvalidRecord
        | DurableStoreError::Conflict
        | DurableStoreError::Corrupt
        | DurableStoreError::UnsupportedSchemaVersion
        | DurableStoreError::ForeignStore
        | DurableStoreError::Internal => CanonicalErrorCode::Internal,
    };
    CanonicalError::new(code)
}

fn device_key(scope: &TenantScope, device_id: &DeviceId) -> DeviceKey {
    (scope_key(scope), device_id.as_opaque().as_str().to_owned())
}

fn memory_device_allows_protected_access(
    state: &MemoryState,
    scope: &TenantScope,
    device_id: &DeviceId,
    identity_id: Option<&IdentityId>,
) -> bool {
    state
        .devices
        .get(&device_key(scope, device_id))
        .is_some_and(|device| {
            device_allows_protected_access(device)
                && identity_id.is_none_or(|expected| device.identity_id == *expected)
        })
}

fn trusted_key_ref(scope: &TenantScope, key_id: &KeyId) -> TrustedSigningKeyRef {
    (scope_key(scope), key_id.as_opaque().as_str().to_owned())
}

fn trusted_device_ref(scope: &TenantScope, device_id: &DeviceId) -> TrustedSigningDeviceRef {
    (scope_key(scope), device_id.as_opaque().as_str().to_owned())
}

fn validate_service_subject(subject: &ScopedPrincipal) -> Result<(), DurableStoreError> {
    if subject.principal.kind != ucr_model::PrincipalKind::ServiceAccount {
        return Err(DurableStoreError::InvalidRecord);
    }
    Ok(())
}

fn service_principal_key(subject: &ScopedPrincipal) -> ServicePrincipalKey {
    (
        scope_key(&subject.scope),
        subject
            .principal
            .principal_id
            .as_opaque()
            .as_str()
            .to_owned(),
    )
}

fn integration_service_principal_key(
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> ServicePrincipalKey {
    (
        scope_key(scope),
        integration_id.as_opaque().as_str().to_owned(),
    )
}

fn ensure_integration_participant_quota(
    state: &MemoryState,
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> Result<(), DurableStoreError> {
    let key = integration_service_principal_key(scope, integration_id);
    let Some(policy) = state.service_resource_quota_policies.get(&key) else {
        return Ok(());
    };
    let active = state
        .universal_conference_participants
        .values()
        .filter(|existing| {
            existing.scope == *scope
                && existing.integration_id == *integration_id
                && existing.active
        })
        .count();
    let active = u64::try_from(active).map_err(|_| DurableStoreError::Full)?;
    if active >= policy.max_concurrent_participants {
        Err(DurableStoreError::Full)
    } else {
        Ok(())
    }
}

const fn conference_consumes_resource_quota(lifecycle: UniversalConferenceLifecycle) -> bool {
    matches!(
        lifecycle,
        UniversalConferenceLifecycle::Waiting
            | UniversalConferenceLifecycle::Live
            | UniversalConferenceLifecycle::Ending
    )
}

fn ensure_integration_conference_quota(
    state: &MemoryState,
    scope: &TenantScope,
    integration_id: &IntegrationId,
) -> Result<(), DurableStoreError> {
    let key = integration_service_principal_key(scope, integration_id);
    let Some(limit) = state
        .service_resource_quota_policies
        .get(&key)
        .and_then(|policy| policy.max_concurrent_conferences)
    else {
        return Ok(());
    };
    let active = state
        .universal_conferences
        .values()
        .filter(|existing| {
            existing.scope == *scope
                && existing.integration_id == *integration_id
                && conference_consumes_resource_quota(existing.lifecycle)
        })
        .count();
    let active = u64::try_from(active).map_err(|_| DurableStoreError::Full)?;
    if active >= limit {
        Err(DurableStoreError::Full)
    } else {
        Ok(())
    }
}

fn service_credential_ref(
    scope: &TenantScope,
    credential_id: &ServiceCredentialId,
) -> ServiceCredentialRef {
    (
        scope_key(scope),
        credential_id.as_opaque().as_str().to_owned(),
    )
}

fn validate_service_credential_record(
    record: &ServiceCredentialRecord,
) -> Result<(), DurableStoreError> {
    if record.subject.principal.kind != ucr_model::PrincipalKind::ServiceAccount
        || record.state != ServiceCredentialState::Active
    {
        return Err(DurableStoreError::InvalidRecord);
    }
    Ok(())
}

fn scope_key(scope: &TenantScope) -> ScopeKey {
    (
        scope.tenant_id.as_opaque().as_str().to_owned(),
        scope
            .namespace_id
            .as_ref()
            .map(|value| value.as_opaque().as_str().to_owned()),
    )
}

fn federation_peer_key(
    local_scope: &TenantScope,
    remote_scope: &TenantScope,
    remote_endpoint_id: &EndpointId,
) -> FederationPeerKey {
    (
        scope_key(local_scope),
        scope_key(remote_scope),
        remote_endpoint_id.as_opaque().as_str().to_owned(),
    )
}

fn command_key(command: &CommandEnvelope) -> Result<CommandKey, DurableStoreError> {
    let idempotency_key = command
        .correlation
        .idempotency_key
        .clone()
        .ok_or(DurableStoreError::InvalidRecord)?;
    Ok((scope_key(&command.scope), idempotency_key))
}

fn command_ref_key(scope: &TenantScope, command_id: &CommandId) -> CommandRefKey {
    (scope_key(scope), command_id.as_opaque().as_str().to_owned())
}

fn event_key(event: &EventEnvelope) -> EventKey {
    (
        scope_key(&event.scope),
        event.event_id.as_opaque().as_str().to_owned(),
    )
}

fn event_subscription_key(
    scope: &TenantScope,
    subscription_id: &EventSubscriptionId,
) -> EventSubscriptionKey {
    (
        scope_key(scope),
        subscription_id.as_opaque().as_str().to_owned(),
    )
}

const fn map_event_api_error(_error: ucr_protocol::EventApiError) -> DurableStoreError {
    DurableStoreError::InvalidRecord
}

fn memory_next_event_batch(
    state: &MemoryState,
    subscription_state: &MemoryEventSubscriptionState,
    limit: usize,
) -> Result<Option<(Vec<EventEnvelope>, u64)>, DurableStoreError> {
    let start = usize::try_from(subscription_state.committed_position)
        .map_err(|_| DurableStoreError::Corrupt)?;
    if start > state.event_order.len() {
        return Err(DurableStoreError::Corrupt);
    }
    let mut events = Vec::with_capacity(limit);
    let mut end_position = subscription_state.committed_position;
    let mut batch_bytes = 0_usize;
    for (offset, event_key) in state.event_order[start..].iter().enumerate() {
        let position = start
            .checked_add(offset)
            .and_then(|value| value.checked_add(1))
            .ok_or(DurableStoreError::Corrupt)?;
        let position = u64::try_from(position).map_err(|_| DurableStoreError::Corrupt)?;
        let event = state
            .events
            .get(event_key)
            .ok_or(DurableStoreError::Corrupt)?;
        if !event_matches_subscription(&subscription_state.subscription, event)
            || !event_visible_to_subscription_owner(&subscription_state.owner, event)
        {
            end_position = position;
            continue;
        }
        let Some(next_batch_bytes) =
            event_delivery_batch_next_size(batch_bytes, event).map_err(map_event_error)?
        else {
            if events.is_empty() {
                return Err(DurableStoreError::Corrupt);
            }
            break;
        };
        events.push(event.clone());
        batch_bytes = next_batch_bytes;
        end_position = position;
        if events.len() == limit {
            break;
        }
    }
    Ok((!events.is_empty()).then_some((events, end_position)))
}

fn memory_active_events(
    state: &MemoryState,
    subscription_state: &MemoryEventSubscriptionState,
    active: &MemoryEventActiveBatch,
) -> Result<Vec<EventEnvelope>, DurableStoreError> {
    let start = usize::try_from(subscription_state.committed_position)
        .map_err(|_| DurableStoreError::Corrupt)?;
    let end = usize::try_from(active.end_position).map_err(|_| DurableStoreError::Corrupt)?;
    if start > end || end > state.event_order.len() {
        return Err(DurableStoreError::Corrupt);
    }
    let mut events = Vec::new();
    let mut batch_bytes = 0_usize;
    for key in &state.event_order[start..end] {
        let event = state.events.get(key).ok_or(DurableStoreError::Corrupt)?;
        if event_matches_subscription(&subscription_state.subscription, event)
            && event_visible_to_subscription_owner(&subscription_state.owner, event)
        {
            batch_bytes = batch_bytes
                .checked_add(event_delivery_size(event).map_err(map_event_error)?)
                .ok_or(DurableStoreError::Corrupt)?;
            events.push(event.clone());
        }
    }
    if events.is_empty()
        || events.len()
            > usize::try_from(subscription_state.subscription.max_in_flight)
                .map_err(|_| DurableStoreError::Corrupt)?
        || batch_bytes > MAX_EVENT_DELIVERY_BATCH_BYTES
    {
        return Err(DurableStoreError::Corrupt);
    }
    Ok(events)
}

fn receipt_for_existing(
    original: &CommandEnvelope,
    incoming: &CommandEnvelope,
) -> Result<CommandReceipt, DurableStoreError> {
    match compare_command_idempotency(original, incoming).map_err(map_command_error)? {
        IdempotencyDecision::DuplicateOf(original_command_id) => Ok(duplicate_command_receipt(
            incoming.command_id.clone(),
            original_command_id,
        )),
        IdempotencyDecision::New => Err(DurableStoreError::Internal),
    }
}

const fn map_event_error(_error: EventError) -> DurableStoreError {
    DurableStoreError::InvalidRecord
}

fn event_visible_to_subscription_owner(owner: &ScopedPrincipal, event: &EventEnvelope) -> bool {
    owner.principal.kind != PrincipalKind::ServiceAccount
        || event_is_attributed_to_principal(event, &owner.principal)
}

fn event_is_attributed_to_principal(event: &EventEnvelope, principal: &PrincipalRef) -> bool {
    let direct_kind = match principal.kind {
        PrincipalKind::Person => Some(ucr_model::ActorKind::Person),
        PrincipalKind::AiAgent => Some(ucr_model::ActorKind::AiAgent),
        PrincipalKind::Bot => Some(ucr_model::ActorKind::Bot),
        PrincipalKind::Organization => Some(ucr_model::ActorKind::Organization),
        PrincipalKind::Device
        | PrincipalKind::ServiceAccount
        | PrincipalKind::Automation
        | PrincipalKind::ExternalPlatform => None,
    };
    match direct_kind {
        Some(kind) => {
            event.actor.kind == kind
                && event.actor.actor_id.as_opaque() == principal.principal_id.as_opaque()
                && event.actor.on_behalf_of.is_none()
        }
        None => {
            event.actor.kind == ucr_model::ActorKind::System
                && event.actor.on_behalf_of.as_ref() == Some(&principal.principal_id)
        }
    }
}

fn append_event_to_memory_state(
    state: &mut MemoryState,
    event: &EventEnvelope,
) -> Result<EventAppendStatus, DurableStoreError> {
    let event = canonical_event(event).map_err(map_event_error)?;
    let key = event_key(&event);
    if let Some(original) = state.events.get(&key) {
        return if original == &event {
            Ok(EventAppendStatus::Duplicate)
        } else {
            Err(DurableStoreError::Conflict)
        };
    }
    if state.group_changes.contains_key(&key) || state.call_signals.contains_key(&key) {
        return Err(DurableStoreError::Conflict);
    }
    state.events.insert(key.clone(), event);
    state.event_order.push(key);
    Ok(EventAppendStatus::Appended)
}

fn validate_conference_lifecycle_event(
    current: &UniversalConferenceProfile,
    expected_revision: u64,
    lifecycle: UniversalConferenceLifecycle,
    event: Option<&EventEnvelope>,
) -> Result<(), DurableStoreError> {
    let expected_type = match lifecycle {
        UniversalConferenceLifecycle::Live => Some("ucr.conference.started"),
        UniversalConferenceLifecycle::Ended => Some("ucr.conference.ended"),
        UniversalConferenceLifecycle::Scheduled
        | UniversalConferenceLifecycle::Waiting
        | UniversalConferenceLifecycle::Ending => None,
    };
    match (expected_type, event) {
        (None, None) => Ok(()),
        (Some(expected_type), Some(event))
            if event.scope == current.scope
                && event.event_type == expected_type
                && event.logical_order == expected_revision.saturating_add(1)
                && event.actor.kind == ucr_model::ActorKind::System
                && event
                    .actor
                    .on_behalf_of
                    .as_ref()
                    .is_some_and(|principal_id| {
                        principal_id.as_opaque() == current.integration_id.as_opaque()
                    }) =>
        {
            canonical_event(event).map(|_| ()).map_err(map_event_error)
        }
        _ => Err(DurableStoreError::InvalidRecord),
    }
}

impl EventJournalStore for MemoryLocalStore {
    fn append_event(&self, event: &EventEnvelope) -> Result<EventAppendStatus, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        append_event_to_memory_state(&mut state, event)
    }

    fn append_events_atomically(
        &self,
        events: &[EventEnvelope],
    ) -> Result<Vec<EventAppendStatus>, DurableStoreError> {
        if events.is_empty() || events.len() > MAX_ATOMIC_EVENT_BATCH {
            return Err(DurableStoreError::InvalidRecord);
        }
        let canonical = events
            .iter()
            .map(|event| canonical_event(event).map_err(map_event_error))
            .collect::<Result<Vec<_>, _>>()?;
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let mut staged = HashMap::<EventKey, EventEnvelope>::new();
        let mut staged_order = Vec::new();
        let mut statuses = Vec::with_capacity(canonical.len());

        for event in canonical {
            let key = event_key(&event);
            if let Some(existing) = state.events.get(&key) {
                if existing != &event {
                    return Err(DurableStoreError::Conflict);
                }
                statuses.push(EventAppendStatus::Duplicate);
                continue;
            }
            if state.group_changes.contains_key(&key) || state.call_signals.contains_key(&key) {
                return Err(DurableStoreError::Conflict);
            }
            if let Some(existing) = staged.get(&key) {
                if existing != &event {
                    return Err(DurableStoreError::Conflict);
                }
                statuses.push(EventAppendStatus::Duplicate);
                continue;
            }
            staged_order.push(key.clone());
            staged.insert(key, event);
            statuses.push(EventAppendStatus::Appended);
        }

        for key in staged_order {
            let event = staged.remove(&key).ok_or(DurableStoreError::Internal)?;
            state.events.insert(key.clone(), event);
            state.event_order.push(key);
        }
        Ok(statuses)
    }

    fn event(
        &self,
        scope: &TenantScope,
        event_id: &EventId,
    ) -> Result<Option<EventEnvelope>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .events
            .get(&(scope_key(scope), event_id.as_opaque().as_str().to_owned()))
            .cloned())
    }

    fn events_for_types(
        &self,
        scope: &TenantScope,
        event_types: &[&str],
        max_items: usize,
    ) -> Result<Vec<EventEnvelope>, DurableStoreError> {
        if event_types.is_empty()
            || event_types.len() > 16
            || event_types.iter().any(|event_type| event_type.is_empty())
            || max_items == 0
            || max_items > 16_384
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut events = Vec::with_capacity(max_items.min(256));
        for key in &state.event_order {
            let event = state.events.get(key).ok_or(DurableStoreError::Corrupt)?;
            if event.scope == *scope
                && event_types
                    .iter()
                    .any(|event_type| *event_type == event.event_type)
            {
                events.push(event.clone());
                if events.len() == max_items {
                    break;
                }
            }
        }
        Ok(events)
    }

    fn events_for_types_by_principal(
        &self,
        scope: &TenantScope,
        event_types: &[&str],
        principal: &PrincipalRef,
        max_items: usize,
    ) -> Result<Vec<EventEnvelope>, DurableStoreError> {
        if event_types.is_empty()
            || event_types.len() > 16
            || event_types.iter().any(|event_type| event_type.is_empty())
            || max_items == 0
            || max_items > 16_384
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut events = Vec::with_capacity(max_items.min(256));
        for key in &state.event_order {
            let event = state.events.get(key).ok_or(DurableStoreError::Corrupt)?;
            if event.scope == *scope
                && event_types
                    .iter()
                    .any(|event_type| *event_type == event.event_type)
                && event_is_attributed_to_principal(event, principal)
            {
                events.push(event.clone());
                if events.len() == max_items {
                    break;
                }
            }
        }
        Ok(events)
    }
}

impl EventSubscriptionStore for MemoryLocalStore {
    fn persist_event_subscription(
        &self,
        owner: &ScopedPrincipal,
        subscription: &EventSubscription,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let canonical = canonical_event_subscription(subscription).map_err(map_event_api_error)?;
        if owner.scope != canonical.scope {
            return Err(DurableStoreError::PermissionDenied);
        }
        let key = event_subscription_key(&canonical.scope, &canonical.subscription_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.event_subscriptions.get(&key) {
            return if existing.subscription == canonical && existing.owner == *owner {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        let committed_position = match canonical.start {
            EventSubscriptionStart::Beginning => 0,
            EventSubscriptionStart::Latest => {
                u64::try_from(state.event_order.len()).map_err(|_| DurableStoreError::Internal)?
            }
        };
        state.event_subscriptions.insert(
            key,
            MemoryEventSubscriptionState {
                subscription: canonical,
                owner: owner.clone(),
                committed_position,
                generation: 1,
                active: None,
                last_cursor_action: None,
                last_replay_id: None,
                dead_letters: Vec::new(),
            },
        );
        Ok(DurableRecordStatus::Persisted)
    }

    fn event_subscription_owner(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
    ) -> Result<Option<ScopedPrincipal>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .event_subscriptions
            .get(&event_subscription_key(scope, subscription_id))
            .map(|value| value.owner.clone()))
    }

    fn event_subscription(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
    ) -> Result<Option<EventSubscription>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .event_subscriptions
            .get(&event_subscription_key(scope, subscription_id))
            .map(|value| value.subscription.clone()))
    }

    fn poll_event_subscription(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        max_items: usize,
        now_unix_ms: i64,
    ) -> Result<EventPollResult, DurableStoreError> {
        validate_event_batch_size(max_items).map_err(map_event_api_error)?;
        if now_unix_ms < 0 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let key = event_subscription_key(scope, subscription_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let snapshot = state
            .event_subscriptions
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::InvalidRecord)?;
        if snapshot.subscription.scope != *scope {
            return Err(DurableStoreError::Corrupt);
        }
        if let Some(active) = snapshot.active.clone() {
            if now_unix_ms < active.not_before_unix_ms {
                let retry_after_ms = u64::try_from(active.not_before_unix_ms - now_unix_ms)
                    .map_err(|_| DurableStoreError::Corrupt)?;
                return Ok(EventPollResult::RetryAfter { retry_after_ms });
            }
            let events = memory_active_events(&state, &snapshot, &active)?;
            let cursor = event_consumer_cursor_token(
                scope,
                &snapshot.subscription,
                snapshot.generation,
                active.end_position,
                active.attempt,
            );
            return Ok(EventPollResult::Batch(EventDeliveryBatch {
                subscription_id: subscription_id.clone(),
                scope: scope.clone(),
                events,
                cursor,
                attempt: active.attempt,
            }));
        }

        let max_in_flight = usize::try_from(snapshot.subscription.max_in_flight)
            .map_err(|_| DurableStoreError::Corrupt)?;
        let limit = max_items.min(max_in_flight);
        let Some((events, end_position)) = memory_next_event_batch(&state, &snapshot, limit)?
        else {
            let latest =
                u64::try_from(state.event_order.len()).map_err(|_| DurableStoreError::Internal)?;
            state
                .event_subscriptions
                .get_mut(&key)
                .ok_or(DurableStoreError::Corrupt)?
                .committed_position = latest;
            return Ok(EventPollResult::Empty);
        };
        let active = MemoryEventActiveBatch {
            end_position,
            attempt: 1,
            not_before_unix_ms: now_unix_ms,
        };
        state
            .event_subscriptions
            .get_mut(&key)
            .ok_or(DurableStoreError::Corrupt)?
            .active = Some(active.clone());
        let cursor = event_consumer_cursor_token(
            scope,
            &snapshot.subscription,
            snapshot.generation,
            active.end_position,
            active.attempt,
        );
        Ok(EventPollResult::Batch(EventDeliveryBatch {
            subscription_id: subscription_id.clone(),
            scope: scope.clone(),
            events,
            cursor,
            attempt: active.attempt,
        }))
    }

    fn acknowledge_event_cursor(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        cursor: &EventConsumerCursor,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_event_consumer_cursor(cursor).map_err(map_event_api_error)?;
        let key = event_subscription_key(scope, subscription_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let snapshot = state
            .event_subscriptions
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::InvalidRecord)?;
        if let Some((last, action)) = &snapshot.last_cursor_action
            && *last == cursor.token
        {
            return if *action == MemoryEventCursorAction::Acknowledge {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        let active = snapshot.active.ok_or(DurableStoreError::Conflict)?;
        let expected = event_consumer_cursor_token(
            scope,
            &snapshot.subscription,
            snapshot.generation,
            active.end_position,
            active.attempt,
        );
        if expected != *cursor {
            return Err(DurableStoreError::Conflict);
        }
        let subscription = state
            .event_subscriptions
            .get_mut(&key)
            .ok_or(DurableStoreError::Corrupt)?;
        subscription.committed_position = active.end_position;
        subscription.active = None;
        subscription.last_cursor_action =
            Some((cursor.token.clone(), MemoryEventCursorAction::Acknowledge));
        Ok(DurableRecordStatus::Persisted)
    }

    fn reject_event_cursor(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        cursor: &EventConsumerCursor,
        failure_kind: EventDeliveryFailureKind,
        now_unix_ms: i64,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_event_consumer_cursor(cursor).map_err(map_event_api_error)?;
        if now_unix_ms < 0 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let key = event_subscription_key(scope, subscription_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let snapshot = state
            .event_subscriptions
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::InvalidRecord)?;
        if let Some((last, action)) = &snapshot.last_cursor_action
            && *last == cursor.token
        {
            return if *action == MemoryEventCursorAction::Reject {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        let active = snapshot.active.clone().ok_or(DurableStoreError::Conflict)?;
        let expected = event_consumer_cursor_token(
            scope,
            &snapshot.subscription,
            snapshot.generation,
            active.end_position,
            active.attempt,
        );
        if expected != *cursor {
            return Err(DurableStoreError::Conflict);
        }
        let terminal = failure_kind == EventDeliveryFailureKind::Permanent
            || active.attempt >= snapshot.subscription.max_attempts;
        let dead_letter_events = terminal
            .then(|| memory_active_events(&state, &snapshot, &active))
            .transpose()?;
        let subscription = state
            .event_subscriptions
            .get_mut(&key)
            .ok_or(DurableStoreError::Corrupt)?;
        subscription.last_cursor_action =
            Some((cursor.token.clone(), MemoryEventCursorAction::Reject));
        if terminal {
            for event in dead_letter_events.ok_or(DurableStoreError::Corrupt)? {
                subscription.dead_letters.push(EventDeadLetter {
                    subscription_id: subscription_id.clone(),
                    scope: scope.clone(),
                    event,
                    attempts: active.attempt,
                    failure_kind,
                });
            }
            subscription.committed_position = active.end_position;
            subscription.active = None;
        } else {
            let next_attempt = active
                .attempt
                .checked_add(1)
                .ok_or(DurableStoreError::Corrupt)?;
            let delay = event_retry_delay_ms(next_attempt);
            let delay = i64::try_from(delay).map_err(|_| DurableStoreError::Internal)?;
            let not_before_unix_ms = now_unix_ms
                .checked_add(delay)
                .ok_or(DurableStoreError::InvalidRecord)?;
            subscription.active = Some(MemoryEventActiveBatch {
                end_position: active.end_position,
                attempt: next_attempt,
                not_before_unix_ms,
            });
        }
        Ok(DurableRecordStatus::Persisted)
    }

    fn replay_event_subscription(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        replay_id: &OpaqueId,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let key = event_subscription_key(scope, subscription_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let subscription = state
            .event_subscriptions
            .get_mut(&key)
            .ok_or(DurableStoreError::InvalidRecord)?;
        if subscription.last_replay_id.as_ref() == Some(replay_id) {
            return Ok(DurableRecordStatus::Duplicate);
        }
        subscription.generation = subscription
            .generation
            .checked_add(1)
            .ok_or(DurableStoreError::Corrupt)?;
        subscription.committed_position = 0;
        subscription.active = None;
        subscription.last_cursor_action = None;
        subscription.dead_letters.clear();
        subscription.last_replay_id = Some(replay_id.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn event_dead_letters(
        &self,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        max_items: usize,
    ) -> Result<Vec<EventDeadLetter>, DurableStoreError> {
        validate_event_batch_size(max_items).map_err(map_event_api_error)?;
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let subscription = state
            .event_subscriptions
            .get(&event_subscription_key(scope, subscription_id))
            .ok_or(DurableStoreError::InvalidRecord)?;
        Ok(subscription
            .dead_letters
            .iter()
            .take(max_items)
            .cloned()
            .collect())
    }
}

const MEMORY_CURSOR_VERSION: u8 = 1;
const MEMORY_CURSOR_LEN: usize = 1 + 32 + 8 + 8;

fn load_anti_entropy_session<'a>(
    state: &'a MemoryState,
    scope: &TenantScope,
    session_id: &SessionId,
) -> Result<&'a SyncSession, DurableStoreError> {
    let session = state
        .sync_sessions
        .get(&sync_key(scope, session_id))
        .ok_or(DurableStoreError::InvalidRecord)?;
    validate_anti_entropy_session(session).map_err(map_anti_entropy_error)?;
    Ok(session)
}

const fn map_anti_entropy_error(_error: AntiEntropyError) -> DurableStoreError {
    DurableStoreError::InvalidRecord
}

fn encode_memory_cursor(session: &SyncSession, snapshot: u64, position: u64) -> AntiEntropyCursor {
    let mut token = Vec::with_capacity(MEMORY_CURSOR_LEN);
    token.push(MEMORY_CURSOR_VERSION);
    token.extend_from_slice(&anti_entropy_session_binding(session));
    token.extend_from_slice(&snapshot.to_be_bytes());
    token.extend_from_slice(&position.to_be_bytes());
    AntiEntropyCursor { token }
}

fn decode_memory_cursor(
    session: &SyncSession,
    cursor: &AntiEntropyCursor,
) -> Result<(u64, u64), DurableStoreError> {
    validate_anti_entropy_cursor(&cursor.token).map_err(map_anti_entropy_error)?;
    if cursor.token.len() != MEMORY_CURSOR_LEN || cursor.token[0] != MEMORY_CURSOR_VERSION {
        return Err(DurableStoreError::InvalidRecord);
    }
    let binding = anti_entropy_session_binding(session);
    if cursor.token[1..33] != binding {
        return Err(DurableStoreError::InvalidRecord);
    }
    let snapshot = u64::from_be_bytes(
        cursor.token[33..41]
            .try_into()
            .map_err(|_| DurableStoreError::InvalidRecord)?,
    );
    let position = u64::from_be_bytes(
        cursor.token[41..49]
            .try_into()
            .map_err(|_| DurableStoreError::InvalidRecord)?,
    );
    if position > snapshot {
        return Err(DurableStoreError::InvalidRecord);
    }
    Ok((snapshot, position))
}

impl AntiEntropyStore for MemoryLocalStore {
    fn anti_entropy_summary_page(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
        cursor: Option<&AntiEntropyCursor>,
        max_items: usize,
    ) -> Result<AntiEntropyPage, DurableStoreError> {
        validate_anti_entropy_page_size(max_items).map_err(map_anti_entropy_error)?;
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let session = load_anti_entropy_session(&state, scope, session_id)?;
        let (snapshot, mut position) = match cursor {
            Some(cursor) => decode_memory_cursor(session, cursor)?,
            None => (
                u64::try_from(state.event_order.len()).map_err(|_| DurableStoreError::Internal)?,
                0,
            ),
        };
        let available =
            u64::try_from(state.event_order.len()).map_err(|_| DurableStoreError::Internal)?;
        if snapshot > available {
            return Err(DurableStoreError::Corrupt);
        }
        let wanted_scope = scope_key(scope);
        let mut summaries = Vec::with_capacity(max_items);
        while position < snapshot && summaries.len() < max_items {
            let index = usize::try_from(position).map_err(|_| DurableStoreError::Corrupt)?;
            let key = state
                .event_order
                .get(index)
                .ok_or(DurableStoreError::Corrupt)?;
            position = position.checked_add(1).ok_or(DurableStoreError::Corrupt)?;
            if key.0 != wanted_scope {
                continue;
            }
            let event = state.events.get(key).ok_or(DurableStoreError::Corrupt)?;
            summaries.push(EventSummary {
                event_id: event.event_id.clone(),
                fingerprint: event_fingerprint(event).map_err(|_| DurableStoreError::Corrupt)?,
            });
        }
        let next_cursor =
            (position < snapshot).then(|| encode_memory_cursor(session, snapshot, position));
        Ok(AntiEntropyPage {
            session_id: session.session_id.clone(),
            scope: session.scope.clone(),
            summaries,
            next_cursor,
        })
    }

    fn classify_event_summaries(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
        summaries: &[EventSummary],
    ) -> Result<Vec<EventReconciliation>, DurableStoreError> {
        validate_anti_entropy_summary_count(summaries.len()).map_err(map_anti_entropy_error)?;
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let _session = load_anti_entropy_session(&state, scope, session_id)?;
        let mut seen = HashSet::with_capacity(summaries.len());
        let mut result = Vec::with_capacity(summaries.len());
        for summary in summaries {
            if !seen.insert(summary.event_id.clone()) {
                return Err(DurableStoreError::InvalidRecord);
            }
            let key = (
                scope_key(scope),
                summary.event_id.as_opaque().as_str().to_owned(),
            );
            let state_kind = match state.events.get(&key) {
                None => EventReplicaState::Missing,
                Some(local) => {
                    let local_fingerprint =
                        event_fingerprint(local).map_err(|_| DurableStoreError::Corrupt)?;
                    if local_fingerprint == summary.fingerprint {
                        EventReplicaState::Matching
                    } else {
                        EventReplicaState::Damaged
                    }
                }
            };
            result.push(EventReconciliation {
                event_id: summary.event_id.clone(),
                state: state_kind,
            });
        }
        Ok(result)
    }

    fn reconcile_event(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
        event: &EventEnvelope,
    ) -> Result<EventAppendStatus, DurableStoreError> {
        let event = canonical_event(event).map_err(map_event_error)?;
        if &event.scope != scope {
            return Err(DurableStoreError::InvalidRecord);
        }
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let _session = load_anti_entropy_session(&state, scope, session_id)?;
        let key = event_key(&event);
        if let Some(local) = state.events.get(&key) {
            return if event_fingerprint(local).map_err(|_| DurableStoreError::Corrupt)?
                == event_fingerprint(&event).map_err(map_event_error)?
            {
                Ok(EventAppendStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if state.group_changes.contains_key(&key) || state.call_signals.contains_key(&key) {
            return Err(DurableStoreError::Conflict);
        }
        state.events.insert(key.clone(), event);
        state.event_order.push(key);
        Ok(EventAppendStatus::Appended)
    }
}

impl CommandOutcomeStore for MemoryLocalStore {
    fn record_terminal_event(
        &self,
        scope: &TenantScope,
        command_id: &CommandId,
        event: &EventEnvelope,
    ) -> Result<EventAppendStatus, DurableStoreError> {
        let event = canonical_event(event).map_err(map_event_error)?;
        if &event.scope != scope
            || event.correlation.causation_id.as_ref() != Some(command_id.as_opaque())
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        let command_ref = command_ref_key(scope, command_id);
        let event_key = event_key(&event);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !state.accepted_by_id.contains_key(&command_ref) {
            return Err(DurableStoreError::InvalidRecord);
        }
        if let Some(existing_id) = state.terminal_events.get(&command_ref) {
            if existing_id != &event.event_id {
                return Err(DurableStoreError::Conflict);
            }
            return match state.events.get(&event_key) {
                Some(original) if original == &event => Ok(EventAppendStatus::Duplicate),
                _ => Err(DurableStoreError::Conflict),
            };
        }
        if state.group_changes.contains_key(&event_key)
            || state.call_signals.contains_key(&event_key)
        {
            return Err(DurableStoreError::Conflict);
        }
        if let Some(original) = state.events.get(&event_key) {
            if original != &event {
                return Err(DurableStoreError::Conflict);
            }
        } else {
            state.events.insert(event_key.clone(), event.clone());
            state.event_order.push(event_key);
        }
        state.terminal_events.insert(command_ref, event.event_id);
        Ok(EventAppendStatus::Appended)
    }

    fn terminal_event(
        &self,
        scope: &TenantScope,
        command_id: &CommandId,
    ) -> Result<Option<EventId>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .terminal_events
            .get(&command_ref_key(scope, command_id))
            .cloned())
    }
}

impl ucr_core::BridgeIngressStore for MemoryLocalStore {
    fn bridge_ingress_checkpoint(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
    ) -> Result<ucr_model::BridgeIngressCheckpoint, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let key = bridge_registration_key(scope, integration);
        if !state.bridge_registrations.contains_key(&key) {
            return Err(DurableStoreError::PermissionDenied);
        }
        Ok(state.bridge_ingress.get(&key).cloned().unwrap_or_default())
    }
    fn commit_bridge_ingress(
        &self,
        registration: &BridgeRegistration,
        expected: &ucr_model::BridgeIngressCheckpoint,
        page: &ucr_model::BridgeEventPage,
        history_gap: bool,
    ) -> Result<ucr_model::BridgeEventPage, DurableStoreError> {
        let next =
            ucr_protocol::bridge_ingress_transition(registration, expected, page, history_gap)
                .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = bridge_registration_key(&registration.scope, &registration.integration_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if state.bridge_registrations.get(&key) != Some(registration)
            || registration.state != BridgeRegistrationState::Active
            || !ucr_protocol::bridge_manifest_allows_data(
                &registration.manifest,
                ucr_model::BridgeDataPermission::InboundEvents,
            )
        {
            return Err(DurableStoreError::PermissionDenied);
        }
        if state.bridge_ingress.get(&key).cloned().unwrap_or_default() != *expected {
            return Err(DurableStoreError::Conflict);
        }
        let now = memory_now_unix_ms();
        if !history_gap && state.bridge_ingress_halts.contains_key(&key) {
            return Err(DurableStoreError::Conflict);
        }
        if next == *expected {
            return Ok(ucr_model::BridgeEventPage {
                events: vec![],
                next_cursor: next.cursor,
            });
        }
        let mut pending = Vec::new();
        let mut events = Vec::new();
        for event in &page.events {
            let id = (
                key.clone(),
                ucr_protocol::bridge_inbound_dedupe_key(&event.external_event_id),
            );
            let hash = ucr_protocol::bridge_inbound_fingerprint(event)
                .map_err(|_| DurableStoreError::InvalidRecord)?;
            match state.bridge_inbound.get(&id) {
                Some((previous, _)) if previous != &hash => {
                    return Err(DurableStoreError::Conflict);
                }
                Some(_) => {}
                None => {
                    pending.push((id, (hash, now)));
                    events.push(event.clone());
                }
            }
        }
        state.bridge_inbound.extend(pending);
        if history_gap {
            state.bridge_ingress_halts.remove(&key);
        }
        state.bridge_ingress.insert(key, next.clone());
        Ok(ucr_model::BridgeEventPage {
            events,
            next_cursor: next.cursor,
        })
    }
    fn record_bridge_ingress_halt(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
        expected: &ucr_model::BridgeIngressCheckpoint,
        reason: ucr_model::BridgeIngressHaltReason,
        now_unix_ms: i64,
    ) -> Result<(), DurableStoreError> {
        let key = bridge_registration_key(scope, integration);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !state.bridge_registrations.contains_key(&key) {
            return Err(DurableStoreError::PermissionDenied);
        }
        if state.bridge_ingress.get(&key).cloned().unwrap_or_default() != *expected {
            return Err(DurableStoreError::Conflict);
        }
        state
            .bridge_ingress_halts
            .entry(key)
            .or_insert(ucr_model::BridgeIngressHalt {
                reason,
                since_unix_ms: now_unix_ms.max(0),
            });
        Ok(())
    }
    fn bridge_ingress_halt(
        &self,
        scope: &TenantScope,
        integration: &IntegrationId,
    ) -> Result<Option<ucr_model::BridgeIngressHalt>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let key = bridge_registration_key(scope, integration);
        if !state.bridge_registrations.contains_key(&key) {
            return Err(DurableStoreError::PermissionDenied);
        }
        Ok(state.bridge_ingress_halts.get(&key).copied())
    }
}

fn memory_now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use ucr_core::{
        AtomicTrustedDeviceEnrollmentStore, CommandAcceptanceStore, CommandOutcomeStore,
        DeviceLifecycleStore, DurableStoreError, EventAppendStatus, EventJournalStore,
        IdentityStore, StorageProvider, TrustedSigningKeyStore,
    };
    use ucr_model::{
        ActorId, ActorKind, ActorRef, CommandEnvelope, CommandId, CorrelationContext,
        DeviceDescriptor, DeviceId, DeviceLifecycleState, DeviceRef, EventEnvelope, EventId,
        IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord, KeyId, KeyPurpose,
        NamespaceId, OpaqueId, ProtocolExtension, ProtocolVersion, PublicKeyDescriptor, TenantId,
        TenantScope,
    };
    use ucr_protocol::CommandReceiptStatus;

    use super::MemoryLocalStore;

    fn opaque(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn command(id: &str, key: &str, payload: &[u8]) -> CommandEnvelope {
        CommandEnvelope {
            command_id: CommandId::from_opaque(opaque(id)),
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(opaque("tenant-a")),
                namespace_id: Some(NamespaceId::from_opaque(opaque("namespace-a"))),
            },
            command_type: "ucr.message.send".to_owned(),
            payload: payload.to_vec(),
            correlation: CorrelationContext {
                correlation_id: opaque("correlation-a"),
                causation_id: None,
                idempotency_key: Some(key.to_owned()),
            },
            schema_version: ProtocolVersion::new(1, 0),
            extensions: Vec::new(),
        }
    }

    fn event(id: &str, causation: &str, payload: &[u8]) -> EventEnvelope {
        EventEnvelope {
            event_id: EventId::from_opaque(opaque(id)),
            scope: command("scope-source", "scope-key", b"").scope,
            event_type: "ucr.command.completed".to_owned(),
            payload: payload.to_vec(),
            actor: ActorRef {
                actor_id: ActorId::from_opaque(opaque("actor-a")),
                kind: ActorKind::System,
                on_behalf_of: None,
            },
            source_device: DeviceRef {
                device_id: DeviceId::from_opaque(opaque("device-a")),
                identity_id: IdentityId::from_opaque(opaque("identity-a")),
            },
            wall_time_unix_ms: 1_788_330_000_000,
            logical_order: 1,
            correlation: CorrelationContext {
                correlation_id: opaque("correlation-a"),
                causation_id: Some(opaque(causation)),
                idempotency_key: None,
            },
            schema_version: ProtocolVersion::new(1, 0),
            integrity_metadata: Vec::new(),
            extensions: Vec::new(),
        }
    }

    #[test]
    fn atomic_first_entry_matches_sqlite_owner_without_partial_trust() {
        let store = MemoryLocalStore::default();
        let scope = command("identity-scope", "key", b"").scope;
        let identity_id = IdentityId::from_opaque(opaque("identity-first-party"));
        let device = DeviceDescriptor {
            device_id: DeviceId::from_opaque(opaque("device-first-party")),
            identity_id: identity_id.clone(),
            state: DeviceLifecycleState::Active,
        };
        let signing_key = PublicKeyDescriptor {
            key_id: KeyId::from_opaque(opaque("trusted-key-first-party")),
            device_id: device.device_id.clone(),
            purpose: KeyPurpose::Signing,
            algorithm_id: ucr_protocol::SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ucr_protocol::ALGORITHM_VERSION,
            key_format_version: ucr_protocol::KEY_FORMAT_VERSION,
            public_key: vec![42; 32],
        };
        assert_eq!(
            store.enroll_new_trusted_device(&scope, &device, &signing_key),
            Err(DurableStoreError::PermissionDenied),
            "no client may invent its own parent Identity",
        );
        assert_eq!(store.device(&scope, &device.device_id), Ok(None));
        store
            .persist_identity(&IdentityRecord {
                scope: scope.clone(),
                identity_id: identity_id.clone(),
                ownership: IdentityOwnership::UcrNative,
                evidence: IdentityEvidence::SelfAsserted,
                expires_at_unix_ms: None,
            })
            .expect("canonical owner");
        assert_eq!(
            store.enroll_new_trusted_device(&scope, &device, &signing_key),
            Ok(())
        );
        assert_eq!(
            store.active_trusted_signing_key(&scope, &device.device_id),
            Ok(Some(signing_key.clone()))
        );
        assert_eq!(
            store.enroll_new_trusted_device(&scope, &device, &signing_key),
            Ok(()),
            "same Device+trusted descriptor only",
        );
        let mut foreign_key = signing_key.clone();
        foreign_key.public_key = vec![43; 32];
        assert_eq!(
            store.enroll_new_trusted_device(&scope, &device, &foreign_key),
            Err(DurableStoreError::Conflict),
        );
        store
            .revoke_device(&scope, &device.device_id, &identity_id)
            .expect("revoke");
        assert_eq!(
            store.enroll_new_trusted_device(&scope, &device, &signing_key),
            Err(DurableStoreError::Conflict),
            "re-enrollment may not resurrect revoked devices",
        );
        assert_eq!(
            store.active_trusted_signing_key(&scope, &device.device_id),
            Ok(None),
        );
    }

    #[test]
    fn memory_store_is_healthy_and_versioned() {
        let store = MemoryLocalStore::default();
        assert_eq!(store.schema_version(), Ok(crate::SCHEMA_VERSION));
        assert_eq!(store.health(), Ok(ucr_core::StorageHealth::Healthy));
    }

    #[test]
    fn memory_store_accepts_then_deduplicates() {
        let store = MemoryLocalStore::default();
        let first = command("command-a", "retry-a", b"payload");
        let retry = command("command-b", "retry-a", b"payload");

        let accepted = store.accept_command(&first).expect("accepted");
        assert_eq!(accepted.status, CommandReceiptStatus::Accepted);
        assert!(accepted.original_command_id.is_none());
        assert_eq!(accepted.schema_version, ProtocolVersion::new(1, 0));
        assert!(accepted.extensions.is_empty());

        let duplicate = store.accept_command(&retry).expect("duplicate");
        assert_eq!(duplicate.status, CommandReceiptStatus::Duplicate);
        assert_eq!(duplicate.original_command_id, Some(first.command_id));
        assert_eq!(duplicate.schema_version, ProtocolVersion::new(1, 0));
        assert!(duplicate.extensions.is_empty());
    }

    #[test]
    fn command_extensions_and_schema_are_semantic_but_extension_order_is_not() {
        let store = MemoryLocalStore::default();
        let mut first = command("command-ext-a", "retry-ext", b"payload");
        first.extensions = vec![
            ProtocolExtension {
                name: "vendor.example.z".to_owned(),
                critical: false,
                payload: b"z".to_vec(),
            },
            ProtocolExtension {
                name: "ucr.example.a".to_owned(),
                critical: true,
                payload: b"a".to_vec(),
            },
        ];
        assert_eq!(
            store.accept_command(&first).expect("accept").status,
            CommandReceiptStatus::Accepted
        );

        let mut reordered = command("command-ext-b", "retry-ext", b"payload");
        reordered.extensions = first.extensions;
        reordered.extensions.reverse();
        assert_eq!(
            store
                .accept_command(&reordered)
                .expect("deduplicate")
                .status,
            CommandReceiptStatus::Duplicate
        );

        let mut changed_extension = reordered.clone();
        changed_extension.command_id = CommandId::from_opaque(opaque("command-ext-c"));
        changed_extension.extensions[0].payload.push(b'!');
        assert_eq!(
            store.accept_command(&changed_extension),
            Err(DurableStoreError::Conflict)
        );

        let mut changed_schema = reordered;
        changed_schema.command_id = CommandId::from_opaque(opaque("command-ext-d"));
        changed_schema.schema_version = ProtocolVersion::new(1, 1);
        assert_eq!(
            store.accept_command(&changed_schema),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn memory_store_conflict_fails_closed() {
        let store = MemoryLocalStore::default();
        store
            .accept_command(&command("command-a", "retry-a", b"payload-a"))
            .expect("accepted");
        assert_eq!(
            store.accept_command(&command("command-b", "retry-a", b"payload-b")),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn scoped_command_id_cannot_be_reused_with_another_idempotency_key() {
        let store = MemoryLocalStore::default();
        store
            .accept_command(&command("command-a", "retry-a", b"payload"))
            .expect("accepted");
        assert_eq!(
            store.accept_command(&command("command-a", "retry-b", b"payload")),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn event_append_is_idempotent_but_event_id_reuse_conflicts() {
        let store = MemoryLocalStore::default();
        let first = event("event-a", "command-a", b"done");
        assert_eq!(store.append_event(&first), Ok(EventAppendStatus::Appended));
        assert_eq!(store.append_event(&first), Ok(EventAppendStatus::Duplicate));
        let changed = event("event-a", "command-a", b"different");
        assert_eq!(
            store.append_event(&changed),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn terminal_link_creation_is_appended_even_when_event_already_exists() {
        let store = MemoryLocalStore::default();
        let accepted = command("command-preexisting", "retry-preexisting", b"payload");
        let terminal = event("event-preexisting", "command-preexisting", b"done");
        store.accept_command(&accepted).expect("accepted");
        assert_eq!(
            store.append_event(&terminal),
            Ok(EventAppendStatus::Appended)
        );
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &terminal),
            Ok(EventAppendStatus::Appended)
        );
        assert_eq!(
            store.terminal_event(&accepted.scope, &accepted.command_id),
            Ok(Some(terminal.event_id))
        );
    }

    #[test]
    fn terminal_event_requires_accepted_command_and_matching_causation() {
        let store = MemoryLocalStore::default();
        let accepted = command("command-a", "retry-a", b"payload");
        let terminal = event("event-a", "command-a", b"done");
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &terminal),
            Err(DurableStoreError::InvalidRecord)
        );
        store.accept_command(&accepted).expect("accepted");
        let wrong = event("event-b", "command-b", b"done");
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &wrong),
            Err(DurableStoreError::InvalidRecord)
        );
    }

    #[test]
    fn terminal_event_is_atomic_and_idempotent() {
        let store = MemoryLocalStore::default();
        let accepted = command("command-a", "retry-a", b"payload");
        store.accept_command(&accepted).expect("accepted");
        let terminal = event("event-a", "command-a", b"done");
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &terminal),
            Ok(EventAppendStatus::Appended)
        );
        assert_eq!(
            store.terminal_event(&accepted.scope, &accepted.command_id),
            Ok(Some(terminal.event_id.clone()))
        );
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &terminal),
            Ok(EventAppendStatus::Duplicate)
        );
        let second = event("event-b", "command-a", b"also-done");
        assert_eq!(
            store.record_terminal_event(&accepted.scope, &accepted.command_id, &second),
            Err(DurableStoreError::Conflict)
        );
    }
}

#[cfg(test)]
mod replay_tests {
    use ucr_crypto::{ReplayError, ReplayProtector, TranscriptBinding, VerifyingKeyBytes};

    use super::MemoryLocalStore;

    #[test]
    fn memory_replay_guard_accepts_once() {
        let store = MemoryLocalStore::default();
        let peer = VerifyingKeyBytes([7_u8; 32]);
        let binding = TranscriptBinding::from_bytes([9_u8; 32]);
        assert_eq!(store.record_once(&peer, &binding), Ok(()));
        assert_eq!(
            store.record_once(&peer, &binding),
            Err(ReplayError::Replayed)
        );
    }
}

#[cfg(test)]
mod recovery_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ucr_core::{
        DeviceLifecycleStore, DeviceReverificationGate, DeviceReverificationVerificationError,
        DeviceReverificationVerifier, DurableStoreError, RecoveryAuthorityVerificationError,
        RecoveryAuthorityVerifier, RecoveryDeviceStagingStore, RecoveryPlanStore,
        RecoveryRequestGate, ReverifiedDeviceActivationStore, TrustedSigningKeyStore,
        authorize_and_activate_reverified_device, authorize_and_stage_recovered_device,
    };
    use ucr_model::{
        DeviceId, DeviceLifecycleState, HistoricalMessageAccess, IdentityId, KeyId, KeyPurpose,
        OpaqueId, PublicKeyDescriptor, RecoveryAuthority, RecoveryPlan, RecoveryPlanId,
        RecoveryRequest, RecoveryTrustModel, TenantId, TenantScope,
    };
    use ucr_protocol::{
        ALGORITHM_VERSION, CanonicalErrorCode, KEY_FORMAT_VERSION, SIGNATURE_ALGORITHM_ID,
    };

    use super::MemoryLocalStore;

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("test id")
    }

    fn plan(plan_id: &str, identity: &str) -> RecoveryPlan {
        RecoveryPlan {
            plan_id: RecoveryPlanId::from_opaque(id(plan_id)),
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(id("tenant-a")),
                namespace_id: None,
            },
            identity_id: IdentityId::from_opaque(id(identity)),
            authorities: vec![
                RecoveryAuthority::RecoveryKey,
                RecoveryAuthority::TrustedDevice(DeviceId::from_opaque(id("trusted-device"))),
            ],
            historical_message_access: HistoricalMessageAccess::ExplicitEncryptedRecovery,
            trust_model: RecoveryTrustModel::UserControlled,
            recovered_device_state: DeviceLifecycleState::ReverificationRequired,
        }
    }

    #[derive(Debug)]
    struct TestVerifier {
        outcome: Result<(), RecoveryAuthorityVerificationError>,
        calls: AtomicUsize,
    }

    impl TestVerifier {
        fn allow() -> Self {
            Self {
                outcome: Ok(()),
                calls: AtomicUsize::new(0),
            }
        }

        fn deny() -> Self {
            Self {
                outcome: Err(RecoveryAuthorityVerificationError::Denied),
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl RecoveryAuthorityVerifier for TestVerifier {
        fn verify_authority(
            &self,
            _plan: &RecoveryPlan,
            _request: &RecoveryRequest,
        ) -> Result<(), RecoveryAuthorityVerificationError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.outcome
        }
    }

    #[derive(Debug)]
    struct ReverificationVerifier {
        outcome: Result<(), DeviceReverificationVerificationError>,
        calls: AtomicUsize,
    }

    impl ReverificationVerifier {
        fn allow() -> Self {
            Self {
                outcome: Ok(()),
                calls: AtomicUsize::new(0),
            }
        }

        fn deny() -> Self {
            Self {
                outcome: Err(DeviceReverificationVerificationError::Denied),
                calls: AtomicUsize::new(0),
            }
        }

        fn unavailable() -> Self {
            Self {
                outcome: Err(DeviceReverificationVerificationError::Unavailable),
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl DeviceReverificationVerifier for ReverificationVerifier {
        fn verify_reverification(
            &self,
            _device: &ucr_model::DeviceDescriptor,
        ) -> Result<(), DeviceReverificationVerificationError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.outcome
        }
    }

    fn request(plan: &RecoveryPlan, target: &str, authority: RecoveryAuthority) -> RecoveryRequest {
        RecoveryRequest {
            plan_id: plan.plan_id.clone(),
            scope: plan.scope.clone(),
            identity_id: plan.identity_id.clone(),
            authority,
            target_device_id: DeviceId::from_opaque(id(target)),
        }
    }

    fn signing_key(device_id: &DeviceId) -> PublicKeyDescriptor {
        PublicKeyDescriptor {
            key_id: KeyId::from_opaque(id("recovered-key")),
            device_id: device_id.clone(),
            purpose: KeyPurpose::Signing,
            algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ALGORITHM_VERSION,
            key_format_version: KEY_FORMAT_VERSION,
            public_key: vec![9_u8; 32],
        }
    }

    #[test]
    fn recovery_plan_install_rotate_and_revoke_are_fail_closed() {
        let store = MemoryLocalStore::default();
        let first = plan("plan-a", "identity-a");
        store.install_recovery_plan(&first).expect("install first");
        assert_eq!(
            store
                .active_recovery_plan(&first.scope, &first.identity_id)
                .expect("lookup"),
            Some(first.clone())
        );

        let replacement = plan("plan-b", "identity-a");
        store
            .rotate_recovery_plan(&first.plan_id, &replacement)
            .expect("rotate");
        assert_eq!(
            store
                .active_recovery_plan(&replacement.scope, &replacement.identity_id)
                .expect("lookup replacement"),
            Some(replacement.clone())
        );

        store
            .revoke_recovery_plan(
                &replacement.scope,
                &replacement.identity_id,
                &replacement.plan_id,
            )
            .expect("revoke");
        assert_eq!(
            store
                .active_recovery_plan(&replacement.scope, &replacement.identity_id)
                .expect("lookup revoked"),
            None
        );
        store
            .revoke_recovery_plan(
                &replacement.scope,
                &replacement.identity_id,
                &replacement.plan_id,
            )
            .expect("idempotent revoke");
        assert_eq!(
            store.install_recovery_plan(&replacement),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn recovery_rotation_cannot_change_identity_or_skip_expected_plan() {
        let store = MemoryLocalStore::default();
        let first = plan("plan-a", "identity-a");
        store.install_recovery_plan(&first).expect("install first");

        let wrong_identity = plan("plan-b", "identity-b");
        assert_eq!(
            store.rotate_recovery_plan(&first.plan_id, &wrong_identity),
            Err(DurableStoreError::Conflict)
        );
        let unknown = RecoveryPlanId::from_opaque(id("unknown-plan"));
        assert_eq!(
            store.rotate_recovery_plan(&unknown, &plan("plan-c", "identity-a")),
            Err(DurableStoreError::Conflict)
        );
    }
    #[test]
    fn recovery_staging_requires_verified_authority_and_never_auto_trusts_device() {
        let store = MemoryLocalStore::default();
        let active = plan("plan-stage", "identity-stage");
        store.install_recovery_plan(&active).expect("install plan");
        let exact = request(&active, "device-recovered", RecoveryAuthority::RecoveryKey);

        let denied = TestVerifier::deny();
        let error = authorize_and_stage_recovered_device(&denied, &store, &exact)
            .expect_err("denied proof must fail");
        assert_eq!(error.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(denied.calls(), 1);
        assert_eq!(
            store.device(&active.scope, &exact.target_device_id),
            Ok(None)
        );

        let allowed = TestVerifier::allow();
        let wrong_method = request(
            &active,
            "device-wrong-method",
            RecoveryAuthority::RecoveryCode,
        );
        let before = allowed.calls();
        let error = authorize_and_stage_recovered_device(&allowed, &store, &wrong_method)
            .expect_err("method outside plan must fail before provider");
        assert_eq!(error.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(allowed.calls(), before);

        let staged = authorize_and_stage_recovered_device(&allowed, &store, &exact)
            .expect("verified recovery stages device");
        assert_eq!(staged.state, DeviceLifecycleState::ReverificationRequired);
        assert_eq!(
            store.device(&active.scope, &exact.target_device_id),
            Ok(Some(staged.clone()))
        );
        assert_eq!(
            store.provision_trusted_signing_key(
                &active.scope,
                &signing_key(&exact.target_device_id)
            ),
            Err(DurableStoreError::PermissionDenied)
        );
        assert_eq!(
            authorize_and_stage_recovered_device(&allowed, &store, &exact),
            Ok(staged)
        );
    }

    #[test]
    fn recovery_proof_is_invalidated_by_plan_revoke_and_cannot_overwrite_existing_device() {
        let store = MemoryLocalStore::default();
        let active = plan("plan-proof", "identity-proof");
        store.install_recovery_plan(&active).expect("install plan");
        let verifier = TestVerifier::allow();
        let exact = request(&active, "device-proof", RecoveryAuthority::RecoveryKey);
        let proof = RecoveryRequestGate::new(&verifier, &store)
            .authorize_recovery(&exact)
            .expect("issue proof");
        store
            .revoke_recovery_plan(&active.scope, &active.identity_id, &active.plan_id)
            .expect("revoke plan");
        assert_eq!(
            store.stage_recovered_device(&proof),
            Err(DurableStoreError::PermissionDenied)
        );
        assert_eq!(
            store.device(&active.scope, &exact.target_device_id),
            Ok(None)
        );

        let second = plan("plan-second", "identity-proof");
        store
            .install_recovery_plan(&second)
            .expect("install replacement lifecycle");
        let target = request(&second, "device-existing", RecoveryAuthority::RecoveryKey);
        store
            .register_device(
                &second.scope,
                &ucr_model::DeviceDescriptor {
                    device_id: target.target_device_id.clone(),
                    identity_id: second.identity_id.clone(),
                    state: DeviceLifecycleState::Active,
                },
            )
            .expect("register existing active device");
        let error = authorize_and_stage_recovered_device(&verifier, &store, &target)
            .expect_err("recovery cannot downgrade existing active device");
        assert_eq!(error.code, CanonicalErrorCode::Conflict);
    }

    #[test]
    fn recovered_device_requires_independent_reverification_before_active() {
        let store = MemoryLocalStore::default();
        let active = plan("plan-reverify", "identity-reverify");
        store.install_recovery_plan(&active).expect("install plan");
        let request = request(&active, "device-reverify", RecoveryAuthority::RecoveryKey);
        let recovery = TestVerifier::allow();
        let staged = authorize_and_stage_recovered_device(&recovery, &store, &request)
            .expect("stage recovered device");
        assert_eq!(staged.state, DeviceLifecycleState::ReverificationRequired);

        let denied = ReverificationVerifier::deny();
        let error = authorize_and_activate_reverified_device(
            &denied,
            &store,
            &active.scope,
            &request.target_device_id,
            &active.identity_id,
        )
        .expect_err("reverification denial must fail closed");
        assert_eq!(error.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(denied.calls(), 1);

        let wrong_identity = IdentityId::from_opaque(id("wrong-reverify-identity"));
        let before = denied.calls();
        let error = authorize_and_activate_reverified_device(
            &denied,
            &store,
            &active.scope,
            &request.target_device_id,
            &wrong_identity,
        )
        .expect_err("identity mismatch must fail before verifier");
        assert_eq!(error.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(denied.calls(), before);

        let unavailable = ReverificationVerifier::unavailable();
        let error = authorize_and_activate_reverified_device(
            &unavailable,
            &store,
            &active.scope,
            &request.target_device_id,
            &active.identity_id,
        )
        .expect_err("unavailable verifier must fail closed");
        assert_eq!(error.code, CanonicalErrorCode::TemporarilyUnavailable);
        assert_eq!(unavailable.calls(), 1);

        assert_eq!(
            store
                .device(&active.scope, &request.target_device_id)
                .expect("device")
                .expect("exists")
                .state,
            DeviceLifecycleState::ReverificationRequired
        );

        let allowed = ReverificationVerifier::allow();
        let activated = authorize_and_activate_reverified_device(
            &allowed,
            &store,
            &active.scope,
            &request.target_device_id,
            &active.identity_id,
        )
        .expect("independently reverified device activates");
        assert_eq!(activated.state, DeviceLifecycleState::Active);
        assert_eq!(allowed.calls(), 1);
        store
            .provision_trusted_signing_key(&active.scope, &signing_key(&request.target_device_id))
            .expect("active reverified device may receive trusted key");
    }

    #[test]
    fn stale_reverification_proof_cannot_resurrect_revoked_device() {
        let store = MemoryLocalStore::default();
        let descriptor = ucr_model::DeviceDescriptor {
            device_id: DeviceId::from_opaque(id("device-stale-proof")),
            identity_id: IdentityId::from_opaque(id("identity-stale-proof")),
            state: DeviceLifecycleState::ReverificationRequired,
        };
        store
            .register_device(&plan("unused", "identity-stale-proof").scope, &descriptor)
            .expect("stage fixture");
        let scope = plan("unused-2", "identity-stale-proof").scope;
        let verifier = ReverificationVerifier::allow();
        let proof = DeviceReverificationGate::new(&verifier, &store)
            .authorize_reverification(&scope, &descriptor.device_id, &descriptor.identity_id)
            .expect("mint re-verification proof");
        store
            .revoke_device(&scope, &descriptor.device_id, &descriptor.identity_id)
            .expect("revoke wins race");
        assert_eq!(
            store.activate_reverified_device(&proof),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            store
                .device(&scope, &descriptor.device_id)
                .expect("device")
                .expect("exists")
                .state,
            DeviceLifecycleState::Revoked
        );
    }
}

#[cfg(test)]
mod identity_store_tests {
    use ucr_core::{DurableRecordStatus, DurableStoreError, IdentityStore};
    use ucr_model::{
        IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord, NamespaceId, OpaqueId,
        TenantId, TenantScope,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope(namespace: &str) -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-root-memory")),
            namespace_id: Some(NamespaceId::from_opaque(oid(namespace))),
        }
    }

    fn identity(namespace: &str) -> IdentityRecord {
        IdentityRecord {
            scope: scope(namespace),
            identity_id: IdentityId::from_opaque(oid("identity-root-memory")),
            ownership: IdentityOwnership::UserManaged,
            evidence: IdentityEvidence::SelfAsserted,
            expires_at_unix_ms: None,
        }
    }

    #[test]
    fn root_identity_is_exact_scoped_deduplicated_and_not_redefinable() {
        let store = MemoryLocalStore::default();
        let original = identity("namespace-a");
        assert_eq!(
            store.persist_identity(&original),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.persist_identity(&original),
            Ok(DurableRecordStatus::Duplicate)
        );
        let mut changed = original.clone();
        changed.ownership = IdentityOwnership::PlatformManaged;
        assert_eq!(
            store.persist_identity(&changed),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            store.identity(&original.scope, &original.identity_id),
            Ok(Some(original.clone()))
        );
        let other_scope = scope("namespace-b");
        assert_eq!(
            store.identity(&other_scope, &original.identity_id),
            Ok(None)
        );
    }

    #[test]
    fn root_identity_rejects_invalid_expiry_without_partial_state() {
        let store = MemoryLocalStore::default();
        let mut invalid = identity("namespace-a");
        invalid.expires_at_unix_ms = Some(0);
        assert_eq!(
            store.persist_identity(&invalid),
            Err(DurableStoreError::InvalidRecord)
        );
        assert_eq!(
            store.identity(&invalid.scope, &invalid.identity_id),
            Ok(None)
        );
    }
}

#[cfg(test)]
mod external_identity_binding_tests {
    use ucr_core::{
        DurableRecordStatus, DurableStoreError, ExternalIdentityBindingStore, IdentityStore,
    };
    use ucr_model::{
        ExternalIdentityBinding, IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord,
        IntegrationId, NamespaceId, OpaqueId, TenantId, TenantScope,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-binding-memory")),
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-binding-memory"))),
        }
    }

    fn identity(id: &str) -> IdentityRecord {
        IdentityRecord {
            scope: scope(),
            identity_id: IdentityId::from_opaque(oid(id)),
            ownership: IdentityOwnership::UcrNative,
            evidence: IdentityEvidence::Unverified,
            expires_at_unix_ms: None,
        }
    }

    fn seed_identity(store: &MemoryLocalStore, id: &str) {
        store
            .persist_identity(&identity(id))
            .expect("seed identity");
    }

    fn binding(entity: &[u8], identity: &str) -> ExternalIdentityBinding {
        ExternalIdentityBinding {
            scope: scope(),
            integration_id: IntegrationId::from_opaque(oid("integration-binding-memory")),
            external_namespace: "vendor.example.customer".to_owned(),
            external_entity_id: entity.to_vec(),
            identity_id: IdentityId::from_opaque(oid(identity)),
        }
    }

    #[test]
    fn exact_external_identity_binding_is_deduplicated_and_never_relinked() {
        let store = MemoryLocalStore::default();
        seed_identity(&store, "identity-original");
        seed_identity(&store, "identity-other");
        let original = binding(b"Customer-42", "identity-original");
        assert_eq!(
            store.persist_external_identity_binding(&original),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.persist_external_identity_binding(&original),
            Ok(DurableRecordStatus::Duplicate)
        );
        let changed = binding(b"Customer-42", "identity-other");
        assert_eq!(
            store.persist_external_identity_binding(&changed),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            store.external_identity_binding(
                &original.scope,
                &original.integration_id,
                &original.external_namespace,
                &original.external_entity_id,
            ),
            Ok(Some(original))
        );
    }

    #[test]
    fn external_identity_key_preserves_namespace_and_opaque_bytes_exactly() {
        let store = MemoryLocalStore::default();
        seed_identity(&store, "identity-upper");
        seed_identity(&store, "identity-lower");
        let upper = binding(b"User", "identity-upper");
        let lower = binding(b"user", "identity-lower");
        store
            .persist_external_identity_binding(&upper)
            .expect("persist upper");
        store
            .persist_external_identity_binding(&lower)
            .expect("persist lower");
        assert_ne!(
            store
                .external_identity_binding(
                    &scope(),
                    &upper.integration_id,
                    "vendor.example.customer",
                    b"User",
                )
                .expect("upper lookup"),
            store
                .external_identity_binding(
                    &scope(),
                    &upper.integration_id,
                    "vendor.example.customer",
                    b"user",
                )
                .expect("lower lookup")
        );
        assert_eq!(
            store.external_identity_binding(
                &scope(),
                &upper.integration_id,
                "vendor.example.contact",
                b"User",
            ),
            Ok(None)
        );
    }

    #[test]
    fn new_external_binding_requires_existing_canonical_identity() {
        let store = MemoryLocalStore::default();
        let dangling = binding(b"missing-target", "identity-missing");
        assert_eq!(
            store.persist_external_identity_binding(&dangling),
            Err(DurableStoreError::InvalidRecord)
        );
        assert_eq!(
            store.external_identity_binding(
                &dangling.scope,
                &dangling.integration_id,
                &dangling.external_namespace,
                &dangling.external_entity_id,
            ),
            Ok(None)
        );
    }

    #[test]
    fn invalid_external_identity_lookup_key_fails_closed() {
        let store = MemoryLocalStore::default();
        let integration = IntegrationId::from_opaque(oid("integration-binding-memory"));
        assert_eq!(
            store.external_identity_binding(&scope(), &integration, "not namespaced", b"entity"),
            Err(DurableStoreError::InvalidRecord)
        );
        assert_eq!(
            store.external_identity_binding(&scope(), &integration, "vendor.example.customer", b""),
            Err(DurableStoreError::InvalidRecord)
        );
    }
}

#[cfg(test)]
mod intent_tests {
    use ucr_core::{CommunicationIntentStore, DurableRecordStatus, DurableStoreError};
    use ucr_model::{
        CommunicationIntent, CorrelationContext, IdentityId, IntentConstraints, IntentId,
        NamespaceId, OpaqueId, ProtocolExtension, TenantId, TenantScope,
    };
    use ucr_protocol::canonical_communication_intent;

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    pub fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-intent-memory")),
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-intent-memory"))),
        }
    }

    pub fn intent() -> CommunicationIntent {
        CommunicationIntent {
            intent_id: IntentId::from_opaque(oid("intent-memory")),
            scope: scope(),
            target_identity_id: IdentityId::from_opaque(oid("identity-target")),
            payload: b"memory intent".to_vec(),
            constraints: IntentConstraints {
                allowed_transport_capabilities: vec![
                    "ucr.transport.wifi".to_owned(),
                    "ucr.transport.direct".to_owned(),
                ],
                forbidden_transport_capabilities: vec!["ucr.transport.bridge".to_owned()],
                privacy_profile: Some("vendor.example.private".to_owned()),
                region_constraint: Some("region-eu".to_owned()),
                max_cost_microunits: Some(u64::MAX),
                priority_class: Some(u32::MAX),
            },
            correlation: CorrelationContext {
                correlation_id: oid("correlation-intent-memory"),
                causation_id: Some(oid("causation-intent-memory")),
                idempotency_key: Some("intent-memory-key".to_owned()),
            },
            extensions: vec![
                ProtocolExtension {
                    name: "vendor.example.z".to_owned(),
                    critical: false,
                    payload: b"z".to_vec(),
                },
                ProtocolExtension {
                    name: "ucr.intent.a".to_owned(),
                    critical: false,
                    payload: b"a".to_vec(),
                },
            ],
        }
    }

    #[test]
    fn communication_intent_persists_canonically_and_conflicts_on_changed_semantics() {
        let store = MemoryLocalStore::default();
        let first = intent();
        let expected = canonical_communication_intent(&first).expect("canonical intent");
        assert_eq!(
            store.persist_communication_intent(&first),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.communication_intent(&first.scope, &first.intent_id),
            Ok(Some(expected))
        );

        let mut reordered = first.clone();
        reordered
            .constraints
            .allowed_transport_capabilities
            .reverse();
        reordered.extensions.reverse();
        assert_eq!(
            store.persist_communication_intent(&reordered),
            Ok(DurableRecordStatus::Duplicate)
        );

        let mut changed = first;
        changed.payload.push(b'!');
        assert_eq!(
            store.persist_communication_intent(&changed),
            Err(DurableStoreError::Conflict)
        );
    }
}

#[cfg(test)]
mod message_tests {
    use ucr_core::{ConversationStore, DurableRecordStatus, DurableStoreError, MessageStore};
    use ucr_model::{
        ActorId, ActorKind, ActorRef, ConversationId, ConversationKind, ConversationRecord,
        ConversationRef, CorrelationContext, DeliveryPolicy, DeliveryState, DeviceId, DeviceRef,
        IdentityId, MessageEnvelope, MessageId, OpaqueId, OriginRef, PrincipalId, TenantId,
        TenantScope,
    };

    use super::MemoryLocalStore;

    fn id(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    pub fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(id("tenant-message")),
            namespace_id: None,
        }
    }
    pub fn conversation() -> ConversationRecord {
        ConversationRecord {
            scope: scope(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(id("conversation-message")),
                kind: ConversationKind::Direct,
            },
            parent_conversation_id: None,
        }
    }

    pub fn message() -> MessageEnvelope {
        MessageEnvelope {
            message_id: MessageId::from_opaque(id("message-memory")),
            scope: scope(),
            conversation: conversation().conversation,
            author: ActorRef {
                actor_id: ActorId::from_opaque(id("actor-message")),
                kind: ActorKind::Person,
                on_behalf_of: None,
            },
            author_device: DeviceRef {
                device_id: DeviceId::from_opaque(id("device-message")),
                identity_id: IdentityId::from_opaque(id("identity-message")),
            },
            created_at_unix_ms: 1,
            logical_order: 1,
            content: b"hello".to_vec(),
            attachment_ids: Vec::new(),
            reply_to: None,
            relations: Vec::new(),
            crypto_metadata: None,
            delivery_policy: DeliveryPolicy::Durable,
            delivery_state: DeliveryState::Created,
            origin: OriginRef {
                principal_id: Some(PrincipalId::from_opaque(id("principal-message"))),
                endpoint_id: None,
                integration_id: None,
            },
            correlation: CorrelationContext {
                correlation_id: id("correlation-message"),
                causation_id: None,
                idempotency_key: Some("message-memory-key".into()),
            },
            extensions: Vec::new(),
            external_mappings: Vec::new(),
            signature: None,
        }
    }

    #[test]
    fn conversation_and_message_persist_and_deduplicate() {
        let store = MemoryLocalStore::default();
        assert_eq!(
            store.persist_conversation(&conversation()),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.persist_conversation(&conversation()),
            Ok(DurableRecordStatus::Duplicate)
        );
        assert_eq!(
            store.persist_message(&message()),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.persist_message(&message()),
            Ok(DurableRecordStatus::Duplicate)
        );
        let loaded = store
            .message(&scope(), &message().message_id)
            .expect("load message")
            .expect("message exists");
        assert_eq!(loaded.delivery_state, DeliveryState::Persisted);
    }

    #[test]
    fn message_extensions_are_semantic_but_extension_order_is_not() {
        let store = MemoryLocalStore::default();
        store
            .persist_conversation(&conversation())
            .expect("persist conversation");
        let mut first = message();
        first.extensions = vec![
            ucr_model::ProtocolExtension {
                name: "vendor.example.z".to_owned(),
                critical: false,
                payload: b"z".to_vec(),
            },
            ucr_model::ProtocolExtension {
                name: "ucr.example.a".to_owned(),
                critical: false,
                payload: b"a".to_vec(),
            },
        ];
        assert_eq!(
            store.persist_message(&first),
            Ok(DurableRecordStatus::Persisted)
        );

        let mut reordered = first;
        reordered.extensions.reverse();
        assert_eq!(
            store.persist_message(&reordered),
            Ok(DurableRecordStatus::Duplicate)
        );

        let mut changed = reordered;
        changed.extensions[0].payload.push(b'!');
        assert_eq!(
            store.persist_message(&changed),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn conversation_hierarchy_requires_existing_parent_with_valid_kind() {
        let store = MemoryLocalStore::default();
        let root = conversation();
        store.persist_conversation(&root).expect("persist root");

        let topic = ConversationRecord {
            scope: scope(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(id("topic-memory")),
                kind: ConversationKind::Topic,
            },
            parent_conversation_id: Some(root.conversation.conversation_id.clone()),
        };
        assert_eq!(
            store.persist_conversation(&topic),
            Ok(DurableRecordStatus::Persisted)
        );

        let thread = ConversationRecord {
            scope: scope(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(id("thread-memory")),
                kind: ConversationKind::Thread,
            },
            parent_conversation_id: Some(topic.conversation.conversation_id),
        };
        assert_eq!(
            store.persist_conversation(&thread),
            Ok(DurableRecordStatus::Persisted)
        );

        let invalid_thread = ConversationRecord {
            scope: scope(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(id("thread-invalid")),
                kind: ConversationKind::Thread,
            },
            parent_conversation_id: Some(root.conversation.conversation_id),
        };
        assert_eq!(
            store.persist_conversation(&invalid_thread),
            Err(DurableStoreError::InvalidRecord)
        );
    }

    #[test]
    fn message_requires_matching_persisted_conversation() {
        let store = MemoryLocalStore::default();
        assert_eq!(
            store.persist_message(&message()),
            Err(DurableStoreError::InvalidRecord)
        );
        store
            .persist_conversation(&conversation())
            .expect("persist conversation");
        let mut conflicting = message();
        conflicting.content = b"changed".to_vec();
        store.persist_message(&message()).expect("persist message");
        assert_eq!(
            store.persist_message(&conflicting),
            Err(DurableStoreError::Conflict)
        );
    }
}

#[cfg(test)]
mod delivery_tests {
    use ucr_core::{
        ConversationStore, DeliveryStore, DurableRecordStatus, DurableStoreError, MessageStore,
    };
    use ucr_model::{
        DeliveryAttempt, DeliveryEvidence, DeliveryEvidenceKind, DeliveryId, DeliveryState,
        OpaqueId,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }
    fn attempt(id: &str) -> DeliveryAttempt {
        let message = super::message_tests::message();
        DeliveryAttempt {
            delivery_id: DeliveryId::from_opaque(oid(id)),
            scope: message.scope,
            message_id: message.message_id,
            state: DeliveryState::Persisted,
        }
    }
    fn evidence(
        attempt: &DeliveryAttempt,
        kind: DeliveryEvidenceKind,
        order: u64,
    ) -> DeliveryEvidence {
        DeliveryEvidence {
            delivery_id: attempt.delivery_id.clone(),
            scope: attempt.scope.clone(),
            message_id: attempt.message_id.clone(),
            kind,
            logical_order: order,
        }
    }
    fn seeded_store() -> MemoryLocalStore {
        let store = MemoryLocalStore::default();
        store
            .persist_conversation(&super::message_tests::conversation())
            .expect("persist conversation");
        store
            .persist_message(&super::message_tests::message())
            .expect("persist message");
        store
    }

    #[test]
    fn pending_index_is_sorted_and_bounded_under_a_larger_backlog() {
        let store = seeded_store();
        let scope = attempt("pending-000").scope;
        for n in (0..260).rev() {
            let item = attempt(&format!("pending-{n:03}"));
            store
                .create_delivery_attempt(
                    &item,
                    &evidence(&item, DeliveryEvidenceKind::PersistedLocal, 1),
                )
                .expect("persist delivery attempt");
            store
                .transition_delivery(
                    &scope,
                    &item.delivery_id,
                    DeliveryState::Persisted,
                    DeliveryState::Encrypted,
                    None,
                )
                .expect("encrypt");
            store
                .transition_delivery(
                    &scope,
                    &item.delivery_id,
                    DeliveryState::Encrypted,
                    DeliveryState::Queued,
                    None,
                )
                .expect("queue");
        }
        let pending = store
            .pending_delivery_attempts(&scope, 256)
            .expect("bounded pending index");
        assert_eq!(pending.len(), 256);
        assert_eq!(pending[0].delivery_id, attempt("pending-000").delivery_id);
        assert_eq!(pending[255].delivery_id, attempt("pending-255").delivery_id);
        let first = store
            .pending_delivery_attempts(&scope, 1)
            .expect("single pending entry");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].delivery_id, attempt("pending-000").delivery_id);
        let mut other_namespace = scope.clone();
        let different_namespace = ucr_model::NamespaceId::from_opaque(oid("other-namespace"));
        other_namespace.namespace_id = Some(different_namespace);
        assert!(
            store
                .pending_delivery_attempts(&other_namespace, 256)
                .expect("isolate namespace")
                .is_empty()
        );
        assert_eq!(
            store.pending_delivery_attempts(&scope, 0),
            Err(DurableStoreError::InvalidRecord)
        );
        assert_eq!(
            store.pending_delivery_attempts(&scope, 257),
            Err(DurableStoreError::InvalidRecord)
        );
    }

    #[test]
    fn delivery_attempt_starts_with_persisted_local_evidence() {
        let store = seeded_store();
        let attempt = attempt("delivery-a");
        let evidence = evidence(&attempt, DeliveryEvidenceKind::PersistedLocal, 1);
        assert_eq!(
            store.create_delivery_attempt(&attempt, &evidence),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.create_delivery_attempt(&attempt, &evidence),
            Ok(DurableRecordStatus::Duplicate)
        );
    }

    #[test]
    fn relay_evidence_does_not_inflate_delivery_state() {
        let store = seeded_store();
        let attempt = attempt("delivery-relay");
        store
            .create_delivery_attempt(
                &attempt,
                &evidence(&attempt, DeliveryEvidenceKind::PersistedLocal, 1),
            )
            .expect("create attempt");
        assert_eq!(
            store.record_delivery_evidence(&evidence(
                &attempt,
                DeliveryEvidenceKind::ReplicatedToRelay,
                2,
            )),
            Ok(DurableRecordStatus::Persisted)
        );
        let loaded = store
            .delivery_attempt(&attempt.scope, &attempt.delivery_id)
            .expect("load attempt")
            .expect("attempt exists");
        assert_eq!(loaded.state, DeliveryState::Persisted);
    }

    #[test]
    fn proof_required_transitions_fail_closed_without_matching_evidence() {
        let store = seeded_store();
        let attempt = attempt("delivery-proof");
        store
            .create_delivery_attempt(
                &attempt,
                &evidence(&attempt, DeliveryEvidenceKind::PersistedLocal, 1),
            )
            .expect("create attempt");
        for (expected, next) in [
            (DeliveryState::Persisted, DeliveryState::Encrypted),
            (DeliveryState::Encrypted, DeliveryState::Queued),
            (DeliveryState::Queued, DeliveryState::RoutePlanned),
            (DeliveryState::RoutePlanned, DeliveryState::InFlight),
        ] {
            store
                .transition_delivery(&attempt.scope, &attempt.delivery_id, expected, next, None)
                .expect("advance local state");
        }
        assert_eq!(
            store.transition_delivery(
                &attempt.scope,
                &attempt.delivery_id,
                DeliveryState::InFlight,
                DeliveryState::Acknowledged,
                None,
            ),
            Err(DurableStoreError::InvalidRecord)
        );
    }

    #[test]
    fn evidence_order_is_monotonic_and_conflicting_order_fails() {
        let store = seeded_store();
        let attempt = attempt("delivery-order");
        store
            .create_delivery_attempt(
                &attempt,
                &evidence(&attempt, DeliveryEvidenceKind::PersistedLocal, 10),
            )
            .expect("create attempt");
        assert_eq!(
            store.record_delivery_evidence(&evidence(
                &attempt,
                DeliveryEvidenceKind::ReplicatedToRelay,
                9,
            )),
            Err(DurableStoreError::Conflict)
        );
        let relay = evidence(&attempt, DeliveryEvidenceKind::ReplicatedToRelay, 11);
        assert_eq!(
            store.record_delivery_evidence(&relay),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.record_delivery_evidence(&relay),
            Ok(DurableRecordStatus::Duplicate)
        );
    }
}

#[cfg(test)]
mod sync_tests {
    use ucr_core::{DurableRecordStatus, DurableStoreError, SyncStore};
    use ucr_model::{
        ConversationId, EndpointId, OpaqueId, SessionId, SyncCheckpoint, SyncLinkKind, SyncMode,
        SyncSelection, SyncSession, SyncState, TenantId, TenantScope,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn session() -> SyncSession {
        SyncSession {
            session_id: SessionId::from_opaque(oid("sync-memory")),
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(oid("tenant-sync")),
                namespace_id: None,
            },
            source_endpoint_id: EndpointId::from_opaque(oid("endpoint-local")),
            target_endpoint_id: EndpointId::from_opaque(oid("endpoint-remote")),
            link_kind: SyncLinkKind::DeviceDevice,
            selection: SyncSelection {
                mode: SyncMode::Partial,
                conversation_ids: vec![
                    ConversationId::from_opaque(oid("conversation-b")),
                    ConversationId::from_opaque(oid("conversation-a")),
                ],
            },
            state: SyncState::Prepared,
        }
    }

    fn checkpoint(session: &SyncSession, generation: u64, applied_items: u64) -> SyncCheckpoint {
        SyncCheckpoint {
            session_id: session.session_id.clone(),
            scope: session.scope.clone(),
            generation,
            resume_token: format!("resume-{generation}").into_bytes(),
            applied_items,
        }
    }

    #[test]
    fn sync_session_is_canonical_and_idempotent() {
        let store = MemoryLocalStore::default();
        let session = session();
        assert_eq!(
            store.create_sync_session(&session),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.create_sync_session(&session),
            Ok(DurableRecordStatus::Duplicate)
        );
        let loaded = store
            .sync_session(&session.scope, &session.session_id)
            .expect("load session")
            .expect("session exists");
        assert_eq!(
            loaded.selection.conversation_ids[0].as_opaque().as_str(),
            "conversation-a"
        );
    }

    #[test]
    fn sync_checkpoint_and_pause_resume_are_durable_semantics() {
        let store = MemoryLocalStore::default();
        let session = session();
        store.create_sync_session(&session).expect("create session");
        store
            .transition_sync(
                &session.scope,
                &session.session_id,
                SyncState::Prepared,
                SyncState::Active,
            )
            .expect("activate");
        let mut active = store
            .sync_session(&session.scope, &session.session_id)
            .expect("load")
            .expect("exists");
        let first = checkpoint(&active, 1, 3);
        assert_eq!(
            store.record_sync_checkpoint(&first),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.record_sync_checkpoint(&first),
            Ok(DurableRecordStatus::Duplicate)
        );
        store
            .transition_sync(
                &session.scope,
                &session.session_id,
                SyncState::Active,
                SyncState::Paused,
            )
            .expect("pause");
        active.state = SyncState::Paused;
        let second = checkpoint(&active, 2, 7);
        assert_eq!(
            store.record_sync_checkpoint(&second),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.latest_sync_checkpoint(&session.scope, &session.session_id),
            Ok(Some(second))
        );
        assert_eq!(
            store.transition_sync(
                &session.scope,
                &session.session_id,
                SyncState::Paused,
                SyncState::Active,
            ),
            Ok(DurableRecordStatus::Persisted)
        );
    }

    #[test]
    fn stale_checkpoint_and_terminal_reopen_fail_closed() {
        let store = MemoryLocalStore::default();
        let session = session();
        store.create_sync_session(&session).expect("create session");
        store
            .transition_sync(
                &session.scope,
                &session.session_id,
                SyncState::Prepared,
                SyncState::Active,
            )
            .expect("activate");
        let mut active = store
            .sync_session(&session.scope, &session.session_id)
            .expect("load")
            .expect("exists");
        let first = checkpoint(&active, 1, 5);
        store.record_sync_checkpoint(&first).expect("checkpoint");
        let stale = checkpoint(&active, 3, 6);
        assert_eq!(
            store.record_sync_checkpoint(&stale),
            Err(DurableStoreError::Conflict)
        );
        store
            .transition_sync(
                &session.scope,
                &session.session_id,
                SyncState::Active,
                SyncState::Completed,
            )
            .expect("complete");
        active.state = SyncState::Completed;
        assert_eq!(
            store.transition_sync(
                &session.scope,
                &session.session_id,
                SyncState::Completed,
                SyncState::Active,
            ),
            Err(DurableStoreError::Conflict)
        );
    }
}

#[cfg(test)]
mod anti_entropy_tests {
    use ucr_core::{
        AntiEntropyStore, DurableStoreError, EventAppendStatus, EventJournalStore, SyncStore,
    };
    use ucr_model::{
        ActorId, ActorKind, ActorRef, CorrelationContext, DeviceId, DeviceRef, EndpointId,
        EventEnvelope, EventFingerprint, EventFingerprintAlgorithm, EventId, EventReplicaState,
        EventSummary, IdentityId, OpaqueId, ProtocolExtension, ProtocolVersion, SessionId,
        SyncLinkKind, SyncMode, SyncSelection, SyncSession, SyncState, TenantId, TenantScope,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-a")),
            namespace_id: None,
        }
    }

    fn session(id: &str, target: &str, mode: SyncMode) -> SyncSession {
        SyncSession {
            session_id: SessionId::from_opaque(oid(id)),
            scope: scope(),
            source_endpoint_id: EndpointId::from_opaque(oid("endpoint-source")),
            target_endpoint_id: EndpointId::from_opaque(oid(target)),
            link_kind: SyncLinkKind::DeviceDevice,
            selection: SyncSelection {
                mode,
                conversation_ids: if mode == SyncMode::Partial {
                    vec![ucr_model::ConversationId::from_opaque(oid(
                        "conversation-a",
                    ))]
                } else {
                    Vec::new()
                },
            },
            state: SyncState::Prepared,
        }
    }

    fn activate(store: &MemoryLocalStore, session: &SyncSession) {
        store.create_sync_session(session).expect("create session");
        store
            .transition_sync(
                &session.scope,
                &session.session_id,
                SyncState::Prepared,
                SyncState::Active,
            )
            .expect("activate session");
    }

    fn event(id: &str, payload: &[u8]) -> EventEnvelope {
        EventEnvelope {
            event_id: EventId::from_opaque(oid(id)),
            scope: scope(),
            event_type: "ucr.test.event".to_owned(),
            payload: payload.to_vec(),
            actor: ActorRef {
                actor_id: ActorId::from_opaque(oid("actor-a")),
                kind: ActorKind::System,
                on_behalf_of: None,
            },
            source_device: DeviceRef {
                device_id: DeviceId::from_opaque(oid("device-a")),
                identity_id: IdentityId::from_opaque(oid("identity-a")),
            },
            wall_time_unix_ms: 1,
            logical_order: 1,
            correlation: CorrelationContext {
                correlation_id: oid("correlation-a"),
                causation_id: None,
                idempotency_key: None,
            },
            schema_version: ProtocolVersion::new(1, 0),
            integrity_metadata: Vec::new(),
            extensions: Vec::new(),
        }
    }

    #[test]
    fn snapshot_resume_does_not_lose_events_added_during_pass() {
        let store = MemoryLocalStore::default();
        let sync = session("sync-a", "endpoint-target", SyncMode::Full);
        activate(&store, &sync);
        store
            .append_event(&event("event-a", b"a"))
            .expect("event a");
        store
            .append_event(&event("event-b", b"b"))
            .expect("event b");

        let first = store
            .anti_entropy_summary_page(&sync.scope, &sync.session_id, None, 1)
            .expect("first page");
        assert_eq!(first.summaries.len(), 1);
        assert_eq!(first.summaries[0].event_id.as_opaque().as_str(), "event-a");
        let cursor = first.next_cursor.expect("resume cursor");

        store
            .append_event(&event("event-c", b"c"))
            .expect("event c");
        let resumed = store
            .anti_entropy_summary_page(&sync.scope, &sync.session_id, Some(&cursor), 8)
            .expect("resumed page");
        assert_eq!(resumed.summaries.len(), 1);
        assert_eq!(
            resumed.summaries[0].event_id.as_opaque().as_str(),
            "event-b"
        );
        assert!(resumed.next_cursor.is_none());

        let next_pass = store
            .anti_entropy_summary_page(&sync.scope, &sync.session_id, None, 8)
            .expect("next pass");
        assert_eq!(next_pass.summaries.len(), 3);
        assert_eq!(
            next_pass.summaries[2].event_id.as_opaque().as_str(),
            "event-c"
        );
    }

    #[test]
    fn cursor_is_bound_to_exact_session_and_direction() {
        let store = MemoryLocalStore::default();
        let first = session("sync-a", "endpoint-target-a", SyncMode::Full);
        let second = session("sync-b", "endpoint-target-b", SyncMode::Full);
        activate(&store, &first);
        activate(&store, &second);
        store
            .append_event(&event("event-a", b"a"))
            .expect("event a");
        store
            .append_event(&event("event-b", b"b"))
            .expect("event b");
        let cursor = store
            .anti_entropy_summary_page(&first.scope, &first.session_id, None, 1)
            .expect("first page")
            .next_cursor
            .expect("cursor");
        assert_eq!(
            store.anti_entropy_summary_page(&second.scope, &second.session_id, Some(&cursor), 1),
            Err(DurableStoreError::InvalidRecord)
        );
        let oversized = vec![
            EventSummary {
                event_id: EventId::from_opaque(oid("event-summary")),
                fingerprint: EventFingerprint {
                    algorithm: EventFingerprintAlgorithm::Sha256V1,
                    digest: [0; 32],
                },
            };
            ucr_protocol::MAX_ANTI_ENTROPY_PAGE_ITEMS + 1
        ];
        assert_eq!(
            store.classify_event_summaries(&first.scope, &first.session_id, &oversized),
            Err(DurableStoreError::InvalidRecord)
        );
    }

    #[test]
    fn reconciliation_distinguishes_missing_matching_and_damaged_without_overwrite() {
        let source = MemoryLocalStore::default();
        let target = MemoryLocalStore::default();
        let sync = session("sync-a", "endpoint-target", SyncMode::Full);
        activate(&source, &sync);
        activate(&target, &sync);
        let matching = event("event-a", b"same");
        let damaged_source = event("event-b", b"source");
        let missing = event("event-c", b"missing");
        for value in [&matching, &damaged_source, &missing] {
            source.append_event(value).expect("source event");
        }
        target.append_event(&matching).expect("matching local");
        target
            .append_event(&event("event-b", b"different-local"))
            .expect("damaged local");

        let page = source
            .anti_entropy_summary_page(&sync.scope, &sync.session_id, None, 8)
            .expect("source summaries");
        let states = target
            .classify_event_summaries(&sync.scope, &sync.session_id, &page.summaries)
            .expect("classification");
        assert_eq!(states[0].state, EventReplicaState::Matching);
        assert_eq!(states[1].state, EventReplicaState::Damaged);
        assert_eq!(states[2].state, EventReplicaState::Missing);
        assert_eq!(
            target.reconcile_event(&sync.scope, &sync.session_id, &matching),
            Ok(EventAppendStatus::Duplicate)
        );
        assert_eq!(
            target.reconcile_event(&sync.scope, &sync.session_id, &damaged_source),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            target.reconcile_event(&sync.scope, &sync.session_id, &missing),
            Ok(EventAppendStatus::Appended)
        );
    }

    #[test]
    fn partial_event_reconciliation_and_extension_order_fail_or_deduplicate_canonically() {
        let partial_store = MemoryLocalStore::default();
        let partial = session("sync-partial", "endpoint-target", SyncMode::Partial);
        activate(&partial_store, &partial);
        assert_eq!(
            partial_store.anti_entropy_summary_page(&partial.scope, &partial.session_id, None, 1),
            Err(DurableStoreError::InvalidRecord)
        );

        let store = MemoryLocalStore::default();
        let mut original = event("event-ext", b"payload");
        original.extensions = vec![
            ProtocolExtension {
                name: "vendor.example.z".to_owned(),
                critical: false,
                payload: b"z".to_vec(),
            },
            ProtocolExtension {
                name: "ucr.example.a".to_owned(),
                critical: true,
                payload: b"a".to_vec(),
            },
        ];
        let mut reordered = original.clone();
        reordered.extensions.reverse();
        assert_eq!(
            store.append_event(&original),
            Ok(EventAppendStatus::Appended)
        );
        assert_eq!(
            store.append_event(&reordered),
            Ok(EventAppendStatus::Duplicate)
        );
    }
}

#[cfg(test)]
mod device_lifecycle_tests {
    use ucr_core::{DeviceLifecycleStore, DurableStoreError, TrustedSigningKeyStore};
    use ucr_crypto::{TrustedKeyResolutionError, TrustedSigningKeyResolver};
    use ucr_model::{
        DeviceDescriptor, DeviceId, DeviceLifecycleState, IdentityId, KeyId, KeyPurpose,
        NamespaceId, OpaqueId, PublicKeyDescriptor, TenantId, TenantScope, TrustedSigningKeyState,
    };
    use ucr_protocol::{ALGORITHM_VERSION, KEY_FORMAT_VERSION, SIGNATURE_ALGORITHM_ID};

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-device")),
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-device"))),
        }
    }

    fn device(state: DeviceLifecycleState) -> DeviceDescriptor {
        DeviceDescriptor {
            device_id: DeviceId::from_opaque(oid("device-a")),
            identity_id: IdentityId::from_opaque(oid("identity-a")),
            state,
        }
    }

    fn key(id: &str, byte: u8) -> PublicKeyDescriptor {
        PublicKeyDescriptor {
            key_id: KeyId::from_opaque(oid(id)),
            device_id: DeviceId::from_opaque(oid("device-a")),
            purpose: KeyPurpose::Signing,
            algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ALGORITHM_VERSION,
            key_format_version: KEY_FORMAT_VERSION,
            public_key: vec![byte; 32],
        }
    }

    #[test]
    fn device_revocation_atomically_revokes_key_and_cannot_be_reactivated() {
        let store = MemoryLocalStore::default();
        let scope = scope();
        let active = device(DeviceLifecycleState::Active);
        let first = key("key-a", 9);
        store.register_device(&scope, &active).expect("register");
        store
            .provision_trusted_signing_key(&scope, &first)
            .expect("provision key");
        assert_eq!(
            store.resolve_active_signing_key(
                &scope,
                &active.device_id,
                Some(&active.identity_id),
                &first.key_id,
            ),
            Ok(first.clone())
        );

        let wrong_identity = IdentityId::from_opaque(oid("identity-other"));
        assert_eq!(
            store.revoke_device(&scope, &active.device_id, &wrong_identity),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            store.revoke_device(&scope, &active.device_id, &active.identity_id),
            Ok(())
        );
        assert_eq!(
            store.revoke_device(&scope, &active.device_id, &active.identity_id),
            Ok(())
        );
        let revoked = store
            .device(&scope, &active.device_id)
            .expect("device lookup")
            .expect("device exists");
        assert_eq!(revoked.state, DeviceLifecycleState::Revoked);
        assert_eq!(
            store.active_trusted_signing_key(&scope, &active.device_id),
            Ok(None)
        );
        assert_eq!(
            store
                .trusted_signing_key(&scope, &first.key_id)
                .expect("key lookup")
                .expect("key exists")
                .state,
            TrustedSigningKeyState::Revoked
        );
        assert_eq!(
            store.resolve_active_signing_key(
                &scope,
                &active.device_id,
                Some(&active.identity_id),
                &first.key_id,
            ),
            Err(TrustedKeyResolutionError::NotTrusted)
        );
        assert_eq!(
            store.provision_trusted_signing_key(&scope, &key("key-b", 10)),
            Err(DurableStoreError::PermissionDenied)
        );
        assert_eq!(
            store.register_device(&scope, &active),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn protected_key_access_requires_active_device_and_exact_identity_binding() {
        let store = MemoryLocalStore::default();
        let scope = scope();
        let recovering = device(DeviceLifecycleState::ReverificationRequired);
        let first = key("key-recovering", 11);
        store
            .register_device(&scope, &recovering)
            .expect("register recovering device");
        assert_eq!(
            store.provision_trusted_signing_key(&scope, &first),
            Err(DurableStoreError::PermissionDenied)
        );

        let other_scope = TenantScope {
            tenant_id: scope.tenant_id,
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-active"))),
        };
        let active = device(DeviceLifecycleState::Active);
        store
            .register_device(&other_scope, &active)
            .expect("register active device");
        let active_key = key("key-active", 12);
        store
            .provision_trusted_signing_key(&other_scope, &active_key)
            .expect("active device gets key");
        let wrong_identity = IdentityId::from_opaque(oid("identity-wrong"));
        assert_eq!(
            store.resolve_active_signing_key(
                &other_scope,
                &active.device_id,
                Some(&wrong_identity),
                &active_key.key_id,
            ),
            Err(TrustedKeyResolutionError::NotTrusted)
        );
        assert_eq!(
            store.resolve_active_signing_key(
                &other_scope,
                &active.device_id,
                Some(&active.identity_id),
                &active_key.key_id,
            ),
            Ok(active_key)
        );
    }
}

#[cfg(test)]
mod trusted_signing_key_tests {
    use ucr_core::{DeviceLifecycleStore, DurableStoreError, TrustedSigningKeyStore};
    use ucr_crypto::{
        AgreementKeyPair, MessageSignatureVerificationError, SessionRole, SigningKeyMaterial,
        TranscriptBinding, TrustedKeyResolutionError, TrustedMessageSignatureError,
        TrustedSessionError, TrustedSessionHandshakeInput, TrustedSigningKeyResolver,
        begin_session_with_trusted_peer, verify_message_signature_with_trust,
    };
    use ucr_model::{
        ActorId, ActorKind, ActorRef, ConversationId, ConversationKind, ConversationRef,
        CorrelationContext, CryptoSuite, DeliveryPolicy, DeliveryState, DeviceDescriptor, DeviceId,
        DeviceLifecycleState, DeviceRef, IdentityId, KeyId, KeyPurpose, MessageEnvelope, MessageId,
        MessageSignature, NamespaceId, OpaqueId, OriginRef, PrincipalId, PublicKeyDescriptor,
        TenantId, TenantScope, TrustedSigningKeyState,
    };
    use ucr_protocol::{
        ALGORITHM_VERSION, KEY_FORMAT_VERSION, SIGNATURE_ALGORITHM_ID, message_signing_binding,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope(tenant: &str, namespace: Option<&str>) -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid(tenant)),
            namespace_id: namespace.map(|value| NamespaceId::from_opaque(oid(value))),
        }
    }

    fn descriptor(key: &str, device: &str, byte: u8) -> PublicKeyDescriptor {
        PublicKeyDescriptor {
            key_id: KeyId::from_opaque(oid(key)),
            device_id: DeviceId::from_opaque(oid(device)),
            purpose: KeyPurpose::Signing,
            algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ALGORITHM_VERSION,
            key_format_version: KEY_FORMAT_VERSION,
            public_key: vec![byte; 32],
        }
    }

    fn register_active_device(
        store: &MemoryLocalStore,
        scope: &TenantScope,
        device_id: &DeviceId,
        identity: &str,
    ) {
        store
            .register_device(
                scope,
                &DeviceDescriptor {
                    device_id: device_id.clone(),
                    identity_id: IdentityId::from_opaque(oid(identity)),
                    state: DeviceLifecycleState::Active,
                },
            )
            .expect("register active device");
    }

    #[test]
    fn trusted_signing_key_lifecycle_is_atomic_idempotent_and_irreversible() {
        let store = MemoryLocalStore::default();
        let scope = scope("tenant-a", Some("namespace-a"));
        let first = descriptor("key-a", "device-a", 1);
        let second = descriptor("key-b", "device-a", 2);
        register_active_device(&store, &scope, &first.device_id, "identity-a");

        assert_eq!(store.provision_trusted_signing_key(&scope, &first), Ok(()));
        assert_eq!(store.provision_trusted_signing_key(&scope, &first), Ok(()));
        assert_eq!(
            store.active_trusted_signing_key(&scope, &first.device_id),
            Ok(Some(first.clone()))
        );

        let mut conflicting = first.clone();
        conflicting.public_key[0] ^= 1;
        assert_eq!(
            store.provision_trusted_signing_key(&scope, &conflicting),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            store.provision_trusted_signing_key(&scope, &second),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            store.rotate_trusted_signing_key(
                &scope,
                &first.device_id,
                &KeyId::from_opaque(oid("wrong-current")),
                &second,
            ),
            Err(DurableStoreError::Conflict)
        );

        assert_eq!(
            store.rotate_trusted_signing_key(&scope, &first.device_id, &first.key_id, &second),
            Ok(())
        );
        assert_eq!(
            store.rotate_trusted_signing_key(&scope, &first.device_id, &first.key_id, &second),
            Ok(())
        );
        assert_eq!(
            store
                .trusted_signing_key(&scope, &first.key_id)
                .expect("old record")
                .expect("old key")
                .state,
            TrustedSigningKeyState::Revoked
        );
        assert_eq!(
            store.resolve_active_signing_key(&scope, &first.device_id, None, &first.key_id),
            Err(TrustedKeyResolutionError::NotTrusted)
        );
        assert_eq!(
            store.resolve_active_signing_key(&scope, &second.device_id, None, &second.key_id),
            Ok(second.clone())
        );

        assert_eq!(
            store.revoke_trusted_signing_key(&scope, &second.device_id, &second.key_id),
            Ok(())
        );
        assert_eq!(
            store.revoke_trusted_signing_key(&scope, &second.device_id, &second.key_id),
            Ok(())
        );
        assert_eq!(
            store.resolve_active_signing_key(&scope, &second.device_id, None, &second.key_id),
            Err(TrustedKeyResolutionError::NotTrusted)
        );
        assert_eq!(
            store.provision_trusted_signing_key(&scope, &first),
            Err(DurableStoreError::Conflict)
        );
    }

    #[test]
    fn trusted_signing_keys_are_exact_scope_and_device_bound() {
        let store = MemoryLocalStore::default();
        let scope_a = scope("tenant-a", Some("namespace-a"));
        let scope_b = scope("tenant-b", Some("namespace-a"));
        let key_a = descriptor("shared-key-id", "device-a", 3);
        let key_b = descriptor("shared-key-id", "device-a", 4);
        register_active_device(&store, &scope_a, &key_a.device_id, "identity-a");
        register_active_device(&store, &scope_b, &key_b.device_id, "identity-b");

        store
            .provision_trusted_signing_key(&scope_a, &key_a)
            .expect("scope a provision");
        assert_eq!(
            store.resolve_active_signing_key(&scope_b, &key_a.device_id, None, &key_a.key_id),
            Err(TrustedKeyResolutionError::NotTrusted)
        );
        assert_eq!(
            store.active_trusted_signing_key(&scope_b, &key_a.device_id),
            Ok(None)
        );
        assert_eq!(
            store.provision_trusted_signing_key(&scope_b, &key_b),
            Ok(())
        );
        assert_eq!(
            store.resolve_active_signing_key(&scope_b, &key_b.device_id, None, &key_b.key_id),
            Ok(key_b)
        );
        assert_eq!(
            store.resolve_active_signing_key(
                &scope_a,
                &DeviceId::from_opaque(oid("device-other")),
                None,
                &key_a.key_id,
            ),
            Err(TrustedKeyResolutionError::NotTrusted)
        );
    }

    fn signed_message(
        signer: &SigningKeyMaterial,
        descriptor: &PublicKeyDescriptor,
        scope: &TenantScope,
    ) -> MessageEnvelope {
        let mut message = MessageEnvelope {
            message_id: MessageId::from_opaque(oid("message-trusted")),
            scope: scope.clone(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(oid("conversation-trusted")),
                kind: ConversationKind::Direct,
            },
            author: ActorRef {
                actor_id: ActorId::from_opaque(oid("actor-trusted")),
                kind: ActorKind::Person,
                on_behalf_of: None,
            },
            author_device: DeviceRef {
                device_id: descriptor.device_id.clone(),
                identity_id: IdentityId::from_opaque(oid("identity-trusted")),
            },
            created_at_unix_ms: 1,
            logical_order: 1,
            content: b"trusted message".to_vec(),
            attachment_ids: Vec::new(),
            reply_to: None,
            relations: Vec::new(),
            crypto_metadata: None,
            delivery_policy: DeliveryPolicy::Durable,
            delivery_state: DeliveryState::Created,
            origin: OriginRef {
                principal_id: Some(PrincipalId::from_opaque(oid("principal-trusted"))),
                endpoint_id: None,
                integration_id: None,
            },
            correlation: CorrelationContext {
                correlation_id: oid("correlation-trusted"),
                causation_id: None,
                idempotency_key: None,
            },
            extensions: Vec::new(),
            external_mappings: Vec::new(),
            signature: None,
        };
        let binding = message_signing_binding(&message).expect("message binding");
        let signature = signer.sign_message_binding(&binding);
        message.signature = Some(MessageSignature {
            key_id: descriptor.key_id.clone(),
            algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ALGORITHM_VERSION,
            signature: signature.0.to_vec(),
        });
        message
    }

    #[test]
    fn active_trust_controls_message_verification_and_revocation_denies_same_signature() {
        let store = MemoryLocalStore::default();
        let scope = scope("tenant-runtime", None);
        let signer = SigningKeyMaterial::generate().expect("signing key");
        let descriptor = PublicKeyDescriptor {
            key_id: KeyId::from_opaque(oid("runtime-key")),
            device_id: DeviceId::from_opaque(oid("runtime-device")),
            purpose: KeyPurpose::Signing,
            algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ALGORITHM_VERSION,
            key_format_version: KEY_FORMAT_VERSION,
            public_key: signer.verifying_key().0.to_vec(),
        };
        register_active_device(&store, &scope, &descriptor.device_id, "identity-trusted");
        store
            .provision_trusted_signing_key(&scope, &descriptor)
            .expect("provision trust");
        let message = signed_message(&signer, &descriptor, &scope);
        assert_eq!(
            verify_message_signature_with_trust(&message, &store),
            Ok(())
        );

        let mut rebound_identity = message.clone();
        rebound_identity.author_device.identity_id = IdentityId::from_opaque(oid("identity-other"));
        let rebound_binding = message_signing_binding(&rebound_identity).expect("rebound binding");
        rebound_identity
            .signature
            .as_mut()
            .expect("signature")
            .signature = signer.sign_message_binding(&rebound_binding).0.to_vec();
        assert_eq!(
            verify_message_signature_with_trust(&rebound_identity, &store),
            Err(TrustedMessageSignatureError::Trust(
                TrustedKeyResolutionError::NotTrusted
            ))
        );

        let mut tampered = message.clone();
        tampered.content.push(b'!');
        assert_eq!(
            verify_message_signature_with_trust(&tampered, &store),
            Err(TrustedMessageSignatureError::Verification(
                MessageSignatureVerificationError::InvalidSignature
            ))
        );

        store
            .revoke_trusted_signing_key(&scope, &descriptor.device_id, &descriptor.key_id)
            .expect("revoke trust");
        assert_eq!(
            verify_message_signature_with_trust(&message, &store),
            Err(TrustedMessageSignatureError::Trust(
                TrustedKeyResolutionError::NotTrusted
            ))
        );
    }

    #[test]
    fn active_trust_controls_handshake_and_peer_claim_cannot_self_provision() {
        let store = MemoryLocalStore::default();
        let scope = scope("tenant-handshake", None);
        let signer = SigningKeyMaterial::generate().expect("signing key");
        let descriptor = PublicKeyDescriptor {
            key_id: KeyId::from_opaque(oid("handshake-key")),
            device_id: DeviceId::from_opaque(oid("handshake-device")),
            purpose: KeyPurpose::Signing,
            algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ALGORITHM_VERSION,
            key_format_version: KEY_FORMAT_VERSION,
            public_key: signer.verifying_key().0.to_vec(),
        };
        register_active_device(&store, &scope, &descriptor.device_id, "identity-handshake");
        store
            .provision_trusted_signing_key(&scope, &descriptor)
            .expect("provision trust");

        let local = AgreementKeyPair::generate().expect("local agreement");
        let peer = AgreementKeyPair::generate().expect("peer agreement");
        let binding = TranscriptBinding::from_bytes([11_u8; 32]);
        let input = TrustedSessionHandshakeInput {
            scope: scope.clone(),
            suite: CryptoSuite::UcrV1,
            role: SessionRole::Initiator,
            peer_agreement: peer.public_key(),
            initiator_public: local.public_key(),
            responder_public: peer.public_key(),
            peer_signing_descriptor: descriptor.clone(),
            peer_signature: signer.sign_transcript(&binding),
            binding,
        };
        assert!(begin_session_with_trusted_peer(local, &input, &store, &store).is_ok());

        let local_claim = AgreementKeyPair::generate().expect("local claim agreement");
        let peer_claim = AgreementKeyPair::generate().expect("peer claim agreement");
        let claim_binding = TranscriptBinding::from_bytes([12_u8; 32]);
        let mut false_claim = descriptor.clone();
        false_claim.public_key[0] ^= 1;
        let false_input = TrustedSessionHandshakeInput {
            scope: scope.clone(),
            suite: CryptoSuite::UcrV1,
            role: SessionRole::Initiator,
            peer_agreement: peer_claim.public_key(),
            initiator_public: local_claim.public_key(),
            responder_public: peer_claim.public_key(),
            peer_signing_descriptor: false_claim,
            peer_signature: signer.sign_transcript(&claim_binding),
            binding: claim_binding,
        };
        assert_eq!(
            begin_session_with_trusted_peer(local_claim, &false_input, &store, &store)
                .expect_err("peer claim must not self-provision"),
            TrustedSessionError::Trust(TrustedKeyResolutionError::NotTrusted)
        );

        store
            .revoke_trusted_signing_key(&scope, &descriptor.device_id, &descriptor.key_id)
            .expect("revoke trust");
        let local_revoked = AgreementKeyPair::generate().expect("local revoked agreement");
        let peer_revoked = AgreementKeyPair::generate().expect("peer revoked agreement");
        let revoked_binding = TranscriptBinding::from_bytes([13_u8; 32]);
        let revoked_input = TrustedSessionHandshakeInput {
            scope,
            suite: CryptoSuite::UcrV1,
            role: SessionRole::Initiator,
            peer_agreement: peer_revoked.public_key(),
            initiator_public: local_revoked.public_key(),
            responder_public: peer_revoked.public_key(),
            peer_signing_descriptor: descriptor,
            peer_signature: signer.sign_transcript(&revoked_binding),
            binding: revoked_binding,
        };
        assert_eq!(
            begin_session_with_trusted_peer(local_revoked, &revoked_input, &store, &store)
                .expect_err("revoked key must not authenticate"),
            TrustedSessionError::Trust(TrustedKeyResolutionError::NotTrusted)
        );
    }

    #[test]
    fn malformed_or_non_signing_descriptors_never_enter_trust_state() {
        let store = MemoryLocalStore::default();
        let scope = scope("tenant-a", None);
        let mut agreement = descriptor("key-agreement", "device-a", 5);
        agreement.purpose = KeyPurpose::KeyAgreement;
        assert_eq!(
            store.provision_trusted_signing_key(&scope, &agreement),
            Err(DurableStoreError::InvalidRecord)
        );

        let mut malformed = descriptor("key-short", "device-a", 6);
        malformed.public_key.pop();
        assert_eq!(
            store.provision_trusted_signing_key(&scope, &malformed),
            Err(DurableStoreError::InvalidRecord)
        );
    }
}

#[cfg(test)]
mod permission_enforcement_tests {
    use ucr_core::{
        AuthorizedDurableRuntime, AuthorizedMutationError, AuthorizedTrustedSigningKeyMutations,
        CommunicationIntentStore, ConversationStore, DeviceLifecycleStore, DurableRecordStatus,
        DurableStoreError, ExternalIdentityBindingStore, IdentityStore, MessageStore,
        PermissionGrantStore, TrustedSigningKeyStore,
    };
    use ucr_model::{
        DeviceDescriptor, DeviceId, DeviceLifecycleState, ExternalIdentityBinding,
        IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord, IntegrationId, KeyId,
        KeyPurpose, NamespaceId, OpaqueId, PermissionGrant, PermissionScope, PrincipalId,
        PrincipalKind, PrincipalRef, PublicKeyDescriptor, ScopedPrincipal, TenantId, TenantScope,
    };
    use ucr_protocol::{
        ALGORITHM_VERSION, COMMUNICATION_INTENT_READ_PERMISSION,
        COMMUNICATION_INTENT_WRITE_PERMISSION, CONVERSATION_READ_PERMISSION,
        CONVERSATION_WRITE_PERMISSION, CanonicalError, CanonicalErrorCode, DEVICE_READ_PERMISSION,
        DEVICE_REGISTER_PERMISSION, DEVICE_REVOKE_PERMISSION,
        EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION, EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
        IDENTITY_CREATE_PERMISSION, IDENTITY_READ_PERMISSION, KEY_FORMAT_VERSION,
        MESSAGE_READ_PERMISSION, MESSAGE_WRITE_PERMISSION, PERMISSION_GRANT_CREATE_PERMISSION,
        PERMISSION_GRANT_READ_PERMISSION, PERMISSION_GRANT_REVOKE_PERMISSION,
        SIGNATURE_ALGORITHM_ID, TRUSTED_SIGNING_KEY_PROVISION_PERMISSION,
        TRUSTED_SIGNING_KEY_REVOKE_PERMISSION, TRUSTED_SIGNING_KEY_ROTATE_PERMISSION,
        canonical_communication_intent,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope(tenant: &str, namespace: Option<&str>) -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid(tenant)),
            namespace_id: namespace.map(|value| NamespaceId::from_opaque(oid(value))),
        }
    }

    fn subject(tenant: &str, namespace: Option<&str>) -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope(tenant, namespace),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid("principal-a")),
                kind: PrincipalKind::Person,
            },
        }
    }

    fn descriptor(key: &str, device: &str, byte: u8) -> PublicKeyDescriptor {
        PublicKeyDescriptor {
            key_id: KeyId::from_opaque(oid(key)),
            device_id: DeviceId::from_opaque(oid(device)),
            purpose: KeyPurpose::Signing,
            algorithm_id: SIGNATURE_ALGORITHM_ID.to_owned(),
            algorithm_version: ALGORITHM_VERSION,
            key_format_version: KEY_FORMAT_VERSION,
            public_key: vec![byte; 32],
        }
    }

    fn register_active_device(
        store: &MemoryLocalStore,
        resource: &TenantScope,
        device_id: &DeviceId,
        identity: &str,
    ) {
        store
            .register_device(
                resource,
                &DeviceDescriptor {
                    device_id: device_id.clone(),
                    identity_id: IdentityId::from_opaque(oid(identity)),
                    state: DeviceLifecycleState::Active,
                },
            )
            .expect("register active device fixture");
    }

    fn exact_grant(
        grantee: &ScopedPrincipal,
        permission: &str,
        resource: &TenantScope,
    ) -> PermissionGrant {
        PermissionGrant {
            grantee: grantee.clone(),
            permission: permission.to_owned(),
            scope: PermissionScope::Exact(resource.clone()),
        }
    }

    fn denied() -> AuthorizedMutationError {
        AuthorizedMutationError::Authorization(CanonicalError::new(
            CanonicalErrorCode::PermissionDenied,
        ))
    }

    #[test]
    fn persisted_permission_is_deny_by_default_revocable_and_storage_is_not_reached_on_denial() {
        let store = MemoryLocalStore::default();
        let subject = subject("tenant-a", Some("namespace-a"));
        let resource = scope("tenant-a", Some("namespace-a"));
        let first = descriptor("key-a", "device-a", 1);
        let second = descriptor("key-b", "device-b", 2);
        register_active_device(&store, &resource, &first.device_id, "identity-a");
        register_active_device(&store, &resource, &second.device_id, "identity-b");
        let authorized = AuthorizedTrustedSigningKeyMutations::new(&store, &store);

        assert_eq!(
            authorized.provision(&subject, &resource, &first),
            Err(denied())
        );
        assert_eq!(
            store.active_trusted_signing_key(&resource, &first.device_id),
            Ok(None)
        );

        let grant = exact_grant(
            &subject,
            TRUSTED_SIGNING_KEY_PROVISION_PERMISSION,
            &resource,
        );
        store.grant_permission(&grant).expect("grant provision");
        store.grant_permission(&grant).expect("idempotent grant");
        assert_eq!(authorized.provision(&subject, &resource, &first), Ok(()));

        store.revoke_permission(&grant).expect("revoke provision");
        store
            .revoke_permission(&grant)
            .expect("idempotent grant revocation");
        assert_eq!(
            authorized.provision(&subject, &resource, &second),
            Err(denied())
        );
        assert_eq!(
            store.active_trusted_signing_key(&resource, &second.device_id),
            Ok(None)
        );
    }

    #[test]
    fn provision_rotate_and_revoke_permissions_are_not_interchangeable() {
        let store = MemoryLocalStore::default();
        let subject = subject("tenant-a", Some("namespace-a"));
        let resource = scope("tenant-a", Some("namespace-a"));
        let first = descriptor("key-a", "device-a", 3);
        let second = descriptor("key-b", "device-a", 4);
        register_active_device(&store, &resource, &first.device_id, "identity-a");
        let authorized = AuthorizedTrustedSigningKeyMutations::new(&store, &store);

        store
            .grant_permission(&exact_grant(
                &subject,
                TRUSTED_SIGNING_KEY_PROVISION_PERMISSION,
                &resource,
            ))
            .expect("grant provision");
        authorized
            .provision(&subject, &resource, &first)
            .expect("authorized provision");
        assert_eq!(
            authorized.rotate(
                &subject,
                &resource,
                &first.device_id,
                &first.key_id,
                &second,
            ),
            Err(denied())
        );

        store
            .grant_permission(&exact_grant(
                &subject,
                TRUSTED_SIGNING_KEY_ROTATE_PERMISSION,
                &resource,
            ))
            .expect("grant rotate");
        authorized
            .rotate(
                &subject,
                &resource,
                &first.device_id,
                &first.key_id,
                &second,
            )
            .expect("authorized rotate");
        assert_eq!(
            authorized.revoke(&subject, &resource, &second.device_id, &second.key_id),
            Err(denied())
        );

        store
            .grant_permission(&exact_grant(
                &subject,
                TRUSTED_SIGNING_KEY_REVOKE_PERMISSION,
                &resource,
            ))
            .expect("grant revoke");
        authorized
            .revoke(&subject, &resource, &second.device_id, &second.key_id)
            .expect("authorized revoke");
    }

    #[test]
    fn explicit_tenant_wide_grant_authorizes_only_same_tenant_namespaces() {
        let store = MemoryLocalStore::default();
        let subject = subject("tenant-a", None);
        let grant = PermissionGrant {
            grantee: subject.clone(),
            permission: TRUSTED_SIGNING_KEY_PROVISION_PERMISSION.to_owned(),
            scope: PermissionScope::TenantWide(TenantId::from_opaque(oid("tenant-a"))),
        };
        store.grant_permission(&grant).expect("grant tenant wide");
        let authorized = AuthorizedTrustedSigningKeyMutations::new(&store, &store);
        let namespace_a = scope("tenant-a", Some("namespace-a"));
        let namespace_b = scope("tenant-a", Some("namespace-b"));
        let other_tenant = scope("tenant-b", Some("namespace-a"));
        let key_a = descriptor("key-a", "device-a", 5);
        let key_b = descriptor("key-b", "device-b", 6);
        let key_c = descriptor("key-c", "device-c", 7);
        register_active_device(&store, &namespace_a, &key_a.device_id, "identity-a");
        register_active_device(&store, &namespace_b, &key_b.device_id, "identity-b");
        register_active_device(&store, &other_tenant, &key_c.device_id, "identity-c");

        assert_eq!(authorized.provision(&subject, &namespace_a, &key_a), Ok(()));
        assert_eq!(authorized.provision(&subject, &namespace_b, &key_b), Ok(()));
        assert_eq!(
            authorized.provision(&subject, &other_tenant, &key_c),
            Err(denied())
        );
    }

    #[test]
    fn device_lifecycle_administration_uses_independent_permissions_and_cannot_reactivate() {
        let store = MemoryLocalStore::default();
        let admin = subject("tenant-device-admin", Some("namespace-a"));
        let resource = scope("tenant-device-admin", Some("namespace-a"));
        let device = DeviceDescriptor {
            device_id: DeviceId::from_opaque(oid("device-admin")),
            identity_id: IdentityId::from_opaque(oid("identity-admin")),
            state: DeviceLifecycleState::Active,
        };
        let runtime = AuthorizedDurableRuntime::new(&store, &store);

        assert_eq!(
            runtime.register_device(&admin, &resource, &device),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(&admin, DEVICE_REGISTER_PERMISSION, &resource))
            .expect("bootstrap device register authority");
        runtime
            .register_device(&admin, &resource, &device)
            .expect("authorized device registration");

        assert_eq!(
            runtime.device(&admin, &resource, &device.device_id),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(&admin, DEVICE_READ_PERMISSION, &resource))
            .expect("bootstrap device read authority");
        assert_eq!(
            runtime.device(&admin, &resource, &device.device_id),
            Ok(Some(device.clone()))
        );

        assert_eq!(
            runtime.revoke_device(&admin, &resource, &device.device_id, &device.identity_id),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(&admin, DEVICE_REVOKE_PERMISSION, &resource))
            .expect("bootstrap device revoke authority");
        runtime
            .revoke_device(&admin, &resource, &device.device_id, &device.identity_id)
            .expect("authorized device revoke");
        let mut revoked = device.clone();
        revoked.state = DeviceLifecycleState::Revoked;
        assert_eq!(
            runtime.device(&admin, &resource, &device.device_id),
            Ok(Some(revoked))
        );
        assert_eq!(
            runtime.register_device(&admin, &resource, &device),
            Err(AuthorizedMutationError::Store(DurableStoreError::Conflict))
        );
    }

    #[test]
    fn runtime_permission_administration_cannot_self_bootstrap_and_is_scope_bound() {
        let store = MemoryLocalStore::default();
        let admin = subject("tenant-a", Some("namespace-a"));
        let resource = scope("tenant-a", Some("namespace-a"));
        let mut target = subject("tenant-a", Some("namespace-a"));
        target.principal.principal_id = PrincipalId::from_opaque(oid("service-target"));
        let target_grant = exact_grant(&target, MESSAGE_WRITE_PERMISSION, &resource);
        let runtime = AuthorizedDurableRuntime::new(&store, &store);

        assert_eq!(
            runtime.grant_permission(&admin, &target_grant),
            Err(denied())
        );
        assert!(
            store
                .permission_grants_for(&target)
                .expect("target grants")
                .is_empty()
        );

        let create_admin = exact_grant(&admin, PERMISSION_GRANT_CREATE_PERMISSION, &resource);
        assert_eq!(
            runtime.grant_permission(&admin, &create_admin),
            Err(denied())
        );
        store
            .grant_permission(&create_admin)
            .expect("out-of-band bootstrap create authority");
        runtime
            .grant_permission(&admin, &target_grant)
            .expect("authorized grant creation");

        assert_eq!(
            runtime.permission_grants_for(&admin, &target),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(
                &admin,
                PERMISSION_GRANT_READ_PERMISSION,
                &resource,
            ))
            .expect("bootstrap grant read authority");
        assert_eq!(
            runtime.permission_grants_for(&admin, &target),
            Ok(vec![target_grant.clone()])
        );

        assert_eq!(
            runtime.revoke_permission(&admin, &target_grant),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(
                &admin,
                PERMISSION_GRANT_REVOKE_PERMISSION,
                &resource,
            ))
            .expect("bootstrap revoke authority");
        runtime
            .revoke_permission(&admin, &target_grant)
            .expect("authorized grant revocation");
        assert!(
            runtime
                .permission_grants_for(&admin, &target)
                .expect("grants after revoke")
                .is_empty()
        );

        let other_resource = scope("tenant-b", Some("namespace-a"));
        let other_target = subject("tenant-b", Some("namespace-a"));
        let cross_tenant_grant =
            exact_grant(&other_target, MESSAGE_WRITE_PERMISSION, &other_resource);
        assert_eq!(
            runtime.grant_permission(&admin, &cross_tenant_grant),
            Err(denied())
        );
        assert!(
            store
                .permission_grants_for(&other_target)
                .expect("other tenant grants")
                .is_empty()
        );
    }

    #[test]
    fn unified_runtime_enforces_independent_root_identity_create_and_read_permissions() {
        let store = MemoryLocalStore::default();
        let subject = subject("tenant-root-runtime", Some("namespace-root-runtime"));
        let resource = scope("tenant-root-runtime", Some("namespace-root-runtime"));
        let identity = IdentityRecord {
            scope: resource.clone(),
            identity_id: IdentityId::from_opaque(oid("identity-root-runtime")),
            ownership: IdentityOwnership::UserManaged,
            evidence: IdentityEvidence::SelfAsserted,
            expires_at_unix_ms: None,
        };
        let runtime = AuthorizedDurableRuntime::new(&store, &store);

        assert_eq!(runtime.persist_identity(&subject, &identity), Err(denied()));
        assert_eq!(store.identity(&resource, &identity.identity_id), Ok(None));
        store
            .grant_permission(&exact_grant(
                &subject,
                IDENTITY_CREATE_PERMISSION,
                &resource,
            ))
            .expect("bootstrap identity create");
        assert_eq!(
            runtime.persist_identity(&subject, &identity),
            Ok(DurableRecordStatus::Persisted)
        );

        assert_eq!(
            runtime.identity(&subject, &resource, &identity.identity_id),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(&subject, IDENTITY_READ_PERMISSION, &resource))
            .expect("bootstrap identity read");
        assert_eq!(
            runtime.identity(&subject, &resource, &identity.identity_id),
            Ok(Some(identity))
        );
    }

    #[test]
    fn unified_runtime_enforces_external_identity_binding_permissions_without_relink_bypass() {
        let store = MemoryLocalStore::default();
        let subject = subject("tenant-binding-runtime", Some("namespace-binding-runtime"));
        let resource = scope("tenant-binding-runtime", Some("namespace-binding-runtime"));
        let binding = ExternalIdentityBinding {
            scope: resource.clone(),
            integration_id: IntegrationId::from_opaque(oid("integration-binding-runtime")),
            external_namespace: "vendor.example.customer".to_owned(),
            external_entity_id: b"customer-42".to_vec(),
            identity_id: IdentityId::from_opaque(oid("identity-binding-runtime")),
        };
        store
            .persist_identity(&IdentityRecord {
                scope: resource.clone(),
                identity_id: binding.identity_id.clone(),
                ownership: IdentityOwnership::UcrNative,
                evidence: IdentityEvidence::Unverified,
                expires_at_unix_ms: None,
            })
            .expect("seed canonical identity");
        store
            .persist_identity(&IdentityRecord {
                scope: resource.clone(),
                identity_id: IdentityId::from_opaque(oid("identity-binding-other")),
                ownership: IdentityOwnership::UcrNative,
                evidence: IdentityEvidence::Unverified,
                expires_at_unix_ms: None,
            })
            .expect("seed conflicting canonical identity");
        let runtime = AuthorizedDurableRuntime::new(&store, &store);

        assert_eq!(
            runtime.link_external_identity(&subject, &binding),
            Err(denied())
        );
        assert_eq!(
            store.external_identity_binding(
                &resource,
                &binding.integration_id,
                &binding.external_namespace,
                &binding.external_entity_id,
            ),
            Ok(None)
        );
        store
            .grant_permission(&exact_grant(
                &subject,
                EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION,
                &resource,
            ))
            .expect("bootstrap binding link");
        assert_eq!(
            runtime.link_external_identity(&subject, &binding),
            Ok(DurableRecordStatus::Persisted)
        );

        assert_eq!(
            runtime.external_identity_binding(
                &subject,
                &resource,
                &binding.integration_id,
                &binding.external_namespace,
                &binding.external_entity_id,
            ),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(
                &subject,
                EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
                &resource,
            ))
            .expect("bootstrap binding read");
        assert_eq!(
            runtime.external_identity_binding(
                &subject,
                &resource,
                &binding.integration_id,
                &binding.external_namespace,
                &binding.external_entity_id,
            ),
            Ok(Some(binding.clone()))
        );
        let mut changed = binding;
        changed.identity_id = IdentityId::from_opaque(oid("identity-binding-other"));
        assert_eq!(
            runtime.link_external_identity(&subject, &changed),
            Err(AuthorizedMutationError::Store(DurableStoreError::Conflict))
        );
    }

    #[test]
    fn unified_runtime_enforces_independent_communication_intent_permissions() {
        let store = MemoryLocalStore::default();
        let subject = subject("tenant-intent-memory", Some("namespace-intent-memory"));
        let resource = super::intent_tests::scope();
        let intent = super::intent_tests::intent();
        let runtime = AuthorizedDurableRuntime::new(&store, &store);

        assert_eq!(
            runtime.persist_communication_intent(&subject, &intent),
            Err(denied())
        );
        assert_eq!(
            store.communication_intent(&resource, &intent.intent_id),
            Ok(None)
        );
        store
            .grant_permission(&exact_grant(
                &subject,
                COMMUNICATION_INTENT_WRITE_PERMISSION,
                &resource,
            ))
            .expect("bootstrap intent write");
        runtime
            .persist_communication_intent(&subject, &intent)
            .expect("authorized intent persist");

        assert_eq!(
            runtime.communication_intent(&subject, &resource, &intent.intent_id),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(
                &subject,
                COMMUNICATION_INTENT_READ_PERMISSION,
                &resource,
            ))
            .expect("bootstrap intent read");
        assert_eq!(
            runtime.communication_intent(&subject, &resource, &intent.intent_id),
            Ok(Some(
                canonical_communication_intent(&intent).expect("canonical intent")
            ))
        );
    }

    #[test]
    fn unified_runtime_enforces_independent_conversation_and_message_permissions() {
        let store = MemoryLocalStore::default();
        let subject = subject("tenant-message", None);
        let resource = super::message_tests::scope();
        let conversation = super::message_tests::conversation();
        let message = super::message_tests::message();
        let runtime = AuthorizedDurableRuntime::new(&store, &store);

        assert_eq!(
            runtime.persist_conversation(&subject, &conversation),
            Err(denied())
        );
        assert_eq!(
            store
                .conversation(&resource, &conversation.conversation.conversation_id)
                .expect("raw conversation lookup"),
            None
        );

        store
            .grant_permission(&exact_grant(
                &subject,
                CONVERSATION_WRITE_PERMISSION,
                &resource,
            ))
            .expect("bootstrap conversation write");
        runtime
            .persist_conversation(&subject, &conversation)
            .expect("authorized conversation persist");
        assert_eq!(
            runtime.conversation(
                &subject,
                &resource,
                &conversation.conversation.conversation_id
            ),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(
                &subject,
                CONVERSATION_READ_PERMISSION,
                &resource,
            ))
            .expect("bootstrap conversation read");
        assert_eq!(
            runtime
                .conversation(
                    &subject,
                    &resource,
                    &conversation.conversation.conversation_id
                )
                .expect("authorized conversation read"),
            Some(conversation)
        );

        assert_eq!(runtime.persist_message(&subject, &message), Err(denied()));
        assert_eq!(
            store
                .message(&resource, &message.message_id)
                .expect("raw message lookup"),
            None
        );
        store
            .grant_permission(&exact_grant(&subject, MESSAGE_WRITE_PERMISSION, &resource))
            .expect("bootstrap message write");
        runtime
            .persist_message(&subject, &message)
            .expect("authorized message persist");
        assert_eq!(
            runtime.message(&subject, &resource, &message.message_id),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(&subject, MESSAGE_READ_PERMISSION, &resource))
            .expect("bootstrap message read");
        let mut persisted_message = message;
        persisted_message.delivery_state = ucr_model::DeliveryState::Persisted;
        assert_eq!(
            runtime
                .message(&subject, &resource, &persisted_message.message_id)
                .expect("authorized message read"),
            Some(persisted_message)
        );
    }
}

#[cfg(test)]
mod service_principal_authentication_tests {
    use ucr_core::{
        AuthorizationEvaluator, AuthorizedDurableRuntime, AuthorizedMutationError,
        PermissionGrantStore, ServiceAuthenticationError, ServiceCredentialSecret,
        ServiceCredentialStore, authenticate_service_principal, issue_service_credential,
    };
    use ucr_model::{
        AuthorizationRequest, ConversationId, NamespaceId, OpaqueId, PermissionGrant,
        PermissionScope, PrincipalId, PrincipalKind, PrincipalRef, ScopedPrincipal, TenantId,
        TenantScope,
    };
    use ucr_protocol::{
        CONVERSATION_READ_PERMISSION, CanonicalError, CanonicalErrorCode,
        SERVICE_CREDENTIAL_PROVISION_PERMISSION, SERVICE_CREDENTIAL_REVOKE_PERMISSION,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope(tenant: &str, namespace: Option<&str>) -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid(tenant)),
            namespace_id: namespace.map(|value| NamespaceId::from_opaque(oid(value))),
        }
    }

    fn service_subject(id: &str, tenant: &str, namespace: Option<&str>) -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope(tenant, namespace),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid(id)),
                kind: PrincipalKind::ServiceAccount,
            },
        }
    }

    fn exact_grant(
        grantee: &ScopedPrincipal,
        permission: &str,
        resource: &TenantScope,
    ) -> PermissionGrant {
        PermissionGrant {
            grantee: grantee.clone(),
            permission: permission.to_owned(),
            scope: PermissionScope::Exact(resource.clone()),
        }
    }

    fn denied() -> AuthorizedMutationError {
        AuthorizedMutationError::Authorization(CanonicalError::new(
            CanonicalErrorCode::PermissionDenied,
        ))
    }

    #[test]
    fn credential_authentication_is_non_disclosing_revocable_and_raw_runtime_cannot_bypass_gate() {
        let store = MemoryLocalStore::default();
        let mut admin = service_subject("admin-a", "tenant-a", Some("namespace-a"));
        admin.principal.kind = PrincipalKind::Person;
        let service = service_subject("service-a", "tenant-a", Some("namespace-a"));
        let resource = service.scope.clone();
        let (record, secret) = issue_service_credential(&service).expect("issue credential");
        let runtime = AuthorizedDurableRuntime::new(&store, &store);

        assert_eq!(
            runtime.provision_service_credential(&admin, &record),
            Err(denied())
        );
        assert_eq!(
            store.service_credential(&resource, &record.credential_id),
            Ok(None)
        );

        store
            .grant_permission(&exact_grant(
                &admin,
                SERVICE_CREDENTIAL_PROVISION_PERMISSION,
                &resource,
            ))
            .expect("bootstrap credential provision authority");
        runtime
            .provision_service_credential(&admin, &record)
            .expect("authorized credential provision");

        let wrong_secret = ServiceCredentialSecret::from_bytes([0xA5; 32]);
        assert_eq!(
            authenticate_service_principal(&store, &resource, &record.credential_id, &wrong_secret),
            Err(ServiceAuthenticationError::AuthenticationFailed)
        );
        let wrong_scope = scope("tenant-a", Some("namespace-b"));
        assert_eq!(
            authenticate_service_principal(&store, &wrong_scope, &record.credential_id, &secret),
            Err(ServiceAuthenticationError::AuthenticationFailed)
        );
        let authenticated =
            authenticate_service_principal(&store, &resource, &record.credential_id, &secret)
                .expect("valid credential authenticates");
        assert_eq!(authenticated, service);

        let conversation_id = ConversationId::from_opaque(oid("missing-conversation"));
        assert_eq!(
            runtime.conversation(&authenticated, &resource, &conversation_id),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(
                &authenticated,
                CONVERSATION_READ_PERMISSION,
                &resource,
            ))
            .expect("grant minimum read authority");
        assert_eq!(
            runtime.conversation(&authenticated, &resource, &conversation_id),
            Err(denied())
        );

        assert_eq!(
            runtime.revoke_service_credential(&admin, &resource, &record.credential_id),
            Err(denied())
        );
        store
            .grant_permission(&exact_grant(
                &admin,
                SERVICE_CREDENTIAL_REVOKE_PERMISSION,
                &resource,
            ))
            .expect("bootstrap credential revoke authority");
        runtime
            .revoke_service_credential(&admin, &resource, &record.credential_id)
            .expect("authorized revoke");
        assert_eq!(
            authenticate_service_principal(&store, &resource, &record.credential_id, &secret),
            Err(ServiceAuthenticationError::AuthenticationFailed)
        );

        assert_eq!(
            store.authorize(&AuthorizationRequest {
                subject: authenticated,
                permission: CONVERSATION_READ_PERMISSION.to_owned(),
                resource_scope: resource,
            }),
            Ok(())
        );
    }
}

#[cfg(test)]
mod service_principal_quota_audit_tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use ucr_core::{
        AuthorizationEvaluator, AuthorizedDurableRuntime, AuthorizedMutationError,
        PermissionGrantStore, ServiceAuditStore, ServiceCredentialSecret, ServiceCredentialStore,
        ServicePrincipalRequestGate, ServiceQuotaClock, ServiceQuotaClockError,
        ServiceQuotaConsumeError, ServiceQuotaStore, issue_service_credential,
    };
    use ucr_model::{
        AuthorizationRequest, ConversationId, NamespaceId, OpaqueId, PermissionGrant,
        PermissionScope, PrincipalId, PrincipalKind, PrincipalRef, ScopedPrincipal,
        ServiceAuditOutcome, ServiceQuotaPolicy, ServiceRateLimitPolicy, ServiceRequestRateClass,
        TenantId, TenantScope,
    };
    use ucr_protocol::{
        AUDIO_SEND_PERMISSION, CALL_SIGNAL_PERMISSION, CONFERENCE_JOIN_ISSUE_PERMISSION,
        CONVERSATION_READ_PERMISSION, CanonicalError, CanonicalErrorCode,
        SERVICE_AUDIT_READ_PERMISSION, SERVICE_QUOTA_READ_PERMISSION,
        SERVICE_QUOTA_WRITE_PERMISSION,
    };

    use super::MemoryLocalStore;

    #[derive(Debug)]
    struct TestClock(AtomicI64);

    impl TestClock {
        fn new(now: i64) -> Self {
            Self(AtomicI64::new(now))
        }

        fn set(&self, now: i64) {
            self.0.store(now, Ordering::Release);
        }
    }

    impl ServiceQuotaClock for TestClock {
        fn now_unix_ms(&self) -> Result<i64, ServiceQuotaClockError> {
            Ok(self.0.load(Ordering::Acquire))
        }
    }

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-quota")),
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-quota"))),
        }
    }

    fn service(id: &str) -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid(id)),
                kind: PrincipalKind::ServiceAccount,
            },
        }
    }

    fn grant(subject: &ScopedPrincipal, permission: &str) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: permission.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn denied() -> AuthorizedMutationError {
        AuthorizedMutationError::Authorization(CanonicalError::new(
            CanonicalErrorCode::PermissionDenied,
        ))
    }

    #[test]
    fn service_request_gate_enforces_fixed_window_quota_and_audits_decisions() {
        let store = MemoryLocalStore::default();
        let service = service("service-quota");
        let resource = scope();
        let (credential, secret) = issue_service_credential(&service).expect("issue");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&grant(&service, CONVERSATION_READ_PERMISSION))
            .expect("bootstrap least privilege");
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: service,
                max_requests: 2,
                window_ms: 1_000,
            })
            .expect("bootstrap quota");
        let clock = TestClock::new(10_000);
        let conversation_id = ConversationId::from_opaque(oid("missing-conversation"));

        for _ in 0..2 {
            let gate = ServicePrincipalRequestGate::new(&clock, &store, &store);
            let request = gate
                .authenticate_request(
                    &resource,
                    &credential.credential_id,
                    &secret,
                    CONVERSATION_READ_PERMISSION,
                    &resource,
                )
                .expect("authenticate request");
            let runtime = AuthorizedDurableRuntime::new(&request, &store);
            assert_eq!(
                runtime.conversation(request.subject(), &resource, &conversation_id),
                Ok(None)
            );
        }

        let gate = ServicePrincipalRequestGate::new(&clock, &store, &store);
        let limited = gate
            .authenticate_request(
                &resource,
                &credential.credential_id,
                &secret,
                CONVERSATION_READ_PERMISSION,
                &resource,
            )
            .expect("authentication still succeeds before quota");
        let runtime = AuthorizedDurableRuntime::new(&limited, &store);
        assert_eq!(
            runtime.conversation(limited.subject(), &resource, &conversation_id),
            Err(AuthorizedMutationError::Authorization(
                CanonicalError::new(CanonicalErrorCode::RateLimited).with_retry_after(1_000)
            ))
        );

        let audit = store
            .service_audit_records(&resource, 8)
            .expect("read raw audit fixture");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::RateLimited,
            ]
        );
    }

    #[test]
    fn service_request_gate_does_not_cross_starve_rate_classes() {
        let store = MemoryLocalStore::default();
        let subject = service("service-rate-gate");
        let resource = scope();
        let (credential, secret) = issue_service_credential(&subject).expect("issue");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        for permission in [
            CONVERSATION_READ_PERMISSION,
            CONFERENCE_JOIN_ISSUE_PERMISSION,
            CALL_SIGNAL_PERMISSION,
            AUDIO_SEND_PERMISSION,
        ] {
            store
                .grant_permission(&grant(&subject, permission))
                .expect("bootstrap representative permission");
        }
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 1,
                window_ms: 1_000,
            })
            .expect("install one-per-class template");
        let clock = TestClock::new(10_000);

        for permission in [
            CONVERSATION_READ_PERMISSION,
            CONFERENCE_JOIN_ISSUE_PERMISSION,
            CALL_SIGNAL_PERMISSION,
            AUDIO_SEND_PERMISSION,
        ] {
            let request = ServicePrincipalRequestGate::new(&clock, &store, &store)
                .authenticate_request(
                    &resource,
                    &credential.credential_id,
                    &secret,
                    permission,
                    &resource,
                )
                .expect("authenticate representative request");
            assert_eq!(
                request.authorize(&AuthorizationRequest {
                    subject: subject.clone(),
                    permission: permission.to_owned(),
                    resource_scope: resource.clone(),
                }),
                Ok(()),
                "first request in {permission} class must remain independent"
            );
        }

        for permission in [
            CONVERSATION_READ_PERMISSION,
            CONFERENCE_JOIN_ISSUE_PERMISSION,
            CALL_SIGNAL_PERMISSION,
            AUDIO_SEND_PERMISSION,
        ] {
            let request = ServicePrincipalRequestGate::new(&clock, &store, &store)
                .authenticate_request(
                    &resource,
                    &credential.credential_id,
                    &secret,
                    permission,
                    &resource,
                )
                .expect("authentication precedes rate admission");
            assert_eq!(
                request.authorize(&AuthorizationRequest {
                    subject: subject.clone(),
                    permission: permission.to_owned(),
                    resource_scope: resource.clone(),
                }),
                Err(CanonicalError::new(CanonicalErrorCode::RateLimited).with_retry_after(1_000)),
                "second request in {permission} class must be independently limited"
            );
        }
    }

    #[test]
    fn service_request_rate_classes_are_independent_and_overridable() {
        let store = MemoryLocalStore::default();
        let subject = service("service-rate-classes");
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 1,
                window_ms: 1_000,
            })
            .expect("install legacy template");

        for rate_class in ServiceRequestRateClass::ALL {
            store
                .consume_service_request_for_class(&subject, rate_class, 10_000)
                .expect("each class has its own first request");
            assert_eq!(
                store.consume_service_request_for_class(&subject, rate_class, 10_000),
                Err(ServiceQuotaConsumeError::RateLimited {
                    retry_after_ms: 1_000
                })
            );
        }

        store
            .set_service_rate_limit_policy(&ServiceRateLimitPolicy {
                subject: subject.clone(),
                rate_class: ServiceRequestRateClass::JoinIssuance,
                max_requests: 2,
                window_ms: 1_000,
            })
            .expect("override join bucket");
        store
            .consume_service_request_for_class(
                &subject,
                ServiceRequestRateClass::JoinIssuance,
                10_000,
            )
            .expect("join override resets only join usage");
        store
            .consume_service_request_for_class(
                &subject,
                ServiceRequestRateClass::JoinIssuance,
                10_000,
            )
            .expect("second join request allowed");
        assert_eq!(
            store.consume_service_request_for_class(
                &subject,
                ServiceRequestRateClass::Management,
                10_000,
            ),
            Err(ServiceQuotaConsumeError::RateLimited {
                retry_after_ms: 1_000
            }),
            "join override must not reset management usage"
        );
    }

    #[test]
    fn service_request_gate_audits_bad_secret_clock_rollback_and_context_reuse() {
        let store = MemoryLocalStore::default();
        let service = service("service-guard");
        let resource = scope();
        let (credential, secret) = issue_service_credential(&service).expect("issue");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&grant(&service, CONVERSATION_READ_PERMISSION))
            .expect("bootstrap least privilege");
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: service,
                max_requests: 5,
                window_ms: 1_000,
            })
            .expect("bootstrap quota");
        let clock = TestClock::new(10_000);
        let conversation_id = ConversationId::from_opaque(oid("missing-guard-conversation"));

        let gate = ServicePrincipalRequestGate::new(&clock, &store, &store);
        let valid = gate
            .authenticate_request(
                &resource,
                &credential.credential_id,
                &secret,
                CONVERSATION_READ_PERMISSION,
                &resource,
            )
            .expect("authenticate first request");
        let runtime = AuthorizedDurableRuntime::new(&valid, &store);
        assert_eq!(
            runtime.conversation(valid.subject(), &resource, &conversation_id),
            Ok(None)
        );

        let wrong = ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let gate = ServicePrincipalRequestGate::new(&clock, &store, &store);
        assert!(matches!(
            gate.authenticate_request(
                &resource,
                &credential.credential_id,
                &wrong,
                CONVERSATION_READ_PERMISSION,
                &resource,
            ),
            Err(CanonicalError {
                code: CanonicalErrorCode::Unauthenticated,
                ..
            })
        ));

        clock.set(9_999);
        let gate = ServicePrincipalRequestGate::new(&clock, &store, &store);
        let rollback = gate
            .authenticate_request(
                &resource,
                &credential.credential_id,
                &secret,
                CONVERSATION_READ_PERMISSION,
                &resource,
            )
            .expect("authenticate before rollback check");
        let runtime = AuthorizedDurableRuntime::new(&rollback, &store);
        assert_eq!(
            runtime.conversation(rollback.subject(), &resource, &conversation_id),
            Err(AuthorizedMutationError::Authorization(CanonicalError::new(
                CanonicalErrorCode::TemporarilyUnavailable,
            )))
        );

        clock.set(11_000);
        let gate = ServicePrincipalRequestGate::new(&clock, &store, &store);
        let one_shot = gate
            .authenticate_request(
                &resource,
                &credential.credential_id,
                &secret,
                CONVERSATION_READ_PERMISSION,
                &resource,
            )
            .expect("new window request");
        let runtime = AuthorizedDurableRuntime::new(&one_shot, &store);
        assert_eq!(
            runtime.conversation(one_shot.subject(), &resource, &conversation_id),
            Ok(None)
        );
        assert_eq!(
            runtime.conversation(one_shot.subject(), &resource, &conversation_id),
            Err(denied())
        );

        let audit = store.service_audit_records(&resource, 8).expect("audit");
        assert_eq!(audit.len(), 5);
        assert_eq!(audit[0].outcome, ServiceAuditOutcome::Authorized);
        assert_eq!(audit[1].outcome, ServiceAuditOutcome::AuthenticationFailed);
        assert!(audit[1].subject.is_none());
        assert_eq!(audit[2].outcome, ServiceAuditOutcome::QuotaUnavailable);
        assert_eq!(audit[3].outcome, ServiceAuditOutcome::Authorized);
        assert_eq!(audit[4].outcome, ServiceAuditOutcome::PermissionDenied);
    }

    #[test]
    fn quota_policy_and_audit_read_use_independent_admin_permissions() {
        let store = MemoryLocalStore::default();
        let mut admin = service("admin-quota");
        admin.principal.kind = PrincipalKind::Person;
        let target = service("target-quota");
        let policy = ServiceQuotaPolicy {
            subject: target.clone(),
            max_requests: 10,
            window_ms: 60_000,
        };
        let runtime = AuthorizedDurableRuntime::new(&store, &store);

        assert_eq!(
            runtime.set_service_quota_policy(&admin, &policy),
            Err(denied())
        );
        store
            .grant_permission(&grant(&admin, SERVICE_QUOTA_WRITE_PERMISSION))
            .expect("bootstrap quota write");
        runtime
            .set_service_quota_policy(&admin, &policy)
            .expect("authorized quota write");

        assert_eq!(runtime.service_quota_policy(&admin, &target), Err(denied()));
        store
            .grant_permission(&grant(&admin, SERVICE_QUOTA_READ_PERMISSION))
            .expect("bootstrap quota read");
        assert_eq!(
            runtime.service_quota_policy(&admin, &target),
            Ok(Some(policy))
        );

        assert_eq!(
            runtime.service_audit_records(&admin, &scope(), 10),
            Err(denied())
        );
        store
            .grant_permission(&grant(&admin, SERVICE_AUDIT_READ_PERMISSION))
            .expect("bootstrap audit read");
        assert_eq!(
            runtime.service_audit_records(&admin, &scope(), 10),
            Ok(Vec::new())
        );
    }
}

#[cfg(test)]
mod integration_api_tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use ucr_core::{
        CommunicationIntentStore, ConversationStore, ExternalIdentityBindingLookup,
        ExternalIdentityBindingStore, IdentityStore, IntegrationCommandIngress, IntegrationIngress,
        MessageStore, PermissionGrantStore, ServiceAuditStore, ServiceCredentialStore,
        ServiceQuotaClock, ServiceQuotaClockError, ServiceQuotaStore, issue_service_credential,
    };
    use ucr_model::{
        ActorId, ActorKind, ActorRef, CommandEnvelope, CommandId, CommunicationIntent,
        ConversationId, ConversationKind, ConversationRecord, ConversationRef, CorrelationContext,
        DeliveryPolicy, DeliveryState, DeviceId, DeviceRef, ExternalIdentityBinding,
        IdentityEvidence, IdentityId, IdentityOwnership, IdentityRecord, IntegrationId,
        IntentConstraints, IntentId, MessageEnvelope, MessageId, NamespaceId, OpaqueId, OriginRef,
        PermissionGrant, PermissionScope, PrincipalId, PrincipalKind, PrincipalRef,
        ProtocolExtension, ProtocolVersion, ScopedPrincipal, ServiceAuditOperationRef,
        ServiceAuditOutcome, ServiceQuotaPolicy, TenantId, TenantScope,
    };
    use ucr_protocol::{
        COMMAND_ACCEPT_PERMISSION, COMMUNICATION_INTENT_READ_PERMISSION,
        COMMUNICATION_INTENT_WRITE_PERMISSION, CONVERSATION_READ_PERMISSION,
        CONVERSATION_WRITE_PERMISSION, CanonicalErrorCode, CommandReceiptStatus,
        EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION, EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
        IDENTITY_CREATE_PERMISSION, IDENTITY_READ_PERMISSION, MESSAGE_READ_PERMISSION,
        MESSAGE_WRITE_PERMISSION, SERVICE_AUDIT_COMMAND_OPERATION_KIND,
        SERVICE_AUDIT_COMMUNICATION_INTENT_CREATE_OPERATION_KIND,
        SERVICE_AUDIT_COMMUNICATION_INTENT_READ_OPERATION_KIND,
        SERVICE_AUDIT_CONVERSATION_CREATE_OPERATION_KIND,
        SERVICE_AUDIT_CONVERSATION_READ_OPERATION_KIND,
        SERVICE_AUDIT_EXTERNAL_IDENTITY_LINK_OPERATION_KIND,
        SERVICE_AUDIT_EXTERNAL_IDENTITY_READ_OPERATION_KIND,
        SERVICE_AUDIT_IDENTITY_CREATE_OPERATION_KIND, SERVICE_AUDIT_IDENTITY_READ_OPERATION_KIND,
        SERVICE_AUDIT_MESSAGE_READ_OPERATION_KIND, SERVICE_AUDIT_MESSAGE_SEND_OPERATION_KIND,
        SERVICE_AUDIT_READ_PERMISSION, canonical_communication_intent,
    };

    use super::MemoryLocalStore;

    #[derive(Debug)]
    struct TestClock(AtomicI64);

    impl TestClock {
        fn new(now: i64) -> Self {
            Self(AtomicI64::new(now))
        }
        fn set(&self, now: i64) {
            self.0.store(now, Ordering::Release);
        }
    }

    impl ServiceQuotaClock for TestClock {
        fn now_unix_ms(&self) -> Result<i64, ServiceQuotaClockError> {
            Ok(self.0.load(Ordering::Acquire))
        }
    }

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-integration")),
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-integration"))),
        }
    }

    fn service() -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid("service-integration")),
                kind: PrincipalKind::ServiceAccount,
            },
        }
    }

    fn grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: COMMAND_ACCEPT_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn identity_create_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: IDENTITY_CREATE_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn identity_read_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: IDENTITY_READ_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn identity(id: &str) -> IdentityRecord {
        IdentityRecord {
            scope: scope(),
            identity_id: IdentityId::from_opaque(oid(id)),
            ownership: IdentityOwnership::UcrNative,
            evidence: IdentityEvidence::Unverified,
            expires_at_unix_ms: None,
        }
    }

    fn identity_operation(identity: &IdentityRecord) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_IDENTITY_CREATE_OPERATION_KIND.to_owned(),
            operation_id: identity.identity_id.as_opaque().clone(),
        }
    }

    fn identity_read_operation(identity_id: &IdentityId) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_IDENTITY_READ_OPERATION_KIND.to_owned(),
            operation_id: identity_id.as_opaque().clone(),
        }
    }

    fn binding_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn binding_read_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: EXTERNAL_IDENTITY_BINDING_READ_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn binding(identity: &str, external_entity_id: &[u8]) -> ExternalIdentityBinding {
        ExternalIdentityBinding {
            scope: scope(),
            integration_id: IntegrationId::from_opaque(oid("integration-public-api")),
            external_namespace: "vendor.example.account".to_owned(),
            external_entity_id: external_entity_id.to_vec(),
            identity_id: IdentityId::from_opaque(oid(identity)),
        }
    }

    fn binding_operation(binding: &ExternalIdentityBinding) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_EXTERNAL_IDENTITY_LINK_OPERATION_KIND.to_owned(),
            operation_id: binding.identity_id.as_opaque().clone(),
        }
    }

    fn binding_read_operation(integration_id: &IntegrationId) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_EXTERNAL_IDENTITY_READ_OPERATION_KIND.to_owned(),
            operation_id: integration_id.as_opaque().clone(),
        }
    }

    fn conversation(id: &str) -> ConversationRecord {
        ConversationRecord {
            scope: scope(),
            conversation: ConversationRef {
                conversation_id: ConversationId::from_opaque(oid(id)),
                kind: ConversationKind::Direct,
            },
            parent_conversation_id: None,
        }
    }

    fn conversation_write_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: CONVERSATION_WRITE_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn conversation_read_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: CONVERSATION_READ_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn conversation_create_operation(value: &ConversationRecord) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_CONVERSATION_CREATE_OPERATION_KIND.to_owned(),
            operation_id: value.conversation.conversation_id.as_opaque().clone(),
        }
    }

    fn conversation_read_operation(id: &ConversationId) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_CONVERSATION_READ_OPERATION_KIND.to_owned(),
            operation_id: id.as_opaque().clone(),
        }
    }

    fn message(
        conversation: &ConversationRecord,
        origin_principal_id: &PrincipalId,
        id: &str,
        content: &[u8],
    ) -> MessageEnvelope {
        MessageEnvelope {
            message_id: MessageId::from_opaque(oid(id)),
            scope: conversation.scope.clone(),
            conversation: conversation.conversation.clone(),
            author: ActorRef {
                actor_id: ActorId::from_opaque(oid("actor-public-message")),
                kind: ActorKind::Person,
                on_behalf_of: None,
            },
            author_device: DeviceRef {
                device_id: DeviceId::from_opaque(oid("device-public-message")),
                identity_id: IdentityId::from_opaque(oid("identity-public-message")),
            },
            created_at_unix_ms: 44_000,
            logical_order: 1,
            content: content.to_vec(),
            attachment_ids: Vec::new(),
            reply_to: None,
            relations: Vec::new(),
            crypto_metadata: None,
            delivery_policy: DeliveryPolicy::Durable,
            delivery_state: DeliveryState::Created,
            origin: OriginRef {
                principal_id: Some(origin_principal_id.clone()),
                endpoint_id: None,
                integration_id: None,
            },
            correlation: CorrelationContext {
                correlation_id: oid("correlation-public-message"),
                causation_id: None,
                idempotency_key: Some(format!("message-key-{id}")),
            },
            extensions: Vec::new(),
            external_mappings: Vec::new(),
            signature: None,
        }
    }

    fn message_write_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: MESSAGE_WRITE_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn message_read_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: MESSAGE_READ_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn message_send_operation(id: &MessageId) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_MESSAGE_SEND_OPERATION_KIND.to_owned(),
            operation_id: id.as_opaque().clone(),
        }
    }

    fn message_read_operation(id: &MessageId) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_MESSAGE_READ_OPERATION_KIND.to_owned(),
            operation_id: id.as_opaque().clone(),
        }
    }

    fn communication_intent(id: &str, payload: &[u8]) -> CommunicationIntent {
        CommunicationIntent {
            intent_id: IntentId::from_opaque(oid(id)),
            scope: scope(),
            target_identity_id: IdentityId::from_opaque(oid("identity-intent-target")),
            payload: payload.to_vec(),
            constraints: IntentConstraints {
                allowed_transport_capabilities: vec![
                    "ucr.transport.wifi".to_owned(),
                    "ucr.transport.direct".to_owned(),
                ],
                forbidden_transport_capabilities: vec!["ucr.transport.bridge".to_owned()],
                privacy_profile: Some("vendor.example.private".to_owned()),
                region_constraint: Some("region-eu".to_owned()),
                max_cost_microunits: Some(42),
                priority_class: Some(7),
            },
            correlation: CorrelationContext {
                correlation_id: oid("correlation-public-intent"),
                causation_id: None,
                idempotency_key: Some(format!("intent-key-{id}")),
            },
            extensions: vec![
                ProtocolExtension {
                    name: "vendor.example.z".to_owned(),
                    critical: false,
                    payload: b"z".to_vec(),
                },
                ProtocolExtension {
                    name: "ucr.intent.a".to_owned(),
                    critical: false,
                    payload: b"a".to_vec(),
                },
            ],
        }
    }

    fn intent_write_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: COMMUNICATION_INTENT_WRITE_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn intent_read_grant(subject: &ScopedPrincipal) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: COMMUNICATION_INTENT_READ_PERMISSION.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn intent_create_operation(id: &IntentId) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_COMMUNICATION_INTENT_CREATE_OPERATION_KIND.to_owned(),
            operation_id: id.as_opaque().clone(),
        }
    }

    fn intent_read_operation(id: &IntentId) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_COMMUNICATION_INTENT_READ_OPERATION_KIND.to_owned(),
            operation_id: id.as_opaque().clone(),
        }
    }

    fn command(id: &str, key: &str, payload: &[u8]) -> CommandEnvelope {
        CommandEnvelope {
            command_id: CommandId::from_opaque(oid(id)),
            scope: scope(),
            command_type: "ucr.message.send".to_owned(),
            payload: payload.to_vec(),
            correlation: CorrelationContext {
                correlation_id: oid("correlation-integration"),
                causation_id: None,
                idempotency_key: Some(key.to_owned()),
            },
            schema_version: ProtocolVersion::new(1, 0),
            extensions: Vec::new(),
        }
    }

    fn operation(command: &CommandEnvelope) -> ServiceAuditOperationRef {
        ServiceAuditOperationRef {
            operation_kind: SERVICE_AUDIT_COMMAND_OPERATION_KIND.to_owned(),
            operation_id: command.command_id.as_opaque().clone(),
        }
    }

    fn install_quota(store: &MemoryLocalStore, subject: &ScopedPrincipal, max_requests: u64) {
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests,
                window_ms: 1_000,
            })
            .expect("bootstrap quota");
    }

    #[test]
    fn integration_ingress_authenticates_audits_authorizes_and_deduplicates() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&grant(&subject))
            .expect("bootstrap command permission");
        install_quota(&store, &subject, 3);
        let clock = TestClock::new(10_000);
        let ingress = IntegrationCommandIngress::new(&clock, &store, &store);
        let value = command("command-integration", "integration-key", b"hello");

        let accepted = ingress
            .submit_command(&subject.scope, &credential.credential_id, &secret, &value)
            .expect("first external command accepted");
        assert_eq!(accepted.status, CommandReceiptStatus::Accepted);

        let duplicate = ingress
            .submit_command(&subject.scope, &credential.credential_id, &secret, &value)
            .expect("retry deduplicated");
        assert_eq!(duplicate.status, CommandReceiptStatus::Duplicate);
        assert_eq!(
            duplicate.original_command_id,
            Some(value.command_id.clone())
        );

        let mut conflicting = value.clone();
        conflicting.payload = b"changed".to_vec();
        let error = ingress
            .submit_command(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &conflicting,
            )
            .expect_err("changed semantics under same command id conflict");
        assert_eq!(error.code, CanonicalErrorCode::Conflict);

        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("read audit");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::Authorized,
            ]
        );
        let expected_operation = operation(&value);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected_operation))
        );
        assert_eq!(
            store
                .service_audit_records_for_operation(&subject.scope, &expected_operation, 8)
                .expect("lookup exact operation audit")
                .len(),
            3
        );
    }

    #[test]
    fn integration_ingress_denials_never_create_ghost_acceptance() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 4);
        let clock = TestClock::new(20_000);
        let ingress = IntegrationCommandIngress::new(&clock, &store, &store);
        let value = command("command-denied", "denied-key", b"payload");

        let denied = ingress
            .submit_command(&subject.scope, &credential.credential_id, &secret, &value)
            .expect_err("missing command permission denied");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);

        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .submit_command(&subject.scope, &credential.credential_id, &wrong, &value)
            .expect_err("wrong secret rejected");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);

        store
            .grant_permission(&grant(&subject))
            .expect("grant command permission after denials");
        let accepted = ingress
            .submit_command(&subject.scope, &credential.credential_id, &secret, &value)
            .expect("same command must still be new after denied requests");
        assert_eq!(accepted.status, CommandReceiptStatus::Accepted);

        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("read audit");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::PermissionDenied,
                ServiceAuditOutcome::AuthenticationFailed,
                ServiceAuditOutcome::Authorized,
            ]
        );
        assert!(audit[1].subject.is_none());
        let expected_operation = operation(&value);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected_operation))
        );
    }

    #[test]
    fn integration_ingress_rate_limit_fails_before_command_acceptance() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&grant(&subject))
            .expect("bootstrap command permission");
        install_quota(&store, &subject, 1);
        let clock = TestClock::new(30_000);
        let ingress = IntegrationCommandIngress::new(&clock, &store, &store);

        let first = command("command-quota-a", "quota-key-a", b"a");
        assert_eq!(
            ingress
                .submit_command(&subject.scope, &credential.credential_id, &secret, &first)
                .expect("first request")
                .status,
            CommandReceiptStatus::Accepted
        );

        let second = command("command-quota-b", "quota-key-b", b"b");
        let limited = ingress
            .submit_command(&subject.scope, &credential.credential_id, &secret, &second)
            .expect_err("second request in same window must be rate limited");
        assert_eq!(limited.code, CanonicalErrorCode::RateLimited);
        assert_eq!(limited.retry_after_ms, Some(1_000));

        clock.set(31_000);
        assert_eq!(
            ingress
                .submit_command(&subject.scope, &credential.credential_id, &secret, &second)
                .expect("rate-limited command was never ghost-accepted")
                .status,
            CommandReceiptStatus::Accepted
        );

        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("read audit");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::RateLimited,
                ServiceAuditOutcome::Authorized,
            ]
        );
        assert_eq!(audit[0].operation.as_ref(), Some(&operation(&first)));
        assert_eq!(audit[1].operation.as_ref(), Some(&operation(&second)));
        assert_eq!(audit[2].operation.as_ref(), Some(&operation(&second)));
    }

    #[test]
    fn create_identity_ingress_denial_and_bad_secret_never_create_ghost_identity() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 4);
        let clock = TestClock::new(33_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let value = identity("identity-public-denied");

        let denied = ingress
            .create_identity(&subject.scope, &credential.credential_id, &secret, &value)
            .expect_err("missing identity create permission denied");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(store.identity(&value.scope, &value.identity_id), Ok(None));

        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .create_identity(&subject.scope, &credential.credential_id, &wrong, &value)
            .expect_err("wrong identity credential rejected");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        assert_eq!(store.identity(&value.scope, &value.identity_id), Ok(None));

        store
            .grant_permission(&identity_create_grant(&subject))
            .expect("grant identity create after denials");
        assert_eq!(
            ingress
                .create_identity(&subject.scope, &credential.credential_id, &secret, &value)
                .expect("same Identity remains new after denials"),
            value
        );
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("identity admission audit");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::PermissionDenied,
                ServiceAuditOutcome::AuthenticationFailed,
                ServiceAuditOutcome::Authorized,
            ]
        );
        let expected = identity_operation(&value);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected))
        );
    }

    #[test]
    fn create_identity_ingress_authenticates_audits_and_deduplicates_without_ghosts() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&identity_create_grant(&subject))
            .expect("bootstrap identity create permission");
        install_quota(&store, &subject, 3);
        let clock = TestClock::new(34_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let value = identity("identity-public-create");

        assert_eq!(
            ingress
                .create_identity(&subject.scope, &credential.credential_id, &secret, &value)
                .expect("create identity"),
            value
        );
        assert_eq!(
            ingress
                .create_identity(&subject.scope, &credential.credential_id, &secret, &value)
                .expect("idempotent identity retry"),
            value
        );
        let mut changed = value.clone();
        changed.evidence = IdentityEvidence::SelfAsserted;
        let conflict = ingress
            .create_identity(&subject.scope, &credential.credential_id, &secret, &changed)
            .expect_err("same IdentityId cannot be silently redefined");
        assert_eq!(conflict.code, CanonicalErrorCode::Conflict);
        assert_eq!(
            store.identity(&value.scope, &value.identity_id),
            Ok(Some(value.clone()))
        );
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("read identity audit");
        assert_eq!(audit.len(), 3);
        let expected = identity_operation(&value);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected))
        );
    }

    #[test]
    fn link_identity_ingress_authenticates_audits_deduplicates_and_refuses_relink() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&binding_grant(&subject))
            .expect("bootstrap identity link permission");
        install_quota(&store, &subject, 4);
        store
            .persist_identity(&identity("identity-public-a"))
            .expect("seed target a");
        store
            .persist_identity(&identity("identity-public-b"))
            .expect("seed target b");
        let clock = TestClock::new(35_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let original = binding("identity-public-a", b"External-User-42");

        assert_eq!(
            ingress
                .link_identity(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &original
                )
                .expect("first identity link"),
            original
        );
        assert_eq!(
            ingress
                .link_identity(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &original
                )
                .expect("idempotent identity link retry"),
            original
        );

        let conflicting = binding("identity-public-b", b"External-User-42");
        let conflict = ingress
            .link_identity(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &conflicting,
            )
            .expect_err("public API must not relink an existing external key");
        assert_eq!(conflict.code, CanonicalErrorCode::Conflict);
        assert_eq!(
            store
                .external_identity_binding(
                    &original.scope,
                    &original.integration_id,
                    &original.external_namespace,
                    &original.external_entity_id,
                )
                .expect("raw reference lookup"),
            Some(original.clone())
        );

        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("read identity-link audit");
        assert_eq!(audit.len(), 3);
        assert_eq!(
            audit[0].operation.as_ref(),
            Some(&binding_operation(&original))
        );
        assert_eq!(
            audit[1].operation.as_ref(),
            Some(&binding_operation(&original))
        );
        assert_eq!(
            audit[2].operation.as_ref(),
            Some(&binding_operation(&conflicting))
        );
        assert!(audit.iter().all(|record| {
            record.operation.as_ref().is_some_and(|operation| {
                operation.operation_kind == SERVICE_AUDIT_EXTERNAL_IDENTITY_LINK_OPERATION_KIND
            })
        }));
    }

    #[test]
    fn link_identity_ingress_missing_target_fails_without_ghost_binding() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&binding_grant(&subject))
            .expect("bootstrap link permission");
        install_quota(&store, &subject, 2);
        let clock = TestClock::new(35_500);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let dangling = binding("identity-not-created", b"missing-target-account");

        let error = ingress
            .link_identity(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &dangling,
            )
            .expect_err("new binding cannot target a missing Root Identity");
        assert_eq!(error.code, CanonicalErrorCode::InvalidArgument);
        assert_eq!(
            store
                .external_identity_binding(
                    &dangling.scope,
                    &dangling.integration_id,
                    &dangling.external_namespace,
                    &dangling.external_entity_id,
                )
                .expect("lookup after missing-target rejection"),
            None
        );
    }

    #[test]
    fn link_identity_ingress_denial_bad_secret_and_rate_limit_never_create_ghost_binding() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 2);
        store
            .persist_identity(&identity("identity-guarded-a"))
            .expect("seed guarded a");
        store
            .persist_identity(&identity("identity-guarded-b"))
            .expect("seed guarded b");
        let clock = TestClock::new(36_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let first = binding("identity-guarded-a", b"opaque-guarded-a");

        let denied = ingress
            .link_identity(&subject.scope, &credential.credential_id, &secret, &first)
            .expect_err("missing identity link permission denied");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(
            store
                .external_identity_binding(
                    &first.scope,
                    &first.integration_id,
                    &first.external_namespace,
                    &first.external_entity_id,
                )
                .expect("lookup after denial"),
            None
        );

        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .link_identity(&subject.scope, &credential.credential_id, &wrong, &first)
            .expect_err("wrong secret rejected");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        store
            .grant_permission(&binding_grant(&subject))
            .expect("grant identity link permission");
        assert_eq!(
            ingress
                .link_identity(&subject.scope, &credential.credential_id, &secret, &first)
                .expect("same binding remains new after denials"),
            first
        );

        let second = binding("identity-guarded-b", b"opaque-guarded-b");
        let limited = ingress
            .link_identity(&subject.scope, &credential.credential_id, &secret, &second)
            .expect_err("quota must precede binding mutation");
        assert_eq!(limited.code, CanonicalErrorCode::RateLimited);
        assert_eq!(
            store
                .external_identity_binding(
                    &second.scope,
                    &second.integration_id,
                    &second.external_namespace,
                    &second.external_entity_id,
                )
                .expect("lookup rate-limited binding"),
            None
        );

        clock.set(37_000);
        assert_eq!(
            ingress
                .link_identity(&subject.scope, &credential.credential_id, &secret, &second)
                .expect("new quota window permits previously blocked link"),
            second
        );
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("read guarded link audit");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::PermissionDenied,
                ServiceAuditOutcome::AuthenticationFailed,
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::RateLimited,
                ServiceAuditOutcome::Authorized,
            ]
        );
    }

    #[test]
    fn get_identity_ingress_hides_existence_until_authorized_and_maps_missing_to_not_found() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 5);
        let existing = identity("identity-public-read");
        store.persist_identity(&existing).expect("seed identity");
        let clock = TestClock::new(38_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);

        let denied = ingress
            .get_identity(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &existing.scope,
                &existing.identity_id,
            )
            .expect_err("missing read permission must hide existing identity");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);

        store
            .grant_permission(&identity_read_grant(&subject))
            .expect("grant identity read");
        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .get_identity(
                &subject.scope,
                &credential.credential_id,
                &wrong,
                &existing.scope,
                &existing.identity_id,
            )
            .expect_err("bad credential must not expose identity existence");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        assert_eq!(
            ingress
                .get_identity(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &existing.scope,
                    &existing.identity_id,
                )
                .expect("authorized identity read"),
            existing
        );

        let missing = IdentityId::from_opaque(oid("identity-public-missing"));
        let not_found = ingress
            .get_identity(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &scope(),
                &missing,
            )
            .expect_err("authorized missing identity is not found");
        assert_eq!(not_found.code, CanonicalErrorCode::NotFound);
        assert!(!not_found.retryable);

        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("identity read audit");
        assert_eq!(audit.len(), 4);
        assert_eq!(
            audit[0].operation.as_ref(),
            Some(&identity_read_operation(&existing.identity_id))
        );
        assert_eq!(
            audit[1].operation.as_ref(),
            Some(&identity_read_operation(&existing.identity_id))
        );
        assert_eq!(
            audit[2].operation.as_ref(),
            Some(&identity_read_operation(&existing.identity_id))
        );
        assert_eq!(
            audit[3].operation.as_ref(),
            Some(&identity_read_operation(&missing))
        );
    }

    #[test]
    fn resolve_identity_binding_ingress_uses_canonical_owner_and_minimizes_audit_metadata() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 4);
        let target = identity("identity-resolve-target");
        store
            .persist_identity(&target)
            .expect("seed target identity");
        let linked = binding("identity-resolve-target", b"Secret-External-Entity-42");
        store
            .persist_external_identity_binding(&linked)
            .expect("seed binding");
        let clock = TestClock::new(39_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);

        let denied = ingress
            .resolve_identity_binding(
                &subject.scope,
                &credential.credential_id,
                &secret,
                ExternalIdentityBindingLookup::new(
                    &linked.scope,
                    &linked.integration_id,
                    &linked.external_namespace,
                    &linked.external_entity_id,
                ),
            )
            .expect_err("missing binding read permission must hide binding");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        store
            .grant_permission(&binding_read_grant(&subject))
            .expect("grant binding read");
        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .resolve_identity_binding(
                &subject.scope,
                &credential.credential_id,
                &wrong,
                ExternalIdentityBindingLookup::new(
                    &linked.scope,
                    &linked.integration_id,
                    &linked.external_namespace,
                    &linked.external_entity_id,
                ),
            )
            .expect_err("bad credential must not expose binding existence");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        assert_eq!(
            ingress
                .resolve_identity_binding(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    ExternalIdentityBindingLookup::new(
                        &linked.scope,
                        &linked.integration_id,
                        &linked.external_namespace,
                        &linked.external_entity_id,
                    ),
                )
                .expect("authorized binding resolution"),
            linked
        );

        let not_found = ingress
            .resolve_identity_binding(
                &subject.scope,
                &credential.credential_id,
                &secret,
                ExternalIdentityBindingLookup::new(
                    &linked.scope,
                    &linked.integration_id,
                    &linked.external_namespace,
                    b"missing-external-entity",
                ),
            )
            .expect_err("authorized missing binding is not found");
        assert_eq!(not_found.code, CanonicalErrorCode::NotFound);

        let expected = binding_read_operation(&linked.integration_id);
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("binding read audit");
        assert_eq!(audit.len(), 4);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected))
        );
        let audit_debug = format!("{audit:?}");
        assert!(!audit_debug.contains("Secret-External-Entity-42"));
        assert!(!audit_debug.contains("missing-external-entity"));
        assert!(!audit_debug.contains("vendor.example.account"));
    }

    #[test]
    fn create_conversation_ingress_authenticates_audits_deduplicates_and_conflicts() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&conversation_write_grant(&subject))
            .expect("bootstrap conversation write permission");
        install_quota(&store, &subject, 3);
        let clock = TestClock::new(41_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let value = conversation("conversation-public-create");

        assert_eq!(
            ingress
                .create_conversation(&subject.scope, &credential.credential_id, &secret, &value)
                .expect("create conversation"),
            value
        );
        assert_eq!(
            ingress
                .create_conversation(&subject.scope, &credential.credential_id, &secret, &value)
                .expect("idempotent conversation retry"),
            value
        );
        let mut changed = value.clone();
        changed.conversation.kind = ConversationKind::Broadcast;
        let conflict = ingress
            .create_conversation(&subject.scope, &credential.credential_id, &secret, &changed)
            .expect_err("same ConversationId cannot be redefined");
        assert_eq!(conflict.code, CanonicalErrorCode::Conflict);
        assert_eq!(
            store.conversation(&value.scope, &value.conversation.conversation_id),
            Ok(Some(value.clone()))
        );
        let expected = conversation_create_operation(&value);
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("conversation create audit");
        assert_eq!(audit.len(), 3);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected))
        );
    }

    #[test]
    fn create_conversation_denial_and_bad_secret_never_create_ghost_conversation() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 4);
        let clock = TestClock::new(42_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let value = conversation("conversation-public-denied");

        let denied = ingress
            .create_conversation(&subject.scope, &credential.credential_id, &secret, &value)
            .expect_err("missing conversation write permission denied");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(
            store.conversation(&value.scope, &value.conversation.conversation_id),
            Ok(None)
        );
        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .create_conversation(&subject.scope, &credential.credential_id, &wrong, &value)
            .expect_err("wrong conversation credential rejected");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        assert_eq!(
            store.conversation(&value.scope, &value.conversation.conversation_id),
            Ok(None)
        );

        store
            .grant_permission(&conversation_write_grant(&subject))
            .expect("grant conversation write after denials");
        assert_eq!(
            ingress
                .create_conversation(&subject.scope, &credential.credential_id, &secret, &value)
                .expect("same Conversation remains new after denials"),
            value
        );
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("conversation admission audit");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::PermissionDenied,
                ServiceAuditOutcome::AuthenticationFailed,
                ServiceAuditOutcome::Authorized,
            ]
        );
        let expected = conversation_create_operation(&value);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected))
        );
    }

    #[test]
    fn get_conversation_hides_existence_until_authorized_and_maps_missing_to_not_found() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 4);
        let existing = conversation("conversation-public-read");
        store
            .persist_conversation(&existing)
            .expect("seed conversation");
        let clock = TestClock::new(43_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);

        let denied = ingress
            .get_conversation(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &existing.scope,
                &existing.conversation.conversation_id,
            )
            .expect_err("missing read permission must hide existing conversation");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        store
            .grant_permission(&conversation_read_grant(&subject))
            .expect("grant conversation read");
        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .get_conversation(
                &subject.scope,
                &credential.credential_id,
                &wrong,
                &existing.scope,
                &existing.conversation.conversation_id,
            )
            .expect_err("bad credential must not expose conversation existence");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        assert_eq!(
            ingress
                .get_conversation(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &existing.scope,
                    &existing.conversation.conversation_id,
                )
                .expect("authorized conversation read"),
            existing
        );

        let missing = ConversationId::from_opaque(oid("conversation-public-missing"));
        let not_found = ingress
            .get_conversation(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &scope(),
                &missing,
            )
            .expect_err("authorized missing conversation is not found");
        assert_eq!(not_found.code, CanonicalErrorCode::NotFound);
        assert!(!not_found.retryable);

        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("conversation read audit");
        assert_eq!(audit.len(), 4);
        let existing_op = conversation_read_operation(&existing.conversation.conversation_id);
        assert!(
            audit[..3]
                .iter()
                .all(|record| record.operation.as_ref() == Some(&existing_op))
        );
        assert_eq!(
            audit[3].operation.as_ref(),
            Some(&conversation_read_operation(&missing))
        );
    }

    #[test]
    fn send_message_ingress_authenticates_audits_deduplicates_and_conflicts() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&message_write_grant(&subject))
            .expect("bootstrap message write permission");
        install_quota(&store, &subject, 3);
        let conversation = conversation("conversation-public-message-send");
        store
            .persist_conversation(&conversation)
            .expect("seed conversation");
        let value = message(
            &conversation,
            &subject.principal.principal_id,
            "message-public-send",
            b"hello",
        );
        let clock = TestClock::new(44_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);

        let first = ingress
            .send_message(&subject.scope, &credential.credential_id, &secret, &value)
            .expect("first public message send");
        assert_eq!(first.acknowledged_id, value.message_id.as_opaque().clone());
        let duplicate = ingress
            .send_message(&subject.scope, &credential.credential_id, &secret, &value)
            .expect("idempotent public message retry");
        assert_eq!(duplicate, first);

        let mut changed = value.clone();
        changed.content = b"changed".to_vec();
        let conflict = ingress
            .send_message(&subject.scope, &credential.credential_id, &secret, &changed)
            .expect_err("same MessageId cannot be redefined");
        assert_eq!(conflict.code, CanonicalErrorCode::Conflict);

        let persisted = store
            .message(&value.scope, &value.message_id)
            .expect("raw canonical lookup")
            .expect("message exists");
        assert_eq!(persisted.delivery_state, DeliveryState::Persisted);
        assert_eq!(persisted.content, b"hello");
        let expected = message_send_operation(&value.message_id);
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("message send audit");
        assert_eq!(audit.len(), 3);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected))
        );
    }

    #[test]
    fn send_message_failures_never_create_ghost_message() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 5);
        let conversation = conversation("conversation-public-message-guarded");
        let value = message(
            &conversation,
            &subject.principal.principal_id,
            "message-public-guarded",
            b"guarded",
        );
        let clock = TestClock::new(45_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);

        let denied = ingress
            .send_message(&subject.scope, &credential.credential_id, &secret, &value)
            .expect_err("missing message write permission denied");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(store.message(&value.scope, &value.message_id), Ok(None));

        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .send_message(&subject.scope, &credential.credential_id, &wrong, &value)
            .expect_err("bad message credential rejected");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        assert_eq!(store.message(&value.scope, &value.message_id), Ok(None));

        store
            .grant_permission(&message_write_grant(&subject))
            .expect("grant message write after denials");
        let mut forged_origin = value.clone();
        forged_origin.origin.principal_id = Some(PrincipalId::from_opaque(oid("forged-origin")));
        let provenance_denied = ingress
            .send_message(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &forged_origin,
            )
            .expect_err("authenticated Service Principal cannot hide behind another origin");
        assert_eq!(provenance_denied.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(store.message(&value.scope, &value.message_id), Ok(None));

        let missing_conversation = ingress
            .send_message(&subject.scope, &credential.credential_id, &secret, &value)
            .expect_err("missing Conversation must reject Message");
        assert_eq!(
            missing_conversation.code,
            CanonicalErrorCode::InvalidArgument
        );
        assert_eq!(store.message(&value.scope, &value.message_id), Ok(None));

        store
            .persist_conversation(&conversation)
            .expect("persist required conversation");
        assert_eq!(
            ingress
                .send_message(&subject.scope, &credential.credential_id, &secret, &value)
                .expect("same Message remains new after failures")
                .acknowledged_id,
            value.message_id.as_opaque().clone()
        );
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("guarded message audit");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::PermissionDenied,
                ServiceAuditOutcome::AuthenticationFailed,
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::Authorized,
            ]
        );
    }

    #[test]
    fn get_message_hides_existence_until_authorized_and_returns_persisted_state() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 4);
        let conversation = conversation("conversation-public-message-read");
        store
            .persist_conversation(&conversation)
            .expect("seed conversation");
        let value = message(
            &conversation,
            &subject.principal.principal_id,
            "message-public-read",
            b"persisted",
        );
        store.persist_message(&value).expect("seed message");
        let clock = TestClock::new(46_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);

        let denied = ingress
            .get_message(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &value.scope,
                &value.message_id,
            )
            .expect_err("missing read permission must hide existing message");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        store
            .grant_permission(&message_read_grant(&subject))
            .expect("grant message read");
        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .get_message(
                &subject.scope,
                &credential.credential_id,
                &wrong,
                &value.scope,
                &value.message_id,
            )
            .expect_err("bad credential must not expose message existence");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);

        let loaded = ingress
            .get_message(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &value.scope,
                &value.message_id,
            )
            .expect("authorized message read");
        assert_eq!(loaded.delivery_state, DeliveryState::Persisted);
        assert_eq!(loaded.content, value.content);

        let missing = MessageId::from_opaque(oid("message-public-missing"));
        let not_found = ingress
            .get_message(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &scope(),
                &missing,
            )
            .expect_err("authorized missing message is not found");
        assert_eq!(not_found.code, CanonicalErrorCode::NotFound);
        assert!(!not_found.retryable);

        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("message read audit");
        assert_eq!(audit.len(), 4);
        let existing = message_read_operation(&value.message_id);
        assert!(
            audit[..3]
                .iter()
                .all(|record| record.operation.as_ref() == Some(&existing))
        );
        assert_eq!(
            audit[3].operation.as_ref(),
            Some(&message_read_operation(&missing))
        );
    }

    #[test]
    fn create_communication_intent_ingress_audits_deduplicates_and_conflicts() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&intent_write_grant(&subject))
            .expect("bootstrap intent write permission");
        install_quota(&store, &subject, 3);
        let clock = TestClock::new(47_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let value = communication_intent("intent-public-create", b"contact target");

        assert_eq!(
            ingress
                .create_communication_intent(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &value
                )
                .expect("create intent")
                .acknowledged_id,
            value.intent_id.as_opaque().clone()
        );
        let mut reordered = value.clone();
        reordered
            .constraints
            .allowed_transport_capabilities
            .reverse();
        reordered.extensions.reverse();
        assert_eq!(
            ingress
                .create_communication_intent(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &reordered,
                )
                .expect("canonical duplicate intent")
                .acknowledged_id,
            value.intent_id.as_opaque().clone()
        );
        let mut changed = value.clone();
        changed.payload.push(b'!');
        let conflict = ingress
            .create_communication_intent(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &changed,
            )
            .expect_err("same scoped IntentId cannot change semantics");
        assert_eq!(conflict.code, CanonicalErrorCode::Conflict);
        assert_eq!(
            store.communication_intent(&value.scope, &value.intent_id),
            Ok(Some(
                canonical_communication_intent(&value).expect("canonical intent")
            ))
        );
        let expected = intent_create_operation(&value.intent_id);
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("intent create audit");
        assert_eq!(audit.len(), 3);
        assert!(
            audit
                .iter()
                .all(|record| record.operation.as_ref() == Some(&expected))
        );
    }

    #[test]
    fn create_communication_intent_failures_never_create_ghost_intent() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 3);
        let clock = TestClock::new(48_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);
        let value = communication_intent("intent-public-guarded", b"guarded");

        let denied = ingress
            .create_communication_intent(&subject.scope, &credential.credential_id, &secret, &value)
            .expect_err("missing intent write permission denied");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(
            store.communication_intent(&value.scope, &value.intent_id),
            Ok(None)
        );

        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .create_communication_intent(&subject.scope, &credential.credential_id, &wrong, &value)
            .expect_err("bad intent credential rejected");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        assert_eq!(
            store.communication_intent(&value.scope, &value.intent_id),
            Ok(None)
        );

        store
            .grant_permission(&intent_write_grant(&subject))
            .expect("grant intent write after denials");
        let mut invalid = value.clone();
        invalid.constraints.forbidden_transport_capabilities =
            invalid.constraints.allowed_transport_capabilities.clone();
        let invalid_error = ingress
            .create_communication_intent(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &invalid,
            )
            .expect_err("contradictory constraints rejected");
        assert_eq!(invalid_error.code, CanonicalErrorCode::InvalidArgument);
        assert_eq!(
            store.communication_intent(&value.scope, &value.intent_id),
            Ok(None)
        );

        assert_eq!(
            ingress
                .create_communication_intent(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &value
                )
                .expect("same Intent remains new after failures")
                .acknowledged_id,
            value.intent_id.as_opaque().clone()
        );
        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("guarded intent audit");
        assert_eq!(
            audit
                .iter()
                .map(|record| record.outcome)
                .collect::<Vec<_>>(),
            vec![
                ServiceAuditOutcome::PermissionDenied,
                ServiceAuditOutcome::AuthenticationFailed,
                ServiceAuditOutcome::Authorized,
                ServiceAuditOutcome::Authorized,
            ]
        );
    }

    #[test]
    fn get_communication_intent_hides_existence_until_authorized() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        install_quota(&store, &subject, 3);
        let value = communication_intent("intent-public-read", b"read me");
        store
            .persist_communication_intent(&value)
            .expect("seed intent");
        let expected = canonical_communication_intent(&value).expect("canonical intent");
        let clock = TestClock::new(49_000);
        let ingress = IntegrationIngress::new(&clock, &store, &store);

        let denied = ingress
            .get_communication_intent(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &value.scope,
                &value.intent_id,
            )
            .expect_err("missing read permission must hide existing intent");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        store
            .grant_permission(&intent_read_grant(&subject))
            .expect("grant intent read");
        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xA5; 32]);
        let unauthenticated = ingress
            .get_communication_intent(
                &subject.scope,
                &credential.credential_id,
                &wrong,
                &value.scope,
                &value.intent_id,
            )
            .expect_err("bad credential must not expose intent existence");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);
        assert_eq!(
            ingress
                .get_communication_intent(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &value.scope,
                    &value.intent_id,
                )
                .expect("authorized intent read"),
            expected
        );
        let missing = IntentId::from_opaque(oid("intent-public-missing"));
        let not_found = ingress
            .get_communication_intent(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &scope(),
                &missing,
            )
            .expect_err("authorized missing intent is not found");
        assert_eq!(not_found.code, CanonicalErrorCode::NotFound);
        assert!(!not_found.retryable);

        let audit = store
            .service_audit_records(&subject.scope, 8)
            .expect("intent read audit");
        assert_eq!(audit.len(), 4);
        let existing = intent_read_operation(&value.intent_id);
        assert!(
            audit[..3]
                .iter()
                .all(|record| record.operation.as_ref() == Some(&existing))
        );
        assert_eq!(
            audit[3].operation.as_ref(),
            Some(&intent_read_operation(&missing))
        );
    }

    #[test]
    fn operation_audit_lookup_uses_existing_audit_read_permission() {
        let store = MemoryLocalStore::default();
        let mut admin = service();
        admin.principal.kind = PrincipalKind::Person;
        admin.principal.principal_id = PrincipalId::from_opaque(oid("audit-admin"));
        let command = command("command-audit-lookup", "lookup-key", b"payload");
        let operation = operation(&command);
        let service = service();
        let (credential, secret) = issue_service_credential(&service).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("bootstrap credential");
        store
            .grant_permission(&grant(&service))
            .expect("bootstrap command permission");
        install_quota(&store, &service, 2);
        IntegrationCommandIngress::new(&TestClock::new(40_000), &store, &store)
            .submit_command(&service.scope, &credential.credential_id, &secret, &command)
            .expect("create operation-bound audit");

        let runtime = ucr_core::AuthorizedDurableRuntime::new(&store, &store);
        assert!(matches!(
            runtime.service_audit_records_for_operation(&admin, &scope(), &operation, 8),
            Err(ucr_core::AuthorizedMutationError::Authorization(_))
        ));
        store
            .grant_permission(&PermissionGrant {
                grantee: admin.clone(),
                permission: SERVICE_AUDIT_READ_PERMISSION.to_owned(),
                scope: PermissionScope::Exact(scope()),
            })
            .expect("grant existing audit read permission");
        let rows = runtime
            .service_audit_records_for_operation(&admin, &scope(), &operation, 8)
            .expect("authorized exact operation lookup");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].operation.as_ref(), Some(&operation));
    }
}

const MAX_UNIVERSAL_CONFERENCE_PARTICIPANTS: usize = 1024;
const MAX_UNIVERSAL_CONFERENCE_PARTICIPANT_SCAN_ITEMS: usize =
    MAX_UNIVERSAL_CONFERENCE_PARTICIPANTS + 1;

fn has_conflicting_active_conference_owner(
    state: &MemoryState,
    scope: &TenantScope,
    conference_id: &ucr_model::GroupId,
    participant: &PrincipalRef,
) -> bool {
    state
        .universal_conference_participants
        .values()
        .any(|existing| {
            existing.scope == *scope
                && existing.conference_id == *conference_id
                && existing.active
                && existing.role == ConferenceParticipantRole::Owner
                && existing.participant != *participant
        })
}

fn recording_key(scope: &TenantScope, recording_id: &RecordingId) -> RecordingKey {
    (
        scope_key(scope),
        recording_id.as_opaque().as_str().to_owned(),
    )
}

fn recording_provider_operation_key(
    request: &RecordingProviderRequest,
) -> RecordingProviderOperationKey {
    (
        recording_key(&request.scope, &request.recording_id),
        request.lifecycle_revision,
        request.operation,
    )
}

fn map_recording_protocol_error(error: RecordingProtocolError) -> DurableStoreError {
    match error {
        RecordingProtocolError::InvalidPolicy
        | RecordingProtocolError::InvalidSession
        | RecordingProtocolError::InvalidConsent
        | RecordingProtocolError::Overflow => DurableStoreError::InvalidRecord,
        RecordingProtocolError::InvalidTransition
        | RecordingProtocolError::ConsentRequired
        | RecordingProtocolError::Expired => DurableStoreError::Conflict,
    }
}

fn transition_recording<F>(
    state: &mut MemoryState,
    key: &RecordingKey,
    expected_revision: u64,
    transition: F,
) -> Result<RecordingSession, DurableStoreError>
where
    F: FnOnce(&RecordingSession) -> Result<RecordingSession, RecordingProtocolError>,
{
    let current = state
        .recordings
        .get(key)
        .cloned()
        .ok_or(DurableStoreError::Conflict)?;
    if current.revision != expected_revision {
        return Err(DurableStoreError::Conflict);
    }
    let next = transition(&current).map_err(map_recording_protocol_error)?;
    state.recordings.insert(key.clone(), next.clone());
    Ok(next)
}

const fn recording_lifecycle_event_type(state: RecordingState) -> Option<&'static str> {
    match state {
        RecordingState::Active => Some("ucr.recording.started"),
        RecordingState::Stopped => Some("ucr.recording.stopped"),
        RecordingState::Expired => Some("ucr.recording.expired"),
        RecordingState::Deleted => Some("ucr.recording.deleted"),
        RecordingState::WaitingForConsent | RecordingState::Ready => None,
    }
}

fn validate_recording_lifecycle_event(
    current: &RecordingSession,
    next: &RecordingSession,
    event: Option<&EventEnvelope>,
) -> Result<(), DurableStoreError> {
    let expected_type = if current.state == next.state {
        None
    } else {
        recording_lifecycle_event_type(next.state)
    };
    match (expected_type, event) {
        (None, None) => Ok(()),
        (Some(expected_type), Some(event))
            if event.scope == current.scope
                && event.event_type == expected_type
                && event.logical_order == next.revision =>
        {
            canonical_event(event).map(|_| ()).map_err(map_event_error)
        }
        _ => Err(DurableStoreError::InvalidRecord),
    }
}

fn transition_recording_with_event<F>(
    state: &mut MemoryState,
    key: &RecordingKey,
    expected_revision: u64,
    transition: F,
    event: Option<&EventEnvelope>,
) -> Result<RecordingSession, DurableStoreError>
where
    F: FnOnce(&RecordingSession) -> Result<RecordingSession, RecordingProtocolError>,
{
    let current = state
        .recordings
        .get(key)
        .cloned()
        .ok_or(DurableStoreError::Conflict)?;
    if current.revision != expected_revision {
        return Err(DurableStoreError::Conflict);
    }
    let next = transition(&current).map_err(map_recording_protocol_error)?;
    validate_recording_lifecycle_event(&current, &next, event)?;
    if next == current {
        return Ok(current);
    }
    state.recordings.insert(key.clone(), next.clone());
    if let Some(event) = event
        && let Err(error) = append_event_to_memory_state(state, event)
    {
        state.recordings.insert(key.clone(), current);
        return Err(error);
    }
    Ok(next)
}

fn transition_recording_with_event_and_provider_operation<F>(
    state: &mut MemoryState,
    key: &RecordingKey,
    expected_revision: u64,
    transition: F,
    event: &EventEnvelope,
    operation: RecordingProviderOperation,
) -> Result<RecordingSession, DurableStoreError>
where
    F: FnOnce(&RecordingSession) -> Result<RecordingSession, RecordingProtocolError>,
{
    let current = state
        .recordings
        .get(key)
        .cloned()
        .ok_or(DurableStoreError::Conflict)?;
    if current.revision != expected_revision {
        return Err(DurableStoreError::Conflict);
    }
    let next = transition(&current).map_err(map_recording_protocol_error)?;
    validate_recording_lifecycle_event(&current, &next, Some(event))?;
    if next == current {
        return Ok(current);
    }

    let record = RecordingProviderOperationRecord {
        request: RecordingProviderRequest::for_session(&next, operation),
        state: RecordingProviderOperationState::Pending,
        attempts: 0,
        available_at_unix_ms: event.wall_time_unix_ms,
    };
    let provider_key = recording_provider_operation_key(&record.request);
    if state
        .recording_provider_operations
        .contains_key(&provider_key)
    {
        return Err(DurableStoreError::Conflict);
    }

    state.recordings.insert(key.clone(), next.clone());
    state
        .recording_provider_operations
        .insert(provider_key.clone(), record);
    if let Err(error) = append_event_to_memory_state(state, event) {
        state.recordings.insert(key.clone(), current);
        state.recording_provider_operations.remove(&provider_key);
        return Err(error);
    }
    Ok(next)
}

impl RecordingStore for MemoryLocalStore {
    fn persist_recording(
        &self,
        recording: &RecordingSession,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_recording_session(recording).map_err(map_recording_protocol_error)?;
        let key = recording_key(&recording.scope, &recording.recording_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.recordings.get(&key) {
            return if existing == recording {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state.recordings.insert(key, recording.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn recording(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
    ) -> Result<Option<RecordingSession>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .recordings
            .get(&recording_key(scope, recording_id))
            .cloned())
    }

    fn active_recordings_for_call(
        &self,
        scope: &TenantScope,
        call_id: &CallId,
        limit: usize,
    ) -> Result<Vec<RecordingSession>, DurableStoreError> {
        if limit == 0 || limit > MAX_ACTIVE_RECORDINGS_PER_CALL {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut active = state
            .recordings
            .values()
            .filter(|recording| {
                recording.scope == *scope
                    && recording.call_id == *call_id
                    && recording.state == RecordingState::Active
            })
            .cloned()
            .collect::<Vec<_>>();
        active.sort_by(|left, right| {
            left.recording_id
                .as_opaque()
                .as_str()
                .cmp(right.recording_id.as_opaque().as_str())
        });
        if active.len() > limit {
            return Err(DurableStoreError::Full);
        }
        Ok(active)
    }

    fn recordings_due_for_expiry(
        &self,
        now_unix_ms: i64,
        limit: usize,
    ) -> Result<Vec<RecordingSession>, DurableStoreError> {
        if limit == 0 || limit > MAX_RECORDING_RETENTION_BATCH {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut due = state
            .recordings
            .values()
            .filter(|recording| {
                recording.expires_at_unix_ms <= now_unix_ms
                    && !matches!(
                        recording.state,
                        RecordingState::Expired | RecordingState::Deleted
                    )
            })
            .cloned()
            .collect::<Vec<_>>();
        due.sort_by(|left, right| {
            left.expires_at_unix_ms
                .cmp(&right.expires_at_unix_ms)
                .then_with(|| {
                    left.scope
                        .tenant_id
                        .as_opaque()
                        .as_str()
                        .cmp(right.scope.tenant_id.as_opaque().as_str())
                })
                .then_with(|| {
                    left.scope
                        .namespace_id
                        .is_some()
                        .cmp(&right.scope.namespace_id.is_some())
                })
                .then_with(|| {
                    left.scope
                        .namespace_id
                        .as_ref()
                        .map(|value| value.as_opaque().as_str())
                        .unwrap_or_default()
                        .cmp(
                            right
                                .scope
                                .namespace_id
                                .as_ref()
                                .map(|value| value.as_opaque().as_str())
                                .unwrap_or_default(),
                        )
                })
                .then_with(|| {
                    left.recording_id
                        .as_opaque()
                        .as_str()
                        .cmp(right.recording_id.as_opaque().as_str())
                })
        });
        due.truncate(limit);
        Ok(due)
    }

    fn set_recording_consent(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        participant: &PrincipalRef,
        consent_state: RecordingConsentState,
        now_unix_ms: i64,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| apply_recording_consent(current, participant, consent_state, now_unix_ms),
        )
    }

    fn start_recording(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| start_recording(current, now_unix_ms),
        )
    }

    fn stop_recording(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| stop_recording(current, now_unix_ms),
        )
    }

    fn expire_recording(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| expire_recording(current, now_unix_ms),
        )
    }

    fn set_recording_consent_with_event(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        participant: &PrincipalRef,
        consent_state: RecordingConsentState,
        now_unix_ms: i64,
        event: Option<&EventEnvelope>,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| apply_recording_consent(current, participant, consent_state, now_unix_ms),
            event,
        )
    }

    fn set_recording_consent_with_event_and_provider_stop(
        &self,
        request: RecordingConsentProviderStopRequest<'_>,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event_and_provider_operation(
            &mut state,
            &recording_key(request.scope, request.recording_id),
            request.expected_revision,
            |current| {
                apply_recording_consent(
                    current,
                    request.participant,
                    request.state,
                    request.now_unix_ms,
                )
            },
            request.event,
            RecordingProviderOperation::Stop,
        )
    }

    fn start_recording_with_event(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
        event: &EventEnvelope,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| start_recording(current, now_unix_ms),
            Some(event),
        )
    }

    fn start_recording_with_event_and_provider_operation(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
        event: &EventEnvelope,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event_and_provider_operation(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| start_recording(current, now_unix_ms),
            event,
            RecordingProviderOperation::Start,
        )
    }

    fn stop_recording_with_event(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
        event: &EventEnvelope,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| stop_recording(current, now_unix_ms),
            Some(event),
        )
    }

    fn stop_recording_with_event_and_provider_operation(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
        event: &EventEnvelope,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event_and_provider_operation(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| stop_recording(current, now_unix_ms),
            event,
            RecordingProviderOperation::Stop,
        )
    }

    fn expire_recording_with_event(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
        event: &EventEnvelope,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| expire_recording(current, now_unix_ms),
            Some(event),
        )
    }

    fn expire_recording_with_event_and_provider_operation(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
        event: &EventEnvelope,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event_and_provider_operation(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| expire_recording(current, now_unix_ms),
            event,
            RecordingProviderOperation::Delete,
        )
    }

    fn delete_recording(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| delete_recording(current, now_unix_ms),
        )
    }

    fn delete_recording_with_event(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
        event: &EventEnvelope,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| delete_recording(current, now_unix_ms),
            Some(event),
        )
    }
    fn delete_recording_with_event_and_provider_operation(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        expected_revision: u64,
        now_unix_ms: i64,
        event: &EventEnvelope,
    ) -> Result<RecordingSession, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        transition_recording_with_event_and_provider_operation(
            &mut state,
            &recording_key(scope, recording_id),
            expected_revision,
            |current| delete_recording(current, now_unix_ms),
            event,
            RecordingProviderOperation::Delete,
        )
    }
}

impl RecordingProviderOperationStore for MemoryLocalStore {
    fn prepare_recording_provider_operation(
        &self,
        record: &RecordingProviderOperationRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        if record.request.lifecycle_revision == 0
            || record.request.expires_at_unix_ms < 0
            || record.available_at_unix_ms < 0
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        let key = recording_provider_operation_key(&record.request);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.recording_provider_operations.get(&key) {
            return if existing == record {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        state
            .recording_provider_operations
            .insert(key, record.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn pending_recording_provider_operations(
        &self,
        now_unix_ms: i64,
        limit: usize,
    ) -> Result<Vec<RecordingProviderOperationRecord>, DurableStoreError> {
        if limit == 0 || limit > MAX_RECORDING_PROVIDER_OPERATION_BATCH {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut rows = state
            .recording_provider_operations
            .values()
            .filter(|record| {
                record.state == RecordingProviderOperationState::Pending
                    && record.available_at_unix_ms <= now_unix_ms
            })
            .cloned()
            .collect::<Vec<_>>();
        rows.sort_by(|left, right| {
            left.available_at_unix_ms
                .cmp(&right.available_at_unix_ms)
                .then_with(|| {
                    left.request
                        .recording_id
                        .as_opaque()
                        .as_str()
                        .cmp(right.request.recording_id.as_opaque().as_str())
                })
                .then_with(|| {
                    left.request
                        .lifecycle_revision
                        .cmp(&right.request.lifecycle_revision)
                })
        });
        rows.truncate(limit);
        Ok(rows)
    }

    fn recording_provider_operation(
        &self,
        request: &RecordingProviderRequest,
    ) -> Result<Option<RecordingProviderOperationRecord>, DurableStoreError> {
        let key = recording_provider_operation_key(request);
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        match state.recording_provider_operations.get(&key) {
            Some(record) if record.request == *request => Ok(Some(record.clone())),
            Some(_) => Err(DurableStoreError::Conflict),
            None => Ok(None),
        }
    }

    fn latest_recording_provider_operation(
        &self,
        scope: &TenantScope,
        recording_id: &RecordingId,
        operation: RecordingProviderOperation,
        max_lifecycle_revision: u64,
    ) -> Result<Option<RecordingProviderOperationRecord>, DurableStoreError> {
        if max_lifecycle_revision == 0 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .recording_provider_operations
            .values()
            .filter(|record| {
                record.request.scope == *scope
                    && record.request.recording_id == *recording_id
                    && record.request.operation == operation
                    && record.request.lifecycle_revision <= max_lifecycle_revision
            })
            .max_by_key(|record| record.request.lifecycle_revision)
            .cloned())
    }

    fn mark_recording_provider_operation_applied(
        &self,
        request: &RecordingProviderRequest,
    ) -> Result<(), DurableStoreError> {
        let key = recording_provider_operation_key(request);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let record = state
            .recording_provider_operations
            .get_mut(&key)
            .ok_or(DurableStoreError::Conflict)?;
        if record.request != *request {
            return Err(DurableStoreError::Conflict);
        }
        if record.state == RecordingProviderOperationState::Applied {
            return Ok(());
        }
        if record.state != RecordingProviderOperationState::Pending {
            return Err(DurableStoreError::Conflict);
        }
        record.attempts = record.attempts.saturating_add(1);
        record.state = RecordingProviderOperationState::Applied;
        Ok(())
    }

    fn retry_recording_provider_operation(
        &self,
        request: &RecordingProviderRequest,
        next_attempt_unix_ms: i64,
    ) -> Result<(), DurableStoreError> {
        let key = recording_provider_operation_key(request);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let record = state
            .recording_provider_operations
            .get_mut(&key)
            .ok_or(DurableStoreError::Conflict)?;
        if record.request != *request
            || record.state != RecordingProviderOperationState::Pending
            || next_attempt_unix_ms <= record.available_at_unix_ms
        {
            return Err(DurableStoreError::Conflict);
        }
        record.attempts = record
            .attempts
            .checked_add(1)
            .ok_or(DurableStoreError::InvalidRecord)?;
        record.available_at_unix_ms = next_attempt_unix_ms;
        Ok(())
    }

    fn mark_recording_provider_operation_failed(
        &self,
        request: &RecordingProviderRequest,
    ) -> Result<(), DurableStoreError> {
        let key = recording_provider_operation_key(request);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let record = state
            .recording_provider_operations
            .get_mut(&key)
            .ok_or(DurableStoreError::Conflict)?;
        if record.request != *request {
            return Err(DurableStoreError::Conflict);
        }
        if record.state == RecordingProviderOperationState::Failed {
            return Ok(());
        }
        if record.state != RecordingProviderOperationState::Pending {
            return Err(DurableStoreError::Conflict);
        }
        record.attempts = record.attempts.saturating_add(1);
        record.state = RecordingProviderOperationState::Failed;
        Ok(())
    }
}

#[cfg(test)]
mod recording_provider_operation_tests {
    use ucr_core::{
        DurableRecordStatus, RecordingProviderOperation, RecordingProviderOperationRecord,
        RecordingProviderOperationState, RecordingProviderOperationStore, RecordingProviderRequest,
    };
    use ucr_model::{CallId, OpaqueId, RecordingId, TenantId, TenantScope};

    use super::MemoryLocalStore;

    fn opaque(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn request(
        lifecycle_revision: u64,
        operation: RecordingProviderOperation,
    ) -> RecordingProviderRequest {
        RecordingProviderRequest {
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(opaque("tenant-recording-provider-memory")),
                namespace_id: None,
            },
            recording_id: RecordingId::from_opaque(opaque("recording-provider-memory")),
            call_id: CallId::from_opaque(opaque("call-recording-provider-memory")),
            lifecycle_revision,
            operation,
            expires_at_unix_ms: 10_000,
        }
    }

    #[test]
    fn latest_operation_before_revision_finds_authorizing_start() {
        let store = MemoryLocalStore::default();
        for revision in [2_u64, 5] {
            let record = RecordingProviderOperationRecord {
                request: request(revision, RecordingProviderOperation::Start),
                state: RecordingProviderOperationState::Applied,
                attempts: 1,
                available_at_unix_ms: 100,
            };
            assert_eq!(
                store.prepare_recording_provider_operation(&record),
                Ok(DurableRecordStatus::Persisted)
            );
        }

        let current = request(7, RecordingProviderOperation::Start);
        let latest = store
            .latest_recording_provider_operation(
                &current.scope,
                &current.recording_id,
                RecordingProviderOperation::Start,
                7,
            )
            .expect("latest operation")
            .expect("start operation");
        assert_eq!(latest.request.lifecycle_revision, 5);
        assert_eq!(latest.state, RecordingProviderOperationState::Applied);

        assert!(
            store
                .latest_recording_provider_operation(
                    &current.scope,
                    &current.recording_id,
                    RecordingProviderOperation::Start,
                    1,
                )
                .expect("before first")
                .is_none()
        );
    }
}

impl ConferenceJoinGrantStore for MemoryLocalStore {
    fn persist_conference_join_grant(
        &self,
        grant: &ConferenceJoinGrantRecord,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        validate_memory_join_grant(grant)?;
        let key = (
            scope_key(&grant.scope),
            grant.session_id.as_opaque().as_str().to_owned(),
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.conference_join_grants.get(&key) {
            return if existing == grant {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        // Match the SQLite canonical Call/Group fence. A delayed issuer
        // cannot persist a reusable first-party Join after Hangup, even when
        // the signing process still holds an older accepted Call snapshot.
        if grant.integration_id.as_opaque().as_str() == "ucr-first-party-direct-media" {
            let scope = scope_key(&grant.scope);
            let media_key = (scope.clone(), grant.call_id.as_opaque().as_str().to_owned());
            let group_key = (scope, grant.conference_id.as_opaque().as_str().to_owned());
            let media = state
                .calls
                .get(&media_key)
                .ok_or(DurableStoreError::PermissionDenied)?;
            let group = state
                .groups
                .get(&group_key)
                .ok_or(DurableStoreError::PermissionDenied)?;
            if media.conversation.kind != ucr_model::ConversationKind::PrivateGroup
                || media.signalling_state == ucr_model::CallSignallingState::Terminated
                || media.conversation != group.conversation
            {
                return Err(DurableStoreError::PermissionDenied);
            }
        }
        state.conference_join_grants.insert(key, grant.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn conference_join_grant(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<Option<ConferenceJoinGrantRecord>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .conference_join_grants
            .get(&(scope_key(scope), session_id.as_opaque().as_str().to_owned()))
            .cloned())
    }

    fn revoke_conference_join_grant(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<ConferenceJoinGrantRecord, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let grant = state
            .conference_join_grants
            .get_mut(&(scope_key(scope), session_id.as_opaque().as_str().to_owned()))
            .ok_or(DurableStoreError::Conflict)?;
        grant.revoked = true;
        Ok(grant.clone())
    }

    fn redeem_conference_join_grant(
        &self,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<ConferenceJoinGrantRecord, DurableStoreError> {
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let grant = state
            .conference_join_grants
            .get_mut(&(scope_key(scope), session_id.as_opaque().as_str().to_owned()))
            .ok_or(DurableStoreError::Conflict)?;
        if grant.revoked {
            return Err(DurableStoreError::PermissionDenied);
        }
        if grant.use_policy == ConferenceJoinGrantUsePolicy::SingleUse && grant.redeemed {
            return Err(DurableStoreError::Conflict);
        }
        grant.redeemed = true;
        Ok(grant.clone())
    }

    fn prune_expired_conference_join_grants(
        &self,
        now_unix_ms: i64,
    ) -> Result<usize, DurableStoreError> {
        if now_unix_ms < 0 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        // Preserve the exact session ID as an irreversible authorization
        // tombstone. Deleting it would allow idempotent command replay to
        // issue the same credential again with a fresh expiry.
        let hidden = OpaqueId::new("expired").map_err(|_| DurableStoreError::Internal)?;
        let mut sanitized = 0;
        let MemoryState {
            conference_join_grants,
            redacted_join_grants,
            ..
        } = &mut *state;
        for (key, grant) in conference_join_grants.iter_mut() {
            if grant.expires_at_unix_ms > now_unix_ms || redacted_join_grants.contains(key) {
                continue;
            }
            grant.call_id = CallId::from_opaque(hidden.clone());
            grant.integration_id = IntegrationId::from_opaque(hidden.clone());
            grant.participant = PrincipalRef {
                principal_id: ucr_model::PrincipalId::from_opaque(hidden.clone()),
                kind: PrincipalKind::Person,
            };
            grant.device_id = DeviceId::from_opaque(hidden.clone());
            grant.revoked = true;
            grant.redeemed = true;
            redacted_join_grants.insert(key.clone());
            sanitized += 1;
        }
        Ok(sanitized)
    }
}

#[cfg(test)]
mod expired_join_grant_privacy_tests {
    use super::*;
    use ucr_model::{GroupId, TenantId};

    fn opaque(text: &str) -> OpaqueId {
        OpaqueId::new(text).expect("valid opaque test ID")
    }

    #[test]
    fn expired_grants_no_longer_expose_participant_device_or_call_association() {
        let store = MemoryLocalStore::default();
        let base = ConferenceJoinGrantRecord {
            scope: TenantScope {
                tenant_id: TenantId::from_opaque(opaque("tenant-privacy")),
                namespace_id: None,
            },
            conference_id: GroupId::from_opaque(opaque("conference-private")),
            integration_id: IntegrationId::from_opaque(opaque("integration-private")),
            call_id: CallId::from_opaque(opaque("call-sensitive")),
            participant: PrincipalRef {
                principal_id: ucr_model::PrincipalId::from_opaque(opaque("participant-sensitive")),
                kind: PrincipalKind::Person,
            },
            device_id: DeviceId::from_opaque(opaque("device-sensitive")),
            session_id: SessionId::from_opaque(opaque("expired-session")),
            issued_at_unix_ms: 100,
            not_before_unix_ms: 100,
            expires_at_unix_ms: 200,
            use_policy: ConferenceJoinGrantUsePolicy::SingleUse,
            revoked: false,
            redeemed: false,
        };
        assert_eq!(
            store.persist_conference_join_grant(&base),
            Ok(DurableRecordStatus::Persisted)
        );
        let mut valid = base.clone();
        valid.session_id = SessionId::from_opaque(opaque("future-session"));
        valid.expires_at_unix_ms = 400;
        assert_eq!(
            store.persist_conference_join_grant(&valid),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.prune_expired_conference_join_grants(-1),
            Err(DurableStoreError::InvalidRecord)
        );
        assert_eq!(store.prune_expired_conference_join_grants(199), Ok(0));
        assert_eq!(store.prune_expired_conference_join_grants(200), Ok(1));
        let tombstone = store
            .conference_join_grant(&base.scope, &base.session_id)
            .expect("read")
            .expect("must retain replay-blocking session tombstone");
        assert_eq!(tombstone.call_id.as_opaque().as_str(), "expired");
        assert_eq!(tombstone.device_id.as_opaque().as_str(), "expired");
        assert_eq!(
            tombstone.participant.principal_id.as_opaque().as_str(),
            "expired"
        );
        assert!(tombstone.revoked && tombstone.redeemed);
        assert_eq!(
            store.persist_conference_join_grant(&base),
            Err(DurableStoreError::Conflict),
            "same session may never be issued again after metadata sanitization"
        );
        assert_eq!(
            store.conference_join_grant(&valid.scope, &valid.session_id),
            Ok(Some(valid))
        );
        assert_eq!(store.prune_expired_conference_join_grants(200), Ok(0));
        assert_eq!(store.prune_expired_conference_join_grants(400), Ok(1));

        assert_literal_expired_identifiers_still_redact(&store, &base);
    }
    // Legitimate opaque identifiers may equal the old redaction marker.
    // The explicit redaction ledger, rather than string equality, owns state.
    fn assert_literal_expired_identifiers_still_redact(
        store: &MemoryLocalStore,
        base: &ConferenceJoinGrantRecord,
    ) {
        // Legal opaque IDs may literally be "expired". An already revoked
        // and redeemed record is not necessarily sanitized: the principal
        // kind can still expose the real class of participant.
        let marker = opaque("expired");
        let mut colliding = base.clone();
        colliding.session_id = SessionId::from_opaque(opaque("literal-collision-session"));
        colliding.integration_id = IntegrationId::from_opaque(marker.clone());
        colliding.call_id = CallId::from_opaque(marker.clone());
        colliding.participant = PrincipalRef {
            principal_id: ucr_model::PrincipalId::from_opaque(marker.clone()),
            kind: PrincipalKind::ServiceAccount,
        };
        colliding.device_id = DeviceId::from_opaque(marker);
        colliding.expires_at_unix_ms = 500;
        assert_eq!(
            store.persist_conference_join_grant(&colliding),
            Ok(DurableRecordStatus::Persisted),
        );
        store
            .redeem_conference_join_grant(&colliding.scope, &colliding.session_id)
            .expect("mark redeemed");
        store
            .revoke_conference_join_grant(&colliding.scope, &colliding.session_id)
            .expect("mark revoked");
        assert_eq!(store.prune_expired_conference_join_grants(500), Ok(1));
        let cleaned = store
            .conference_join_grant(&colliding.scope, &colliding.session_id)
            .expect("read")
            .expect("replay tombstone remains");
        assert_eq!(cleaned.participant.kind, PrincipalKind::Person);
        assert!(cleaned.revoked && cleaned.redeemed);
        assert_eq!(store.prune_expired_conference_join_grants(500), Ok(0));

        // Even a *Person* with every opaque association literally "expired"
        // must be processed once and only once: content equality cannot
        // stand in for a durable redaction-state bit.
        let mut already_looking_redacted = colliding.clone();
        already_looking_redacted.session_id =
            SessionId::from_opaque(opaque("person-literal-expired"));
        already_looking_redacted.participant.kind = PrincipalKind::Person;
        already_looking_redacted.expires_at_unix_ms = 600;
        assert_eq!(
            store.persist_conference_join_grant(&already_looking_redacted),
            Ok(DurableRecordStatus::Persisted)
        );
        store
            .redeem_conference_join_grant(
                &already_looking_redacted.scope,
                &already_looking_redacted.session_id,
            )
            .expect("redeem Person grant");
        store
            .revoke_conference_join_grant(
                &already_looking_redacted.scope,
                &already_looking_redacted.session_id,
            )
            .expect("revoke Person grant");
        assert_eq!(store.prune_expired_conference_join_grants(600), Ok(1));
        assert_eq!(store.prune_expired_conference_join_grants(600), Ok(0));
    }
}

fn validate_memory_join_grant(grant: &ConferenceJoinGrantRecord) -> Result<(), DurableStoreError> {
    if grant.issued_at_unix_ms < 0
        || grant.not_before_unix_ms < grant.issued_at_unix_ms
        || grant.expires_at_unix_ms <= grant.not_before_unix_ms
        || grant.revoked
        || grant.redeemed
    {
        return Err(DurableStoreError::InvalidRecord);
    }
    Ok(())
}

impl UniversalConferenceStore for MemoryLocalStore {
    fn persist_universal_conference_profile(
        &self,
        profile: &UniversalConferenceProfile,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        let mut profile = profile.clone();
        profile.metadata = ucr_core::canonical_conference_metadata(&profile.metadata)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let profile = &profile;
        if profile.external_conference_id.is_empty()
            || profile.external_conference_id.len() > 512
            || profile.create_idempotency_key.is_empty()
            || profile.create_idempotency_key.len() > 256
            || profile.revision != 1
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        let key = universal_conference_key(&profile.scope, &profile.conference_id);
        let external_key = universal_conference_external_key(
            &profile.scope,
            &profile.integration_id,
            &profile.external_conference_id,
        );
        let idempotency_key = universal_conference_idempotency_key(
            &profile.scope,
            &profile.integration_id,
            &profile.create_idempotency_key,
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if let Some(existing) = state.universal_conferences.get(&key) {
            return if existing == profile {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if let Some(existing_key) = state.universal_conference_external.get(&external_key) {
            return if state.universal_conferences.get(existing_key) == Some(profile) {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if let Some(existing_key) = state.universal_conference_idempotency.get(&idempotency_key) {
            return if state.universal_conferences.get(existing_key) == Some(profile) {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if conference_consumes_resource_quota(profile.lifecycle) {
            ensure_integration_conference_quota(&state, &profile.scope, &profile.integration_id)?;
        }
        state
            .universal_conference_external
            .insert(external_key, key.clone());
        state
            .universal_conference_idempotency
            .insert(idempotency_key, key.clone());
        state.universal_conferences.insert(key, profile.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn universal_conference_profile(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
    ) -> Result<Option<UniversalConferenceProfile>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .universal_conferences
            .get(&universal_conference_key(scope, conference_id))
            .cloned())
    }

    fn universal_conference_profile_for_external(
        &self,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        external_conference_id: &[u8],
    ) -> Result<Option<UniversalConferenceProfile>, DurableStoreError> {
        if external_conference_id.is_empty() || external_conference_id.len() > 512 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let external_key =
            universal_conference_external_key(scope, integration_id, external_conference_id);
        Ok(state
            .universal_conference_external
            .get(&external_key)
            .and_then(|key| state.universal_conferences.get(key))
            .cloned())
    }

    fn replace_universal_conference_metadata(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
        expected_revision: u64,
        metadata: &[ucr_model::UniversalConferenceMetadataEntry],
    ) -> Result<UniversalConferenceProfile, DurableStoreError> {
        let metadata = ucr_core::canonical_conference_metadata(metadata)
            .map_err(|_| DurableStoreError::InvalidRecord)?;
        let key = universal_conference_key(scope, conference_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .universal_conferences
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::Conflict)?;
        if current.revision == expected_revision.saturating_add(1) && current.metadata == metadata {
            return Ok(current);
        }
        if current.revision != expected_revision {
            return Err(DurableStoreError::Conflict);
        }
        let profile = state
            .universal_conferences
            .get_mut(&key)
            .ok_or(DurableStoreError::Corrupt)?;
        profile.metadata = metadata;
        profile.revision = profile
            .revision
            .checked_add(1)
            .ok_or(DurableStoreError::InvalidRecord)?;
        Ok(profile.clone())
    }

    fn transition_universal_conference(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
        expected_revision: u64,
        lifecycle: UniversalConferenceLifecycle,
        entry_open: bool,
    ) -> Result<UniversalConferenceProfile, DurableStoreError> {
        let key = universal_conference_key(scope, conference_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .universal_conferences
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::Conflict)?;
        if current.revision == expected_revision.saturating_add(1)
            && current.lifecycle == lifecycle
            && current.entry_open == entry_open
        {
            return Ok(current);
        }
        let lifecycle_change_allowed = current.lifecycle == lifecycle
            && current.entry_open != entry_open
            || valid_universal_conference_transition(current.lifecycle, lifecycle);
        if current.revision != expected_revision || !lifecycle_change_allowed {
            return Err(DurableStoreError::Conflict);
        }
        if !conference_consumes_resource_quota(current.lifecycle)
            && conference_consumes_resource_quota(lifecycle)
        {
            ensure_integration_conference_quota(&state, scope, &current.integration_id)?;
        }
        let profile = state
            .universal_conferences
            .get_mut(&key)
            .ok_or(DurableStoreError::Corrupt)?;
        profile.lifecycle = lifecycle;
        profile.entry_open = entry_open;
        profile.revision = profile
            .revision
            .checked_add(1)
            .ok_or(DurableStoreError::InvalidRecord)?;
        Ok(profile.clone())
    }

    fn transition_universal_conference_with_event(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
        expected_revision: u64,
        lifecycle: UniversalConferenceLifecycle,
        entry_open: bool,
        event: Option<&EventEnvelope>,
    ) -> Result<UniversalConferenceProfile, DurableStoreError> {
        let key = universal_conference_key(scope, conference_id);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current = state
            .universal_conferences
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::Conflict)?;

        validate_conference_lifecycle_event(&current, expected_revision, lifecycle, event)?;

        if current.revision == expected_revision.saturating_add(1)
            && current.lifecycle == lifecycle
            && current.entry_open == entry_open
        {
            if let Some(event) = event {
                let _ = append_event_to_memory_state(&mut state, event)?;
            }
            return state
                .universal_conferences
                .get(&key)
                .cloned()
                .ok_or(DurableStoreError::Corrupt);
        }

        if current.revision != expected_revision
            || !valid_universal_conference_transition(current.lifecycle, lifecycle)
        {
            return Err(DurableStoreError::Conflict);
        }
        if !conference_consumes_resource_quota(current.lifecycle)
            && conference_consumes_resource_quota(lifecycle)
        {
            ensure_integration_conference_quota(&state, scope, &current.integration_id)?;
        }

        let next_revision = expected_revision
            .checked_add(1)
            .ok_or(DurableStoreError::InvalidRecord)?;
        if let Some(event) = event
            && event.logical_order != next_revision
        {
            return Err(DurableStoreError::InvalidRecord);
        }

        {
            let profile = state
                .universal_conferences
                .get_mut(&key)
                .ok_or(DurableStoreError::Corrupt)?;
            profile.lifecycle = lifecycle;
            profile.entry_open = entry_open;
            profile.revision = next_revision;
        }
        if let Some(event) = event
            && let Err(error) = append_event_to_memory_state(&mut state, event)
        {
            state.universal_conferences.insert(key.clone(), current);
            return Err(error);
        }
        state
            .universal_conferences
            .get(&key)
            .cloned()
            .ok_or(DurableStoreError::Corrupt)
    }

    fn persist_universal_conference_participant(
        &self,
        participant: &UniversalConferenceParticipantProfile,
    ) -> Result<DurableRecordStatus, DurableStoreError> {
        if participant.external_user_id.is_empty()
            || participant.external_user_id.len() > 512
            || participant.revision != 1
        {
            return Err(DurableStoreError::InvalidRecord);
        }
        let conference_key =
            universal_conference_key(&participant.scope, &participant.conference_id);
        let key = universal_conference_participant_key(
            &participant.scope,
            &participant.conference_id,
            &participant.participant,
        );
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        if !state.universal_conferences.contains_key(&conference_key) {
            return Err(DurableStoreError::InvalidRecord);
        }
        if let Some(existing) = state.universal_conference_participants.get(&key) {
            return if existing == participant {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        let external_conflict = state
            .universal_conference_participants
            .values()
            .find(|existing| {
                existing.scope == participant.scope
                    && existing.conference_id == participant.conference_id
                    && existing.integration_id == participant.integration_id
                    && existing.external_user_id == participant.external_user_id
            });
        if let Some(existing) = external_conflict {
            return if existing == participant {
                Ok(DurableRecordStatus::Duplicate)
            } else {
                Err(DurableStoreError::Conflict)
            };
        }
        if participant.active {
            let active_participant_count = state
                .universal_conference_participants
                .values()
                .filter(|existing| {
                    existing.scope == participant.scope
                        && existing.conference_id == participant.conference_id
                        && existing.active
                })
                .count();
            if active_participant_count >= MAX_UNIVERSAL_CONFERENCE_PARTICIPANTS {
                return Err(DurableStoreError::Full);
            }
            ensure_integration_participant_quota(
                &state,
                &participant.scope,
                &participant.integration_id,
            )?;
        }
        if participant.active
            && participant.role == ConferenceParticipantRole::Owner
            && has_conflicting_active_conference_owner(
                &state,
                &participant.scope,
                &participant.conference_id,
                &participant.participant,
            )
        {
            return Err(DurableStoreError::Conflict);
        }
        state
            .universal_conference_participants
            .insert(key, participant.clone());
        Ok(DurableRecordStatus::Persisted)
    }

    fn universal_conference_participant(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
        participant: &PrincipalRef,
    ) -> Result<Option<UniversalConferenceParticipantProfile>, DurableStoreError> {
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .universal_conference_participants
            .get(&universal_conference_participant_key(
                scope,
                conference_id,
                participant,
            ))
            .cloned())
    }

    fn universal_conference_participant_for_external(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
        integration_id: &IntegrationId,
        external_user_id: &[u8],
    ) -> Result<Option<UniversalConferenceParticipantProfile>, DurableStoreError> {
        if external_user_id.is_empty() || external_user_id.len() > 512 {
            return Err(DurableStoreError::InvalidRecord);
        }
        let expected_scope = scope_key(scope);
        let conference = conference_id.as_opaque().as_str();
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        let mut matching = state
            .universal_conference_participants
            .values()
            .filter(|profile| {
                scope_key(&profile.scope) == expected_scope
                    && profile.conference_id.as_opaque().as_str() == conference
                    && profile.integration_id == *integration_id
                    && profile.external_user_id == external_user_id
            });
        let first = matching.next().cloned();
        if matching.next().is_some() {
            return Err(DurableStoreError::Corrupt);
        }
        Ok(first)
    }

    fn universal_conference_participants(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
        max_items: usize,
    ) -> Result<Vec<UniversalConferenceParticipantProfile>, DurableStoreError> {
        if max_items == 0 || max_items > MAX_UNIVERSAL_CONFERENCE_PARTICIPANT_SCAN_ITEMS {
            return Err(DurableStoreError::InvalidRecord);
        }
        let scope_key_value = scope_key(scope);
        let conference = conference_id.as_opaque().as_str();
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .universal_conference_participants
            .iter()
            .filter(|((candidate_scope, candidate_conference, _), _)| {
                candidate_scope == &scope_key_value && candidate_conference == conference
            })
            .map(|(_, profile)| profile.clone())
            .take(max_items)
            .collect())
    }

    fn active_universal_conference_participants(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
        max_items: usize,
    ) -> Result<Vec<UniversalConferenceParticipantProfile>, DurableStoreError> {
        if max_items == 0 || max_items > MAX_UNIVERSAL_CONFERENCE_PARTICIPANT_SCAN_ITEMS {
            return Err(DurableStoreError::InvalidRecord);
        }
        let scope_key_value = scope_key(scope);
        let conference = conference_id.as_opaque().as_str();
        let state = self.state.lock().map_err(|_| DurableStoreError::Internal)?;
        Ok(state
            .universal_conference_participants
            .iter()
            .filter(|((candidate_scope, candidate_conference, _), profile)| {
                candidate_scope == &scope_key_value
                    && candidate_conference == conference
                    && profile.active
            })
            .map(|(_, profile)| profile.clone())
            .take(max_items)
            .collect())
    }

    fn update_universal_conference_participant(
        &self,
        scope: &TenantScope,
        conference_id: &ucr_model::GroupId,
        participant: &PrincipalRef,
        expected_revision: u64,
        role: ConferenceParticipantRole,
        audio_muted: bool,
        camera_allowed: bool,
        publish_audio_allowed: bool,
        publish_video_allowed: bool,
        screen_share_allowed: bool,
        active: bool,
    ) -> Result<UniversalConferenceParticipantProfile, DurableStoreError> {
        let key = universal_conference_participant_key(scope, conference_id, participant);
        let mut state = self
            .lock_state_mut()
            .map_err(|_| DurableStoreError::Internal)?;
        let current_active = state
            .universal_conference_participants
            .get(&key)
            .ok_or(DurableStoreError::Conflict)?
            .active;
        if active && !current_active {
            let scope_key_value = scope_key(scope);
            let conference = conference_id.as_opaque().as_str();
            let active_participant_count = state
                .universal_conference_participants
                .iter()
                .filter(|((candidate_scope, candidate_conference, _), profile)| {
                    candidate_scope == &scope_key_value
                        && candidate_conference == conference
                        && profile.active
                })
                .count();
            if active_participant_count >= MAX_UNIVERSAL_CONFERENCE_PARTICIPANTS {
                return Err(DurableStoreError::Full);
            }
            let integration_id = state
                .universal_conference_participants
                .get(&key)
                .ok_or(DurableStoreError::Conflict)?
                .integration_id
                .clone();
            ensure_integration_participant_quota(&state, scope, &integration_id)?;
        }
        if active
            && role == ConferenceParticipantRole::Owner
            && has_conflicting_active_conference_owner(&state, scope, conference_id, participant)
        {
            return Err(DurableStoreError::Conflict);
        }
        let current = state
            .universal_conference_participants
            .get_mut(&key)
            .ok_or(DurableStoreError::Conflict)?;
        if current.revision == expected_revision.saturating_add(1)
            && current.role == role
            && current.audio_muted == audio_muted
            && current.camera_allowed == camera_allowed
            && current.publish_audio_allowed == publish_audio_allowed
            && current.publish_video_allowed == publish_video_allowed
            && current.screen_share_allowed == screen_share_allowed
            && current.active == active
        {
            return Ok(current.clone());
        }
        if current.revision != expected_revision {
            return Err(DurableStoreError::Conflict);
        }
        current.role = role;
        current.audio_muted = audio_muted;
        current.camera_allowed = camera_allowed;
        current.publish_audio_allowed = publish_audio_allowed;
        current.publish_video_allowed = publish_video_allowed;
        current.screen_share_allowed = screen_share_allowed;
        current.active = active;
        current.revision = current
            .revision
            .checked_add(1)
            .ok_or(DurableStoreError::InvalidRecord)?;
        Ok(current.clone())
    }
}

const fn valid_universal_conference_transition(
    current: UniversalConferenceLifecycle,
    next: UniversalConferenceLifecycle,
) -> bool {
    matches!(
        (current, next),
        (
            UniversalConferenceLifecycle::Scheduled,
            UniversalConferenceLifecycle::Waiting | UniversalConferenceLifecycle::Live
        ) | (
            UniversalConferenceLifecycle::Waiting,
            UniversalConferenceLifecycle::Live
        ) | (
            UniversalConferenceLifecycle::Live,
            UniversalConferenceLifecycle::Ending
        ) | (
            UniversalConferenceLifecycle::Ending,
            UniversalConferenceLifecycle::Ended
        )
    )
}

#[cfg(test)]
mod conference_lifecycle_event_atomicity_tests {
    use ucr_core::{DurableStoreError, EventJournalStore, UniversalConferenceStore};
    use ucr_model::{
        ActorId, ActorKind, ActorRef, ConferenceScheduleMetadata, CorrelationContext, DeviceId,
        DeviceRef, EventEnvelope, EventId, GroupId, IdentityId, IntegrationId, OpaqueId,
        PrincipalId, ProtocolVersion, TenantId, TenantScope, UniversalConferenceLifecycle,
        UniversalConferenceMode, UniversalConferenceProfile,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-memory-lifecycle")),
            namespace_id: None,
        }
    }

    fn conference() -> UniversalConferenceProfile {
        UniversalConferenceProfile {
            scope: scope(),
            conference_id: GroupId::from_opaque(oid("conference-memory-lifecycle")),
            integration_id: IntegrationId::from_opaque(oid("integration-memory-lifecycle")),
            external_conference_id: b"external-memory-lifecycle".to_vec(),
            create_idempotency_key: "create-memory-lifecycle".to_owned(),
            mode: UniversalConferenceMode::Meeting,
            lifecycle: UniversalConferenceLifecycle::Waiting,
            schedule: ConferenceScheduleMetadata {
                starts_at_unix_ms: 1_000,
                planned_end_unix_ms: Some(10_000),
                join_before_seconds: 60,
                join_after_seconds: 60,
                timezone: Some("UTC".to_owned()),
            },
            metadata: Vec::new(),
            entry_open: true,
            revision: 1,
        }
    }

    fn started_event(payload: &[u8]) -> EventEnvelope {
        let integration_id = conference().integration_id;
        EventEnvelope {
            event_id: EventId::from_opaque(oid("conference-memory-started-event")),
            scope: scope(),
            event_type: "ucr.conference.started".to_owned(),
            payload: payload.to_vec(),
            actor: ActorRef {
                actor_id: ActorId::from_opaque(oid("conference-memory-lifecycle-actor")),
                kind: ActorKind::System,
                on_behalf_of: Some(PrincipalId::from_opaque(integration_id.as_opaque().clone())),
            },
            source_device: DeviceRef {
                device_id: DeviceId::from_opaque(oid("conference-memory-lifecycle-device")),
                identity_id: IdentityId::from_opaque(oid("conference-memory-lifecycle-identity")),
            },
            wall_time_unix_ms: 2_000,
            logical_order: 2,
            correlation: CorrelationContext {
                correlation_id: oid("conference-memory-lifecycle-command"),
                causation_id: Some(oid("conference-memory-lifecycle-command")),
                idempotency_key: Some("conference-memory-lifecycle-key".to_owned()),
            },
            schema_version: ProtocolVersion::new(1, 0),
            integrity_metadata: Vec::new(),
            extensions: Vec::new(),
        }
    }

    #[test]
    fn lifecycle_event_and_profile_commit_together_or_not_at_all() {
        let store = MemoryLocalStore::default();
        let initial = conference();
        store
            .persist_universal_conference_profile(&initial)
            .expect("persist conference");

        let started = started_event(b"started");
        let live = store
            .transition_universal_conference_with_event(
                &scope(),
                &initial.conference_id,
                initial.revision,
                UniversalConferenceLifecycle::Live,
                initial.entry_open,
                Some(&started),
            )
            .expect("atomic transition");
        assert_eq!(live.lifecycle, UniversalConferenceLifecycle::Live);
        assert_eq!(live.revision, 2);
        assert_eq!(
            store
                .events_for_types(&scope(), &["ucr.conference.started"], 4)
                .expect("started events"),
            vec![started]
        );

        let rollback_store = MemoryLocalStore::default();
        rollback_store
            .persist_universal_conference_profile(&initial)
            .expect("persist rollback conference");
        let expected = started_event(b"expected");
        let conflicting = started_event(b"conflicting");
        rollback_store
            .append_event(&conflicting)
            .expect("seed conflicting Event ID");
        assert_eq!(
            rollback_store.transition_universal_conference_with_event(
                &scope(),
                &initial.conference_id,
                initial.revision,
                UniversalConferenceLifecycle::Live,
                initial.entry_open,
                Some(&expected),
            ),
            Err(DurableStoreError::Conflict)
        );
        let unchanged = rollback_store
            .universal_conference_profile(&scope(), &initial.conference_id)
            .expect("read rollback conference")
            .expect("rollback conference");
        assert_eq!(unchanged.lifecycle, UniversalConferenceLifecycle::Waiting);
        assert_eq!(unchanged.revision, 1);
    }
}

#[cfg(test)]
mod phase14_event_subscription_tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use ucr_core::{
        DurableRecordStatus, DurableStoreError, EventApiIngress, EventAppendStatus,
        EventDeliveryClock, EventDeliveryClockError, EventJournalStore, EventSubscriptionStore,
        PermissionGrantStore, ServiceCredentialStore, ServiceQuotaClock, ServiceQuotaClockError,
        ServiceQuotaStore, issue_service_credential,
    };
    use ucr_model::{
        ActorId, ActorKind, ActorRef, CorrelationContext, DeviceId, DeviceRef,
        EventDeliveryFailureKind, EventEnvelope, EventId, EventPollResult, EventSubscription,
        EventSubscriptionId, EventSubscriptionMode, EventSubscriptionStart, IdentityId, OpaqueId,
        PermissionGrant, PermissionScope, PrincipalId, PrincipalKind, PrincipalRef,
        ProtocolVersion, ScopedPrincipal, ServiceQuotaPolicy, TenantId, TenantScope,
    };
    use ucr_protocol::{
        CanonicalErrorCode, EVENT_APPEND_PERMISSION, EVENT_CONSUME_PERMISSION,
        EVENT_SUBSCRIBE_PERMISSION,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-event-api")),
            namespace_id: None,
        }
    }

    fn subscription_owner() -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid("event-subscription-owner")),
                kind: PrincipalKind::Person,
            },
        }
    }

    fn event(id: &str, event_type: &str, payload: &[u8]) -> EventEnvelope {
        EventEnvelope {
            event_id: EventId::from_opaque(oid(id)),
            scope: scope(),
            event_type: event_type.to_owned(),
            payload: payload.to_vec(),
            actor: ActorRef {
                actor_id: ActorId::from_opaque(oid("actor-event-api")),
                kind: ActorKind::System,
                on_behalf_of: None,
            },
            source_device: DeviceRef {
                device_id: DeviceId::from_opaque(oid("device-event-api")),
                identity_id: IdentityId::from_opaque(oid("identity-event-api")),
            },
            wall_time_unix_ms: 1_000,
            logical_order: 1,
            correlation: CorrelationContext {
                correlation_id: oid("correlation-event-api"),
                causation_id: None,
                idempotency_key: None,
            },
            schema_version: ProtocolVersion::new(1, 0),
            integrity_metadata: vec![1, 2, 3],
            extensions: Vec::new(),
        }
    }

    #[test]
    fn atomic_event_batch_commits_all_or_rolls_back_all() {
        let store = MemoryLocalStore::default();
        let first = event("atomic-memory-first", "ucr.test.atomic", b"first");
        let second = event("atomic-memory-second", "ucr.test.atomic", b"second");
        assert_eq!(
            store
                .append_events_atomically(&[first.clone(), second.clone()])
                .expect("append atomic batch"),
            vec![EventAppendStatus::Appended, EventAppendStatus::Appended]
        );
        assert_eq!(
            store
                .append_events_atomically(&[first.clone(), second.clone()])
                .expect("deduplicate atomic batch"),
            vec![EventAppendStatus::Duplicate, EventAppendStatus::Duplicate]
        );

        let rollback_store = MemoryLocalStore::default();
        rollback_store
            .append_event(&event(
                "atomic-memory-conflict",
                "ucr.test.atomic",
                b"persisted",
            ))
            .expect("seed conflict");
        let would_be_first = event("atomic-memory-rollback", "ucr.test.atomic", b"new");
        let conflicting = event("atomic-memory-conflict", "ucr.test.atomic", b"changed");
        assert_eq!(
            rollback_store.append_events_atomically(&[would_be_first.clone(), conflicting]),
            Err(DurableStoreError::Conflict)
        );
        assert_eq!(
            rollback_store
                .event(&scope(), &would_be_first.event_id)
                .expect("read rolled-back Event"),
            None
        );
    }

    #[derive(Debug)]
    struct TestClock(AtomicI64);

    impl TestClock {
        fn new(now: i64) -> Self {
            Self(AtomicI64::new(now))
        }
    }

    impl ServiceQuotaClock for TestClock {
        fn now_unix_ms(&self) -> Result<i64, ServiceQuotaClockError> {
            Ok(self.0.load(Ordering::Acquire))
        }
    }

    impl EventDeliveryClock for TestClock {
        fn now_unix_ms(&self) -> Result<i64, EventDeliveryClockError> {
            Ok(self.0.load(Ordering::Acquire))
        }
    }

    fn service_named(id: &str) -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid(id)),
                kind: PrincipalKind::ServiceAccount,
            },
        }
    }

    fn service() -> ScopedPrincipal {
        service_named("service-event-api")
    }

    fn attributed_service_event(
        id: &str,
        owner: &ScopedPrincipal,
        payload: &[u8],
    ) -> EventEnvelope {
        let mut value = event(id, "ucr.message.created", payload);
        value.actor.on_behalf_of = Some(owner.principal.principal_id.clone());
        value
    }

    fn grant(subject: &ScopedPrincipal, permission: &str) -> PermissionGrant {
        PermissionGrant {
            grantee: subject.clone(),
            permission: permission.to_owned(),
            scope: PermissionScope::Exact(scope()),
        }
    }

    fn provision_event_service(
        store: &MemoryLocalStore,
        subject: &ScopedPrincipal,
        credential: &ucr_model::ServiceCredentialRecord,
    ) {
        store
            .provision_service_credential(credential)
            .expect("provision service credential");
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 32,
                window_ms: 60_000,
            })
            .expect("install service quota");
        for permission in [
            EVENT_SUBSCRIBE_PERMISSION,
            EVENT_CONSUME_PERMISSION,
            EVENT_APPEND_PERMISSION,
        ] {
            store
                .grant_permission(&grant(subject, permission))
                .expect("grant Event permission");
        }
    }

    fn subscription(id: &str, start: EventSubscriptionStart) -> EventSubscription {
        EventSubscription {
            subscription_id: EventSubscriptionId::from_opaque(oid(id)),
            scope: scope(),
            mode: EventSubscriptionMode::DurableStream,
            webhook_uri: None,
            event_types: vec!["ucr.message.created".to_owned()],
            max_in_flight: 2,
            max_attempts: 2,
            start,
        }
    }

    #[test]
    fn event_ingress_denials_leave_no_ghosts_and_authorized_retries_deduplicate() {
        let store = MemoryLocalStore::default();
        let subject = service();
        let (credential, secret) = issue_service_credential(&subject).expect("issue credential");
        store
            .provision_service_credential(&credential)
            .expect("provision credential");
        store
            .set_service_quota_policy(&ServiceQuotaPolicy {
                subject: subject.clone(),
                max_requests: 16,
                window_ms: 60_000,
            })
            .expect("install quota");
        let clock = TestClock::new(50_000);
        let ingress = EventApiIngress::new(&clock, &clock, &store, &store);
        let subscription = subscription("subscription-ingress", EventSubscriptionStart::Beginning);
        let denied = ingress
            .create_subscription(
                &subject.scope,
                &credential.credential_id,
                &secret,
                &subscription,
            )
            .expect_err("missing subscribe permission denied");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        assert_eq!(
            store.event_subscription(&scope(), &subscription.subscription_id),
            Ok(None)
        );

        let value = attributed_service_event("event-ingress", &subject, b"payload");
        let wrong = ucr_core::ServiceCredentialSecret::from_bytes([0xa5; 32]);
        let unauthenticated = ingress
            .publish_event(&subject.scope, &credential.credential_id, &wrong, &value)
            .expect_err("wrong secret denied");
        assert_eq!(unauthenticated.code, CanonicalErrorCode::Unauthenticated);

        store
            .grant_permission(&grant(&subject, EVENT_APPEND_PERMISSION))
            .expect("grant append");
        assert_eq!(
            ingress.publish_event(&subject.scope, &credential.credential_id, &secret, &value),
            Ok(EventAppendStatus::Appended)
        );
        assert_eq!(
            ingress.publish_event(&subject.scope, &credential.credential_id, &secret, &value),
            Ok(EventAppendStatus::Duplicate)
        );
        store
            .grant_permission(&grant(&subject, EVENT_SUBSCRIBE_PERMISSION))
            .expect("grant subscribe");
        assert_eq!(
            ingress
                .create_subscription(
                    &subject.scope,
                    &credential.credential_id,
                    &secret,
                    &subscription
                )
                .expect("create subscription"),
            subscription
        );
    }

    #[test]
    fn service_event_publish_cannot_forge_another_service_account() {
        let store = MemoryLocalStore::default();
        let service_a = service_named("service-publisher-a");
        let service_b = service_named("service-publisher-b");
        let (credential_a, secret_a) =
            issue_service_credential(&service_a).expect("issue credential A");
        provision_event_service(&store, &service_a, &credential_a);
        let clock = TestClock::new(65_000);
        let ingress = EventApiIngress::new(&clock, &clock, &store, &store);

        let own = attributed_service_event("event-own-a", &service_a, b"own");
        assert_eq!(
            ingress.publish_event(
                &service_a.scope,
                &credential_a.credential_id,
                &secret_a,
                &own,
            ),
            Ok(EventAppendStatus::Appended)
        );

        let forged = attributed_service_event("event-forged-as-b", &service_b, b"forged");
        let denied = ingress
            .publish_event(
                &service_a.scope,
                &credential_a.credential_id,
                &secret_a,
                &forged,
            )
            .expect_err("A must not publish an Event attributed to B");
        assert_eq!(denied.code, CanonicalErrorCode::PermissionDenied);
        let visible = store
            .events_for_types(&scope(), &["ucr.message.created"], 8)
            .expect("read Event journal after denied forgery");
        assert_eq!(visible.len(), 1, "denied forgery must leave no Event");
        assert_eq!(visible[0].event_id, own.event_id);
    }

    #[test]
    fn service_event_subscriptions_are_owner_isolated_within_one_tenant() {
        let store = MemoryLocalStore::default();
        let service_a = service_named("service-event-a");
        let service_b = service_named("service-event-b");
        let (credential_a, secret_a) =
            issue_service_credential(&service_a).expect("issue credential A");
        let (credential_b, secret_b) =
            issue_service_credential(&service_b).expect("issue credential B");
        provision_event_service(&store, &service_a, &credential_a);
        provision_event_service(&store, &service_b, &credential_b);

        let clock = TestClock::new(70_000);
        let ingress = EventApiIngress::new(&clock, &clock, &store, &store);
        let subscription_a =
            subscription("subscription-service-a", EventSubscriptionStart::Beginning);
        let subscription_b =
            subscription("subscription-service-b", EventSubscriptionStart::Beginning);
        ingress
            .create_subscription(
                &service_a.scope,
                &credential_a.credential_id,
                &secret_a,
                &subscription_a,
            )
            .expect("create A subscription");
        ingress
            .create_subscription(
                &service_b.scope,
                &credential_b.credential_id,
                &secret_b,
                &subscription_b,
            )
            .expect("create B subscription");

        assert_eq!(
            store
                .event_subscription_owner(&scope(), &subscription_a.subscription_id)
                .expect("load A owner"),
            Some(service_a.clone())
        );

        let foreign_create = ingress
            .create_subscription(
                &service_a.scope,
                &credential_a.credential_id,
                &secret_a,
                &subscription_b,
            )
            .expect_err("A must not probe B subscription through create");
        assert_eq!(foreign_create.code, CanonicalErrorCode::NotFound);

        store
            .append_event(&attributed_service_event(
                "event-service-b",
                &service_b,
                b"private-b",
            ))
            .expect("append B event");
        store
            .append_event(&attributed_service_event(
                "event-service-a",
                &service_a,
                b"private-a",
            ))
            .expect("append A event");

        let a_batch = match ingress
            .poll_events(
                &service_a.scope,
                &credential_a.credential_id,
                &secret_a,
                &scope(),
                &subscription_a.subscription_id,
                8,
            )
            .expect("poll A subscription")
        {
            EventPollResult::Batch(batch) => batch,
            other => panic!("expected A batch, got {other:?}"),
        };
        assert_eq!(a_batch.events.len(), 1);
        assert_eq!(
            a_batch.events[0].event_id.as_opaque().as_str(),
            "event-service-a"
        );

        let foreign_get = ingress
            .get_subscription(
                &service_a.scope,
                &credential_a.credential_id,
                &secret_a,
                &scope(),
                &subscription_b.subscription_id,
            )
            .expect_err("A must not read B subscription");
        assert_eq!(foreign_get.code, CanonicalErrorCode::NotFound);

        let foreign_poll = ingress
            .poll_events(
                &service_a.scope,
                &credential_a.credential_id,
                &secret_a,
                &scope(),
                &subscription_b.subscription_id,
                8,
            )
            .expect_err("A must not poll B subscription");
        assert_eq!(foreign_poll.code, CanonicalErrorCode::NotFound);
    }

    #[test]
    fn durable_stream_cursor_ack_backpressure_and_filter_are_idempotent() {
        let store = MemoryLocalStore::default();
        let subscription = subscription("subscription-memory", EventSubscriptionStart::Beginning);
        assert_eq!(
            store.persist_event_subscription(&subscription_owner(), &subscription),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.persist_event_subscription(&subscription_owner(), &subscription),
            Ok(DurableRecordStatus::Duplicate)
        );
        assert_eq!(
            store.append_event(&event("event-ignore", "ucr.device.revoked", b"ignore")),
            Ok(EventAppendStatus::Appended)
        );
        for id in ["event-a", "event-b", "event-c"] {
            assert_eq!(
                store.append_event(&event(id, "ucr.message.created", id.as_bytes())),
                Ok(EventAppendStatus::Appended)
            );
        }
        let first = match store
            .poll_event_subscription(&scope(), &subscription.subscription_id, 2, 10_000)
            .expect("poll")
        {
            EventPollResult::Batch(batch) => batch,
            other => panic!("unexpected poll: {other:?}"),
        };
        assert_eq!(first.events.len(), 2);
        let same = store
            .poll_event_subscription(&scope(), &subscription.subscription_id, 2, 10_001)
            .expect("redelivery");
        assert!(matches!(
            same,
            EventPollResult::Batch(ref batch) if batch.cursor == first.cursor && batch.events == first.events
        ));
        assert_eq!(
            store.acknowledge_event_cursor(&scope(), &subscription.subscription_id, &first.cursor),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.acknowledge_event_cursor(&scope(), &subscription.subscription_id, &first.cursor),
            Ok(DurableRecordStatus::Duplicate)
        );
        let next = match store
            .poll_event_subscription(&scope(), &subscription.subscription_id, 2, 10_002)
            .expect("next poll")
        {
            EventPollResult::Batch(batch) => batch,
            other => panic!("unexpected next poll: {other:?}"),
        };
        assert_eq!(next.events.len(), 1);
        assert_eq!(next.events[0].event_id.as_opaque().as_str(), "event-c");
    }

    #[test]
    fn retry_dead_letter_and_replay_are_durable_state_machine_semantics() {
        let store = MemoryLocalStore::default();
        let subscription = subscription("subscription-retry", EventSubscriptionStart::Beginning);
        store
            .persist_event_subscription(&subscription_owner(), &subscription)
            .expect("subscription");
        store
            .append_event(&event("event-retry", "ucr.message.created", b"retry"))
            .expect("event");
        let first = match store
            .poll_event_subscription(&scope(), &subscription.subscription_id, 1, 20_000)
            .expect("first")
        {
            EventPollResult::Batch(batch) => batch,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(first.attempt, 1);
        assert_eq!(
            store.reject_event_cursor(
                &scope(),
                &subscription.subscription_id,
                &first.cursor,
                EventDeliveryFailureKind::Retryable,
                20_000,
            ),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.reject_event_cursor(
                &scope(),
                &subscription.subscription_id,
                &first.cursor,
                EventDeliveryFailureKind::Retryable,
                20_000,
            ),
            Ok(DurableRecordStatus::Duplicate)
        );
        assert!(matches!(
            store
                .poll_event_subscription(&scope(), &subscription.subscription_id, 1, 20_500)
                .expect("retry wait"),
            EventPollResult::RetryAfter {
                retry_after_ms: 500
            }
        ));
        let retry = match store
            .poll_event_subscription(&scope(), &subscription.subscription_id, 1, 21_000)
            .expect("retry")
        {
            EventPollResult::Batch(batch) => batch,
            other => panic!("unexpected retry: {other:?}"),
        };
        assert_eq!(retry.attempt, 2);
        assert_ne!(retry.cursor, first.cursor);
        store
            .reject_event_cursor(
                &scope(),
                &subscription.subscription_id,
                &retry.cursor,
                EventDeliveryFailureKind::Retryable,
                21_000,
            )
            .expect("max attempts dead-letter");
        let dead = store
            .event_dead_letters(&scope(), &subscription.subscription_id, 8)
            .expect("dead letters");
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].event.event_id.as_opaque().as_str(), "event-retry");
        let replay_id = oid("replay-memory");
        assert_eq!(
            store.replay_event_subscription(&scope(), &subscription.subscription_id, &replay_id),
            Ok(DurableRecordStatus::Persisted)
        );
        assert_eq!(
            store.replay_event_subscription(&scope(), &subscription.subscription_id, &replay_id),
            Ok(DurableRecordStatus::Duplicate)
        );
        assert!(
            store
                .event_dead_letters(&scope(), &subscription.subscription_id, 8)
                .expect("cleared dead letters")
                .is_empty()
        );
        let replayed = match store
            .poll_event_subscription(&scope(), &subscription.subscription_id, 1, 30_000)
            .expect("replayed")
        {
            EventPollResult::Batch(batch) => batch,
            other => panic!("unexpected replay: {other:?}"),
        };
        assert_eq!(
            replayed.events[0].event_id.as_opaque().as_str(),
            "event-retry"
        );
        assert_ne!(replayed.cursor, retry.cursor);
        assert_eq!(
            store.acknowledge_event_cursor(&scope(), &subscription.subscription_id, &retry.cursor),
            Err(ucr_core::DurableStoreError::Conflict)
        );
    }

    #[test]
    fn latest_subscription_starts_after_existing_events() {
        let store = MemoryLocalStore::default();
        store
            .append_event(&event("event-old", "ucr.message.created", b"old"))
            .expect("old event");
        let subscription = subscription("subscription-latest", EventSubscriptionStart::Latest);
        store
            .persist_event_subscription(&subscription_owner(), &subscription)
            .expect("latest subscription");
        assert_eq!(
            store
                .poll_event_subscription(&scope(), &subscription.subscription_id, 1, 40_000)
                .expect("empty"),
            EventPollResult::Empty
        );
        store
            .append_event(&event("event-new", "ucr.message.created", b"new"))
            .expect("new event");
        assert!(matches!(
            store
                .poll_event_subscription(&scope(), &subscription.subscription_id, 1, 40_001)
                .expect("new poll"),
            EventPollResult::Batch(ref batch) if batch.events[0].event_id.as_opaque().as_str() == "event-new"
        ));
    }
}

#[cfg(test)]
mod service_resource_participant_quota_tests {
    use ucr_core::{
        DurableRecordStatus, DurableStoreError, ServiceQuotaStore, UniversalConferenceStore,
    };
    use ucr_model::{
        ConferenceParticipantRole, ConferenceScheduleMetadata, GroupId, IntegrationId, NamespaceId,
        OpaqueId, PrincipalId, PrincipalKind, PrincipalRef, ScopedPrincipal,
        ServiceResourceQuotaPolicy, TenantId, TenantScope, UniversalConferenceLifecycle,
        UniversalConferenceMode, UniversalConferenceParticipantProfile, UniversalConferenceProfile,
    };

    use super::MemoryLocalStore;

    fn oid(value: &str) -> OpaqueId {
        OpaqueId::new(value).expect("valid opaque id")
    }

    fn scope() -> TenantScope {
        TenantScope {
            tenant_id: TenantId::from_opaque(oid("tenant-memory-resource")),
            namespace_id: Some(NamespaceId::from_opaque(oid("namespace-memory-resource"))),
        }
    }

    fn integration(value: &str) -> IntegrationId {
        IntegrationId::from_opaque(oid(value))
    }

    fn subject(scope: &TenantScope, integration_id: &IntegrationId) -> ScopedPrincipal {
        ScopedPrincipal {
            scope: scope.clone(),
            principal: PrincipalRef {
                principal_id: PrincipalId::from_opaque(integration_id.as_opaque().clone()),
                kind: PrincipalKind::ServiceAccount,
            },
        }
    }

    fn conference(
        scope: &TenantScope,
        integration_id: &IntegrationId,
        id: &str,
    ) -> UniversalConferenceProfile {
        UniversalConferenceProfile {
            scope: scope.clone(),
            conference_id: GroupId::from_opaque(oid(id)),
            integration_id: integration_id.clone(),
            external_conference_id: format!("external-{id}").into_bytes(),
            create_idempotency_key: format!("create-{id}"),
            mode: UniversalConferenceMode::Meeting,
            lifecycle: UniversalConferenceLifecycle::Scheduled,
            schedule: ConferenceScheduleMetadata {
                starts_at_unix_ms: 1_000,
                planned_end_unix_ms: None,
                join_before_seconds: 0,
                join_after_seconds: 0,
                timezone: None,
            },
            metadata: Vec::new(),
            entry_open: true,
            revision: 1,
        }
    }

    fn participant(
        conference: &UniversalConferenceProfile,
        principal_id: &str,
    ) -> UniversalConferenceParticipantProfile {
        UniversalConferenceParticipantProfile {
            scope: conference.scope.clone(),
            conference_id: conference.conference_id.clone(),
            integration_id: conference.integration_id.clone(),
            external_user_id: format!("external-{principal_id}").into_bytes(),
            participant: PrincipalRef {
                principal_id: PrincipalId::from_opaque(oid(principal_id)),
                kind: PrincipalKind::Person,
            },
            role: ConferenceParticipantRole::Attendee,
            audio_muted: false,
            camera_allowed: true,
            publish_audio_allowed: true,
            publish_video_allowed: true,
            screen_share_allowed: false,
            active: true,
            revision: 1,
        }
    }

    #[test]
    fn concurrent_participant_quota_is_atomic_with_memory_participant_state() {
        let store = MemoryLocalStore::default();
        let scope = scope();
        let integration = integration("integration-memory-resource");
        store
            .set_service_resource_quota_policy(&ServiceResourceQuotaPolicy {
                subject: subject(&scope, &integration),
                max_concurrent_participants: 1,
                max_concurrent_conferences: None,
                max_concurrent_publishers: None,
                max_aggregate_bandwidth_bps: None,
                max_recording_minutes: None,
            })
            .expect("set quota");

        let conference_one = conference(&scope, &integration, "conference-memory-resource-1");
        let conference_two = conference(&scope, &integration, "conference-memory-resource-2");
        store
            .persist_universal_conference_profile(&conference_one)
            .expect("conference one");
        store
            .persist_universal_conference_profile(&conference_two)
            .expect("conference two");

        let first = participant(&conference_one, "person-memory-resource-1");
        let second = participant(&conference_two, "person-memory-resource-2");
        assert_eq!(
            store
                .persist_universal_conference_participant(&first)
                .expect("first participant"),
            DurableRecordStatus::Persisted
        );
        assert_eq!(
            store.persist_universal_conference_participant(&second),
            Err(DurableStoreError::Full)
        );

        store
            .update_universal_conference_participant(
                &scope,
                &conference_one.conference_id,
                &first.participant,
                first.revision,
                first.role,
                first.audio_muted,
                first.camera_allowed,
                first.publish_audio_allowed,
                first.publish_video_allowed,
                first.screen_share_allowed,
                false,
            )
            .expect("deactivate first");
        assert_eq!(
            store
                .persist_universal_conference_participant(&second)
                .expect("reuse released slot"),
            DurableRecordStatus::Persisted
        );
    }

    #[test]
    fn concurrent_conference_quota_counts_waiting_live_and_ending_but_not_scheduled() {
        let store = MemoryLocalStore::default();
        let scope = scope();
        let integration = integration("integration-memory-conference-quota");
        store
            .set_service_resource_quota_policy(&ServiceResourceQuotaPolicy {
                subject: subject(&scope, &integration),
                max_concurrent_participants: 100,
                max_concurrent_conferences: Some(1),
                max_concurrent_publishers: None,
                max_aggregate_bandwidth_bps: None,
                max_recording_minutes: None,
            })
            .expect("set conference quota");

        let first = conference(&scope, &integration, "conference-memory-live-1");
        let second = conference(&scope, &integration, "conference-memory-live-2");
        store
            .persist_universal_conference_profile(&first)
            .expect("first scheduled conference");
        store
            .persist_universal_conference_profile(&second)
            .expect("second scheduled conference");

        let waiting = store
            .transition_universal_conference(
                &scope,
                &first.conference_id,
                1,
                UniversalConferenceLifecycle::Waiting,
                true,
            )
            .expect("first conference enters waiting");
        assert_eq!(waiting.revision, 2);
        assert_eq!(
            store.transition_universal_conference(
                &scope,
                &second.conference_id,
                1,
                UniversalConferenceLifecycle::Live,
                true,
            ),
            Err(DurableStoreError::Full)
        );

        let live = store
            .transition_universal_conference(
                &scope,
                &first.conference_id,
                2,
                UniversalConferenceLifecycle::Live,
                true,
            )
            .expect("waiting to live keeps one slot");
        let ending = store
            .transition_universal_conference(
                &scope,
                &first.conference_id,
                live.revision,
                UniversalConferenceLifecycle::Ending,
                false,
            )
            .expect("ending still owns slot");
        store
            .transition_universal_conference(
                &scope,
                &first.conference_id,
                ending.revision,
                UniversalConferenceLifecycle::Ended,
                false,
            )
            .expect("ended releases slot");
        store
            .transition_universal_conference(
                &scope,
                &second.conference_id,
                1,
                UniversalConferenceLifecycle::Live,
                true,
            )
            .expect("released conference slot can be reused");
    }
    #[test]
    fn recording_minute_quota_is_exact_integration_scoped_and_reset_is_explicit() {
        let store = MemoryLocalStore::default();
        let scope = scope();
        let integration_a = integration("integration-memory-recording-a");
        let integration_b = integration("integration-memory-recording-b");
        let subject_a = subject(&scope, &integration_a);
        let subject_b = subject(&scope, &integration_b);
        for subject in [&subject_a, &subject_b] {
            store
                .set_service_resource_quota_policy(&ServiceResourceQuotaPolicy {
                    subject: subject.clone(),
                    max_concurrent_participants: 100,
                    max_concurrent_conferences: None,
                    max_concurrent_publishers: None,
                    max_aggregate_bandwidth_bps: None,
                    max_recording_minutes: Some(2),
                })
                .expect("set recording quota");
        }

        store
            .consume_service_recording_duration(&subject_a, 60_000)
            .expect("first minute");
        assert_eq!(
            store.service_recording_usage_ms(&subject_a).expect("usage"),
            60_000
        );

        store
            .set_service_resource_quota_policy(&ServiceResourceQuotaPolicy {
                subject: subject_a.clone(),
                max_concurrent_participants: 100,
                max_concurrent_conferences: None,
                max_concurrent_publishers: None,
                max_aggregate_bandwidth_bps: None,
                max_recording_minutes: Some(2),
            })
            .expect("policy update must not reset usage");
        assert_eq!(
            store.service_recording_usage_ms(&subject_a).expect("usage"),
            60_000
        );

        store
            .consume_service_recording_duration(&subject_a, 60_000)
            .expect("second minute");
        assert_eq!(
            store.consume_service_recording_duration(&subject_a, 1),
            Err(ucr_core::ServiceResourceQuotaConsumeError::ResourceExhausted)
        );
        assert_eq!(
            store
                .service_recording_usage_ms(&subject_b)
                .expect("other usage"),
            0
        );
        store
            .consume_service_recording_duration(&subject_b, 1)
            .expect("other integration remains isolated");

        store
            .reset_service_recording_usage(&subject_a)
            .expect("explicit reset");
        assert_eq!(
            store
                .service_recording_usage_ms(&subject_a)
                .expect("reset usage"),
            0
        );
        assert_eq!(
            store.consume_service_recording_duration(&subject_a, 0),
            Err(ucr_core::ServiceResourceQuotaConsumeError::InvalidUsage)
        );
    }
}
