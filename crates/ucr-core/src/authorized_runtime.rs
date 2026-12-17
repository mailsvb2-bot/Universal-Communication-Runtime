use ucr_model::{
    AntiEntropyCursor, AntiEntropyPage, AuthorizationRequest, CallId, CallParticipantState,
    CallSession, CallSignal, CallSignallingState, CommandEnvelope, CommandId, ConversationId,
    ConversationKind, ConversationRecord, DeliveryAttempt, DeliveryEvidence, DeliveryId,
    DeliveryState, DeviceDescriptor, DeviceId, DeviceLifecycleState, EventConsumerCursor,
    EventDeadLetter, EventDeliveryFailureKind, EventEnvelope, EventId, EventPollResult,
    EventReconciliation, EventSubscription, EventSubscriptionId, EventSummary,
    ExternalIdentityBinding, GroupChange, GroupId, GroupMemberState, GroupMembership, GroupRecord,
    IdentityId, IdentityRecord, IntegrationId, IntentId, KeyId, KeyPurpose, MessageEnvelope,
    MessageId, PermissionGrant, PermissionScope, PrincipalKind, PublicKeyDescriptor, RecoveryPlan,
    RecoveryPlanId, ScopedPrincipal, ServiceAuditOperationRef, ServiceAuditRecord,
    ServiceCredentialId, ServiceCredentialRecord, ServiceQuotaPolicy, ServiceResourceQuotaPolicy,
    SessionId, SyncCheckpoint, SyncSession, SyncState, TenantScope, TrustedSigningKeyRecord,
};
use ucr_protocol::{
    ANTI_ENTROPY_READ_PERMISSION, ANTI_ENTROPY_RECONCILE_PERMISSION, CALL_OBSERVE_PERMISSION,
    CALL_SIGNAL_PERMISSION, CALL_START_PERMISSION, COMMAND_ACCEPT_PERMISSION,
    COMMAND_OUTCOME_READ_PERMISSION, COMMAND_OUTCOME_WRITE_PERMISSION,
    COMMUNICATION_INTENT_READ_PERMISSION, COMMUNICATION_INTENT_WRITE_PERMISSION,
    CONVERSATION_READ_PERMISSION, CONVERSATION_WRITE_PERMISSION, DELIVERY_READ_PERMISSION,
    DELIVERY_WRITE_PERMISSION, DEVICE_READ_PERMISSION, DEVICE_REGISTER_PERMISSION,
    DEVICE_REVOKE_PERMISSION, EVENT_APPEND_PERMISSION, EVENT_CONSUME_PERMISSION,
    EVENT_DEAD_LETTER_READ_PERMISSION, EVENT_REPLAY_PERMISSION, EVENT_SUBSCRIBE_PERMISSION,
    EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION, EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
    GROUP_CREATE_PERMISSION, GROUP_MANAGE_PERMISSION, GROUP_READ_PERMISSION,
    IDENTITY_CREATE_PERMISSION, IDENTITY_READ_PERMISSION, MESSAGE_READ_PERMISSION,
    MESSAGE_WRITE_PERMISSION, PERMISSION_GRANT_CREATE_PERMISSION, PERMISSION_GRANT_READ_PERMISSION,
    PERMISSION_GRANT_REVOKE_PERMISSION, RECOVERY_PLAN_INSTALL_PERMISSION,
    RECOVERY_PLAN_READ_PERMISSION, RECOVERY_PLAN_REVOKE_PERMISSION,
    RECOVERY_PLAN_ROTATE_PERMISSION, SERVICE_AUDIT_READ_PERMISSION,
    SERVICE_CREDENTIAL_PROVISION_PERMISSION, SERVICE_CREDENTIAL_REVOKE_PERMISSION,
    SERVICE_QUOTA_READ_PERMISSION, SERVICE_QUOTA_WRITE_PERMISSION, SYNC_READ_PERMISSION,
    SYNC_WRITE_PERMISSION, TRUSTED_SIGNING_KEY_PROVISION_PERMISSION,
    TRUSTED_SIGNING_KEY_READ_PERMISSION, TRUSTED_SIGNING_KEY_REVOKE_PERMISSION,
    TRUSTED_SIGNING_KEY_ROTATE_PERMISSION,
};

use crate::{
    AntiEntropyStore, AuthorizationEvaluator, AuthorizedMutationError, CallStore,
    CommandAcceptanceStore, CommandOutcomeStore, CommunicationIntentStore, ConversationStore,
    DeliveryStore, DeviceLifecycleStore, DurableRecordStatus, DurableStoreError, EventAppendStatus,
    EventJournalStore, EventSubscriptionStore, ExternalIdentityBindingStore, GroupMessageStore,
    GroupStore, IdentityStore, MessageStore, PermissionGrantStore, PrincipalIdentityBindingStore,
    RecoveryPlanStore, ServiceAuditStore, ServiceCredentialStore, ServiceQuotaStore, SyncStore,
    TrustedSigningKeyStore,
};

fn owner_scope_mismatch(owner: &ScopedPrincipal, scope: &TenantScope) -> bool {
    owner.scope != *scope
}

/// Authorization-enforcing runtime boundary over tenant-scoped durable capabilities.
///
/// The caller supplies an already authenticated [`ScopedPrincipal`]. Raw stores remain
/// persistence capabilities and are not an external authorization bypass.
#[derive(Debug)]
pub struct AuthorizedDurableRuntime<'a, A, S> {
    authorization: &'a A,
    store: &'a S,
}

impl<'a, A, S> AuthorizedDurableRuntime<'a, A, S>
where
    A: AuthorizationEvaluator,
{
    #[must_use]
    pub const fn new(authorization: &'a A, store: &'a S) -> Self {
        Self {
            authorization,
            store,
        }
    }

    fn require(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        permission: &str,
    ) -> Result<(), AuthorizedMutationError> {
        let request = AuthorizationRequest {
            subject: subject.clone(),
            permission: permission.to_owned(),
            resource_scope: scope.clone(),
        };
        if subject.principal.kind == PrincipalKind::ServiceAccount
            && !self
                .authorization
                .service_principal_admission_proof()
                .is_some_and(|proof| proof.matches(&request))
        {
            return Err(AuthorizedMutationError::Authorization(
                ucr_protocol::CanonicalError::new(
                    ucr_protocol::CanonicalErrorCode::PermissionDenied,
                ),
            ));
        }
        self.authorization
            .authorize(&request)
            .map_err(AuthorizedMutationError::Authorization)
    }
}

fn permission_grant_resource_scope(grant: &PermissionGrant) -> TenantScope {
    match &grant.scope {
        PermissionScope::Exact(scope) => scope.clone(),
        PermissionScope::TenantWide(tenant_id) => TenantScope {
            tenant_id: tenant_id.clone(),
            namespace_id: None,
        },
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: PermissionGrantStore,
{
    /// Lists grants for one scoped principal only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn permission_grants_for(
        &self,
        subject: &ScopedPrincipal,
        target: &ScopedPrincipal,
    ) -> Result<Vec<PermissionGrant>, AuthorizedMutationError> {
        self.require(subject, &target.scope, PERMISSION_GRANT_READ_PERMISSION)?;
        self.store
            .permission_grants_for(target)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Adds one grant through the runtime administration boundary.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures. Runtime callers cannot
    /// bootstrap this permission through the same path.
    pub fn grant_permission(
        &self,
        subject: &ScopedPrincipal,
        grant: &PermissionGrant,
    ) -> Result<(), AuthorizedMutationError> {
        let resource_scope = permission_grant_resource_scope(grant);
        self.require(subject, &resource_scope, PERMISSION_GRANT_CREATE_PERMISSION)?;
        self.store
            .grant_permission(grant)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Removes one exact grant through the runtime administration boundary.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn revoke_permission(
        &self,
        subject: &ScopedPrincipal,
        grant: &PermissionGrant,
    ) -> Result<(), AuthorizedMutationError> {
        let resource_scope = permission_grant_resource_scope(grant);
        self.require(subject, &resource_scope, PERMISSION_GRANT_REVOKE_PERMISSION)?;
        self.store
            .revoke_permission(grant)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: ServiceCredentialStore,
{
    /// Provisions one Service Principal credential only after administrator authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures. Credential plaintext is never persisted.
    pub fn provision_service_credential(
        &self,
        subject: &ScopedPrincipal,
        record: &ServiceCredentialRecord,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(
            subject,
            &record.subject.scope,
            SERVICE_CREDENTIAL_PROVISION_PERMISSION,
        )?;
        self.store
            .provision_service_credential(record)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Revokes one Service Principal credential only after administrator authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures. Revocation is irreversible.
    pub fn revoke_service_credential(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        credential_id: &ServiceCredentialId,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, scope, SERVICE_CREDENTIAL_REVOKE_PERMISSION)?;
        self.store
            .revoke_service_credential(scope, credential_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: ServiceQuotaStore,
{
    /// Reads one Service Principal quota policy only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn service_quota_policy(
        &self,
        subject: &ScopedPrincipal,
        target: &ScopedPrincipal,
    ) -> Result<Option<ServiceQuotaPolicy>, AuthorizedMutationError> {
        self.require(subject, &target.scope, SERVICE_QUOTA_READ_PERMISSION)?;
        self.store
            .service_quota_policy(target)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Installs or replaces one Service Principal quota policy only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn set_service_quota_policy(
        &self,
        subject: &ScopedPrincipal,
        policy: &ServiceQuotaPolicy,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(
            subject,
            &policy.subject.scope,
            SERVICE_QUOTA_WRITE_PERMISSION,
        )?;
        self.store
            .set_service_quota_policy(policy)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads one Service Account live-resource quota policy only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn service_resource_quota_policy(
        &self,
        subject: &ScopedPrincipal,
        target: &ScopedPrincipal,
    ) -> Result<Option<ServiceResourceQuotaPolicy>, AuthorizedMutationError> {
        self.require(subject, &target.scope, SERVICE_QUOTA_READ_PERMISSION)?;
        self.store
            .service_resource_quota_policy(target)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Installs or replaces one Service Account live-resource quota policy after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn set_service_resource_quota_policy(
        &self,
        subject: &ScopedPrincipal,
        policy: &ServiceResourceQuotaPolicy,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(
            subject,
            &policy.subject.scope,
            SERVICE_QUOTA_WRITE_PERMISSION,
        )?;
        self.store
            .set_service_resource_quota_policy(policy)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads durable recording usage only after quota-read authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn service_recording_usage_ms(
        &self,
        subject: &ScopedPrincipal,
        target: &ScopedPrincipal,
    ) -> Result<u64, AuthorizedMutationError> {
        self.require(subject, &target.scope, SERVICE_QUOTA_READ_PERMISSION)?;
        self.store
            .service_recording_usage_ms(target)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Explicitly resets durable recording usage only after quota-write authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn reset_service_recording_usage(
        &self,
        subject: &ScopedPrincipal,
        target: &ScopedPrincipal,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, &target.scope, SERVICE_QUOTA_WRITE_PERMISSION)?;
        self.store
            .reset_service_recording_usage(target)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: ServiceAuditStore,
{
    /// Reads the newest bounded Service Principal admission audit records after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn service_audit_records(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        max_items: usize,
    ) -> Result<Vec<ServiceAuditRecord>, AuthorizedMutationError> {
        self.require(subject, scope, SERVICE_AUDIT_READ_PERMISSION)?;
        self.store
            .service_audit_records(scope, max_items)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads admission audit records bound to one exact canonical operation reference.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn service_audit_records_for_operation(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        operation: &ServiceAuditOperationRef,
        max_items: usize,
    ) -> Result<Vec<ServiceAuditRecord>, AuthorizedMutationError> {
        self.require(subject, scope, SERVICE_AUDIT_READ_PERMISSION)?;
        self.store
            .service_audit_records_for_operation(scope, operation, max_items)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: DeviceLifecycleStore,
{
    /// Registers one exact-scoped canonical Device only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn register_device(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        descriptor: &DeviceDescriptor,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, scope, DEVICE_REGISTER_PERMISSION)?;
        self.store
            .register_device(scope, descriptor)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Irreversibly revokes one exact-scoped Device and its current device-bound
    /// trusted signing material only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn revoke_device(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_identity_id: &IdentityId,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, scope, DEVICE_REVOKE_PERMISSION)?;
        self.store
            .revoke_device(scope, device_id, expected_identity_id)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads one exact-scoped canonical Device only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn device(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        device_id: &DeviceId,
    ) -> Result<Option<DeviceDescriptor>, AuthorizedMutationError> {
        self.require(subject, scope, DEVICE_READ_PERMISSION)?;
        self.store
            .device(scope, device_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: TrustedSigningKeyStore,
{
    /// Provisions a trusted signing key only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn provision_trusted_signing_key(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        descriptor: &PublicKeyDescriptor,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, scope, TRUSTED_SIGNING_KEY_PROVISION_PERMISSION)?;
        self.store
            .provision_trusted_signing_key(scope, descriptor)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Rotates the expected trusted signing key only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn rotate_trusted_signing_key(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_current: &KeyId,
        replacement: &PublicKeyDescriptor,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, scope, TRUSTED_SIGNING_KEY_ROTATE_PERMISSION)?;
        self.store
            .rotate_trusted_signing_key(scope, device_id, expected_current, replacement)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Revokes the expected trusted signing key only after authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn revoke_trusted_signing_key(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        device_id: &DeviceId,
        expected_current: &KeyId,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, scope, TRUSTED_SIGNING_KEY_REVOKE_PERMISSION)?;
        self.store
            .revoke_trusted_signing_key(scope, device_id, expected_current)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn trusted_signing_key(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        key_id: &KeyId,
    ) -> Result<Option<TrustedSigningKeyRecord>, AuthorizedMutationError> {
        self.require(subject, scope, TRUSTED_SIGNING_KEY_READ_PERMISSION)?;
        self.store
            .trusted_signing_key(scope, key_id)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn active_trusted_signing_key(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        device_id: &DeviceId,
    ) -> Result<Option<PublicKeyDescriptor>, AuthorizedMutationError> {
        self.require(subject, scope, TRUSTED_SIGNING_KEY_READ_PERMISSION)?;
        self.store
            .active_trusted_signing_key(scope, device_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: RecoveryPlanStore,
{
    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn install_recovery_plan(
        &self,
        subject: &ScopedPrincipal,
        plan: &RecoveryPlan,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, &plan.scope, RECOVERY_PLAN_INSTALL_PERMISSION)?;
        self.store
            .install_recovery_plan(plan)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn rotate_recovery_plan(
        &self,
        subject: &ScopedPrincipal,
        expected_current: &RecoveryPlanId,
        replacement: &RecoveryPlan,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, &replacement.scope, RECOVERY_PLAN_ROTATE_PERMISSION)?;
        self.store
            .rotate_recovery_plan(expected_current, replacement)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn revoke_recovery_plan(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        identity_id: &IdentityId,
        expected_current: &RecoveryPlanId,
    ) -> Result<(), AuthorizedMutationError> {
        self.require(subject, scope, RECOVERY_PLAN_REVOKE_PERMISSION)?;
        self.store
            .revoke_recovery_plan(scope, identity_id, expected_current)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn active_recovery_plan(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        identity_id: &IdentityId,
    ) -> Result<Option<RecoveryPlan>, AuthorizedMutationError> {
        self.require(subject, scope, RECOVERY_PLAN_READ_PERMISSION)?;
        self.store
            .active_recovery_plan(scope, identity_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: CommandAcceptanceStore,
{
    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn accept_command(
        &self,
        subject: &ScopedPrincipal,
        command: &CommandEnvelope,
    ) -> Result<ucr_protocol::CommandReceipt, AuthorizedMutationError> {
        self.require(subject, &command.scope, COMMAND_ACCEPT_PERMISSION)?;
        self.store
            .accept_command(command)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: CommunicationIntentStore,
{
    /// Persists one Communication Intent only after exact-scope authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures; denied calls never reach storage.
    pub fn persist_communication_intent(
        &self,
        subject: &ScopedPrincipal,
        intent: &ucr_model::CommunicationIntent,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(
            subject,
            &intent.scope,
            COMMUNICATION_INTENT_WRITE_PERMISSION,
        )?;
        self.store
            .persist_communication_intent(intent)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Loads one Communication Intent only after exact-scope authorization.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn communication_intent(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        intent_id: &IntentId,
    ) -> Result<Option<ucr_model::CommunicationIntent>, AuthorizedMutationError> {
        self.require(subject, scope, COMMUNICATION_INTENT_READ_PERMISSION)?;
        self.store
            .communication_intent(scope, intent_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: IdentityStore,
{
    /// Creates one canonical Root Identity after exact-scope authorization.
    ///
    /// # Errors
    /// Returns authorization before storage access, then explicit validation/conflict/storage errors.
    pub fn persist_identity(
        &self,
        subject: &ScopedPrincipal,
        identity: &IdentityRecord,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &identity.scope, IDENTITY_CREATE_PERMISSION)?;
        self.store
            .persist_identity(identity)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Loads one canonical Root Identity after exact-scope authorization.
    ///
    /// # Errors
    /// Returns authorization before storage access, then explicit storage/corruption errors.
    pub fn identity(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        identity_id: &IdentityId,
    ) -> Result<Option<IdentityRecord>, AuthorizedMutationError> {
        self.require(subject, scope, IDENTITY_READ_PERMISSION)?;
        self.store
            .identity(scope, identity_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: ExternalIdentityBindingStore,
{
    /// Links one exact integration-scoped external entity to canonical Identity.
    ///
    /// Existing keys cannot be silently reassigned to another Identity.
    ///
    /// # Errors
    /// Returns authorization before storage access, then explicit validation/conflict/storage errors.
    pub fn link_external_identity(
        &self,
        subject: &ScopedPrincipal,
        binding: &ExternalIdentityBinding,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(
            subject,
            &binding.scope,
            EXTERNAL_IDENTITY_BINDING_LINK_PERMISSION,
        )?;
        self.store
            .persist_external_identity_binding(binding)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Loads one exact integration-scoped external Identity binding after authorization.
    ///
    /// # Errors
    /// Returns authorization before storage access, then explicit validation/storage errors.
    pub fn external_identity_binding(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        integration_id: &IntegrationId,
        external_namespace: &str,
        external_entity_id: &[u8],
    ) -> Result<Option<ExternalIdentityBinding>, AuthorizedMutationError> {
        self.require(subject, scope, EXTERNAL_IDENTITY_BINDING_READ_PERMISSION)?;
        self.store
            .external_identity_binding(
                scope,
                integration_id,
                external_namespace,
                external_entity_id,
            )
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: ConversationStore,
{
    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn persist_conversation(
        &self,
        subject: &ScopedPrincipal,
        conversation: &ConversationRecord,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &conversation.scope, CONVERSATION_WRITE_PERMISSION)?;
        self.store
            .persist_conversation(conversation)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn conversation(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        conversation_id: &ConversationId,
    ) -> Result<Option<ConversationRecord>, AuthorizedMutationError> {
        self.require(subject, scope, CONVERSATION_READ_PERMISSION)?;
        self.store
            .conversation(scope, conversation_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: MessageStore,
{
    /// Persists a non-group Message through the generic durable boundary.
    /// Group Messages are deliberately denied here and must use the membership-gated Group path.
    ///
    /// # Errors
    /// Returns authorization failure before persistence, rejects the generic path for Group messages, and propagates durable-store failures.
    pub fn persist_message(
        &self,
        subject: &ScopedPrincipal,
        message: &MessageEnvelope,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &message.scope, MESSAGE_WRITE_PERMISSION)?;
        if subject.principal.kind == PrincipalKind::ServiceAccount
            && message.origin.principal_id.as_ref() != Some(&subject.principal.principal_id)
        {
            return Err(AuthorizedMutationError::Authorization(
                ucr_protocol::CanonicalError::new(
                    ucr_protocol::CanonicalErrorCode::PermissionDenied,
                ),
            ));
        }
        if matches!(
            message.conversation.kind,
            ConversationKind::PrivateGroup | ConversationKind::PublicGroup
        ) {
            return Err(AuthorizedMutationError::Store(
                DurableStoreError::PermissionDenied,
            ));
        }
        self.store
            .persist_message(message)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads a non-group Message through the generic durable boundary.
    /// Existing group Messages are hidden from this path to avoid membership/existence bypass.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures; Group messages are deliberately hidden from this generic path.
    pub fn message(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        message_id: &MessageId,
    ) -> Result<Option<MessageEnvelope>, AuthorizedMutationError> {
        self.require(subject, scope, MESSAGE_READ_PERMISSION)?;
        let message = self
            .store
            .message(scope, message_id)
            .map_err(AuthorizedMutationError::Store)?;
        Ok(message.filter(|value| {
            !matches!(
                value.conversation.kind,
                ConversationKind::PrivateGroup | ConversationKind::PublicGroup
            )
        }))
    }
}
impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: DeliveryStore,
{
    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn create_delivery_attempt(
        &self,
        subject: &ScopedPrincipal,
        attempt: &DeliveryAttempt,
        persisted_evidence: &DeliveryEvidence,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        if attempt.scope != persisted_evidence.scope {
            return Err(AuthorizedMutationError::Store(
                DurableStoreError::InvalidRecord,
            ));
        }
        self.require(subject, &attempt.scope, DELIVERY_WRITE_PERMISSION)?;
        self.store
            .create_delivery_attempt(attempt, persisted_evidence)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn transition_delivery(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        delivery_id: &DeliveryId,
        expected_state: DeliveryState,
        next_state: DeliveryState,
        evidence: Option<&DeliveryEvidence>,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        if evidence.is_some_and(|value| &value.scope != scope) {
            return Err(AuthorizedMutationError::Store(
                DurableStoreError::InvalidRecord,
            ));
        }
        self.require(subject, scope, DELIVERY_WRITE_PERMISSION)?;
        self.store
            .transition_delivery(scope, delivery_id, expected_state, next_state, evidence)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn record_delivery_evidence(
        &self,
        subject: &ScopedPrincipal,
        evidence: &DeliveryEvidence,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &evidence.scope, DELIVERY_WRITE_PERMISSION)?;
        self.store
            .record_delivery_evidence(evidence)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn delivery_attempt(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        delivery_id: &DeliveryId,
    ) -> Result<Option<DeliveryAttempt>, AuthorizedMutationError> {
        self.require(subject, scope, DELIVERY_READ_PERMISSION)?;
        self.store
            .delivery_attempt(scope, delivery_id)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Enumerates bounded retryable delivery state only after exact-scope authorization.
    ///
    /// # Errors
    /// Returns authorization or canonical store failure.
    pub fn pending_delivery_attempts(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        limit: usize,
    ) -> Result<Vec<DeliveryAttempt>, AuthorizedMutationError> {
        self.require(subject, scope, DELIVERY_READ_PERMISSION)?;
        self.store
            .pending_delivery_attempts(scope, limit)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: SyncStore,
{
    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn create_sync_session(
        &self,
        subject: &ScopedPrincipal,
        session: &SyncSession,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &session.scope, SYNC_WRITE_PERMISSION)?;
        self.store
            .create_sync_session(session)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn transition_sync(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        session_id: &SessionId,
        expected_state: SyncState,
        next_state: SyncState,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, scope, SYNC_WRITE_PERMISSION)?;
        self.store
            .transition_sync(scope, session_id, expected_state, next_state)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn record_sync_checkpoint(
        &self,
        subject: &ScopedPrincipal,
        checkpoint: &SyncCheckpoint,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &checkpoint.scope, SYNC_WRITE_PERMISSION)?;
        self.store
            .record_sync_checkpoint(checkpoint)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn sync_session(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<Option<SyncSession>, AuthorizedMutationError> {
        self.require(subject, scope, SYNC_READ_PERMISSION)?;
        self.store
            .sync_session(scope, session_id)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn latest_sync_checkpoint(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        session_id: &SessionId,
    ) -> Result<Option<SyncCheckpoint>, AuthorizedMutationError> {
        self.require(subject, scope, SYNC_READ_PERMISSION)?;
        self.store
            .latest_sync_checkpoint(scope, session_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: EventJournalStore,
{
    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn append_event(
        &self,
        subject: &ScopedPrincipal,
        event: &EventEnvelope,
    ) -> Result<EventAppendStatus, AuthorizedMutationError> {
        self.require(subject, &event.scope, EVENT_APPEND_PERMISSION)?;
        if subject.principal.kind == PrincipalKind::ServiceAccount
            && !(event.actor.kind == ucr_model::ActorKind::System
                && event.actor.on_behalf_of.as_ref() == Some(&subject.principal.principal_id))
        {
            return Err(AuthorizedMutationError::Authorization(
                ucr_protocol::CanonicalError::new(
                    ucr_protocol::CanonicalErrorCode::PermissionDenied,
                ),
            ));
        }
        self.store
            .append_event(event)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: EventSubscriptionStore,
{
    /// Creates/deduplicates a durable Event subscription after explicit subscribe authority.
    ///
    /// # Errors
    /// Returns authorization failure before storage access or the underlying durable-store error.
    pub fn persist_event_subscription(
        &self,
        subject: &ScopedPrincipal,
        subscription: &EventSubscription,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &subscription.scope, EVENT_SUBSCRIBE_PERMISSION)?;
        if owner_scope_mismatch(subject, &subscription.scope) {
            return Err(AuthorizedMutationError::Authorization(
                ucr_protocol::CanonicalError::new(
                    ucr_protocol::CanonicalErrorCode::PermissionDenied,
                ),
            ));
        }
        if self
            .store
            .event_subscription(&subscription.scope, &subscription.subscription_id)
            .map_err(AuthorizedMutationError::Store)?
            .is_some()
        {
            let owner = self
                .store
                .event_subscription_owner(&subscription.scope, &subscription.subscription_id)
                .map_err(AuthorizedMutationError::Store)?;
            if owner.as_ref() != Some(subject) {
                return Err(AuthorizedMutationError::Authorization(
                    ucr_protocol::CanonicalError::new(ucr_protocol::CanonicalErrorCode::NotFound),
                ));
            }
        }
        self.store
            .persist_event_subscription(subject, subscription)
            .map_err(AuthorizedMutationError::Store)
    }

    fn require_event_subscription_owner(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
    ) -> Result<(), AuthorizedMutationError> {
        let owner = self
            .store
            .event_subscription_owner(scope, subscription_id)
            .map_err(AuthorizedMutationError::Store)?;
        if owner.as_ref() == Some(subject) {
            Ok(())
        } else {
            Err(AuthorizedMutationError::Authorization(
                ucr_protocol::CanonicalError::new(ucr_protocol::CanonicalErrorCode::NotFound),
            ))
        }
    }

    /// Reads a subscription only after explicit subscribe authority.
    ///
    /// # Errors
    /// Returns authorization failure before storage access or the underlying durable-store error.
    pub fn event_subscription(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
    ) -> Result<Option<EventSubscription>, AuthorizedMutationError> {
        self.require(subject, scope, EVENT_SUBSCRIBE_PERMISSION)?;
        self.require_event_subscription_owner(subject, scope, subscription_id)?;
        self.store
            .event_subscription(scope, subscription_id)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Polls one bounded durable batch after explicit consumer authority.
    ///
    /// # Errors
    /// Returns authorization failure before storage access or the underlying durable-store error.
    pub fn poll_event_subscription(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        max_items: usize,
        now_unix_ms: i64,
    ) -> Result<EventPollResult, AuthorizedMutationError> {
        self.require(subject, scope, EVENT_CONSUME_PERMISSION)?;
        self.require_event_subscription_owner(subject, scope, subscription_id)?;
        self.store
            .poll_event_subscription(scope, subscription_id, max_items, now_unix_ms)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Acknowledges one exact active Event cursor after explicit consumer authority.
    ///
    /// # Errors
    /// Returns authorization failure before storage access or the underlying durable-store error.
    pub fn acknowledge_event_cursor(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        cursor: &EventConsumerCursor,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, scope, EVENT_CONSUME_PERMISSION)?;
        self.require_event_subscription_owner(subject, scope, subscription_id)?;
        self.store
            .acknowledge_event_cursor(scope, subscription_id, cursor)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Rejects one exact active Event cursor after explicit consumer authority.
    ///
    /// # Errors
    /// Returns authorization failure before storage access or the underlying durable-store error.
    pub fn reject_event_cursor(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        cursor: &EventConsumerCursor,
        failure_kind: EventDeliveryFailureKind,
        now_unix_ms: i64,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, scope, EVENT_CONSUME_PERMISSION)?;
        self.require_event_subscription_owner(subject, scope, subscription_id)?;
        self.store
            .reject_event_cursor(scope, subscription_id, cursor, failure_kind, now_unix_ms)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Starts an explicit full replay after independent replay authority.
    ///
    /// # Errors
    /// Returns authorization failure before storage access or the underlying durable-store error.
    pub fn replay_event_subscription(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        replay_id: &ucr_model::OpaqueId,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, scope, EVENT_REPLAY_PERMISSION)?;
        self.require_event_subscription_owner(subject, scope, subscription_id)?;
        self.store
            .replay_event_subscription(scope, subscription_id, replay_id)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads bounded dead letters after independent dead-letter read authority.
    ///
    /// # Errors
    /// Returns authorization failure before storage access or the underlying durable-store error.
    pub fn event_dead_letters(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        subscription_id: &EventSubscriptionId,
        max_items: usize,
    ) -> Result<Vec<EventDeadLetter>, AuthorizedMutationError> {
        self.require(subject, scope, EVENT_DEAD_LETTER_READ_PERMISSION)?;
        self.require_event_subscription_owner(subject, scope, subscription_id)?;
        self.store
            .event_dead_letters(scope, subscription_id, max_items)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: AntiEntropyStore,
{
    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn anti_entropy_summary_page(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        session_id: &SessionId,
        cursor: Option<&AntiEntropyCursor>,
        max_items: usize,
    ) -> Result<AntiEntropyPage, AuthorizedMutationError> {
        self.require(subject, scope, ANTI_ENTROPY_READ_PERMISSION)?;
        self.store
            .anti_entropy_summary_page(scope, session_id, cursor, max_items)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn classify_event_summaries(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        session_id: &SessionId,
        summaries: &[EventSummary],
    ) -> Result<Vec<EventReconciliation>, AuthorizedMutationError> {
        self.require(subject, scope, ANTI_ENTROPY_READ_PERMISSION)?;
        self.store
            .classify_event_summaries(scope, session_id, summaries)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn reconcile_event(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        session_id: &SessionId,
        event: &EventEnvelope,
    ) -> Result<EventAppendStatus, AuthorizedMutationError> {
        if &event.scope != scope {
            return Err(AuthorizedMutationError::Store(
                DurableStoreError::InvalidRecord,
            ));
        }
        self.require(subject, scope, ANTI_ENTROPY_RECONCILE_PERMISSION)?;
        self.store
            .reconcile_event(scope, session_id, event)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: CommandOutcomeStore,
{
    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn record_terminal_event(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        command_id: &CommandId,
        event: &EventEnvelope,
    ) -> Result<EventAppendStatus, AuthorizedMutationError> {
        if &event.scope != scope {
            return Err(AuthorizedMutationError::Store(
                DurableStoreError::InvalidRecord,
            ));
        }
        self.require(subject, scope, COMMAND_OUTCOME_WRITE_PERMISSION)?;
        self.store
            .record_terminal_event(scope, command_id, event)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Executes this tenant-scoped durable operation only after authorization.
    ///
    /// # Errors
    /// Returns an authorization failure before storage access, an invalid-record failure
    /// for contradictory scoped inputs, or the underlying durable-store failure.
    pub fn terminal_event(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        command_id: &CommandId,
    ) -> Result<Option<EventId>, AuthorizedMutationError> {
        self.require(subject, scope, COMMAND_OUTCOME_READ_PERMISSION)?;
        self.store
            .terminal_event(scope, command_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: GroupStore,
{
    /// Creates one canonical Group through the authorization-enforcing durable owner.
    ///
    /// # Errors
    /// Returns authorization failure before storage, or an explicit invalid/conflict/storage failure from atomic Group creation.
    pub fn create_group(
        &self,
        subject: &ScopedPrincipal,
        conversation: &ConversationRecord,
        group: &GroupRecord,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &group.scope, CONVERSATION_WRITE_PERMISSION)?;
        self.require(subject, &group.scope, GROUP_CREATE_PERMISSION)?;
        self.store
            .create_group(conversation, group, subject)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads one Group subject to authorization and private-membership visibility.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures. Private non-members receive no Group existence disclosure.
    pub fn group(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        group_id: &GroupId,
    ) -> Result<Option<GroupRecord>, AuthorizedMutationError> {
        self.require(subject, scope, GROUP_READ_PERMISSION)?;
        let Some(group) = self
            .store
            .group(scope, group_id)
            .map_err(AuthorizedMutationError::Store)?
        else {
            return Ok(None);
        };
        if group.conversation.kind == ConversationKind::PrivateGroup {
            let membership = self
                .store
                .group_membership(scope, group_id, &subject.principal)
                .map_err(AuthorizedMutationError::Store)?;
            if !membership.is_some_and(|value| value.state == GroupMemberState::Active) {
                return Ok(None);
            }
        }
        Ok(Some(group))
    }

    /// Reads one membership only for an authorized active Group member.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures; membership authorization and the target read share one storage snapshot.
    pub fn group_membership(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        group_id: &GroupId,
        member: &ucr_model::PrincipalRef,
    ) -> Result<Option<GroupMembership>, AuthorizedMutationError> {
        self.require(subject, scope, GROUP_READ_PERMISSION)?;
        self.store
            .group_membership_for_active_member(subject, scope, group_id, member)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads one bounded canonical membership set for an authorized active Group member.
    ///
    /// # Errors
    /// Returns authorization, membership, invalid-bound, or durable-store failures; membership authorization and the list read share one storage snapshot.
    pub fn group_memberships(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        group_id: &GroupId,
        max_items: usize,
    ) -> Result<Vec<GroupMembership>, AuthorizedMutationError> {
        self.require(subject, scope, GROUP_READ_PERMISSION)?;
        self.store
            .group_memberships_for_active_member(subject, scope, group_id, max_items)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Applies one authenticated Group mutation through the atomic canonical Group owner.
    ///
    /// # Errors
    /// Returns authorization, role/membership, stale-revision, conflict, validation, or durable-store failures.
    pub fn apply_group_change(
        &self,
        subject: &ScopedPrincipal,
        change: &GroupChange,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &change.scope, GROUP_MANAGE_PERMISSION)?;
        self.store
            .apply_group_change(subject, change)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: GroupMessageStore,
{
    /// Persists one Group Message through the membership-gated canonical Message owner.
    ///
    /// # Errors
    /// Returns authorization, inactive-membership, validation, conflict, or durable-store failures.
    pub fn persist_group_message(
        &self,
        subject: &ScopedPrincipal,
        message: &MessageEnvelope,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &message.scope, MESSAGE_WRITE_PERMISSION)?;
        if subject.principal.kind == PrincipalKind::ServiceAccount
            && message.origin.principal_id.as_ref() != Some(&subject.principal.principal_id)
        {
            return Err(AuthorizedMutationError::Authorization(
                ucr_protocol::CanonicalError::new(
                    ucr_protocol::CanonicalErrorCode::PermissionDenied,
                ),
            ));
        }
        self.store
            .persist_group_message(subject, message)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Persist a Group Message with atomically allocated canonical logical order.
    /// # Errors
    /// Returns authorization, membership, validation, conflict or storage failures.
    pub fn persist_group_message_with_next_logical_order(
        &self,
        subject: &ScopedPrincipal,
        message: &MessageEnvelope,
    ) -> Result<(DurableRecordStatus, MessageEnvelope), AuthorizedMutationError> {
        self.require(subject, &message.scope, MESSAGE_WRITE_PERMISSION)?;
        if message.origin.principal_id.as_ref() != Some(&subject.principal.principal_id) {
            return Err(AuthorizedMutationError::Authorization(
                ucr_protocol::CanonicalError::new(
                    ucr_protocol::CanonicalErrorCode::PermissionDenied,
                ),
            ));
        }
        self.store
            .persist_group_message_with_next_logical_order(subject, message)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads one Group Message through the membership/history-gated canonical Message owner.
    ///
    /// # Errors
    /// Returns authorization, inactive-membership, history-policy, or durable-store failures.
    pub fn group_message(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        message_id: &MessageId,
    ) -> Result<Option<MessageEnvelope>, AuthorizedMutationError> {
        self.require(subject, scope, MESSAGE_READ_PERMISSION)?;
        self.store
            .group_message(subject, scope, message_id)
            .map_err(AuthorizedMutationError::Store)
    }
}

impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: CallStore,
{
    /// Starts one canonical signalling session after scoped authorization.
    ///
    /// # Errors
    /// Returns authorization before storage, or explicit call/store validation failures.
    pub fn create_call(
        &self,
        subject: &ScopedPrincipal,
        session: &CallSession,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &session.scope, CALL_START_PERMISSION)?;
        self.store
            .create_call(subject, session)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Reads a `CallSession` only for an exact active participant. Non-participants receive no
    /// existence disclosure from the store boundary.
    ///
    /// # Errors
    /// Returns authorization or durable-store failures.
    pub fn call(
        &self,
        subject: &ScopedPrincipal,
        scope: &TenantScope,
        call_id: &CallId,
    ) -> Result<Option<CallSession>, AuthorizedMutationError> {
        self.require(subject, scope, CALL_OBSERVE_PERMISSION)?;
        self.store
            .call_for_participant(subject, scope, call_id)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Lists a bounded recipient-only direct Call inbox under canonical
    /// observation policy. This is a read projection, not an event queue
    /// or a second Call lifecycle owner.
    ///
    /// # Errors
    /// Returns authorization, invalid-limit or canonical durable-store failures.
    pub fn incoming_direct_calls(
        &self,
        recipient: &ScopedPrincipal,
        max_items: usize,
    ) -> Result<Vec<CallSession>, AuthorizedMutationError> {
        self.require(recipient, &recipient.scope, CALL_OBSERVE_PERMISSION)?;
        self.store
            .incoming_direct_calls(recipient, max_items)
            .map_err(AuthorizedMutationError::Store)
    }

    /// Applies one idempotent Call signalling fact through the atomic canonical owner.
    ///
    /// # Errors
    /// Returns authorization, participant authority, stale revision, conflict, validation or
    /// durable-store failures.
    pub fn apply_call_signal(
        &self,
        subject: &ScopedPrincipal,
        signal: &CallSignal,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &signal.scope, CALL_SIGNAL_PERMISSION)?;
        self.store
            .apply_call_signal(subject, signal)
            .map_err(AuthorizedMutationError::Store)
    }
}

/// First-party human-device Call admission is not a login endpoint.
///
/// The embedding first-party server MUST authenticate a real user and verify
/// possession of that user's current trusted Device signing key before it
/// constructs the `ScopedPrincipal` and invokes these methods. No browser-
/// provided identity field, Service Principal token or Join fragment is proof.
/// Every operation also rechecks current canonical Identity/Device/Trust and
/// original participant permissions. This does not create a new auth or Call
/// persistence owner.
///
impl<A, S> AuthorizedDurableRuntime<'_, A, S>
where
    A: AuthorizationEvaluator,
    S: CallStore + PrincipalIdentityBindingStore + DeviceLifecycleStore + TrustedSigningKeyStore,
{
    fn require_current_first_party_device(
        &self,
        subject: &ScopedPrincipal,
        device_id: &DeviceId,
    ) -> Result<(), AuthorizedMutationError> {
        let deny = || {
            AuthorizedMutationError::Authorization(ucr_protocol::CanonicalError::new(
                ucr_protocol::CanonicalErrorCode::PermissionDenied,
            ))
        };
        if subject.principal.kind != PrincipalKind::Person {
            return Err(deny());
        }
        let binding = self
            .store
            .principal_identity_binding(&subject.scope, &subject.principal)
            .map_err(AuthorizedMutationError::Store)?
            .ok_or_else(deny)?;
        if binding.scope != subject.scope || binding.principal != subject.principal {
            return Err(deny());
        }
        let device = self
            .store
            .device(&subject.scope, device_id)
            .map_err(AuthorizedMutationError::Store)?
            .ok_or_else(deny)?;
        if device.device_id != *device_id
            || device.identity_id != binding.identity_id
            || device.state != DeviceLifecycleState::Active
        {
            return Err(deny());
        }
        let trusted = self
            .store
            .active_trusted_signing_key(&subject.scope, device_id)
            .map_err(AuthorizedMutationError::Store)?
            .ok_or_else(deny)?;
        if trusted.device_id != *device_id || trusted.purpose != KeyPurpose::Signing {
            return Err(deny());
        }
        Ok(())
    }

    /// Starts a Call as an independently authenticated human using a currently
    /// trusted, canonically bound Device. Never uses a Service Principal as actor.
    ///
    /// # Errors
    /// Fails closed on missing binding/trust, denied policy or durable errors.
    pub fn first_party_call_start(
        &self,
        subject: &ScopedPrincipal,
        device_id: &DeviceId,
        session: &CallSession,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &session.scope, CALL_START_PERMISSION)?;
        self.require_current_first_party_device(subject, device_id)?;
        let status = self
            .store
            .create_call(subject, session)
            .map_err(AuthorizedMutationError::Store)?;
        self.require_current_first_party_device(subject, device_id)?;
        Ok(status)
    }

    /// Reads only a participant-owned Call for the authenticated human Device.
    ///
    /// # Errors
    /// Fails closed on revoked Device, missing participant or denied policy.
    pub fn first_party_call_get(
        &self,
        subject: &ScopedPrincipal,
        device_id: &DeviceId,
        call_id: &CallId,
    ) -> Result<Option<CallSession>, AuthorizedMutationError> {
        self.require(subject, &subject.scope, CALL_OBSERVE_PERMISSION)?;
        self.require_current_first_party_device(subject, device_id)?;
        let call = self
            .store
            .call_for_participant(subject, &subject.scope, call_id)
            .map_err(AuthorizedMutationError::Store)?;
        self.require_current_first_party_device(subject, device_id)?;
        Ok(call)
    }

    /// Returns only the authenticated recipient's pending direct Calls, never
    /// a global Call directory or an unauthenticated polling endpoint.
    ///
    /// # Errors
    /// Fails closed on revoked Device, denied policy or invalid bound.
    pub fn first_party_call_incoming(
        &self,
        subject: &ScopedPrincipal,
        device_id: &DeviceId,
        max_items: usize,
    ) -> Result<Vec<CallSession>, AuthorizedMutationError> {
        self.require(subject, &subject.scope, CALL_OBSERVE_PERMISSION)?;
        self.require_current_first_party_device(subject, device_id)?;
        let calls = self
            .store
            .incoming_direct_calls(subject, max_items)
            .map_err(AuthorizedMutationError::Store)?;
        self.require_current_first_party_device(subject, device_id)?;
        Ok(calls)
    }

    /// Commits a Call signal only as its authenticated human participant.
    /// A stale revision is handled by the canonical atomic Call owner.
    ///
    /// # Errors
    /// Fails closed on lost Device trust, conflict or denied signalling.
    pub fn first_party_call_signal(
        &self,
        subject: &ScopedPrincipal,
        device_id: &DeviceId,
        signal: &CallSignal,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &signal.scope, CALL_SIGNAL_PERMISSION)?;
        self.require_current_first_party_device(subject, device_id)?;
        let status = self
            .store
            .apply_call_signal(subject, signal)
            .map_err(AuthorizedMutationError::Store)?;
        self.require_current_first_party_device(subject, device_id)?;
        Ok(status)
    }

    /// Terminates an authenticated direct Call and its derived media Call in
    /// one canonical `CallStore` transaction. The same live user permission and
    /// Device/Trust gates as regular first-party signalling apply on both sides
    /// of the durable operation; the derived media Call is not a second owner.
    ///
    /// # Errors
    /// Rejects lost Device trust, denied signalling or either failed mutation.
    pub fn first_party_call_hangup_with_derived(
        &self,
        subject: &ScopedPrincipal,
        device_id: &DeviceId,
        signal: &CallSignal,
        derived_call_id: &CallId,
        derived_event_id: &ucr_model::EventId,
    ) -> Result<DurableRecordStatus, AuthorizedMutationError> {
        self.require(subject, &signal.scope, CALL_SIGNAL_PERMISSION)?;
        self.require_current_first_party_device(subject, device_id)?;
        let status = self
            .store
            .terminate_direct_call_with_derived(subject, signal, derived_call_id, derived_event_id)
            .map_err(AuthorizedMutationError::Store)?;
        self.require_current_first_party_device(subject, device_id)?;
        Ok(status)
    }

    /// Gates later Conference Join issuance on an already ACTIVE canonical
    /// two-person direct Call, both Accepted participants and current trust.
    /// A successful return is NOT a Join token or proof of media connectivity.
    ///
    /// # Errors
    /// Denies pending/terminated/foreign/group Calls and inactive Devices.
    pub fn first_party_call_join_admission(
        &self,
        subject: &ScopedPrincipal,
        device_id: &DeviceId,
        call_id: &CallId,
        expected_revision: u64,
    ) -> Result<CallSession, AuthorizedMutationError> {
        self.require(subject, &subject.scope, CALL_OBSERVE_PERMISSION)?;
        self.require_current_first_party_device(subject, device_id)?;
        let call = self
            .store
            .call_for_participant(subject, &subject.scope, call_id)
            .map_err(AuthorizedMutationError::Store)?
            .ok_or_else(|| {
                AuthorizedMutationError::Authorization(ucr_protocol::CanonicalError::new(
                    ucr_protocol::CanonicalErrorCode::PermissionDenied,
                ))
            })?;
        if call.revision != expected_revision
            || call.signalling_state != CallSignallingState::Active
            || call.conversation.kind != ConversationKind::Direct
            || call.participants.len() != 2
            || !call
                .participants
                .iter()
                .all(|participant| participant.state == CallParticipantState::Accepted)
        {
            return Err(AuthorizedMutationError::Authorization(
                ucr_protocol::CanonicalError::new(
                    ucr_protocol::CanonicalErrorCode::PermissionDenied,
                ),
            ));
        }
        self.require_current_first_party_device(subject, device_id)?;
        Ok(call)
    }
}
