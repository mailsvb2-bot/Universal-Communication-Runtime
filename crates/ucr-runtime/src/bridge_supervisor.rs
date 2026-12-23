use std::{fs, path::Path};

use ucr_bridge::{BridgeDriver, BridgeProviderFailure, BridgeProviderFailureKind};
use ucr_core::{BridgeAccountSessionStore, BridgeRegistrationStore};
use ucr_crypto::{
    BRIDGE_SESSION_KEY_LEN, BridgeSessionWrappingKey, bridge_session_aad, open_bridge_session_blob,
    seal_bridge_session_blob,
};
use ucr_model::{
    AccountMode, BridgeAccountSession, BridgeAuthChallengeKind, BridgeAuthStartRequest,
    BridgeAuthStartResponse, BridgeAuthState, BridgeAuthSubmitRequest, BridgeAuthSubmitResponse,
    BridgeDialogPage, BridgeEventCursor, BridgeSessionStatus, IntegrationId, PrincipalId,
    TenantScope,
};
use zeroize::Zeroizing;

pub const BRIDGE_SESSION_KEY_FILE_ENV: &str = "UCR_BRIDGE_SESSION_KEY_FILE";
pub const BRIDGE_SESSION_KEY_VERSION_ENV: &str = "UCR_BRIDGE_SESSION_KEY_VERSION";

/// Supervises personal-account bridge sessions: AEAD-seals opaque driver blobs at rest,
/// isolates sessions by `(scope, owner_principal_id, integration_id)`, and coordinates
/// interactive auth, status, revocation, and dialog listing.
#[derive(Debug)]
pub struct PersonalBridgeSessionSupervisor {
    wrapping_key: BridgeSessionWrappingKey,
    key_version: u32,
}

impl PersonalBridgeSessionSupervisor {
    /// Creates a supervisor with an explicit wrapping key and non-zero key version.
    ///
    /// # Errors
    /// Rejects `key_version == 0`.
    pub fn new(wrapping_key: BridgeSessionWrappingKey, key_version: u32) -> Result<Self, String> {
        if key_version == 0 {
            return Err("bridge session key version must be >= 1".to_owned());
        }
        Ok(Self {
            wrapping_key,
            key_version,
        })
    }

    /// Loads the wrapping key from `UCR_BRIDGE_SESSION_KEY_FILE` (32 raw bytes or 64 hex chars)
    /// and optional `UCR_BRIDGE_SESSION_KEY_VERSION` (default 1).
    ///
    /// # Errors
    /// Fails closed if the file is missing, unreadable, malformed, or all-zero.
    pub fn from_env() -> Result<Self, String> {
        #[cfg(test)]
        if let Some(path) =
            crate::bridge_registry::test_override::get().and_then(|o| o.session_key_file)
        {
            let key = load_wrapping_key_file(&path)?;
            return Self::new(key, 1);
        }
        let path = std::env::var(BRIDGE_SESSION_KEY_FILE_ENV).map_err(|_| {
            format!("{BRIDGE_SESSION_KEY_FILE_ENV} is required for personal bridges")
        })?;
        let key_version = std::env::var(BRIDGE_SESSION_KEY_VERSION_ENV)
            .ok()
            .map(|v| {
                v.trim()
                    .parse::<u32>()
                    .map_err(|_| format!("invalid {BRIDGE_SESSION_KEY_VERSION_ENV}"))
            })
            .transpose()?
            .unwrap_or(1);
        let key = load_wrapping_key_file(Path::new(path.trim()))?;
        Self::new(key, key_version)
    }

    #[must_use]
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }

    /// Ensures the server-verified first-party owner has its own personal integration for
    /// `slot`, creating it on first connect. The integration id is derived from scope, owner and
    /// slot, is bound to this owner, and an existing foreign or bot registration is never taken
    /// over. The owner check itself is not relaxed: callers still run
    /// `verify_personal_registration_owner` afterwards.
    ///
    /// # Errors
    /// Fails closed on storage failure or conflicting registration.
    pub fn ensure_personal_integration<S>(
        &self,
        store: &S,
        driver: &dyn BridgeDriver,
        scope: &TenantScope,
        owner: &ucr_model::ScopedPrincipal,
        slot: &IntegrationId,
    ) -> Result<IntegrationId, String>
    where
        S: BridgeRegistrationStore,
    {
        if owner.principal.kind != ucr_model::PrincipalKind::Person || &owner.scope != scope {
            return Err("personal bridge owner must be a person in the same scope".to_owned());
        }
        if let Some(existing) =
            resolve_personal_integration(store, scope, &owner.principal.principal_id, slot)?
        {
            verify_personal_registration_owner(
                store,
                scope,
                &owner.principal.principal_id,
                &existing,
                Some(driver),
            )?;
            return Ok(existing);
        }
        let derived = ucr_protocol::personal_bridge_integration_id(
            scope,
            &owner.principal.principal_id,
            slot.as_opaque().as_str(),
        );
        let manifest = ucr_protocol::canonical_bridge_manifest(&driver.manifest())
            .map_err(|e| format!("invalid driver manifest: {e:?}"))?;
        let registration = ucr_model::BridgeRegistration {
            scope: scope.clone(),
            integration_id: derived.clone(),
            manifest,
            state: ucr_model::BridgeRegistrationState::Active,
            generation: 1,
            account_mode: AccountMode::Personal,
            owner_principal_id: Some(owner.principal.principal_id.clone()),
        };
        match store.install_bridge_registration(&registration) {
            Ok(_) | Err(ucr_core::DurableStoreError::Conflict) => {}
            Err(e) => return Err(format!("install personal bridge registration: {e:?}")),
        }
        verify_personal_registration_owner(
            store,
            scope,
            &owner.principal.principal_id,
            &derived,
            Some(driver),
        )?;
        Ok(derived)
    }

    /// Starts an interactive personal-account auth flow against `driver` and stores the
    /// AEAD-encrypted driver session blob in `bridge_account_sessions`.
    ///
    /// # Errors
    /// Fails closed on unregistered/non-personal integration, owner mismatch, driver error, or storage failure.
    #[allow(clippy::too_many_arguments)]
    pub fn start_auth<S>(
        &self,
        store: &S,
        driver: &dyn BridgeDriver,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        preferred_method: Option<BridgeAuthChallengeKind>,
        now_unix_ms: i64,
    ) -> Result<(BridgeAccountSession, BridgeAuthStartResponse), String>
    where
        S: BridgeRegistrationStore + BridgeAccountSessionStore,
    {
        verify_personal_registration_owner(
            store,
            scope,
            owner_principal_id,
            integration_id,
            Some(driver),
        )?;
        let existing = store
            .bridge_account_session(scope, owner_principal_id, integration_id)
            .map_err(|e| format!("load bridge session: {e:?}"))?;
        // Explicit restart is a durable reset, not a backwards submit transition.
        // Disable use of the old session before asking the sidecar to replace its challenge.
        // Keep its encrypted blob until the fresh start succeeds, allowing revocation on failure.
        let existing = match existing {
            Some(session) => Some(self.mark_reauth_required(store, &session, now_unix_ms)?),
            None => None,
        };
        let resp = driver
            .auth_start(&BridgeAuthStartRequest {
                scope: scope.clone(),
                integration_id: integration_id.clone(),
                owner_principal_id: owner_principal_id.clone(),
                preferred_method,
            })
            .map_err(|e| format!("driver auth.start failed: {e:?}"))?;
        ucr_protocol::validate_bridge_auth_transition(
            BridgeAuthState::ReauthRequired,
            resp.auth_state,
        )
        .map_err(|e| format!("invalid fresh auth state: {e:?}"))?;
        let encrypted_blob = self.seal_optional_blob(
            scope,
            owner_principal_id,
            integration_id,
            resp.driver_session_blob.as_deref(),
        )?;
        let expected_generation = existing.as_ref().map(|s| s.generation);
        let record = BridgeAccountSession {
            scope: scope.clone(),
            owner_principal_id: owner_principal_id.clone(),
            integration_id: integration_id.clone(),
            account_mode: AccountMode::Personal,
            auth_state: resp.auth_state,
            key_version: self.key_version,
            encrypted_session_blob: encrypted_blob,
            external_account_id: existing.and_then(|s| s.external_account_id),
            updated_at_unix_ms: now_unix_ms,
            generation: expected_generation.unwrap_or(1),
        };
        let stored = store
            .upsert_bridge_account_session(&record, expected_generation)
            .map_err(|e| format!("persist bridge session: {e:?}"))?;
        Ok((stored, resp))
    }

    /// Submits one interactive auth step (phone, OTP, 2FA, QR) and persists the updated
    /// AEAD-encrypted session blob and auth state.
    ///
    /// # Errors
    /// Fails closed on missing session, owner mismatch, decryption failure, driver rejection, or storage conflict.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_auth<S>(
        &self,
        store: &S,
        driver: &dyn BridgeDriver,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        step: BridgeAuthChallengeKind,
        secret_input: String,
        now_unix_ms: i64,
    ) -> Result<(BridgeAccountSession, BridgeAuthSubmitResponse), String>
    where
        S: BridgeRegistrationStore + BridgeAccountSessionStore,
    {
        verify_personal_registration_owner(
            store,
            scope,
            owner_principal_id,
            integration_id,
            Some(driver),
        )?;
        let existing = store
            .bridge_account_session(scope, owner_principal_id, integration_id)
            .map_err(|e| format!("load bridge session: {e:?}"))?
            .ok_or_else(|| "bridge session not found; call session/start first".to_owned())?;
        let decrypted_blob = self.open_optional_blob(&existing)?;
        let resp = driver
            .auth_submit(&BridgeAuthSubmitRequest {
                scope: scope.clone(),
                integration_id: integration_id.clone(),
                owner_principal_id: owner_principal_id.clone(),
                step,
                secret_input,
                driver_session_blob: decrypted_blob.as_ref().map(|b| b.to_vec()),
            })
            .map_err(|e| format!("driver auth.submit failed: {e:?}"))?;
        let next_encrypted = match resp.driver_session_blob.as_deref() {
            Some(raw) => {
                self.seal_optional_blob(scope, owner_principal_id, integration_id, Some(raw))?
            }
            None => existing.encrypted_session_blob.clone(),
        };
        let record = BridgeAccountSession {
            scope: scope.clone(),
            owner_principal_id: owner_principal_id.clone(),
            integration_id: integration_id.clone(),
            account_mode: AccountMode::Personal,
            auth_state: resp.auth_state,
            key_version: self.key_version,
            encrypted_session_blob: next_encrypted,
            external_account_id: resp
                .external_account_id
                .clone()
                .or(existing.external_account_id),
            updated_at_unix_ms: now_unix_ms,
            generation: existing.generation,
        };
        let stored = store
            .upsert_bridge_account_session(&record, Some(existing.generation))
            .map_err(|e| format!("persist bridge session: {e:?}"))?;
        Ok((stored, resp))
    }

    /// Queries durable + live driver status for a personal-account session.
    ///
    /// # Errors
    /// Fails closed on owner mismatch, decryption error, or storage failure.
    pub fn session_status<S>(
        &self,
        store: &S,
        driver: Option<&dyn BridgeDriver>,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
    ) -> Result<(Option<BridgeAccountSession>, Option<BridgeSessionStatus>), String>
    where
        S: BridgeRegistrationStore + BridgeAccountSessionStore,
    {
        verify_personal_registration_owner(
            store,
            scope,
            owner_principal_id,
            integration_id,
            driver,
        )?;
        let existing = store
            .bridge_account_session(scope, owner_principal_id, integration_id)
            .map_err(|e| format!("load bridge session: {e:?}"))?;
        let live = match (&existing, driver) {
            (Some(session), Some(drv)) if session.auth_state != BridgeAuthState::Revoked => {
                let decrypted = self.open_optional_blob(session)?;
                drv.session_status(
                    scope,
                    integration_id,
                    owner_principal_id,
                    decrypted.as_deref().map(Vec::as_slice),
                )
                .ok()
            }
            _ => None,
        };
        Ok((existing, live))
    }

    /// Revokes a personal-account bridge session at the driver and wipes its encrypted blob at rest.
    ///
    /// # Errors
    /// Fails closed on owner mismatch, missing session, or storage failure.
    pub fn revoke_session<S>(
        &self,
        store: &S,
        driver: Option<&dyn BridgeDriver>,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        now_unix_ms: i64,
    ) -> Result<BridgeAccountSession, String>
    where
        S: BridgeRegistrationStore + BridgeAccountSessionStore,
    {
        load_personal_registration_for_owner(
            store,
            scope,
            owner_principal_id,
            integration_id,
            driver,
        )?;
        let existing = store
            .bridge_account_session(scope, owner_principal_id, integration_id)
            .map_err(|e| format!("load bridge session: {e:?}"))?
            .ok_or_else(|| "bridge session not found".to_owned())?;
        if existing.auth_state == BridgeAuthState::Revoked {
            return Ok(existing);
        }
        let drv = driver
            .ok_or_else(|| "registered bridge driver is required for revocation".to_owned())?;
        let decrypted = self.open_optional_blob(&existing)?;
        drv.session_revoke(
            scope,
            integration_id,
            owner_principal_id,
            decrypted.as_deref().map(Vec::as_slice),
        )
        .map_err(|e| format!("driver session.revoke failed: {e:?}"))?;
        let revoked = BridgeAccountSession {
            scope: existing.scope,
            owner_principal_id: existing.owner_principal_id,
            integration_id: existing.integration_id,
            account_mode: AccountMode::Personal,
            auth_state: BridgeAuthState::Revoked,
            key_version: self.key_version,
            encrypted_session_blob: Vec::new(),
            external_account_id: existing.external_account_id,
            updated_at_unix_ms: now_unix_ms,
            generation: existing.generation,
        };
        store
            .upsert_bridge_account_session(&revoked, Some(existing.generation))
            .map_err(|e| format!("persist revoked session: {e:?}"))
    }

    /// Lists dialogs for an `Active` personal-account bridge session.
    ///
    /// # Errors
    /// Fails closed if the session is not `Active`, decryption fails, or driver rejects.
    #[allow(clippy::too_many_arguments)]
    pub fn list_dialogs<S>(
        &self,
        store: &S,
        driver: &dyn BridgeDriver,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        cursor: Option<&BridgeEventCursor>,
        limit: usize,
    ) -> Result<BridgeDialogPage, String>
    where
        S: BridgeRegistrationStore + BridgeAccountSessionStore,
    {
        verify_personal_registration_owner(
            store,
            scope,
            owner_principal_id,
            integration_id,
            Some(driver),
        )?;
        let existing = store
            .bridge_account_session(scope, owner_principal_id, integration_id)
            .map_err(|e| format!("load bridge session: {e:?}"))?
            .ok_or_else(|| "bridge session not found".to_owned())?;
        if existing.auth_state != BridgeAuthState::Active {
            return Err("bridge session is not active".to_owned());
        }
        let decrypted = self.open_optional_blob(&existing)?;
        driver
            .list_dialogs(
                scope,
                integration_id,
                owner_principal_id,
                decrypted.as_deref().map(Vec::as_slice),
                cursor,
                limit,
            )
            .map_err(|e| format!("driver dialogs.list failed: {e:?}"))
    }

    /// Marks an active session as `ReauthRequired` when the driver reports an auth rejection.
    ///
    /// # Errors
    /// Returns storage errors.
    pub fn mark_reauth_required<S>(
        &self,
        store: &S,
        session: &BridgeAccountSession,
        now_unix_ms: i64,
    ) -> Result<BridgeAccountSession, String>
    where
        S: BridgeAccountSessionStore,
    {
        let mut updated = session.clone();
        updated.auth_state = BridgeAuthState::ReauthRequired;
        updated.updated_at_unix_ms = now_unix_ms;
        store
            .upsert_bridge_account_session(&updated, Some(session.generation))
            .map_err(|e| format!("mark session reauth_required: {e:?}"))
    }

    /// Helper: returns true if a driver failure indicates the session should move to `ReauthRequired`.
    #[must_use]
    pub const fn failure_requires_reauth(error: BridgeProviderFailure) -> bool {
        matches!(
            error,
            BridgeProviderFailure::NotAccepted(BridgeProviderFailureKind::Rejected)
        )
    }

    fn seal_optional_blob(
        &self,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        plaintext: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        let Some(bytes) = plaintext else {
            return Ok(Vec::new());
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let aad = bridge_session_aad(scope, owner_principal_id, integration_id, self.key_version);
        seal_bridge_session_blob(&self.wrapping_key, self.key_version, &aad, bytes)
            .map_err(|e| format!("seal bridge session blob: {e:?}"))
    }

    /// Hydrates an external sidecar driver with the decrypted active session blob from `SQLite`
    /// so `events.poll` and `actions.execute` work even after a sidecar restart.
    ///
    /// # Errors
    /// Fails closed if the session is missing, not active, cannot be decrypted, or the driver
    /// rejects the session.
    pub fn hydrate_driver_session<S>(
        &self,
        store: &S,
        driver: &dyn BridgeDriver,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
    ) -> Result<(), String>
    where
        S: BridgeAccountSessionStore + BridgeRegistrationStore,
    {
        verify_personal_registration_owner(
            store,
            scope,
            owner_principal_id,
            integration_id,
            Some(driver),
        )?;
        let stored = store
            .bridge_account_session(scope, owner_principal_id, integration_id)
            .map_err(|e| format!("load bridge account session: {e:?}"))?
            .ok_or_else(|| "no personal bridge session stored".to_owned())?;
        if stored.auth_state != BridgeAuthState::Active {
            return Err("personal bridge session is not active".to_owned());
        }
        let plain = self.open_optional_blob(&stored)?;
        let live = driver
            .session_status(
                scope,
                integration_id,
                owner_principal_id,
                plain.as_deref().map(Vec::as_slice),
            )
            .map_err(|e| format!("driver session hydrate failed: {e:?}"))?;
        if live.auth_state != BridgeAuthState::Active {
            return Err("driver reports personal bridge session is not active".to_owned());
        }
        Ok(())
    }

    /// Binds one external personal-account dialog to a canonical `ucr-overlay` group using
    /// `OverlayRuntime::bind_endpoint` (never creating a parallel chat store).
    ///
    /// # Errors
    /// Fails closed if the personal session is not active or overlay authorization/policy denies it.
    pub fn bind_personal_dialog(
        store: &ucr_storage_sqlite::SqliteLocalStore,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        group_id: &ucr_model::GroupId,
        external_conversation_id: Vec<u8>,
    ) -> Result<ucr_core::DurableRecordStatus, String> {
        use ucr_core::GroupStore as _;
        verify_personal_registration_owner(store, scope, owner_principal_id, integration_id, None)?;
        let stored = store
            .bridge_account_session(scope, owner_principal_id, integration_id)
            .map_err(|e| format!("load bridge account session: {e:?}"))?
            .ok_or_else(|| "no personal bridge session stored".to_owned())?;
        if stored.auth_state != BridgeAuthState::Active {
            return Err("personal bridge session is not active".to_owned());
        }
        let group = store
            .group(scope, group_id)
            .map_err(|e| format!("load group: {e:?}"))?
            .ok_or_else(|| "canonical overlay group not found".to_owned())?;
        let owner = ucr_model::ScopedPrincipal {
            scope: scope.clone(),
            principal: ucr_model::PrincipalRef {
                principal_id: owner_principal_id.clone(),
                kind: ucr_model::PrincipalKind::Person,
            },
        };
        let event_key = format!(
            "bind:{}:{}:{}",
            group_id.as_opaque().as_str(),
            integration_id.as_opaque().as_str(),
            group.revision
        );
        let event_id = ucr_model::EventId::from_opaque(
            ucr_protocol::bridge_outbound_action_id(scope, integration_id, &event_key)
                .as_opaque()
                .clone(),
        );
        let mapping = ucr_model::GroupBridgeMapping {
            integration_id: integration_id.clone(),
            external_group_id: external_conversation_id,
        };
        ucr_overlay::OverlayRuntime::new(
            &PersonalBridgeOwnerAuthorization::new(store, owner.clone()),
            store,
        )
        .bind_endpoint(&owner, event_id, group_id.clone(), group.revision, mapping)
        .map_err(|e| format!("overlay bind_endpoint failed: {e:?}"))
    }

    /// Finds or creates the canonical overlay group of one external personal dialog and binds the
    /// external conversation to it through `OverlayRuntime::bind_endpoint`. No group id is taken
    /// from the client and no parallel store is used: the group id is derived from
    /// (scope, owner, integration, external conversation), the group is a private group owned by
    /// the owner with no MLS capability, and it carries the bridge mapping that marks it external.
    ///
    /// Returns the canonical group id.
    ///
    /// # Errors
    /// Fails closed if the registration is not owned by the caller, the session is not active,
    /// the external id is empty, an existing group contradicts the derived binding, or overlay
    /// binding fails.
    pub fn ensure_personal_dialog_binding(
        store: &ucr_storage_sqlite::SqliteLocalStore,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        external_conversation_id: &[u8],
    ) -> Result<ucr_model::GroupId, String> {
        use ucr_core::GroupStore as _;
        use ucr_model::{
            ConversationId, ConversationKind, ConversationRecord, ConversationRef, DeliveryPolicy,
            GroupCryptoState, GroupHistoryPolicy, GroupMediaState, GroupMemberState,
            GroupOwnership, GroupRecord,
        };
        verify_personal_registration_owner(store, scope, owner_principal_id, integration_id, None)?;
        if external_conversation_id.is_empty() || external_conversation_id.len() > 512 {
            return Err("invalid external conversation id".to_owned());
        }
        let stored = store
            .bridge_account_session(scope, owner_principal_id, integration_id)
            .map_err(|e| format!("load bridge account session: {e:?}"))?
            .ok_or_else(|| "no personal bridge session stored".to_owned())?;
        if stored.auth_state != BridgeAuthState::Active {
            return Err("personal bridge session is not active".to_owned());
        }
        let owner = person(scope, owner_principal_id);
        if let Some(group) = store
            .group_for_bridge_mapping(scope, integration_id, external_conversation_id)
            .map_err(|e| format!("lookup bridge mapping: {e:?}"))?
        {
            let membership = store
                .group_membership(scope, &group.group_id, &owner.principal)
                .map_err(|e| format!("load group membership: {e:?}"))?;
            if !membership.is_some_and(|m| m.state == GroupMemberState::Active)
                || group.crypto_state.capability_id.is_some()
            {
                return Err("external dialog is bound to a group this owner cannot use".to_owned());
            }
            return Ok(group.group_id);
        }
        let group_id = ucr_protocol::personal_bridge_dialog_group_id(
            scope,
            owner_principal_id,
            integration_id,
            external_conversation_id,
        );
        let conversation = ConversationRef {
            conversation_id: ConversationId::from_opaque(group_id.as_opaque().clone()),
            kind: ConversationKind::PrivateGroup,
        };
        match store
            .group(scope, &group_id)
            .map_err(|e| format!("load group: {e:?}"))?
        {
            Some(existing) => {
                if existing.ownership != GroupOwnership::PersonOwned(owner.principal.clone())
                    || existing.crypto_state.capability_id.is_some()
                {
                    return Err(
                        "derived external dialog group conflicts with existing group".to_owned(),
                    );
                }
            }
            None => {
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
                    .map_err(|e| format!("create external dialog group: {e:?}"))?;
            }
        }
        Self::bind_personal_dialog(
            store,
            scope,
            owner_principal_id,
            integration_id,
            &group_id,
            external_conversation_id.to_vec(),
        )?;
        Ok(group_id)
    }

    /// Triggers one canonical, lease-guarded ingress poll for an active personal session via
    /// `ProductionRuntime::dispatch_bridge_ingress_once_with_personal_enabled_for_store`.
    /// Uses the single canonical worker lease per integration (no competing poller loop).
    ///
    /// # Errors
    /// Fails closed if hydration or canonical ingress dispatch fails.
    pub fn poll_personal_ingress_once(
        &self,
        store: &ucr_storage_sqlite::SqliteLocalStore,
        driver: &dyn BridgeDriver,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
    ) -> Result<Option<usize>, String> {
        self.hydrate_driver_session(store, driver, scope, owner_principal_id, integration_id)?;
        let owner = ucr_model::ScopedPrincipal {
            scope: scope.clone(),
            principal: ucr_model::PrincipalRef {
                principal_id: owner_principal_id.clone(),
                kind: ucr_model::PrincipalKind::Person,
            },
        };
        crate::ProductionRuntime::dispatch_personal_bridge_ingress_once_with_driver(
            store,
            &owner,
            integration_id,
            driver,
            "personal",
            true,
        )
    }

    /// Dispatches one idempotent outbound text reply for an active personal session via
    /// `BridgeRuntime::execute` and `bridge_actions`, with loop/echo protection.
    ///
    /// # Errors
    /// Fails closed if hydration, loop guard, overlay policy, or `BridgeRuntime::execute` fails.
    #[allow(clippy::too_many_arguments)]
    pub fn send_personal_text(
        &self,
        store: &ucr_storage_sqlite::SqliteLocalStore,
        driver: &dyn BridgeDriver,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        external_conversation_id: &[u8],
        text: &str,
        idempotency_key: &str,
        canonical_message_id: Option<&ucr_model::MessageId>,
        owner_device: Option<&ucr_model::DeviceRef>,
    ) -> Result<ucr_bridge::BridgeExecutionOutcome, String> {
        self.send_personal_message(
            store,
            driver,
            scope,
            owner_principal_id,
            integration_id,
            external_conversation_id,
            text,
            &[],
            idempotency_key,
            canonical_message_id,
            owner_device,
        )
    }

    /// Dispatches one idempotent outbound message (text and/or bounded file attachments) for an
    /// active personal session via canonical `AttachmentStore` and `BridgeRuntime::execute`.
    ///
    /// # Errors
    /// Fails closed if hydration, loop guard, overlay policy, or `BridgeRuntime::execute` fails.
    #[allow(clippy::too_many_arguments)]
    pub fn send_personal_message(
        &self,
        store: &ucr_storage_sqlite::SqliteLocalStore,
        driver: &dyn BridgeDriver,
        scope: &TenantScope,
        owner_principal_id: &PrincipalId,
        integration_id: &IntegrationId,
        external_conversation_id: &[u8],
        text: &str,
        attachments: &[ucr_model::BridgeAttachmentPayload],
        idempotency_key: &str,
        canonical_message_id: Option<&ucr_model::MessageId>,
        owner_device: Option<&ucr_model::DeviceRef>,
    ) -> Result<ucr_bridge::BridgeExecutionOutcome, String> {
        self.hydrate_driver_session(store, driver, scope, owner_principal_id, integration_id)?;
        let owner = ucr_model::ScopedPrincipal {
            scope: scope.clone(),
            principal: ucr_model::PrincipalRef {
                principal_id: owner_principal_id.clone(),
                kind: ucr_model::PrincipalKind::Person,
            },
        };
        crate::ProductionRuntime::dispatch_personal_bridge_outbound_with_attachments_and_flag(
            store,
            &owner,
            integration_id,
            driver,
            external_conversation_id,
            text,
            attachments,
            idempotency_key,
            canonical_message_id,
            owner_device,
            true,
        )
        .map_err(|e| format!("personal outbound execute failed: {e:?}"))
    }

    fn open_optional_blob(
        &self,
        session: &BridgeAccountSession,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if session.encrypted_session_blob.is_empty() {
            return Ok(None);
        }
        let aad = bridge_session_aad(
            &session.scope,
            &session.owner_principal_id,
            &session.integration_id,
            session.key_version,
        );
        open_bridge_session_blob(
            &self.wrapping_key,
            session.key_version,
            &aad,
            &session.encrypted_session_blob,
        )
        .map(Some)
        .map_err(|e| format!("open bridge session blob: {e:?}"))
    }
}

/// Authorization evaluator for first-party personal-bridge operations of one server-verified owner.
///
/// Existing durable permission grants are honoured unchanged. In addition, a `Person` that owns
/// at least one active personal-account bridge registration in its own scope is allowed exactly the
/// permissions needed to operate that personal bridge (read/bind its own external overlay dialogs,
/// persist bridged messages into them, execute outbound actions). No durable grant is written, so
/// nothing leaks into other authorization paths, and storage still enforces group membership and
/// role rules for every group change and message.
#[derive(Debug)]
pub struct PersonalBridgeOwnerAuthorization<'a> {
    store: &'a ucr_storage_sqlite::SqliteLocalStore,
    owner: ucr_model::ScopedPrincipal,
}

const PERSONAL_OWNER_PERMISSIONS: [&str; 10] = [
    ucr_protocol::BRIDGE_EVENTS_READ_PERMISSION,
    ucr_protocol::BRIDGE_EXECUTE_PERMISSION,
    ucr_protocol::BRIDGE_INGRESS_AUTHOR_PERMISSION,
    ucr_protocol::BRIDGE_REGISTRATION_READ_PERMISSION,
    ucr_protocol::DEVICE_READ_PERMISSION,
    ucr_protocol::EXTERNAL_IDENTITY_BINDING_READ_PERMISSION,
    ucr_protocol::GROUP_MANAGE_PERMISSION,
    ucr_protocol::GROUP_READ_PERMISSION,
    ucr_protocol::IDENTITY_READ_PERMISSION,
    ucr_protocol::MESSAGE_WRITE_PERMISSION,
];

impl<'a> PersonalBridgeOwnerAuthorization<'a> {
    #[must_use]
    pub fn new(
        store: &'a ucr_storage_sqlite::SqliteLocalStore,
        owner: ucr_model::ScopedPrincipal,
    ) -> Self {
        Self { store, owner }
    }

    fn owner_has_personal_registration(&self) -> bool {
        self.store
            .personal_bridge_registration_owned_by(
                &self.owner.scope,
                &self.owner.principal.principal_id,
            )
            .unwrap_or(false)
    }
}

impl ucr_core::AuthorizationEvaluator for PersonalBridgeOwnerAuthorization<'_> {
    fn authorize(
        &self,
        request: &ucr_model::AuthorizationRequest,
    ) -> Result<(), ucr_protocol::CanonicalError> {
        if ucr_core::AuthorizationEvaluator::authorize(self.store, request).is_ok() {
            return Ok(());
        }
        let allowed = request.subject == self.owner
            && request.resource_scope == self.owner.scope
            && self.owner.principal.kind == ucr_model::PrincipalKind::Person
            && PERSONAL_OWNER_PERMISSIONS.contains(&request.permission.as_str())
            && self.owner_has_personal_registration();
        if allowed {
            Ok(())
        } else {
            Err(ucr_protocol::CanonicalError::new(
                ucr_protocol::CanonicalErrorCode::PermissionDenied,
            ))
        }
    }
}

/// One pass of the single server-side personal ingress scheduler: for every active personal
/// session, hydrate the driver session and run the canonical lease-guarded ingress poll as the
/// session owner. Concurrency with an operator `run_bridge_worker` or a manual UI poll is resolved
/// by the same per-integration runtime worker lease, so there is never a second competing owner.
///
/// Returns the number of sessions polled without error.
pub fn poll_active_personal_sessions_once(
    store: &ucr_storage_sqlite::SqliteLocalStore,
    supervisor: &PersonalBridgeSessionSupervisor,
    registry: &crate::bridge_registry::BridgeDriverRegistry,
) -> usize {
    use ucr_core::BridgeRegistrationStore as _;
    let Ok(sessions) =
        ucr_core::BridgeAccountSessionStore::list_active_personal_bridge_sessions(store, 1_000)
    else {
        return 0;
    };
    let mut polled = 0usize;
    for session in sessions {
        let Ok(Some(registration)) =
            store.bridge_registration(&session.scope, &session.integration_id)
        else {
            continue;
        };
        if registration.account_mode != AccountMode::Personal
            || registration.state != ucr_model::BridgeRegistrationState::Active
            || registration.owner_principal_id.as_ref() != Some(&session.owner_principal_id)
        {
            continue;
        }
        let Some(driver) = registry.external_driver(&registration.manifest.provider_id) else {
            continue;
        };
        if supervisor
            .poll_personal_ingress_once(
                store,
                driver.as_ref(),
                &session.scope,
                &session.owner_principal_id,
                &session.integration_id,
            )
            .is_ok()
        {
            polled += 1;
        }
    }
    polled
}

fn person(scope: &TenantScope, owner_principal_id: &PrincipalId) -> ucr_model::ScopedPrincipal {
    ucr_model::ScopedPrincipal {
        scope: scope.clone(),
        principal: ucr_model::PrincipalRef {
            principal_id: owner_principal_id.clone(),
            kind: ucr_model::PrincipalKind::Person,
        },
    }
}

/// Resolves the client-visible slot name to the canonical integration of this owner.
///
/// Order: the owner-derived id for the slot; otherwise a legacy/operator-provisioned personal
/// registration under the slot name itself when it belongs to this owner. A slot that names
/// somebody else's integration or a bot integration never resolves to that integration.
///
/// # Errors
/// Returns storage failures.
pub fn resolve_personal_integration<S: BridgeRegistrationStore>(
    store: &S,
    scope: &TenantScope,
    owner_principal_id: &PrincipalId,
    slot: &IntegrationId,
) -> Result<Option<IntegrationId>, String> {
    let derived = ucr_protocol::personal_bridge_integration_id(
        scope,
        owner_principal_id,
        slot.as_opaque().as_str(),
    );
    if let Some(reg) = store
        .bridge_registration(scope, &derived)
        .map_err(|e| format!("load bridge registration: {e:?}"))?
    {
        if reg.account_mode == AccountMode::Personal
            && reg.owner_principal_id.as_ref() == Some(owner_principal_id)
        {
            return Ok(Some(derived));
        }
        return Ok(None);
    }
    if &derived != slot
        && let Some(reg) = store
            .bridge_registration(scope, slot)
            .map_err(|e| format!("load bridge registration: {e:?}"))?
        && reg.account_mode == AccountMode::Personal
        && reg.owner_principal_id.as_ref() == Some(owner_principal_id)
    {
        return Ok(Some(slot.clone()));
    }
    Ok(None)
}

/// Reads saved canonical messages of one bound external personal dialog for its owner only.
///
/// # Errors
/// Fails closed when the registration is not owned by the caller, the dialog is not bound,
/// the owner is not an active member of the bound group, or storage fails.
pub fn read_personal_dialog_messages(
    store: &ucr_storage_sqlite::SqliteLocalStore,
    scope: &TenantScope,
    owner_principal_id: &PrincipalId,
    integration_id: &IntegrationId,
    external_conversation_id: &[u8],
    before_logical_order: Option<u64>,
    limit: usize,
) -> Result<Vec<serde_json::Value>, String> {
    use ucr_core::GroupStore as _;
    verify_personal_registration_owner(store, scope, owner_principal_id, integration_id, None)?;
    let group = store
        .group_for_bridge_mapping(scope, integration_id, external_conversation_id)
        .map_err(|e| format!("lookup bridge mapping: {e:?}"))?
        .ok_or_else(|| "external dialog is not bound".to_owned())?;
    let owner = person(scope, owner_principal_id);
    let membership = store
        .group_membership(scope, &group.group_id, &owner.principal)
        .map_err(|e| format!("load group membership: {e:?}"))?;
    if !membership.is_some_and(|m| m.state == ucr_model::GroupMemberState::Active) {
        return Err("owner is not an active member of the external dialog group".to_owned());
    }
    let messages = store
        .conversation_messages(
            scope,
            &group.conversation.conversation_id,
            before_logical_order,
            limit,
        )
        .map_err(|e| format!("read conversation messages: {e:?}"))?;
    let external_device = ucr_protocol::bridge_external_device_id(integration_id);
    // Only the newest page is what the owner sees when opening the dialog; reading an older
    // page must not mark newer, unseen messages as read.
    if before_logical_order.is_none()
        && let Some(latest) = messages.iter().map(|message| message.logical_order).max()
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        store
            .mark_personal_bridge_dialog_read(
                scope,
                owner_principal_id,
                integration_id,
                external_conversation_id,
                latest,
                now,
            )
            .map_err(|e| format!("mark external dialog read: {e:?}"))?;
    }
    let mut visible = Vec::with_capacity(messages.len());
    for message in messages {
        let from_owner = message.author.actor_id.as_opaque() == owner_principal_id.as_opaque();
        // An echo of a UCR send that was imported before its action became `accepted` (for
        // example after a crash between provider acceptance and the ledger update) is the same
        // owner message that already exists canonically. Hide it by external id, never by text;
        // messages the owner really sent from the external messenger have other ids.
        if from_owner
            && message.origin.integration_id.as_ref() == Some(integration_id)
            && store
                .message_is_echo_of_accepted_bridge_action(
                    scope,
                    integration_id,
                    &message.message_id,
                )
                .map_err(|e| format!("check echo of bridge action: {e:?}"))?
        {
            continue;
        }
        visible.push(message);
    }
    Ok(visible
        .into_iter()
        .map(|message| {
            let bridged = message.origin.integration_id.is_some()
                || message
                    .extensions
                    .iter()
                    .any(|ext| ext.name == ucr_protocol::BRIDGE_PROVENANCE_EXTENSION_NAME);
            let from_owner = message.author.actor_id.as_opaque()
                == owner_principal_id.as_opaque();
            serde_json::json!({
                "messageId": message.message_id.as_opaque().as_str(),
                "logicalOrder": message.logical_order,
                "createdAtUnixMs": message.created_at_unix_ms,
                "text": String::from_utf8_lossy(&message.content),
                "fromOwner": from_owner,
                "provenance": if bridged { "BridgedExternal" } else { "UCR" },
                "externalOrigin": bridged,
                "signed": message.signature.is_some(),
                "authorDeviceIsExternalSentinel": message.author_device.device_id == external_device,
                "groupId": group.group_id.as_opaque().as_str(),
                "attachments": message
                    .attachment_ids
                    .iter()
                    .filter_map(|att_id| {
                        use ucr_core::AttachmentStore as _;
                        store
                            .attachment_descriptor(scope, att_id)
                            .ok()
                            .flatten()
                            .map(|desc| {
                                serde_json::json!({
                                    "attachmentId": desc.attachment_id.as_opaque().as_str(),
                                    "mediaType": desc.media_type,
                                    "fileName": desc.file_name,
                                    "sizeBytes": desc.size_bytes,
                                })
                            })
                    })
                    .collect::<Vec<_>>(),
            })
        })
        .collect())
}

/// Reads and integrity-verifies one canonical attachment belonging to a bound external personal
/// dialog of `owner_principal_id`. Fails closed if the owner does not own the dialog or if no
/// message in that dialog references `attachment_id`.
///
/// # Errors
/// Returns an error on authorization, membership, missing reference, or SHA-256 mismatch.
pub fn read_personal_dialog_attachment(
    store: &ucr_storage_sqlite::SqliteLocalStore,
    scope: &TenantScope,
    owner_principal_id: &PrincipalId,
    integration_id: &IntegrationId,
    external_conversation_id: &[u8],
    attachment_id: &ucr_model::AttachmentId,
) -> Result<ucr_model::BridgeAttachmentPayload, String> {
    use sha2::{Digest as _, Sha256};
    use ucr_core::{AttachmentStore as _, GroupStore as _};
    verify_personal_registration_owner(store, scope, owner_principal_id, integration_id, None)?;
    let group = store
        .group_for_bridge_mapping(scope, integration_id, external_conversation_id)
        .map_err(|e| format!("lookup bridge mapping: {e:?}"))?
        .ok_or_else(|| "external dialog is not bound".to_owned())?;
    let owner = person(scope, owner_principal_id);
    let membership = store
        .group_membership(scope, &group.group_id, &owner.principal)
        .map_err(|e| format!("load group membership: {e:?}"))?;
    if !membership.is_some_and(|m| m.state == ucr_model::GroupMemberState::Active) {
        return Err("owner is not an active member of the external dialog group".to_owned());
    }
    let messages = store
        .conversation_messages(scope, &group.conversation.conversation_id, None, 500)
        .map_err(|e| format!("read conversation messages: {e:?}"))?;
    if !messages
        .iter()
        .any(|m| m.attachment_ids.iter().any(|id| id == attachment_id))
    {
        return Err("attachment is not referenced by this external dialog".to_owned());
    }
    let descriptor = store
        .attachment_descriptor(scope, attachment_id)
        .map_err(|e| format!("load attachment descriptor: {e:?}"))?
        .ok_or_else(|| "attachment descriptor missing".to_owned())?;
    if descriptor.size_bytes > ucr_protocol::MAX_BRIDGE_ATTACHMENT_BYTES as u64 {
        return Err("attachment exceeds bridge inline transfer bound".to_owned());
    }
    let mut data = Vec::with_capacity(usize::try_from(descriptor.size_bytes).unwrap_or(0));
    for idx in 0..descriptor.chunk_count {
        let chunk = store
            .attachment_chunk(scope, attachment_id, idx)
            .map_err(|e| format!("load attachment chunk {idx}: {e:?}"))?
            .ok_or_else(|| format!("missing attachment chunk {idx}"))?;
        let chunk_sha: [u8; 32] = Sha256::digest(&chunk.bytes).into();
        if chunk_sha != chunk.sha256 {
            return Err("attachment chunk integrity check failed".to_owned());
        }
        data.extend_from_slice(&chunk.bytes);
    }
    let actual_sha: [u8; 32] = Sha256::digest(&data).into();
    if actual_sha != descriptor.content_id.sha256 {
        return Err("attachment content integrity check failed".to_owned());
    }
    Ok(ucr_model::BridgeAttachmentPayload {
        media_type: descriptor.media_type,
        file_name: descriptor.file_name,
        data,
    })
}

fn verify_personal_registration_owner<S: BridgeRegistrationStore>(
    store: &S,
    scope: &TenantScope,
    owner_principal_id: &PrincipalId,
    integration_id: &IntegrationId,
    driver: Option<&dyn BridgeDriver>,
) -> Result<(), String> {
    let reg = load_personal_registration_for_owner(
        store,
        scope,
        owner_principal_id,
        integration_id,
        driver,
    )?;
    if reg.state != ucr_model::BridgeRegistrationState::Active {
        return Err("personal bridge registration is not active".to_owned());
    }
    Ok(())
}

// Ownership and provider checks also apply to revocation, even for an inactive registration.
fn load_personal_registration_for_owner<S: BridgeRegistrationStore>(
    store: &S,
    scope: &TenantScope,
    owner_principal_id: &PrincipalId,
    integration_id: &IntegrationId,
    driver: Option<&dyn BridgeDriver>,
) -> Result<ucr_model::BridgeRegistration, String> {
    let reg = store
        .bridge_registration(scope, integration_id)
        .map_err(|e| format!("load bridge registration: {e:?}"))?
        .ok_or_else(|| "bridge integration not registered".to_owned())?;
    if reg.account_mode != AccountMode::Personal {
        return Err("bridge integration is not configured for personal accounts".to_owned());
    }
    if reg.owner_principal_id.as_ref() != Some(owner_principal_id) {
        return Err("bridge integration belongs to a different owner".to_owned());
    }
    if let Some(driver) = driver
        && driver.driver_provider_id() != reg.manifest.provider_id
    {
        return Err("bridge driver does not match registered provider".to_owned());
    }
    Ok(reg)
}

fn load_wrapping_key_file(path: &Path) -> Result<BridgeSessionWrappingKey, String> {
    let raw =
        Zeroizing::new(fs::read(path).map_err(|_| "read bridge session key file".to_owned())?);
    let key_bytes: [u8; BRIDGE_SESSION_KEY_LEN] = if raw.len() == BRIDGE_SESSION_KEY_LEN {
        raw.as_slice()
            .try_into()
            .map_err(|_| "invalid bridge session key length".to_owned())?
    } else {
        let text = std::str::from_utf8(&raw)
            .map_err(|_| "bridge session key must be 32 raw bytes or 64 hex chars".to_owned())?
            .trim();
        decode_hex_32(text)?
    };
    BridgeSessionWrappingKey::import(key_bytes)
        .map_err(|_| "invalid bridge session wrapping key".to_owned())
}

fn decode_hex_32(hex: &str) -> Result<[u8; BRIDGE_SESSION_KEY_LEN], String> {
    if hex.len() != BRIDGE_SESSION_KEY_LEN * 2 {
        return Err("bridge session hex key must be 64 hex characters".to_owned());
    }
    let mut out = [0_u8; BRIDGE_SESSION_KEY_LEN];
    let bytes = hex.as_bytes();
    for i in 0..BRIDGE_SESSION_KEY_LEN {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character in bridge session key".to_owned()),
    }
}

/// Unread state of one external dialog for its owner, derived from canonical storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PersonalDialogUnreadView {
    pub unread_count: u64,
    pub bound: bool,
}

/// Returns how many peer messages of an external dialog the owner has not seen yet.
/// A dialog that has no canonical group yet has nothing stored and reports zero.
///
/// # Errors
/// Fails closed if the integration is not the owner's personal registration or storage fails.
pub fn personal_dialog_unread(
    store: &ucr_storage_sqlite::SqliteLocalStore,
    scope: &TenantScope,
    owner_principal_id: &PrincipalId,
    integration_id: &IntegrationId,
    external_conversation_id: &[u8],
) -> Result<PersonalDialogUnreadView, String> {
    use ucr_core::GroupStore as _;
    verify_personal_registration_owner(store, scope, owner_principal_id, integration_id, None)?;
    let Some(group) = store
        .group_for_bridge_mapping(scope, integration_id, external_conversation_id)
        .map_err(|e| format!("lookup bridge mapping: {e:?}"))?
    else {
        return Ok(PersonalDialogUnreadView::default());
    };
    let unread = store
        .personal_bridge_dialog_unread(
            scope,
            owner_principal_id,
            integration_id,
            &group.conversation.conversation_id,
        )
        .map_err(|e| format!("count unread external messages: {e:?}"))?;
    Ok(PersonalDialogUnreadView {
        unread_count: unread.unread_count,
        bound: true,
    })
}
