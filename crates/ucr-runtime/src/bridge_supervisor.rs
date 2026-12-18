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
        let resp = driver
            .auth_start(&BridgeAuthStartRequest {
                scope: scope.clone(),
                integration_id: integration_id.clone(),
                owner_principal_id: owner_principal_id.clone(),
                preferred_method,
            })
            .map_err(|e| format!("driver auth.start failed: {e:?}"))?;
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
        verify_personal_registration_owner(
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

fn verify_personal_registration_owner<S: BridgeRegistrationStore>(
    store: &S,
    scope: &TenantScope,
    owner_principal_id: &PrincipalId,
    integration_id: &IntegrationId,
    driver: Option<&dyn BridgeDriver>,
) -> Result<(), String> {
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
    Ok(())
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
