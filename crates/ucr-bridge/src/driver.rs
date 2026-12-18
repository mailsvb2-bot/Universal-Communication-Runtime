use ucr_model::{
    BridgeAuthStartRequest, BridgeAuthStartResponse, BridgeAuthSubmitRequest,
    BridgeAuthSubmitResponse, BridgeDialogPage, BridgeEventCursor, BridgeEventPage,
    BridgeHistoryBackfillRequest, BridgeSessionStatus, IntegrationId, PrincipalId, TenantScope,
};

use crate::{BridgeProvider, BridgeProviderFailure, BridgeProviderFailureKind};

/// Extended sidecar/driver contract for multi-messenger personal-account and bot drivers.
///
/// Maps 1-to-1 to Driver ABI v1 operations:
/// - `manifest` (inherited from `BridgeProvider`)
/// - `auth.start` -> `auth_start`
/// - `auth.submit` -> `auth_submit`
/// - `session.status` -> `session_status`
/// - `session.revoke` -> `session_revoke`
/// - `dialogs.list` -> `list_dialogs`
/// - `history.backfill` -> `history_backfill`
/// - `events.poll` (inherited from `BridgeProvider::poll_events`)
/// - `actions.execute` (inherited from `BridgeProvider::execute`)
///
/// Default implementations fail closed with `Rejected` so existing bot providers stay
/// compatible without implementing interactive personal-account flows.
pub trait BridgeDriver: BridgeProvider {
    /// Configured provider identity used before releasing personal session credentials.
    fn driver_provider_id(&self) -> String {
        self.manifest().provider_id
    }

    /// Starts interactive authentication (QR or phone/OTP) for a personal-account session.
    ///
    /// # Errors
    /// Fails closed when unsupported or when the driver rejects or cannot start auth.
    fn auth_start(
        &self,
        _request: &BridgeAuthStartRequest,
    ) -> Result<BridgeAuthStartResponse, BridgeProviderFailure> {
        Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        ))
    }

    /// Submits one interactive auth step (phone number, OTP code, 2FA password, or QR confirm).
    ///
    /// # Errors
    /// Fails closed on invalid credentials, expired challenge, or transport failure.
    fn auth_submit(
        &self,
        _request: &BridgeAuthSubmitRequest,
    ) -> Result<BridgeAuthSubmitResponse, BridgeProviderFailure> {
        Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        ))
    }

    /// Queries current session status from the driver using the decrypted opaque session blob.
    ///
    /// # Errors
    /// Fails closed on transport/auth/driver errors.
    fn session_status(
        &self,
        _scope: &TenantScope,
        _integration_id: &IntegrationId,
        _owner_principal_id: &PrincipalId,
        _driver_session_blob: Option<&[u8]>,
    ) -> Result<BridgeSessionStatus, BridgeProviderFailure> {
        Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        ))
    }

    /// Revokes the external session at the driver (e.g. log out / invalidate remote session).
    ///
    /// # Errors
    /// Fails closed on transport/driver errors.
    fn session_revoke(
        &self,
        _scope: &TenantScope,
        _integration_id: &IntegrationId,
        _owner_principal_id: &PrincipalId,
        _driver_session_blob: Option<&[u8]>,
    ) -> Result<(), BridgeProviderFailure> {
        Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        ))
    }

    /// Lists dialogs visible to an active personal-account session.
    ///
    /// # Errors
    /// Fails closed when unsupported, unauthenticated, or unavailable.
    fn list_dialogs(
        &self,
        _scope: &TenantScope,
        _integration_id: &IntegrationId,
        _owner_principal_id: &PrincipalId,
        _driver_session_blob: Option<&[u8]>,
        _cursor: Option<&BridgeEventCursor>,
        _limit: usize,
    ) -> Result<BridgeDialogPage, BridgeProviderFailure> {
        Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        ))
    }

    /// Backfills bounded historical messages for one external conversation.
    ///
    /// # Errors
    /// Fails closed when unsupported, unauthenticated, or unavailable.
    fn history_backfill(
        &self,
        _request: &BridgeHistoryBackfillRequest,
        _owner_principal_id: &PrincipalId,
        _driver_session_blob: Option<&[u8]>,
    ) -> Result<BridgeEventPage, BridgeProviderFailure> {
        Err(BridgeProviderFailure::NotAccepted(
            BridgeProviderFailureKind::Rejected,
        ))
    }
}
