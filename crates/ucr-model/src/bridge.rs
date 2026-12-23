use core::fmt;

use crate::{
    AttachmentId, BridgeActionId, CorrelationContext, IntegrationId, MessageId, PrincipalId,
    ProtocolExtension, ProtocolVersion, TenantScope,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum BridgeCapability {
    Text = 1,
    Edit = 2,
    Delete = 3,
    Reaction = 4,
    Files = 5,
    Audio = 6,
    Video = 7,
    Group = 8,
    Presence = 9,
    Typing = 10,
    Calls = 11,
    Threads = 12,
    Reply = 13,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum BridgeDataPermission {
    MessageContent = 1,
    AttachmentReferences = 2,
    ExternalIdentityReferences = 3,
    InboundEvents = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeRegistrationState {
    Active,
    Disabled,
    Revoked,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeProviderManifest {
    pub provider_id: String,
    pub sdk_min: ProtocolVersion,
    pub sdk_max: ProtocolVersion,
    pub protocol_min: ProtocolVersion,
    pub protocol_max: ProtocolVersion,
    pub capabilities: Vec<BridgeCapability>,
    pub permissions: Vec<BridgeDataPermission>,
    pub extensions: Vec<ProtocolExtension>,
}

impl fmt::Debug for BridgeProviderManifest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeProviderManifest")
            .field("provider_id", &self.provider_id)
            .field("sdk_min", &self.sdk_min)
            .field("sdk_max", &self.sdk_max)
            .field("protocol_min", &self.protocol_min)
            .field("protocol_max", &self.protocol_max)
            .field("capabilities", &self.capabilities)
            .field("permissions", &self.permissions)
            .field("extension_count", &self.extensions.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum AccountMode {
    #[default]
    Bot = 1,
    Personal = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BridgeAuthState {
    Unlinked = 1,
    AwaitingPhone = 2,
    AwaitingQr = 3,
    AwaitingOtp = 4,
    Awaiting2fa = 5,
    Active = 6,
    ReauthRequired = 7,
    Revoked = 8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BridgeMessageProvenance {
    BridgedExternal = 1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeRegistration {
    pub scope: TenantScope,
    pub integration_id: IntegrationId,
    pub manifest: BridgeProviderManifest,
    pub state: BridgeRegistrationState,
    pub generation: u64,
    pub account_mode: AccountMode,
    pub owner_principal_id: Option<PrincipalId>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeAction {
    pub action_id: BridgeActionId,
    pub scope: TenantScope,
    pub integration_id: IntegrationId,
    pub capability: BridgeCapability,
    pub external_target: Vec<u8>,
    pub canonical_message_id: Option<MessageId>,
    pub provider_payload: Vec<u8>,
    pub attachment_ids: Vec<AttachmentId>,
    pub correlation: CorrelationContext,
}

impl fmt::Debug for BridgeAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeAction")
            .field("action_id", &self.action_id)
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field("capability", &self.capability)
            .field("external_target", &"<opaque>")
            .field("external_target_len", &self.external_target.len())
            .field("canonical_message_id", &self.canonical_message_id)
            .field("provider_payload", &"<redacted>")
            .field("provider_payload_len", &self.provider_payload.len())
            .field("attachment_ids", &self.attachment_ids)
            .field("correlation", &self.correlation)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeDegradationReason {
    UnsupportedCapability,
    PolicyRestricted,
    ProviderLimited,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeDegradation {
    pub requested: BridgeCapability,
    pub fallback: Option<BridgeCapability>,
    pub reason: BridgeDegradationReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeProviderAcceptance {
    pub external_message_id: Option<Vec<u8>>,
    pub degradation: Option<BridgeDegradation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeActionState {
    Prepared,
    InFlight,
    Accepted,
    FailedNotAccepted,
    AcceptanceUnknown,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeActionRecord {
    pub scope: TenantScope,
    pub action_id: BridgeActionId,
    pub integration_id: IntegrationId,
    pub capability: BridgeCapability,
    pub fingerprint: [u8; 32],
    pub state: BridgeActionState,
    pub acceptance: Option<BridgeProviderAcceptance>,
    pub generation: u64,
}

impl fmt::Debug for BridgeActionRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeActionRecord")
            .field("scope", &self.scope)
            .field("action_id", &self.action_id)
            .field("integration_id", &self.integration_id)
            .field("capability", &self.capability)
            .field("fingerprint", &"<redacted>")
            .field("state", &self.state)
            .field("has_provider_acceptance", &self.acceptance.is_some())
            .field("generation", &self.generation)
            .finish()
    }
}

/// Reserved `external_actor_id` marker set by a personal-account driver on events that the
/// account owner sent from the external messenger itself. It is not a provider peer id; the
/// runtime imports such events as unsigned owner messages with external provenance and never
/// relays them back to the same integration.
pub const PERSONAL_BRIDGE_OWNER_OUTGOING_ACTOR: &[u8] = b"ucr:personal-owner-outgoing";

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeInboundEvent {
    pub scope: TenantScope,
    pub integration_id: IntegrationId,
    pub external_event_id: Vec<u8>,
    pub external_conversation_id: Vec<u8>,
    pub external_actor_id: Option<Vec<u8>>,
    pub capability: BridgeCapability,
    pub payload: Vec<u8>,
    pub occurred_at_unix_ms: i64,
}

impl fmt::Debug for BridgeInboundEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeInboundEvent")
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field("external_event_id", &"<opaque>")
            .field("external_conversation_id", &"<opaque>")
            .field("has_external_actor_id", &self.external_actor_id.is_some())
            .field("capability", &self.capability)
            .field("payload", &"<redacted>")
            .field("payload_len", &self.payload.len())
            .field("occurred_at_unix_ms", &self.occurred_at_unix_ms)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeEventCursor {
    pub token: Vec<u8>,
}

impl fmt::Debug for BridgeEventCursor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeEventCursor")
            .field("token", &"<opaque>")
            .field("token_len", &self.token.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeEventPage {
    pub events: Vec<BridgeInboundEvent>,
    pub next_cursor: Option<BridgeEventCursor>,
}

/// Why an integration's ingress is stopped and needs an operator. Only reasons
/// that must NOT be auto-resumed are recorded: resuming would skip provider
/// history that may contain messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeIngressHaltReason {
    /// The provider discarded history for the durable cursor (e.g. a long-poll
    /// failed:1). Resuming needs an explicit, recorded history-gap acknowledgement.
    HistoryGapRequiresAcknowledgement,
}

/// Durable, operator-visible ingress halt. Cleared only by an explicitly
/// acknowledged history gap committed against the current checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeIngressHalt {
    pub reason: BridgeIngressHaltReason,
    pub since_unix_ms: i64,
}

/// Durable provider ingress position. A recorded gap is not delivery evidence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BridgeIngressCheckpoint {
    pub cursor: Option<BridgeEventCursor>,
    pub generation: u64,
    pub history_gaps: u64,
}

/// Durable personal-account bridge session record. The opaque driver session blob is
/// AEAD-encrypted at rest and isolated by `(scope, owner_principal_id, integration_id)`.
#[derive(Clone, PartialEq, Eq)]
pub struct BridgeAccountSession {
    pub scope: TenantScope,
    pub owner_principal_id: PrincipalId,
    pub integration_id: IntegrationId,
    pub account_mode: AccountMode,
    pub auth_state: BridgeAuthState,
    pub key_version: u32,
    pub encrypted_session_blob: Vec<u8>,
    pub external_account_id: Option<Vec<u8>>,
    pub updated_at_unix_ms: i64,
    pub generation: u64,
}

impl fmt::Debug for BridgeAccountSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeAccountSession")
            .field("scope", &self.scope)
            .field("owner_principal_id", &self.owner_principal_id)
            .field("integration_id", &self.integration_id)
            .field("account_mode", &self.account_mode)
            .field("auth_state", &self.auth_state)
            .field("key_version", &self.key_version)
            .field(
                "encrypted_session_blob_len",
                &self.encrypted_session_blob.len(),
            )
            .field(
                "has_external_account_id",
                &self.external_account_id.is_some(),
            )
            .field("updated_at_unix_ms", &self.updated_at_unix_ms)
            .field("generation", &self.generation)
            .finish()
    }
}

/// External peer observed via a personal-account bridge session, bound to the UCR session owner
/// without requiring a UCR account or device for the external peer.
#[derive(Clone, PartialEq, Eq)]
pub struct BridgeExternalContact {
    pub scope: TenantScope,
    pub owner_principal_id: PrincipalId,
    pub integration_id: IntegrationId,
    pub external_peer_id: Vec<u8>,
    pub display_name: Option<String>,
    pub updated_at_unix_ms: i64,
}

impl fmt::Debug for BridgeExternalContact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeExternalContact")
            .field("scope", &self.scope)
            .field("owner_principal_id", &self.owner_principal_id)
            .field("integration_id", &self.integration_id)
            .field("external_peer_id_len", &self.external_peer_id.len())
            .field("has_display_name", &self.display_name.is_some())
            .field("updated_at_unix_ms", &self.updated_at_unix_ms)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BridgeAuthChallengeKind {
    None = 0,
    Phone = 1,
    Qr = 2,
    Otp = 3,
    TwoFactor = 4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeAuthStartRequest {
    pub scope: TenantScope,
    pub integration_id: IntegrationId,
    pub owner_principal_id: PrincipalId,
    pub preferred_method: Option<BridgeAuthChallengeKind>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeAuthStartResponse {
    pub auth_state: BridgeAuthState,
    pub challenge_kind: BridgeAuthChallengeKind,
    pub challenge_payload: Option<String>,
    pub driver_session_blob: Option<Vec<u8>>,
}

impl fmt::Debug for BridgeAuthStartResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeAuthStartResponse")
            .field("auth_state", &self.auth_state)
            .field("challenge_kind", &self.challenge_kind)
            .field("has_challenge_payload", &self.challenge_payload.is_some())
            .field(
                "has_driver_session_blob",
                &self.driver_session_blob.is_some(),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeAuthSubmitRequest {
    pub scope: TenantScope,
    pub integration_id: IntegrationId,
    pub owner_principal_id: PrincipalId,
    pub step: BridgeAuthChallengeKind,
    pub secret_input: String,
    pub driver_session_blob: Option<Vec<u8>>,
}

impl fmt::Debug for BridgeAuthSubmitRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeAuthSubmitRequest")
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field("owner_principal_id", &self.owner_principal_id)
            .field("step", &self.step)
            .field("secret_input", &"<redacted>")
            .field(
                "has_driver_session_blob",
                &self.driver_session_blob.is_some(),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeAuthSubmitResponse {
    pub auth_state: BridgeAuthState,
    pub next_challenge: BridgeAuthChallengeKind,
    pub challenge_payload: Option<String>,
    pub driver_session_blob: Option<Vec<u8>>,
    pub external_account_id: Option<Vec<u8>>,
}

impl fmt::Debug for BridgeAuthSubmitResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeAuthSubmitResponse")
            .field("auth_state", &self.auth_state)
            .field("next_challenge", &self.next_challenge)
            .field("has_challenge_payload", &self.challenge_payload.is_some())
            .field(
                "has_driver_session_blob",
                &self.driver_session_blob.is_some(),
            )
            .field(
                "has_external_account_id",
                &self.external_account_id.is_some(),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeSessionStatus {
    pub auth_state: BridgeAuthState,
    pub external_account_id: Option<Vec<u8>>,
    pub detail: Option<String>,
}

impl fmt::Debug for BridgeSessionStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeSessionStatus")
            .field("auth_state", &self.auth_state)
            .field(
                "has_external_account_id",
                &self.external_account_id.is_some(),
            )
            .field("detail", &self.detail)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeDialogSummary {
    pub external_conversation_id: Vec<u8>,
    pub title: Option<String>,
    pub is_group: bool,
    pub last_activity_unix_ms: Option<i64>,
}

impl fmt::Debug for BridgeDialogSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeDialogSummary")
            .field(
                "external_conversation_id_len",
                &self.external_conversation_id.len(),
            )
            .field("has_title", &self.title.is_some())
            .field("is_group", &self.is_group)
            .field("last_activity_unix_ms", &self.last_activity_unix_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeDialogPage {
    pub dialogs: Vec<BridgeDialogSummary>,
    pub next_cursor: Option<BridgeEventCursor>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeHistoryBackfillRequest {
    pub scope: TenantScope,
    pub integration_id: IntegrationId,
    pub external_conversation_id: Vec<u8>,
    pub cursor: Option<BridgeEventCursor>,
    pub limit: usize,
}

impl fmt::Debug for BridgeHistoryBackfillRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeHistoryBackfillRequest")
            .field("scope", &self.scope)
            .field("integration_id", &self.integration_id)
            .field(
                "external_conversation_id_len",
                &self.external_conversation_id.len(),
            )
            .field("cursor", &self.cursor)
            .field("limit", &self.limit)
            .finish()
    }
}

/// Bounded attachment payload transferred across the local Driver ABI v1 boundary for
/// personal-account bridges. Canonical storage persists these as immutable `AttachmentDescriptor`
/// and `AttachmentChunk` records; `MessageEnvelope` holds only their `AttachmentId`s.
#[derive(Clone, PartialEq, Eq)]
pub struct BridgeAttachmentPayload {
    pub media_type: Option<String>,
    pub file_name: Option<String>,
    pub data: Vec<u8>,
}

impl fmt::Debug for BridgeAttachmentPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgeAttachmentPayload")
            .field("has_media_type", &self.media_type.is_some())
            .field("has_file_name", &self.file_name.is_some())
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// One inbound personal-bridge event paired with its optional inline attachment payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeRichInboundEvent {
    pub event: BridgeInboundEvent,
    pub attachments: Vec<BridgeAttachmentPayload>,
}

/// One bounded page of inbound events with optional attachment payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeRichEventPage {
    pub events: Vec<BridgeRichInboundEvent>,
    pub next_cursor: Option<BridgeEventCursor>,
}
