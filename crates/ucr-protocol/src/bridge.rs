use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use ucr_model::{
    AccountMode, BridgeAccountSession, BridgeAction, BridgeActionRecord, BridgeActionState,
    BridgeAuthState, BridgeCapability, BridgeDataPermission, BridgeEventCursor, BridgeEventPage,
    BridgeExternalContact, BridgeInboundEvent, BridgeProviderAcceptance, BridgeProviderManifest,
    BridgeRegistration, BridgeRegistrationState, PrincipalId, ProtocolExtension, ProtocolVersion,
};

use crate::{
    DEFAULT_MAX_PAYLOAD_LEN, ExtensionError, MAX_IDEMPOTENCY_KEY_LEN, RUNTIME_ENVELOPE_SCHEMA_V1,
    canonical_protocol_extensions, validate_namespaced_identifier,
};

pub const BRIDGE_SDK_VERSION: ProtocolVersion = ProtocolVersion::new(1, 0);
pub const MAX_BRIDGE_EXTERNAL_ID_LEN: usize = 2_048;
pub const MAX_BRIDGE_EVENT_CURSOR_LEN: usize = 512;
pub const MAX_BRIDGE_EVENT_PAGE_ITEMS: usize = 256;
pub const MAX_BRIDGE_ATTACHMENTS: usize = 128;
pub const MAX_BRIDGE_SESSION_BLOB_LEN: usize = 256 * 1024;
pub const MAX_BRIDGE_CONTACT_DISPLAY_NAME_LEN: usize = 256;
pub const BRIDGE_PROVENANCE_EXTENSION_NAME: &str = "ucr.bridge.provenance.v1";
pub const BRIDGE_PROVENANCE_BRIDGED_EXTERNAL: &[u8] = b"BridgedExternal";
const BRIDGE_EXTERNAL_PEER_KEY_V1_DOMAIN: &[u8] = b"UCR-BRIDGE-EXTERNAL-PEER-V1";
const BRIDGE_ACTION_FINGERPRINT_V1_DOMAIN: &[u8] = b"UCR-BRIDGE-ACTION-V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeProtocolError {
    InvalidProviderId,
    InvalidSdkRange,
    IncompatibleSdk,
    InvalidProtocolRange,
    IncompatibleProtocol,
    EmptyCapabilities,
    DuplicateCapability,
    DuplicatePermission,
    InvalidExtension,
    DuplicateExtension,
    TooManyExtensions,
    ExtensionPayloadTooLarge,
    InvalidRegistrationGeneration,
    InvalidAccountModeOwner,
    InvalidAccountSession,
    InvalidAuthStateTransition,
    InvalidExternalContact,
    InvalidRegistrationTransition,
    InvalidActionGeneration,
    InvalidActionResult,
    InvalidDegradation,
    InvalidActionTransition,
    InvalidExternalTarget,
    PayloadTooLarge,
    TooManyAttachments,
    DuplicateAttachment,
    InvalidInboundEvent,
    TooManyEvents,
    DuplicateInboundEvent,
    InvalidCursor,
}

/// Canonicalizes one provider manifest and verifies SDK/protocol compatibility.
///
/// # Errors
/// Returns a bridge protocol error for malformed identifiers/ranges, incompatible versions,
/// duplicate capability/data-permission declarations, or invalid extensions.
pub fn canonical_bridge_manifest(
    manifest: &BridgeProviderManifest,
) -> Result<BridgeProviderManifest, BridgeProtocolError> {
    validate_namespaced_identifier(&manifest.provider_id)
        .map_err(|_| BridgeProtocolError::InvalidProviderId)?;
    validate_version_range(
        manifest.sdk_min,
        manifest.sdk_max,
        BridgeProtocolError::InvalidSdkRange,
    )?;
    if BRIDGE_SDK_VERSION < manifest.sdk_min || BRIDGE_SDK_VERSION > manifest.sdk_max {
        return Err(BridgeProtocolError::IncompatibleSdk);
    }
    validate_version_range(
        manifest.protocol_min,
        manifest.protocol_max,
        BridgeProtocolError::InvalidProtocolRange,
    )?;
    if RUNTIME_ENVELOPE_SCHEMA_V1 < manifest.protocol_min
        || RUNTIME_ENVELOPE_SCHEMA_V1 > manifest.protocol_max
    {
        return Err(BridgeProtocolError::IncompatibleProtocol);
    }
    if manifest.capabilities.is_empty() {
        return Err(BridgeProtocolError::EmptyCapabilities);
    }
    let mut canonical = manifest.clone();
    canonical.capabilities.sort_unstable();
    if canonical
        .capabilities
        .windows(2)
        .any(|pair| pair[0] == pair[1])
    {
        return Err(BridgeProtocolError::DuplicateCapability);
    }
    canonical.permissions.sort_unstable();
    if canonical
        .permissions
        .windows(2)
        .any(|pair| pair[0] == pair[1])
    {
        return Err(BridgeProtocolError::DuplicatePermission);
    }
    canonical.extensions =
        canonical_protocol_extensions(&manifest.extensions).map_err(map_extension_error)?;
    Ok(canonical)
}

/// Canonicalizes one durable bridge registration.
///
/// # Errors
/// Returns a bridge protocol error for generation zero or an invalid/incompatible manifest.
pub fn canonical_bridge_registration(
    registration: &BridgeRegistration,
) -> Result<BridgeRegistration, BridgeProtocolError> {
    if registration.generation == 0 {
        return Err(BridgeProtocolError::InvalidRegistrationGeneration);
    }
    validate_bridge_registration_account_mode(
        registration.account_mode,
        registration.owner_principal_id.as_ref(),
    )?;
    let mut canonical = registration.clone();
    canonical.manifest = canonical_bridge_manifest(&registration.manifest)?;
    Ok(canonical)
}

/// Validates one outbound bridge action before fingerprinting or provider execution.
///
/// # Errors
/// Returns a bridge protocol error for invalid targets, oversized payload/idempotency data,
/// excessive attachments, or duplicate attachment identifiers.
pub fn validate_bridge_action(action: &BridgeAction) -> Result<(), BridgeProtocolError> {
    if action.external_target.is_empty()
        || action.external_target.len() > MAX_BRIDGE_EXTERNAL_ID_LEN
    {
        return Err(BridgeProtocolError::InvalidExternalTarget);
    }
    if action.provider_payload.len() > DEFAULT_MAX_PAYLOAD_LEN as usize
        || action
            .correlation
            .idempotency_key
            .as_ref()
            .is_some_and(|value| value.len() > MAX_IDEMPOTENCY_KEY_LEN)
    {
        return Err(BridgeProtocolError::PayloadTooLarge);
    }
    if action.attachment_ids.len() > MAX_BRIDGE_ATTACHMENTS {
        return Err(BridgeProtocolError::TooManyAttachments);
    }
    let mut attachments = BTreeSet::new();
    for attachment in &action.attachment_ids {
        if !attachments.insert(attachment.as_opaque().as_wire_bytes()) {
            return Err(BridgeProtocolError::DuplicateAttachment);
        }
    }
    Ok(())
}

/// Produces the versioned canonical fingerprint for one validated bridge action.
///
/// # Errors
/// Returns a bridge protocol error when the action is invalid or any length cannot be encoded in
/// the bounded fingerprint representation.
pub fn bridge_action_fingerprint(action: &BridgeAction) -> Result<[u8; 32], BridgeProtocolError> {
    validate_bridge_action(action)?;
    let mut bytes = Vec::new();
    push_bytes(&mut bytes, action.action_id.as_opaque().as_wire_bytes())?;
    push_bytes(
        &mut bytes,
        action.scope.tenant_id.as_opaque().as_wire_bytes(),
    )?;
    match &action.scope.namespace_id {
        Some(namespace) => {
            bytes.push(1);
            push_bytes(&mut bytes, namespace.as_opaque().as_wire_bytes())?;
        }
        None => bytes.push(0),
    }
    push_bytes(
        &mut bytes,
        action.integration_id.as_opaque().as_wire_bytes(),
    )?;
    bytes.push(capability_code(action.capability));
    push_bytes(&mut bytes, &action.external_target)?;
    match &action.canonical_message_id {
        Some(message_id) => {
            bytes.push(1);
            push_bytes(&mut bytes, message_id.as_opaque().as_wire_bytes())?;
        }
        None => bytes.push(0),
    }
    push_bytes(&mut bytes, &action.provider_payload)?;
    let attachment_count = u32::try_from(action.attachment_ids.len())
        .map_err(|_| BridgeProtocolError::TooManyAttachments)?;
    bytes.extend_from_slice(&attachment_count.to_be_bytes());
    for attachment in &action.attachment_ids {
        push_bytes(&mut bytes, attachment.as_opaque().as_wire_bytes())?;
    }
    push_bytes(
        &mut bytes,
        action.correlation.correlation_id.as_wire_bytes(),
    )?;
    match &action.correlation.causation_id {
        Some(value) => {
            bytes.push(1);
            push_bytes(&mut bytes, value.as_wire_bytes())?;
        }
        None => bytes.push(0),
    }
    match &action.correlation.idempotency_key {
        Some(value) => {
            bytes.push(1);
            push_bytes(&mut bytes, value.as_bytes())?;
        }
        None => bytes.push(0),
    }
    let mut hasher = Sha256::new();
    hasher.update(BRIDGE_ACTION_FINGERPRINT_V1_DOMAIN);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

/// Validates provider acceptance/degradation without promoting it to Delivery evidence.
///
/// # Errors
/// Returns a bridge protocol error for invalid provider identifiers or undeclared/contradictory
/// degradation metadata. Any fallback must remain inside both the durable registration ceiling and
/// the provider's current live manifest.
pub fn validate_bridge_provider_acceptance(
    action: &BridgeAction,
    registered_manifest: &BridgeProviderManifest,
    current_manifest: &BridgeProviderManifest,
    acceptance: &BridgeProviderAcceptance,
) -> Result<(), BridgeProtocolError> {
    if acceptance
        .external_message_id
        .as_ref()
        .is_some_and(|value| value.is_empty() || value.len() > MAX_BRIDGE_EXTERNAL_ID_LEN)
    {
        return Err(BridgeProtocolError::InvalidActionResult);
    }
    if let Some(degradation) = &acceptance.degradation
        && (degradation.requested != action.capability
            || degradation.fallback == Some(action.capability)
            || degradation.fallback.is_some_and(|fallback| {
                !bridge_manifest_supports(registered_manifest, fallback)
                    || !bridge_manifest_supports(current_manifest, fallback)
            }))
    {
        return Err(BridgeProtocolError::InvalidDegradation);
    }
    Ok(())
}

/// Validates one metadata-only durable bridge action record.
///
/// # Errors
/// Returns a bridge protocol error for invalid generations, result/state mismatches, or malformed
/// persisted provider acceptance metadata.
pub fn validate_bridge_action_record(
    record: &BridgeActionRecord,
) -> Result<(), BridgeProtocolError> {
    if record.generation == 0 {
        return Err(BridgeProtocolError::InvalidActionGeneration);
    }
    if record.state == BridgeActionState::Accepted {
        let acceptance = record
            .acceptance
            .as_ref()
            .ok_or(BridgeProtocolError::InvalidActionResult)?;
        if acceptance
            .external_message_id
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > MAX_BRIDGE_EXTERNAL_ID_LEN)
        {
            return Err(BridgeProtocolError::InvalidActionResult);
        }
        if acceptance
            .degradation
            .as_ref()
            .is_some_and(|degradation| degradation.fallback == Some(degradation.requested))
        {
            return Err(BridgeProtocolError::InvalidDegradation);
        }
    } else if record.acceptance.is_some() {
        return Err(BridgeProtocolError::InvalidActionResult);
    }
    Ok(())
}

/// Validates an exact registration lifecycle transition.
///
/// # Errors
/// Returns `InvalidRegistrationTransition` for non-canonical, no-op, or post-revocation changes.
pub const fn validate_bridge_registration_transition(
    current: BridgeRegistrationState,
    next: BridgeRegistrationState,
) -> Result<(), BridgeProtocolError> {
    match (current, next) {
        (
            BridgeRegistrationState::Active,
            BridgeRegistrationState::Disabled | BridgeRegistrationState::Revoked,
        )
        | (
            BridgeRegistrationState::Disabled,
            BridgeRegistrationState::Active | BridgeRegistrationState::Revoked,
        ) => Ok(()),
        _ => Err(BridgeProtocolError::InvalidRegistrationTransition),
    }
}

/// Validates one bridge-action ledger state transition.
///
/// # Errors
/// Returns `InvalidActionTransition` when the requested transition would violate crash/acceptance
/// semantics.
pub const fn validate_bridge_action_transition(
    current: BridgeActionState,
    next: BridgeActionState,
) -> Result<(), BridgeProtocolError> {
    match (current, next) {
        (
            BridgeActionState::Prepared | BridgeActionState::FailedNotAccepted,
            BridgeActionState::InFlight,
        )
        | (
            BridgeActionState::InFlight,
            BridgeActionState::Accepted
            | BridgeActionState::FailedNotAccepted
            | BridgeActionState::AcceptanceUnknown,
        ) => Ok(()),
        _ => Err(BridgeProtocolError::InvalidActionTransition),
    }
}

/// Validates one bounded page of untrusted inbound provider events.
///
/// # Errors
/// Returns a bridge protocol error for excessive or duplicate events, malformed event fields, or
/// an invalid continuation cursor.
pub fn validate_bridge_event_page(page: &BridgeEventPage) -> Result<(), BridgeProtocolError> {
    if page.events.len() > MAX_BRIDGE_EVENT_PAGE_ITEMS {
        return Err(BridgeProtocolError::TooManyEvents);
    }
    let mut ids = BTreeSet::new();
    for event in &page.events {
        validate_bridge_inbound_event(event)?;
        let key = (
            event.integration_id.as_opaque().as_wire_bytes(),
            event.external_event_id.as_slice(),
        );
        if !ids.insert(key) {
            return Err(BridgeProtocolError::DuplicateInboundEvent);
        }
    }
    if let Some(cursor) = &page.next_cursor {
        validate_bridge_event_cursor(cursor)?;
    }
    Ok(())
}

/// Validates one untrusted inbound provider event shape.
///
/// # Errors
/// Returns `InvalidInboundEvent` for missing/oversized external identifiers, oversized payloads,
/// or non-positive provider event time.
pub fn validate_bridge_inbound_event(
    event: &BridgeInboundEvent,
) -> Result<(), BridgeProtocolError> {
    if event.external_event_id.is_empty()
        || event.external_event_id.len() > MAX_BRIDGE_EXTERNAL_ID_LEN
        || event.external_conversation_id.is_empty()
        || event.external_conversation_id.len() > MAX_BRIDGE_EXTERNAL_ID_LEN
        || event
            .external_actor_id
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > MAX_BRIDGE_EXTERNAL_ID_LEN)
        || event.payload.len() > DEFAULT_MAX_PAYLOAD_LEN as usize
        || event.occurred_at_unix_ms <= 0
    {
        return Err(BridgeProtocolError::InvalidInboundEvent);
    }
    Ok(())
}

/// Validates one opaque bounded provider event cursor.
///
/// # Errors
/// Returns `InvalidCursor` for an empty or oversized cursor token.
pub fn validate_bridge_event_cursor(cursor: &BridgeEventCursor) -> Result<(), BridgeProtocolError> {
    if cursor.token.is_empty() || cursor.token.len() > MAX_BRIDGE_EVENT_CURSOR_LEN {
        return Err(BridgeProtocolError::InvalidCursor);
    }
    Ok(())
}

#[must_use]
pub fn bridge_manifest_supports(
    manifest: &BridgeProviderManifest,
    capability: BridgeCapability,
) -> bool {
    manifest.capabilities.contains(&capability)
}

#[must_use]
pub fn bridge_manifest_allows_data(
    manifest: &BridgeProviderManifest,
    permission: BridgeDataPermission,
) -> bool {
    manifest.permissions.contains(&permission)
}

fn validate_version_range(
    min: ProtocolVersion,
    max: ProtocolVersion,
    error: BridgeProtocolError,
) -> Result<(), BridgeProtocolError> {
    if min.major != max.major || min > max {
        return Err(error);
    }
    Ok(())
}

fn push_bytes(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), BridgeProtocolError> {
    let len = u32::try_from(value.len()).map_err(|_| BridgeProtocolError::PayloadTooLarge)?;
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

const fn capability_code(value: BridgeCapability) -> u8 {
    value as u8
}

const fn map_extension_error(error: ExtensionError) -> BridgeProtocolError {
    match error {
        ExtensionError::InvalidNamespace | ExtensionError::UnsupportedCritical => {
            BridgeProtocolError::InvalidExtension
        }
        ExtensionError::DuplicateExtension => BridgeProtocolError::DuplicateExtension,
        ExtensionError::TooManyExtensions => BridgeProtocolError::TooManyExtensions,
        ExtensionError::PayloadTooLarge => BridgeProtocolError::ExtensionPayloadTooLarge,
    }
}

/// Stable canonical Message identity for one scoped external event, independent of payload.
/// # Errors
/// Rejects invalid event data.
pub fn bridge_inbound_message_id(
    event: &BridgeInboundEvent,
) -> Result<ucr_model::MessageId, BridgeProtocolError> {
    validate_bridge_inbound_event(event)?;
    let mut bytes = Vec::new();
    push_bytes(
        &mut bytes,
        event.scope.tenant_id.as_opaque().as_wire_bytes(),
    )?;
    if let Some(namespace) = &event.scope.namespace_id {
        bytes.push(1);
        push_bytes(&mut bytes, namespace.as_opaque().as_wire_bytes())?;
    } else {
        bytes.push(0);
    }
    push_bytes(&mut bytes, event.integration_id.as_opaque().as_wire_bytes())?;
    push_bytes(&mut bytes, &event.external_event_id)?;
    let mut hash = Sha256::new();
    hash.update(b"UCR-BRIDGE-MESSAGE-ID-V1");
    hash.update(bytes);
    let mut id = String::from("bridge-");
    for byte in hash.finalize() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        id.push(char::from(HEX[usize::from(byte >> 4)]));
        id.push(char::from(HEX[usize::from(byte & 15)]));
    }
    ucr_model::OpaqueId::new(id)
        .map(ucr_model::MessageId::from_opaque)
        .map_err(|_| BridgeProtocolError::InvalidInboundEvent)
}

/// Fingerprint an admitted provider event without persisting its plaintext.
/// # Errors
/// Returns an error for an invalid event.
pub fn bridge_inbound_fingerprint(
    event: &BridgeInboundEvent,
) -> Result<[u8; 32], BridgeProtocolError> {
    validate_bridge_inbound_event(event)?;
    let mut bytes = Vec::new();
    push_bytes(&mut bytes, &event.external_event_id)?;
    push_bytes(&mut bytes, &event.external_conversation_id)?;
    if let Some(actor) = &event.external_actor_id {
        bytes.push(1);
        push_bytes(&mut bytes, actor)?;
    } else {
        bytes.push(0);
    }
    bytes.push(capability_code(event.capability));
    push_bytes(&mut bytes, &event.payload)?;
    bytes.extend_from_slice(&event.occurred_at_unix_ms.to_be_bytes());
    let mut hash = Sha256::new();
    hash.update(b"UCR-BRIDGE-INBOUND-V1");
    hash.update(bytes);
    Ok(hash.finalize().into())
}

/// Domain-separated SHA-256 of a provider event id. Stores keep only this key
/// for inbound deduplication, never the raw external id.
#[must_use]
pub fn bridge_inbound_dedupe_key(external_event_id: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"UCR-BRIDGE-INBOUND-KEY-V1");
    hash.update((external_event_id.len() as u64).to_be_bytes());
    hash.update(external_event_id);
    hash.finalize().into()
}

/// True when committing this page would change nothing durable: no events,
/// no gap and the same cursor. Stores must not write for such an empty poll.
#[must_use]
pub fn bridge_ingress_is_noop(
    expected: &ucr_model::BridgeIngressCheckpoint,
    page: &BridgeEventPage,
    gap: bool,
) -> bool {
    !gap && page.events.is_empty()
        && (page.next_cursor.is_none() || page.next_cursor == expected.cursor)
}

/// Validate a checkpoint transition at both storage implementations.
/// # Errors
/// Rejects invalid page, scope, capability, cursor or generation.
pub fn bridge_ingress_transition(
    registration: &BridgeRegistration,
    expected: &ucr_model::BridgeIngressCheckpoint,
    page: &BridgeEventPage,
    gap: bool,
) -> Result<ucr_model::BridgeIngressCheckpoint, BridgeProtocolError> {
    validate_bridge_event_page(page)?;
    if let Some(cursor) = &expected.cursor {
        validate_bridge_event_cursor(cursor)?;
    }
    if (!page.events.is_empty() || gap)
        && (page.next_cursor.is_none() || page.next_cursor == expected.cursor)
        || gap && (!page.events.is_empty() || expected.cursor.is_none())
        || page.events.iter().any(|e| {
            e.scope != registration.scope
                || e.integration_id != registration.integration_id
                || !bridge_manifest_supports(&registration.manifest, e.capability)
        })
    {
        return Err(BridgeProtocolError::InvalidCursor);
    }
    // An empty poll at the same cursor is not a transition: the checkpoint
    // (and its generation fence) stays exactly as it was, so no write occurs.
    if bridge_ingress_is_noop(expected, page, gap) {
        return Ok(expected.clone());
    }
    Ok(ucr_model::BridgeIngressCheckpoint {
        cursor: page.next_cursor.clone().or_else(|| expected.cursor.clone()),
        generation: expected
            .generation
            .checked_add(1)
            .ok_or(BridgeProtocolError::InvalidCursor)?,
        history_gaps: expected
            .history_gaps
            .checked_add(u64::from(gap))
            .ok_or(BridgeProtocolError::InvalidCursor)?,
    })
}

/// Validates that `AccountMode::Bot` has no owner principal and `AccountMode::Personal` has one.
///
/// # Errors
/// Returns `InvalidAccountModeOwner` on mismatch.
pub const fn validate_bridge_registration_account_mode(
    mode: AccountMode,
    owner: Option<&PrincipalId>,
) -> Result<(), BridgeProtocolError> {
    match (mode, owner) {
        (AccountMode::Bot, None) | (AccountMode::Personal, Some(_)) => Ok(()),
        (AccountMode::Bot, Some(_)) | (AccountMode::Personal, None) => {
            Err(BridgeProtocolError::InvalidAccountModeOwner)
        }
    }
}

/// Domain-separated SHA-256 key for an external peer identifier.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn bridge_external_peer_key(external_peer_id: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BRIDGE_EXTERNAL_PEER_KEY_V1_DOMAIN);
    hasher.update(
        u64::try_from(external_peer_id.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(external_peer_id);
    hasher.finalize().into()
}

/// Protocol extension tagging an inbound bridged message as `BridgedExternal`.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn bridge_external_provenance_extension() -> ProtocolExtension {
    ProtocolExtension {
        name: BRIDGE_PROVENANCE_EXTENSION_NAME.to_owned(),
        critical: false,
        payload: BRIDGE_PROVENANCE_BRIDGED_EXTERNAL.to_vec(),
    }
}

/// Validates a durable `BridgeAccountSession` record before storage or use.
///
/// # Errors
/// Rejects invalid key versions, oversized encrypted blobs, invalid external account ids,
/// negative timestamps, or zero generation.
pub fn validate_bridge_account_session(
    session: &BridgeAccountSession,
) -> Result<(), BridgeProtocolError> {
    if session.key_version == 0
        || session.generation == 0
        || session.updated_at_unix_ms < 0
        || session.encrypted_session_blob.len() > MAX_BRIDGE_SESSION_BLOB_LEN
        || session
            .external_account_id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > MAX_BRIDGE_EXTERNAL_ID_LEN)
    {
        return Err(BridgeProtocolError::InvalidAccountSession);
    }
    if session.auth_state == BridgeAuthState::Revoked && !session.encrypted_session_blob.is_empty()
    {
        return Err(BridgeProtocolError::InvalidAccountSession);
    }
    Ok(())
}

/// Validates interactive auth state transitions for a personal-account bridge session.
///
/// # Errors
/// Rejects invalid transitions out of `Revoked` except explicit re-linking via `Unlinked` or
/// starting a fresh auth flow.
pub const fn validate_bridge_auth_transition(
    from: BridgeAuthState,
    to: BridgeAuthState,
) -> Result<(), BridgeProtocolError> {
    match (from, to) {
        (_, BridgeAuthState::Revoked | BridgeAuthState::ReauthRequired)
        | (
            BridgeAuthState::Unlinked | BridgeAuthState::ReauthRequired | BridgeAuthState::Revoked,
            BridgeAuthState::AwaitingPhone | BridgeAuthState::AwaitingQr | BridgeAuthState::Active,
        )
        | (
            BridgeAuthState::AwaitingPhone,
            BridgeAuthState::AwaitingOtp
            | BridgeAuthState::Awaiting2fa
            | BridgeAuthState::Active
            | BridgeAuthState::AwaitingPhone,
        )
        | (
            BridgeAuthState::AwaitingQr,
            BridgeAuthState::Awaiting2fa | BridgeAuthState::Active | BridgeAuthState::AwaitingQr,
        )
        | (
            BridgeAuthState::AwaitingOtp,
            BridgeAuthState::Awaiting2fa | BridgeAuthState::Active | BridgeAuthState::AwaitingOtp,
        )
        | (BridgeAuthState::Awaiting2fa, BridgeAuthState::Active | BridgeAuthState::Awaiting2fa)
        | (BridgeAuthState::Active, BridgeAuthState::Active) => Ok(()),
        _ => Err(BridgeProtocolError::InvalidAuthStateTransition),
    }
}

/// Validates one bridged external contact record.
///
/// # Errors
/// Rejects empty/oversized external peer ids, oversized display names, or negative timestamps.
pub fn validate_bridge_external_contact(
    contact: &BridgeExternalContact,
) -> Result<(), BridgeProtocolError> {
    if contact.external_peer_id.is_empty()
        || contact.external_peer_id.len() > MAX_BRIDGE_EXTERNAL_ID_LEN
        || contact
            .display_name
            .as_ref()
            .is_some_and(|name| name.len() > MAX_BRIDGE_CONTACT_DISPLAY_NAME_LEN)
        || contact.updated_at_unix_ms < 0
    {
        return Err(BridgeProtocolError::InvalidExternalContact);
    }
    Ok(())
}

fn hex_sha256_prefix(domain: &[u8], parts: &[&[u8]], hex_bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hash = Sha256::new();
    hash.update(domain);
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let digest = hash.finalize();
    let count = hex_bytes.min(digest.len());
    let mut out = String::with_capacity(count * 2);
    for &byte in &digest[..count] {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Deterministic, non-UCR `ActorId` for an external peer imported through a personal bridge.
/// Never reuses the UCR owner's `PrincipalId` or any verified UCR principal.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn bridge_external_actor_id(
    integration_id: &ucr_model::IntegrationId,
    external_actor_id: Option<&[u8]>,
) -> ucr_model::ActorId {
    let raw = match external_actor_id {
        Some(peer) if !peer.is_empty() => format!(
            "ext-peer-{}",
            hex_sha256_prefix(
                b"UCR-BRIDGE-EXT-ACTOR-V1",
                &[integration_id.as_opaque().as_wire_bytes(), peer],
                16,
            )
        ),
        _ => format!(
            "ext-bridge-{}",
            hex_sha256_prefix(
                b"UCR-BRIDGE-EXT-ACTOR-ANON-V1",
                &[integration_id.as_opaque().as_wire_bytes()],
                16,
            )
        ),
    };
    ucr_model::ActorId::from_opaque(
        ucr_model::OpaqueId::new(raw).expect("hex-derived external actor id is valid"),
    )
}

/// Deterministic non-device sentinel `DeviceId` for unsigned external bridge messages.
/// Never substitutes an arbitrary real UCR device of the owner.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn bridge_external_device_id(integration_id: &ucr_model::IntegrationId) -> ucr_model::DeviceId {
    let raw = format!(
        "ext-dev-{}",
        hex_sha256_prefix(
            b"UCR-BRIDGE-EXT-DEVICE-V1",
            &[integration_id.as_opaque().as_wire_bytes()],
            16,
        )
    );
    ucr_model::DeviceId::from_opaque(
        ucr_model::OpaqueId::new(raw).expect("hex-derived external device id is valid"),
    )
}

/// Deterministic non-UCR `IdentityId` sentinel for unsigned external bridge messages.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn bridge_external_identity_id(
    integration_id: &ucr_model::IntegrationId,
) -> ucr_model::IdentityId {
    let raw = format!(
        "ext-id-{}",
        hex_sha256_prefix(
            b"UCR-BRIDGE-EXT-IDENTITY-V1",
            &[integration_id.as_opaque().as_wire_bytes()],
            16,
        )
    );
    ucr_model::IdentityId::from_opaque(
        ucr_model::OpaqueId::new(raw).expect("hex-derived external identity id is valid"),
    )
}

fn scope_namespace_bytes(scope: &ucr_model::TenantScope) -> &[u8] {
    scope
        .namespace_id
        .as_ref()
        .map_or(&[][..], |n| n.as_opaque().as_wire_bytes())
}

/// Server-derived `IntegrationId` of the personal bridge integration owned by exactly one
/// first-party `Person`. Derived from scope, owner and the client-visible slot name, so two
/// users that type the same slot never share or occupy each other's integration.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn personal_bridge_integration_id(
    scope: &ucr_model::TenantScope,
    owner_principal_id: &ucr_model::PrincipalId,
    slot: &str,
) -> ucr_model::IntegrationId {
    let raw = format!(
        "pbridge-{}",
        hex_sha256_prefix(
            b"UCR-PERSONAL-BRIDGE-INTEGRATION-V1",
            &[
                scope.tenant_id.as_opaque().as_wire_bytes(),
                scope_namespace_bytes(scope),
                owner_principal_id.as_opaque().as_wire_bytes(),
                slot.as_bytes(),
            ],
            16,
        )
    );
    ucr_model::IntegrationId::from_opaque(
        ucr_model::OpaqueId::new(raw).expect("hex-derived personal integration id is valid"),
    )
}

/// Server-derived canonical `GroupId` of the external overlay dialog for one
/// `(owner, integration, external conversation)` triple. Deterministic so repeated selection
/// finds the same canonical group instead of creating a parallel one.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn personal_bridge_dialog_group_id(
    scope: &ucr_model::TenantScope,
    owner_principal_id: &ucr_model::PrincipalId,
    integration_id: &ucr_model::IntegrationId,
    external_conversation_id: &[u8],
) -> ucr_model::GroupId {
    let raw = format!(
        "pbdialog-{}",
        hex_sha256_prefix(
            b"UCR-PERSONAL-BRIDGE-DIALOG-GROUP-V1",
            &[
                scope.tenant_id.as_opaque().as_wire_bytes(),
                scope_namespace_bytes(scope),
                owner_principal_id.as_opaque().as_wire_bytes(),
                integration_id.as_opaque().as_wire_bytes(),
                external_conversation_id,
            ],
            16,
        )
    );
    ucr_model::GroupId::from_opaque(
        ucr_model::OpaqueId::new(raw).expect("hex-derived personal dialog group id is valid"),
    )
}

/// Deterministic `BridgeActionId` for idempotent outbound delivery via `BridgeRuntime::execute`.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn bridge_outbound_action_id(
    scope: &ucr_model::TenantScope,
    integration_id: &ucr_model::IntegrationId,
    idempotency_key: &str,
) -> ucr_model::BridgeActionId {
    let ns = scope
        .namespace_id
        .as_ref()
        .map_or(&[][..], |n| n.as_opaque().as_wire_bytes());
    let raw = format!(
        "bact-{}",
        hex_sha256_prefix(
            b"UCR-BRIDGE-OUTBOUND-ACTION-V1",
            &[
                scope.tenant_id.as_opaque().as_wire_bytes(),
                ns,
                integration_id.as_opaque().as_wire_bytes(),
                idempotency_key.as_bytes(),
            ],
            20,
        )
    );
    ucr_model::BridgeActionId::from_opaque(
        ucr_model::OpaqueId::new(raw).expect("hex-derived bridge action id is valid"),
    )
}

#[cfg(test)]
mod tests {
    use ucr_model::{
        BridgeCapability, BridgeDataPermission, BridgeProviderManifest, ProtocolVersion,
    };

    use super::{BRIDGE_SDK_VERSION, BridgeProtocolError, canonical_bridge_manifest};

    fn manifest() -> BridgeProviderManifest {
        BridgeProviderManifest {
            provider_id: "vendor.example.bridge".to_owned(),
            sdk_min: BRIDGE_SDK_VERSION,
            sdk_max: BRIDGE_SDK_VERSION,
            protocol_min: ProtocolVersion::new(1, 0),
            protocol_max: ProtocolVersion::new(1, 0),
            capabilities: vec![BridgeCapability::Text, BridgeCapability::Reply],
            permissions: vec![BridgeDataPermission::MessageContent],
            extensions: vec![],
        }
    }

    #[test]
    fn manifest_is_canonical_and_duplicate_capabilities_fail_closed() {
        let mut value = manifest();
        value.capabilities.reverse();
        assert_eq!(
            canonical_bridge_manifest(&value)
                .expect("canonical")
                .capabilities,
            vec![BridgeCapability::Text, BridgeCapability::Reply]
        );
        value.capabilities.push(BridgeCapability::Reply);
        assert_eq!(
            canonical_bridge_manifest(&value),
            Err(BridgeProtocolError::DuplicateCapability)
        );
    }

    #[test]
    fn incompatible_sdk_fails_closed() {
        let mut value = manifest();
        value.sdk_min = ProtocolVersion::new(2, 0);
        value.sdk_max = ProtocolVersion::new(2, 0);
        assert_eq!(
            canonical_bridge_manifest(&value),
            Err(BridgeProtocolError::IncompatibleSdk)
        );
    }

    #[test]
    fn r11_empty_poll_is_noop_and_dedupe_key_is_hashed() {
        use super::{bridge_inbound_dedupe_key, bridge_ingress_is_noop};
        let expected = ucr_model::BridgeIngressCheckpoint {
            cursor: Some(ucr_model::BridgeEventCursor {
                token: b"c1".to_vec(),
            }),
            generation: 3,
            history_gaps: 0,
        };
        let empty = super::BridgeEventPage {
            events: vec![],
            next_cursor: None,
        };
        assert!(bridge_ingress_is_noop(&expected, &empty, false));
        assert!(!bridge_ingress_is_noop(&expected, &empty, true));
        let same = super::BridgeEventPage {
            events: vec![],
            next_cursor: expected.cursor.clone(),
        };
        assert!(bridge_ingress_is_noop(&expected, &same, false));
        let moved = super::BridgeEventPage {
            events: vec![],
            next_cursor: Some(ucr_model::BridgeEventCursor {
                token: b"c2".to_vec(),
            }),
        };
        assert!(!bridge_ingress_is_noop(&expected, &moved, false));
        let key = bridge_inbound_dedupe_key(b"event-1");
        assert_ne!(key.to_vec(), b"event-1".to_vec());
        assert_eq!(key, bridge_inbound_dedupe_key(b"event-1"));
        assert_ne!(key, bridge_inbound_dedupe_key(b"event-2"));
    }
}

/// Maximum size of a single inline attachment transferred across local Driver ABI v1 (1 MiB).
pub const MAX_BRIDGE_ATTACHMENT_BYTES: usize = 1_048_576;

/// Derives a deterministic canonical `AttachmentId` for one inbound personal-bridge attachment.
///
/// # Errors
/// Returns an error if the event identity cannot be encoded.
pub fn bridge_inbound_attachment_id(
    scope: &ucr_model::TenantScope,
    integration_id: &ucr_model::IntegrationId,
    external_event_id: &[u8],
    index: u32,
) -> Result<ucr_model::AttachmentId, BridgeProtocolError> {
    if external_event_id.is_empty() || external_event_id.len() > MAX_BRIDGE_EXTERNAL_ID_LEN {
        return Err(BridgeProtocolError::InvalidInboundEvent);
    }
    let mut bytes = Vec::new();
    push_bytes(&mut bytes, scope.tenant_id.as_opaque().as_wire_bytes())?;
    match &scope.namespace_id {
        Some(ns) => {
            bytes.push(1);
            push_bytes(&mut bytes, ns.as_opaque().as_wire_bytes())?;
        }
        None => bytes.push(0),
    }
    push_bytes(&mut bytes, integration_id.as_opaque().as_wire_bytes())?;
    push_bytes(&mut bytes, external_event_id)?;
    bytes.extend_from_slice(&index.to_be_bytes());
    let mut hash = Sha256::new();
    hash.update(b"UCR-BRIDGE-INBOUND-ATTACHMENT-ID-V1");
    hash.update(bytes);
    let mut id = String::from("batt-");
    for byte in hash.finalize() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        id.push(char::from(HEX[usize::from(byte >> 4)]));
        id.push(char::from(HEX[usize::from(byte & 15)]));
    }
    ucr_model::OpaqueId::new(id)
        .map(ucr_model::AttachmentId::from_opaque)
        .map_err(|_| BridgeProtocolError::InvalidInboundEvent)
}

/// Derives a deterministic canonical `AttachmentId` for one outbound personal-bridge attachment.
///
/// # Errors
/// Returns an error if encoding fails.
pub fn bridge_outbound_attachment_id(
    scope: &ucr_model::TenantScope,
    action_id: &ucr_model::BridgeActionId,
    index: u32,
) -> Result<ucr_model::AttachmentId, BridgeProtocolError> {
    let mut bytes = Vec::new();
    push_bytes(&mut bytes, scope.tenant_id.as_opaque().as_wire_bytes())?;
    match &scope.namespace_id {
        Some(ns) => {
            bytes.push(1);
            push_bytes(&mut bytes, ns.as_opaque().as_wire_bytes())?;
        }
        None => bytes.push(0),
    }
    push_bytes(&mut bytes, action_id.as_opaque().as_wire_bytes())?;
    bytes.extend_from_slice(&index.to_be_bytes());
    let mut hash = Sha256::new();
    hash.update(b"UCR-BRIDGE-OUTBOUND-ATTACHMENT-ID-V1");
    hash.update(bytes);
    let mut id = String::from("boatt-");
    for byte in hash.finalize() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        id.push(char::from(HEX[usize::from(byte >> 4)]));
        id.push(char::from(HEX[usize::from(byte & 15)]));
    }
    ucr_model::OpaqueId::new(id)
        .map(ucr_model::AttachmentId::from_opaque)
        .map_err(|_| BridgeProtocolError::InvalidActionResult)
}
