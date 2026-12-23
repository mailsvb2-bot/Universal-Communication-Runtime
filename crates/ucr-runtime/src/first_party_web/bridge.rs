use hyper::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use ucr_model::{
    BridgeAuthChallengeKind, BridgeAuthState, BridgeEventCursor, IntegrationId, NamespaceId,
    OpaqueId, PrincipalId, TenantId, TenantScope,
};

use crate::{
    bridge_registry::{BridgeDriverRegistry, personal_bridges_enabled_from_env},
    bridge_supervisor::PersonalBridgeSessionSupervisor,
};

use super::{Binding, Session, State, ensure_binding, now_unix_ms, parse};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BridgeStartRequest {
    binding: Binding,
    provider_id: String,
    integration_id: String,
    preferred_method: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BridgeSubmitRequest {
    binding: Binding,
    provider_id: String,
    integration_id: String,
    step: String,
    secret_input: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BridgeIntegrationRequest {
    binding: Binding,
    provider_id: Option<String>,
    integration_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BridgeDialogsRequest {
    binding: Binding,
    provider_id: String,
    integration_id: String,
    cursor_b64: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BridgeBindDialogRequest {
    binding: Binding,
    integration_id: String,
    /// Optional legacy explicit group. Absent: the server finds or creates the canonical
    /// external overlay group for this dialog.
    #[serde(default)]
    group_id: Option<String>,
    external_conversation_id_b64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BridgeMessagesRequest {
    binding: Binding,
    integration_id: String,
    external_conversation_id_b64: String,
    before_logical_order: Option<u64>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BridgePollRequest {
    binding: Binding,
    provider_id: String,
    integration_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BridgeAttachmentInput {
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    file_name: Option<String>,
    data_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeSendTextRequest {
    binding: Binding,
    provider_id: String,
    integration_id: String,
    external_conversation_id_b64: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    attachments: Vec<BridgeAttachmentInput>,
    idempotency_key: String,
    canonical_message_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeAttachmentGetRequest {
    binding: Binding,
    integration_id: String,
    external_conversation_id_b64: String,
    attachment_id: String,
}

fn scope_from_binding(binding: &Binding) -> Result<TenantScope, StatusCode> {
    let tenant_id = TenantId::from_opaque(
        OpaqueId::new(binding.tenant_id.clone()).map_err(|_| StatusCode::BAD_REQUEST)?,
    );
    let namespace_id = binding
        .namespace_id
        .as_ref()
        .map(|ns| {
            OpaqueId::new(ns.clone())
                .map(NamespaceId::from_opaque)
                .map_err(|_| StatusCode::BAD_REQUEST)
        })
        .transpose()?;
    Ok(TenantScope {
        tenant_id,
        namespace_id,
    })
}

fn owner_from_auth(auth: &Session) -> Result<PrincipalId, StatusCode> {
    OpaqueId::new(auth.binding.participant_id.clone())
        .map(PrincipalId::from_opaque)
        .map_err(|_| StatusCode::UNAUTHORIZED)
}

fn integration_id_from_str(raw: &str) -> Result<IntegrationId, StatusCode> {
    OpaqueId::new(raw.to_owned())
        .map(IntegrationId::from_opaque)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

fn parse_challenge_kind(raw: &str) -> Result<BridgeAuthChallengeKind, StatusCode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(BridgeAuthChallengeKind::None),
        "phone" => Ok(BridgeAuthChallengeKind::Phone),
        "qr" => Ok(BridgeAuthChallengeKind::Qr),
        "otp" => Ok(BridgeAuthChallengeKind::Otp),
        "2fa" | "two_factor" => Ok(BridgeAuthChallengeKind::TwoFactor),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

fn auth_state_label(state: BridgeAuthState) -> &'static str {
    match state {
        BridgeAuthState::Unlinked => "unlinked",
        BridgeAuthState::AwaitingPhone => "awaiting_phone",
        BridgeAuthState::AwaitingQr => "awaiting_qr",
        BridgeAuthState::AwaitingOtp => "awaiting_otp",
        BridgeAuthState::Awaiting2fa => "awaiting_2fa",
        BridgeAuthState::Active => "active",
        BridgeAuthState::ReauthRequired => "reauth_required",
        BridgeAuthState::Revoked => "revoked",
    }
}

fn challenge_label(kind: BridgeAuthChallengeKind) -> &'static str {
    match kind {
        BridgeAuthChallengeKind::None => "none",
        BridgeAuthChallengeKind::Phone => "phone",
        BridgeAuthChallengeKind::Qr => "qr",
        BridgeAuthChallengeKind::Otp => "otp",
        BridgeAuthChallengeKind::TwoFactor => "2fa",
    }
}

/// Dispatches authenticated `/v1/first-party/bridge/*` routes behind server-bound session
/// verification. Strictly gated off by default unless `UCR_ENABLE_PERSONAL_BRIDGES=1`.
#[allow(clippy::too_many_lines)]
pub(super) fn dispatch(
    state: &State,
    auth: &Session,
    path: &str,
    body: &[u8],
) -> Result<Value, StatusCode> {
    if !personal_bridges_enabled_from_env() {
        return Err(StatusCode::NOT_FOUND);
    }
    let supervisor =
        PersonalBridgeSessionSupervisor::from_env().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let registry = BridgeDriverRegistry::from_env().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let owner = owner_from_auth(auth)?;
    // The session binding was revalidated against the active device and its trusted signing key.
    let session_device = ucr_core::DeviceLifecycleStore::device(
        state.store.as_ref(),
        &scope_from_binding(&auth.binding)?,
        &super::device(&auth.binding)?,
    )
    .ok()
    .flatten()
    .map(|descriptor| ucr_model::DeviceRef {
        device_id: descriptor.device_id,
        identity_id: descriptor.identity_id,
    });
    let now = now_unix_ms()?;

    match path {
        "/v1/first-party/bridge/session/start" => {
            let input: BridgeStartRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let preferred = input
                .preferred_method
                .as_deref()
                .map(parse_challenge_kind)
                .transpose()?;
            let driver = registry
                .external_driver(&input.provider_id)
                .ok_or(StatusCode::BAD_REQUEST)?;
            // First connect: the verified owner gets its own personal integration for this slot.
            let integration_id = supervisor
                .ensure_personal_integration(
                    state.store.as_ref(),
                    driver.as_ref(),
                    &scope,
                    &auth.subject,
                    &integration_id,
                )
                .map_err(|_| StatusCode::FORBIDDEN)?;
            let (stored, resp) = supervisor
                .start_auth(
                    state.store.as_ref(),
                    driver.as_ref(),
                    &scope,
                    &owner,
                    &integration_id,
                    preferred,
                    now,
                )
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            Ok(json!({
                "integrationId": stored.integration_id.as_opaque().as_str(),
                "authState": auth_state_label(stored.auth_state),
                "challengeKind": challenge_label(resp.challenge_kind),
                "challengePayload": resp.challenge_payload,
                "generation": stored.generation,
            }))
        }
        "/v1/first-party/bridge/session/submit" => {
            let input: BridgeSubmitRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let step = parse_challenge_kind(&input.step)?;
            let driver = registry
                .external_driver(&input.provider_id)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let (stored, resp) = supervisor
                .submit_auth(
                    state.store.as_ref(),
                    driver.as_ref(),
                    &scope,
                    &owner,
                    &integration_id,
                    step,
                    input.secret_input,
                    now,
                )
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            Ok(json!({
                "integrationId": stored.integration_id.as_opaque().as_str(),
                "authState": auth_state_label(stored.auth_state),
                "nextChallenge": challenge_label(resp.next_challenge),
                "challengePayload": resp.challenge_payload,
                "generation": stored.generation,
            }))
        }
        "/v1/first-party/bridge/session/status" => {
            let input: BridgeIntegrationRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Ok(json!({
                    "integrationId": integration_id.as_opaque().as_str(),
                    "linked": false,
                    "authState": "unlinked",
                    "keyVersion": null,
                    "updatedAtUnixMs": null,
                    "generation": null,
                    "liveDetail": null,
                }));
            };
            let driver = input
                .provider_id
                .as_deref()
                .map(|id| registry.external_driver(id).ok_or(StatusCode::BAD_REQUEST))
                .transpose()?;
            let (stored, live) = supervisor
                .session_status(
                    state.store.as_ref(),
                    driver.as_deref(),
                    &scope,
                    &owner,
                    &integration_id,
                )
                .map_err(|_| StatusCode::FORBIDDEN)?;
            Ok(json!({
                "integrationId": integration_id.as_opaque().as_str(),
                "linked": stored.is_some(),
                "authState": stored.as_ref().map_or("unlinked", |s| auth_state_label(s.auth_state)),
                "keyVersion": stored.as_ref().map(|s| s.key_version),
                "updatedAtUnixMs": stored.as_ref().map(|s| s.updated_at_unix_ms),
                "generation": stored.as_ref().map(|s| s.generation),
                "liveDetail": live.and_then(|l| l.detail),
            }))
        }
        "/v1/first-party/bridge/session/revoke" => {
            let input: BridgeIntegrationRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let driver = input
                .provider_id
                .as_deref()
                .map(|id| registry.external_driver(id).ok_or(StatusCode::BAD_REQUEST))
                .transpose()?;
            let revoked = supervisor
                .revoke_session(
                    state.store.as_ref(),
                    driver.as_deref(),
                    &scope,
                    &owner,
                    &integration_id,
                    now,
                )
                .map_err(|_| StatusCode::FORBIDDEN)?;
            Ok(json!({
                "integrationId": revoked.integration_id.as_opaque().as_str(),
                "authState": auth_state_label(revoked.auth_state),
                "generation": revoked.generation,
            }))
        }
        "/v1/first-party/bridge/dialogs/list" => {
            let input: BridgeDialogsRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let driver = registry
                .external_driver(&input.provider_id)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let cursor = input
                .cursor_b64
                .as_deref()
                .map(|raw| {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD
                        .decode(raw)
                        .map(|token| BridgeEventCursor { token })
                        .map_err(|_| StatusCode::BAD_REQUEST)
                })
                .transpose()?;
            let limit = input.limit.unwrap_or(50).clamp(1, 200);
            let page = supervisor
                .list_dialogs(
                    state.store.as_ref(),
                    driver.as_ref(),
                    &scope,
                    &owner,
                    &integration_id,
                    cursor.as_ref(),
                    limit,
                )
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            let mut dialogs: Vec<Value> = Vec::with_capacity(page.dialogs.len());
            for d in page.dialogs {
                use base64::Engine as _;
                let unread = crate::bridge_supervisor::personal_dialog_unread(
                    state.store.as_ref(),
                    &scope,
                    &owner,
                    &integration_id,
                    &d.external_conversation_id,
                )
                .map_err(|_| StatusCode::FORBIDDEN)?;
                dialogs.push(json!({
                    "externalConversationIdB64": base64::engine::general_purpose::STANDARD.encode(d.external_conversation_id),
                    "title": d.title,
                    "isGroup": d.is_group,
                    "lastActivityUnixMs": d.last_activity_unix_ms,
                    "unreadCount": unread.unread_count,
                    "bound": unread.bound,
                }));
            }
            Ok(json!({
                "dialogs": dialogs,
                "nextCursorB64": page.next_cursor.map(|c| {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD.encode(c.token)
                }),
            }))
        }
        "/v1/first-party/bridge/dialogs/bind" => {
            let input: BridgeBindDialogRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let ext_conv_id = {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(&input.external_conversation_id_b64)
                    .map_err(|_| StatusCode::BAD_REQUEST)?
            };
            let (group_id, bound) = if let Some(group_id) = input.group_id {
                let group_id = ucr_model::GroupId::from_opaque(
                    OpaqueId::new(group_id).map_err(|_| StatusCode::BAD_REQUEST)?,
                );
                let bound = PersonalBridgeSessionSupervisor::bind_personal_dialog(
                    state.store.as_ref(),
                    &scope,
                    &owner,
                    &integration_id,
                    &group_id,
                    ext_conv_id,
                )
                .map_err(|_| StatusCode::FORBIDDEN)?;
                (group_id, bound)
            } else {
                let group_id = PersonalBridgeSessionSupervisor::ensure_personal_dialog_binding(
                    state.store.as_ref(),
                    &scope,
                    &owner,
                    &integration_id,
                    &ext_conv_id,
                )
                .map_err(|_| StatusCode::FORBIDDEN)?;
                (group_id, ucr_core::DurableRecordStatus::Persisted)
            };
            let status_label = match bound {
                ucr_core::DurableRecordStatus::Persisted => "persisted",
                ucr_core::DurableRecordStatus::Duplicate => "duplicate",
            };
            Ok(json!({
                "groupId": group_id.as_opaque().as_str(),
                "integrationId": integration_id.as_opaque().as_str(),
                "status": status_label,
                "external": true,
                "e2ee": false,
            }))
        }
        "/v1/first-party/bridge/dialogs/messages" => {
            let input: BridgeMessagesRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let ext_conv_id = {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(&input.external_conversation_id_b64)
                    .map_err(|_| StatusCode::BAD_REQUEST)?
            };
            let messages = crate::bridge_supervisor::read_personal_dialog_messages(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
                &ext_conv_id,
                input.before_logical_order,
                input.limit.unwrap_or(100),
            )
            .map_err(|_| StatusCode::FORBIDDEN)?;
            Ok(json!({
                "integrationId": integration_id.as_opaque().as_str(),
                "messages": messages,
                "external": true,
                "e2ee": false,
            }))
        }
        "/v1/first-party/bridge/ingress/poll" => {
            let input: BridgePollRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let driver = registry
                .external_driver(&input.provider_id)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let ingested = supervisor
                .poll_personal_ingress_once(
                    state.store.as_ref(),
                    driver.as_ref(),
                    &scope,
                    &owner,
                    &integration_id,
                )
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            Ok(json!({
                "integrationId": integration_id.as_opaque().as_str(),
                "ingestedCount": ingested,
            }))
        }
        "/v1/first-party/bridge/messages/send" => {
            let input: BridgeSendTextRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let driver = registry
                .external_driver(&input.provider_id)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let ext_conv_id = {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(&input.external_conversation_id_b64)
                    .map_err(|_| StatusCode::BAD_REQUEST)?
            };
            let canonical_msg_id = input
                .canonical_message_id
                .map(|raw| {
                    OpaqueId::new(raw)
                        .map(ucr_model::MessageId::from_opaque)
                        .map_err(|_| StatusCode::BAD_REQUEST)
                })
                .transpose()?;
            if input.attachments.len() > ucr_protocol::MAX_BRIDGE_ATTACHMENTS {
                return Err(StatusCode::BAD_REQUEST);
            }
            let mut decoded_attachments = Vec::with_capacity(input.attachments.len());
            for att in &input.attachments {
                use base64::Engine as _;
                let data = base64::engine::general_purpose::STANDARD
                    .decode(&att.data_b64)
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if data.len() > ucr_protocol::MAX_BRIDGE_ATTACHMENT_BYTES {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                decoded_attachments.push(ucr_model::BridgeAttachmentPayload {
                    media_type: att.media_type.clone(),
                    file_name: att.file_name.clone(),
                    data,
                });
            }
            let outcome = supervisor
                .send_personal_message(
                    state.store.as_ref(),
                    driver.as_ref(),
                    &scope,
                    &owner,
                    &integration_id,
                    &ext_conv_id,
                    &input.text,
                    &decoded_attachments,
                    &input.idempotency_key,
                    canonical_msg_id.as_ref(),
                    session_device.as_ref(),
                )
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            Ok(json!({
                "replayed": outcome.replayed,
                "externalMessageIdB64": outcome.acceptance.external_message_id.map(|id| {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD.encode(id)
                }),
            }))
        }
        "/v1/first-party/bridge/attachments/get" => {
            let input: BridgeAttachmentGetRequest = parse(body)?;
            ensure_binding(&input.binding, auth)?;
            let scope = scope_from_binding(&auth.binding)?;
            let integration_id = integration_id_from_str(&input.integration_id)?;
            let Some(integration_id) = crate::bridge_supervisor::resolve_personal_integration(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            else {
                return Err(StatusCode::FORBIDDEN);
            };
            let ext_conv_id = {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(&input.external_conversation_id_b64)
                    .map_err(|_| StatusCode::BAD_REQUEST)?
            };
            let attachment_id = ucr_model::AttachmentId::from_opaque(
                OpaqueId::new(input.attachment_id).map_err(|_| StatusCode::BAD_REQUEST)?,
            );
            let payload = crate::bridge_supervisor::read_personal_dialog_attachment(
                state.store.as_ref(),
                &scope,
                &owner,
                &integration_id,
                &ext_conv_id,
                &attachment_id,
            )
            .map_err(|_| StatusCode::FORBIDDEN)?;
            let data_b64 = {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(&payload.data)
            };
            Ok(json!({
                "attachmentId": attachment_id.as_opaque().as_str(),
                "mediaType": payload.media_type,
                "fileName": payload.file_name,
                "sizeBytes": payload.data.len(),
                "dataB64": data_b64,
                "external": true,
                "e2ee": false,
            }))
        }
        _ => Err(StatusCode::NOT_FOUND),
    }
}
