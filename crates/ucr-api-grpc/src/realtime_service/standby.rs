//! Supplemental native transport control using the existing authenticated Join
//! and the same call-scoped lifecycle fence as Start/Restart/Leave. No second
//! session, grant, key or placement owner is introduced.
use super::{
    Arc, AuthorizationEvaluator, CallStore, CanonicalError, CanonicalErrorCode,
    ConferenceJoinGrantStore, DeviceLifecycleStore, EventJournalStore, GroupMessageStore,
    GrpcRealtimeService, IdentityDeviceLookupStore, PrincipalIdentityBindingStore, RecordingStore,
    Request, ServiceQuotaStore, SessionId, TrustedSigningKeyResolver, TrustedSigningKeyStore,
    UniversalConferenceStore, WebRtcIceCandidate, WebRtcProvider, WebRtcProviderError,
    WebRtcSdpType, WebRtcSessionDescription, acknowledgement_for, decode_bearer_token,
    decode_realtime_lookup_fields, decode_webrtc_description, pb, pb_acknowledgement,
    pb_webrtc_description, pb_webrtc_ice_server, run_webrtc_lifecycle_operation_with_recheck,
    valid_webrtc_offer_id, webrtc_config_for_authenticated_claims,
};
use pb::realtime_standby_web_rtc_request::Operation;
use pb::realtime_standby_web_rtc_response::Result as StandbyResult;
use ucr_webrtc::{WebRtcMediaTransport, WebRtcSessionConfig};

struct ExactStandbyOperation {
    active: String,
    standby: Option<String>,
    operation: ValidatedOperation,
}

enum ValidatedOperation {
    Prepare,
    Answer(WebRtcSessionDescription),
    Ice(WebRtcIceCandidate),
    Promote,
    Abort,
}

fn invalid() -> CanonicalError {
    CanonicalError::new(CanonicalErrorCode::InvalidArgument)
}

fn validate_operation(
    session: &SessionId,
    active: String,
    standby: Option<String>,
    operation: Option<Operation>,
) -> Result<ExactStandbyOperation, CanonicalError> {
    let operation = operation.ok_or_else(invalid)?;
    if !valid_webrtc_offer_id(&active) {
        return Err(invalid());
    }
    match &operation {
        Operation::Prepare(_) if standby.is_some() => return Err(invalid()),
        Operation::Prepare(_) => (),
        _ if standby
            .as_ref()
            .is_none_or(|id| id == &active || !valid_webrtc_offer_id(id)) =>
        {
            return Err(invalid());
        }
        _ => (),
    }
    let operation = match operation {
        Operation::Prepare(_) => ValidatedOperation::Prepare,
        Operation::Answer(description) => {
            let (sdp_type, sdp) = decode_webrtc_description(description)?;
            if sdp_type != WebRtcSdpType::Answer {
                return Err(invalid());
            }
            ValidatedOperation::Answer(WebRtcSessionDescription {
                session_id: session.clone(),
                sdp_type,
                sdp,
            })
        }
        Operation::Ice(ice) => ValidatedOperation::Ice(WebRtcIceCandidate {
            session_id: session.clone(),
            candidate: ice.candidate,
            sdp_mid: ice.sdp_mid,
            sdp_mline_index: ice
                .sdp_mline_index
                .map(u16::try_from)
                .transpose()
                .map_err(|_| invalid())?,
        }),
        Operation::Promote(_) => ValidatedOperation::Promote,
        Operation::Abort(_) => ValidatedOperation::Abort,
    };
    Ok(ExactStandbyOperation {
        active,
        standby,
        operation,
    })
}

impl ExactStandbyOperation {
    fn execute(
        self,
        provider: &dyn WebRtcProvider,
        session: &SessionId,
        prepare_config: Option<WebRtcSessionConfig>,
    ) -> Result<StandbyResult, WebRtcProviderError> {
        if matches!(&self.operation, ValidatedOperation::Prepare) {
            let config = prepare_config.ok_or(WebRtcProviderError::SessionUnavailable)?;
            if config.media_transport != WebRtcMediaTransport::NativeRtp {
                return Err(WebRtcProviderError::SessionUnavailable);
            }
            let description = provider.prepare_standby_session(&config, &self.active)?;
            return Ok(StandbyResult::Offer(pb::RealtimeWebRtcOffer {
                offer_id: Some(ucr_webrtc::webrtc_offer_id(&description.sdp)),
                description: Some(pb_webrtc_description(&description)),
                ice_servers: config
                    .ice_servers
                    .iter()
                    .map(pb_webrtc_ice_server)
                    .collect(),
            }));
        }
        let standby = self
            .standby
            .as_deref()
            .ok_or(WebRtcProviderError::SessionUnavailable)?;
        match self.operation {
            ValidatedOperation::Answer(description) => {
                provider.answer_standby_session(&description, &self.active, standby)?
            }
            ValidatedOperation::Ice(candidate) => {
                provider.add_standby_candidate(&candidate, &self.active, standby)?
            }
            ValidatedOperation::Promote => {
                provider.promote_standby_session(session, &self.active, standby)?
            }
            ValidatedOperation::Abort => {
                provider.abort_standby_session(session, &self.active, standby)?
            }
            ValidatedOperation::Prepare => return Err(WebRtcProviderError::SessionUnavailable),
        }
        Ok(StandbyResult::Acknowledgement(pb_acknowledgement(
            acknowledgement_for(session.as_opaque().clone()),
        )))
    }
}

impl<C, A, S> GrpcRealtimeService<C, A, S>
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
    pub(super) async fn run_standby_operation(
        &self,
        request: Request<pb::RealtimeStandbyWebRtcRequest>,
    ) -> Result<StandbyResult, CanonicalError> {
        let token = decode_bearer_token(request.metadata())?;
        let body = request.into_inner();
        let lookup = decode_realtime_lookup_fields(body.scope, body.call_id, body.session_id);
        let guard = self.sfu_placement_transition_guard_for(&lookup).await;
        let (scope, call_id, session_id) = lookup?;
        let claims = self.authenticated_webrtc_claims(&token, &scope, &call_id, &session_id)?;
        if !claims.uses_joined_connection_lifetime() {
            return Err(CanonicalError::new(CanonicalErrorCode::PermissionDenied));
        }
        let operation = validate_operation(
            &session_id,
            body.active_offer_id,
            body.standby_offer_id,
            body.operation,
        )?;
        let prepare_config = if matches!(&operation.operation, ValidatedOperation::Prepare) {
            let now_seconds = u64::try_from(self.now()?.div_euclid(1_000))
                .map_err(|_| CanonicalError::new(CanonicalErrorCode::Internal))?;
            Some(webrtc_config_for_authenticated_claims(
                &self.webrtc_config,
                &claims,
                now_seconds,
                ucr_webrtc::rtp_media_transport_enabled_from_env(),
            )?)
        } else {
            None
        };
        let provider = Arc::clone(&self.webrtc_provider);
        let validation_service = (*self).clone();
        run_webrtc_lifecycle_operation_with_recheck(
            guard,
            move || operation.execute(provider.as_ref(), &session_id, prepare_config),
            move || validation_service.require_post_provider_webrtc_authority(&token, &claims),
        )
        .await
    }
}

#[cfg(test)]
mod tests;
