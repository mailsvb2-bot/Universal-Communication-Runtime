//! HTTP bridge for the canonical authenticated standby transport RPC. It does
//! not own a peer, Join, grant, media key or recovery decision.
use super::{
    AppState, Deserialize, GrpcRequest, HttpResponse, SessionRequest, StatusCode, api_error,
    api_ok, attach_bearer, client, decode_json, grpc_error, pb, pb_id, pb_scope,
    valid_ice_candidate, valid_sdp, webrtc_error, webrtc_offer_response,
};

#[derive(Debug, Deserialize)]
struct StandbyRequest {
    #[serde(flatten)]
    session: SessionRequest,
    active_offer_id: String,
    standby_offer_id: Option<String>,
    #[serde(flatten)]
    operation: StandbyOperation,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum StandbyOperation {
    Prepare,
    Answer {
        sdp: String,
    },
    Ice {
        candidate: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    Promote,
    Abort,
}

impl StandbyRequest {
    fn into_rpc(self) -> Result<pb::RealtimeStandbyWebRtcRequest, &'static str> {
        use pb::realtime_standby_web_rtc_request::Operation;
        let operation = match self.operation {
            StandbyOperation::Prepare => Operation::Prepare(pb::WebRtcStandbyMarker {}),
            StandbyOperation::Answer { sdp } if valid_sdp(&sdp) => {
                Operation::Answer(pb::WebRtcDescription {
                    sdp_type: pb::WebRtcSdpType::Answer as i32,
                    sdp,
                })
            }
            StandbyOperation::Ice {
                candidate,
                sdp_mid,
                sdp_mline_index,
            } if valid_ice_candidate(&candidate, sdp_mid.as_deref()) => {
                Operation::Ice(pb::WebRtcStandbyIceCandidate {
                    candidate,
                    sdp_mid,
                    sdp_mline_index,
                })
            }
            StandbyOperation::Promote => Operation::Promote(pb::WebRtcStandbyMarker {}),
            StandbyOperation::Abort => Operation::Abort(pb::WebRtcStandbyMarker {}),
            _ => return Err("WebRTC standby signalling exceeds bounds or has invalid content"),
        };
        Ok(pb::RealtimeStandbyWebRtcRequest {
            scope: Some(pb_scope(&self.session)),
            call_id: Some(pb_id(&self.session.call)),
            session_id: Some(pb_id(&self.session.session)),
            active_offer_id: self.active_offer_id,
            standby_offer_id: self.standby_offer_id,
            operation: Some(operation),
        })
    }
}

pub(super) async fn handle(state: &AppState, token: &str, body: &[u8]) -> HttpResponse {
    let input = match decode_json::<StandbyRequest>(body) {
        Ok(input) => input,
        Err(error) => return error.into_response(),
    };
    let rpc = match input.into_rpc() {
        Ok(rpc) => rpc,
        Err(message) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_webrtc_standby", message);
        }
    };
    let mut request = GrpcRequest::new(rpc);
    if let Err(error) = attach_bearer(&mut request, token) {
        return error.into_response();
    }
    let mut upstream = client(state);
    use pb::realtime_standby_web_rtc_response::Result as StandbyResult;
    match upstream.standby_web_rtc(request).await {
        Ok(response) => match response.into_inner().result {
            Some(StandbyResult::Offer(offer)) => webrtc_offer_response(
                "webrtc_standby_prepared",
                "Standby transport offer ready",
                offer,
            ),
            Some(StandbyResult::Acknowledgement(_)) => api_ok(
                "webrtc_standby_acknowledged",
                "Standby transport operation accepted",
                None,
                None,
                None,
            ),
            Some(StandbyResult::Error(error)) => webrtc_error(
                &error,
                "webrtc_standby_rejected",
                "WebRTC standby transport rejected",
            ),
            None => api_error(
                StatusCode::BAD_GATEWAY,
                "invalid_webrtc_response",
                "realtime upstream returned an invalid WebRTC response",
            ),
        },
        Err(status) => grpc_error(&status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn standby_http_preserves_exact_offers_and_bounds_sdp() {
        let request = br#"{"tenant_id":"t","call_id":"c","session_id":"s","active_offer_id":"prior","standby_offer_id":"replacement","operation":"promote"}"#;
        let rpc = decode_json::<StandbyRequest>(request)
            .unwrap()
            .into_rpc()
            .unwrap();
        assert_eq!(rpc.active_offer_id, "prior");
        assert_eq!(rpc.standby_offer_id.as_deref(), Some("replacement"));
        assert!(matches!(
            rpc.operation,
            Some(pb::realtime_standby_web_rtc_request::Operation::Promote(_))
        ));
        let invalid = br#"{"tenant_id":"t","call_id":"c","session_id":"s","active_offer_id":"prior","standby_offer_id":"replacement","operation":"answer","sdp":""}"#;
        assert!(
            decode_json::<StandbyRequest>(invalid)
                .unwrap()
                .into_rpc()
                .is_err()
        );
    }
}
