use std::{fs, path::PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|path| path.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).expect("architecture source")
}

fn assert_shared_ice_turn_configuration(provider: &str) {
    assert!(provider.contains("fn live_webrtc_ice_configuration("));
    assert!(provider.contains("ice_transport_policy: match config.ice_transport_policy"));
    assert!(provider.contains("let engine_config = live_webrtc_ice_configuration(config);"));
    assert!(provider.contains(".set_configuration(live_webrtc_ice_configuration(config))"));
}

fn assert_publisher_quota_boundary(realtime_service: &str, runtime: &str) {
    assert!(realtime_service.contains("claim_universal_publisher_quota"));
    assert!(realtime_service.contains("claim_publisher_slot"));
    assert!(realtime_service.contains("BandwidthQuotaSink"));
    assert!(realtime_service.contains("universal_bandwidth_quota"));
    assert!(realtime_service.contains("encode_sfu_forward_envelope"));
    assert!(realtime_service.contains("charge_aggregate_bandwidth"));
    assert!(runtime.contains("forward_authenticated_e2ee_media"));
}

#[test]
fn webrtc_provider_boundary_is_universal_ephemeral_and_truthful() {
    let workspace = read("Cargo.toml");
    let model = read("crates/ucr-model/src/webrtc.rs");
    let protocol = read("crates/ucr-protocol/src/webrtc.rs");
    let provider = read("crates/ucr-webrtc/src/lib.rs");
    let e2ee_bridge = read("crates/ucr-webrtc/src/e2ee_bridge.rs");
    let realtime_proto = read("proto/ucr/v1/realtime.proto");
    let realtime_service = read("crates/ucr-api-grpc/src/realtime_service.rs");
    let runtime = read("crates/ucr-runtime/src/lib.rs");
    let runtime_main = read("crates/ucr-runtime/src/main.rs");
    let browser = read("crates/ucr-realtime-web/static/client.html");
    let realtime_spec = read("spec/realtime.md");
    let typescript_e2ee = read("sdk/typescript/src/webrtc_e2ee.ts");

    assert!(workspace.contains("\"crates/ucr-webrtc\""));
    assert!(model.contains("pub struct IceServerConfig"));
    assert!(model.contains("field(\"has_credential\""));
    assert!(protocol.contains("WEBRTC_BROWSER_CAPABILITY"));
    assert!(protocol.contains("WEBRTC_ICE_CAPABILITY"));
    assert!(protocol.contains("WEBRTC_TURN_CAPABILITY"));
    assert!(protocol.contains("CapabilityMaturity::Prepared"));
    assert!(provider.contains("pub trait WebRtcProvider"));
    assert!(provider.contains("pub struct PreparedWebRtcProvider"));
    assert!(provider.contains("Err(WebRtcProviderError::TemporarilyUnavailable)"));
    assert!(provider.contains("pub struct TurnRestCredentialIssuer"));
    assert!(provider.contains("pub struct LiveWebRtcProvider"));
    assert!(provider.contains("LIVE_WEBRTC_COMMAND_QUEUE_CAPACITY"));
    assert!(provider.contains("LIVE_WEBRTC_MAX_SESSIONS"));
    assert!(provider.contains("deadline: Instant"));
    assert!(provider.contains("command_expired(deadline)"));
    assert!(provider.contains("shutdown: Arc<AtomicBool>"));
    assert!(provider.contains("shutdown.store(true, Ordering::Release)"));
    assert!(provider.contains("api.new_peer_connection(engine_config)"));
    assert!(provider.contains("add_transceiver_from_kind(RTPCodecType::Audio, None)"));
    assert!(provider.contains("add_transceiver_from_kind(RTPCodecType::Video, None)"));
    assert!(provider.contains("gathering_complete_promise()"));
    assert!(provider.contains("add_ice_candidate(RTCIceCandidateInit"));
    assert!(provider.contains("restart_ice()"));
    assert!(provider.contains("restart_live_peer_connection"));
    assert_shared_ice_turn_configuration(&provider);
    assert!(provider.contains("TurnRestSecret([u8; 32])"));
    assert!(provider.contains("ZeroizeOnDrop"));
    assert!(provider.contains("MessageDigest::sha1()"));
    assert!(provider.contains("STANDARD.encode(mac)"));
    assert!(provider.contains("MAX_TURN_CREDENTIAL_TTL_SECONDS"));
    assert!(provider.contains("pub struct WebRtcSessionConfigFactory"));
    assert!(provider.contains("session_config_until"));
    assert!(provider.contains("session_expires_at_unix_seconds"));
    assert!(realtime_proto.contains("rpc StartWebRtc"));
    assert!(realtime_proto.contains("rpc SetWebRtcRemoteDescription"));
    assert!(realtime_proto.contains("rpc AddWebRtcIceCandidate"));
    assert!(realtime_proto.contains("rpc RestartWebRtc"));
    assert!(realtime_proto.contains("rpc CloseWebRtc"));
    assert!(realtime_service.contains("authenticated_webrtc_claims"));
    assert!(realtime_service.contains("spawn_blocking"));
    assert!(runtime.contains("LiveWebRtcProvider::with_e2ee_ingress"));
    assert!(runtime.contains("run_webrtc_e2ee_bridge"));
    assert_publisher_quota_boundary(&realtime_service, &runtime);
    assert!(runtime.contains("spawn_blocking"));
    assert!(e2ee_bridge.contains("WEBRTC_E2EE_DATA_CHANNEL_LABEL"));
    assert!(e2ee_bridge.contains("ucr.e2ee.media.v1"));
    assert!(e2ee_bridge.contains("MAX_WEBRTC_E2EE_DATA_MESSAGE_BYTES"));
    assert!(e2ee_bridge.contains("WebRtcE2eeReassembler"));
    assert!(!e2ee_bridge.contains("exporter_secret"));
    assert!(!e2ee_bridge.contains("plaintext"));
    assert!(runtime.contains("GrpcRealtimeService::with_webrtc"));
    assert!(runtime_main.contains("UCR_WEBRTC_STUN_URLS"));
    assert!(runtime_main.contains("UCR_WEBRTC_TURN_URLS"));
    assert!(runtime_main.contains("UCR_WEBRTC_TURN_SECRET_HEX"));
    assert!(browser.contains("navigator.mediaDevices.getUserMedia"));
    assert!(browser.contains("new RTCPeerConnection"));
    assert!(browser.contains("pc.ondatachannel"));
    assert!(browser.contains("ucr.e2ee.media.v1"));
    assert!(browser.contains("window.ucrE2eeEndpoint"));
    assert!(browser.contains("sendE2eeEnvelope"));
    assert!(browser.contains("receiveE2eeChunk"));
    assert!(!browser.contains("pc.addTrack("));
    assert!(browser.contains("Unexpected RTP track rejected"));
    assert!(typescript_e2ee.contains("export class UcrWebRtcE2eeTransport"));
    assert!(typescript_e2ee.contains("ucr.e2ee.media.v1"));
    assert!(typescript_e2ee.contains("encrypted media envelope exceeds transport bounds"));
    assert!(!typescript_e2ee.contains("CryptoKey"));
    assert!(!typescript_e2ee.contains("exporter_secret"));
    assert!(browser.contains("/v1/realtime/webrtc/start"));
    assert!(browser.contains("/v1/realtime/webrtc/remote-description"));
    assert!(browser.contains("/v1/realtime/webrtc/ice"));
    assert!(browser.contains("/v1/realtime/webrtc/restart"));
    assert!(browser.contains("async function restartIce()"));
    assert!(browser.contains("async function recoverWebRtc()"));
    assert!(browser.contains("/v1/realtime/webrtc/close"));
    assert!(!browser.contains("UCR_WEBRTC_TURN_SECRET"));
    assert!(provider.contains(".field(\"username\", &\"<redacted>\")"));
    assert!(!provider.contains(".field(\"username\", &self.username)"));
    assert!(!provider.contains("UniversalConferenceStore"));
    assert!(!provider.contains("CallStore"));
    assert!(realtime_spec.contains("PreparedWebRtcProvider"));
    assert!(realtime_spec.contains("LiveWebRtcProvider"));
    assert!(realtime_spec.contains("bounded worker"));
    assert!(realtime_spec.contains("Cache-Control: no-store"));
    assert!(realtime_spec.contains("UCR_WEBRTC_RELAY_ONLY"));
    assert!(realtime_spec.contains("does not end the canonical Call"));
}

#[test]
fn browser_media_policy_is_server_projected_and_coexists_with_admission() {
    let realtime_proto = read("proto/ucr/v1/realtime.proto");
    let realtime_service = read("crates/ucr-api-grpc/src/realtime_service.rs");
    let browser = read("crates/ucr-realtime-web/static/client.html");

    assert!(realtime_proto.contains("message RealtimeMediaPolicy"));
    assert!(realtime_proto.contains("RealtimeAdmissionState admission_state = 8;"));
    assert!(realtime_proto.contains("optional RealtimeMediaPolicy media_policy = 9;"));
    assert!(realtime_proto.contains("RealtimeAdmissionState admission_state = 3;"));
    assert!(realtime_proto.contains("optional RealtimeMediaPolicy media_policy = 4;"));
    assert!(realtime_service.contains("effective_universal_media_policy"));
    assert!(realtime_service.contains("publish_audio_allowed"));
    assert!(realtime_service.contains("publish_camera_allowed"));
    assert!(realtime_service.contains("screen_share_allowed"));
    assert!(realtime_service.contains("require_accepted_conference_participant(&claims)"));
    assert!(browser.contains("applyMediaPolicy"));
    assert!(browser.contains("policyAllows(\"audio\")"));
    assert!(browser.contains("policyAllows(\"camera\")"));
    assert!(browser.contains("policyAllows(\"screen\")"));
    assert!(browser.contains("mediaActive&&policyAllows"));
    assert!(browser.contains("Viewing mode does not request camera or microphone access."));
    assert!(browser.contains("Conference access ended by host or server policy."));
}

#[test]
fn browser_screen_sharing_stays_endpoint_only_and_privacy_first() {
    let browser = read("crates/ucr-realtime-web/static/client.html");
    let realtime_spec = read("spec/realtime.md");

    assert!(browser.contains("navigator.mediaDevices.getDisplayMedia"));
    assert!(browser.contains("screen-toggle"));
    assert!(browser.contains("screenStream"));
    assert!(browser.contains("screenShareBusy"));
    assert!(browser.contains("updateSources"));
    assert!(browser.contains("e2eeChannel.readyState!==\"open\""));
    assert!(browser.contains("track.addEventListener(\"ended\""));
    assert!(browser.contains("if(screenStream){"));
    assert!(browser.contains("current.getTracks().forEach(track=>track.stop())"));

    let leave = browser
        .split_once("async function leave(){")
        .expect("leave function")
        .1
        .split_once("function scheduleWaitingRoom(){")
        .expect("leave function close")
        .0;
    let local_screen_stop = leave
        .find("screenStream.getTracks().forEach(track=>track.stop())")
        .expect("leave stops local screen capture");
    let server_close = leave
        .find("closeServerPeer(false,leavingOfferId,leavingClaims,leavingToken)")
        .expect("leave requests server peer close");
    assert!(local_screen_stop < server_close);

    assert!(!browser.contains("pc.addTrack("));
    assert!(realtime_spec.contains("endpoint-only screen capture"));
    assert!(realtime_spec.contains("getDisplayMedia"));
}

#[test]
fn webrtc_e2ee_uses_protocol_owned_sfu_wire_codec() {
    let sfu_protocol = read("crates/ucr-protocol/src/sfu.rs");
    let e2ee_bridge = read("crates/ucr-webrtc/src/e2ee_bridge.rs");
    let typescript_e2ee = read("sdk/typescript/src/webrtc_e2ee.ts");
    let typescript_sfu_wire = read("sdk/typescript/src/sfu_forward_wire.ts");
    let conformance_workflow = read(".github/workflows/conformance.yml");

    assert!(sfu_protocol.contains("SFU_FORWARD_WIRE_MAGIC"));
    assert!(sfu_protocol.contains("encode_sfu_forward_envelope"));
    assert!(sfu_protocol.contains("decode_sfu_forward_envelope"));
    assert!(sfu_protocol.contains("WIRE_V1_VECTOR_HEX"));
    assert!(sfu_protocol.contains("WIRE_V2_SCREEN_SHARE_VECTOR_HEX"));
    assert!(sfu_protocol.contains("SFU_FORWARD_WIRE_V1"));
    assert!(sfu_protocol.contains("SFU_FORWARD_WIRE_VERSION: u8 = 2"));
    assert!(e2ee_bridge.contains("encode_sfu_forward_envelope"));
    assert!(e2ee_bridge.contains("decode_sfu_forward_envelope"));
    assert!(!e2ee_bridge.contains("UCRE2EE1"));
    assert!(typescript_e2ee.contains("sendCanonicalEnvelope"));
    assert!(typescript_sfu_wire.contains("SFU_FORWARD_WIRE_MAGIC"));
    assert!(typescript_sfu_wire.contains("encodeSfuForwardEnvelopeWire"));
    assert!(typescript_sfu_wire.contains("decodeSfuForwardEnvelopeWire"));
    assert!(typescript_sfu_wire.contains("videoSourceKind"));
    assert!(typescript_sfu_wire.contains("\"screen_share\""));
    assert!(conformance_workflow.contains("sfu_forward_wire_conformance.ts"));
}

#[test]
fn cross_device_call_path_keeps_mobile_recovery_and_ice_diagnostics() {
    let browser = read("crates/ucr-realtime-web/static/client.html");
    let launcher = read("scripts/windows/start-local-first-party-https.ps1");
    let remote = read("scripts/windows/start-remote-device-test.ps1");
    let android = read("docs/testing/android-cellular-remote-call.md");
    let media = read("sdk/typescript/src/browser_webcodecs_media.ts");
    let cascade = read("sdk/typescript/src/ice_cascade.ts");

    // Legacy conference grace stays opt-in; joined Direct Calls suspend capture.
    assert!(browser.contains("function ucrSoftNetworkRecoveryEnabled()"));
    assert!(browser.contains("localStorage.getItem(\"ucrSoftNetworkRecovery\")===\"1\""));
    assert!(browser.contains("beginSoftNetworkGrace"));
    assert!(browser.contains("if(suspendDirectNetworkMedia(generation))return;"));
    assert!(browser.contains("Network unavailable; capture stopped until fresh authorization."));
    assert!(browser.contains("resumeRoomAudio(window.ucrLocalRoomAudioContext)"));
    assert!(browser.contains("facingMode:{ideal:\"user\"}"));
    assert!(browser.contains("ucrMobileCaptureHost"));
    assert!(browser.contains("id=\"remote-video\" autoplay muted playsinline webkit-playsinline"));
    assert!(browser.contains("ICE failed with only host candidates"));
    assert!(browser.contains("Carrier/symmetric NAT often needs TURN"));

    assert!(launcher.contains("[string]$TurnUrls = ''"));
    assert!(launcher.contains("[string]$StunUrls = ''"));
    assert!(launcher.contains("turns:host:443?transport=tcp"));
    assert!(remote.contains("cascade must include at least one turns:"));
    assert!(android.contains("ICE / TURN cascade for phone"));

    assert!(media.contains("VIDEO_CODEC_H264_BASELINE_31"));
    assert!(media.contains("avc1.42001f"));
    assert!(media.contains("context.state === \"suspended\""));
    assert!(cascade.contains("ucrRecommendedTurnCascade"));
    assert!(cascade.contains("turns:${host}:${turnsPort}?transport=tcp"));
    let start = read("crates/ucr-realtime-web/static/start.js");
    assert!(start.contains("const requestOf=()=>({callId,expectedRevision:live.call.revision})"));
    assert!(start.contains("schema:\"ucr-session-diagnostics-v2\""));
    assert!(start.contains("mls_prepare"));
    assert!(browser.contains("ucrSessionMediaDiagnostics"));
    assert!(browser.contains("localCandidateType"));
}

#[test]
fn cross_device_call_survives_congestion_and_keeps_rejoin() {
    let browser = read("crates/ucr-realtime-web/static/client.html");
    let adapter = read("sdk/typescript/src/portable_endpoint_media.ts");

    // ICE: distinguish "start not reached" from "start returned empty servers".
    assert!(browser.contains("let ucrOfferedIceKinds=\"pending\""));
    assert!(browser.contains("function ucrResolvedIceServerKinds(pc)"));
    assert!(browser.contains("offeredIceServerKinds:ucrOfferedIceKinds||\"pending\""));
    assert!(browser.contains("lastFailure:ucrLastFailure"));
    assert!(browser.contains("ucrOfferedIceKinds=ucrIceServerKinds(offer.ice_servers||[])"));

    // Failed Join / Access ended must not retire a still-valid grant.
    assert!(browser.contains("leave({retireGrant:false})"));
    assert!(browser.contains("const retireGrant=!(options&&options.retireGrant===false)"));
    // Explicit Leave must retire authority even before media becomes active.
    let leave = browser
        .split_once("async function leave(){")
        .expect("leave owner")
        .1;
    let retire = leave
        .find("if(retireGrant){\n    signedGrantRetired=true;")
        .expect("explicit Leave retires signed authority");
    let fence = leave
        .find("sessionActive=false;")
        .expect("local authority fence");
    assert!(retire < fence);
    assert!(leave.contains("const leavingToken=token;"));
    assert!(leave.contains("closeServerPeer(false,leavingOfferId,leavingClaims,leavingToken)"));
    assert!(browser.contains("signedGrantRetired=true;"));
    assert!(browser.contains("if(isFirstPartyDirectCall){"));
    assert!(browser.contains("await hangupFirstPartyDirectCall(directCallId);"));
    assert!(browser.contains("else if(wasActive&&leavingClaims&&leavingSequence>0){"));
    let leave_start = browser.find("async function leave(){");
    let leave_fence = leave_start.and_then(|start| {
        browser[start..]
            .find("if(leaveGeneration!==sessionLifecycleGeneration)return;")
            .map(|offset| start + offset)
    });
    let leave_finalize = leave_start.and_then(|start| {
        browser[start..]
            .find("ui.privacyMode.disabled=false;")
            .map(|offset| start + offset)
    });
    assert!(
        leave_fence.is_some_and(|fence| leave_finalize.is_some_and(|finalize| fence < finalize)),
        "late remote Leave must not finalize a replacement Join's browser state"
    );
    // A denied close is NOT proof that the old peer was retired.
    // Preserve distinct revoked and missing-offer outcomes for canonical cleanup.
    assert!(browser.contains("const denied=[401,403].includes(error?.status)"));
    assert!(
        browser.contains(r"const missing=error?.status===404||/\b404\b|not_found|offer_not_found")
    );
    assert!(browser.contains("canonical provider cleanup required"));
    assert!(browser.contains("ucrJoinFailureMessage"));

    // Congestion is backpressure, not conference suicide.
    assert!(browser.contains("window.ucrEndpointMediaCongestion"));
    assert!(browser.contains("MEDIA_TRANSPORT_CONGESTION"));
    assert!(browser.contains("MEDIA_REPLAY_REJECTED"));
    assert!(browser.contains("function detachE2eeChannel(){"));
    assert!(browser.contains("teardownPeer({keepAdapter:true})"));
    assert!(browser.contains("ucrConferenceMediaActive"));
    assert!(adapter.contains("ucrEndpointMediaCongestion"));
    assert!(adapter.contains("UCR_TRANSPORT_QUEUE_CONGESTED"));
    assert!(adapter.contains("UCR_TRANSPORT_CHANNEL_CLOSED"));
    assert!(adapter.contains("UCR_MEDIA_REPLAY_WINDOW"));
    assert!(adapter.contains(r#"transportCode === "UCR_TRANSPORT_QUEUE_CONGESTED""#));

    // Series C still checks accepted-first-party auto-Join; only resumes AudioContext.
    assert!(browser.contains(r#"sessionStorage.getItem("ucrFirstPartyDirectCall")"#));
    assert!(browser.contains("claims.call_id.startsWith(\"fp-m-\")"));
    assert!(browser.contains("resumeRoomAudio(window.ucrLocalRoomAudioContext)"));
    let start = read("crates/ucr-realtime-web/static/start.js");
    assert!(start.contains("ucrConferenceMediaActive"));
    assert!(start.contains("Защищённый звонок уже открыт на экране конференции."));
}
