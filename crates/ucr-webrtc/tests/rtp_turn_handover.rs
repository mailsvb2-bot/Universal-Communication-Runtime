//! Opt-in local integration probe. The child owns two synthetic browser
//! endpoints and disposable TURN allocations. Only signalling crosses stdio.
#![cfg(feature = "experimental-native-rtp")]

use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use ucr_model::{
    IceCredentialType, IceServerConfig, IceTransportPolicy, OpaqueId, SessionId,
    WebRtcIceCandidate, WebRtcSdpType, WebRtcSessionDescription,
};
use ucr_webrtc::{
    LiveWebRtcProvider, RTP_ROUTE_REFRESH, WebRtcProvider, WebRtcProviderError,
    WebRtcSessionConfig, rtp_forward_counters, rtp_media_transport_enabled_from_env,
    set_rtp_routes, webrtc_offer_id,
};

fn session(side: u64) -> SessionId {
    assert!(side < 2);
    SessionId::from_opaque(OpaqueId::new(format!("handover-test-{side}")).unwrap())
}

fn signal(provider: &LiveWebRtcProvider, request: &Value) -> Result<Value, WebRtcProviderError> {
    let session_id = session(request["side"].as_u64().unwrap());
    let payload = &request["payload"];
    let offer_id = payload["offer_id"].as_str().unwrap_or_default();
    let op = request["op"].as_str().unwrap();
    match op {
        "start" | "restart" | "standby" if op != "standby" || payload["operation"] == "prepare" => {
            let port = u16::try_from(request["port"].as_u64().unwrap()).unwrap();
            let config = WebRtcSessionConfig {
                session_id: session_id.clone(),
                ice_servers: vec![IceServerConfig {
                    urls: vec![format!("turn:127.0.0.1:{port}?transport=udp")],
                    username: Some("test".into()),
                    credential: Some(request["credential"].as_str().unwrap().to_owned()),
                    credential_type: IceCredentialType::Password,
                }],
                ice_transport_policy: IceTransportPolicy::RelayOnly,
                media_transport: ucr_webrtc::WebRtcMediaTransport::NativeRtp,
            };
            let offer = match op {
                "start" => provider.create_session(&config)?,
                "restart" => provider.restart_session_if_offer_matches(&config, offer_id)?,
                "standby" => provider.prepare_standby_session(
                    &config,
                    payload["active_offer_id"].as_str().unwrap(),
                )?,
                _ => unreachable!(),
            };
            let id = webrtc_offer_id(&offer.sdp);
            if op == "standby" {
                assert_ne!(provider.session_offer_id(&session_id)?, id);
                return Ok(
                    json!({"ok":true,"code":"webrtc_standby_prepared","offer_id":id,"sdp":offer.sdp,"sdp_type":"offer"}),
                );
            }
            assert_eq!(provider.session_offer_id(&session_id)?, id);
            #[cfg(feature = "field-trace")]
            ucr_webrtc::trace_fixture_link(&session_id, request["side"].as_u64().unwrap());
            Ok(json!({"offer_id":id, "sdp":offer.sdp, "sdp_type":"offer"}))
        }
        "remote-description" => {
            let answer = WebRtcSessionDescription {
                session_id,
                sdp_type: WebRtcSdpType::Answer,
                sdp: payload["sdp"].as_str().unwrap().to_owned(),
            };
            provider.set_remote_description_if_offer_matches(&answer, offer_id)?;
            Ok(json!({}))
        }
        "ice" => {
            let candidate = WebRtcIceCandidate {
                session_id,
                candidate: payload["candidate"].as_str().unwrap().to_owned(),
                sdp_mid: payload["sdp_mid"].as_str().map(str::to_owned),
                sdp_mline_index: payload["sdp_mline_index"]
                    .as_u64()
                    .map(|n| u16::try_from(n).unwrap()),
            };
            provider.add_remote_candidate_if_offer_matches(&candidate, offer_id)?;
            Ok(json!({}))
        }
        "standby" => {
            let active = payload["active_offer_id"].as_str().unwrap();
            let standby = payload["standby_offer_id"].as_str().unwrap();
            match payload["operation"].as_str().unwrap() {
                "answer" => provider.answer_standby_session(
                    &WebRtcSessionDescription {
                        session_id,
                        sdp_type: WebRtcSdpType::Answer,
                        sdp: payload["sdp"].as_str().unwrap().to_owned(),
                    },
                    active,
                    standby,
                )?,
                "ice" => provider.add_standby_candidate(
                    &WebRtcIceCandidate {
                        session_id,
                        candidate: payload["candidate"].as_str().unwrap().to_owned(),
                        sdp_mid: payload["sdp_mid"].as_str().map(str::to_owned),
                        sdp_mline_index: payload["sdp_mline_index"]
                            .as_u64()
                            .map(|n| u16::try_from(n).unwrap()),
                    },
                    active,
                    standby,
                )?,
                "promote" => {
                    provider.promote_standby_session(&session_id, active, standby)?;
                    assert_eq!(provider.session_offer_id(&session_id)?, standby);
                    #[cfg(feature = "field-trace")]
                    ucr_webrtc::trace_fixture_link(&session_id, request["side"].as_u64().unwrap());
                }
                "abort" => provider.abort_standby_session(&session_id, active, standby)?,
                _ => panic!("unexpected standby fixture operation"),
            }
            Ok(json!({"ok":true,"code":"webrtc_standby_acknowledged"}))
        }
        // Fixture-only diagnostic marker, on the same clock as SFU packets.
        #[cfg(feature = "field-trace")]
        "fixture-phase" => {
            let turn = payload["turn"].as_u64().unwrap();
            let phase = payload["phase"].as_u64().unwrap();
            assert!(turn <= 3 && phase <= 2);
            ucr_webrtc::trace_fixture_phase(turn, phase);
            Ok(json!({}))
        }
        // This is a private test subprocess operation, never an HTTP route.
        "fixture-counters" => Ok(json!({"rtp": format!("{:?}", rtp_forward_counters())})),
        "close" => {
            provider.close_session_if_offer_matches(&session_id, offer_id)?;
            Ok(json!({}))
        }
        _ => panic!("unexpected handover probe operation"),
    }
}

#[test]
#[ignore = "requires local Chromium, Python Playwright, coturn and built browser bundles"]
fn two_chromium_clients_survive_turn_handover() {
    assert!(
        rtp_media_transport_enabled_from_env(),
        "set UCR_MEDIA_TRANSPORT=rtp"
    );
    // Diagnostic recording is separately opted into on this disposable
    // fixture; the normal handover tests never start a trace writer.
    #[cfg(feature = "field-trace")]
    let trace_guard = std::env::var_os("UCR_FIXTURE_FIELD_TRACE_DIR").map(|_| {
        ucr_webrtc::field_trace::start_from_env().expect("explicit test-only field trace")
    });
    #[cfg(not(feature = "field-trace"))]
    assert!(
        std::env::var_os("UCR_FIXTURE_FIELD_TRACE_DIR").is_none(),
        "trace fixture requires the field-trace feature"
    );
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let provider = LiveWebRtcProvider::with_e2ee_ingress(tx).unwrap();
    // The test fixture substitutes only the two-device admission decision.
    // Production expiry, route binding, metering and forwarding still run.
    let (stop, mut done) = tokio::sync::oneshot::channel::<()>();
    let route_refresh = provider.route_refresh_signal();
    let routes = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                let mut tick = tokio::time::interval(RTP_ROUTE_REFRESH);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = &mut done => break,
                        _ = tick.tick() => {},
                        _ = route_refresh.notified() => {},
                    }
                    for side in 0..=1 {
                        let recipients = Some(vec![session(1 - side)]);
                        set_rtp_routes(
                            &session(side),
                            recipients.clone(),
                            recipients,
                            None,
                            Some(Arc::new(|_| true)),
                        );
                    }
                }
            });
    });
    let mut child = Command::new("python3")
        .arg("../../tools/rtp_turn_handover.py")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut replies = child.stdin.take().unwrap();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let response = signal(&provider, &request).unwrap_or_else(|_| json!({"error":true}));
        writeln!(replies, "{response}").unwrap();
    }
    let result = child.wait().unwrap();
    drop(stop);
    routes.join().unwrap();
    let counts = rtp_forward_counters();
    for side in 0..=1 {
        // The browser and its TURN server are already gone. In particular
        // no SCTP ACK for outstanding RTP feedback will ever arrive.
        let started = Instant::now();
        let close = provider.close_session(&session(side));
        // A browser that failed before session creation cannot be retired.
        // Preserve the actual fixture error and all successful-call assertions.
        if !result.success() && close == Err(WebRtcProviderError::SessionUnavailable) {
            eprintln!("endpoint {side} was not created before fixture failure");
            continue;
        }
        close.unwrap();
        let elapsed = started.elapsed();
        eprintln!("retired endpoint {side} in {elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "browser close deadline");
        assert_eq!(
            provider.session_offer_id(&session(side)),
            Err(WebRtcProviderError::SessionUnavailable)
        );
    }
    eprintln!("{counts:?}");
    #[cfg(feature = "field-trace")]
    drop(trace_guard);
    assert!(result.success());
    assert!(counts.audio_packets > 0 && counts.video_frame_starts > 0);
    assert_eq!(counts.audio_packets, counts.audio_packets_sealed);
    assert_eq!(counts.video_frame_starts, counts.video_frame_starts_sealed);
}
