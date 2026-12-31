//! Opt-in manual stress-test SFU fixture.
//! Mirrors `rtp_turn_handover.rs` while supporting 2..=8 peers on the same
//! `LiveWebRtcProvider` SFU instance (for soak, blackout, flapping, bursty
//! loss, VPN-like, conference, and weak-device scenarios).
//! Only signalling crosses stdio; all media stays E2EE-sealed through the SFU.
#![cfg(feature = "experimental-native-rtp")]

use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::{Arc, mpsc},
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

fn session(side: u64, peer_count: u64) -> SessionId {
    assert!(side < peer_count);
    SessionId::from_opaque(OpaqueId::new(format!("stress-test-{side}")).unwrap())
}

fn peer_partner(side: u64) -> u64 {
    if side.is_multiple_of(2) {
        side + 1
    } else {
        side - 1
    }
}

fn signal(
    provider: &LiveWebRtcProvider,
    request: &Value,
    peer_count: u64,
) -> Result<Value, WebRtcProviderError> {
    let session_id = session(request["side"].as_u64().unwrap(), peer_count);
    let payload = &request["payload"];
    let offer_id = payload["offer_id"].as_str().unwrap_or_default();
    let op = request["op"].as_str().unwrap();
    match op {
        "start" | "restart" => {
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
            let offer = if op == "start" {
                provider.create_session(&config)?
            } else {
                provider.restart_session_if_offer_matches(&config, offer_id)?
            };
            let id = webrtc_offer_id(&offer.sdp);
            assert_eq!(provider.session_offer_id(&session_id)?, id);
            Ok(json!({"offer_id": id, "sdp": offer.sdp, "sdp_type": "offer"}))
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
        "fixture-counters" => Ok(json!({"rtp": format!("{:?}", rtp_forward_counters())})),
        "close" => {
            provider.close_session_if_offer_matches(&session_id, offer_id)?;
            Ok(json!({}))
        }
        _ => panic!("unexpected stress probe operation: {op}"),
    }
}

#[test]
#[ignore = "requires local Chromium, Python Playwright, coturn and built browser bundles"]
fn chromium_clients_survive_manual_stress_scenario() {
    assert!(
        rtp_media_transport_enabled_from_env(),
        "set UCR_MEDIA_TRANSPORT=rtp"
    );
    let scenario = std::env::var("UCR_STRESS_SCENARIO").unwrap_or_else(|_| "soak".to_owned());
    let peer_count: u64 = if scenario == "conference" {
        std::env::var("UCR_STRESS_CONFERENCE_PEERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4)
    } else {
        2
    };
    assert!(
        (2..=8).contains(&peer_count) && peer_count.is_multiple_of(2),
        "UCR_STRESS_CONFERENCE_PEERS must be an even integer in 2..=8"
    );

    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let provider = LiveWebRtcProvider::with_e2ee_ingress(tx).unwrap();

    let (stop, done) = mpsc::channel::<()>();
    let routes = std::thread::spawn(move || {
        while done.recv_timeout(RTP_ROUTE_REFRESH) == Err(mpsc::RecvTimeoutError::Timeout) {
            for side in 0..peer_count {
                let recipients = Some(vec![session(peer_partner(side), peer_count)]);
                set_rtp_routes(
                    &session(side, peer_count),
                    recipients.clone(),
                    recipients,
                    None,
                    Some(Arc::new(|_| true)),
                );
            }
        }
    });

    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let mut child_guard = ChildGuard(Some(
        Command::new("python3")
            .arg("../../tools/rtp_stress_suite.py")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let child = child_guard.0.as_mut().unwrap();
    let mut replies = child.stdin.take().unwrap();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let response =
            signal(&provider, &request, peer_count).unwrap_or_else(|_| json!({"error": true}));
        writeln!(replies, "{response}").unwrap();
    }
    let result = child_guard.0.take().unwrap().wait().unwrap();
    drop(stop);
    routes.join().unwrap();

    let counts = rtp_forward_counters();
    let mut close_errors = Vec::new();
    for side in 0..peer_count {
        let started = Instant::now();
        match provider.close_session(&session(side, peer_count)) {
            Ok(()) => {
                let elapsed = started.elapsed();
                eprintln!("retired stress endpoint {side} in {elapsed:?}");
                assert!(elapsed < Duration::from_secs(5), "browser close deadline");
            }
            Err(err) => {
                close_errors.push((side, err));
            }
        }
        assert_eq!(
            provider.session_offer_id(&session(side, peer_count)),
            Err(WebRtcProviderError::SessionUnavailable)
        );
    }
    eprintln!("{counts:?}");
    assert!(result.success(), "stress scenario {scenario} failed");
    assert!(
        close_errors.is_empty(),
        "expected all stress sessions to retire cleanly: {close_errors:?}"
    );
    assert!(counts.audio_packets > 0 && counts.video_frame_starts > 0);
    assert_eq!(counts.audio_packets, counts.audio_packets_sealed);
    assert_eq!(counts.video_frame_starts, counts.video_frame_starts_sealed);
}
