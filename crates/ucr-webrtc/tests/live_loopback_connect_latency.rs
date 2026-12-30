//! Time-to-connect evidence for the browser-facing live peer.
//!
//! A browser sends its first ICE check before its trickled candidates reach
//! the server, and real browsers hide host addresses behind mDNS. The server
//! therefore first learns the browser as a peer-reflexive candidate. The
//! remote here answers WITHOUT any candidate so that only that path exists.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use ucr_model::{IceTransportPolicy, OpaqueId, SessionId, WebRtcSdpType, WebRtcSessionDescription};
use ucr_webrtc::{
    LiveWebRtcProvider, WebRtcProvider, WebRtcSessionConfig, live_webrtc_acceptance_waits,
};
use webrtc::{
    api::{
        APIBuilder, interceptor_registry::register_default_interceptors, media_engine::MediaEngine,
    },
    interceptor::registry::Registry,
    peer_connection::{
        RTCPeerConnection, configuration::RTCConfiguration,
        peer_connection_state::RTCPeerConnectionState,
        sdp::session_description::RTCSessionDescription as EngineSessionDescription,
    },
};

async fn browser_like_peer() -> Arc<RTCPeerConnection> {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .expect("register remote codecs");
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)
        .expect("register remote interceptors");
    let api = APIBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build();
    Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .expect("create browser-like peer"),
    )
}

#[test]
fn nomination_waits_rank_paths_without_delaying_an_authenticated_pair() {
    let all = live_webrtc_acceptance_waits(IceTransportPolicy::All);
    assert_eq!(all.prflx, Duration::ZERO);
    assert_eq!(
        all.relay,
        Some(Duration::from_millis(200)),
        "a succeeded relay pair is not held for the engine's 2 s default"
    );
    let relay = live_webrtc_acceptance_waits(IceTransportPolicy::RelayOnly);
    assert_eq!(relay.prflx, Duration::ZERO);
    assert_eq!(
        relay.relay,
        Some(Duration::ZERO),
        "relay-only has no better candidate type to wait for"
    );
}

#[test]
fn live_peer_connects_a_candidate_less_answer_without_a_fixed_prflx_wait() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("loopback runtime");
    let _ = rustls::crypto::ring::default_provider().install_default();
    runtime.block_on(async {
        let (ingress_tx, _ingress_rx) = tokio::sync::mpsc::channel(128);
        let provider =
            LiveWebRtcProvider::with_e2ee_ingress(ingress_tx).expect("live UCR WebRTC provider");
        let session_id =
            SessionId::from_opaque(OpaqueId::new("live-connect-latency").expect("session id"));
        let config = WebRtcSessionConfig {
            session_id: session_id.clone(),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: ucr_webrtc::WebRtcMediaTransport::DataChannel,
        };
        let remote = browser_like_peer().await;
        let offer = provider.create_session(&config).expect("UCR offer");
        remote
            .set_remote_description(EngineSessionDescription::offer(offer.sdp).expect("offer"))
            .await
            .expect("apply offer");
        let answer = remote.create_answer(None).await.expect("answer");
        let without_candidates = answer
            .sdp
            .lines()
            .filter(|line| {
                !line.starts_with("a=candidate") && !line.starts_with("a=end-of-candidates")
            })
            .fold(String::new(), |mut sdp, line| {
                sdp.push_str(line);
                sdp.push_str("\r\n");
                sdp
            });
        remote
            .set_local_description(answer)
            .await
            .expect("apply local answer");
        let started = Instant::now();
        provider
            .set_remote_description(&WebRtcSessionDescription {
                session_id: session_id.clone(),
                sdp_type: WebRtcSdpType::Answer,
                sdp: without_candidates,
            })
            .expect("server accepts candidate-less answer");
        tokio::time::timeout(Duration::from_secs(10), async {
            while remote.connection_state() != RTCPeerConnectionState::Connected {
                assert!(
                    !matches!(
                        remote.connection_state(),
                        RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                    ),
                    "peer-reflexive loopback path failed"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("peer-reflexive path must connect");
        let elapsed = started.elapsed();
        // webrtc-ice 0.17.2 defaults wait 1 s before nominating a succeeded
        // peer-reflexive pair; ICE + DTLS on loopback otherwise takes ~0.1 s.
        assert!(
            elapsed < Duration::from_millis(800),
            "ICE/DTLS connect waited a fixed nomination delay: {elapsed:?}"
        );
        remote.close().await.expect("close remote");
        assert_eq!(provider.close_session(&session_id), Ok(()));
    });
}
