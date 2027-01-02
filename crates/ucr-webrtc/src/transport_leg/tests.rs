//! Real peer-engine lifecycle tests for prepared transport authority.
use super::super::*;
use ucr_model::OpaqueId;

#[cfg(feature = "experimental-native-rtp")]
#[tokio::test]
async fn prepared_native_endpoint_is_routable_only_after_live_reservation_completion() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for revoked in [false, true] {
        let config = WebRtcSessionConfig {
            session_id: SessionId::from_opaque(
                OpaqueId::new(format!("prepared-admission-{revoked}")).unwrap(),
            ),
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            media_transport: WebRtcMediaTransport::NativeRtp,
        };
        let key = session_key(&config.session_id);
        let feedback = rtp_forward::AudioDownlinkFeedback::default();
        let peer = create_live_peer_engine(&config, feedback.clone())
            .await
            .unwrap();
        let ingress_authority = TransportIngressAuthority::prepared(&config.session_id);
        let pending_rtp =
            prepare_live_peer_media(&peer, &config, None, &feedback, &ingress_authority)
                .await
                .unwrap();
        let offer = peer.create_offer(None).await.unwrap();
        assert!(!rtp_publisher_sessions().contains(&config.session_id));
        let leg = LiveTransportLeg {
            media_transport: config.media_transport,
            offer_id: String::new(),
            acknowledged_answer: None,
            peer_connection: peer,
            e2ee_channel: None,
            audio_channel: None,
            ingress_authority,
            pending_rtp,
            shutdown_pending: false,
        };
        let authority = leg.ingress_authority.clone();
        assert!(!authority.is_current());
        assert!(!leg.permits_signaling_and_media());
        let description = WebRtcSessionDescription {
            session_id: config.session_id.clone(),
            sdp_type: ucr_model::WebRtcSdpType::Offer,
            sdp: offer.sdp,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let (reply, result) = std_mpsc::channel();
        let (close, closed) = std_mpsc::channel();
        let mut pending = HashMap::from([(
            key.clone(),
            PendingLiveCreate {
                deadline,
                reply,
                close_replies: if revoked { vec![close] } else { Vec::new() },
                offer_replies: Vec::new(),
            },
        )]);
        let mut sessions = HashMap::new();
        complete_live_create(
            &mut sessions,
            &mut pending,
            key.clone(),
            Ok((leg, description)),
            false,
        )
        .await;
        assert!(pending.is_empty());
        if revoked {
            assert_eq!(
                result.try_recv(),
                Ok(Err(WebRtcProviderError::SessionUnavailable))
            );
            assert_eq!(closed.try_recv(), Ok(Ok(())));
            assert!(sessions.is_empty());
        } else {
            assert!(result.try_recv().unwrap().is_ok());
            assert!(authority.is_current());
            assert!(rtp_publisher_sessions().contains(&config.session_id));
            let (close, closed) = std_mpsc::channel();
            handle_live_close(
                &mut sessions,
                config.session_id.clone(),
                None,
                deadline,
                close,
            )
            .await;
            assert_eq!(closed.try_recv(), Ok(Ok(())));
            assert!(!sessions.contains_key(&key));
        }
        assert!(!rtp_publisher_sessions().contains(&config.session_id));
        assert!(!authority.is_current());
    }
}

#[tokio::test]
async fn closed_prepared_native_leg_never_publishes_even_before_callback_delivery() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = WebRtcSessionConfig {
        session_id: SessionId::from_opaque(OpaqueId::new("closed-prepared-native").unwrap()),
        ice_servers: Vec::new(),
        ice_transport_policy: IceTransportPolicy::All,
        media_transport: WebRtcMediaTransport::NativeRtp,
    };
    let key = session_key(&config.session_id);
    let feedback = rtp_forward::AudioDownlinkFeedback::default();
    let authority = TransportIngressAuthority::prepared(&config.session_id);
    let peer = create_live_peer_engine(&config, feedback.clone())
        .await
        .unwrap();
    let pending_rtp = prepare_live_peer_media(&peer, &config, None, &feedback, &authority)
        .await
        .unwrap();
    let mut leg = LiveTransportLeg {
        media_transport: config.media_transport,
        offer_id: String::new(),
        acknowledged_answer: None,
        peer_connection: Arc::clone(&peer),
        e2ee_channel: None,
        audio_channel: None,
        ingress_authority: authority.clone(),
        pending_rtp,
        shutdown_pending: false,
    };
    peer.close().await.unwrap();
    assert_eq!(
        peer.connection_state(),
        webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState::Closed
    );
    assert_eq!(
        leg.activate_prepared_rtp(&key),
        Err(WebRtcProviderError::SessionUnavailable)
    );
    assert!(!leg.permits_signaling_and_media());
    assert!(!authority.admit(&key));
    assert!(!rtp_publisher_sessions().contains(&config.session_id));
}

#[test]
fn unadmitted_or_retired_source_never_queues_fanout_or_invalidates_live_destination() {
    let (media_tx, mut media_rx) = tokio::sync::mpsc::channel(4);
    let (close_tx, _) = tokio::sync::broadcast::channel(4);
    let destination = SessionId::from_opaque(OpaqueId::new("live-destination").unwrap());
    let offer = "current-offer".to_owned();
    let provider = LiveWebRtcProvider {
        command_tx: None,
        media_tx: Some(media_tx.clone()),
        audio_tx: Some(media_tx),
        close_tx,
        worker: None,
        shutdown: Arc::new(AtomicBool::new(false)),
        shutdown_notify: Arc::new(tokio::sync::Notify::new()),
        route_refresh_notify: Arc::new(tokio::sync::Notify::new()),
        request_timeout: Duration::from_secs(5),
        media_offer_cache: Mutex::new(HashMap::from([(session_key(&destination), offer.clone())])),
    };
    let source = TransportIngressAuthority::prepared(&SessionId::from_opaque(
        OpaqueId::new("source-session").unwrap(),
    ));
    let envelope = crate::e2ee_bridge::tests::envelope();
    let targets = [(destination.clone(), offer.clone())];
    for _ in 0..2 {
        assert_eq!(
            provider.send_e2ee_fanout_from_transport(&targets, &envelope, &source),
            vec![Err(WebRtcProviderError::TemporarilyUnavailable)]
        );
        assert!(media_rx.try_recv().is_err());
        assert_eq!(
            provider
                .media_offer_cache
                .lock()
                .unwrap()
                .get(&session_key(&destination)),
            Some(&offer)
        );
        source.retire();
    }
}
