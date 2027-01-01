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
        let pending_rtp = prepare_live_peer_media(&peer, &config, None, &feedback)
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
            pending_rtp,
            shutdown_pending: false,
        };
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
    }
}
