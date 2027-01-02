use super::*;
use crate::{
    WebRtcMediaTransport, WebRtcSessionConfig, create_initial_live_offer,
    create_live_peer_engine_with_settings, live_webrtc_setting_engine, prepare_live_peer_media,
    rtp_forward, rtp_publisher_sessions, session_key, set_engine_remote_description,
    webrtc_offer_id,
};
use std::{sync::Arc, time::Duration};
use ucr_model::{IceTransportPolicy, OpaqueId, SessionId, WebRtcSdpType, WebRtcSessionDescription};
use webrtc::peer_connection::{
    RTCPeerConnection, peer_connection_state::RTCPeerConnectionState,
    sdp::session_description::RTCSessionDescription,
};

use tokio::sync::Mutex;
use webrtc::util::vnet::{
    net::{Net, NetConfig},
    router::{Router, RouterConfig},
};

// Real ICE/DTLS on an isolated in-process network; this is not a real
// TURN/mobile route or a change to production ICE configuration.
pub(crate) async fn fixture_net(router: &Arc<Mutex<Router>>, ip: &str) -> Arc<Net> {
    let net = Arc::new(Net::new(Some(NetConfig {
        static_ips: vec![ip.to_owned()],
        ..Default::default()
    })));
    let nic = net.get_nic().unwrap();
    router.lock().await.add_net(Arc::clone(&nic)).await.unwrap();
    nic.lock()
        .await
        .set_router(Arc::clone(router))
        .await
        .unwrap();
    net
}

async fn fixture_engine(
    config: &WebRtcSessionConfig,
    feedback: rtp_forward::AudioDownlinkFeedback,
    net: Arc<Net>,
) -> Arc<RTCPeerConnection> {
    let mut settings = live_webrtc_setting_engine(config);
    settings.set_vnet(Some(net));
    create_live_peer_engine_with_settings(config, feedback, settings)
        .await
        .expect("isolated virtual peer engine")
}

pub(crate) async fn prepared_fixture(
    config: &WebRtcSessionConfig,
    net: Arc<Net>,
) -> (LiveTransportLeg, WebRtcSessionDescription) {
    let feedback = rtp_forward::AudioDownlinkFeedback::default();
    let authority = super::super::TransportIngressAuthority::prepared(&config.session_id);
    let peer = fixture_engine(config, feedback.clone(), net).await;
    let (ingress, _receiver) = tokio::sync::mpsc::channel(16);
    let channel =
        crate::create_live_e2ee_data_channel(&peer, &config.session_id, ingress, authority.clone())
            .await
            .unwrap();
    let audio_channel = Arc::clone(&channel.audio);
    let pending_rtp = prepare_live_peer_media(
        &peer,
        config,
        channel.audio_receipts(),
        &feedback,
        &authority,
    )
    .await
    .expect("native preparation");
    let offer = create_initial_live_offer(&peer, config)
        .await
        .expect("real virtual ICE offer candidates");
    let id = webrtc_offer_id(&offer.sdp);
    (
        LiveTransportLeg {
            media_transport: config.media_transport,
            offer_id: id,
            acknowledged_answer: None,
            peer_connection: peer,
            e2ee_channel: Some(Arc::new(Mutex::new(channel))),
            audio_channel: Some(audio_channel),
            ingress_authority: authority,
            pending_rtp,
            shutdown_pending: false,
        },
        offer,
    )
}

use webrtc::{
    rtp::{header::Header, packet::Packet},
    rtp_transceiver::rtp_codec::{RTCRtpCodecCapability, RTPCodecType},
    track::track_local::{
        TrackLocal, TrackLocalWriter, track_local_static_rtp::TrackLocalStaticRTP,
    },
};
pub(crate) struct FixtureRemote {
    pub(crate) peer: Arc<RTCPeerConnection>,
    audio: Arc<TrackLocalStaticRTP>,
    received: tokio::sync::mpsc::Receiver<bytes::Bytes>,
    sequence: u16,
}
impl FixtureRemote {
    pub(crate) async fn send_tag(&mut self, tag: u8) {
        for _ in 0..6 {
            self.sequence = self.sequence.wrapping_add(1);
            // Opaque fixture bytes only; this checks native SRTP relay
            // and exact source admission, not application E2EE or audio quality.
            let mut payload = vec![0xa0; 116];
            payload[115] = tag;
            let written = self
                .audio
                .write_rtp(&Packet {
                    header: Header {
                        version: 2,
                        payload_type: 111,
                        sequence_number: self.sequence,
                        timestamp: u32::from(self.sequence) * 960,
                        ..Default::default()
                    },
                    payload: bytes::Bytes::from(payload),
                })
                .await
                .unwrap();
            assert!(
                written > 0,
                "fixture RTP track must have a negotiated SRTP binding"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    pub(crate) async fn tag_seen(&mut self, tag: u8, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, async {
            while let Some(payload) = self.received.recv().await {
                if payload.len() == 116 && payload[115] == tag {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false)
    }
}

pub(crate) async fn remote_answer(
    config: &WebRtcSessionConfig,
    offer: WebRtcSessionDescription,
    net: Arc<Net>,
) -> (FixtureRemote, WebRtcSessionDescription) {
    let remote = fixture_engine(config, rtp_forward::AudioDownlinkFeedback::default(), net).await;
    remote.on_data_channel(Box::new(move |channel| {
        Box::pin(async move {
            let is_audio = channel.label() == crate::e2ee_bridge::AUDIO_CHANNEL_LABEL;
            if channel.label() == crate::e2ee_bridge::WEBRTC_E2EE_UNORDERED_DATA_CHANNEL_LABEL {
                let opened = Arc::clone(&channel);
                channel.on_open(Box::new(move || {
                    Box::pin(async move {
                        opened
                            .send(&bytes::Bytes::from_static(b"UCRMAU06"))
                            .await
                            .unwrap();
                        opened
                            .send(&bytes::Bytes::from_static(b"UCRMON09"))
                            .await
                            .unwrap();
                    })
                }));
            }
            if is_audio {
                let opened = Arc::clone(&channel);
                channel.on_open(Box::new(move || {
                    Box::pin(async move {
                        opened
                            .send(&bytes::Bytes::from_static(b"UCRAUD03"))
                            .await
                            .unwrap();
                        opened
                            .send(&bytes::Bytes::from_static(b"UCRMAU06"))
                            .await
                            .unwrap();
                    })
                }));
            }
        })
    }));
    let (rx_tx, received) = tokio::sync::mpsc::channel(32);
    remote.on_track(Box::new(move |track, _, _| {
        let tx = rx_tx.clone();
        Box::pin(async move {
            if track.kind() == RTPCodecType::Audio {
                tokio::spawn(async move {
                    while let Ok((packet, _)) = track.read_rtp().await {
                        let _ = tx.try_send(packet.payload);
                    }
                });
            }
        })
    }));
    let audio = Arc::new(TrackLocalStaticRTP::new(
        RTCRtpCodecCapability {
            mime_type: "audio/opus".into(),
            clock_rate: 48000,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1;usedtx=1".into(),
            ..Default::default()
        },
        "fixture-audio".into(),
        "fixture-stream".into(),
    ));
    remote
        .add_transceiver_from_track(Arc::clone(&audio) as Arc<dyn TrackLocal + Send + Sync>,Some(webrtc::rtp_transceiver::RTCRtpTransceiverInit{direction:webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection::Sendrecv,send_encodings:Vec::new()}))
        .await
        .unwrap();
    remote
        .set_remote_description(RTCSessionDescription::offer(offer.sdp).unwrap())
        .await
        .unwrap();
    let answer = remote.create_answer(None).await.unwrap();
    let mut gathered = remote.gathering_complete_promise().await;
    remote.set_local_description(answer).await.unwrap();
    tokio::time::timeout(Duration::from_secs(12), gathered.recv())
        .await
        .expect("remote ICE gather");
    let answer = WebRtcSessionDescription {
        session_id: config.session_id.clone(),
        sdp_type: WebRtcSdpType::Answer,
        sdp: remote.local_description().await.unwrap().sdp,
    };
    (
        FixtureRemote {
            peer: remote,
            audio,
            received,
            sequence: 0,
        },
        answer,
    )
}

pub(crate) async fn await_fixture_ready(leg: &LiveTransportLeg, remote_fixture: &FixtureRemote) {
    let remote = &remote_fixture.peer;
    tokio::time::timeout(Duration::from_secs(15), async {
        while leg.peer_connection.connection_state() != RTCPeerConnectionState::Connected
            || remote.connection_state() != RTCPeerConnectionState::Connected
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("both actual peers connected");
    assert!(
        remote
            .get_transceivers()
            .await
            .iter()
            .any(|t| t.kind() == RTPCodecType::Audio && t.current_direction().has_send()),
        "fixture must negotiate an outgoing audio m-line"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let control = leg.e2ee_channel.as_ref().unwrap().lock().await;
            if control.reliable_transport_open()
                && control.audio.negotiated()
                && control
                    .audio_receipts()
                    .is_some_and(|receipt| receipt.mode() == 9)
            {
                break;
            }
            drop(control);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("preflight actual SCTP control and audio capability");
    tokio::time::sleep(Duration::from_millis(100)).await;
}

pub(crate) async fn exchange_answer(
    config: &WebRtcSessionConfig,
    leg: &mut LiveTransportLeg,
    offer: WebRtcSessionDescription,
    net: Arc<Net>,
) -> FixtureRemote {
    let (remote, answer) = remote_answer(config, offer, net).await;
    set_engine_remote_description(&leg.peer_connection, &answer)
        .await
        .expect("exact answer");
    leg.acknowledged_answer = Some(answer);
    await_fixture_ready(leg, &remote).await;
    remote
}

#[tokio::test]
async fn actual_same_session_native_standby_preflights_before_single_physical_promotion() {
    actual_native_standby(false).await;
}

#[tokio::test]
async fn actual_same_session_standby_survives_physical_close_without_resurrection() {
    actual_native_standby(true).await;
}

async fn actual_native_standby(physical_close: bool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = WebRtcSessionConfig {
        session_id: SessionId::from_opaque(
            OpaqueId::new(if physical_close {
                "actual-native-standby-after-close"
            } else {
                "actual-native-standby-promotion"
            })
            .unwrap(),
        ),
        ice_servers: Vec::new(),
        ice_transport_policy: IceTransportPolicy::All,
        media_transport: WebRtcMediaTransport::NativeRtp,
    };
    let key = session_key(&config.session_id);
    let router = Arc::new(Mutex::new(
        Router::new(RouterConfig {
            cidr: "192.0.2.0/24".into(),
            ..Default::default()
        })
        .unwrap(),
    ));
    let active_net = fixture_net(&router, "192.0.2.10").await;
    let active_remote_net = fixture_net(&router, "192.0.2.11").await;
    let standby_net = fixture_net(&router, "192.0.2.12").await;
    let standby_remote_net = fixture_net(&router, "192.0.2.13").await;
    let recipient_net = fixture_net(&router, "192.0.2.14").await;
    let recipient_remote_net = fixture_net(&router, "192.0.2.15").await;
    let aborted_net = fixture_net(&router, "192.0.2.16").await;
    router.lock().await.start().await.unwrap();
    let (mut active, offer) = prepared_fixture(&config, active_net).await;
    let a = webrtc_offer_id(&offer.sdp);
    active.replace_offer(a.clone());
    active.activate_prepared_rtp(&key).unwrap();
    let active_auth = active.ingress_authority.clone();
    let mut first = exchange_answer(&config, &mut active, offer, active_remote_net).await;
    let mut slot = LiveStandbySlot::default();
    assert!(slot.can_prepare(&active, &a));
    let abandoned = slot
        .reserve_prepare(&active, &a, Instant::now() + Duration::from_secs(10))
        .unwrap();
    slot.revoke(&key);
    assert!(!slot.can_prepare(&active, &a));
    assert!(slot.finish_failed_prepare(&key, &abandoned, None).is_ok());
    let reservation = slot
        .reserve_prepare(&active, &a, Instant::now() + Duration::from_secs(10))
        .unwrap();
    assert!(slot.finish_failed_prepare(&key, &abandoned, None).is_err());
    assert!(
        slot.reserve_prepare(&active, &a, Instant::now() + Duration::from_secs(10))
            .is_err()
    );
    assert!(active_auth.is_current());
    let (mut standby, offer) = prepared_fixture(&config, standby_net).await;
    let b = webrtc_offer_id(&offer.sdp);
    standby.replace_offer(b.clone());
    assert_ne!(a, b);
    let standby_auth = standby.ingress_authority.clone();
    slot.install_prepared(&key, &active, &reservation, standby)
        .unwrap_or_else(|(e, _)| panic!("reserve: {e:?}"));
    assert!(!slot.can_prepare(&active, &a));
    assert!(active_auth.is_current() && !standby_auth.is_current());
    assert!(slot.promote(&key, &mut active, &a, &b).is_err());
    let (operation, mut standby_peer) = slot
        .begin_signalling(&active, &a, &b, Instant::now() + Duration::from_secs(10))
        .unwrap();
    assert!(active_auth.is_current());
    assert!(slot.promote(&key, &mut active, &a, &b).is_err());
    assert!(
        slot.begin_signalling(&active, &a, &b, Instant::now() + Duration::from_secs(10))
            .is_err()
    );
    let mut second = exchange_answer(&config, &mut standby_peer, offer, standby_remote_net).await;
    slot.finish_signalling(&key, Some(&active), &operation, standby_peer, Ok(()))
        .unwrap_or_else(|(e, _)| panic!("signalling commit: {e:?}"));
    assert_eq!(
        active.peer_connection.connection_state(),
        RTCPeerConnectionState::Connected
    );
    assert!(active_auth.is_current() && !standby_auth.is_current());
    assert_eq!(
        rtp_publisher_sessions()
            .iter()
            .filter(|id| **id == config.session_id)
            .count(),
        1
    );
    let recipient_config = WebRtcSessionConfig {
        session_id: SessionId::from_opaque(
            OpaqueId::new(if physical_close {
                "actual-native-standby-after-close-recipient"
            } else {
                "actual-native-standby-recipient"
            })
            .unwrap(),
        ),
        ..config.clone()
    };
    let recipient_key = session_key(&recipient_config.session_id);
    let (mut recipient, recipient_offer) = prepared_fixture(&recipient_config, recipient_net).await;
    recipient.activate_prepared_rtp(&recipient_key).unwrap();
    let mut wanted = exchange_answer(
        &recipient_config,
        &mut recipient,
        recipient_offer,
        recipient_remote_net,
    )
    .await;
    let publish = || {
        crate::set_rtp_routes(
            &config.session_id,
            Some(vec![recipient_config.session_id.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        )
    };
    publish();
    first.send_tag(1).await;
    let seen = wanted.tag_seen(1, Duration::from_secs(2)).await;
    if !seen {
        eprintln!(
            "fixture native flow {:?}",
            crate::rtp_forward_counters().active_stream_flows[0]
        );
        for (name, peer) in [
            ("active server", &active.peer_connection),
            ("active remote", &first.peer),
            ("recipient server", &recipient.peer_connection),
            ("recipient remote", &wanted.peer),
        ] {
            let m = peer.get_transceivers().await;
            for t in m {
                eprintln!(
                    "{name} kind={:?} current={:?}",
                    t.kind(),
                    t.current_direction()
                );
            }
        }
    }
    assert!(seen, "old physical leg must relay while standby is live");
    publish();
    second.send_tag(2).await;
    assert!(
        !wanted.tag_seen(2, Duration::from_millis(120)).await,
        "prepared physical leg must drain without relay"
    );
    assert!(slot.promote(&key, &mut active, "stale-old", &b).is_err());
    let in_flight = Arc::clone(active.e2ee_channel.as_ref().unwrap());
    let selected = in_flight.lock().await;
    assert!(slot.promote(&key, &mut active, &a, &b).is_err());
    assert!(active_auth.is_current() && !standby_auth.is_current());
    drop(selected);
    let audio_lane = Arc::clone(&active.audio_channel.as_ref().unwrap().send_lane);
    let selected_audio = audio_lane.lock().await;
    assert!(slot.promote(&key, &mut active, &a, &b).is_err());
    assert!(active_auth.is_current() && !standby_auth.is_current());
    drop(selected_audio);
    if physical_close {
        active.peer_connection.close().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while active_auth.is_current() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!active.shutdown_pending);
        assert!(!rtp_publisher_sessions().contains(&config.session_id));
        // Explicit logical shutdown is categorically different from loss
        // of transport; the same exact peer cannot be resurrected.
        active.shutdown_pending = true;
        assert!(slot.promote(&key, &mut active, &a, &b).is_err());
        active.shutdown_pending = false;
    }
    slot.promote(&key, &mut active, &a, &b).unwrap();
    // No old route snapshot can authorize the replacement.
    second.send_tag(3).await;
    assert!(
        !wanted.tag_seen(3, Duration::from_millis(120)).await,
        "new physical leg needs fresh canonical route"
    );
    publish();
    tokio::time::sleep(crate::RTP_ROUTE_REFRESH * 2).await;
    publish();
    second.send_tag(4).await;
    assert!(
        wanted.tag_seen(4, Duration::from_secs(2)).await,
        "new physical leg relays after fresh route admission"
    );
    if !physical_close {
        first.send_tag(5).await;
        assert!(
            !wanted.tag_seen(5, Duration::from_millis(120)).await,
            "retired physical leg never inherits new routes"
        );
    }
    assert_eq!(active.offer_id, b);
    assert!(!active_auth.is_current() && standby_auth.is_current());
    assert_eq!(
        rtp_publisher_sessions()
            .iter()
            .filter(|id| **id == config.session_id)
            .count(),
        1
    );
    assert!(!slot.can_prepare(&active, &b));
    assert!(
        slot.begin_signalling(&active, &a, &b, Instant::now() + Duration::from_secs(10))
            .is_err()
    );
    let retiring = slot.retiring_peer().unwrap();
    assert!(
        slot.complete_retirement(&active.peer_connection, Ok(()))
            .is_err()
    );
    assert!(
        slot.complete_retirement(&retiring, Err(WebRtcProviderError::TemporarilyUnavailable))
            .is_err()
    );
    assert!(!slot.can_prepare(&active, &b));
    let result = crate::bounded_peer_close(&retiring).await;
    slot.complete_retirement(&retiring, result).unwrap();
    assert!(slot.can_prepare(&active, &b));
    // A real physical prepare can finish after revocation. Its exact slot
    // must keep the abandoned peer until close, without interrupting the
    // already promoted camera/audio transport.
    let cancelled = slot
        .reserve_prepare(&active, &b, Instant::now() + Duration::from_secs(10))
        .unwrap();
    let (mut abandoned_peer, abandoned_offer) = prepared_fixture(&config, aborted_net).await;
    let c = webrtc_offer_id(&abandoned_offer.sdp);
    abandoned_peer.replace_offer(c.clone());
    slot.install_prepared(&key, &active, &cancelled, abandoned_peer)
        .unwrap_or_else(|(e, _)| panic!("cancel fixture: {e:?}"));
    let (cancelled_op, abandoned_peer) = slot
        .begin_signalling(&active, &b, &c, Instant::now() + Duration::from_secs(10))
        .unwrap();
    slot.revoke(&key);
    assert!(!slot.can_prepare(&active, &b));
    assert!(matches!(
        slot.finish_signalling(&key, Some(&active), &cancelled_op, abandoned_peer, Ok(())),
        Err((WebRtcProviderError::SessionUnavailable, None))
    ));
    assert!(standby_auth.is_current());
    assert!(!slot.can_prepare(&active, &b));
    let discarded = slot.retiring_peer().unwrap();
    let result = crate::bounded_peer_close(&discarded).await;
    slot.complete_retirement(&discarded, result).unwrap();
    assert!(slot.can_prepare(&active, &b));
    publish();
    second.send_tag(6).await;
    assert!(
        wanted.tag_seen(6, Duration::from_secs(2)).await,
        "cancelled future must not interrupt the active media path"
    );
    active.mark_retiring(&key);
    crate::bounded_peer_close(&active.peer_connection)
        .await
        .unwrap();
    recipient.mark_retiring(&recipient_key);
    crate::bounded_peer_close(&recipient.peer_connection)
        .await
        .unwrap();
    first.peer.close().await.unwrap();
    second.peer.close().await.unwrap();
    wanted.peer.close().await.unwrap();
    assert!(!rtp_publisher_sessions().contains(&config.session_id));
    router.lock().await.stop().await.unwrap();
}

#[tokio::test]
async fn unanswered_standby_expires_without_retiring_active_leg() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = WebRtcSessionConfig {
        session_id: SessionId::from_opaque(OpaqueId::new("standby-unanswered-expiry").unwrap()),
        ice_servers: Vec::new(),
        ice_transport_policy: IceTransportPolicy::All,
        media_transport: WebRtcMediaTransport::NativeRtp,
    };
    let key = session_key(&config.session_id);
    let router = Arc::new(Mutex::new(
        Router::new(RouterConfig {
            cidr: "192.0.2.0/24".into(),
            ..Default::default()
        })
        .unwrap(),
    ));
    let current_net = fixture_net(&router, "192.0.2.41").await;
    let standby_net = fixture_net(&router, "192.0.2.42").await;
    router.lock().await.start().await.unwrap();
    let (mut active, _) = prepared_fixture(&config, current_net).await;
    active.activate_prepared_rtp(&key).unwrap();
    let a = active.offer_id.clone();
    let mut slot = LiveStandbySlot::default();
    let reservation = slot
        .reserve_prepare(&active, &a, Instant::now() + Duration::from_secs(10))
        .unwrap();
    let (candidate, _) = prepared_fixture(&config, standby_net).await;
    let candidate_authority = candidate.ingress_authority.clone();
    slot.install_prepared(&key, &active, &reservation, candidate)
        .unwrap_or_else(|(e, _)| panic!("standby: {e:?}"));
    slot.expire_unusable(
        &key,
        reservation.negotiation_deadline - Duration::from_millis(1),
    );
    assert!(matches!(slot, LiveStandbySlot::Prepared { .. }));
    slot.expire_unusable(&key, reservation.negotiation_deadline);
    assert!(matches!(slot, LiveStandbySlot::Retiring(_)));
    assert!(active.ingress_authority.is_current());
    assert!(!candidate_authority.is_current());
    assert!(!slot.can_prepare(&active, &a));
    let old = slot.retiring_peer().unwrap();
    let result = crate::bounded_peer_close(&old).await;
    slot.complete_retirement(&old, result).unwrap();
    assert!(slot.can_prepare(&active, &a));
    active.mark_retiring(&key);
    crate::bounded_peer_close(&active.peer_connection)
        .await
        .unwrap();
    router.lock().await.stop().await.unwrap();
}
