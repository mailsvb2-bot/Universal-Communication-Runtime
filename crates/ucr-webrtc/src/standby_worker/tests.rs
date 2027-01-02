use super::*;
use crate::transport_leg::standby::tests::{
    await_fixture_ready, exchange_answer, fixture_net, prepared_fixture, remote_answer,
};
use crate::{
    AtomicBool, Instant, SessionId, WebRtcMediaTransport, WebRtcSessionConfig,
    handle_live_webrtc_command, std_mpsc,
};
use tokio::sync::{Mutex, mpsc, oneshot};
use ucr_model::{IceTransportPolicy, OpaqueId};
use webrtc::util::vnet::router::{Router, RouterConfig};

async fn consume(
    worker: &mut StandbyWorker,
    rx: &mut mpsc::Receiver<Completion>,
    sessions: &HashMap<String, LiveTransportLeg>,
    deferred: &mut VecDeque<LiveWebRtcCommand>,
) {
    let completion = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    worker.complete(completion, sessions, deferred);
}

#[tokio::test]
async fn standby_worker_dispatch_preserves_active_media_and_serializes_exact_close() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = WebRtcSessionConfig {
        session_id: SessionId::from_opaque(OpaqueId::new("worker-standby-publisher").unwrap()),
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
    let active_net = fixture_net(&router, "192.0.2.30").await;
    let active_remote = fixture_net(&router, "192.0.2.31").await;
    let standby_net = fixture_net(&router, "192.0.2.32").await;
    let standby_remote = fixture_net(&router, "192.0.2.33").await;
    let recipient_net = fixture_net(&router, "192.0.2.34").await;
    let recipient_remote = fixture_net(&router, "192.0.2.35").await;
    let aborted_net = fixture_net(&router, "192.0.2.36").await;
    let close_pending_net = fixture_net(&router, "192.0.2.37").await;
    router.lock().await.start().await.unwrap();
    let (mut active, offer) = prepared_fixture(&config, active_net).await;
    let a = active.offer_id.clone();
    active.activate_prepared_rtp(&key).unwrap();
    let old_authority = active.ingress_authority.clone();
    let mut first = exchange_answer(&config, &mut active, offer, active_remote).await;
    let recipient_config = WebRtcSessionConfig {
        session_id: SessionId::from_opaque(OpaqueId::new("worker-standby-recipient").unwrap()),
        ..config.clone()
    };
    let recipient_key = session_key(&recipient_config.session_id);
    let (mut recipient, offer) = prepared_fixture(&recipient_config, recipient_net).await;
    recipient.activate_prepared_rtp(&recipient_key).unwrap();
    let mut wanted =
        exchange_answer(&recipient_config, &mut recipient, offer, recipient_remote).await;
    let mut sessions = HashMap::from([(key.clone(), active), (recipient_key.clone(), recipient)]);
    let mut deferred = VecDeque::new();
    let (tx, mut rx) = mpsc::channel(8);
    let route_refresh = Arc::new(tokio::sync::Notify::new());
    let mut worker = StandbyWorker::new(tx, Arc::clone(&route_refresh));
    let publish = || {
        crate::set_rtp_routes(
            &config.session_id,
            Some(vec![recipient_config.session_id.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        )
    };
    let deadline = || Instant::now() + Duration::from_secs(10);

    let (create_tx, create_rx) = oneshot::channel();
    worker.fixture_prepare = Some(create_rx);
    let (reply, receipt) = std_mpsc::channel();
    worker.dispatch(
        StandbyCommand::Prepare {
            config: config.clone(),
            active_offer: a.clone(),
            deadline: deadline(),
            reply,
        },
        &mut sessions,
        2,
        0,
        None,
    );
    assert_eq!(worker.occupied(), 1);
    assert_eq!(worker.preparing(), 1);
    let (reply, duplicate) = std_mpsc::channel();
    worker.dispatch(
        StandbyCommand::Prepare {
            config: config.clone(),
            active_offer: a.clone(),
            deadline: deadline(),
            reply,
        },
        &mut sessions,
        3,
        1,
        None,
    );
    assert_eq!(
        duplicate.try_recv().unwrap(),
        Err(WebRtcProviderError::SessionUnavailable)
    );
    assert_eq!(sessions[&key].offer_id, a);
    assert!(old_authority.is_current());
    publish();
    first.send_tag(1).await;
    assert!(wanted.tag_seen(1, Duration::from_secs(2)).await);
    let (candidate, offer) = prepared_fixture(&config, standby_net).await;
    let b = candidate.offer_id.clone();
    let new_authority = candidate.ingress_authority.clone();
    assert!(create_tx.send(Ok((candidate, offer))).is_ok());
    consume(&mut worker, &mut rx, &sessions, &mut deferred).await;
    let offer = receipt.try_recv().unwrap().unwrap();
    assert_eq!(webrtc_offer_id(&offer.sdp), b);
    assert_eq!(sessions[&key].offer_id, a);
    assert!(old_authority.is_current() && !new_authority.is_current());
    // Real remote answer through the worker's own async SDP control lane.
    let (mut second, answer) = remote_answer(&config, offer, standby_remote).await;
    let (reply, receipt) = std_mpsc::channel();
    worker.dispatch(
        StandbyCommand::Answer {
            description: answer,
            active_offer: a.clone(),
            standby_offer: b.clone(),
            deadline: deadline(),
            reply,
        },
        &mut sessions,
        3,
        0,
        None,
    );
    assert_eq!(sessions[&key].offer_id, a);
    publish();
    first.send_tag(2).await;
    assert!(wanted.tag_seen(2, Duration::from_secs(2)).await);
    consume(&mut worker, &mut rx, &sessions, &mut deferred).await;
    receipt.try_recv().unwrap().unwrap();
    let LiveStandbySlot::Prepared { peer, .. } = &worker.entries[&key].slot else {
        panic!("prepared slot")
    };
    await_fixture_ready(peer, &second).await;
    publish();
    second.send_tag(3).await;
    assert!(!wanted.tag_seen(3, Duration::from_millis(120)).await);

    for attempt in 0..2 {
        let (reply, receipt) = std_mpsc::channel();
        worker.dispatch(
            StandbyCommand::Promote {
                session_id: config.session_id.clone(),
                active_offer: a.clone(),
                standby_offer: b.clone(),
                deadline: deadline(),
                reply,
            },
            &mut sessions,
            3,
            0,
            None,
        );
        receipt.try_recv().unwrap().unwrap();
        assert_eq!(sessions[&key].offer_id, b);
        assert!(!old_authority.is_current() && new_authority.is_current());
        let woke = tokio::time::timeout(Duration::from_millis(30), route_refresh.notified())
            .await
            .is_ok();
        assert_eq!(
            woke,
            attempt == 0,
            "only actual swap wakes canonical routes"
        );
    }
    let (reply, stale) = std_mpsc::channel();
    let command = LiveWebRtcCommand::Close {
        session_id: config.session_id.clone(),
        offer_id: Some(a),
        deadline: deadline(),
        reply,
    };
    let command = worker
        .before_control(command, &mut sessions)
        .expect("stale close must not revoke successor");
    handle_live_webrtc_command(command, &mut sessions, &AtomicBool::new(false), None).await;
    assert_eq!(
        stale.try_recv().unwrap(),
        Err(WebRtcProviderError::SessionUnavailable)
    );
    assert!(new_authority.is_current());
    consume(&mut worker, &mut rx, &sessions, &mut deferred).await;
    assert_eq!(worker.occupied(), 0);
    publish();
    tokio::time::sleep(crate::RTP_ROUTE_REFRESH * 2).await;
    publish();
    second.send_tag(4).await;
    assert!(wanted.tag_seen(4, Duration::from_secs(2)).await);

    // A standalone exact abort is repeatable before/after physical close;
    // neither the original nor a replay can revoke the current active leg.
    let (create_tx, create_rx) = oneshot::channel();
    worker.fixture_prepare = Some(create_rx);
    let (reply, prepared) = std_mpsc::channel();
    worker.dispatch(
        StandbyCommand::Prepare {
            config: config.clone(),
            active_offer: b.clone(),
            deadline: deadline(),
            reply,
        },
        &mut sessions,
        2,
        0,
        None,
    );
    let (aborted, offer) = prepared_fixture(&config, aborted_net).await;
    let c = aborted.offer_id.clone();
    assert!(create_tx.send(Ok((aborted, offer))).is_ok());
    consume(&mut worker, &mut rx, &sessions, &mut deferred).await;
    prepared.try_recv().unwrap().unwrap();
    let mut abort_receipts = Vec::new();
    for _ in 0..2 {
        let (reply, receipt) = std_mpsc::channel();
        worker.dispatch(
            StandbyCommand::Abort {
                session_id: config.session_id.clone(),
                active_offer: b.clone(),
                standby_offer: c.clone(),
                reply,
            },
            &mut sessions,
            3,
            0,
            None,
        );
        assert!(receipt.try_recv().is_err());
        abort_receipts.push(receipt);
    }
    consume(&mut worker, &mut rx, &sessions, &mut deferred).await;
    for receipt in abort_receipts {
        receipt.try_recv().unwrap().unwrap();
    }
    let (reply, receipt) = std_mpsc::channel();
    worker.dispatch(
        StandbyCommand::Abort {
            session_id: config.session_id.clone(),
            active_offer: b.clone(),
            standby_offer: c,
            reply,
        },
        &mut sessions,
        2,
        0,
        None,
    );
    receipt.try_recv().unwrap().unwrap();
    assert_eq!(worker.occupied(), 0);
    assert!(new_authority.is_current());
    publish();
    second.send_tag(5).await;
    assert!(wanted.tag_seen(5, Duration::from_secs(2)).await);

    // Timeout/failure may leave no supplemental physical owner by the time
    // the browser retires its local lease. Exact current active fence can
    // confirm absence; stale active and occupied different offers cannot.
    for (active_offer, expected) in [
        (b.clone(), Ok(())),
        (
            "superseded-active".to_owned(),
            Err(WebRtcProviderError::SessionUnavailable),
        ),
    ] {
        let (reply, receipt) = std_mpsc::channel();
        worker.dispatch(
            StandbyCommand::Abort {
                session_id: config.session_id.clone(),
                active_offer,
                standby_offer: "already-absent".to_owned(),
                reply,
            },
            &mut sessions,
            2,
            0,
            None,
        );
        assert_eq!(receipt.try_recv().unwrap(), expected);
    }
    assert!(new_authority.is_current());

    // Reserve a new physical attempt, then exact logical Close while its ICE
    // completion is pending. Active and prepared admission are revoked before
    // either physical close and the caller only receives ACK after both.
    let (create_tx, create_rx) = oneshot::channel();
    worker.fixture_prepare = Some(create_rx);
    let (reply, pending) = std_mpsc::channel();
    worker.dispatch(
        StandbyCommand::Prepare {
            config: config.clone(),
            active_offer: b.clone(),
            deadline: deadline(),
            reply,
        },
        &mut sessions,
        2,
        0,
        None,
    );
    let (reply, rejected_abort) = std_mpsc::channel();
    worker.dispatch(
        StandbyCommand::Abort {
            session_id: config.session_id.clone(),
            active_offer: b.clone(),
            standby_offer: "already-absent".to_owned(),
            reply,
        },
        &mut sessions,
        3,
        1,
        None,
    );
    assert_eq!(
        rejected_abort.try_recv().unwrap(),
        Err(WebRtcProviderError::SessionUnavailable)
    );
    assert_eq!(worker.occupied(), 1);
    assert!(new_authority.is_current());
    let (reply, closed) = std_mpsc::channel();
    let command = LiveWebRtcCommand::Close {
        session_id: config.session_id.clone(),
        offer_id: Some(b),
        deadline: deadline(),
        reply,
    };
    assert!(worker.before_control(command, &mut sessions).is_none());
    assert!(!new_authority.is_current());
    assert!(closed.try_recv().is_err());
    let (aborted, offer) = prepared_fixture(&config, close_pending_net).await;
    let aborted_authority = aborted.ingress_authority.clone();
    assert!(create_tx.send(Ok((aborted, offer))).is_ok());
    consume(&mut worker, &mut rx, &sessions, &mut deferred).await;
    assert_eq!(
        pending.try_recv().unwrap(),
        Err(WebRtcProviderError::SessionUnavailable)
    );
    assert!(!aborted_authority.is_current());
    assert!(closed.try_recv().is_err());
    consume(&mut worker, &mut rx, &sessions, &mut deferred).await;
    let command = deferred.pop_front().unwrap();
    let command = worker.before_control(command, &mut sessions).unwrap();
    handle_live_webrtc_command(command, &mut sessions, &AtomicBool::new(false), None).await;
    closed.try_recv().unwrap().unwrap();
    assert!(!sessions.contains_key(&key));
    assert_eq!(worker.occupied(), 0);
    let mut recipient = sessions.remove(&recipient_key).unwrap();
    recipient.mark_retiring(&recipient_key);
    bounded_peer_close(&recipient.peer_connection)
        .await
        .unwrap();
    first.peer.close().await.unwrap();
    second.peer.close().await.unwrap();
    wanted.peer.close().await.unwrap();
    router.lock().await.stop().await.unwrap();
}
