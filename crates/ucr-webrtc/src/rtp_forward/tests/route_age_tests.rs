use super::*;

#[test]
fn warning_does_not_extend_snapshot_lifetime() {
    for (ms, warned, expired) in [
        (749, false, false),
        (750, true, false),
        (999, true, false),
        (1000, true, true),
        (1300, true, true),
        (2100, true, true),
    ] {
        let age = Duration::from_millis(ms);
        assert_eq!(age >= RTP_ROUTE_WARN_AGE, warned, "{ms}");
        assert_eq!(route_snapshot_expired(age), expired, "{ms}");
    }
}

#[test]
fn stalled_refresh_preserves_ingress_but_stops_charge_and_egress() {
    let session = |name| SessionId::from_opaque(ucr_model::OpaqueId::new(name).unwrap());
    let a = session("r15-flow-a");
    let b = session("r15-flow-b");
    let (ka, kb) = (key(&a), key(&b));
    let source = Arc::new(RtpEndpoint::new(Weak::new()));
    let target = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(ka.clone(), Arc::clone(&source));
        hub.insert(kb.clone(), Arc::clone(&target));
    }
    let charged = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&charged);
    let meter = Arc::new(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
        true
    });
    let kind = RtpRouteKind::Audio;
    let flow = &source.flow[kind.index()];
    set_rtp_routes(&a, Some(vec![b.clone()]), None, None, Some(meter.clone()));
    assert!(charge_route(&ka, &source, &kb, &target, kind, 120).is_ok());
    assert_eq!(charged.load(Ordering::Relaxed), 1);
    assert_eq!(
        empty_route_reason(&ka, &source, RtpRouteKind::Video),
        RouteDrop::Denied
    );
    {
        let mut routes = ROUTES.lock().unwrap();
        routes.get_mut(&ka).unwrap().at = Instant::now().checked_sub(RTP_ROUTE_MAX_AGE).unwrap();
    }
    for _ in 0..3 {
        flow.ingress.fetch_add(1, Ordering::Relaxed);
        let dropped = charge_route(&ka, &source, &kb, &target, kind, 120).unwrap_err();
        assert_eq!(dropped, RouteDrop::Stale);
        flow.record_drop(dropped);
    }
    let snapshot = flow.snapshot();
    assert_eq!(
        (
            snapshot.ingress_packets,
            snapshot.egress_packets,
            snapshot.stale_routes
        ),
        (3, 0, 3)
    );
    assert_eq!(
        charged.load(Ordering::Relaxed),
        1,
        "stale packets never touch quota"
    );
    set_rtp_routes(&a, Some(vec![b.clone()]), None, None, Some(meter));
    assert!(charge_route(&ka, &source, &kb, &target, kind, 120).is_ok());
    assert_eq!(charged.load(Ordering::Relaxed), 2);
    let new_target = Arc::new(RtpEndpoint::new(Weak::new()));
    HUB.lock()
        .unwrap()
        .insert(kb.clone(), Arc::clone(&new_target));
    assert_eq!(
        charge_route(&ka, &source, &kb, &target, kind, 120),
        Err(RouteDrop::PeerReplaced)
    );
    assert_eq!(
        new_target.flow[kind.index()].snapshot(),
        RtpStreamFlowCounters::default()
    );
    let mut hub = HUB.lock().unwrap();
    hub.remove(&ka);
    hub.remove(&kb);
    ROUTES.lock().unwrap().remove(&ka);
}
