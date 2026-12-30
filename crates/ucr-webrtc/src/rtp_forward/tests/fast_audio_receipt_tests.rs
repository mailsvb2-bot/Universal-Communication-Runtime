use super::*;

#[tokio::test]
async fn stalled_optional_loss_write_cannot_consume_the_receipt_tick() {
    let before = RTP_LOSS_RELAY_TIMEOUTS.load(Ordering::Relaxed);
    assert!(!bounded_loss_relay(std::future::pending::<Result<usize, ()>>()).await);
    assert!(!bounded_loss_relay(std::future::pending::<Result<usize, ()>>()).await);
    assert!(RTP_LOSS_RELAY_TIMEOUTS.load(Ordering::Relaxed) >= before + 2);
    // The peer's normal writes remain usable, and a timed-out or empty
    // write is never counted as a relayed RR. Even two stuck optional
    // writes plus the established AudioReceipts budget fit one tick.
    assert!(bounded_loss_relay(async { Ok::<usize, ()>(12) }).await);
    assert!(!bounded_loss_relay(async { Ok::<usize, ()>(0) }).await);
    assert!(!bounded_loss_relay(async { Err::<usize, ()>(()) }).await);
    assert!(
        2 * RTP_LOSS_RELAY_WRITE_TIMEOUT + Duration::from_millis(40) < RTP_LOSS_FEEDBACK_INTERVAL
    );
}

#[tokio::test]
async fn visual_writer_and_keyframe_control_cannot_pin_the_canonical_media_owner() {
    let pending = || std::future::pending::<Result<usize, webrtc::Error>>();
    let outer = Duration::from_millis(300);
    let epoch = (2, 3);
    let packet = webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: 71,
            ..Default::default()
        },
        payload: bytes::Bytes::from_static(&[1, 2, 3]),
    };
    let mut history = PacketHistory::new();
    history.reference_pending = true;
    for kind in [RtpRouteKind::Video, RtpRouteKind::Screen] {
        let stalled = tokio::time::timeout(outer, media_write(kind, None, pending()))
            .await
            .expect("stalled visual writer must yield before next media observation");
        assert!(stalled.timed_out);
        assert!(!stalled.accepted && !stalled.transmitted);
        assert!(!history.observe_write(&packet, 100, &stalled, kind, epoch));
        assert!(history.slots[71 % RTP_HISTORY_SLOTS].is_none());
        assert!(history.reference_pending);
    }
    let next = AtomicU64::new(0);
    assert!(reserve_keyframe(&next, 100));
    let before = RTP_KEYFRAME_WRITE_TIMEOUTS.load(Ordering::Relaxed);
    assert!(
        !tokio::time::timeout(outer, write_keyframe_request(&next, 100, pending()))
            .await
            .expect("stalled PLI must not pin the media owner")
    );
    assert!(RTP_KEYFRAME_WRITE_TIMEOUTS.load(Ordering::Relaxed) > before);
    assert!(
        history.reference_pending,
        "uncertain PLI does not clear pending reference"
    );
    assert!(!reserve_keyframe(&next, 200));
    assert!(reserve_keyframe(&next, 400));
    let empty = async { Ok::<usize, webrtc::Error>(0) };
    assert!(!write_keyframe_request(&next, 400, empty).await);
    assert!(!reserve_keyframe(&next, 449));
    assert!(reserve_keyframe(&next, 450));
    let sent = async { Ok::<usize, webrtc::Error>(8) };
    assert!(write_keyframe_request(&next, 450, sent).await);
    retry_empty_keyframe(&next, 400);
    assert!(!reserve_keyframe(&next, 699));
    assert!(reserve_keyframe(&next, 700));
    let written = media_write(RtpRouteKind::Video, None, async { Ok(3) }).await;
    assert!(history.observe_write(&packet, 150, &written, RtpRouteKind::Video, epoch));
    let stored = history.slots[71 % RTP_HISTORY_SLOTS].as_ref().unwrap();
    assert_eq!(stored.transmitted_epoch, Some(epoch));
    assert_eq!(stored.packet.payload, packet.payload);
    // Speech is independent: the optional-camera deadline cannot drop a
    // normally completing speech write, even if a visual batch expired.
    let speech = media_write(
        RtpRouteKind::Audio,
        Some(tokio::time::Instant::now()),
        async { Ok(5) },
    )
    .await;
    assert!(speech.transmitted && !speech.timed_out);
    let stalled = tokio::time::timeout(outer, media_write(RtpRouteKind::Audio, None, pending()))
        .await
        .expect("stalled speech must yield to later packets");
    assert!(stalled.timed_out && !stalled.accepted && !stalled.transmitted);
}

#[tokio::test]
async fn optional_speech_repair_yields_at_its_deadline_without_cutting_normal_speech() {
    let deadline = tokio::time::Instant::now() + RTP_SPEECH_REPAIR_BATCH_TIMEOUT;
    let stalled = subscriber_media_write(
        RtpRouteKind::Audio,
        SubscriberWritePolicy::OptionalSpeechRepair(deadline),
        std::future::pending(),
    )
    .await;
    assert!(stalled.timed_out && !stalled.accepted && !stalled.transmitted);
    let polled = std::cell::Cell::new(false);
    let late = subscriber_media_write(
        RtpRouteKind::Audio,
        SubscriberWritePolicy::OptionalSpeechRepair(deadline),
        async {
            polled.set(true);
            Ok(10)
        },
    )
    .await;
    assert!(
        late.timed_out && !polled.get(),
        "expired optional repair cannot submit another write"
    );
    let normal = subscriber_media_write(
        RtpRouteKind::Audio,
        SubscriberWritePolicy::Ordinary(Some(deadline)),
        async {
            tokio::time::sleep(RTP_SPEECH_REPAIR_BATCH_TIMEOUT + Duration::from_millis(5)).await;
            Ok(10)
        },
    )
    .await;
    assert!(
        normal.transmitted && !normal.timed_out,
        "fresh ordinary speech retains its independent writer"
    );
}

#[tokio::test]
async fn visual_repair_batch_does_not_submit_after_its_absolute_deadline() {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
    let first = tokio::time::timeout(
        Duration::from_millis(250),
        media_write(RtpRouteKind::Video, Some(deadline), std::future::pending()),
    )
    .await
    .expect("repair must yield at the batch deadline");
    assert!(first.timed_out && !first.transmitted);
    let submitted = AtomicU64::new(0);
    let next = media_write(RtpRouteKind::Video, Some(deadline), async {
        submitted.fetch_add(1, Ordering::Relaxed);
        Ok(6)
    })
    .await;
    assert!(next.timed_out && !next.accepted);
    assert_eq!(submitted.load(Ordering::Relaxed), 0);
    let fresh = media_write(RtpRouteKind::Video, None, async { Ok(6) }).await;
    assert!(fresh.transmitted);
}

#[test]
fn v2_counts_only_fresh_media_not_duplicates_or_late_packets() {
    let endpoint = RtpEndpoint::new(Weak::new());
    let mut sequence = PublisherSequence::default();
    for seq in [65534u16, 65535, 0, 0, 65535, 1, 3, 2] {
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: seq,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[1]),
        };
        assert_eq!(
            sequence.observe_forwarded_packet(&endpoint, RtpRouteKind::Audio, &packet),
            None
        );
    }
    assert_eq!(endpoint.audio_received.load(Ordering::Acquire), 8);
    assert_eq!(endpoint.audio_unique_received.load(Ordering::Acquire), 5);
    let empty = webrtc::rtp::packet::Packet::default();
    assert_eq!(
        sequence.observe_forwarded_packet(&endpoint, RtpRouteKind::Audio, &empty),
        None
    );
    assert_eq!(endpoint.audio_unique_received.load(Ordering::Acquire), 5);
    assert_eq!(endpoint.audio_received.load(Ordering::Acquire), 8);
    assert_eq!(
        endpoint.flow[RtpRouteKind::Audio.index()]
            .ingress
            .load(Ordering::Relaxed),
        9
    );
}

type RecordedNack = (Instant, u32, Vec<u16>);

struct RecordingRtcpWriter {
    nacks: Arc<Mutex<Vec<RecordedNack>>>,
}

impl webrtc::interceptor::RTCPWriter for RecordingRtcpWriter {
    fn write<'a, 'b, 'c, 'async_trait>(
        &'a self,
        pkts: &'b [Box<dyn rtcp::packet::Packet + Send + Sync>],
        _attributes: &'c webrtc::interceptor::Attributes,
    ) -> BoxedFuture<'async_trait, InterceptorResult<usize>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let now = Instant::now();
            for pkt in pkts {
                if let Some(nack) = pkt.as_any().downcast_ref::<TransportLayerNack>() {
                    let seqs: Vec<u16> = nack
                        .nacks
                        .iter()
                        .flat_map(
                            webrtc::rtcp::transport_feedbacks::transport_layer_nack::NackPair::packet_list,
                        )
                        .collect();
                    if let Ok(mut guard) = self.nacks.lock() {
                        guard.push((now, nack.media_ssrc, seqs));
                    }
                }
            }
            Ok(0)
        })
    }
}

// A real interceptor writer can be backpressured while its reader continues.
struct GatedPublisherNackWriter {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    written: Arc<tokio::sync::Notify>,
    armed: std::sync::atomic::AtomicBool,
    sequences: Arc<Mutex<Vec<u16>>>,
}

impl webrtc::interceptor::RTCPWriter for GatedPublisherNackWriter {
    fn write<'a, 'b, 'c, 'async_trait>(
        &'a self,
        pkts: &'b [Box<dyn rtcp::packet::Packet + Send + Sync>],
        _attributes: &'c webrtc::interceptor::Attributes,
    ) -> BoxedFuture<'async_trait, InterceptorResult<usize>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            for pkt in pkts {
                if let Some(nack) = pkt.as_any().downcast_ref::<TransportLayerNack>() {
                    if self.armed.swap(false, Ordering::AcqRel) {
                        self.started.notify_one();
                        self.release.notified().await;
                    }
                    let seqs = nack.nacks.iter().flat_map(
                        webrtc::rtcp::transport_feedbacks::transport_layer_nack::NackPair::packet_list,
                    );
                    self.sequences.lock().expect("lock").extend(seqs);
                    self.written.notify_one();
                }
            }
            Ok(0)
        })
    }
}

#[tokio::test]
async fn queued_publisher_feedback_must_cancel_recovered_gap_without_losing_live_gap() {
    check_queued_publisher_feedback(true, 0x7771).await;
}

#[tokio::test]
async fn blocked_publisher_feedback_write_cannot_starve_live_gap() {
    check_queued_publisher_feedback(false, 0x7772).await;
}

async fn check_queued_publisher_feedback(release_first: bool, ssrc: u32) {
    let mut engine = MediaEngine::default();
    register_rtp_codecs(&mut engine).expect("register codecs");
    let registry = register_rtp_interceptors(
        webrtc::interceptor::registry::Registry::new(),
        &mut engine,
        AudioDownlinkFeedback::default(),
    )
    .expect("register interceptors");
    let chain = registry.build("queued-pub-nack").expect("build");
    let writer = Arc::new(GatedPublisherNackWriter {
        started: Arc::new(tokio::sync::Notify::new()),
        release: Arc::new(tokio::sync::Notify::new()),
        written: Arc::new(tokio::sync::Notify::new()),
        armed: std::sync::atomic::AtomicBool::new(true),
        sequences: Arc::new(Mutex::new(Vec::new())),
    });
    let _bound = chain.bind_rtcp_writer(writer.clone()).await;
    let reader = Arc::new(SeqRtpReader {
        seqs: Arc::new(Mutex::new(VecDeque::from([10u16, 12, 14, 13, 16, 11]))),
    });
    let mut info = StreamInfo {
        ssrc,
        ..Default::default()
    };
    info.rtcp_feedback
        .push(webrtc::interceptor::stream_info::RTCPFeedback {
            typ: "nack".to_owned(),
            parameter: String::new(),
        });
    let reader = chain.bind_remote_stream(&info, reader).await;
    let mut buf = [0u8; 64];
    let attrs = webrtc::interceptor::Attributes::new();
    for _ in 0..2 {
        reader.read(&mut buf, &attrs).await.expect("first gap");
    }
    tokio::time::timeout(Duration::from_secs(1), writer.started.notified())
        .await
        .expect("first write is blocked");
    // Sequence 13 was queued while the writer was busy, but arrived before
    // dispatch. Sequence 15 is independently still missing.
    for _ in 0..4 {
        reader
            .read(&mut buf, &attrs)
            .await
            .expect("progress while writer is blocked");
    }
    if release_first {
        writer.release.notify_one();
    }
    tokio::time::timeout(Duration::from_millis(350), async {
        loop {
            let notified = writer.written.notified();
            if writer.sequences.lock().expect("lock").contains(&15) {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("still missing sequence must be requested");
    let result = writer.sequences.lock().expect("lock").clone();
    chain.unbind_remote_stream(&info).await;
    let _ = chain.close().await;
    assert!(
        !result.contains(&13),
        "recovered packet was already present when queued NACK was sent: {result:?}"
    );
    if !release_first {
        assert!(
            !result.contains(&11),
            "timed-out write completed: {result:?}"
        );
    }
}

struct SeqRtpReader {
    seqs: Arc<Mutex<VecDeque<u16>>>,
}

impl webrtc::interceptor::RTPReader for SeqRtpReader {
    fn read<'a, 'b, 'c, 'async_trait>(
        &'a self,
        _buf: &'b mut [u8],
        attributes: &'c webrtc::interceptor::Attributes,
    ) -> BoxedFuture<
        'async_trait,
        InterceptorResult<(webrtc::rtp::packet::Packet, webrtc::interceptor::Attributes)>,
    >
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        Self: 'async_trait,
    {
        let attrs = attributes.clone();
        Box::pin(async move {
            let seq = self
                .seqs
                .lock()
                .ok()
                .and_then(|mut q| q.pop_front())
                .unwrap_or(0);
            Ok((
                webrtc::rtp::packet::Packet {
                    header: webrtc::rtp::header::Header {
                        sequence_number: seq,
                        ..Default::default()
                    },
                    payload: bytes::Bytes::from_static(&[0x90, 0x80, 0x01]),
                },
                attrs,
            ))
        })
    }
}

#[tokio::test]
async fn publisher_nack_is_immediate_and_paced() {
    let mut engine = MediaEngine::default();
    register_rtp_codecs(&mut engine).expect("register codecs");
    let registry = register_rtp_interceptors(
        webrtc::interceptor::registry::Registry::new(),
        &mut engine,
        AudioDownlinkFeedback::default(),
    )
    .expect("register interceptors");
    let chain = registry.build("test-pub-nack").expect("build chain");

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let writer: RtcpWriterArc = Arc::new(RecordingRtcpWriter {
        nacks: Arc::clone(&recorded),
    });
    let _bound_writer = chain.bind_rtcp_writer(writer).await;

    let seqs = Arc::new(Mutex::new(VecDeque::from([10u16, 12u16, 11u16])));
    let reader: RtpReaderArc = Arc::new(SeqRtpReader {
        seqs: Arc::clone(&seqs),
    });
    let mut info = StreamInfo {
        ssrc: 0x4242,
        ..Default::default()
    };
    info.rtcp_feedback
        .push(webrtc::interceptor::stream_info::RTCPFeedback {
            typ: "nack".to_owned(),
            parameter: String::new(),
        });
    let bound_reader = chain.bind_remote_stream(&info, reader).await;

    let mut buf = [0u8; 64];
    let attrs = webrtc::interceptor::Attributes::new();
    // First packet (seq 10) — no gap.
    let _ = bound_reader.read(&mut buf, &attrs).await.expect("read 10");
    // Second packet (seq 12) — gap at seq 11 must trigger immediate NACK.
    let gap_at = Instant::now();
    let _ = bound_reader.read(&mut buf, &attrs).await.expect("read 12");
    tokio::time::sleep(Duration::from_millis(8)).await;
    let first_count = recorded.lock().expect("lock").len();
    assert_eq!(
        first_count, 1,
        "missing seq 11 must trigger an immediate NACK without waiting for a 20ms poll tick"
    );
    {
        let guard = recorded.lock().expect("lock");
        assert_eq!(guard[0].1, 0x4242);
        assert_eq!(guard[0].2, vec![11]);
        assert!(guard[0].0.duration_since(gap_at) < Duration::from_millis(10));
    }

    // During the 60ms retry cooldown (wait 35ms more -> total ~43ms),
    // no duplicate NACK storm may be sent.
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert_eq!(
        recorded.lock().expect("lock").len(),
        1,
        "missing seq 11 must be paced (no 20ms duplicate NACK storm)"
    );

    // After the 60ms cooldown elapses, one paced retry NACK is sent.
    tokio::time::sleep(Duration::from_millis(45)).await;
    let after_retry = recorded.lock().expect("lock").len();
    assert_eq!(after_retry, 2, "one paced retry NACK after cooldown");

    // Late packet (seq 11) arrives -> cancels further NACKs.
    let _ = bound_reader.read(&mut buf, &attrs).await.expect("read 11");
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert_eq!(
        recorded.lock().expect("lock").len(),
        2,
        "late arrival of seq 11 must cancel further NACKs"
    );

    chain.unbind_remote_stream(&info).await;
    let _ = chain.close().await;
}

#[test]
fn publisher_nack_stream_immediate_pacing_cancel_expiry_and_wrap() {
    let mut s = PublisherNackStream::default();
    // Initial packet: no gap.
    assert!(s.observe_rtp(65534, 1_000).is_empty());
    // Wraparound gap: 65535 and 0 are missing -> immediate NACK at t=1000.
    assert_eq!(s.observe_rtp(1, 1_000), vec![65535, 0]);
    // Within retry cooldown (<60ms): no duplicate NACK.
    assert!(s.poll_retries(1_020).is_empty());
    assert!(s.poll_retries(1_059).is_empty());
    // At 60ms cooldown: paced retry for both missing seqs.
    assert_eq!(s.poll_retries(1_060), vec![0, 65535]);
    // Late arrival of seq 65535 cancels it immediately.
    assert!(s.observe_rtp(65535, 1_090).is_empty());
    assert_eq!(s.poll_retries(1_120), vec![0]);
    // Exhaust attempts / max age -> bounded expiry stops infinite NACK storms.
    assert_eq!(s.poll_retries(1_180), vec![0]);
    assert_eq!(s.poll_retries(1_240), vec![0]);
    assert_eq!(s.poll_retries(1_300), vec![0]);
    assert!(
        s.poll_retries(1_360).is_empty(),
        "exhausted attempts (6) must expire cleanly"
    );
    // Max age expiry even with fewer attempts.
    assert_eq!(s.observe_rtp(3, 2_000), vec![2]);
    assert!(
        s.poll_retries(2_000 + PUBLISHER_NACK_MAX_AGE_MS + 1)
            .is_empty(),
        "stale gap past max age must expire"
    );
    // Huge gap (> PUBLISHER_NACK_MAX_GAP) does not flood NACKs.
    assert!(
        s.observe_rtp(3 + PUBLISHER_NACK_MAX_GAP + 5, 3_000)
            .is_empty()
    );
}

struct CaptureRtcpWriter(Mutex<Vec<Vec<ReceptionReport>>>);

impl webrtc::interceptor::RTCPWriter for CaptureRtcpWriter {
    fn write<'a, 'b, 'c, 'async_trait>(
        &'a self,
        pkts: &'b RtcpBatch,
        _attributes: &'c webrtc::interceptor::Attributes,
    ) -> BoxedFuture<'async_trait, InterceptorResult<usize>>
    where
        'a: 'async_trait,
        'b: 'async_trait,
        'c: 'async_trait,
        Self: 'async_trait,
    {
        let reports: Vec<ReceptionReport> = pkts
            .iter()
            .filter_map(|p| p.as_any().downcast_ref::<ReceiverReport>())
            .flat_map(|rr| rr.reports.iter().cloned())
            .collect();
        self.0.lock().unwrap().push(reports);
        Box::pin(async move { Ok(pkts.len().max(1)) })
    }
}

fn observe_uplink_range(
    publisher: &RtpEndpoint,
    audio_rev: u64,
    video_rev: u64,
    seqs: std::ops::RangeInclusive<u16>,
    epoch: (u64, u64),
    dropped_video_seq: Option<u16>,
) {
    for seq in seqs {
        assert!(
            publisher
                .audio_feedback
                .observe_bound_sequence(audio_rev, seq, Some(epoch))
        );
        if dropped_video_seq != Some(seq) {
            assert!(
                publisher
                    .video_feedback
                    .observe_bound_sequence(video_rev, seq, Some(epoch))
            );
        }
    }
}

async fn write_uplink_rr(
    writer: &DownlinkLossWriter,
    captured: &CaptureRtcpWriter,
    reports: Vec<ReceptionReport>,
) -> Vec<ReceptionReport> {
    use webrtc::interceptor::RTCPWriter;
    let batch: Vec<Box<dyn rtcp::packet::Packet + Send + Sync>> = vec![Box::new(ReceiverReport {
        ssrc: 0,
        reports,
        profile_extensions: bytes::Bytes::new(),
    })];
    writer
        .write(&batch, &webrtc::interceptor::Attributes::new())
        .await
        .unwrap();
    captured.0.lock().unwrap().last().unwrap().clone()
}

#[tokio::test]
async fn uplink_cross_epoch_rr_is_isolated_while_same_epoch_loss_passes_through() {
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let (audio_ssrc, video_ssrc) = (0x1111_2222, 0x3333_4444);
    let audio_rev = publisher.audio_feedback.bind(audio_ssrc);
    let video_rev = publisher.video_feedback.bind(video_ssrc);
    let feedback = AudioDownlinkFeedback::default();
    feedback
        .bind("uplink-epoch-isolation-pub".into(), &publisher)
        .unwrap();
    let captured = Arc::new(CaptureRtcpWriter(Mutex::new(Vec::new())));
    let writer = DownlinkLossWriter {
        inner: captured.clone(),
        feedback,
    };
    let report = |ssrc, fraction_lost, last_sequence_number| ReceptionReport {
        ssrc,
        fraction_lost,
        total_lost: 0,
        last_sequence_number,
        jitter: 0,
        last_sender_report: 0,
        delay: 0,
    };

    // Epoch (0, 0): initial steady-state ingress and baseline RR.
    observe_uplink_range(&publisher, audio_rev, video_rev, 100..=120, (0, 0), None);
    let _written = write_uplink_rr(
        &writer,
        &captured,
        vec![report(audio_ssrc, 0, 120), report(video_ssrc, 0, 120)],
    )
    .await;

    // Handover to epoch (0, 1): blackout drops 121..=150; new path delivers
    // 151..=170 cleanly for audio, and drops seq 160 (1/20 = 12/256) for video.
    publisher.feedback_epoch.store(1, Ordering::Release);
    observe_uplink_range(
        &publisher,
        audio_rev,
        video_rev,
        151..=170,
        (0, 1),
        Some(160),
    );
    // Raw stock webrtc-rs RR reports 62.5% (160) on audio and 91.8% (235) on video.
    let written = write_uplink_rr(
        &writer,
        &captured,
        vec![report(audio_ssrc, 160, 170), report(video_ssrc, 235, 170)],
    )
    .await;
    {
        let mixed = &written;
        assert_eq!(
            mixed[0].fraction_lost, 0,
            "Mixed audio RR must isolate blackout loss to exact 0% current-epoch loss"
        );
        assert_eq!(
            mixed[1].fraction_lost, 12,
            "Mixed video RR must isolate blackout loss to exact 1/20 (12/256) current-epoch loss"
        );
    }

    // Subsequent clean same-epoch RR on (0, 1) with genuine 15% loss (38/256) passes through.
    observe_uplink_range(&publisher, audio_rev, video_rev, 171..=200, (0, 1), None);
    let written = write_uplink_rr(
        &writer,
        &captured,
        vec![report(audio_ssrc, 38, 200), report(video_ssrc, 51, 200)],
    )
    .await;
    {
        let current = &written;
        assert_eq!(
            current[0].fraction_lost, 38,
            "same-epoch audio loss must pass through accurately"
        );
        assert_eq!(
            current[1].fraction_lost, 51,
            "same-epoch video loss must pass through accurately"
        );
    }

    // Unknown cross-epoch RR (epoch bumped to (0, 2) before any (0, 2) packets arrive)
    // with raw 91.8% (235) must be suppressed to 0.
    publisher.feedback_epoch.store(2, Ordering::Release);
    let written = write_uplink_rr(
        &writer,
        &captured,
        vec![report(audio_ssrc, 235, 200), report(video_ssrc, 235, 200)],
    )
    .await;
    {
        let unknown = &written;
        assert_eq!(
            unknown[0].fraction_lost, 0,
            "Unknown audio RR must be zeroed"
        );
        assert_eq!(
            unknown[1].fraction_lost, 0,
            "Unknown video RR must be zeroed"
        );
    }
}

#[tokio::test]
async fn downlink_cross_epoch_subscriber_rr_is_not_recorded_or_merged() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("downlink-epoch-iso-src");
    let target = id("downlink-epoch-iso-dst");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), Arc::clone(&publisher));
        hub.insert(dst.clone(), Arc::clone(&subscriber));
    }
    set_rtp_routes(
        &source,
        Some(vec![target.clone()]),
        Some(vec![target.clone()]),
        None,
        Some(Arc::new(|_| true)),
    );
    let audio_ssrc = 0x5555_6666;
    let video_ssrc = 0x7777_8888;
    publisher.audio_feedback.bind(audio_ssrc);
    publisher.video_feedback.bind(video_ssrc);
    subscriber
        .audio_history
        .lock()
        .unwrap()
        .bind(&src, &publisher, &subscriber, 100, 1_000);
    subscriber
        .video_history
        .lock()
        .unwrap()
        .bind(&src, &publisher, &subscriber, 100, 1_000);
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.clone(), &publisher).unwrap();

    let generations = publisher.leg_generations(&subscriber);
    let send_egress = |seq, epoch| {
        send_downlink_rr_test_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            generations,
            seq,
            epoch,
        )
    };

    // Epoch (0, 0): establish baseline on both audio and video.
    for seq in 100..=105_u16 {
        send_egress(seq, (0, 0)).await;
    }
    for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 105, Some(0));
    }

    // Subscriber switches path -> epoch (0, 1). Egress resumes at seq 150..=165.
    subscriber.feedback_epoch.store(1, Ordering::Release);
    for seq in 150..=165_u16 {
        send_egress(seq, (0, 1)).await;
    }

    // Cross-epoch RR spanning (0, 0) -> (0, 1) with 70.3% (180/256) blackout loss
    // must NOT be recorded into SubscriberLoss or merged into the unswitched peer's RR.
    for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 180, 160, Some(40));
    }
    assert_eq!(
        feedback.held(now_ms()),
        None,
        "cross-epoch audio RR must not be held for downlink merge"
    );
    assert!(
        take_feedback(&src, &publisher, RtpRouteKind::Video).is_none(),
        "cross-epoch video RR must not be recorded into SubscriberLoss"
    );

    // Subsequent same-epoch RR on (0, 1) with genuine 20% (1/5 = 51/256) loss IS recorded and merged.
    for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
        record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 165, Some(41));
    }
    assert_eq!(
        feedback.held(now_ms()),
        Some((audio_ssrc, 51)),
        "same-epoch audio loss must be recorded and held for merge"
    );
    let video_rr = take_feedback(&src, &publisher, RtpRouteKind::Video)
        .expect("same-epoch video loss must be recorded");
    assert_eq!(video_rr.reports[0].fraction_lost, 51);

    assert_rebound_downlink_intervals(
        (&src, &publisher),
        (&dst, &subscriber),
        &feedback,
        audio_ssrc,
        send_egress,
    )
    .await;

    set_rtp_routes(&source, None, None, None, None);
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

async fn send_downlink_rr_test_egress(
    source: (&str, &Arc<RtpEndpoint>),
    target: (&str, &Arc<RtpEndpoint>),
    generations: (u64, u64),
    seq: u16,
    epoch: (u64, u64),
) {
    for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: seq,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x10, 0x20, 0x30]),
        };
        record_subscriber_egress(
            source,
            target,
            kind,
            test_leg_stamp(target.1, kind, generations, epoch),
            &packet,
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
    }
}

async fn assert_rebound_downlink_intervals<Fut: std::future::Future<Output = ()>>(
    (src, publisher): (&str, &Arc<RtpEndpoint>),
    (dst, subscriber): (&str, &Arc<RtpEndpoint>),
    feedback: &AudioDownlinkFeedback,
    audio_ssrc: u32,
    send_egress: impl Fn(u16, (u64, u64)) -> Fut,
) {
    // The active restart can also reset the forwarding history while
    // retaining the receiver's outbound sequence space. The old code
    // discarded the RR boundary here and recorded the first mixed 40/256
    // fraction as current. Test both a new epoch and a rebind in the same
    // epoch: neither can grant clean proof or veto the current route using
    // the retired interval. A genuinely adverse next interval still wins.
    for (previous_epoch, epoch, start, old_total) in
        [((0, 1), (0, 2), 171_u16, 41_u32), ((0, 2), (0, 2), 221, 49)]
    {
        // These packets were attempted on the old binding after its last
        // RR, so an interval covering them is positively mixed.
        for seq in start - 5..start {
            send_egress(seq, previous_epoch).await;
        }
        subscriber.feedback_epoch.store(epoch.1, Ordering::Release);
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            let mut history = subscriber.outbound(kind).0.lock().unwrap();
            history.reset_keep_numbering();
            history.bind(src, publisher, subscriber, start, 2_000);
        }
        for seq in start..start + 45 {
            send_egress(seq, epoch).await;
        }
        let first = u32::from(start + 19);
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            record_subscriber_loss_with_total(
                dst,
                subscriber,
                kind,
                40,
                first,
                Some(old_total + 4),
            );
        }
        assert_eq!(
            feedback.held(now_ms()),
            None,
            "mixed report after history reset"
        );
        assert!(take_feedback(src, publisher, RtpRouteKind::Video).is_none());
        for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
            record_subscriber_loss_with_total(
                dst,
                subscriber,
                kind,
                40,
                first + 25,
                Some(old_total + 8),
            );
        }
        assert_eq!(
            feedback.held(now_ms()),
            Some((audio_ssrc, 40)),
            "genuine current adverse interval"
        );
        assert_eq!(
            take_feedback(src, publisher, RtpRouteKind::Video)
                .unwrap()
                .reports[0]
                .fraction_lost,
            40
        );
    }

    // Control: after the RR at 265 the old leg has no uncovered slots.
    // A new binding's first fully current RR must retain true adverse loss.
    for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
        let mut history = subscriber.outbound(kind).0.lock().unwrap();
        history.reset_keep_numbering();
        history.bind(src, publisher, subscriber, 266, 3_000);
    }
    for seq in 266..=290 {
        send_egress(seq, (0, 2)).await;
    }
    for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
        record_subscriber_loss_with_total(dst, subscriber, kind, 40, 290, Some(61));
    }
    assert_eq!(
        feedback.held(now_ms()),
        Some((audio_ssrc, 40)),
        "genuine first current interval after reset"
    );
    assert_eq!(
        take_feedback(src, publisher, RtpRouteKind::Video)
            .unwrap()
            .reports[0]
            .fraction_lost,
        40
    );
}

#[test]
fn subscriber_video_history_miss_wakes_tracked_uplink_gap_within_budget() {
    let ssrc = 0x5A5A_1234;
    let stream = Arc::new(Mutex::new(PublisherNackStream::default()));
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let handle = PublisherVideoNackHandle {
        ssrc,
        stream: Arc::clone(&stream),
        immediate_tx: tx,
    };
    PUBLISHER_VIDEO_NACK_STREAMS
        .lock()
        .unwrap()
        .entry(ssrc)
        .or_default()
        .push(handle);
    let publisher = RtpEndpoint::new(Weak::new());
    publisher.attach_publisher_video_nack(ssrc);
    let t0 = now_ms();
    {
        let mut s = stream.lock().unwrap();
        assert!(s.observe_rtp(10, t0).is_empty());
        assert_eq!(s.observe_rtp(12, t0), vec![11]);
    }
    // Cooldown: the first uplink NACK was just sent, no duplicate.
    publisher.retry_uplink_video_nack(&[11]);
    assert!(rx.try_recv().is_err(), "cooldown prevents a duplicate");
    // The process clock starts near zero; let it pass one retry cooldown.
    std::thread::sleep(std::time::Duration::from_millis(
        PUBLISHER_NACK_RETRY_MS + 20,
    ));
    // Untracked sequence (e.g. padding or never a detected gap).
    stream
        .lock()
        .unwrap()
        .missing
        .get_mut(&11)
        .unwrap()
        .last_nacked = t0.saturating_sub(PUBLISHER_NACK_RETRY_MS);
    publisher.retry_uplink_video_nack(&[77]);
    assert!(rx.try_recv().is_err(), "untracked sequence is not retried");
    // Genuine tracked uplink gap past the cooldown: immediate retry.
    publisher.retry_uplink_video_nack(&[11]);
    let batch = rx.try_recv().expect("immediate uplink NACK");
    assert_eq!(batch.ssrc, ssrc);
    let state = stream.lock().unwrap();
    assert_eq!(batch.entries, vec![(11, state.missing[&11])]);
    drop(state);
    assert_eq!(stream.lock().unwrap().missing[&11].attempts, 2);
    // Exhausted budget.
    {
        let mut s = stream.lock().unwrap();
        let e = s.missing.get_mut(&11).unwrap();
        e.attempts = PUBLISHER_NACK_MAX_ATTEMPTS;
        e.last_nacked = t0.saturating_sub(PUBLISHER_NACK_RETRY_MS);
    }
    publisher.retry_uplink_video_nack(&[11]);
    assert!(rx.try_recv().is_err(), "exhausted budget is not retried");
    // Expired TTL.
    std::thread::sleep(std::time::Duration::from_millis(
        PUBLISHER_NACK_MAX_AGE_MS + 20,
    ));
    {
        let mut s = stream.lock().unwrap();
        s.missing.insert(
            11,
            PendingPublisherNack {
                generation: 1,
                first_seen: t0.saturating_sub(PUBLISHER_NACK_MAX_AGE_MS + 1),
                last_nacked: t0.saturating_sub(PUBLISHER_NACK_RETRY_MS),
                attempts: 1,
            },
        );
    }
    publisher.retry_uplink_video_nack(&[11]);
    assert!(rx.try_recv().is_err(), "expired gap is not retried");
    // Replaced stream (new epoch) with the same SSRC: old handle is stale.
    let replacement = Arc::new(Mutex::new(PublisherNackStream::default()));
    {
        let mut s = replacement.lock().unwrap();
        s.observe_rtp(10, t0);
        s.observe_rtp(12, t0);
        s.missing.get_mut(&11).unwrap().last_nacked = t0.saturating_sub(PUBLISHER_NACK_RETRY_MS);
    }
    {
        let mut reg = PUBLISHER_VIDEO_NACK_STREAMS.lock().unwrap();
        let list = reg.get_mut(&ssrc).unwrap();
        list.clear();
        list.push(PublisherVideoNackHandle {
            ssrc,
            stream: Arc::clone(&replacement),
            immediate_tx: handle_tx_clone(&publisher),
        });
    }
    publisher.retry_uplink_video_nack(&[11]);
    assert!(rx.try_recv().is_err(), "stale stream epoch is not woken");
    PUBLISHER_VIDEO_NACK_STREAMS.lock().unwrap().remove(&ssrc);
}

fn handle_tx_clone(publisher: &RtpEndpoint) -> tokio::sync::mpsc::Sender<ImmediateNackBatch> {
    publisher
        .publisher_video_nack
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .immediate_tx
        .clone()
}
