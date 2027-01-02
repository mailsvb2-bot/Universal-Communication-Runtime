mod fast_audio_receipt_tests;
mod route_age_tests;

use std::collections::{HashSet, VecDeque};

use webrtc::{
    rtcp::{
        receiver_report::ReceiverReport,
        reception_report::ReceptionReport,
        sender_report::SenderReport,
        transport_feedbacks::transport_layer_cc::{PacketStatusChunk, SymbolTypeTcc},
    },
    track::track_local::TrackLocalWriter,
};

use super::*;
use super::{
    feedback::{
        AudioDownlinkObservation, AudioDownlinkUnavailable, AudioReceiptScope, BoxedFuture,
        DownlinkLossWriter, ImmediateNackBatch, InterceptorResult, PUBLISHER_NACK_MAX_AGE_MS,
        PUBLISHER_NACK_MAX_ATTEMPTS, PUBLISHER_NACK_MAX_GAP, PUBLISHER_NACK_RETRY_MS,
        PUBLISHER_VIDEO_NACK_STREAMS, PendingPublisherNack, PublisherIngressInterval,
        PublisherNackStream, PublisherReportInterval, RtcpBatch, RtcpWriterArc, RtpReaderArc,
        StreamInfo, SubscriberLoss, audio_receipt_provenance, audio_receipt_provenance_with_twcc,
        bounded_loss_relay, direct_audio_downlink, direct_audio_observation,
        direct_audio_observation_checked, direct_audio_twcc_observation, direct_video_observation,
        extend_sequence, loss_feedback_report, merge_downlink_loss, receipt_allowed,
        record_subscriber_loss, take_feedback, transmitted_audio_provenance,
        transmitted_audio_report,
    },
    history::{
        LegNumbering, RTP_HISTORY_SLOTS, RTP_RESEND_GAP_MS, RTP_UNRECOVERABLE_AFTER_MS,
        ReceiverLossObservation, TEMPORAL_OFFSET_HISTORY_CAP, TemporalSelection,
        repair_epoch_current, take_due_video_repair, video_repair_deadline, vp8_picture_id,
        vp8_temporal_layer,
    },
    twcc::{
        TWCC_SLOTS, TWCC_TICKET, TWCC_TTL_MS, TwccWireWriter, observe_subscriber_twcc_at,
        observe_subscriber_twcc_with_context, select_current_twcc_audio_repair,
        select_current_twcc_video_repair, twcc_seq, twcc_statuses,
    },
};

const UNBOUND_TEST_STAMP: LegStamp = LegStamp {
    generations: (0, 0),
    epoch: (0, 0),
    revision: 0,
};

fn test_leg_stamp(
    endpoint: &RtpEndpoint,
    kind: RtpRouteKind,
    generations: (u64, u64),
    epoch: (u64, u64),
) -> LegStamp {
    LegStamp {
        generations,
        epoch,
        revision: endpoint.outbound(kind).0.lock().unwrap().binding_revision,
    }
}

async fn write_counted_rtp(
    kind: RtpRouteKind,
    local: &TrackLocalStaticRTP,
    packet: &webrtc::rtp::packet::Packet,
    flow: &StreamFlow,
) -> RtpWriteOutcome {
    let outcome = media_write(kind, None, local.write_rtp(packet)).await;
    count_rtp_write(&outcome, flow);
    outcome
}

#[test]
fn audio_is_not_lip_synced_to_video() {
    // Browsers lip-sync tracks that share an msid stream id; speech must
    // not be time-stretched to follow the E2EE video delay.
    let endpoint = RtpEndpoint::new(Weak::new());
    assert_eq!(endpoint.audio.stream_id(), RTP_AUDIO_STREAM_ID);
    assert_eq!(endpoint.video.stream_id(), RTP_VIDEO_STREAM_ID);
    assert_eq!(endpoint.screen.stream_id(), RTP_VIDEO_STREAM_ID);
    assert_ne!(RTP_AUDIO_STREAM_ID, RTP_VIDEO_STREAM_ID);
    // Native-RTP detection in the client keys on "a=msid:ucr-e2ee ".
    assert_eq!(RTP_VIDEO_STREAM_ID, "ucr-e2ee");
    assert!(!RTP_AUDIO_STREAM_ID.contains(char::is_whitespace));
}

#[test]
fn flag_value_parsing_is_strict() {
    let on = |value: &str| value.trim().eq_ignore_ascii_case("rtp");
    assert!(on("rtp") && on(" RTP "));
    assert!(!on("") && !on("1") && !on("true") && !on("datachannel"));
}

#[test]
fn codecs_never_offer_audio_level() {
    let opus = opus_capability();
    assert!(opus.sdp_fmtp_line.contains("useinbandfec=1"));
    let mut engine = MediaEngine::default();
    register_rtp_codecs(&mut engine).expect("codecs");
    // No header extension is registered here; the audio-level URI must
    // never be part of the RTP prototype configuration.
    let source = concat!(
        include_str!("../mod.rs"),
        include_str!("../feedback.rs"),
        include_str!("../history.rs"),
        include_str!("../twcc.rs"),
    );
    for name in ["ssrc-audio-level", "csrc-audio-level"] {
        let uri = format!("\"urn:ietf:params:rtp-hdrext:{name}\"");
        assert!(!source.contains(&uri));
    }
}

#[test]
fn subscriber_leg_numbering_survives_publisher_restart() {
    let packet = |ssrc: u32, seq: u16, ts: u32| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            ssrc,
            sequence_number: seq,
            timestamp: ts,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut leg = LegNumbering::default();
    // First publisher stream is forwarded transparently.
    let mut p = packet(1, 65_534, 1_000);
    leg.map(&mut p, 48_000, 10_000);
    assert_eq!(
        (p.header.sequence_number, p.header.timestamp),
        (65_534, 1_000)
    );
    let mut p = packet(1, 65_535, 1_960);
    leg.map(&mut p, 48_000, 10_020);
    // Publisher recovery: new SSRC, random base far BEHIND the old one.
    let mut p = packet(2, 30_000, 7);
    leg.map(&mut p, 48_000, 10_520);
    assert_eq!(
        p.header.sequence_number, 0,
        "continues at last + 1 (wrapping)"
    );
    assert_eq!(p.header.timestamp, 1_960 + 24_000, "advances by wall clock");
    let mut p = packet(2, 30_001, 967);
    leg.map(&mut p, 48_000, 10_540);
    assert_eq!(
        (p.header.sequence_number, p.header.timestamp),
        (1, 1_960 + 24_000 + 960)
    );
    // A delayed packet *before* the first forwarded packet of the new
    // stream overlaps the previous media and cannot be sent on this leg.
    let mut late = packet(2, 29_999, 0);
    assert!(!leg.map(&mut late, 48_000, 10_560));
    assert_eq!(late.header.sequence_number, 65_535);
    let mut repair = packet(2, 30_000, 7);
    assert!(leg.map(&mut repair, 48_000, 10_561));
    assert_eq!(repair.header.sequence_number, 0);
    assert_eq!(leg.map_seq(30_005), Some(5));
    // Resetting history (new owner / revoked route) never rewinds the leg.
    let mut history = PacketHistory::new();
    history.numbering = leg;
    history.reset_keep_numbering();
    let mut p = packet(2, 30_002, 1_927);
    history.numbering.map(&mut p, 48_000, 10_580);
    assert_eq!(p.header.sequence_number, 2);
}

#[test]
fn known_pre_send_suspension_does_not_allocate_indices_or_reuse_uncertain_writes() {
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = RtpEndpoint::new(Weak::new());
    let packet = |seq: u16, ts: u32| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            ssrc: 7,
            sequence_number: seq,
            timestamp: ts,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut history = PacketHistory::new();
    assert!(history.bind("source", &publisher, &subscriber, 100, 1_000));
    let mut first = packet(100, 5_000);
    assert!(history.numbering.map(&mut first, 48_000, 1_000));
    let mut uncertain = packet(101, 5_960);
    assert!(history.numbering.map(&mut uncertain, 48_000, 1_020));
    // A write could have consumed the index even if no receipt arrived.
    // Another route cannot suspend the currently bound owner.
    history.suspend_before_write("unrelated", &publisher, &subscriber);
    assert!(history.owner.is_some());
    // Known transport suspension happens before mapping; an arbitrary
    // number of skipped packets cannot create a new subscriber hole.
    for _ in 0..50 {
        history.suspend_before_write("source", &publisher, &subscriber);
    }
    assert!(history.owner.is_none());
    assert_eq!(history.numbering.last.unwrap().0, 101);
    assert!(history.bind("source", &publisher, &subscriber, 250, 4_000));
    let mut resumed = packet(250, 150_000);
    assert!(history.numbering.map(&mut resumed, 48_000, 4_000));
    assert_eq!(resumed.header.sequence_number, 102);
    assert!(resumed.header.timestamp > uncertain.header.timestamp);
    assert!(history.reference_pending);
    let mut late = packet(249, 149_040);
    assert!(!history.numbering.map(&mut late, 48_000, 4_020));
}

fn short_route_packet(seq: u16) -> webrtc::rtp::packet::Packet {
    webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            ssrc: 17,
            sequence_number: seq,
            timestamp: u32::from(seq) * 960,
            ..Default::default()
        },
        payload: bytes::Bytes::from_static(&[0x10, 0x11]),
    }
}

#[test]
fn svc_uses_negotiated_tid_and_preserves_every_subscriber_sequence() {
    assert_eq!(
        vp8_temporal_layer(&[0x90, 0xe0, 0x80, 1, 7, 0x80, 1]),
        Some(2)
    );
    assert_eq!(vp8_temporal_layer(&[0x90, 0xe0, 0x80]), None);
    assert_eq!(vp8_temporal_layer(&[0x90, 0x20, 0xc0]), None);
    let mut sample = short_route_packet(1);
    sample
        .header
        .set_extension(5, bytes::Bytes::from_static(&[1]))
        .unwrap();
    assert_eq!(temporal_layer(&sample, Some(5)), Some(1));
    assert_eq!(temporal_layer(&sample, Some(3)), None);
    clear_hop_extensions(&mut sample.header);
    assert_eq!(temporal_layer(&sample, Some(5)), None);
    for ceiling in 0..=2 {
        let mut numbers = LegNumbering::default();
        let mut selection = TemporalSelection::default();
        let mut delivered = Vec::new();
        for frame in 0_u16..8 {
            let tid = [0, 2, 1, 2][usize::from(frame % 4)];
            for part in 0..2 {
                let mut packet = short_route_packet(65530_u16.wrapping_add(frame * 2 + part));
                packet.header.timestamp = u32::from(frame) * 3000;
                let first = (part == 0).then_some(tid);
                if frame == 0 && part == 0 {
                    // Real frame-start keyframe establishes the reference
                    // for all requested layers before filtering begins.
                    packet.payload = bytes::Bytes::from_static(&[0x10, 0x00]);
                }
                if selection.admit(&packet, first, ceiling, &mut numbers) {
                    assert!(numbers.map(&mut packet, 90000, 0));
                    delivered.push(packet.header.sequence_number);
                    assert!(tid <= ceiling);
                }
            }
        }
        assert_eq!(delivered.len(), 4 << ceiling);
        assert!(delivered.windows(2).all(|p| p[1] == p[0].wrapping_add(1)));
    }
}

#[test]
fn temporal_ceiling_only_rises_on_forward_layer_sync_or_keyframe() {
    let mut selection = TemporalSelection::default();
    let mut numbering = LegNumbering::default();
    let frame = |seq: u16, tid: u8, sync: bool, key: bool| {
        let mut p = short_route_packet(seq);
        p.payload = bytes::Bytes::from(vec![
            0x90,
            0x20,
            (tid << 6) | (u8::from(sync) << 5),
            u8::from(!key),
        ]);
        p
    };
    let mut deliver = |seq, tid, sync, key, ceiling| {
        let mut p = frame(seq, tid, sync, key);
        let keep = selection.admit(&p, Some(tid), ceiling, &mut numbering);
        if keep {
            assert!(numbering.map(&mut p, 90_000, u64::from(seq)));
        }
        keep
    };
    assert!(deliver(1, 0, false, true, 2));
    assert!(deliver(2, 1, false, false, 2));
    assert!(!deliver(3, 2, false, false, 0));
    assert!(deliver(4, 0, false, false, 0));
    assert!(!deliver(5, 1, false, false, 2));
    assert!(!deliver(6, 2, true, false, 2)); // cannot skip the lower layer
    assert!(deliver(7, 1, true, false, 2));
    assert!(!deliver(8, 2, false, false, 2));
    assert!(deliver(9, 2, true, false, 2));
    assert!(deliver(10, 2, false, false, 2));
    assert!(!deliver(11, 1, false, false, 0));
    assert!(deliver(7, 1, true, false, 2)); // old sync cannot change current ceiling
    assert!(!deliver(12, 1, false, false, 2));
    assert!(deliver(13, 0, false, true, 2));
    assert!(deliver(14, 2, false, false, 2));
}

#[test]
fn new_temporal_stream_cannot_begin_at_an_unverified_enhancement() {
    let mut selection = TemporalSelection::default();
    let mut numbering = LegNumbering::default();
    let first = short_route_packet(1);
    assert!(!selection.admit(&first, Some(2), 2, &mut numbering));
    let mut base = short_route_packet(2);
    assert!(selection.admit(&base, Some(0), 2, &mut numbering));
    assert!(numbering.map(&mut base, 90_000, 100));
    let next = short_route_packet(3);
    assert!(!selection.admit(&next, Some(1), 2, &mut numbering));
    let mut reference = short_route_packet(4);
    reference.payload = bytes::Bytes::from_static(&[0x10, 0x00]);
    assert!(selection.admit(&reference, Some(0), 2, &mut numbering));
    assert!(numbering.map(&mut reference, 90_000, 133));
    assert!(selection.admit(&short_route_packet(5), Some(2), 2, &mut numbering));
}

#[test]
fn temporal_omission_preserves_earlier_base_repair_mapping() {
    let mut numbering = LegNumbering::default();
    let mut temporal = TemporalSelection::default();
    let mut packet = short_route_packet(99);
    assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut packet, 90_000, 100));
    assert_eq!(packet.header.sequence_number, 99);

    let mut packet = short_route_packet(101);
    assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut packet, 90_000, 133));
    assert_eq!(packet.header.sequence_number, 101);

    let omitted = short_route_packet(102);
    assert!(!temporal.admit(&omitted, Some(1), 0, &mut numbering));
    assert_eq!(numbering.seq_offset, -1);
    let mut same_frame = short_route_packet(103);
    same_frame.header.timestamp = omitted.header.timestamp;
    assert!(!temporal.admit(&same_frame, None, 0, &mut numbering));
    assert_eq!(numbering.seq_offset, -2);

    let mut packet = short_route_packet(104);
    assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut packet, 90_000, 166));
    assert_eq!(packet.header.sequence_number, 102);
    assert_eq!(numbering.unmap_seq(100), Some(100));
    assert_eq!(numbering.unmap_seq(102), Some(104));

    let mut repair = short_route_packet(100);
    assert!(temporal.admit(&repair, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut repair, 90_000, 180));
    assert_eq!(repair.header.sequence_number, 100);
    // Raising the ceiling or missing an extension cannot re-admit a
    // previously compressed sequence, nor change the current offset.
    assert!(!temporal.admit(&omitted, Some(1), 2, &mut numbering));
    assert!(!temporal.admit(&same_frame, None, 2, &mut numbering));
    assert_eq!(numbering.seq_offset, -2);
    assert_eq!(numbering.unmap_seq(100), Some(100));
}

#[test]
fn temporal_mapping_wrap_and_stream_restart_are_exact() {
    let mut numbering = LegNumbering::default();
    let mut temporal = TemporalSelection::default();
    for seq in [65_533, 65_535] {
        let mut packet = short_route_packet(seq);
        assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut packet, 90_000, 100));
        assert_eq!(packet.header.sequence_number, seq);
    }
    let omitted = short_route_packet(0);
    assert!(!temporal.admit(&omitted, Some(1), 0, &mut numbering));
    let mut packet = short_route_packet(1);
    assert!(temporal.admit(&packet, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut packet, 90_000, 133));
    assert_eq!(packet.header.sequence_number, 0);
    assert_eq!(numbering.unmap_seq(65_534), Some(65_534));
    assert_eq!(numbering.unmap_seq(0), Some(1));
    let mut repair = short_route_packet(65_534);
    assert!(temporal.admit(&repair, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut repair, 90_000, 140));
    assert_eq!(repair.header.sequence_number, 65_534);

    // A replacement SSRC may legitimately use the same raw sequence
    // and timestamp as an earlier omitted packet.
    let mut replacement = short_route_packet(0);
    replacement.header.ssrc = 18;
    assert!(temporal.admit(&replacement, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut replacement, 90_000, 150));
    assert_eq!(replacement.header.sequence_number, 1);
    assert_eq!(numbering.unmap_seq(1), Some(0));
    assert_eq!(numbering.unmap_seq(0), None);
    assert!(numbering.omissions.is_empty());
}

#[test]
fn temporal_mapping_history_eviction_never_guesses_or_reuses_a_gap() {
    let mut numbering = LegNumbering::default();
    let mut temporal = TemporalSelection::default();
    let mut first = short_route_packet(1);
    assert!(temporal.admit(&first, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut first, 90_000, 0));
    // Packet 2 is missing before the oldest compressed interval.
    let mut base = short_route_packet(3);
    assert!(temporal.admit(&base, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut base, 90_000, 0));
    for n in 0..=u16::try_from(TEMPORAL_OFFSET_HISTORY_CAP).unwrap() {
        let omitted = short_route_packet(4 + n * 2);
        assert!(!temporal.admit(&omitted, Some(1), 0, &mut numbering));
        let mut base = short_route_packet(5 + n * 2);
        assert!(temporal.admit(&base, Some(0), 0, &mut numbering));
        assert!(numbering.map(&mut base, 90_000, 0));
        assert_eq!(base.header.sequence_number, 4 + n);
    }
    assert_eq!(numbering.omissions.len(), TEMPORAL_OFFSET_HISTORY_CAP);
    assert_eq!(numbering.unmap_seq(2), None);
    assert_eq!(numbering.map_seq(2), None);
    let old = short_route_packet(4);
    assert!(!temporal.admit(&old, None, 2, &mut numbering));
    let mut old_base = short_route_packet(2);
    assert!(!numbering.map(&mut old_base, 90_000, 0));

    let next = 7 + 2 * u16::try_from(TEMPORAL_OFFSET_HISTORY_CAP).unwrap();
    let mut later = short_route_packet(next);
    assert!(temporal.admit(&later, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut later, 90_000, 0));
    let missing = next - 1;
    assert_eq!(
        numbering.unmap_seq(later.header.sequence_number - 1),
        Some(missing)
    );
    let mut repair = short_route_packet(missing);
    assert!(temporal.admit(&repair, Some(0), 0, &mut numbering));
    assert!(numbering.map(&mut repair, 90_000, 0));
    assert_eq!(
        repair.header.sequence_number,
        later.header.sequence_number - 1
    );
}

#[test]
fn pacing_deadlines_are_absolute_and_only_large_keyframes_wait() {
    let start = Instant::now();
    for (kind, key) in [
        (RtpRouteKind::Video, true),
        (RtpRouteKind::Video, false),
        (RtpRouteKind::Audio, true),
    ] {
        let mut pacer = KeyframePacer::default();
        for index in 0_u16..60 {
            let mut packet = short_route_packet(index);
            packet.header.timestamp = 1;
            packet.header.marker = index == 59;
            packet.payload =
                bytes::Bytes::from(vec![if index == 0 { 0x10 } else { 0 }, u8::from(!key)]);
            let deadline = pacer.deadline(kind, &packet, start);
            let expected = (kind.is_video() && key && index >= 8)
                .then(|| start + Duration::from_millis(u64::from((index / 2).min(25))));
            assert_eq!(deadline, expected);
        }
        assert!(pacer.frame.is_none());
    }
}

fn twcc_fixture_report(
    base: u16,
    count: u8,
    reference: u32,
    symbols: &[SymbolTypeTcc],
) -> TransportLayerCc {
    use rtcp::transport_feedbacks::transport_layer_cc::{RecvDelta, RunLengthChunk};
    TransportLayerCc {
        base_sequence_number: base,
        packet_status_count: u16::try_from(symbols.len()).unwrap(),
        reference_time: reference,
        fb_pkt_count: count,
        media_ssrc: 17,
        packet_chunks: symbols
            .iter()
            .map(|symbol| {
                PacketStatusChunk::RunLengthChunk(RunLengthChunk {
                    packet_status_symbol: *symbol,
                    run_length: 1,
                    ..Default::default()
                })
            })
            .collect(),
        recv_deltas: symbols
            .iter()
            .filter(|symbol| {
                matches!(
                    symbol,
                    SymbolTypeTcc::PacketReceivedSmallDelta
                        | SymbolTypeTcc::PacketReceivedLargeDelta
                )
            })
            .map(|symbol| RecvDelta {
                type_tcc_packet: *symbol,
                delta: 250,
            })
            .collect(),
        ..Default::default()
    }
}

#[test]
fn forwarding_rebuilds_subscriber_extensions_without_publisher_wire_padding() {
    use webrtc::util::{Marshal, Unmarshal};
    for (incoming_id, incoming_payload) in [(3, vec![1, 2]), (7, vec![1]), (9, vec![1, 2, 3])] {
        let mut original = short_route_packet(42);
        original.header.version = 2;
        original
            .header
            .set_extension(incoming_id, incoming_payload.into())
            .unwrap();
        // Deserialize actual publisher wire, including its RFC8285 padding.
        let mut packet =
            webrtc::rtp::packet::Packet::unmarshal(&mut original.marshal().unwrap()).unwrap();
        let old_padding = packet.header.extensions_padding;
        let mut previous = packet.clone();
        previous.header.extension = false;
        previous.header.extensions.clear();
        previous.header.extension_profile = 0;
        previous.header.set_extension(5, vec![3, 4].into()).unwrap();
        if matches!(old_padding, 1 | 2) {
            assert!(
                previous.marshal().is_err(),
                "old forwarding left incompatible publisher padding"
            );
        }
        clear_hop_extensions(&mut packet.header);
        assert_eq!(packet.header.extensions_padding, 0);
        packet.header.set_extension(5, vec![3, 4].into()).unwrap();
        let mut wire = packet
            .marshal()
            .expect("fresh subscriber extension must serialize");
        let reparsed = webrtc::rtp::packet::Packet::unmarshal(&mut wire).unwrap();
        assert_eq!(reparsed.header.get_extension_ids(), vec![5]);
        assert_eq!(reparsed.header.get_extension(5).unwrap().as_ref(), &[3, 4]);
        assert_eq!(reparsed.payload, original.payload);
        assert_eq!(
            reparsed.header.sequence_number,
            original.header.sequence_number
        );
    }
}

#[test]
fn twcc_actual_report_decoder_rejects_bad_deltas_and_counts() {
    use rtcp::transport_feedbacks::transport_layer_cc::{
        StatusChunkTypeTcc, StatusVectorChunk, SymbolSizeTypeTcc,
    };
    use webrtc::util::{Marshal, Unmarshal};
    let symbols = [
        SymbolTypeTcc::PacketReceivedSmallDelta,
        SymbolTypeTcc::PacketNotReceived,
        SymbolTypeTcc::PacketReceivedLargeDelta,
    ];
    let mut report = twcc_fixture_report(u16::MAX, 255, 0xFF_FFFE, &symbols);
    let wire = report.marshal().unwrap();
    let parsed = TransportLayerCc::unmarshal(&mut wire.clone()).unwrap();
    assert_eq!(twcc_statuses(&parsed), Some(vec![true, false, true]));
    report.packet_chunks = vec![PacketStatusChunk::StatusVectorChunk(StatusVectorChunk {
        type_tcc: StatusChunkTypeTcc::StatusVectorChunk,
        symbol_size: SymbolSizeTypeTcc::TwoBit,
        symbol_list: [symbols.as_slice(), &[SymbolTypeTcc::PacketNotReceived; 4]].concat(),
    })];
    let wire = report.marshal().unwrap();
    assert_eq!(
        twcc_statuses(&TransportLayerCc::unmarshal(&mut wire.clone()).unwrap()),
        Some(vec![true, false, true])
    );
    report.recv_deltas.pop();
    assert!(twcc_statuses(&report).is_none());
    report.packet_status_count = 1025;
    assert!(twcc_statuses(&report).is_none());
}

#[test]
fn twcc_current_zero_requires_consecutive_unique_primary_audio_and_original_time() {
    let owner = Arc::new(RtpEndpoint::new(Weak::new()));
    let mut ledger = TwccLedger::default();
    let sample =
        |ledger: &mut TwccLedger, seq: u16, at: u64, received: bool, primary: bool, media: bool| {
            let mut packet = short_route_packet(seq);
            if !media {
                packet.payload = bytes::Bytes::new();
            }
            let ticket =
                ledger.reserve(RtpRouteKind::Audio, &owner, UNBOUND_TEST_STAMP, &packet, at);
            ledger.mark_primary(ticket, primary.then_some(1));
            ledger.mark_wire(ticket, seq);
            ledger.complete(ticket, true);
            let row = ledger.take(twcc_seq(ticket), at).unwrap();
            ledger.observe_clean_audio(&row, received);
        };
    for seq in 0..7 {
        sample(
            &mut ledger,
            seq,
            100 + 20 * u64::from(seq),
            true,
            true,
            true,
        );
    }
    sample(&mut ledger, 7, 240, true, true, false); // padding continuity only
    assert!(ledger.clean_audio.as_ref().unwrap().proof(240).is_none());
    sample(&mut ledger, 8, 260, true, true, true);
    let proof = ledger.clean_audio.as_ref().unwrap().proof(260).unwrap();
    assert_eq!(proof.expected, 8);
    assert_eq!(proof.last.at, 260);
    assert!(ledger.clean_audio.as_ref().unwrap().proof(711).is_none());
    sample(&mut ledger, 8, 280, true, false, true);
    assert!(
        ledger.clean_audio.is_none(),
        "repair does not supply a new sample"
    );
    for seq in 9..17 {
        sample(
            &mut ledger,
            seq,
            300 + 20 * u64::from(seq - 9),
            true,
            true,
            true,
        );
    }
    assert!(ledger.clean_audio.as_ref().unwrap().proof(440).is_some());
    sample(&mut ledger, 18, 460, true, true, true);
    assert!(
        ledger.clean_audio.as_ref().unwrap().proof(460).is_none(),
        "missing seq invalidates interval"
    );
    sample(&mut ledger, 19, 480, false, true, true);
    assert!(ledger.clean_audio.is_none(), "actual loss clears proof");
    for seq in 20..28 {
        sample(
            &mut ledger,
            seq,
            500 + 20 * u64::from(seq - 20),
            true,
            true,
            true,
        );
    }
    assert!(ledger.clean_audio.as_ref().unwrap().proof(640).is_some());
    sample(&mut ledger, 27, 660, true, true, true);
    assert!(
        ledger.clean_audio.as_ref().unwrap().proof(660).is_none(),
        "duplicate never renews evidence"
    );
}

#[test]
fn twcc_current_zero_uses_canonical_rr_owner_and_exact_route_only() {
    let source = SessionId::from_opaque(ucr_model::OpaqueId::new("twcc-proof-source").unwrap());
    let target = SessionId::from_opaque(ucr_model::OpaqueId::new("twcc-proof-target").unwrap());
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let mut endpoint = RtpEndpoint::new(Weak::new());
    endpoint.twcc = Some(Mutex::new(TwccLedger::default()));
    let endpoint = Arc::new(endpoint);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), endpoint.clone());
    }
    set_rtp_routes(
        &source,
        Some(vec![target]),
        None,
        None,
        Some(Arc::new(|_| true)),
    );
    let revision = publisher.audio_feedback.bind(17);
    let stamp = {
        let mut h = endpoint.audio_history.lock().unwrap();
        h.bind(&src, &publisher, &endpoint, 100, now_ms());
        h.stamp(&publisher, &endpoint)
    };
    let at = now_ms();
    let ledger = endpoint.twcc.as_ref().unwrap();
    for seq in 100..108 {
        let mut ledger = ledger.lock().unwrap();
        let packet = short_route_packet(seq);
        let time = at + 20 * u64::from(seq - 100);
        let ticket = ledger.reserve(RtpRouteKind::Audio, &publisher, stamp, &packet, time);
        ledger.mark_primary(ticket, Some(revision));
        ledger.mark_wire(ticket, seq);
        ledger.complete(ticket, true);
        let row = ledger.take(twcc_seq(ticket), time).unwrap();
        ledger.observe_clean_audio(&row, true);
    }
    assert!(direct_audio_observation_checked(&src, &publisher, at + 140).is_err());
    let proof = direct_audio_twcc_observation(&src, &publisher, at + 140)
        .expect("exact independent transport zero");
    assert_eq!(proof.interval, Some((8, 0)));
    assert_eq!(proof.fraction, 0);
    let again = direct_audio_twcc_observation(&src, &publisher, at + 200).unwrap();
    assert_eq!(again.serial, proof.serial);
    assert_eq!(again.age_ms, 60);
    assert!(direct_audio_twcc_observation(&src, &publisher, at + 600).is_none());
    HUB.lock()
        .unwrap()
        .insert(dst.clone(), Arc::new(RtpEndpoint::new(Weak::new())));
    assert!(
        direct_audio_twcc_observation(&src, &publisher, at + 200).is_none(),
        "replacement same logical recipient cannot inherit transport receipt"
    );
    HUB.lock().unwrap().insert(dst.clone(), endpoint.clone());
    publisher
        .audio_feedback
        .loss
        .lock()
        .unwrap()
        .record_interval(
            &dst,
            (12, true),
            at + 200,
            Arc::downgrade(&endpoint),
            stamp,
            None,
        );
    assert!(
        direct_audio_twcc_observation(&src, &publisher, at + 200).is_none(),
        "real adverse RR always wins"
    );
    assert_eq!(
        direct_audio_observation_checked(&src, &publisher, at + 200)
            .unwrap()
            .fraction,
        12
    );
    endpoint.feedback_epoch.fetch_add(1, Ordering::Release);
    assert!(
        direct_audio_twcc_observation(&src, &publisher, at + 200).is_none(),
        "old path cannot certify new epoch"
    );
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[test]
fn twcc_ledger_requires_both_actual_wire_and_outer_success_and_never_replays() {
    let owner = Arc::new(RtpEndpoint::new(Weak::new()));
    let mut ledger = TwccLedger {
        next: usize::from(u16::MAX) - 1,
        ..Default::default()
    };
    let packet = short_route_packet(29);
    let first = ledger.reserve(
        RtpRouteKind::Video,
        &owner,
        UNBOUND_TEST_STAMP,
        &packet,
        100,
    );
    let second = ledger.reserve(
        RtpRouteKind::Audio,
        &owner,
        UNBOUND_TEST_STAMP,
        &packet,
        100,
    );
    assert_eq!((twcc_seq(first), twcc_seq(second)), (u16::MAX, 0));
    ledger.mark_wire(first, 29);
    ledger.complete(first, true);
    ledger.mark_wire(second, 28);
    ledger.complete(second, true);
    let report = twcc_fixture_report(
        u16::MAX,
        255,
        0xFF_FFFE,
        &[
            SymbolTypeTcc::PacketReceivedSmallDelta,
            SymbolTypeTcc::PacketNotReceived,
        ],
    );
    assert!(ledger.accept_report(&report, 110));
    assert!(ledger.take(u16::MAX, 110).is_some());
    assert!(ledger.take(0, 110).is_none());
    assert!(!ledger.accept_report(&report, 110));
    let next = ledger.reserve(
        RtpRouteKind::Audio,
        &owner,
        UNBOUND_TEST_STAMP,
        &packet,
        120,
    );
    ledger.mark_wire(next, 29);
    ledger.complete(next, false);
    assert!(ledger.take(twcc_seq(next), 130).is_none());
    let next = ledger.reserve(
        RtpRouteKind::Audio,
        &owner,
        UNBOUND_TEST_STAMP,
        &packet,
        120,
    );
    ledger.mark_wire(next, 29);
    ledger.complete(next, true);
    let report = twcc_fixture_report(
        twcc_seq(next),
        0,
        1,
        &[SymbolTypeTcc::PacketReceivedSmallDelta],
    );
    assert!(
        ledger.accept_report(&report, 130),
        "feedback count and reference-time wrap"
    );
    assert!(
        ledger.take(twcc_seq(next), 1700).is_none(),
        "expired successful writes cannot prove new feedback"
    );
    for _ in 0..TWCC_SLOTS + 5 {
        ledger.reserve(
            RtpRouteKind::Audio,
            &owner,
            UNBOUND_TEST_STAMP,
            &packet,
            2000,
        );
    }
    assert!(ledger.entries.len() <= TWCC_SLOTS);
}

#[tokio::test]
async fn twcc_wire_and_current_route_are_both_required_for_feedback_metric() {
    use webrtc::interceptor::{RTPWriter, RTPWriterFn};
    let source = SessionId::from_opaque(ucr_model::OpaqueId::new("twcc-exact-source").unwrap());
    let target = SessionId::from_opaque(ucr_model::OpaqueId::new("twcc-exact-target").unwrap());
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let mut endpoint = RtpEndpoint::new(Weak::new());
    endpoint.twcc = Some(Mutex::new(TwccLedger::default()));
    let endpoint = Arc::new(endpoint);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), endpoint.clone());
    }
    set_rtp_routes(
        &source,
        Some(vec![target]),
        None,
        None,
        Some(Arc::new(|_| true)),
    );
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(dst.clone(), &endpoint).unwrap();
    let writer = TwccWireWriter {
        inner: Arc::new(RTPWriterFn(Box::new(|_, _| Box::pin(async { Ok(10) })))),
        feedback,
        ext: 9,
    };
    let stamp = {
        let mut h = endpoint.audio_history.lock().unwrap();
        h.bind(&src, &publisher, &endpoint, 100, now_ms());
        h.stamp(&publisher, &endpoint)
    };
    let ledger = endpoint.twcc.as_ref().unwrap();
    let before = RTP_TWCC_AUDIO_RECEIVED.load(Ordering::Relaxed);
    for (sequence, ext, accepted) in [
        (100, 9, true),
        (101, 7, true),
        (102, 9, false),
        (103, 9, true),
    ] {
        let mut packet = short_route_packet(sequence);
        let ticket = ledger.lock().unwrap().reserve(
            RtpRouteKind::Audio,
            &publisher,
            stamp,
            &packet,
            now_ms(),
        );
        packet
            .header
            .set_extension(
                ext,
                bytes::Bytes::copy_from_slice(&twcc_seq(ticket).to_be_bytes()),
            )
            .unwrap();
        let attributes = webrtc::interceptor::Attributes::from([(TWCC_TICKET, ticket)]);
        assert_eq!(writer.write(&packet, &attributes).await, Ok(10));
        ledger.lock().unwrap().complete(ticket, accepted);
        if sequence == 103 {
            endpoint.feedback_epoch.fetch_add(1, Ordering::Release);
        }
        let report = twcc_fixture_report(
            twcc_seq(ticket),
            u8::try_from(sequence).unwrap(),
            sequence.into(),
            &[SymbolTypeTcc::PacketReceivedSmallDelta],
        );
        let _ = observe_subscriber_twcc(
            &dst,
            &endpoint,
            &report,
            now_ms(),
            &CompoundNackEvidence::default(),
        );
        let _ = observe_subscriber_twcc(
            &dst,
            &endpoint,
            &report,
            now_ms(),
            &CompoundNackEvidence::default(),
        ); // duplicate BUNDLE read
    }
    // Only first reached the negotiated extension, write owner and current route.
    assert_eq!(RTP_TWCC_AUDIO_RECEIVED.load(Ordering::Relaxed) - before, 1);
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[tokio::test]
async fn subscriber_feedback_does_not_outlive_same_epoch_numbering_rebase() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    for (case, kind, initial) in [
        ("audio-loss", RtpRouteKind::Audio, 26),
        ("audio-clean", RtpRouteKind::Audio, 0),
        ("video-loss", RtpRouteKind::Video, 26),
        ("screen-loss", RtpRouteKind::Screen, 26),
    ] {
        let source = id(&format!("r15-feedback-leg-{case}-source"));
        let target = id(&format!("r15-feedback-leg-{case}-target"));
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            Some(vec![target.clone()]),
            Some(vec![target]),
            Some(Arc::new(|_| true)),
        );
        publisher.feedback(kind).bind(17);
        let feedback = AudioDownlinkFeedback::default();
        feedback.bind(src.clone(), &publisher).unwrap();
        let history = subscriber.outbound(kind).0;
        let (packet, old) = {
            let mut h = history.lock().unwrap();
            assert!(h.bind(&src, &publisher, &subscriber, 100, 1_000));
            let mut p = short_route_packet(100);
            assert!(h.numbering.map(&mut p, 48_000, 1_000));
            (p, h.stamp(&publisher, &subscriber))
        };
        let sent = RtpWriteOutcome::from_write(Ok(1));
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            old,
            &packet,
            &sent,
        )
        .await;
        record_subscriber_loss(&dst, &subscriber, kind, initial, 100);
        if kind == RtpRouteKind::Audio {
            assert_eq!(
                direct_audio_downlink(&src, &publisher, now_ms()).map(|r| r.0),
                Some(initial),
                "{case}: real old feedback"
            );
        } else {
            assert!(
                publisher
                    .feedback(kind)
                    .loss
                    .lock()
                    .unwrap()
                    .reports
                    .contains_key(&dst)
            );
        }
        assert_feedback_rebase(&src, &publisher, &dst, &subscriber, kind, old).await;
        ROUTES.lock().unwrap().remove(&src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }
}

async fn assert_feedback_rebase(
    src: &str,
    publisher: &Arc<RtpEndpoint>,
    dst: &str,
    subscriber: &Arc<RtpEndpoint>,
    kind: RtpRouteKind,
    old: LegStamp,
) {
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.to_owned(), publisher).unwrap();
    let history = subscriber.outbound(kind).0;
    let sent = RtpWriteOutcome::from_write(Ok(1));
    // An exact leg can be reset and rebound without changing either
    // transport epoch (e.g. delayed NACK on an unavailable route).
    // Do not let a cached loss OR affirmative clean observation
    // cross the new subscriber numbering instance.
    let (packet, new) = {
        let mut h = history.lock().unwrap();
        assert!(h.suspend_before_write(src, publisher, subscriber));
        assert!(h.bind(src, publisher, subscriber, 120, 1_240));
        let mut packet = short_route_packet(120);
        assert!(h.numbering.map(&mut packet, 48_000, 1_240));
        (packet, h.stamp(publisher, subscriber))
    };
    assert_eq!(old.epoch, new.epoch);
    assert_eq!(old.generations, new.generations);
    assert_ne!(old.revision, new.revision);
    if kind == RtpRouteKind::Audio {
        assert!(feedback.held(now_ms()).is_none(), "{kind:?}: retired loss");
        assert!(
            direct_audio_downlink(src, publisher, now_ms()).is_none(),
            "{kind:?}: retired directional proof"
        );
    } else {
        assert!(
            take_feedback(src, publisher, kind).is_none(),
            "{kind:?}: retired video pressure"
        );
    }
    record_subscriber_egress(
        (src, publisher),
        (dst, subscriber),
        kind,
        new,
        &packet,
        &sent,
    )
    .await;
    record_subscriber_loss(dst, subscriber, kind, 12, 101);
    if kind == RtpRouteKind::Audio {
        feedback
            .snapshot(now_ms())
            .unwrap()
            .record_write(0, 12, 101, now_ms());
    }
    // The delayed cleanup of the old binding must not erase the
    // report which was just observed on the replacement binding.
    publisher
        .feedback(kind)
        .loss
        .lock()
        .unwrap()
        .retire_leg(dst, subscriber, old);
    if kind == RtpRouteKind::Audio {
        assert_eq!(
            feedback.held(now_ms()),
            Some((17, 12)),
            "{kind:?}: current loss"
        );
        assert_eq!(
            direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
            Some(12)
        );
        let actual = transmitted_audio_report(src, publisher, now_ms()).unwrap();
        assert_eq!(
            actual.held_serial,
            direct_audio_observation(src, publisher, now_ms())
                .unwrap()
                .serial
        );
    } else {
        assert_eq!(
            take_feedback(src, publisher, kind).unwrap().reports[0].fraction_lost,
            12
        );
    }
}

#[tokio::test]
async fn revoked_route_rebases_short_known_no_write_without_replaying_old_loss() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("short-negative-route-source");
    let target = id("short-negative-route-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    let admit = || {
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
    };
    admit();
    let kind = RtpRouteKind::Audio;
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.clone(), &publisher).unwrap();
    publisher.audio_feedback.bind(17);
    let history = subscriber.outbound(kind).0;
    let (first, original) = {
        let mut h = history.lock().unwrap();
        assert!(h.bind(&src, &publisher, &subscriber, 100, 1_000));
        let mut packet = short_route_packet(100);
        assert!(h.numbering.map(&mut packet, 48_000, 1_000));
        (packet, h.stamp(&publisher, &subscriber))
    };
    let sent = RtpWriteOutcome::from_write(Ok(1));
    record_subscriber_egress(
        (&src, &publisher),
        (&dst, &subscriber),
        kind,
        original,
        &first,
        &sent,
    )
    .await;
    record_subscriber_loss(&dst, &subscriber, kind, 26, 100);
    assert_eq!(feedback.held(now_ms()), Some((17, 26)));
    // The next allocated write was awaiting its result when access ended.
    let mut uncertain = short_route_packet(101);
    assert!(
        history
            .lock()
            .unwrap()
            .numbering
            .map(&mut uncertain, 48_000, 1_020)
    );
    set_rtp_routes(&source, None, None, None, None);
    let flow = StreamFlow::default();
    assert!(!authorize_packet_egress(
        (&src, &publisher),
        (&dst, &subscriber),
        kind,
        100,
        &flow
    ));
    assert!(history.lock().unwrap().owner.is_none());
    admit();
    assert!(
        feedback.held(now_ms()).is_none(),
        "retired loss must not reappear after readmission"
    );
    verify_short_route_rebound(
        &src,
        &publisher,
        &dst,
        &subscriber,
        original,
        &uncertain,
        &feedback,
    )
    .await;
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

async fn verify_short_route_rebound(
    src: &str,
    publisher: &Arc<RtpEndpoint>,
    dst: &str,
    subscriber: &Arc<RtpEndpoint>,
    original: LegStamp,
    uncertain: &webrtc::rtp::packet::Packet,
    feedback: &AudioDownlinkFeedback,
) {
    let kind = RtpRouteKind::Audio;
    let history = subscriber.outbound(kind).0;
    let sent = RtpWriteOutcome::from_write(Ok(1));
    let (resumed, current) = {
        let mut h = history.lock().unwrap();
        assert!(h.bind(src, publisher, subscriber, 115, 1_300));
        let mut p = short_route_packet(115);
        assert!(h.numbering.map(&mut p, 48_000, 1_300));
        assert_eq!(p.header.sequence_number, 102);
        assert_eq!(p.header.timestamp, uncertain.header.timestamp + 13_440);
        (p, h.stamp(publisher, subscriber))
    };
    assert_eq!(original.epoch, current.epoch);
    assert_ne!(original.revision, current.revision);
    record_subscriber_egress(
        (src, publisher),
        (dst, subscriber),
        kind,
        original,
        uncertain,
        &sent,
    )
    .await;
    assert!(history.lock().unwrap().slots[101].is_none());
    record_subscriber_loss(dst, subscriber, kind, 49, 101);
    assert!(
        feedback.held(now_ms()).is_none(),
        "late RR ending at the retired allocation is not new loss"
    );
    record_subscriber_egress(
        (src, publisher),
        (dst, subscriber),
        kind,
        current,
        &resumed,
        &sent,
    )
    .await;
    record_subscriber_loss(dst, subscriber, kind, 12, 102);
    assert_eq!(
        feedback.held(now_ms()),
        Some((17, 12)),
        "current real loss still protects speech"
    );
    let mut next = short_route_packet(117);
    {
        let mut h = history.lock().unwrap();
        assert!(!h.bind(src, publisher, subscriber, 117, 1_340));
        assert!(h.numbering.map(&mut next, 48_000, 1_340));
        assert_eq!(
            next.header.sequence_number, 104,
            "ordinary transport loss remains visible"
        );
    }
}

#[test]
fn readiness_revokes_only_current_speech_evidence() {
    use EgressAdmission::{DirectionNotReady, Ready, TransportNotReady};
    let endpoint = RtpEndpoint::new(Weak::new());
    assert_eq!(
        endpoint.egress_admission(RtpRouteKind::Audio),
        TransportNotReady
    );
    assert_eq!(
        endpoint.observe_egress_admission(RtpRouteKind::Audio, true, true),
        Ready
    );
    assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 0);
    assert_eq!(
        endpoint.observe_egress_admission(RtpRouteKind::Video, true, false),
        DirectionNotReady
    );
    assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 0);
    assert_eq!(
        endpoint.observe_egress_admission(RtpRouteKind::Audio, true, false),
        DirectionNotReady
    );
    assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 1);
    assert_eq!(
        endpoint.observe_egress_admission(RtpRouteKind::Audio, true, true),
        Ready
    );
    assert_eq!(
        endpoint.observe_egress_admission(RtpRouteKind::Video, false, false),
        TransportNotReady
    );
    assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 2);
    assert_eq!(
        endpoint.observe_egress_admission(RtpRouteKind::Audio, false, false),
        TransportNotReady
    );
    assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 2);
    assert_eq!(
        endpoint.observe_egress_admission(RtpRouteKind::Audio, true, true),
        Ready
    );
    assert_eq!(endpoint.feedback_epoch.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn unbound_track_is_not_successful_egress_or_recovery_reference() {
    let api = webrtc::api::APIBuilder::new().build();
    let peer = Arc::new(
        api.new_peer_connection(
            webrtc::peer_connection::configuration::RTCConfiguration::default(),
        )
        .await
        .unwrap(),
    );
    let publisher = Arc::new(RtpEndpoint::new(Arc::downgrade(&peer)));
    publisher.video_feedback.bind(17);
    let subscriber = RtpEndpoint::new(Weak::new());
    let mut history = PacketHistory::new();
    assert!(history.bind("source", &publisher, &subscriber, 1, 0));
    assert!(history.reference_pending);
    let flow = StreamFlow::default();
    let packet = webrtc::rtp::packet::Packet {
        payload: bytes::Bytes::from_static(&[0x10, 0x11]),
        ..Default::default()
    };
    let outcome = write_counted_rtp(RtpRouteKind::Video, &subscriber.video, &packet, &flow).await;
    assert!(
        outcome.accepted,
        "local track with zero bindings may accept the packet"
    );
    assert!(!outcome.transmitted);
    assert_eq!(flow.egress.load(Ordering::Relaxed), 0);
    assert_eq!(flow.write_failures.load(Ordering::Relaxed), 1);
    assert!(!history.observe_write(&packet, 0, &outcome, RtpRouteKind::Video, (0, 0)));
    assert!(history.reference_pending);
    assert!(!request_keyframe(&publisher, RtpRouteKind::Video).await);
    let sent = RtpWriteOutcome::from_write(Ok(1));
    assert!(history.observe_write(&packet, 1, &sent, RtpRouteKind::Video, (0, 0)));
    assert!(history.reference_pending, "request not yet confirmed");
    history.reference_pending = false;
    assert!(!history.bind("source", &publisher, &subscriber, 2, 1));
    assert!(!history.reference_pending);
    subscriber
        .transport_generation
        .fetch_add(1, Ordering::Relaxed);
    assert!(history.bind("source", &publisher, &subscriber, 3, 2));
    assert!(history.reference_pending);
    peer.close().await.unwrap();
}

#[test]
fn recovered_ice_rebases_same_ssrc_without_replaying_the_outage() {
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = RtpEndpoint::new(Weak::new());
    let mut history = PacketHistory::new();
    let packet = |seq: u16| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            ssrc: 17,
            sequence_number: seq,
            timestamp: u32::from(seq) * 960,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(history.bind("source", &publisher, &subscriber, 65_535, 1_000));
    let mut first = packet(65_535);
    assert!(history.numbering.map(&mut first, 48_000, 1_000));
    history.record(&first, 1_000, None);
    publisher
        .transport_generation
        .fetch_add(1, Ordering::Relaxed);
    assert!(history.publisher(&subscriber).is_none());
    assert!(history.bind("source", &publisher, &subscriber, 1_600, 33_000));
    let mut resumed = packet(1_600);
    assert!(history.numbering.map(&mut resumed, 48_000, 33_000));
    assert_eq!(resumed.header.sequence_number, 0);
    assert_eq!(
        resumed.header.timestamp,
        first.header.timestamp + 32 * 48_000
    );
    assert!(history.answer_nack(&[65_535], 33_010, 0).0.is_empty());
    assert!(!history.numbering.map(&mut packet(1599), 48_000, 33_020));
    assert!(!history.bind("source", &publisher, &subscriber, 1_602, 33_040));
    let mut gap = packet(1_602);
    assert!(history.numbering.map(&mut gap, 48_000, 33_040));
    assert_eq!(
        gap.header.sequence_number, 2,
        "ordinary packet loss stays visible"
    );
    let mut repair = packet(1_601);
    assert!(history.numbering.map(&mut repair, 48_000, 33_050));
    assert_eq!(repair.header.sequence_number, 1);
    subscriber
        .transport_generation
        .fetch_add(1, Ordering::Relaxed);
    assert!(history.publisher(&subscriber).is_none());
    assert!(history.bind("source", &publisher, &subscriber, 2_900, 59_000));
    let mut next = packet(2_900);
    assert!(history.numbering.map(&mut next, 48_000, 59_000));
    assert_eq!(next.header.sequence_number, 3);
}

#[test]
fn one_way_restart_collapses_only_a_real_outage_on_the_publisher() {
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = RtpEndpoint::new(Weak::new());
    let mut history = PacketHistory::new();
    let packet = |seq| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            ssrc: 33,
            sequence_number: seq,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(history.bind("s", &publisher, &subscriber, 65_500, 1000));
    let mut p = packet(65_500);
    assert!(history.numbering.map(&mut p, 48_000, 1000));
    history.record(&p, 5_000, None);
    subscriber
        .last_ice_restart_ms
        .store(1100, Ordering::Relaxed);
    assert!(!history.bind("s", &publisher, &subscriber, 200, 6000));
    publisher.last_ice_restart_ms.store(1200, Ordering::Relaxed);
    assert!(!history.bind("s", &publisher, &subscriber, 200, 1300));
    assert!(!history.bind("s", &publisher, &subscriber, 65_499, 6000));
    assert!(!history.bind("s", &publisher, &subscriber, 65_502, 6000));
    assert_eq!(history.answer_nack(&[65_500], 6000, 0).0.len(), 1);
    assert!(history.bind("s", &publisher, &subscriber, 200, 6000));
    let mut resumed = packet(200);
    assert!(history.numbering.map(&mut resumed, 48_000, 6000));
    assert_eq!(resumed.header.sequence_number, 65_501);
    assert!(history.answer_nack(&[65_500], 6050, 0).0.is_empty());
    assert!(!history.numbering.map(&mut packet(199), 48_000, 6070));
    assert!(!history.bind("s", &publisher, &subscriber, 300, 9000));
}

#[test]
fn downlink_restart_repairs_current_media_without_replaying_the_outage() {
    let mut history = PacketHistory::new();
    let mut add = |seq, at| {
        let mut packet = webrtc::rtp::packet::Packet::default();
        packet.header.sequence_number = seq;
        history.record(&packet, at, None);
    };
    add(65_534, 1_000);
    add(65_535, 2_500);
    add(0, 4_900);
    add(1, 5_001);
    let all = [65_534, 65_535, 0, 1];
    // Age alone cannot distinguish a network change from ordinary loss.
    assert_eq!(history.answer_nack(&all, 5_050, 0).0.len(), 4);
    let (sent, refresh, counts) = history.answer_nack(&all, 5_100, 5_000);
    assert!(refresh);
    assert_eq!(counts.expired_previous_path, 2);
    assert_eq!(counts.selected, 2);
    assert_eq!(
        sent.iter()
            .map(|p| p.header.sequence_number)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    let (sent, refresh, counts) = history.answer_nack(&all, 6_500, 5_000);
    assert!(!refresh, "one keyframe hint per outage");
    assert_eq!(counts.expired_previous_path, 3);
    assert_eq!(counts.selected, 1);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].header.sequence_number, 1);
    let (sent, refresh, counts) = history.answer_nack(&[1], 9_000, 8_500);
    assert!(sent.is_empty() && refresh);
    assert_eq!(counts.expired_previous_path, 1);
}

#[test]
fn history_survives_late_packets_and_flags_unrecoverable() {
    let packet = |seq: u16| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: seq,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut history = PacketHistory::new();
    for seq in 100..110 {
        if seq != 104 {
            history.record(&packet(seq), 800, None);
        }
    }
    // Publisher retransmission of 104 arrives late (older sequence).
    history.record(&packet(104), 900, None);
    history.record(&packet(110), 950, None);
    let (resend, unrecoverable, counts) = history.answer_nack(&[101, 104, 109], 1_000, 0);
    assert_eq!(resend.len(), 3, "late insert must not erase newer packets");
    assert!(!unrecoverable);
    assert_eq!(counts.selected, 3);
    // Same requested media is not counted as another resend.
    let (throttled, _, rejected) = history.answer_nack(&[101, 101], 1_005, 0);
    assert!(throttled.is_empty());
    assert_eq!(rejected.cooldown, 2);
    assert_eq!(rejected.selected, 0);
    let flow = RepairFlow::default();
    flow.record_selection(counts);
    flow.record_selection(rejected);
    flow.record_write(true, 180);
    flow.record_write(false, 220);
    let snapshot = flow.snapshot();
    assert_eq!(snapshot.selected, 3);
    assert_eq!(snapshot.cooldown, 2);
    assert_eq!(snapshot.written, 1);
    assert_eq!(snapshot.written_rtp_bytes, 180);
    assert_eq!(snapshot.write_failures, 1);
    // Proven padding gap: never tracked, never a keyframe.
    history.mark_padding_gap(300, 2);
    assert_eq!(history.answer_nack(&[300, 301], 3_000, 0).2.padding, 2);
    assert!(
        !history
            .answer_nack(&[300, 301], 3_000 + RTP_UNRECOVERABLE_AFTER_MS, 0)
            .1
    );
    assert_eq!(vp8_picture_id(&[0x90, 0x80, 0x81, 0x02]), Some(0x0102));
    assert_eq!(vp8_picture_id(&[0x90, 0x80, 0x05]), Some(5));
    // Never-forwarded packet: keyframe only after the grace period.
    let (_, refresh, missing) = history.answer_nack(&[200], 2_000, 0);
    assert!(!refresh);
    assert_eq!(missing.history_miss, 1);
    assert!(
        history
            .answer_nack(&[200], 2_000 + RTP_UNRECOVERABLE_AFTER_MS, 0)
            .1
    );
}

#[test]
fn audio_nack_respects_playout_horizon_and_single_resend_bound() {
    let packet = |seq| {
        let mut p = webrtc::rtp::packet::Packet::default();
        p.header.sequence_number = seq;
        p.payload = bytes::Bytes::from_static(&[0x10, 0x11]);
        p
    };
    let mut history = PacketHistory::new();
    history.record(&packet(10), 1_000, None);
    history.record(&packet(11), 1_020, None);

    // Within 350 ms playout horizon: first audio NACK repairs once.
    let (resend, _, counts) = history.answer_nack_for_kind(RtpRouteKind::Audio, &[10], 1_100, 0);
    assert_eq!(resend.len(), 1);
    assert_eq!(counts.selected, 1);
    assert_eq!(counts.deferred_budget, 0);

    // Second NACK for the same audio packet after cooldown is blocked (no NACK storm).
    let (resend2, _, counts2) = history.answer_nack_for_kind(RtpRouteKind::Audio, &[10], 1_200, 0);
    assert!(resend2.is_empty());
    assert_eq!(counts2.deferred_budget, 1);

    // Audio packet older than 350 ms playout horizon is never resent.
    let (stale, _, stale_counts) =
        history.answer_nack_for_kind(RtpRouteKind::Audio, &[11], 1_500, 0);
    assert!(stale.is_empty());
    assert_eq!(stale_counts.deferred_budget, 1);

    // Video NACK retains normal multi-resend recovery beyond 350 ms.
    let (vid, _, _) = history.answer_nack_for_kind(RtpRouteKind::Video, &[11], 1_500, 0);
    assert_eq!(vid.len(), 1);
}

#[test]
fn audio_nack_respects_per_subscriber_byte_budget_and_congestion_gate() {
    let payload = vec![0xAAu8; 200]; // ~212 B RTP packet
    let packet = |seq| {
        let mut p = webrtc::rtp::packet::Packet::default();
        p.header.sequence_number = seq;
        p.payload = bytes::Bytes::from(payload.clone());
        p
    };
    let mut history = PacketHistory::new();
    // Record 20 live audio packets (~4,240 B) over 400 ms -> 20% budget is ~848 B (~4 packets).
    for i in 0..20u16 {
        history.record(&packet(100 + i), 1_000 + u64::from(i) * 20, None);
    }

    // Congested subscriber downlink: skip all audio resends so live speech is not evicted.
    let (congested_resend, _, congested_counts) = history.answer_nack_for_kind_with_congestion(
        RtpRouteKind::Audio,
        &[110, 111, 112],
        1_420,
        0,
        true,
    );
    assert!(congested_resend.is_empty());
    assert_eq!(congested_counts.selected, 0);
    assert_eq!(congested_counts.deferred_budget, 3);

    // Uncongested subscriber downlink: cap audio repair at 20% of trailing 1s live bytes.
    // Requesting 10 packets (~2,120 B) must select only what fits (~4 packets) and defer the rest.
    let seqs: Vec<u16> = (110..120).collect();
    let (resend, _, counts) =
        history.answer_nack_for_kind_with_congestion(RtpRouteKind::Audio, &seqs, 1_440, 0, false);
    assert_eq!(resend.len(), 4);
    assert_eq!(counts.selected, 4);
    assert_eq!(counts.deferred_budget, 6);

    // Video NACK is never blocked by the audio congestion gate.
    let (vid, _, _) = history.answer_nack_for_kind_with_congestion(
        RtpRouteKind::Video,
        &[115, 116],
        1_460,
        0,
        true,
    );
    assert_eq!(vid.len(), 2);
}

#[test]
fn current_egress_bracket_spends_existing_video_repair_budget_before_nack() {
    let packet = |seq| {
        let mut p = webrtc::rtp::packet::Packet::default();
        p.header.sequence_number = seq;
        p.payload = bytes::Bytes::from_static(&[0x10, 0x11]);
        p
    };
    let epoch = (7, 9);
    for mode in [
        "current",
        "wrong-epoch",
        "untransmitted",
        "missing-predecessor",
        "too-old",
        "padding",
    ] {
        let mut h = PacketHistory::new();
        h.media_egress_epoch = Some(epoch);
        h.note_nack_epoch(epoch);
        let missing = u16::MAX;
        if mode != "missing-predecessor" {
            h.record(&packet(missing - 1), 1000, Some(epoch));
        }
        if mode == "padding" {
            h.mark_padding_gap(missing, 1);
        }
        h.record(
            &packet(0),
            1020,
            match mode {
                "wrong-epoch" => Some((7, 8)),
                "untransmitted" => None,
                _ => Some(epoch),
            },
        );
        let now = if mode == "too-old" { 2500 } else { 1320 };
        assert!(!h.answer_nack(&[missing], now, 0).1, "{mode}");
        if mode == "padding" {
            assert!(h.repair_deadline(epoch).is_none());
            continue;
        }
        let expected = if mode == "current" {
            1020 + RTP_UNRECOVERABLE_AFTER_MS
        } else {
            now + RTP_UNRECOVERABLE_AFTER_MS
        };
        assert_eq!(h.repair_deadline(epoch), Some(expected), "{mode}");
        assert!(h.answer_nack(&[missing], expected, 0).1, "{mode}");
        // An unchanged NACK cannot cause a storm of keyframe requests
        // from the same old successor timestamp.
        assert!(!h.answer_nack(&[missing], expected + 1, 0).1);
        assert!(h.repair_deadline(epoch).is_none());
        h.record(&packet(missing), expected + 2, Some(epoch));
        assert_eq!(h.answer_nack(&[missing], expected + 30, 0).0.len(), 1);
    }
}

#[test]
fn unrepeated_nack_matures_only_on_real_video_egress_and_late_packet_cancels() {
    let packet = |seq| {
        let mut p = webrtc::rtp::packet::Packet::default();
        p.header.sequence_number = seq;
        p.payload = bytes::Bytes::from_static(&[0x10, 0x11]);
        p
    };
    let success = RtpWriteOutcome::from_write(Ok(1));
    let unbound = RtpWriteOutcome::from_write(Ok(0));
    let mut history = PacketHistory::new();
    assert!(!history.answer_nack(&[12], 1_000, 0).1);
    assert!(!history.observe_write(&packet(13), 1_100, &success, RtpRouteKind::Video, (0, 0)));
    let expires = 1_000 + RTP_UNRECOVERABLE_AFTER_MS;
    assert!(!history.observe_write(&packet(14), expires, &unbound, RtpRouteKind::Video, (0, 0)));
    assert!(history.missing.contains_key(&12));
    let padding = webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: 14,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(!history.observe_write(&padding, expires, &success, RtpRouteKind::Video, (0, 0)));
    assert!(
        history.missing.contains_key(&12),
        "padding cannot consume reference recovery"
    );
    assert!(history.observe_write(
        &packet(15),
        expires + 1,
        &success,
        RtpRouteKind::Video,
        (0, 0)
    ));
    assert!(history.reference_pending);
    assert!(history.missing.is_empty());
    // A failed/throttled PLI does not clear pending; next true egress retries.
    assert!(history.observe_write(
        &packet(16),
        expires + 2,
        &success,
        RtpRouteKind::Video,
        (0, 0)
    ));
    history.reference_pending = false;
    assert!(!history.observe_write(
        &packet(17),
        expires + 3,
        &success,
        RtpRouteKind::Video,
        (0, 0)
    ));
    let mut late = PacketHistory::new();
    assert!(!late.answer_nack(&[12], 1_000, 0).1);
    assert!(!late.observe_write(&packet(12), expires, &success, RtpRouteKind::Video, (0, 0)));
    assert!(late.missing.is_empty());
    let mut audio = PacketHistory::new();
    assert!(!audio.answer_nack(&[12], 1_000, 0).1);
    assert!(!audio.observe_write(&packet(13), expires, &success, RtpRouteKind::Audio, (0, 0)));
    assert!(!audio.reference_pending);
}

#[test]
fn video_repair_deadline_without_second_nack_or_egress_is_exact_leg_scoped() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("timer-repair-source");
    let target = id("timer-repair-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    let admit = || {
        set_rtp_routes(
            &source,
            None,
            Some(vec![target.clone()]),
            Some(vec![target.clone()]),
            Some(Arc::new(|_| true)),
        );
    };
    admit();
    let kind = RtpRouteKind::Video;
    let epoch = publisher.feedback_epochs(&subscriber);
    let history = subscriber.outbound(kind).0;
    let first = 1000;
    let due = first + RTP_UNRECOVERABLE_AFTER_MS;
    {
        let mut h = history.lock().unwrap();
        h.bind(&src, &publisher, &subscriber, 12, first);
        h.reference_pending = false;
        h.note_nack_epoch(epoch);
        assert!(!h.answer_nack(&[12], first, 0).1);
    }
    // A logically bound track alone does not establish real egress.
    assert_eq!(video_repair_deadline(&dst, &subscriber, kind), None);
    assert!(take_due_video_repair(&dst, &subscriber, kind, due).is_none());
    history.lock().unwrap().media_egress_epoch = Some(epoch);
    assert_eq!(video_repair_deadline(&dst, &subscriber, kind), Some(due));
    assert!(take_due_video_repair(&dst, &subscriber, kind, due - 1).is_none());
    // No subsequent NACK or RTP write: the original gap still matures.
    let repair = take_due_video_repair(&dst, &subscriber, kind, due).unwrap();
    assert_eq!(repair.source, src);
    assert!(Arc::ptr_eq(&repair.owner, &publisher));
    assert_eq!(repair.stamp.epoch, epoch);
    assert!(history.lock().unwrap().reference_pending);
    assert!(take_due_video_repair(&dst, &subscriber, kind, due + 1).is_none());
    assert!(take_due_video_repair(&dst, &subscriber, RtpRouteKind::Audio, due).is_none());
    assert!(take_due_video_repair(&dst, &subscriber, RtpRouteKind::Screen, due).is_none());

    // Exact late packet cancels the scheduled expiry, even without
    // another subscriber report. Known padding behaves identically.
    let next = due + 10;
    {
        let mut h = history.lock().unwrap();
        h.reference_pending = false;
        assert!(!h.answer_nack(&[20, 21], next, 0).1);
        let mut packet = webrtc::rtp::packet::Packet::default();
        packet.header.sequence_number = 20;
        h.record(&packet, next + 1, None);
        h.mark_padding_gap(21, 1);
    }
    assert!(
        take_due_video_repair(&dst, &subscriber, kind, next + RTP_UNRECOVERABLE_AFTER_MS).is_none()
    );
    assert!(!history.lock().unwrap().reference_pending);

    // Route withdrawal / in-place restart invalidates queued evidence.
    {
        let mut h = history.lock().unwrap();
        assert!(!h.answer_nack(&[22], next, 0).1);
    }
    set_rtp_routes(&source, None, None, None, None);
    assert!(
        take_due_video_repair(&dst, &subscriber, kind, next + RTP_UNRECOVERABLE_AFTER_MS).is_none()
    );
    admit();
    subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
    assert!(
        take_due_video_repair(&dst, &subscriber, kind, next + RTP_UNRECOVERABLE_AFTER_MS).is_none()
    );
    {
        let mut h = history.lock().unwrap();
        let current = publisher.feedback_epochs(&subscriber);
        h.note_nack_epoch(current);
        assert!(h.missing.is_empty());
        h.media_egress_epoch = Some(current);
        assert!(!h.answer_nack(&[23], next, 0).1);
    }
    assert_eq!(
        video_repair_deadline(&dst, &subscriber, kind),
        Some(next + RTP_UNRECOVERABLE_AFTER_MS)
    );
    // Replacing an endpoint with the same logical ID cannot inherit a pending repair.
    HUB.lock()
        .unwrap()
        .insert(dst.clone(), Arc::new(RtpEndpoint::new(Weak::new())));
    assert!(
        take_due_video_repair(&dst, &subscriber, kind, next + RTP_UNRECOVERABLE_AFTER_MS).is_none()
    );
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[tokio::test]
async fn stale_egress_completion_cannot_refresh_repair_history_after_in_place_restart() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("egress-epoch-source");
    let target = id("egress-epoch-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    set_rtp_routes(
        &source,
        None,
        Some(vec![target]),
        None,
        Some(Arc::new(|_| true)),
    );
    let kind = RtpRouteKind::Video;
    let epoch = publisher.feedback_epochs(&subscriber);
    let generations = publisher.leg_generations(&subscriber);
    let history = subscriber.outbound(kind).0;
    {
        let mut h = history.lock().unwrap();
        h.bind(&src, &publisher, &subscriber, 20, now_ms());
        h.reference_pending = false;
    }
    // Same peer, route and sequence space. Only the feedback epoch changes
    // while the first write is awaiting the old transport.
    subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
    let current = publisher.feedback_epochs(&subscriber);
    assert_ne!(current, epoch);
    assert_eq!(publisher.leg_generations(&subscriber), generations);
    assert!(!repair_epoch_current(
        &publisher,
        &subscriber,
        generations,
        epoch
    ));
    assert!(repair_epoch_current(
        &publisher,
        &subscriber,
        generations,
        current
    ));
    let packet = |seq| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: seq,
            ..Default::default()
        },
        payload: bytes::Bytes::from_static(&[0x10, 0x11]),
    };
    record_subscriber_egress(
        (&src, &publisher),
        (&dst, &subscriber),
        kind,
        test_leg_stamp(&subscriber, kind, generations, epoch),
        &packet(20),
        &RtpWriteOutcome::from_write(Ok(1)),
    )
    .await;
    assert!(
        history.lock().unwrap().slots[20].is_none(),
        "late old-path completion must not renew retransmission age"
    );
    assert!(history.lock().unwrap().media_egress_epoch.is_none());
    record_subscriber_egress(
        (&src, &publisher),
        (&dst, &subscriber),
        kind,
        test_leg_stamp(&subscriber, kind, generations, current),
        &packet(21),
        &RtpWriteOutcome::from_write(Ok(1)),
    )
    .await;
    assert_eq!(history.lock().unwrap().media_egress_epoch, Some(current));
    assert!(history.lock().unwrap().slots[21].is_some());
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[tokio::test]
async fn pending_rtcp_read_stays_alive_while_video_repair_deadline_fires() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("timer-repair-read-source");
    let target = id("timer-repair-read-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    set_rtp_routes(
        &source,
        None,
        Some(vec![target]),
        None,
        Some(Arc::new(|_| true)),
    );
    let kind = RtpRouteKind::Video;
    let epoch = publisher.feedback_epochs(&subscriber);
    let generations = publisher.leg_generations(&subscriber);
    let history = subscriber.outbound(kind).0;
    {
        let mut h = history.lock().unwrap();
        h.bind(&src, &publisher, &subscriber, 12, now_ms());
        h.reference_pending = false;
    }
    // Exercise the real egress-completion owner, not a fake timer flag.
    let packet = webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: 13,
            ..Default::default()
        },
        payload: bytes::Bytes::from_static(&[0x10, 0x11]),
    };
    record_subscriber_egress(
        (&src, &publisher),
        (&dst, &subscriber),
        kind,
        test_leg_stamp(&subscriber, kind, generations, epoch),
        &packet,
        &RtpWriteOutcome::from_write(Ok(1)),
    )
    .await;
    {
        let mut h = history.lock().unwrap();
        h.note_nack_epoch(epoch);
        assert!(!h.answer_nack(&[12], now_ms(), 0).1);
    }
    assert!(video_repair_deadline(&dst, &subscriber, kind).is_some());
    // The modeled RTCP receive remains blocked for longer than the
    // repair grace period. No subsequent media or feedback is sent.
    let weak = Arc::downgrade(&subscriber);
    let (tx, rx) = tokio::sync::oneshot::channel::<u32>();
    let read = receive_with_video_repair(rx, &dst, &weak, kind);
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => panic!("read finished early: {result:?}"),
        result = tokio::time::timeout(Duration::from_millis(850), async {
            loop {
                if history.lock().unwrap().missing.is_empty() { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }) => result.expect("repair deadline did not mature"),
    }
    {
        let h = history.lock().unwrap();
        assert!(
            h.missing.is_empty(),
            "deadline must mature without new packets"
        );
        assert!(h.reference_pending, "failed PLI remains pending");
    }
    assert!(
        tx.send(17).is_ok(),
        "timer did not cancel the original receive"
    );
    assert_eq!(read.await.unwrap().unwrap(), 17);
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[test]
fn vp8_descriptor_offsets() {
    // S=1, PartID=0, no extension: payload starts at 1.
    assert_eq!(vp8_frame_start_payload_offset(&[0x10, 0xaa]), Some(1));
    // X=1, I=1 with 15-bit picture id: 1 + 1 + 2.
    assert_eq!(
        vp8_frame_start_payload_offset(&[0x90, 0x80, 0x81, 0x02, 0xaa]),
        Some(4)
    );
    // Continuation packet (S=0) is not a frame start.
    assert_eq!(vp8_frame_start_payload_offset(&[0x00, 0xaa]), None);
    let mut sealed = vec![0x10, 0x01, 0x02, 0x03];
    sealed.extend_from_slice(UCR_SEALED_FRAME_MAGIC);
    let before = RTP_VIDEO_FRAME_STARTS_SEALED.load(Ordering::Relaxed);
    observe_sealed_payload(RtpRouteKind::Video, &sealed);
    assert!(RTP_VIDEO_FRAME_STARTS_SEALED.load(Ordering::Relaxed) > before);
}

#[test]
fn repairs_only_reach_the_named_subscriber_stream() {
    use rtcp::payload_feedbacks::full_intra_request::FirEntry;
    let nack = TransportLayerNack {
        media_ssrc: 7,
        ..Default::default()
    };
    let pli = PictureLossIndication {
        sender_ssrc: 1,
        media_ssrc: 8,
    };
    let fir = FullIntraRequest {
        sender_ssrc: 1,
        media_ssrc: 0,
        fir: vec![FirEntry {
            ssrc: 8,
            sequence_number: 1,
        }],
    };
    let audio = RtpRouteKind::Audio;
    let video = RtpRouteKind::Video;
    assert!(repair_for_stream(&nack, audio, 7));
    assert!(!repair_for_stream(&nack, video, 8));
    assert!(!repair_for_stream(&pli, audio, 8));
    assert!(!repair_for_stream(&pli, video, 7));
    assert!(repair_for_stream(&pli, video, 8));
    assert!(!repair_for_stream(&fir, video, 0));
    assert!(!repair_for_stream(&fir, video, 7));
    assert!(repair_for_stream(&fir, video, 8));
}

#[test]
fn keyframe_requests_share_one_interval_from_startup() {
    let last = AtomicU64::new(0);
    assert!(reserve_keyframe(&last, 0));
    assert!(!reserve_keyframe(&last, 0));
    assert!(!reserve_keyframe(&last, RTP_PLI_INTERVAL_MS - 1));
    assert!(reserve_keyframe(&last, RTP_PLI_INTERVAL_MS + 1));
    assert!(!reserve_keyframe(&last, RTP_PLI_INTERVAL_MS + 2));
}

#[tokio::test]
async fn stale_subscriber_keyframe_requests_do_not_follow_replacement_routes() {
    use webrtc::peer_connection::configuration::RTCConfiguration;

    let session = |name| SessionId::from_opaque(ucr_model::OpaqueId::new(name).unwrap());
    let camera = session("r15-pli-camera");
    let screen = session("r15-pli-screen");
    let viewer = session("r15-pli-viewer");
    let api = webrtc::api::APIBuilder::new().build();
    let old_peer = Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap(),
    );
    let new_peer = Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap(),
    );
    let old_viewer = Arc::new(RtpEndpoint::new(Arc::downgrade(&old_peer)));
    let new_viewer = Arc::new(RtpEndpoint::new(Arc::downgrade(&new_peer)));
    let source_peer = Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap(),
    );
    let camera_publisher = Arc::new(RtpEndpoint::new(Arc::downgrade(&source_peer)));
    camera_publisher.video_feedback.bind(7);
    let screen_publisher = Arc::new(RtpEndpoint::new(Arc::downgrade(&source_peer)));
    // This peer publishes both kinds, but only its screen is now routed.
    screen_publisher.video_feedback.bind(8);
    screen_publisher.screen_feedback.bind(19);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(key(&camera), Arc::clone(&camera_publisher));
        hub.insert(key(&screen), Arc::clone(&screen_publisher));
        hub.insert(key(&viewer), Arc::clone(&old_viewer));
    }
    let charge: RtpBandwidthCharge = Arc::new(|_| true);
    let target = || Some(vec![viewer.clone()]);
    set_rtp_routes(&screen, None, target(), target(), Some(charge.clone()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(key(&viewer), Arc::clone(&new_viewer));
    }
    set_rtp_routes(&screen, None, None, target(), Some(charge.clone()));
    set_rtp_routes(&camera, None, target(), None, Some(charge.clone()));

    // Both existing feedback entry points must reject the retired viewer
    // even though the same session key has current, authorized routes.
    request_subscriber_keyframe(&viewer, &old_peer).await;
    relay_keyframe_request_to_publishers_of(&key(&viewer), &old_viewer, RtpRouteKind::Screen).await;
    let stamp = |t: &AtomicU64| t.load(Ordering::Relaxed);
    assert_eq!(stamp(&camera_publisher.next_pli_ms), 0);
    assert_eq!(stamp(&screen_publisher.next_screen_pli_ms), 0);

    request_subscriber_keyframe(&viewer, &new_peer).await;
    assert_ne!(stamp(&camera_publisher.next_pli_ms), 0);
    assert_eq!(stamp(&screen_publisher.next_pli_ms), 0);
    assert_eq!(stamp(&screen_publisher.next_screen_pli_ms), 0);
    relay_keyframe_request_to_publishers_of(&key(&viewer), &new_viewer, RtpRouteKind::Screen).await;
    assert_ne!(stamp(&screen_publisher.next_screen_pli_ms), 0);
    assert_eq!(stamp(&screen_publisher.next_pli_ms), 0);

    // A camera publisher uses only its own current peer and route, never
    // another session or a screen lane. The same PLI throttle is shared.
    camera_publisher.next_pli_ms.store(0, Ordering::Relaxed);
    request_own_camera_keyframe(&camera, &old_peer).await;
    assert_eq!(stamp(&camera_publisher.next_pli_ms), 0);
    request_own_camera_keyframe(&screen, &source_peer).await;
    assert_eq!(stamp(&screen_publisher.next_pli_ms), 0);
    request_own_camera_keyframe(&camera, &source_peer).await;
    let own_stamp = stamp(&camera_publisher.next_pli_ms);
    assert_ne!(own_stamp, 0);
    request_subscriber_keyframe(&viewer, &new_peer).await;
    assert_eq!(stamp(&camera_publisher.next_pli_ms), own_stamp);

    // A live peer cannot act on a revoked camera route either.
    set_rtp_routes(&camera, None, None, None, Some(charge));
    camera_publisher.next_pli_ms.store(0, Ordering::Relaxed);
    request_subscriber_keyframe(&viewer, &new_peer).await;
    assert_eq!(stamp(&camera_publisher.next_pli_ms), 0);
    request_own_camera_keyframe(&camera, &source_peer).await;
    assert_eq!(stamp(&camera_publisher.next_pli_ms), 0);
    {
        let mut hub = HUB.lock().unwrap();
        for id in [key(&camera), key(&screen), key(&viewer)] {
            hub.remove(&id);
            invalidate_routes(&id);
        }
    }
    source_peer.close().await.unwrap();
    old_peer.close().await.unwrap();
    new_peer.close().await.unwrap();
}

#[test]
fn subscriber_loss_is_scoped_to_the_published_stream() {
    use webrtc::util::{Marshal as _, Unmarshal as _};
    // RR and SR (sendrecv subscriber) report blocks both carry the leg loss.
    let rr: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(ReceiverReport {
        ssrc: 7,
        reports: vec![
            ReceptionReport {
                ssrc: 1,
                fraction_lost: 5,
                ..Default::default()
            },
            ReceptionReport {
                ssrc: 2,
                fraction_lost: 13,
                ..Default::default()
            },
        ],
        profile_extensions: bytes::Bytes::new(),
    });
    let sr: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(SenderReport {
        ssrc: 8,
        reports: vec![ReceptionReport {
            ssrc: 1,
            fraction_lost: 9,
            ..Default::default()
        }],
        ..Default::default()
    });
    let pli: Box<dyn rtcp::packet::Packet + Send + Sync> = Box::new(PictureLossIndication {
        sender_ssrc: 0,
        media_ssrc: 1,
    });
    let compound = [rr];
    assert_eq!(stream_loss_report(&compound, 1).map(|x| x.0), Some(5));
    assert_eq!(stream_loss_report(&compound, 2).map(|x| x.0), Some(13));
    assert_eq!(stream_loss_report(&compound, 3).map(|x| x.0), None);
    assert_eq!(stream_loss_report(&compound, 0).map(|x| x.0), None);
    assert_eq!(
        stream_loss_report(std::slice::from_ref(&sr), 1).map(|x| x.0),
        Some(9)
    );
    assert_eq!(
        stream_loss_report(&[compound[0].clone(), sr.clone(), sr], 1).map(|x| x.0),
        Some(9),
        "repeated RR/SR blocks in one batch contribute one maximum, not a sum"
    );
    assert_eq!(stream_loss_report(&[pli], 1).map(|x| x.0), None);

    // Worst fresh subscriber governs; zero/expired reports relay nothing.
    let mut loss = SubscriberLoss::default();
    assert_eq!(loss.take_worst(1_000), None);
    loss.record("a", (0, false), 1_000, Weak::new(), UNBOUND_TEST_STAMP);
    assert_eq!(loss.take_worst(1_000), None);
    loss.record("b", (6, false), 1_000, Weak::new(), UNBOUND_TEST_STAMP); // ~2.3 % on subscriber b's downlink
    loss.record("c", (3, false), 2_000, Weak::new(), UNBOUND_TEST_STAMP);
    assert_eq!(loss.take_worst(2_000), Some(6));
    assert_eq!(loss.take_worst(2_250), None, "never replay one sample");
    loss.record("b", (6, false), 2_500, Weak::new(), UNBOUND_TEST_STAMP);
    loss.record("c", (3, false), 2_500, Weak::new(), UNBOUND_TEST_STAMP);
    loss.record("b", (0, false), 3_000, Weak::new(), UNBOUND_TEST_STAMP);
    assert_eq!(loss.take_worst(3_000), Some(3));
    loss.record("c", (3, false), 2_000, Weak::new(), UNBOUND_TEST_STAMP);
    assert_eq!(
        loss.take_worst(2_000 + RTP_LOSS_REPORT_TTL_MS),
        None,
        "stale reports expire"
    );
    loss.record("c", (3, false), 20_000, Weak::new(), UNBOUND_TEST_STAMP);
    loss.record("d", (1, false), 50_000, Weak::new(), UNBOUND_TEST_STAMP);
    assert_eq!(loss.reports.len(), 1, "expired subscribers are pruned");

    // The relayed report addresses the publisher's own audio SSRC and
    // round-trips through the RTCP wire format.
    let report = loss_feedback_report(0xABCD_0001, 0x0002_0010, 6);
    let wire = report.marshal().expect("marshal");
    let parsed = ReceiverReport::unmarshal(&mut wire.clone()).expect("unmarshal");
    assert_eq!(parsed.reports.len(), 1);
    assert_eq!(parsed.reports[0].ssrc, 0xABCD_0001);
    assert_eq!(parsed.reports[0].fraction_lost, 6);
    assert_eq!(parsed.reports[0].last_sequence_number, 0x0002_0010);
}

#[tokio::test]
async fn failed_ice_keeps_the_endpoint_but_requires_fresh_routes_in_both_directions() {
    use RTCPeerConnectionState::{Closed, Connected, Failed};
    use webrtc::{api::APIBuilder, peer_connection::configuration::RTCConfiguration};

    let api = APIBuilder::new().build();
    let peer = || api.new_peer_connection(RTCConfiguration::default());
    let old = Arc::new(peer().await.unwrap());
    let new = Arc::new(peer().await.unwrap());
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let a = id("handover-publisher");
    let b = id("handover-subscriber");
    let first = Arc::new(RtpEndpoint::new(Arc::downgrade(&old)));
    let other = Arc::new(RtpEndpoint::new(Weak::new()));
    let insert = |peer: &Arc<RtpEndpoint>| {
        let mut hub = HUB.lock().unwrap();
        hub.insert(key(&a), Arc::clone(peer));
        hub.insert(key(&b), Arc::clone(&other));
    };
    let admit = || {
        for (source, target) in [(&a, &b), (&b, &a)] {
            let recipients = Some(vec![target.clone()]);
            set_rtp_routes(
                source,
                recipients.clone(),
                recipients,
                None,
                Some(Arc::new(|_| true)),
            );
        }
    };
    let expect_routes = |count: usize| {
        for source in [&a, &b] {
            let owner = HUB.lock().unwrap().get(&key(source)).cloned();
            if let Some(owner) = owner {
                assert_eq!(receipt_allowed(&key(source), &owner), count == 1);
            }
            for kind in [RtpRouteKind::Audio, RtpRouteKind::Video] {
                assert_eq!(resolve_routes(source, kind).len(), count);
            }
        }
    };
    insert(&first);
    admit();
    expect_routes(1);
    update_endpoint_transport(&key(&a), &first, Failed);
    assert!(endpoint_is_current(&key(&a), &first));
    expect_routes(0);
    admit();
    expect_routes(0);
    update_endpoint_transport(&key(&a), &first, Connected);
    expect_routes(0);
    admit();
    expect_routes(1);
    let replacement = Arc::new(RtpEndpoint::new(Arc::downgrade(&new)));
    insert(&replacement);
    assert!(!receipt_allowed(&key(&a), &first));
    expect_routes(0);
    admit();
    for state in [Failed, Connected, Closed] {
        update_endpoint_transport(&key(&a), &first, state);
        expect_routes(1);
    }
    retire_rtp_peer(&key(&a), &old);
    expect_routes(1);
    retire_rtp_peer(&key(&a), &new);
    admit();
    expect_routes(0);
    update_endpoint_transport(&key(&a), &replacement, Connected);
    assert!(!endpoint_is_current(&key(&a), &replacement));
    expect_routes(0);
    update_endpoint_transport(&key(&b), &other, Closed);
    assert!(!ROUTES.lock().unwrap().contains_key(&key(&a)));
    assert!(!ROUTES.lock().unwrap().contains_key(&key(&b)));
    old.close().await.unwrap();
    new.close().await.unwrap();
}

#[test]
fn queued_loss_requires_the_same_authorized_subscriber_at_flush() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("rtp-feedback-source");
    let target = id("rtp-feedback-target");
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    let video = RtpRouteKind::Video;
    publisher.video_feedback.bind(171);
    publisher.video_feedback.observe_sequence(349);
    let src = key(&source);
    let dst = key(&target);
    let history = &subscriber.video_history;
    history
        .lock()
        .unwrap()
        .bind(&src, &publisher, &subscriber, 1, 0);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), Arc::clone(&publisher));
        hub.insert(dst.clone(), Arc::clone(&subscriber));
    }
    let admit = || {
        let targets = Some(vec![target.clone()]);
        set_rtp_routes(&source, None, targets, None, Some(Arc::new(|_| true)));
    };
    let sequence = std::cell::Cell::new(1);
    let queue = || {
        let current = sequence.get();
        sequence.set(current + 1);
        record_subscriber_loss(&dst, &subscriber, video, 12, current);
    };
    let flush = || take_feedback(&src, &publisher, video);
    admit();
    queue();
    assert!(take_feedback(&src, &publisher, RtpRouteKind::Audio).is_none());
    let rr = flush().unwrap();
    assert_eq!(rr.reports[0].ssrc, 171);
    assert_eq!(rr.reports[0].last_sequence_number, 349);
    assert_eq!(rr.reports[0].fraction_lost, 12);
    assert!(flush().is_none());

    for endpoint in [&publisher, &subscriber] {
        queue();
        endpoint
            .transport_generation
            .fetch_add(1, Ordering::Relaxed);
        admit();
        assert!(
            flush().is_none(),
            "prior transport loss must not reach recovered camera"
        );
        history
            .lock()
            .unwrap()
            .bind(&src, &publisher, &subscriber, 20, now_ms());
        queue();
        assert_eq!(flush().unwrap().reports[0].fraction_lost, 12);
    }
    queue();
    set_rtp_routes(&source, None, None, None, None);
    assert!(flush().is_none());
    admit();
    queue();
    let replacement = Arc::new(RtpEndpoint::new(Weak::new()));
    HUB.lock().unwrap().insert(dst.clone(), replacement);
    admit();
    assert!(flush().is_none());
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[tokio::test]
async fn proactive_video_write_cannot_block_primary_or_accumulate_waiting_tasks() {
    let endpoint = Arc::new(RtpEndpoint::new(Weak::new()));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let entered_task = entered.clone();
    let release_task = release.clone();
    assert!(try_schedule_proactive_copy(
        &endpoint.proactive_video_slot,
        move || async move {
            entered_task.notify_one();
            release_task.notified().await;
        }
    ));
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    // While an optional transport write deliberately remains stuck, every
    // later admission returns immediately; it must not queue another copy.
    for _ in 0..100 {
        assert!(!try_schedule_proactive_copy(
            &endpoint.proactive_video_slot,
            || async {
                panic!("a busy optional copy must not spawn delayed work");
            }
        ));
    }
    assert_eq!(endpoint.proactive_video_slot.available_permits(), 0);
    // Other subscribers retain independent optional capacity.
    let other = Arc::new(RtpEndpoint::new(Weak::new()));
    assert!(try_schedule_proactive_copy(
        &other.proactive_video_slot,
        || async {}
    ));
    release.notify_one();
    let permit = tokio::time::timeout(
        Duration::from_secs(1),
        endpoint.proactive_video_slot.clone().acquire_owned(),
    )
    .await
    .unwrap()
    .unwrap();
    drop(permit);
    assert!(try_schedule_proactive_copy(
        &endpoint.proactive_video_slot,
        || async {}
    ));
}

#[tokio::test]
async fn proactive_video_requires_eligible_vp8_and_recent_restart() {
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    let protect = |kind, payload: &[u8], now| {
        should_proactively_protect_video(
            kind,
            ("src", &publisher),
            ("dst", &subscriber),
            payload,
            now,
        )
    };
    let video = RtpRouteKind::Video;
    let mut frame = vec![1; 951];
    frame[0] = 0x10;
    assert!(!protect(video, &frame[..750], 1000));
    // Fresh exact standby promotion is the same bounded receiver recovery
    // episode for OPTIONAL video copies, not a synthetic ICE restart.
    subscriber
        .promoted_standby_at_ms
        .store(1000, Ordering::Relaxed);
    assert!(!protect(video, &frame[..750], 999));
    assert!(protect(video, &frame[..750], 1000));
    assert!(protect(video, &frame[..750], 7000));
    assert!(!protect(video, &frame[..750], 7001));
    assert!(!protect(RtpRouteKind::Audio, &frame[..750], 1000));
    assert!(!protect(RtpRouteKind::Screen, &frame[..750], 1000));
    assert_eq!(subscriber.last_ice_restart_ms.load(Ordering::Relaxed), 0);
    subscriber
        .promoted_standby_at_ms
        .store(0, Ordering::Relaxed);
    // Promotion of the publisher alone does not duplicate downlink video
    // toward an otherwise healthy unchanged recipient.
    publisher
        .promoted_standby_at_ms
        .store(1000, Ordering::Relaxed);
    assert!(!protect(video, &frame[..750], 1000));
    subscriber
        .last_ice_restart_ms
        .store(1000, Ordering::Relaxed);
    assert!(protect(video, &frame[..750], 7000));
    assert!(!protect(video, &frame[..750], 7001));
    assert!(!protect(video, &frame[..751], 1000));
    frame[1] = 0;
    assert!(protect(video, &frame[..950], 1000));
    assert!(!protect(video, &frame, 1000));
    assert!(!protect(video, &[], 1000));
    frame[0] = 0; // VP8 continuation (S=0).
    assert!(protect(video, &frame[..750], 7000));
    assert!(!protect(video, &frame[..750], 7001));
    assert!(!protect(video, &frame[..751], 1000));
    assert!(!protect(RtpRouteKind::Screen, &frame[..750], 1000));
    assert!(!protect(RtpRouteKind::Audio, &frame[..750], 1000));
}

#[tokio::test]
async fn proactive_video_uses_only_fresh_loss_for_the_selected_subscriber() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("proactive-loss-source");
    let target = id("proactive-loss-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    let kind = RtpRouteKind::Video;
    set_rtp_routes(
        &source,
        Some(vec![target.clone()]),
        Some(vec![target.clone()]),
        None,
        Some(Arc::new(|_| true)),
    );
    let protect = |now| {
        should_proactively_protect_video(
            kind,
            (&src, &publisher),
            (&dst, &subscriber),
            &[0, 1],
            now,
        )
    };
    for (stream, threshold) in [(RtpRouteKind::Video, 5), (RtpRouteKind::Audio, 8)] {
        let stamp = {
            let mut history = subscriber.outbound(stream).0.lock().unwrap();
            history.bind(&src, &publisher, &subscriber, 100, 1000);
            history.stamp(&publisher, &subscriber)
        };
        let feedback = &publisher.feedback(stream).loss;
        let record = |fraction, owner| {
            feedback
                .lock()
                .unwrap()
                .record(&dst, (fraction, true), 1000, owner, stamp);
        };
        record(threshold - 1, Arc::downgrade(&subscriber));
        assert!(!protect(1000));
        record(threshold, Arc::downgrade(&publisher));
        assert!(!protect(1000));
        record(threshold, Arc::downgrade(&subscriber));
        assert!(protect(1000));
        assert!(!protect(1000 + RTP_LOSS_REPORT_TTL_MS));
        assert_eq!(feedback.lock().unwrap().take_worst(1000), Some(threshold));
        subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
        assert!(!protect(1000));
    }
    set_rtp_routes(&source, None, None, None, None);
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[tokio::test]
async fn video_interval_counts_the_actual_subscriber_packets_once_on_current_egress() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("video-interval-source");
    let target = id("video-interval-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    let kind = RtpRouteKind::Video;
    set_rtp_routes(
        &source,
        Some(vec![target.clone()]),
        Some(vec![target.clone()]),
        None,
        Some(Arc::new(|_| true)),
    );
    publisher.video_feedback.bind(17);
    publisher.video_feedback.observe_sequence(349);
    {
        let mut history = subscriber.video_history.lock().unwrap();
        history.bind(&src, &publisher, &subscriber, 100, 1_000);
        history.reference_pending = false;
    }
    let generations = publisher.leg_generations(&subscriber);
    let epoch = publisher.feedback_epochs(&subscriber);
    for sequence in [100, 105, 110, 115, 120, 125] {
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: sequence,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x10, 0x11]),
        };
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            test_leg_stamp(&subscriber, kind, generations, epoch),
            &packet,
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
    }
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 100, Some(12));
    assert!(
        direct_video_observation(&src, &publisher, now_ms()).is_none(),
        "first report has no denominator"
    );
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 105, Some(13));
    let one = direct_video_observation(&src, &publisher, now_ms()).unwrap();
    assert_eq!((one.expected, one.lost, one.fraction), (5, 1, 51));
    let synthetic = take_feedback(&src, &publisher, kind).unwrap();
    assert_eq!(
        synthetic.reports[0].total_lost, 0,
        "legacy RR is NOT the subscriber cumulative loss"
    );
    assert_eq!(
        direct_video_observation(&src, &publisher, now_ms())
            .unwrap()
            .serial,
        one.serial
    );
    assert!(
        take_feedback(&src, &publisher, kind).is_none(),
        "legacy relay not replayed"
    );
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 105, Some(14));
    assert_eq!(
        direct_video_observation(&src, &publisher, now_ms())
            .unwrap()
            .serial,
        one.serial,
        "same sequence cannot change proof"
    );
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 110, Some(15));
    assert!(
        direct_video_observation(&src, &publisher, now_ms()).is_none(),
        "fraction and cumulative delta disagree"
    );
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 102, 115, Some(17));
    assert_eq!(
        direct_video_observation(&src, &publisher, now_ms())
            .unwrap()
            .lost,
        2
    );
    // An in-place restart cannot carry the old interval or issue a
    // new observation ending on the retired path.
    subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 51, 120, Some(18));
    assert!(direct_video_observation(&src, &publisher, now_ms()).is_none());
    set_rtp_routes(&source, None, None, None, None);
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[test]
fn video_padding_classification_requires_actual_extended_current_egress() {
    let kind = RtpRouteKind::Video;
    let epoch = (7, 9);
    let packet = |seq, media| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: seq,
            ..Default::default()
        },
        payload: if media {
            bytes::Bytes::from_static(&[0x10, 0x11])
        } else {
            bytes::Bytes::new()
        },
    };
    for mode in [
        "wrap",
        "zero",
        "failed-write",
        "unknown",
        "mixed",
        "wrong-cycle",
        "old-epoch",
        "inconsistent-counter",
    ] {
        let mut history = PacketHistory::new();
        history.record(&packet(65534, true), 1_000, Some(epoch));
        history.record(&packet(65535, false), 1_020, Some(epoch));
        if mode != "unknown" {
            history.record(
                &packet(0, mode == "mixed"),
                1_040,
                if mode == "failed-write" {
                    None
                } else {
                    Some(epoch)
                },
            );
        }
        history.record(&packet(1, false), 1_060, Some(epoch));
        let offset = if mode == "wrong-cycle" { 65536 } else { 0 };
        let old_epoch = if mode == "old-epoch" { (7, 8) } else { epoch };
        assert!(
            history
                .receiver_loss_interval(65534 + offset, Some(3), 0, old_epoch, kind)
                .is_none()
        );
        let result = history.receiver_loss_interval(
            65537 + offset,
            Some(if mode == "zero" { 3 } else { 4 }),
            if mode == "zero" {
                0
            } else if mode == "inconsistent-counter" {
                40
            } else {
                85
            },
            epoch,
            kind,
        );
        assert_eq!(
            matches!(result, Some(ReceiverLossObservation::PaddingOnly)),
            matches!(mode, "wrap" | "zero"),
            "{mode}"
        );
    }
    // A rebind/reset with continuous subscriber numbering keeps the
    // extended sequence space; stale previous cycle cannot be relayed as proof.
    let mut history = PacketHistory::new();
    history.record(&packet(65535, false), 1_000, Some(epoch));
    history.reset_keep_numbering();
    history.record(&packet(0, false), 1_020, Some(epoch));
    assert_eq!(
        history.reported_packet(65536).unwrap().extended_sequence,
        65536
    );
}

#[tokio::test]
async fn padding_only_video_reports_do_not_renew_a_real_picture_loss_observation() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("video-padding-interval-source");
    let target = id("video-padding-interval-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    let kind = RtpRouteKind::Video;
    set_rtp_routes(
        &source,
        Some(vec![target.clone()]),
        Some(vec![target.clone()]),
        None,
        Some(Arc::new(|_| true)),
    );
    publisher.video_feedback.bind(17);
    publisher.video_feedback.observe_sequence(349);
    subscriber
        .video_history
        .lock()
        .unwrap()
        .bind(&src, &publisher, &subscriber, 100, 1_000);
    let generations = publisher.leg_generations(&subscriber);
    let epoch = publisher.feedback_epochs(&subscriber);
    for sequence in 100..=125_u16 {
        // Genuine media through 105, then actual outgoing no-media padding.
        // At 116 and 121 deliberately mix an actual picture into the interval.
        let media = sequence <= 105 || sequence == 116 || sequence == 121;
        if sequence == 123 {
            continue;
        } // unknown/unwritten packet must stay conservative
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: sequence,
                ..Default::default()
            },
            payload: if media {
                bytes::Bytes::from_static(&[0x10, 0x11])
            } else {
                bytes::Bytes::new()
            },
        };
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            test_leg_stamp(&subscriber, kind, generations, epoch),
            &packet,
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
    }
    let report = |fraction, seq, total| {
        record_subscriber_loss_with_total(&dst, &subscriber, kind, fraction, seq, Some(total));
    };
    report(0, 100, 0);
    report(51, 105, 1);
    let real = direct_video_observation(&src, &publisher, now_ms()).unwrap();
    assert_eq!(real.lost, 1);
    assert_eq!(
        take_feedback(&src, &publisher, kind).unwrap().reports[0].fraction_lost,
        51
    );
    report(51, 110, 2); // 1/5 genuine transport loss, but all five packets were padding.
    assert!(
        take_feedback(&src, &publisher, kind).is_none(),
        "padding is not a new picture-loss vote"
    );
    let same = direct_video_observation(&src, &publisher, now_ms()).unwrap();
    assert_eq!(
        same.serial, real.serial,
        "old genuine media observation must not be rewritten as clean or renewed"
    );
    report(0, 115, 2);
    assert!(
        take_feedback(&src, &publisher, kind).is_none(),
        "zero-loss padding cannot clear the genuine old picture-loss sample"
    );
    report(51, 120, 3); // actual media + padding: retain real adverse fraction.
    assert_eq!(
        take_feedback(&src, &publisher, kind).unwrap().reports[0].fraction_lost,
        51
    );
    assert!(
        direct_video_observation(&src, &publisher, now_ms()).is_none(),
        "mixed padding endpoint grants no positive picture proof"
    );
    report(51, 125, 4); // media and unknown packet: old conservative behavior.
    assert_eq!(
        take_feedback(&src, &publisher, kind).unwrap().reports[0].fraction_lost,
        51
    );
    set_rtp_routes(&source, None, None, None, None);
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[tokio::test]
async fn audio_interval_requires_two_actual_current_leg_reports() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("audio-interval-source");
    let target = id("audio-interval-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    let kind = RtpRouteKind::Audio;
    set_rtp_routes(
        &source,
        Some(vec![target.clone()]),
        None,
        None,
        Some(Arc::new(|_| true)),
    );
    publisher.audio_feedback.bind(17);
    subscriber
        .audio_history
        .lock()
        .unwrap()
        .bind(&src, &publisher, &subscriber, 100, 1_000);
    for sequence in [100, 110, 120, 130] {
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: sequence,
                ..Default::default()
            },
            payload: bytes::Bytes::from_static(&[0x10, 0x11]),
        };
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            test_leg_stamp(
                &subscriber,
                kind,
                publisher.leg_generations(&subscriber),
                publisher.feedback_epochs(&subscriber),
            ),
            &packet,
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
    }
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 100, Some(7));
    assert_eq!(
        direct_audio_observation(&src, &publisher, now_ms())
            .unwrap()
            .interval,
        None
    );
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 110, Some(7));
    let current = direct_audio_observation(&src, &publisher, now_ms()).unwrap();
    assert_eq!(current.interval, Some((10, 0)));
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 110, Some(8));
    assert_eq!(
        direct_audio_observation(&src, &publisher, now_ms())
            .unwrap()
            .serial,
        current.serial
    );
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 120, Some(9));
    assert_eq!(
        direct_audio_observation(&src, &publisher, now_ms())
            .unwrap()
            .interval,
        None,
        "inconsistent cumulative loss is not clean proof"
    );
    subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
    record_subscriber_loss_with_total(&dst, &subscriber, kind, 0, 130, Some(9));
    assert!(direct_audio_observation(&src, &publisher, now_ms()).is_none());
    set_rtp_routes(&source, None, None, None, None);
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

struct AudioPaddingCase {
    source: SessionId,
    src: String,
    dst: String,
    publisher: Arc<RtpEndpoint>,
    subscriber: Arc<RtpEndpoint>,
    start: u32,
    revision: u64,
    feedback: AudioDownlinkFeedback,
}

// Cases sharing a mode still own independent live entries in the global
// route registry. Parallel tests must never overwrite or retire each other.
static NEXT_AUDIO_PADDING_CASE: AtomicU64 = AtomicU64::new(0);
// These tests sample process-wide video TWCC diagnostic deltas. Serialize
// only this fixture group, not the forwarding test suite or runtime.
static VIDEO_TWCC_METRICS_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl AudioPaddingCase {
    fn new(mode: &str) -> Self {
        let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
        let instance = NEXT_AUDIO_PADDING_CASE.fetch_add(1, Ordering::Relaxed);
        let source = id(&format!("audio-rr-padding-{mode}-{instance}-src"));
        let target = id(&format!("audio-rr-padding-{mode}-{instance}-dst"));
        let src = key(&source);
        let dst = key(&target);
        let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
        let mut receiver = RtpEndpoint::new(Weak::new());
        if mode.starts_with("twcc") {
            receiver.twcc = Some(Mutex::new(TwccLedger::default()));
        }
        let subscriber = Arc::new(receiver);
        {
            let mut hub = HUB.lock().unwrap();
            hub.insert(src.clone(), publisher.clone());
            hub.insert(dst.clone(), subscriber.clone());
        }
        set_rtp_routes(
            &source,
            Some(vec![target]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
        let revision = publisher.audio_feedback.bind(17);
        let case = Self {
            source,
            src,
            dst,
            publisher,
            subscriber,
            start: if mode == "wrap" { u32::MAX - 4 } else { 100 },
            revision,
            feedback: AudioDownlinkFeedback::default(),
        };
        case.bind(0);
        case
    }

    fn seq(&self, delta: u32) -> u32 {
        self.start.wrapping_add(delta)
    }
    fn seq16(&self, delta: u32) -> u16 {
        (self.seq(delta) & 0xffff) as u16
    }
    fn bind(&self, delta: u32) {
        self.subscriber.audio_history.lock().unwrap().bind(
            &self.src,
            &self.publisher,
            &self.subscriber,
            self.seq16(delta),
            now_ms(),
        );
    }
    // Every packet goes through the actual subscriber egress owner,
    // with a real write outcome and exact leg/feedback-epoch stamp.
    async fn write(&self, delta: u32, media: bool, bytes: usize) {
        let kind = RtpRouteKind::Audio;
        let packet = webrtc::rtp::packet::Packet {
            header: webrtc::rtp::header::Header {
                sequence_number: self.seq16(delta),
                ..Default::default()
            },
            payload: if media {
                bytes::Bytes::from_static(&[0x10, 0x11])
            } else {
                bytes::Bytes::new()
            },
        };
        let outcome = if bytes == usize::MAX {
            RtpWriteOutcome {
                accepted: false,
                transmitted: false,
                timed_out: true,
                twcc_ticket: None,
            }
        } else {
            RtpWriteOutcome::from_write(Ok(bytes))
        };
        record_subscriber_egress(
            (&self.src, &self.publisher),
            (&self.dst, &self.subscriber),
            kind,
            test_leg_stamp(
                &self.subscriber,
                kind,
                self.publisher.leg_generations(&self.subscriber),
                self.publisher.feedback_epochs(&self.subscriber),
            ),
            &packet,
            &outcome,
        )
        .await;
    }
    fn rr(&self, delta: u32, fraction: u8, total: u32) {
        record_subscriber_loss_with_total(
            &self.dst,
            &self.subscriber,
            RtpRouteKind::Audio,
            fraction,
            self.seq(delta),
            Some(total),
        );
    }
    fn observe(&self) -> Option<AudioDownlinkObservation> {
        direct_audio_observation(&self.src, &self.publisher, now_ms())
    }
    fn prepare_mixed(&self) {
        self.feedback
            .bind(self.src.clone(), &self.publisher)
            .unwrap();
        assert!(self.publisher.audio_feedback.observe_bound_sequence(
            self.revision,
            900,
            Some((0, 0))
        ));
        self.feedback
            .snapshot(now_ms())
            .unwrap()
            .record_confirmed_write(0, 0, 900, now_ms());
        self.publisher
            .feedback_epoch
            .fetch_add(1, Ordering::Release);
        for n in 920..=930 {
            assert!(self.publisher.audio_feedback.observe_bound_sequence(
                self.revision,
                n,
                Some((0, 1))
            ));
        }
    }
    fn mixed_receipt(&self) -> crate::e2ee_bridge::AudioReceiptProvenance {
        audio_receipt_provenance(&self.src, &self.publisher, 6, 0, 1, now_ms())
    }
    fn cleanup(&self) {
        set_rtp_routes(&self.source, None, None, None, None);
        ROUTES.lock().unwrap().remove(&self.src);
        let mut hub = HUB.lock().unwrap();
        hub.remove(&self.src);
        hub.remove(&self.dst);
    }
}

#[tokio::test]
async fn shared_fixture_mode_has_independent_live_routes_and_cleanup() {
    let first = AudioPaddingCase::new("fixture-isolation");
    let second = AudioPaddingCase::new("fixture-isolation");
    assert_ne!(first.src, second.src);
    assert_ne!(first.dst, second.dst);
    first.write(0, true, 1).await;
    second.write(0, true, 1).await;
    first.cleanup();
    assert!(Arc::ptr_eq(
        HUB.lock().unwrap().get(&second.src).unwrap(),
        &second.publisher
    ));
    assert!(ROUTES.lock().unwrap().contains_key(&second.src));
    second.write(1, true, 1).await;
    assert!(
        second.subscriber.audio_history.lock().unwrap().slots
            [usize::from(second.seq16(1)) % RTP_HISTORY_SLOTS]
            .is_some()
    );
    second.cleanup();
}

async fn record_audio_padding_case(case: &AudioPaddingCase, mode: &str) {
    if mode == "mixed" {
        case.prepare_mixed();
    }
    if mode == "retired-middle" {
        case.write(4, true, 1).await;
        case.subscriber
            .feedback_epoch
            .fetch_add(1, Ordering::Release);
    }
    case.write(0, mode != "padding-baseline", 1).await;
    if mode != "no-baseline" {
        case.rr(0, 0, 7);
    }
    if mode == "same-leg-rebound" {
        case.subscriber
            .audio_history
            .lock()
            .unwrap()
            .reset_keep_numbering();
        case.bind(1);
    }
    for i in 1..=10 {
        if matches!(mode, "missing" | "retired-middle") && i == 4 {
            continue;
        }
        let media = i != 10
            && mode != "padding-only"
            && !(matches!(mode, "partial-media" | "duplicate-media") && i > 7)
            && !(mode == "interleaved" && i == 4);
        let bytes = if mode == "accepted-only" && i == 4 {
            0
        } else if mode == "failed-write" && i == 4 {
            usize::MAX
        } else {
            1
        };
        case.write(i, media, bytes).await;
        if mode == "duplicate-media" && i == 1 {
            case.write(1, true, 1).await;
        }
    }
    if mode == "old-end" {
        case.subscriber
            .feedback_epoch
            .fetch_add(1, Ordering::Release);
    }
    case.rr(
        10,
        if mode == "positive" { 25 } else { 0 },
        if matches!(mode, "contradictory" | "positive") {
            8
        } else {
            7
        },
    );
}

async fn assert_mixed_padding_receipt(case: &AudioPaddingCase) {
    case.feedback
        .snapshot(now_ms())
        .unwrap()
        .record_confirmed_write(128, 128, 930, now_ms());
    let before = RTP_MIXED_DOWNLINK_PROVED.load(Ordering::Relaxed);
    let wire = case.mixed_receipt();
    let mixed = wire
        .mixed
        .expect("actual prior/current publisher epoch write");
    assert_eq!((mixed.expected_current, mixed.received_current), (11, 11));
    assert_eq!(wire.downlink.map(|row| row.0), Some(0));
    assert_eq!(wire.audio_interval, Some((10, 0)));
    assert!(RTP_MIXED_DOWNLINK_PROVED.load(Ordering::Relaxed) > before);
    for n in 11..=20 {
        case.write(n, false, 1).await;
    }
    case.rr(20, 0, 7);
    let before = RTP_MIXED_DOWNLINK_UNCONFIRMED_ZERO.load(Ordering::Relaxed);
    let wire = case.mixed_receipt();
    assert!(wire.mixed.is_some());
    assert!(wire.downlink.is_none());
    assert!(wire.audio_interval.is_none());
    assert!(RTP_MIXED_DOWNLINK_UNCONFIRMED_ZERO.load(Ordering::Relaxed) > before);
}

#[test]
fn publisher_motion_interval_uses_actual_current_sequence_and_arrival_clock() {
    let epoch = (3, 7);
    let mut ledger = PublisherIngressInterval::default();
    for i in 0..38_u32 {
        ledger.observe_packet(epoch, 100 + i, true, 1_000 + u64::from(i) * 20);
    }
    let row = ledger
        .motion_window(epoch, 1_760)
        .expect("38 current media packets");
    assert_eq!(
        (row.expected, row.received, row.duration_ms, row.age_ms),
        (38, 38, 740, 20)
    );
    // Reordered/duplicate positions do not advance the observation clock.
    ledger.observe_packet(epoch, 137, true, 1_850);
    ledger.observe_packet(epoch, 120, true, 1_860);
    assert_eq!(ledger.motion_window(epoch, 1_760), Some(row));
    assert!(ledger.motion_window(epoch, 1_861).is_none());
    assert!(ledger.motion_window((3, 8), 1_760).is_none());
    ledger.observe_packet((3, 8), 138, true, 1_880);
    assert!(
        ledger.motion_window((3, 8), 1_900).is_none(),
        "new epoch cannot inherit the old interval"
    );
    assert!(ledger.motion_window(epoch, 1_900).is_none());
}

#[test]
fn publisher_motion_interval_counts_unknown_positions_as_loss_never_as_padding() {
    let epoch = (3, 7);
    let mut ledger = PublisherIngressInterval::default();
    for i in 0..38_u32 {
        // Received padding at 12 and a missing unknown position at 18.
        if i != 18 {
            ledger.observe_packet(epoch, 100 + i, i != 12, 1_000 + u64::from(i) * 20);
        }
    }
    let row = ledger.motion_window(epoch, 1_760).unwrap();
    assert_eq!((row.expected, row.received), (37, 36));
    ledger.observe_packet(epoch, 118, false, 1_780); // no late recovery credit
    assert_eq!(ledger.motion_window(epoch, 1_780).unwrap().received, 36);
    // Media silence is not repaired by continual padding arrival.
    let mut sparse = PublisherIngressInterval::default();
    for i in 0..38_u32 {
        sparse.observe_packet(
            epoch,
            100 + i,
            !(10..20).contains(&i),
            1_000 + u64::from(i) * 20,
        );
    }
    assert!(sparse.motion_window(epoch, 1_760).is_none());
    let mut pad_only = PublisherIngressInterval::default();
    for i in 0..38_u32 {
        pad_only.observe_packet(epoch, 100 + i, false, 1_000 + u64::from(i) * 20);
    }
    assert!(pad_only.motion_window(epoch, 1_760).is_none());
    let mut burst = PublisherIngressInterval::default();
    for i in 0..38_u32 {
        burst.observe_packet(epoch, 100 + i, true, 1_000 + u64::from(i));
    }
    assert!(burst.motion_window(epoch, 1_100).is_none());
}

async fn twcc_repair_packet(
    case: &AudioPaddingCase,
    seq: u16,
    at: u64,
    mode: &str,
) -> (usize, webrtc::rtp::packet::Packet, LegStamp) {
    let stamp = case
        .subscriber
        .audio_history
        .lock()
        .unwrap()
        .stamp(&case.publisher, &case.subscriber);
    let mut packet = short_route_packet(seq);
    if mode == "padding" {
        packet.payload = bytes::Bytes::new();
    }
    let ticket = {
        let mut ledger = case.subscriber.twcc.as_ref().unwrap().lock().unwrap();
        let ticket = ledger.reserve(RtpRouteKind::Audio, &case.publisher, stamp, &packet, at);
        ledger.mark_primary(
            ticket,
            if mode == "retry" {
                None
            } else {
                Some(case.revision)
            },
        );
        if mode != "no-wire" {
            ledger.mark_wire(ticket, seq);
        }
        ledger.complete(ticket, mode != "failed");
        ticket
    };
    let mut outcome =
        RtpWriteOutcome::from_write(Ok(usize::from(mode != "no-history" && mode != "failed")));
    outcome.twcc_ticket = Some(if mode == "wrong-ticket" {
        ticket + 1
    } else {
        ticket
    });
    record_subscriber_egress(
        (&case.src, &case.publisher),
        (&case.dst, &case.subscriber),
        RtpRouteKind::Audio,
        stamp,
        &packet,
        &outcome,
    )
    .await;
    (ticket, packet, stamp)
}

async fn camera_timing_case(
    mode: &str,
) -> (
    AudioPaddingCase,
    webrtc::rtp::packet::Packet,
    LegStamp,
    usize,
    u64,
) {
    let case = AudioPaddingCase::new(&format!("twcc-camera-timing-{mode}"));
    let target = SessionId::from_opaque(ucr_model::OpaqueId::new(&case.dst).unwrap());
    set_rtp_routes(
        &case.source,
        Some(vec![target.clone()]),
        Some(vec![target]),
        None,
        Some(Arc::new(|_| true)),
    );
    let kind = RtpRouteKind::Video;
    case.publisher.video_feedback.bind(17);
    let now = now_ms();
    let stamp = {
        let mut history = case.subscriber.video_history.lock().unwrap();
        history.bind(&case.src, &case.publisher, &case.subscriber, 100, now);
        history.reference_pending = false;
        history.stamp(&case.publisher, &case.subscriber)
    };
    let mut packet = short_route_packet(100);
    if mode == "padding" {
        packet.payload = bytes::Bytes::new();
    }
    let ticket = {
        let mut ledger = case.subscriber.twcc.as_ref().unwrap().lock().unwrap();
        let ticket = ledger.reserve(kind, &case.publisher, stamp, &packet, now);
        if mode != "no-wire" {
            ledger.mark_wire(ticket, 100);
        }
        ledger.complete(ticket, mode != "failed");
        ticket
    };
    let mut outcome = RtpWriteOutcome::from_write(Ok(usize::from(mode != "failed")));
    outcome.twcc_ticket = Some(if mode == "wrong-ticket" {
        ticket + 1
    } else {
        ticket
    });
    record_subscriber_egress(
        (&case.src, &case.publisher),
        (&case.dst, &case.subscriber),
        kind,
        stamp,
        &packet,
        &outcome,
    )
    .await;
    let egress_at = case.subscriber.video_history.lock().unwrap().slots[100 % RTP_HISTORY_SLOTS]
        .as_ref()
        .unwrap()
        .sent_at;
    if mode == "prior-nack" {
        case.subscriber
            .video_history
            .lock()
            .unwrap()
            .note_video_nack_timing(&[100], stamp.epoch, egress_at + 20);
    }
    if mode == "old-epoch" {
        case.subscriber
            .feedback_epoch
            .fetch_add(1, Ordering::Release);
    }
    if mode == "rebind" {
        let mut h = case.subscriber.video_history.lock().unwrap();
        h.reset_keep_numbering();
        h.bind(&case.src, &case.publisher, &case.subscriber, 100, now);
    }
    if mode == "revoked" {
        set_rtp_routes(&case.source, None, None, None, None);
    }
    (case, packet, stamp, ticket, egress_at)
}

fn assert_camera_timing_nack(
    case: &AudioPaddingCase,
    mode: &str,
    packet: &webrtc::rtp::packet::Packet,
    stamp: LegStamp,
    arrived: u64,
    after: &RtpForwardCounters,
) {
    if matches!(mode, "early" | "same-time" | "same-compound" | "prior-nack") {
        let nack_at = if mode == "same-time" {
            arrived
        } else {
            arrived + 90
        };
        let mut h = case.subscriber.video_history.lock().unwrap();
        h.note_video_nack_timing(&[100, 100], stamp.epoch, nack_at);
        let (packets, _, counts) = h.answer_nack(&[100], nack_at, 0);
        assert_eq!(
            counts.selected, 1,
            "diagnostic must not consume normal repair or cooldown"
        );
        assert_eq!(packets[0].payload, packet.payload);
        let correlated = rtp_forward_counters();
        assert_eq!(
            correlated.twcc_video_nack_after_twcc - after.twcc_video_nack_after_twcc,
            u64::from(mode == "early"),
            "{mode}"
        );
        assert_eq!(
            correlated.twcc_video_nack_lead_ge50_ms - after.twcc_video_nack_lead_ge50_ms,
            u64::from(mode == "early"),
            "{mode}"
        );
        if mode == "early" {
            assert!(correlated.twcc_video_nack_lead_max_ms >= 90);
        }
    }
}

fn assert_camera_timing_counts(
    mode: &str,
    before: &RtpForwardCounters,
    after: &RtpForwardCounters,
) {
    assert_eq!(
        after.twcc_video_unproven - before.twcc_video_unproven,
        u64::from(matches!(
            mode,
            "wrong-ticket" | "old-epoch" | "rebind" | "revoked"
        )),
        "{mode}"
    );
    let lost = matches!(mode, "early" | "prior-nack" | "same-compound" | "same-time");
    assert_eq!(
        after.twcc_video_lost - before.twcc_video_lost,
        u64::from(lost),
        "{mode}"
    );
    assert_eq!(
        after.twcc_video_received - before.twcc_video_received,
        u64::from(mode == "received"),
        "{mode}"
    );
    assert_eq!(
        after.twcc_video_loss_pending_nack - before.twcc_video_loss_pending_nack,
        u64::from(matches!(mode, "early" | "same-time")),
        "{mode}"
    );
    assert_eq!(
        after.twcc_video_loss_prior_nack - before.twcc_video_loss_prior_nack,
        u64::from(mode == "prior-nack"),
        "{mode}"
    );
    assert_eq!(
        after.twcc_video_loss_compound_nack - before.twcc_video_loss_compound_nack,
        u64::from(mode == "same-compound"),
        "{mode}"
    );
}

#[tokio::test]
async fn twcc_camera_timing_correlates_only_current_actual_original_with_later_nack() {
    use rtcp::transport_feedbacks::transport_layer_nack::NackPair;
    let _metrics_guard = VIDEO_TWCC_METRICS_TEST.lock().await;
    for mode in [
        "early",
        "prior-nack",
        "same-compound",
        "same-time",
        "received",
        "padding",
        "wrong-ticket",
        "failed",
        "no-wire",
        "old-epoch",
        "rebind",
        "revoked",
        "expired",
    ] {
        let (case, packet, stamp, ticket, egress_at) = camera_timing_case(mode).await;
        let compound: Vec<Box<dyn rtcp::packet::Packet + Send + Sync>> = if mode == "same-compound"
        {
            vec![Box::new(TransportLayerNack {
                nacks: vec![NackPair {
                    packet_id: 100,
                    lost_packets: 0,
                }],
                ..Default::default()
            })]
        } else {
            vec![]
        };
        let compound = CompoundNackEvidence::from_packets(&compound);
        let report = twcc_fixture_report(
            twcc_seq(ticket),
            1,
            1,
            &[if mode == "received" {
                SymbolTypeTcc::PacketReceivedSmallDelta
            } else {
                SymbolTypeTcc::PacketNotReceived
            }],
        );
        let before = rtp_forward_counters();
        let arrived = egress_at
            + if mode == "expired" {
                TWCC_TTL_MS + 1
            } else {
                80
            };
        let candidate = observe_subscriber_twcc_with_context(
            &case.dst,
            &case.subscriber,
            &report,
            arrived,
            arrived,
            &compound,
        );
        assert!(
            candidate.audio_repair.is_none(),
            "camera diagnostic must never become speech repair"
        );
        // Same BUNDLE report cannot add another vote or diagnostic.
        let _ = observe_subscriber_twcc_with_context(
            &case.dst,
            &case.subscriber,
            &report,
            arrived,
            arrived,
            &compound,
        );
        let after = rtp_forward_counters();
        assert_camera_timing_counts(mode, &before, &after);
        assert_camera_timing_nack(&case, mode, &packet, stamp, arrived, &after);
        case.cleanup();
    }
    let compound = CompoundNackEvidence {
        sequences: HashSet::new(),
        truncated: true,
    };
    assert!(
        compound.overlaps(999),
        "truncated compound cannot prove an earlier TWCC signal"
    );
}

#[tokio::test]
async fn proactive_copy_shares_cooldown_with_twcc_and_nack() {
    let _metrics_guard = VIDEO_TWCC_METRICS_TEST.lock().await;
    let (case, packet, stamp, ticket, egress_at) = camera_timing_case("proactive").await;
    let report = twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
    let obs = observe_subscriber_twcc_with_context(
        &case.dst,
        &case.subscriber,
        &report,
        egress_at + 40,
        egress_at + 40,
        &CompoundNackEvidence::default(),
    );
    assert_eq!(
        obs.video_repairs.len(),
        1,
        "TWCC video loss must select an early repair candidate before NACK arrives"
    );
    let row = &obs.video_repairs[0];
    {
        let mut history = case.subscriber.video_history.lock().unwrap();
        let start = egress_at + 40;
        let mut other = packet.clone();
        other.payload = bytes::Bytes::from_static(&[0x10, 0x55]);
        assert!(!history.reserve_proactive_copy(&other, stamp, start));
        assert!(history.reserve_proactive_copy(&packet, stamp, start));
        assert!(
            history
                .select_twcc_video_repair(row, start + 1, 0)
                .is_none()
        );
        history.note_proactive_repair_transmitted(&packet, start + 5, stamp.epoch);
        let end = start + 5 + RTP_RESEND_GAP_MS;
        assert!(history.select_twcc_video_repair(row, end - 1, 0).is_none());
        let (copies, _, counts) = history.answer_nack(&[100], end - 1, 0);
        assert!(copies.is_empty());
        assert_eq!(counts.cooldown, 1);
        assert_eq!(history.answer_nack(&[100], end, 0).0.len(), 1);
        assert!(!history.reserve_proactive_copy(&packet, stamp, end + 1));
    }
    case.cleanup();
}

#[tokio::test]
async fn twcc_video_loss_triggers_bounded_early_repair_and_respects_nack_cooldown() {
    let _metrics_guard = VIDEO_TWCC_METRICS_TEST.lock().await;
    let (case, packet, _stamp, ticket, egress_at) = camera_timing_case("early").await;
    let report = twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
    let obs = observe_subscriber_twcc_with_context(
        &case.dst,
        &case.subscriber,
        &report,
        egress_at + 40,
        egress_at + 40,
        &CompoundNackEvidence::default(),
    );
    assert_eq!(
        obs.video_repairs.len(),
        1,
        "TWCC video loss must select an early repair candidate before NACK arrives"
    );
    let row = &obs.video_repairs[0];
    let (id, owner, repaired) =
        select_current_twcc_video_repair(&case.dst, &case.subscriber, row, egress_at + 40)
            .expect("early TWCC repair must pull from existing video_history slot");
    assert_eq!(id, case.src);
    assert!(Arc::ptr_eq(&owner, &case.publisher));
    assert_eq!(repaired.header, packet.header);
    assert_eq!(repaired.payload, packet.payload);

    // Subsequent subscriber NACK within RTP_RESEND_GAP_MS (20 ms) must hit shared cooldown.
    let (resend, _, counts) = case.subscriber.video_history.lock().unwrap().answer_nack(
        &[100],
        egress_at + 40 + RTP_RESEND_GAP_MS - 1,
        0,
    );
    assert!(
        resend.is_empty(),
        "NACK within cooldown after TWCC repair must not double-send"
    );
    assert_eq!(counts.cooldown, 1);

    // After cooldown elapses, ordinary NACK can still repair if the early repair was itself lost.
    let (resend_after, _, counts_after) = case
        .subscriber
        .video_history
        .lock()
        .unwrap()
        .answer_nack(&[100], egress_at + 40 + RTP_RESEND_GAP_MS, 0);
    assert_eq!(resend_after.len(), 1);
    assert_eq!(counts_after.selected, 1);
    case.cleanup();
}

#[tokio::test]
async fn twcc_video_unproven_is_not_a_repair_candidate_and_counters_stay_quiet() {
    let _metrics_guard = VIDEO_TWCC_METRICS_TEST.lock().await;
    for mode in ["wrong-ticket", "old-epoch", "rebind", "revoked"] {
        let (case, _packet, _stamp, ticket, egress_at) = camera_timing_case(mode).await;
        let report =
            twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
        let before = rtp_forward_counters();
        let obs = observe_subscriber_twcc_with_context(
            &case.dst,
            &case.subscriber,
            &report,
            egress_at + 40,
            egress_at + 40,
            &CompoundNackEvidence::default(),
        );
        let after = rtp_forward_counters();
        assert!(
            obs.video_repairs.is_empty(),
            "{mode} is unproven and must not become an early TWCC video repair candidate"
        );
        assert_eq!(
            after.twcc_video_unproven - before.twcc_video_unproven,
            1,
            "{mode}"
        );
        assert_eq!(
            after.twcc_video_repair_selected - before.twcc_video_repair_selected,
            0,
            "{mode} must not select a repair"
        );
        assert_eq!(
            after.twcc_video_repair_written - before.twcc_video_repair_written,
            0,
            "{mode} must not write a repair"
        );
        case.cleanup();
    }
}

#[tokio::test]
async fn twcc_video_repair_rejects_route_reset_and_epoch_change() {
    let _metrics_guard = VIDEO_TWCC_METRICS_TEST.lock().await;
    for mode in ["rebind", "old-epoch"] {
        let (case, _packet, _stamp, ticket, egress_at) = camera_timing_case(mode).await;
        let report =
            twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
        let obs = observe_subscriber_twcc_with_context(
            &case.dst,
            &case.subscriber,
            &report,
            egress_at + 40,
            egress_at + 40,
            &CompoundNackEvidence::default(),
        );
        assert!(
            obs.video_repairs.is_empty(),
            "{mode} must not schedule early TWCC video repair for pre-reset/old-epoch packets"
        );
        case.cleanup();
    }
}

#[tokio::test]
async fn twcc_video_repair_is_bounded_per_report_on_burst_loss() {
    let _metrics_guard = VIDEO_TWCC_METRICS_TEST.lock().await;
    let case = AudioPaddingCase::new("twcc-video-burst");
    let target = SessionId::from_opaque(ucr_model::OpaqueId::new(&case.dst).unwrap());
    set_rtp_routes(
        &case.source,
        Some(vec![target.clone()]),
        Some(vec![target]),
        None,
        Some(Arc::new(|_| true)),
    );
    case.publisher.video_feedback.bind(17);
    let now = now_ms();
    let stamp = {
        let mut history = case.subscriber.video_history.lock().unwrap();
        history.bind(&case.src, &case.publisher, &case.subscriber, 200, now);
        history.reference_pending = false;
        history.stamp(&case.publisher, &case.subscriber)
    };
    let mut first_ticket = None;
    for i in 0..8u16 {
        let seq = 200 + i;
        let packet = short_route_packet(seq);
        let ticket = {
            let mut ledger = case.subscriber.twcc.as_ref().unwrap().lock().unwrap();
            let ticket = ledger.reserve(RtpRouteKind::Video, &case.publisher, stamp, &packet, now);
            ledger.mark_wire(ticket, seq);
            ledger.complete(ticket, true);
            ticket
        };
        if first_ticket.is_none() {
            first_ticket = Some(ticket);
        }
        let mut outcome = RtpWriteOutcome::from_write(Ok(1));
        outcome.twcc_ticket = Some(ticket);
        record_subscriber_egress(
            (&case.src, &case.publisher),
            (&case.dst, &case.subscriber),
            RtpRouteKind::Video,
            stamp,
            &packet,
            &outcome,
        )
        .await;
    }
    let statuses = [SymbolTypeTcc::PacketNotReceived; 8];
    let report = twcc_fixture_report(twcc_seq(first_ticket.unwrap()), 8, 1, &statuses);
    let obs = observe_subscriber_twcc_with_context(
        &case.dst,
        &case.subscriber,
        &report,
        now + 50,
        now + 50,
        &CompoundNackEvidence::default(),
    );
    assert_eq!(
        obs.video_repairs.len(),
        RTP_VIDEO_TWCC_REPAIR_MAX_PER_REPORT,
        "burst video loss in one TWCC report must be strictly bounded"
    );
    case.cleanup();
}

#[tokio::test]
async fn twcc_exact_lost_speech_write_reaches_existing_repair_owner() {
    let case = AudioPaddingCase::new("twcc-repair-baseline");
    let now = now_ms();
    let (ticket, original, stamp) = twcc_repair_packet(&case, 100, now, "exact").await;
    let report = twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
    let row = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, now + 20)
        .expect("exact actual lost current speech must reach repair owner");
    assert!(
        observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, now + 20).is_none(),
        "BUNDLE/replay cannot repair twice"
    );
    let (id, owner, packet) =
        select_current_twcc_audio_repair(&case.dst, &case.subscriber, &row, now + 20)
            .expect("existing exact history slot");
    assert!(Arc::ptr_eq(&owner, &case.publisher));
    assert_eq!(packet.header, original.header);
    assert_eq!(packet.payload, original.payload);
    assert!(
        select_current_twcc_audio_repair(&case.dst, &case.subscriber, &row, now + 21).is_none(),
        "optional repair rate/cooldown cannot repeat"
    );
    let (nack, _, counts) =
        case.subscriber
            .audio_history
            .lock()
            .unwrap()
            .answer_nack(&[100], now + 21, 0);
    assert!(nack.is_empty());
    assert_eq!(counts.cooldown, 1, "ordinary NACK shares the same cooldown");
    // The real local track is unbound here. A selected/accepted packet
    // must never count as a successful transmission without actual bytes.
    let before = case.subscriber.flow[0]
        .repair
        .written
        .load(Ordering::Relaxed);
    let write = write_subscriber_repair(
        (&id, &owner),
        (&case.dst, &case.subscriber),
        RtpRouteKind::Audio,
        stamp,
        &packet,
        Some(tokio::time::Instant::now() + RTP_SPEECH_REPAIR_BATCH_TIMEOUT),
        Some(&row),
    )
    .await;
    assert_eq!(write, Some(false));
    assert_eq!(
        case.subscriber.flow[0]
            .repair
            .written
            .load(Ordering::Relaxed),
        before
    );
    // Admission remains required by the real RTCP service, not by a
    // successful selection alone. No actual network peer in this unit.
    serve_twcc_audio_repair(&case.dst, &case.subscriber, &row).await;
    assert_eq!(
        case.subscriber.flow[0]
            .repair
            .selected
            .load(Ordering::Relaxed),
        0
    );
    case.cleanup();
}

#[tokio::test]
async fn twcc_audio_repair_cannot_bypass_existing_route_quota() {
    let case = AudioPaddingCase::new("twcc-repair-quota");
    let now = now_ms();
    let (ticket, _, stamp) = twcc_repair_packet(&case, 100, now, "exact").await;
    let row = observe_subscriber_twcc_at(
        &case.dst,
        &case.subscriber,
        &twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]),
        now + 20,
    )
    .unwrap();
    let (id, owner, packet) =
        select_current_twcc_audio_repair(&case.dst, &case.subscriber, &row, now + 20).unwrap();
    let charged = Arc::new(AtomicU64::new(0));
    let count = charged.clone();
    let target = SessionId::from_opaque(ucr_model::OpaqueId::new(&case.dst).unwrap());
    set_rtp_routes(
        &case.source,
        Some(vec![target]),
        None,
        None,
        Some(Arc::new(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            false
        })),
    );
    let outcome = write_subscriber_repair(
        (&id, &owner),
        (&case.dst, &case.subscriber),
        RtpRouteKind::Audio,
        stamp,
        &packet,
        Some(tokio::time::Instant::now() + RTP_SPEECH_REPAIR_BATCH_TIMEOUT),
        Some(&row),
    )
    .await;
    assert_eq!(charged.load(Ordering::Relaxed), 1);
    assert_eq!(
        outcome, None,
        "quota-denied optional repair must not reach writer"
    );
    assert_eq!(
        case.subscriber.flow[0]
            .repair
            .written
            .load(Ordering::Relaxed),
        0
    );
    case.cleanup();
}

#[tokio::test]
async fn twcc_audio_repair_retires_unknown_stale_rebound_duplicate_or_budgeted_feedback() {
    for mode in [
        "padding",
        "failed",
        "no-wire",
        "retry",
        "no-history",
        "wrong-ticket",
        "stale",
        "old-epoch",
        "source-rebind",
        "leg-rebind",
        "route-revoked",
        "rate",
    ] {
        let case = AudioPaddingCase::new(&format!("twcc-repair-{mode}"));
        let now = now_ms();
        let (ticket, _, _) = twcc_repair_packet(&case, 100, now, mode).await;
        if mode == "old-epoch" {
            case.subscriber
                .feedback_epoch
                .fetch_add(1, Ordering::Release);
        }
        if mode == "source-rebind" {
            case.publisher.audio_feedback.bind(18);
        }
        if mode == "leg-rebind" {
            case.subscriber
                .audio_history
                .lock()
                .unwrap()
                .reset_keep_numbering();
            case.bind(1);
        }
        if mode == "route-revoked" {
            set_rtp_routes(&case.source, None, None, None, None);
        }
        let at = now
            + if mode == "stale" {
                RTP_SPEECH_REPAIR_MAX_AGE_MS + 1
            } else {
                20
            };
        let report =
            twcc_fixture_report(twcc_seq(ticket), 1, 1, &[SymbolTypeTcc::PacketNotReceived]);
        let row = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, at);
        let selected = row
            .as_ref()
            .and_then(|row| select_current_twcc_audio_repair(&case.dst, &case.subscriber, row, at));
        if mode == "rate" {
            assert!(selected.is_some());
            let (ticket, _, _) = twcc_repair_packet(&case, 101, now, "exact").await;
            let next =
                twcc_fixture_report(twcc_seq(ticket), 2, 2, &[SymbolTypeTcc::PacketNotReceived]);
            let candidate =
                observe_subscriber_twcc_at(&case.dst, &case.subscriber, &next, at + 30).unwrap();
            assert!(
                select_current_twcc_audio_repair(&case.dst, &case.subscriber, &candidate, at + 30)
                    .is_none(),
                "no more than one optional attempt per 200ms"
            );
        } else {
            assert!(selected.is_none(), "{mode}");
        }
        case.cleanup();
    }
}

#[test]
fn twcc_real_mixed_receipt_keeps_rr_pressure_and_only_v6_uses_exact_zero() {
    let case = AudioPaddingCase::new("twcc");
    case.prepare_mixed();
    let stamp = case
        .subscriber
        .audio_history
        .lock()
        .unwrap()
        .stamp(&case.publisher, &case.subscriber);
    let at = now_ms();
    let ledger = case.subscriber.twcc.as_ref().unwrap();
    for seq in 100..108 {
        let mut ledger = ledger.lock().unwrap();
        let packet = short_route_packet(seq);
        let time = at + 20 * u64::from(seq - 100);
        let ticket = ledger.reserve(RtpRouteKind::Audio, &case.publisher, stamp, &packet, time);
        ledger.mark_primary(ticket, Some(case.revision));
        ledger.mark_wire(ticket, seq);
        ledger.complete(ticket, true);
    }
    let report = twcc_fixture_report(1, 1, 1, &[SymbolTypeTcc::PacketReceivedSmallDelta; 8]);
    let _ = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, at + 150);
    case.feedback
        .snapshot(at + 150)
        .unwrap()
        .record_confirmed_write(128, 128, 930, at + 150);
    let read = |mode, active| {
        audio_receipt_provenance_with_twcc(&case.src, &case.publisher, mode, 0, 1, at + 150, active)
    };
    let without = read(6, false);
    assert!(without.mixed.is_some());
    assert!(without.downlink.is_none());
    assert!(read(5, true).downlink.is_none());
    let with = read(6, true);
    assert!(with.mixed.is_some());
    assert_eq!(with.downlink.map(|row| row.0), Some(0));
    assert_eq!(with.audio_interval, Some((8, 0)));
    assert!(
        case.feedback.held(at + 150).is_none(),
        "TWCC must never enter RR held-loss owner"
    );
    let next = ledger
        .lock()
        .unwrap()
        .clean_audio
        .as_ref()
        .unwrap()
        .samples
        .back()
        .unwrap()
        .ticket;
    let missing = twcc_fixture_report(
        twcc_seq(next.wrapping_add(1)),
        2,
        2,
        &[SymbolTypeTcc::PacketNotReceived],
    );
    // Missing unknown report alone cannot renew stale evidence. A subsequent actual
    // current sample with a skipped report count invalidates the run.
    let _ = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &missing, at + 150);
    let ticket = {
        let mut ledger = ledger.lock().unwrap();
        let packet = short_route_packet(108);
        let ticket = ledger.reserve(
            RtpRouteKind::Audio,
            &case.publisher,
            stamp,
            &packet,
            at + 160,
        );
        ledger.mark_primary(ticket, Some(case.revision));
        ledger.mark_wire(ticket, 108);
        ledger.complete(ticket, true);
        ticket
    };
    let report = twcc_fixture_report(
        twcc_seq(ticket),
        3,
        3,
        &[SymbolTypeTcc::PacketReceivedSmallDelta],
    );
    let _ = observe_subscriber_twcc_at(&case.dst, &case.subscriber, &report, at + 170);
    assert!(
        direct_audio_twcc_observation(&case.src, &case.publisher, at + 170).is_none(),
        "missing report count breaks interval"
    );
    case.cleanup();
}

#[tokio::test]
async fn audio_rr_ending_on_padding_proves_only_a_complete_current_media_interval() {
    let before = RTP_AUDIO_RR_PADDING_PROVED.load(Ordering::Relaxed);
    for mode in [
        "exact",
        "wrap",
        "padding-baseline",
        "interleaved",
        "mixed",
        "no-baseline",
        "padding-only",
        "partial-media",
        "duplicate-media",
        "missing",
        "accepted-only",
        "failed-write",
        "retired-middle",
        "old-end",
        "contradictory",
        "positive",
        "same-leg-rebound",
    ] {
        let case = AudioPaddingCase::new(mode);
        record_audio_padding_case(&case, mode).await;
        let current = case.observe();
        if matches!(
            mode,
            "exact" | "wrap" | "padding-baseline" | "interleaved" | "mixed"
        ) {
            let report=current.unwrap_or_else(||panic!("{mode}: actual zero-loss interval ending on written padding must prove current media"));
            assert_eq!(report.fraction, 0, "{mode}");
            assert_eq!(report.interval, Some((10, 0)), "{mode}");
            // Repeated highest cannot refresh or mutate proof.
            case.rr(10, 25, 8);
            assert_eq!(case.observe().unwrap().serial, report.serial);
            if mode == "mixed" {
                assert_mixed_padding_receipt(&case).await;
            }
        } else if mode == "positive" {
            let report = current.unwrap();
            assert_eq!(report.fraction, 25);
            assert_eq!(report.interval, None);
        } else {
            assert!(
                current.is_none(),
                "{mode}: cannot certify current zero speech"
            );
            if matches!(
                mode,
                "padding-only"
                    | "partial-media"
                    | "duplicate-media"
                    | "missing"
                    | "accepted-only"
                    | "failed-write"
                    | "no-baseline"
                    | "contradictory"
            ) {
                assert!(
                    matches!(
                        direct_audio_observation_checked(&case.src, &case.publisher, now_ms()),
                        Err(AudioDownlinkUnavailable::UnconfirmedZero)
                    ),
                    "{mode} diagnostic"
                );
            }
        }
        case.cleanup();
    }
    assert!(RTP_AUDIO_RR_PADDING_PROVED.load(Ordering::Relaxed) >= before + 5);
}

#[tokio::test]
async fn increasing_receiver_report_for_old_transmitted_packet_is_not_current_path_loss() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("rr-egress-epoch-source");
    let target = id("rr-egress-epoch-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    let audio = RtpRouteKind::Audio;
    let video = RtpRouteKind::Video;
    set_rtp_routes(
        &source,
        Some(vec![target.clone()]),
        Some(vec![target.clone()]),
        None,
        Some(Arc::new(|_| true)),
    );
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.clone(), &publisher).unwrap();
    publisher.audio_feedback.bind(17);
    publisher.video_feedback.bind(19);
    for kind in [audio, video] {
        let mut history = subscriber.outbound(kind).0.lock().unwrap();
        history.bind(&src, &publisher, &subscriber, 65534, 1_000);
        history.reference_pending = false;
    }
    let packet = |seq| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: seq,
            ..Default::default()
        },
        payload: bytes::Bytes::from_static(&[0x10, 0x11]),
    };
    let generations = publisher.leg_generations(&subscriber);
    let old = publisher.feedback_epochs(&subscriber);
    for kind in [audio, video] {
        for seq in [65534, 65535] {
            record_subscriber_egress(
                (&src, &publisher),
                (&dst, &subscriber),
                kind,
                test_leg_stamp(&subscriber, kind, generations, old),
                &packet(seq),
                &RtpWriteOutcome::from_write(Ok(1)),
            )
            .await;
        }
        record_subscriber_loss(&dst, &subscriber, kind, 0, 65534);
    }
    subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
    let current = publisher.feedback_epochs(&subscriber);
    for kind in [audio, video] {
        // An increasing RR, arriving after restart, still refers to
        // the last actually transmitted packet on its retired path.
        record_subscriber_loss(&dst, &subscriber, kind, 180, 65535);
    }
    assert!(
        feedback.held(now_ms()).is_none(),
        "historical downlink loss cannot be re-issued as current"
    );
    assert!(take_feedback(&src, &publisher, video).is_none());
    for kind in [audio, video] {
        record_subscriber_egress(
            (&src, &publisher),
            (&dst, &subscriber),
            kind,
            test_leg_stamp(&subscriber, kind, generations, current),
            &packet(0),
            &RtpWriteOutcome::from_write(Ok(1)),
        )
        .await;
        // Sequence wrap is part of the continuous receiver leg. Real
        // current-path positive loss remains a protective signal.
        record_subscriber_loss(&dst, &subscriber, kind, 26, 65536);
    }
    assert_eq!(feedback.held(now_ms()), Some((17, 26)));
    assert_eq!(
        take_feedback(&src, &publisher, video).unwrap().reports[0].fraction_lost,
        26
    );
    record_subscriber_loss(&dst, &subscriber, audio, 0, 65536);
    assert_eq!(
        feedback.held(now_ms()),
        Some((17, 26)),
        "duplicate zero cannot clear real current loss"
    );
    verify_current_direct_zero(&src, &publisher, &dst, &subscriber, &feedback).await;
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

async fn verify_current_direct_zero(
    src: &str,
    publisher: &Arc<RtpEndpoint>,
    dst: &str,
    subscriber: &Arc<RtpEndpoint>,
    feedback: &AudioDownlinkFeedback,
) {
    let audio = RtpRouteKind::Audio;
    let generations = publisher.leg_generations(subscriber);
    let current = publisher.feedback_epochs(subscriber);
    let packet = |seq| webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: seq,
            ..Default::default()
        },
        payload: bytes::Bytes::from_static(&[0x10, 0x11]),
    };
    // An unknown increasing zero can clear ordinary held pressure but
    // cannot preserve a camera as affirmative current-direction proof.
    let padding = webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    record_subscriber_egress(
        (src, publisher),
        (dst, subscriber),
        audio,
        test_leg_stamp(subscriber, audio, generations, current),
        &padding,
        &RtpWriteOutcome::from_write(Ok(1)),
    )
    .await;
    record_subscriber_loss(dst, subscriber, audio, 0, 65537);
    assert!(feedback.held(now_ms()).is_none());
    assert_eq!(direct_audio_downlink(src, publisher, now_ms()), None);
    record_subscriber_egress(
        (src, publisher),
        (dst, subscriber),
        audio,
        test_leg_stamp(subscriber, audio, generations, current),
        &packet(2),
        &RtpWriteOutcome::from_write(Ok(1)),
    )
    .await;
    record_subscriber_loss(dst, subscriber, audio, 0, 65538);
    assert_eq!(
        direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
        Some(0)
    );
}

#[test]
fn current_repair_transmission_updates_feedback_epoch_not_packet_age() {
    let mut history = PacketHistory::new();
    let packet = webrtc::rtp::packet::Packet {
        header: webrtc::rtp::header::Header {
            sequence_number: 71,
            timestamp: 2_000,
            ..Default::default()
        },
        payload: bytes::Bytes::from_static(&[0x01]),
    };
    let old = (0, 0);
    let current = (0, 1);
    history.record(&packet, 1_000, Some(old));
    assert!(history.report_ends_on_retired_egress(71, current));
    let mut unrelated = packet.clone();
    unrelated.header.timestamp += 1;
    history.note_repair_transmitted(&unrelated, current);
    assert!(history.report_ends_on_retired_egress(71, current));
    history.note_repair_transmitted(&packet, current);
    assert!(!history.report_ends_on_retired_egress(71, current));
    assert_eq!(history.slots[71].as_ref().unwrap().sent_at, 1_000);
}

#[test]
fn independent_receiver_reports_survive_continuous_leg_rebinding() {
    let mut history = PacketHistory::new();
    assert!(history.accept_receiver_report(u32::MAX - 1));
    assert!(!history.accept_receiver_report(u32::MAX - 1));
    assert!(!history.accept_receiver_report(u32::MAX - 2));
    history.reset_keep_numbering();
    assert!(!history.accept_receiver_report(u32::MAX - 1));
    assert!(history.accept_receiver_report(u32::MAX));
    assert!(history.accept_receiver_report(0));
    assert!(!history.accept_receiver_report(u32::MAX));
    assert!(history.accept_receiver_report(1));
    assert!(
        PacketHistory::new().accept_receiver_report(1),
        "a new subscriber leg owns a new report sequence space"
    );
}

#[test]
fn audio_downlink_loss_is_held_until_the_subscriber_reports_again() {
    // r14 field dumps: one subscriber RR every few seconds, smoothed away
    // by the publisher's Opus encoder when relayed once.
    let mut loss = SubscriberLoss::default();
    loss.record("phone", (26, false), 1_000, Weak::new(), UNBOUND_TEST_STAMP); // ~10 %
    assert_eq!(loss.worst_held(1_000, RTP_AUDIO_LOSS_HOLD_MS), Some(26));
    assert_eq!(
        loss.worst_held(3_500, RTP_AUDIO_LOSS_HOLD_MS),
        Some(26),
        "held, not drained"
    );
    loss.record("phone", (0, false), 4_000, Weak::new(), UNBOUND_TEST_STAMP);
    assert_eq!(
        loss.worst_held(4_000, RTP_AUDIO_LOSS_HOLD_MS),
        None,
        "a clean report clears it"
    );
    loss.record("phone", (13, false), 5_000, Weak::new(), UNBOUND_TEST_STAMP);
    assert_eq!(
        loss.worst_held(5_000 + RTP_AUDIO_LOSS_HOLD_MS, RTP_AUDIO_LOSS_HOLD_MS),
        None,
        "bounded hold"
    );
}

fn assert_fresh_feedback_after_restart(
    src: &str,
    dst: &str,
    publisher: &Arc<RtpEndpoint>,
    subscriber: &Arc<RtpEndpoint>,
    feedback: &AudioDownlinkFeedback,
    rr_sequence: &mut u32,
) {
    let audio = RtpRouteKind::Audio;
    let video = RtpRouteKind::Video;
    record_subscriber_loss(dst, subscriber, audio, 26, *rr_sequence);
    record_subscriber_loss(dst, subscriber, video, 30, *rr_sequence);
    assert!(
        feedback.held(now_ms()).is_none(),
        "late pre-restart report must not contaminate the repaired path"
    );
    assert!(take_feedback(src, publisher, video).is_none());
    *rr_sequence += 1;
    record_subscriber_loss(dst, subscriber, audio, 26, *rr_sequence);
    record_subscriber_loss(dst, subscriber, video, 30, *rr_sequence);
    assert_eq!(
        feedback.held(now_ms()),
        Some((17, 26)),
        "new genuine loss still reaches Opus"
    );
    assert_eq!(
        direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
        Some(26)
    );
    assert_eq!(
        take_feedback(src, publisher, video).unwrap().reports[0].fraction_lost,
        30
    );
    record_subscriber_loss(dst, subscriber, audio, 0, *rr_sequence);
    assert_eq!(
        feedback.held(now_ms()),
        Some((17, 26)),
        "duplicate zero cannot erase real loss"
    );
    assert_eq!(
        direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
        Some(26)
    );
    *rr_sequence += 1;
    record_subscriber_loss(dst, subscriber, audio, 0, *rr_sequence);
    assert!(feedback.held(now_ms()).is_none());
    assert_eq!(
        direct_audio_downlink(src, publisher, now_ms()).map(|r| r.0),
        None,
        "an RR without current transmitted media is not directional proof"
    );
    *rr_sequence += 1;
}

#[tokio::test]
async fn in_place_ice_restart_expires_feedback_without_revoking_live_routes() {
    use webrtc::{api::APIBuilder, peer_connection::configuration::RTCConfiguration};

    let api = APIBuilder::new().build();
    let a_peer = Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap(),
    );
    let b_peer = Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap(),
    );
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let a = id("same-peer-restart-feedback-a");
    let b = id("same-peer-restart-feedback-b");
    let src = key(&a);
    let dst = key(&b);
    let publisher = Arc::new(RtpEndpoint::new(Arc::downgrade(&a_peer)));
    let subscriber = Arc::new(RtpEndpoint::new(Arc::downgrade(&b_peer)));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), Arc::clone(&publisher));
        hub.insert(dst.clone(), Arc::clone(&subscriber));
    }
    let audio = RtpRouteKind::Audio;
    let video = RtpRouteKind::Video;
    let kinds = Some(vec![b.clone()]);
    set_rtp_routes(&a, kinds.clone(), kinds, None, Some(Arc::new(|_| true)));
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.clone(), &publisher).unwrap();
    publisher.audio_feedback.bind(17);
    publisher.video_feedback.bind(19);
    for kind in [audio, video] {
        subscriber.outbound(kind).0.lock().unwrap().bind(
            &src,
            &publisher,
            &subscriber,
            20,
            now_ms(),
        );
    }
    let mut rr_sequence = 100;
    for (session, peer) in [(&a, &a_peer), (&b, &b_peer)] {
        let old = publisher.leg_generations(&subscriber);
        record_subscriber_loss(&dst, &subscriber, audio, 26, rr_sequence);
        record_subscriber_loss(&dst, &subscriber, video, 30, rr_sequence);
        assert_eq!(feedback.held(now_ms()), Some((17, 26)));
        note_ice_restart(session, peer);
        assert_eq!(
            publisher.leg_generations(&subscriber),
            old,
            "same peer restart must not invalidate RTP numbering or routes"
        );
        assert_eq!(resolve_routes(&a, audio).len(), 1);
        assert!(
            subscriber
                .outbound(audio)
                .0
                .lock()
                .unwrap()
                .publisher(&subscriber)
                .is_some()
        );
        assert!(
            feedback.held(now_ms()).is_none(),
            "old audio RR must not echo onto new path"
        );
        assert!(
            take_feedback(&src, &publisher, video).is_none(),
            "queued old video RR must not flush"
        );
        assert_fresh_feedback_after_restart(
            &src,
            &dst,
            &publisher,
            &subscriber,
            &feedback,
            &mut rr_sequence,
        );
    }
    ROUTES.lock().unwrap().remove(&src);
    {
        let mut hub = HUB.lock().unwrap();
        hub.remove(&src);
        hub.remove(&dst);
    }
    a_peer.close().await.unwrap();
    b_peer.close().await.unwrap();
}

fn record_bound_test_audio_loss(
    (source, publisher): (&str, &Arc<RtpEndpoint>),
    (target, subscriber): (&str, &Arc<RtpEndpoint>),
    fraction: u8,
    now: u64,
) {
    let stamp = {
        let mut history = subscriber.audio_history.lock().unwrap();
        // Model the live egress binding for each transport generation.
        history.bind(source, publisher, subscriber, 10, now);
        history.stamp(publisher, subscriber)
    };
    publisher.audio_feedback.loss.lock().unwrap().record(
        target,
        (fraction, true),
        now,
        Arc::downgrade(subscriber),
        stamp,
    );
}

#[test]
fn audio_downlink_feedback_is_scoped_to_authorized_live_peer() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("r14-audio-feedback-source");
    let target = id("r14-audio-feedback-target");
    let unrelated = id("r14-audio-feedback-unrelated");
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    let other_publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let route_owner = key(&source);
    let dst = key(&target);
    let other_id = key(&unrelated);
    let feedback = AudioDownlinkFeedback::default();
    let other_feedback = AudioDownlinkFeedback::default();
    let ssrc = 0x0A0B_0C0D;
    publisher.audio_feedback.bind(ssrc);
    other_publisher.audio_feedback.bind(ssrc);
    feedback.bind(route_owner.clone(), &publisher).unwrap();
    other_feedback
        .bind(other_id.clone(), &other_publisher)
        .unwrap();
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(route_owner.clone(), Arc::clone(&publisher));
        hub.insert(dst.clone(), Arc::clone(&subscriber));
        hub.insert(other_id.clone(), Arc::clone(&other_publisher));
    }
    let admit = || {
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
    };
    let queue = |fraction, now| {
        record_bound_test_audio_loss(
            (&route_owner, &publisher),
            (&dst, &subscriber),
            fraction,
            now,
        );
    };
    admit();
    queue(200, 10_000);
    assert_eq!(feedback.held(10_100), Some((ssrc, RTP_AUDIO_LOSS_HOLD_MAX)));
    assert_eq!(
        other_feedback.held(10_100),
        None,
        "same SSRC in another peer"
    );
    assert_eq!(feedback.held(15_000), None, "original observation expires");
    queue(0, 15_050);
    assert_eq!(
        feedback.held(15_100),
        None,
        "a zero report clears only held pressure"
    );
    queue(5, 15_100);
    assert_eq!(feedback.held(15_200), Some((ssrc, 5)));
    for endpoint in [&publisher, &subscriber] {
        endpoint
            .transport_generation
            .fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            feedback.held(15_200),
            None,
            "old path loss must not be held across recovery"
        );
        queue(5, 15_100);
        assert_eq!(
            feedback.held(15_200),
            Some((ssrc, 5)),
            "new loss remains visible"
        );
    }
    publisher.audio_feedback.bind(ssrc + 1);
    assert_eq!(feedback.held(15_200), None, "track replaced");
    queue(5, 15_300);
    set_rtp_routes(&source, None, None, None, None);
    assert_eq!(feedback.held(15_300), None, "route revoked");
    admit();
    queue(5, 15_400);
    HUB.lock().unwrap().remove(&route_owner);
    assert_eq!(feedback.held(15_400), None, "peer retired");
    let mut hub = HUB.lock().unwrap();
    hub.remove(&dst);
    hub.remove(&other_id);
    drop(hub);
    ROUTES.lock().unwrap().remove(&route_owner);
}

#[test]
fn merge_proof_distinguishes_one_held_loss_from_new_upstream_and_subscriber_reports() {
    use std::future::Future as _;

    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("r15-merge-proof-publisher");
    let target = id("r15-merge-proof-subscriber");
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    let src = key(&source);
    let dst = key(&target);
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.clone(), &publisher).unwrap();
    publisher.audio_feedback.bind(17);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), Arc::clone(&publisher));
        hub.insert(dst.clone(), Arc::clone(&subscriber));
    }
    let admit = || {
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
    };
    admit();
    let queue =
        |now| record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 14, now);
    queue(1_000);
    let first = feedback.snapshot(1_050).unwrap();
    assert_eq!(first.held.map(|row| row.0), Some(14));
    assert!(transmitted_audio_report(&src, &publisher, 1_050).is_none());
    // Merely observing a loss snapshot must not wake the sideband owner.
    let mut ready = std::pin::pin!(publisher.audio_report_ready.notified());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(ready.as_mut().poll(&mut cx).is_pending());
    first.record_write(0, 14, 100, 1_060);
    assert!(ready.as_mut().poll(&mut cx).is_ready());
    let mut duplicate = std::pin::pin!(publisher.audio_report_ready.notified());
    first.record_write(0, 14, 100, 1_061);
    assert!(duplicate.as_mut().poll(&mut cx).is_pending());
    let report = transmitted_audio_report(&src, &publisher, 1_070).unwrap();
    assert_eq!((report.raw, report.merged, report.age_ms), (0, 14, 10));
    assert_eq!(
        report.held_serial,
        direct_audio_observation(&src, &publisher, 1_070)
            .unwrap()
            .serial
    );
    first.record_write(0, 14, 100, 1_100);
    assert_eq!(
        transmitted_audio_report(&src, &publisher, 1_110)
            .unwrap()
            .report_serial,
        report.report_serial
    );
    feedback
        .snapshot(1_200)
        .unwrap()
        .record_write(2, 14, 101, 1_210);
    let repeat = transmitted_audio_report(&src, &publisher, 1_220).unwrap();
    assert_eq!(repeat.held_serial, report.held_serial);
    assert_ne!(repeat.report_serial, report.report_serial);
    assert_eq!(repeat.raw, 2);
    queue(1_250);
    feedback
        .snapshot(1_260)
        .unwrap()
        .record_write(0, 14, 102, 1_270);
    let changed = transmitted_audio_report(&src, &publisher, 1_280).unwrap();
    assert_ne!(
        changed.held_serial, repeat.held_serial,
        "fresh subscriber report, even same fraction, is independent"
    );
    feedback
        .snapshot(1_300)
        .unwrap()
        .record_write(15, 15, 103, 1_310);
    let actual = transmitted_audio_report(&src, &publisher, 1_320).unwrap();
    assert_eq!((actual.raw, actual.merged, actual.held_serial), (15, 15, 0));
    assert!(
        transmitted_audio_report(&src, &publisher, 3_000).is_none(),
        "expired proof"
    );
    assert_merge_report_route_fencing(&src, &dst, &publisher, &subscriber, &feedback);
    set_rtp_routes(&source, None, None, None, None);
    HUB.lock().unwrap().remove(&src);
    HUB.lock().unwrap().remove(&dst);
    ROUTES.lock().unwrap().remove(&src);
}

fn assert_merge_report_route_fencing(
    src: &str,
    dst: &str,
    publisher: &Arc<RtpEndpoint>,
    subscriber: &Arc<RtpEndpoint>,
    feedback: &AudioDownlinkFeedback,
) {
    let old = feedback.snapshot(1_400).unwrap();
    retire_unwritten_leg((src, publisher), (dst, subscriber), RtpRouteKind::Audio);
    assert!(transmitted_audio_report(src, publisher, 1_410).is_none());
    subscriber
        .audio_history
        .lock()
        .unwrap()
        .bind(src, publisher, subscriber, 20, 1_420);
    old.record_write(0, 14, 104, 1_430);
    assert!(
        transmitted_audio_report(src, publisher, 1_440).is_none(),
        "old late write cannot reestablish proof after same-route readmission"
    );
    feedback
        .snapshot(1_450)
        .unwrap()
        .record_write(0, 0, 105, 1_460);
    assert_eq!(
        transmitted_audio_report(src, publisher, 1_470)
            .unwrap()
            .held_serial,
        0
    );
    publisher.feedback_epoch.fetch_add(1, Ordering::Relaxed);
    assert!(transmitted_audio_report(src, publisher, 1_480).is_none());
}

#[test]
fn real_report_owner_keeps_legacy_loss_but_rejects_mixed_epoch_proof() {
    let source = SessionId::from_opaque(ucr_model::OpaqueId::new("r15-ingress-epoch-src").unwrap());
    let target = SessionId::from_opaque(ucr_model::OpaqueId::new("r15-ingress-epoch-dst").unwrap());
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.clone(), &publisher).unwrap();
    let stream = &publisher.audio_feedback;
    let revision = stream.bind(17);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), Arc::clone(&publisher));
        hub.insert(dst.clone(), Arc::clone(&subscriber));
    }
    set_rtp_routes(
        &source,
        Some(vec![target.clone()]),
        None,
        None,
        Some(Arc::new(|_| true)),
    );
    let queue = |at| record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 44, at);
    queue(1_000);
    assert!(stream.observe_bound_sequence(revision, 100, Some((0, 0))));
    assert!(stream.observe_bound_sequence(revision, 125, Some((0, 0))));
    feedback
        .snapshot(1_010)
        .unwrap()
        .record_confirmed_write(5, 44, 125, 1_020);
    let old = transmitted_audio_report(&src, &publisher, 1_030).unwrap();
    assert_eq!((old.raw, old.merged), (5, 44));
    publisher.feedback_epoch.fetch_add(1, Ordering::Release);
    queue(1_100);
    for seq in 150..=175 {
        if seq != 153 {
            assert!(stream.observe_bound_sequence(revision, seq, Some((0, 1))));
        }
    }
    let mixed = feedback.snapshot(1_110).unwrap();
    assert_eq!(mixed.held.map(|row| row.0), Some(44));
    mixed.record_confirmed_write(5, 44, 160, 1_120);
    assert!(transmitted_audio_report(&src, &publisher, 1_130).is_none());
    let actual = transmitted_audio_provenance(&src, &publisher, 1_130).unwrap();
    assert_eq!((actual.report.raw, actual.report.merged), (5, 44));
    assert_eq!(
        actual.interval,
        PublisherReportInterval::Mixed {
            expected: 11,
            received: 10
        }
    );
    let before = RTP_MIXED_DOWNLINK_ADVERSE.load(Ordering::Relaxed);
    let wire = audio_receipt_provenance(&src, &publisher, 6, 0, 1, 1_130);
    assert!(wire.mixed.is_some());
    assert_eq!(wire.downlink.map(|row| row.0), Some(44));
    assert!(RTP_MIXED_DOWNLINK_ADVERSE.load(Ordering::Relaxed) > before);
    let mut downstream = direct_audio_observation(&src, &publisher, 1_130).unwrap();
    assert!(actual.same_downlink(&downstream));
    downstream.receiver = Arc::new(RtpEndpoint::new(Weak::new()));
    assert!(
        !actual.same_downlink(&downstream),
        "recipient replacement cannot combine proof"
    );
    downstream.receiver = subscriber.clone();
    downstream.stamp.epoch.1 += 1;
    assert!(
        !actual.same_downlink(&downstream),
        "new subscriber transport invalidates old interval"
    );
    downstream.stamp.epoch.1 -= 1;
    downstream.stamp.revision += 1;
    assert!(
        !actual.same_downlink(&downstream),
        "numbering rebind invalidates old interval"
    );
    assert_eq!(
        feedback.held(1_130),
        Some((17, 44)),
        "real legacy pressure remains"
    );
    feedback
        .snapshot(1_140)
        .unwrap()
        .record_confirmed_write(5, 44, 175, 1_150);
    let current = transmitted_audio_report(&src, &publisher, 1_160).unwrap();
    assert_eq!((current.raw, current.merged), (5, 44));
    assert_ne!(old.report_serial, current.report_serial);
    let retired = feedback.snapshot(1_170).unwrap();
    let new_revision = stream.bind(17);
    assert!(stream.observe_bound_sequence(new_revision, 180, Some((0, 1))));
    retired.record_confirmed_write(0, 0, 180, 1_180);
    assert!(transmitted_audio_report(&src, &publisher, 1_190).is_none());
    set_rtp_routes(&source, None, None, None, None);
    HUB.lock().unwrap().remove(&src);
    HUB.lock().unwrap().remove(&dst);
    ROUTES.lock().unwrap().remove(&src);
}

fn assert_expired_r20_recovery(
    src: &str,
    publisher: &Arc<RtpEndpoint>,
    feedback: &AudioDownlinkFeedback,
    push: &impl Fn(u16, u64, bool),
) {
    // A recoverable-looking transport window can outlive the 1500ms
    // independent RR envelope. It must not emit an invalid extension and
    // cause the browser to discard fresh numeric publisher receipts.
    feedback
        .snapshot(2700)
        .unwrap()
        .record_write(0, 35, 101, 2700);
    for seq in 155..185 {
        push(seq, 2300 + 20 * u64::from(seq - 155), true);
    }
    let old_rr = audio_receipt_provenance_with_twcc(src, publisher, 8, 0, 0, 2920, true);
    assert!(
        old_rr.downlink.is_some(),
        "original adverse RR remains visible"
    );
    assert_eq!(old_rr.downlink.unwrap().0, 35);
    assert!(old_rr.merge.is_some());
    assert!(
        old_rr.downlink_recovery.is_none(),
        "old optional proof must not poison fresh base receipt"
    );
}

#[test]
fn r20_v8_recovery_proves_only_new_primary_delivery_after_exact_held_rr() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("r20-recovery-source");
    let target = id("r20-recovery-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let mut receiver = RtpEndpoint::new(Weak::new());
    receiver.twcc = Some(Mutex::new(TwccLedger::default()));
    let receiver = Arc::new(receiver);
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.clone(), &publisher).unwrap();
    let revision = publisher.audio_feedback.bind(17);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), receiver.clone());
    }
    set_rtp_routes(
        &source,
        Some(vec![target]),
        None,
        None,
        Some(Arc::new(|_| true)),
    );
    record_bound_test_audio_loss((&src, &publisher), (&dst, &receiver), 35, 1000);
    feedback
        .snapshot(1100)
        .unwrap()
        .record_write(0, 35, 100, 1100);
    let stamp = receiver
        .audio_history
        .lock()
        .unwrap()
        .stamp(&publisher, &receiver);
    let push = |seq: u16, at: u64, acknowledged: bool| {
        let mut ledger = receiver.twcc.as_ref().unwrap().lock().unwrap();
        let packet = short_route_packet(seq);
        let ticket = ledger.reserve(RtpRouteKind::Audio, &publisher, stamp, &packet, at);
        ledger.mark_primary(ticket, Some(revision));
        ledger.mark_wire(ticket, seq);
        ledger.complete(ticket, true);
        let row = ledger.take(twcc_seq(ticket), at).unwrap();
        ledger.observe_clean_audio(&row, acknowledged);
    };
    for seq in 100..130 {
        push(seq, 1020 + 20 * u64::from(seq - 100), true);
    }
    let v7 = audio_receipt_provenance_with_twcc(&src, &publisher, 7, 0, 0, 1650, true);
    let v8 = audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1650, true);
    assert_eq!(v7.downlink, v8.downlink);
    assert_eq!(v7.merge, v8.merge);
    assert!(v7.downlink_recovery.is_none());
    assert!(
        audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1650, false)
            .downlink_recovery
            .is_none()
    );
    let proof = v8.downlink_recovery.unwrap();
    assert_eq!(proof.held_serial, v8.downlink_serial);
    assert_eq!(
        (proof.expected, proof.duration_ms, proof.age_ms),
        (30, 580, 50)
    );
    assert_eq!(v8.downlink.unwrap().0, 35);
    assert!(
        audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1851, true)
            .downlink_recovery
            .is_none()
    );
    push(130, 1620, false);
    assert!(
        audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1650, true)
            .downlink_recovery
            .is_none()
    );
    for seq in 131..155 {
        let at = 1640 + 20 * u64::from(seq - 131) + if seq >= 139 { 120 } else { 0 };
        push(seq, at, true);
    }
    assert!(
        audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 2270, true)
            .downlink_recovery
            .is_none(),
        "nonempty cadence gap cannot certify recovery"
    );
    assert_expired_r20_recovery(&src, &publisher, &feedback, &push);
    receiver.feedback_epoch.fetch_add(1, Ordering::Release);
    assert!(
        audio_receipt_provenance_with_twcc(&src, &publisher, 8, 0, 0, 1650, true)
            .downlink_recovery
            .is_none()
    );
    set_rtp_routes(&source, None, None, None, None);
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[test]
fn r20_receipt_scope_rejects_rebinding_and_mismatched_epoch_before_serialization() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("r20-receipt-source");
    let target = id("r20-receipt-target");
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    let feedback = AudioDownlinkFeedback::default();
    feedback.bind(src.clone(), &publisher).unwrap();
    publisher.audio_feedback.bind(17);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), subscriber.clone());
    }
    let admit = || {
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
    };
    admit();
    record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 46, 1000);
    feedback
        .snapshot(1010)
        .unwrap()
        .record_write(0, 46, 100, 1020);
    let original = AudioReceiptScope::capture(&src, &publisher).unwrap();
    let proved = audio_receipt_provenance_with_twcc(&src, &publisher, 7, 0, 0, 1030, false);
    assert_eq!(proved.downlink.map(|row| row.0), Some(46));
    assert_eq!(proved.merge.unwrap().merged, 46);
    assert!(original.current(&src, &publisher));

    // A caller whose dispatch epoch was already retired cannot serialize
    // otherwise genuine current direct observations under that old header.
    let wrong = audio_receipt_provenance_with_twcc(&src, &publisher, 7, 0, 1, 1030, false);
    assert_eq!(wrong.downlink, None);
    assert_eq!(wrong.downlink_serial, 0);
    assert!(wrong.merge.is_none() && wrong.mixed.is_none() && wrong.audio_interval.is_none());
    assert!(wrong.publisher_motion.is_none() && wrong.video.is_none());

    // Same SSRC rebind is a new publisher observation owner; same numeric
    // session/SSRC does not make the old capsule safe.
    publisher.audio_feedback.bind(17);
    assert!(!original.current(&src, &publisher));
    record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 46, 1040);
    let rebound = AudioReceiptScope::capture(&src, &publisher).unwrap();
    assert!(rebound.current(&src, &publisher));
    subscriber.feedback_epoch.fetch_add(1, Ordering::Release);
    assert!(!rebound.current(&src, &publisher));
    record_bound_test_audio_loss((&src, &publisher), (&dst, &subscriber), 46, 1050);
    let rotated = AudioReceiptScope::capture(&src, &publisher).unwrap();
    assert!(rotated.current(&src, &publisher));
    let other = Arc::new(RtpEndpoint::new(Weak::new()));
    HUB.lock().unwrap().insert(dst.clone(), other);
    assert!(!rotated.current(&src, &publisher));
    HUB.lock().unwrap().insert(dst.clone(), subscriber.clone());
    set_rtp_routes(&source, None, None, None, None);
    assert!(!rotated.current(&src, &publisher));
    ROUTES.lock().unwrap().remove(&src);
    let mut hub = HUB.lock().unwrap();
    hub.remove(&src);
    hub.remove(&dst);
}

#[test]
fn direct_downlink_proof_requires_current_single_recipient() {
    let id = |s: &str| SessionId::from_opaque(ucr_model::OpaqueId::new(s).unwrap());
    let source = id("r15-direct-source");
    let target = id("r15-direct-target");
    let unrelated = id("r15-direct-unrelated");
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let subscriber = Arc::new(RtpEndpoint::new(Weak::new()));
    let other_publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let route_owner = key(&source);
    let dst = key(&target);
    let other_id = key(&unrelated);
    publisher.audio_feedback.bind(0x0A0B_0C0D);
    other_publisher.audio_feedback.bind(0x0A0B_0C0D);
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(route_owner.clone(), Arc::clone(&publisher));
        hub.insert(dst.clone(), Arc::clone(&subscriber));
        hub.insert(other_id.clone(), Arc::clone(&other_publisher));
    }
    let admit = || {
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            None,
            None,
            Some(Arc::new(|_| true)),
        );
    };
    let queue = |fraction, now| {
        record_bound_test_audio_loss(
            (&route_owner, &publisher),
            (&dst, &subscriber),
            fraction,
            now,
        );
    };
    admit();
    assert_eq!(
        direct_audio_downlink(&route_owner, &publisher, 10_000),
        None
    );
    queue(200, 10_000);
    assert_eq!(
        direct_audio_downlink(&route_owner, &publisher, 10_100),
        Some((200, 100))
    );
    assert_eq!(
        direct_audio_downlink(&other_id, &other_publisher, 10_100),
        None
    );
    assert_eq!(
        direct_audio_downlink(&route_owner, &publisher, 15_000),
        None
    );
    queue(0, 15_050);
    assert_eq!(
        direct_audio_downlink(&route_owner, &publisher, 15_100),
        Some((0, 50))
    );
    set_rtp_routes(
        &source,
        Some(vec![target.clone(), unrelated.clone()]),
        None,
        None,
        Some(Arc::new(|_| true)),
    );
    assert_eq!(
        direct_audio_downlink(&route_owner, &publisher, 15_100),
        None
    );
    admit();
    for endpoint in [&publisher, &subscriber] {
        queue(0, 15_100);
        assert_eq!(
            direct_audio_downlink(&route_owner, &publisher, 15_200),
            Some((0, 100))
        );
        endpoint
            .transport_generation
            .fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            direct_audio_downlink(&route_owner, &publisher, 15_200),
            None
        );
    }
    let mut hub = HUB.lock().unwrap();
    hub.remove(&route_owner);
    hub.remove(&dst);
    hub.remove(&other_id);
    drop(hub);
    ROUTES.lock().unwrap().remove(&route_owner);
}

#[test]
fn audio_downlink_merge_preserves_own_leg_stats() {
    let ssrc = 0x0A0B_0C0D;
    let rr = |ssrc: u32, fraction_lost: u8| -> Box<dyn rtcp::packet::Packet + Send + Sync> {
        Box::new(ReceiverReport {
            ssrc: 7,
            reports: vec![ReceptionReport {
                ssrc,
                fraction_lost,
                total_lost: 3,
                last_sequence_number: 900,
                jitter: 11,
                last_sender_report: 0x1234,
                delay: 99,
            }],
            profile_extensions: bytes::Bytes::new(),
        })
    };
    let lookup = |report_ssrc: u32| (report_ssrc == ssrc).then_some(5);
    let merged = merge_downlink_loss(&[rr(ssrc, 0), rr(0x0101_0101, 0)], lookup)
        .expect("the publisher's RR is raised");
    let first = merged[0]
        .as_any()
        .downcast_ref::<ReceiverReport>()
        .expect("rr");
    assert_eq!(first.reports[0].fraction_lost, 5);
    assert_eq!(
        (
            first.reports[0].total_lost,
            first.reports[0].jitter,
            first.reports[0].last_sender_report,
            first.reports[0].delay
        ),
        (3, 11, 0x1234, 99),
        "own leg stats kept"
    );
    let other = merged[1]
        .as_any()
        .downcast_ref::<ReceiverReport>()
        .expect("rr");
    assert_eq!(other.reports[0].fraction_lost, 0, "other streams untouched");
    assert!(
        merge_downlink_loss(&[rr(ssrc, 30)], lookup).is_none(),
        "own higher loss wins"
    );
}

#[test]
fn track_replacement_clears_only_its_feedback() {
    let audio = StreamFeedback::default();
    let video = StreamFeedback::default();
    for stream in [&audio, &video] {
        stream.bind(7);
        stream.observe_sequence(65535);
        stream.observe_sequence(3);
        let mut loss = stream.loss.lock().unwrap();
        loss.record("a", (9, false), 1000, Weak::new(), UNBOUND_TEST_STAMP);
    }
    video.bind(8);
    assert_eq!(video.ext_seq.load(Ordering::Relaxed), 0);
    assert_eq!(video.loss.lock().unwrap().take_worst(1200), None);
    assert_eq!(audio.ext_seq.load(Ordering::Relaxed), 65539);
    assert_eq!(audio.loss.lock().unwrap().take_worst(1200), Some(9));
}

#[test]
fn upstream_report_interval_cannot_inherit_a_new_feedback_epoch() {
    let mut ingress = PublisherIngressInterval {
        initial_binding: true,
        ..Default::default()
    };
    ingress.observe((0, 0), 65_530);
    ingress.observe((0, 0), 65_535);
    assert!(ingress.accepts_written_report((0, 0), 65_535));
    ingress.observe((0, 1), 65_540);
    ingress.observe((0, 1), 65_560);
    assert!(
        !ingress.accepts_written_report((0, 1), 65_538),
        "retired ingress"
    );
    assert!(
        !ingress.accepts_written_report((0, 1), 65_550),
        "first mixed interval"
    );
    assert!(
        ingress.accepts_written_report((0, 1), 65_560),
        "whole interval is current"
    );
    assert!(!ingress.accepts_written_report((0, 1), 65_560), "duplicate");
    assert!(
        !ingress.accepts_written_report((0, 1), 65_561),
        "future sequence"
    );
    assert!(
        !ingress.accepts_written_report((0, 2), 65_560),
        "restart before ingress"
    );
    // Unknown/duplicate observations must not move the ingress boundary.
    ingress.observe((0, 1), 65_542);
    ingress.observe((0, 1), 65_570);
    assert!(ingress.accepts_written_report((0, 1), 65_570));
    let mut fresh_after_restart = PublisherIngressInterval::default();
    fresh_after_restart.observe((0, 2), 100);
    assert!(!fresh_after_restart.accepts_written_report((0, 2), 100));
    fresh_after_restart.observe((0, 2), 110);
    assert!(fresh_after_restart.accepts_written_report((0, 2), 110));
}

#[test]
fn mixed_publisher_suffix_counts_only_confirmed_advancing_ingress() {
    for mode in [
        "actual",
        "wrap",
        "unknown-baseline",
        "unknown-old-end",
        "unknown-new-end",
        "too-wide",
    ] {
        let mut ingress = PublisherIngressInterval {
            initial_binding: true,
            ..Default::default()
        };
        let first = if mode == "wrap" { u32::MAX - 4 } else { 100 };
        let sequence = |delta: u32| first.wrapping_add(delta);
        ingress.observe((0, 0), sequence(0));
        ingress.observe((0, 0), sequence(2));
        if mode != "unknown-baseline" {
            assert!(ingress.accepts_written_report(
                (0, 0),
                sequence(if mode == "unknown-old-end" { 1 } else { 2 })
            ));
        }
        for n in 5..=if mode == "too-wide" { 530 } else { 20 } {
            if n != 8 && !(mode == "unknown-new-end" && n == 18) {
                ingress.observe((0, 1), sequence(n));
            }
        }
        // An old reordered sample and duplicate must not fill a hole.
        ingress.observe((0, 1), sequence(8));
        let end = if mode == "too-wide" { 530 } else { 18 };
        let got = ingress.classify_written_report((0, 1), sequence(end));
        if mode == "actual" || mode == "wrap" {
            assert_eq!(
                got,
                PublisherReportInterval::Mixed {
                    expected: 14,
                    received: 13
                }
            );
            assert_eq!(
                ingress.classify_written_report((0, 1), sequence(end)),
                PublisherReportInterval::Unknown
            );
            assert_eq!(
                ingress.classify_written_report((0, 1), sequence(20)),
                PublisherReportInterval::Current
            );
        } else {
            assert_eq!(got, PublisherReportInterval::Unknown, "{mode}");
        }
    }
}

#[test]
fn audio_padding_advances_transport_report_without_fabricating_speech() {
    let stream = StreamFeedback::default();
    let revision = stream.bind(17);
    let observe = |seq, epoch, media| {
        assert!(stream.observe_bound_sequence_with_payload(revision, seq, Some(epoch), media));
    };
    let classify = |epoch, highest| {
        stream
            .audio_ingress
            .lock()
            .unwrap()
            .classify_written_report(epoch, highest)
    };
    observe(100, (0, 0), true);
    observe(101, (0, 0), false); // RTCP highest can be padding.
    assert_eq!(classify((0, 0), 101), PublisherReportInterval::Current);
    for seq in 110..=124 {
        observe(seq, (0, 1), seq != 124);
    }
    assert_eq!(
        classify((0, 1), 124),
        PublisherReportInterval::Mixed {
            expected: 15,
            received: 14
        }
    );
    // A padding-only post-epoch interval must not be a speech suffix.
    for seq in 130..=144 {
        observe(seq, (0, 2), false);
    }
    assert_eq!(classify((0, 2), 144), PublisherReportInterval::Unknown);
    observe(145, (0, 2), true);
    observe(146, (0, 2), false);
    assert_eq!(classify((0, 2), 146), PublisherReportInterval::Current);
    assert_eq!(classify((0, 2), 147), PublisherReportInterval::Unknown);
}

#[test]
fn same_ssrc_rebinding_retires_pending_ingress_and_report() {
    let stream = StreamFeedback::default();
    let old = stream.bind(17);
    assert!(stream.observe_bound_sequence(old, 700, Some((0, 0))));
    let new = stream.bind(17);
    assert_ne!(old, new);
    assert!(!stream.observe_bound_sequence(old, 701, Some((0, 0))));
    assert_eq!(stream.ext_seq.load(Ordering::Acquire), 0);
    assert!(stream.observe_bound_sequence(new, 100, Some((0, 0))));
    assert_eq!(stream.ext_seq.load(Ordering::Acquire), 100);
    let mut ingress = stream.audio_ingress.lock().unwrap();
    assert!(!ingress.accepts_written_report((0, 0), 701));
    assert!(
        !ingress.accepts_written_report((0, 0), 100),
        "same-SSRC rebinding must establish a new baseline"
    );
    drop(ingress);
    assert!(stream.observe_bound_sequence(new, 110, Some((0, 0))));
    assert!(
        stream
            .audio_ingress
            .lock()
            .unwrap()
            .accepts_written_report((0, 0), 110)
    );
}

#[test]
fn initial_rtp_zero_wrap_and_generation_only_restart_have_real_boundaries() {
    let stream = StreamFeedback::default();
    let revision = stream.bind(17);
    assert!(stream.observe_bound_sequence(revision, 0, Some((0, 0))));
    assert!(stream.observe_bound_sequence(revision, u16::MAX, None));
    assert_eq!(stream.ext_seq.load(Ordering::Acquire), 0);
    assert!(stream.observe_bound_sequence(revision, 1, Some((0, 0))));
    assert_eq!(stream.ext_seq.load(Ordering::Acquire), 1);
    assert!(
        stream
            .audio_ingress
            .lock()
            .unwrap()
            .accepts_written_report((0, 0), 1)
    );
    // Failed ICE can change transport generation while local feedback epoch stays unchanged.
    assert!(stream.observe_bound_sequence(revision, 10, Some((1, 0))));
    assert!(
        !stream
            .audio_ingress
            .lock()
            .unwrap()
            .accepts_written_report((1, 0), 10)
    );
    assert!(stream.observe_bound_sequence(revision, 20, Some((1, 0))));
    assert!(
        stream
            .audio_ingress
            .lock()
            .unwrap()
            .accepts_written_report((1, 0), 20)
    );
}

#[test]
fn extended_audio_sequence_wraps_and_ignores_reordering() {
    assert_eq!(extend_sequence(0, 65_530), 65_530);
    assert_eq!(extend_sequence(65_530, 65_535), 65_535);
    assert_eq!(extend_sequence(65_535, 2), 0x1_0002);
    assert_eq!(
        extend_sequence(0x1_0002, 65_534),
        0x1_0002,
        "late packet keeps the maximum"
    );
    assert_eq!(extend_sequence(0x1_0002, 3), 0x1_0003);
}

#[test]
fn unrouted_without_or_with_revoked_snapshot() {
    let id = SessionId::from_opaque(ucr_model::OpaqueId::new("rtp-test-publisher").expect("id"));
    assert!(resolve_routes(&id, RtpRouteKind::Video).is_empty());
    set_rtp_routes(&id, None, None, None, None);
    assert!(resolve_routes(&id, RtpRouteKind::Audio).is_empty());
    assert!(resolve_routes(&id, RtpRouteKind::Video).is_empty());
}

#[tokio::test]
async fn canonical_membership_revision_refreshes_current_replacement_without_waiting_for_poll() {
    let source = SessionId::from_opaque(ucr_model::OpaqueId::new("revision-source").unwrap());
    let target = SessionId::from_opaque(ucr_model::OpaqueId::new("revision-target").unwrap());
    let src = key(&source);
    let dst = key(&target);
    let publisher = Arc::new(RtpEndpoint::new(Weak::new()));
    let old = Arc::new(RtpEndpoint::new(Weak::new()));
    let replacement = Arc::new(RtpEndpoint::new(Weak::new()));
    let unrelated = Arc::new(RtpEndpoint::new(Weak::new()));
    {
        let mut hub = HUB.lock().unwrap();
        hub.insert(src.clone(), publisher.clone());
        hub.insert(dst.clone(), old.clone());
        hub.insert("revision-unrelated".into(), unrelated.clone());
    }
    let publish = || {
        set_rtp_routes(
            &source,
            Some(vec![target.clone()]),
            Some(vec![target.clone()]),
            None,
            Some(Arc::new(|_| true)),
        )
    };
    publish();
    let revision = publisher.route_revision.load(Ordering::Acquire);
    assert!(revision > 0);
    let refreshed = Some(Instant::now());
    let cached = resolve_routes(&source, RtpRouteKind::Audio);
    assert_eq!(cached.len(), 1);
    assert!(Arc::ptr_eq(&cached[0].1, &old));
    publish();
    assert_eq!(
        publisher.route_revision.load(Ordering::Acquire),
        revision,
        "an unchanged authority heartbeat must not churn cached routes"
    );
    assert!(!route_cache_refresh_due(refreshed, revision, revision));
    {
        let mut hub = HUB.lock().unwrap();
        invalidate_routes(&dst);
        hub.insert(dst.clone(), replacement.clone());
    }
    let revoked = publisher.route_revision.load(Ordering::Acquire);
    assert!(revoked > revision);
    assert!(route_cache_refresh_due(refreshed, revision, revoked));
    assert!(!route_allowed(
        &src,
        &publisher,
        &dst,
        &old,
        RtpRouteKind::Audio
    ));
    assert!(!route_allowed(
        &src,
        &publisher,
        &dst,
        &replacement,
        RtpRouteKind::Audio
    ));
    publish();
    let current = publisher.route_revision.load(Ordering::Acquire);
    assert!(current > revoked);
    assert!(route_cache_refresh_due(refreshed, revision, current));
    let fresh = refresh_track_routes(&source, &src, &publisher, RtpRouteKind::Audio, &cached);
    assert_eq!(fresh.len(), 1);
    assert!(Arc::ptr_eq(&fresh[0].1, &replacement));
    assert!(route_allowed(
        &src,
        &publisher,
        &dst,
        &replacement,
        RtpRouteKind::Audio
    ));
    assert!(!route_allowed(
        &src,
        &publisher,
        &dst,
        &old,
        RtpRouteKind::Audio
    ));
    assert_eq!(unrelated.route_revision.load(Ordering::Acquire), 0);
    {
        let mut hub = HUB.lock().unwrap();
        invalidate_routes(&src);
        hub.remove(&src);
        hub.remove(&dst);
        hub.remove("revision-unrelated");
    }
}
