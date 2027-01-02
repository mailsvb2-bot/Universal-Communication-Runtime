import socket
import contextlib
import os
import json
import threading
from unittest.mock import patch
import time
import unittest

from tools.rtp_turn_handover import (
    SampleHistory, transition_stages, all_continuous, browser_relay_protocols, browser_turn_url, confirmed, continuity,
    handover_changes, observed_transition_gaps, assert_media_during_https_fault,
    assert_media_blocked_while_https_live, assert_https_code, _turn_rtp_payload,
    receive_concealment, stable_frame_intervals, stable_audio_progress_intervals, observe_verified_route_recovery, verified_route_recovery_result, UdpMediaImpairment, udp_test_link, standby_udp_links, camera_stage_trace, camera_admission_trace,
    continuity_failure_evidence, recovery_timeout_evidence, write_failure_evidence, assert_current_receipt_dispatch, quiet_media_continuity,
)


def samples(kind="steady", *, attempt=1, path=2):
    series = []
    for t in range(0, 1300, 100):
        progress = t
        if kind == "bursty":
            progress = min(t, 300)
        if kind == "flat":
            progress = 0
        series.append(dict(t=t, attempt=attempt, path=path, ready=True, played=48 * progress,
                           camera=progress // 50, energy=progress / 1000, openedAudio=progress // 20))
    return series


def channel_data(body):
    return b"\x40\x01" + len(body).to_bytes(2, "big") + body


def data_indication(body):
    value = b"\x00\x13" + len(body).to_bytes(2, "big") + body + b"\x00" * ((-len(body)) % 4)
    return b"\x00\x17" + len(value).to_bytes(2, "big") + bytes.fromhex("2112a442") + b"\x00" * 12 + value


class QuietSourceContinuityTests(unittest.TestCase):
    def rows(self):
        return [dict(t=t, attempt=1, path=2, audioGeneration=1, ready=True,
                     continuousVoice=True, sentAudioPackets=t//20, openedAudio=t//20,
                     camera=t//100, played=48*t, energy=0) for t in range(0, 3300, 100)]

    def test_intentional_silence_only_proves_cadence_and_video(self):
        result = quiet_media_continuity(self.rows())
        self.assertTrue(result["passed"])
        self.assertEqual(result["sent_pps"], 50)
        # Ordinary speech proof is unchanged, and the fixture still fails
        # if DTX leaves only four packets/s despite healthy decoded output.
        rows = self.rows()
        for row in rows:
            row["sentAudioPackets"] = row["t"] // 250
        self.assertFalse(quiet_media_continuity(rows)["passed"])
        rows = self.rows()
        for row in rows[5:]:
            row["camera"] = rows[4]["camera"]
        self.assertFalse(quiet_media_continuity(rows)["passed"])
        rows = self.rows()
        rows[7]["continuousVoice"] = False
        self.assertIsNone(quiet_media_continuity(rows))
        rows = self.rows()
        rows[5]["audioGeneration"] = 2
        self.assertIsNone(quiet_media_continuity(rows))
        rows = self.rows()
        del rows[10:13]
        self.assertIsNone(quiet_media_continuity(rows))


class VerifiedRouteRecoveryTests(unittest.TestCase):
    def row(self,t,**overrides):
        return dict(t=t,attempt=1,path=2,ready=True,checking=False,audioCounterGeneration=1,
                    played=100,energy=1,openedAudio=10,painted=1,decoded=1,openedVideo=1,**overrides)

    def test_requires_both_routes_and_authentication_plus_playout_or_render(self):
        a,b=self.row(100),self.row(500)
        pending={**b,"ready":False}
        self.assertIsNone(observe_verified_route_recovery(None,[a,pending]))
        state=observe_verified_route_recovery(None,[a,b])
        state=observe_verified_route_recovery(state,[{**a,"t":170,"openedAudio":12,"openedVideo":2},
                                                     {**b,"t":575,"played":200,"energy":2}])
        self.assertEqual(state["audio_ms"],[None,None])
        self.assertEqual(state["video_ms"],[None,None])
        state=observe_verified_route_recovery(state,[{**a,"t":240,"openedAudio":14,"played":200,"energy":2,
                                                       "openedVideo":3,"painted":2,"decoded":2},
                                                     {**b,"t":650,"played":300,"energy":3,"openedAudio":11}])
        result=verified_route_recovery_result(state)
        self.assertEqual(result["audio_observed_ms"],[140,150])
        self.assertEqual(result["video_observed_ms"],[140,None])
        self.assertEqual(result["origin"],"both_endpoints_verified_route")

    def test_route_or_counter_reset_and_missing_poll_cannot_inherit_progress(self):
        a,b=self.row(100),self.row(500)
        for override in ({"path":3},{"audioCounterGeneration":2},{"attempt":2},{"t":500},{"openedAudio":1}):
            state=observe_verified_route_recovery(None,[a,b])
            next_a={**a,"t":170,**override}
            state=observe_verified_route_recovery(state,[next_a,{**b,"t":570}])
            self.assertEqual(state["audio_ms"],[None,None])
            self.assertEqual(state["baseline"][0]["t"],next_a["t"])
        state=observe_verified_route_recovery(None,[a,b])
        self.assertIsNone(observe_verified_route_recovery(state,[{**a,"t":170,"ready":False},{**b,"t":570}]))


class StableAudioProgressTests(unittest.TestCase):
    def test_only_complete_authenticated_playout_progress_intervals(self):
        rows=[dict(t=100,attempt=1,path=2,ready=True,audioGeneration=1,played=100,energy=1,openedAudio=10),
              dict(t=170,attempt=1,path=2,ready=True,audioGeneration=1,played=100,energy=1,openedAudio=12),
              dict(t=240,attempt=1,path=2,ready=True,audioGeneration=1,played=200,energy=2,openedAudio=14),
              dict(t=310,attempt=1,path=2,ready=True,audioGeneration=1,played=300,energy=3,openedAudio=16),
              dict(t=380,attempt=1,path=2,ready=True,audioGeneration=1,played=300,energy=3,openedAudio=18),
              dict(t=450,attempt=1,path=2,ready=True,audioGeneration=1,played=400,energy=4,openedAudio=20)]
        row=dict(path=2,samples=rows)
        stats=stable_audio_progress_intervals(row,100,1)
        self.assertEqual(stats["count"],2)
        self.assertEqual(stats["p50_ms"],70)
        self.assertEqual(stats["p95_ms"],140)
        self.assertEqual(stats["max_poll_spacing_ms"],70)
        self.assertEqual(stats["measurement"],"sampled_authenticated_playout_progress")
        rows[-1]["audioGeneration"]=2
        self.assertIsNone(stable_audio_progress_intervals(row,100,1))

class StableFrameIntervalTests(unittest.TestCase):
    def test_twenty_actual_frame_intervals_keep_the_outlier_and_nearest_rank_percentiles(self):
        # The proposed 20 samples are frame intervals, not overlapping
        # rolling-window maxima. Poll often enough to observe even a freeze.
        gaps=[150]*10+[240]*8+[310,420]
        times=[150]
        for gap in gaps:
            times.append(times[-1]+gap)
        end=50*((times[-1]+49)//50)
        rows=[dict(t=100,attempt=1,path=2,ready=True,camera=1,cameraAt=80,
                   cameraEvents=[],played=0,energy=0)]
        current=80
        cursor=0
        for t in range(150,end+1,50):
            events=[]
            while cursor<len(times) and times[cursor]<=t:
                current=times[cursor]
                events.append(dict(seq=cursor+2,presentedAt=current,observedAt=current))
                cursor+=1
            rows.append(dict(t=t,attempt=1,path=2,ready=True,camera=1+cursor,cameraAt=current,
                             cameraEvents=events,played=(t-100)*48,energy=t-100))
        measured=stable_frame_intervals(dict(path=2,samples=rows),100,1)
        self.assertEqual(measured["count"],20)
        self.assertEqual(measured["p50_ms"],150)
        self.assertEqual(measured["p95_ms"],310)
        self.assertEqual(measured["p99_ms"],420)
        self.assertEqual(measured["max_ms"],420)
        self.assertEqual(measured["complete_window_max_ms"],420)

    def test_exact_intervals_no_censored_edges_in_distribution(self):
        rows = [dict(t=100,attempt=1,path=2,ready=True,camera=1,cameraAt=80,
                     cameraEvents=[],played=0,energy=0)]
        rows.append(dict(t=200,attempt=1,path=2,ready=True,camera=3,cameraAt=180,
                         cameraEvents=[dict(seq=2,presentedAt=120,observedAt=125),
                                       dict(seq=3,presentedAt=180,observedAt=185)],played=4800,energy=1))
        rows.append(dict(t=300,attempt=1,path=2,ready=True,camera=4,cameraAt=250,
                         cameraEvents=[dict(seq=4,presentedAt=250,observedAt=255)],played=9600,energy=2))
        row=dict(path=2,samples=rows)
        stats=stable_frame_intervals(row,100,1)
        self.assertEqual(stats["count"],2)
        self.assertEqual(stats["p50_ms"],60)
        self.assertEqual(stats["p95_ms"],70)
        self.assertEqual(stats["max_ms"],70)
        self.assertIsNone(stable_frame_intervals(row,99,1))
        rows[-1]["cameraEvents"]=[]
        self.assertIsNone(stable_frame_intervals(row,100,1))


class FailureEvidenceTransportTests(unittest.TestCase):
    def test_complete_large_json_survives_nonblocking_pipe(self):
        data = {"samples": list(range(40000)), "camera_gap_ms": 752.3}
        read_fd, write_fd = os.pipe()
        os.set_blocking(write_fd, False)
        received = bytearray()
        def drain():
            time.sleep(0.03)  # force an initial EAGAIN/partial write
            while True:
                chunk = os.read(read_fd, 4096)
                if not chunk:
                    return
                received.extend(chunk)
        reader = threading.Thread(target=drain)
        reader.start()
        try:
            self.assertTrue(write_failure_evidence("udp_camera_failure=", data, fd=write_fd))
        finally:
            os.close(write_fd)
            reader.join(2)
            os.close(read_fd)
        self.assertFalse(reader.is_alive())
        self.assertEqual(bytes(received), ("udp_camera_failure=" + json.dumps(data) + "\n").encode())


class PresentationClockTests(unittest.TestCase):
    def timeline(self, second):
        rows = samples()[:11]
        for row in rows:
            tick = row["t"]
            row["camera"] = 0 if tick == 0 else 1 if tick < 600 else 2 if tick < 1000 else 3
            row["cameraAt"] = None if tick == 0 else 90 if tick < 600 else second if tick < 1000 else 990
        return rows

    def test_exact_presentation_clock_keeps_500_ms_gate(self):
        # The sample ticks suggest exactly 500ms, but actual compositor callback
        # times are independently measured. Both sides of the limit matter.
        actually_late = continuity(self.timeline(590.1), 1, 2)
        self.assertAlmostEqual(actually_late["camera_gap_ms"], 500.1)
        self.assertFalse(actually_late["passed"])
        timely = continuity(self.timeline(589.9), 1, 2)
        self.assertTrue(timely["passed"])

    def test_missing_stale_future_or_non_numeric_presentation_fails_closed(self):
        for value in (None, float("nan"), 300, 601, True):
            with self.subTest(value=value):
                self.assertIsNone(continuity(self.timeline(value), 1, 2))


    def events_timeline(self, event_times):
        rows = samples()[:11]
        count, last = 0, None
        for row in rows:
            t = row["t"]
            events = []
            for presented, observed in event_times:
                if t - 100 < observed <= t:
                    count += 1
                    last = presented
                    events.append(dict(seq=count, presentedAt=presented, observedAt=observed))
            row.update(camera=count, cameraAt=last, cameraEvents=events)
        return rows

    def test_callback_and_presentation_clock_remain_separate_without_relaxing_gate(self):
        rows = self.events_timeline([(90, 90), (200, 201), (699.9, 701.5), (920, 921)])
        proof = continuity(rows, 1, 2)
        self.assertAlmostEqual(proof["callback_gap_ms"], 500.5)
        self.assertAlmostEqual(proof["presentation_gap_ms"], 499.9)
        self.assertEqual(proof["camera_gap_ms"], 500.5)
        self.assertFalse(proof["passed"])

    def test_exact_callbacks_cross_poll_boundary_without_false_unknown(self):
        rows = self.events_timeline([(90, 110), (190, 210), (290, 310),
            (390, 410), (490, 510), (590, 610), (690, 710), (790, 810), (890, 910)])
        result = continuity(rows, 1, 2)
        self.assertTrue(result["passed"])
        self.assertEqual(result["camera_gap_ms"], 110)

    def test_quantized_browser_clocks_do_not_invalidate_real_frame_sequence(self):
        rows = self.events_timeline([(90, 95), (200.1, 200), (290, 295),
            (390, 395), (490, 495), (590, 595), (690, 695), (790, 795), (890, 895), (990, 995)])
        # Callback at 200 arrived after the poll with the same quantized clock.
        event = rows[2]["cameraEvents"].pop()
        rows[2].update(camera=1, cameraAt=90)
        rows[3]["cameraEvents"].insert(0, event)
        # Next sample contains two new sequence indices, one with presentation
        # 0.1ms after callback entry (observed in real Chromium CI).
        result = continuity(rows, 1, 2)
        self.assertTrue(result["passed"])
        self.assertAlmostEqual(result["camera_gap_ms"], 110.1)
        for field in ("presentedAt", "observedAt"):
            with self.subTest(field=field):
                future = [dict(row, cameraEvents=[dict(e) for e in row["cameraEvents"]]) for row in rows]
                future[3]["cameraEvents"][0][field] = 300.1
                self.assertIsNone(continuity(future, 1, 2))

    def test_all_frames_are_measured_and_no_late_burst_hides_a_freeze(self):
        # Several frames may arrive between two sampled counters. Keep the
        # earliest one as well: the exact qualifying gap is 499.9/500.1ms.
        for gap, expected in ((499.9, True), (500.1, False)):
            with self.subTest(gap=gap):
                rows = self.events_timeline([(90, 95), (90+gap, 90+gap+5), (620, 625),
                    (650, 655), (750, 755), (850, 855), (950, 955)])
                result = continuity(rows, 1, 2)
                self.assertEqual(result["passed"], expected)
                self.assertAlmostEqual(result["camera_gap_ms"], gap)

    def test_missing_duplicate_reordered_or_future_ring_evidence_fails_closed(self):
        rows_factory = lambda: self.events_timeline([(50, 60), (150, 160), (250, 260), (350, 360),
            (450, 460), (550, 560), (650, 660), (750, 760), (850, 860), (950, 960)])
        for mutation in (lambda row: row.pop("cameraEvents"), lambda row: row["cameraEvents"].clear(),
                lambda row: row["cameraEvents"][0].update(seq=1),
                lambda row: row["cameraEvents"][0].update(presentedAt=10),
                lambda row: row["cameraEvents"][0].update(observedAt=800),
                lambda row: row.update(cameraAt=None)):
            rows = rows_factory()
            mutation(rows[5])
            self.assertIsNone(continuity(rows, 1, 2))


class CameraStageTraceTests(unittest.TestCase):
    def test_silent_tcp_failure_keeps_both_directions_and_the_unrounded_verdict(self):
        ticks = [0, 100, 200, 300, 400, 500.1, 600, 700, 800, 900, 1000]
        rows = [dict(t=ticks[-1], path=4, relayProtocol="tcp", samples=[
            dict(t=t, attempt=1, path=4, ready=True, played=48*t, energy=t, openedAudio=i*4,
                 camera=i if endpoint == 0 else (0 if i < 5 else i-4),
                 senderKey="local", receiverKey="remote", sent=i,
                 decoded=i, admission={"receiptFlow": 0, "playout": True})
            for i, t in enumerate(ticks)
        ]) for endpoint in (0, 1)]
        measured = confirmed(rows, 1)
        self.assertTrue(measured[0]["passed"])
        self.assertFalse(measured[1]["passed"])
        data = continuity_failure_evidence(rows, 1, measured,
            switched=(0,), transport="tcp", silent=True, downlink=True, rtt_ms=140)
        self.assertEqual((data["transport"], data["downlink"], data["switched"]), ("tcp", True, [0]))
        self.assertEqual([x["endpoint"] for x in data["directions"]], [0, 1])
        receiver = data["directions"][1]
        self.assertEqual(receiver["continuity"]["camera_gap_ms"], 500.1)
        self.assertEqual(receiver["camera"][1]["sent"], 1)
        self.assertEqual(receiver["camera"][1]["camera"], 0)
        self.assertEqual(receiver["admission"][0]["receiptFlow"], 0)

    def test_timeout_keeps_stalled_direction_even_when_control_retry_succeeded(self):
        rows = [dict(t=1200, path=2, ready=True, played=57600, energy=3,
                     decoded=i, painted=i, video=i, openedVideo=i, audio=60, openedAudio=60,
                     answerRetries=1-endpoint, samples=samples(kind))
                for endpoint, (i, kind) in enumerate([(12, "steady"), (0, "flat")])]
        baseline = [dict(played=0, energy=0, decoded=0, painted=0, video=0, openedVideo=0,
                         audio=0, openedAudio=0)] * 2
        profile = dict(switched=(0,), transport="udp", silent=False, downlink=False,
                       rtt_ms=0, elapsed_ms=15020, lost_sdp=True)
        proof = confirmed(rows, 1)
        evidence = recovery_timeout_evidence(rows, baseline, 1, proof, **profile)
        self.assertEqual(evidence["phase"], "recovery")
        self.assertTrue(evidence["lost_sdp"])
        self.assertEqual([x["ready"] for x in evidence["directions"]], [True, True])
        self.assertEqual([x["answer_retries"] for x in evidence["directions"]], [1, 0])
        self.assertEqual([x["media_advanced"] for x in evidence["directions"]], [True, False])
        self.assertEqual(evidence["directions"][1]["continuity"]["camera_gap_ms"], 1000)
        unknown = recovery_timeout_evidence(rows, None, 1, [None, None], **profile)
        self.assertIsNone(unknown["directions"][1]["media_advanced"])
        self.assertIsNone(unknown["directions"][1]["continuity"])

    def test_admission_trace_preserves_known_zero_and_uses_only_current_path(self):
        rows = [dict(t=100, path=2, attempt=3, admission={"receiptFlow": 7}),
                dict(t=3900, path=9, attempt=3, admission={"receiptFlow": 9}),
                dict(t=4000, path=2, attempt=2, admission={"receiptFlow": 8}),
                dict(t=4100, path=2, attempt=3, tier=0, cap=0, admission={"receiptFlow": 0, "playout": True,
                            "recovery": {"feedback": "echo", "cleanReportStreak": 0, "lossAgeMs": 0,
                                         "repairAgeMs": None, "repairOnSampledPair": None}}),
                dict(t=4950, path=2, attempt=3, tier=0, cap=0, admission={"receiptFlow": None, "playout": False}),
                dict(t=5000, path=2, attempt=3, tier=1, cap=24000, basePicture=True,
                     admission={"receiptFlow": 2, "playout": True})]
        trace = camera_admission_trace(dict(t=5000, path=2, samples=rows), 3)
        self.assertEqual([(x["end_ms_ago"], x["receiptFlow"], x["cap"]) for x in trace],
                         [(900, 0, 0), (0, 2, 24000)])
        self.assertEqual(trace[0]["recovery"], {"feedback": "echo", "cleanReportStreak": 0,
                                               "lossAgeMs": 0, "repairAgeMs": None,
                                               "repairOnSampledPair": None})
        self.assertTrue(trace[-1]["base_picture"])
    def test_trace_distinguishes_receive_decode_and_render_from_missing_stats(self):
        rows = [dict(t=900, path=9, attempt=1, ready=True, sent=2),
                dict(t=1000, path=2, attempt=1, ready=True, sent=10, senderKey="a", receiverKey="x",
                     received=7, lost=3, decoded=4, camera=4),
                dict(t=1100, path=2, attempt=1, ready=True, sent=14, senderKey="a", receiverKey="x",
                     received=11, lost=2, decoded=6, camera=4),
                dict(t=1200, path=2, attempt=1, ready=True, sent=18, senderKey="b", receiverKey="x",
                     received=12, lost=3, decoded=7, camera=6)]
        trace = camera_stage_trace(dict(t=1200, path=2, samples=rows), 1)
        self.assertEqual(len(trace), 2)
        self.assertEqual([trace[0][key] for key in ("sent", "received", "lost", "decoded", "camera")],
                         [4, 4, -1, 2, 0])
        self.assertIsNone(trace[0]["captured"])
        self.assertIsNone(trace[1]["sent"])
        self.assertEqual(trace[1]["camera"], 2)

    def test_late_video_repair_separates_buffer_emit_decode_and_paint(self):
        # Reproduce the shape of the 5%/+180 ms incident: a NACK and
        # arriving RTP, then a late burst of frames, still no presentation.
        common = dict(path=2, attempt=0, ready=True, receiverKey="video-1")
        before = common | dict(t=0, received=40, recvNack=1, decoded=8, camera=8,
                               jbEmitted=8, jbDelay=0.8, jbTarget=0.64,
                               procDelay=0.96, decodeTime=0.08, framesDropped=0)
        waiting = before | dict(t=100, received=41, recvNack=2)
        release = waiting | dict(t=200, received=43, decoded=12,
                                  jbEmitted=12, jbDelay=2.2, jbTarget=1.36,
                                  procDelay=2.56, decodeTime=0.12, framesDropped=1)
        rows = [before, waiting, release]
        trace = camera_stage_trace(dict(t=200, path=2, samples=rows), 0)
        first, last = trace
        self.assertEqual((first["received"], first["recvNack"], first["jbEmitted"], first["decoded"]),
                         (1, 1, 0, 0))
        self.assertIsNone(first["receiver_mean_ms"]["jitter_buffer"])
        self.assertEqual((last["jbEmitted"], last["decoded"], last["camera"], last["framesDropped"]),
                         (4, 4, 0, 1))
        self.assertEqual(last["receiver_mean_ms"],
                         dict(jitter_buffer=350.0, jitter_target=180.0, processing=400.0, decode=10.0))

    def test_video_latency_is_unknown_after_stream_rotation_or_counter_reset(self):
        before = dict(t=0, attempt=1, path=2, ready=True, receiverKey="old",
                      jbEmitted=8, jbDelay=0.8, decoded=8, decodeTime=0.08)
        after = before | dict(t=100, jbEmitted=10, jbDelay=0.1, decoded=10, decodeTime=0.12)
        for override in ({}, {"receiverKey": "new"}, {"ready": False}, {"jbDelay": None},
                         {"jbEmitted": 8, "jbDelay": 1.0}):
            with self.subTest(override=override):
                rows = [before, after | override]
                trace = camera_stage_trace(dict(t=100, path=2, samples=rows), 1)
                self.assertIsNone(trace[0]["receiver_mean_ms"]["jitter_buffer"])

    def test_capture_is_independent_of_replaced_or_unreported_rtp(self):
        rows = [dict(t=i * 100, path=2, attempt=1, ready=True, captured=10 + i,
                     sourceKey="capture-1" if i < 3 else "capture-2",
                     senderKey=key, encoded=i, sent=i * 4)
                for i, key in enumerate(("rtp-1", None, "rtp-2", "rtp-2", "rtp-2"))]
        trace = camera_stage_trace(dict(t=400, path=2, samples=rows), 1)
        self.assertEqual([x["captured"] for x in trace], [1, 1, None, 1])
        self.assertEqual([x["sent"] for x in trace], [None, None, 4, 4])

    def test_trace_marks_interrupted_windows_and_ignores_old_attempts(self):
        rows = [dict(t=600, path=2, attempt=1, ready=True, camera=2),
                dict(t=800, path=2, attempt=2, ready=True, camera=3),
                dict(t=1050, path=2, attempt=2, ready=True, camera=4),
                dict(t=1150, path=2, attempt=2, ready=False, camera=5)]
        trace = camera_stage_trace(dict(t=1150, path=2, samples=rows), 2)
        self.assertEqual([row["interval_ms"] for row in trace], [250, 100])
        self.assertEqual([row["camera"] for row in trace], [None, None])


class UdpMediaImpairmentTests(unittest.TestCase):
    RTP = bytes([0x80, 111]) + bytes(12)
    RTCP = bytes([0x80, 201]) + bytes(12)
    STUN = bytes.fromhex("000100002112a442") + bytes(12)

    def test_only_framed_rtp_is_eligible_for_loss(self):
        for frame in (channel_data, data_indication):
            self.assertTrue(_turn_rtp_payload(frame(self.RTP)))
            for miss in (self.RTCP, self.STUN, self.RTP[:8], bytes([22]) + bytes(32)):
                self.assertFalse(_turn_rtp_payload(frame(miss)))
        self.assertFalse(_turn_rtp_payload(channel_data(self.RTP)[:-1]))
        self.assertFalse(_turn_rtp_payload(data_indication(self.RTP)[:-1]))
        self.assertFalse(_turn_rtp_payload(self.RTP))

    def test_all_profiles_apply_reproducible_independent_direction_counts(self):
        for loss in (1, 3, 5):
            for rtt in (40, 100, 180):
                with self.subTest(loss=loss, rtt=rtt):
                    link = UdpMediaImpairment(loss, rtt)
                    with self.assertRaisesRegex(AssertionError, "not observed"):
                        link.evidence()
                    phases = []
                    for direction in (0, 1):
                        phase = []
                        for n in range(500):
                            self.assertFalse(link.drop(direction, self.STUN))
                            if link.drop(direction, channel_data(self.RTP)):
                                phase.append(n)
                        phases.append(phase)
                    self.assertNotEqual(*phases)
                    self.assertEqual(link.evidence()["rtp_dropped"], [5 * loss] * 2)
                    self.assertEqual(link.evidence()["rtp_seen"], [500, 500])
                    end = link.snapshot()
                    with self.assertRaisesRegex(AssertionError, "not observed"):
                        link.evidence(end)
                    for _ in range(100):
                        for direction in (0, 1):
                            link.drop(direction, channel_data(self.RTP))
                    self.assertEqual(link.evidence(end)["rtp_dropped"], [loss] * 2)
        for bad in ((0, 40), (1, 1), (6, 40), (3, 181)):
            with self.assertRaises(ValueError):
                UdpMediaImpairment(*bad)

    def test_standby_links_do_not_inherit_active_route_loss_or_packet_counts(self):
        self.assertEqual(standby_udp_links(0, 0), {})
        for loss, rtt in ((3, 100), (5, 180)):
            with self.subTest(loss=loss, rtt=rtt):
                links = standby_udp_links(loss, rtt)
                active, waiting = links[0], links[1]
                self.assertIsNot(active, waiting)
                for _ in range(100):
                    for direction in (0, 1):
                        active.drop(direction, channel_data(self.RTP))
                self.assertEqual(active.evidence()["rtp_dropped"], [loss, loss])
                self.assertEqual(waiting.snapshot(), ((0, 0), (0, 0)))
                with self.assertRaises(AssertionError):
                    waiting.evidence()
                for _ in range(200):
                    for direction in (0, 1):
                        waiting.drop(direction, channel_data(self.RTP))
                self.assertEqual(waiting.evidence()["rtp_dropped"], [loss * 2, loss * 2])
                self.assertEqual(active.snapshot(), ((100, 100), (loss, loss)))
                self.assertEqual(waiting.evidence()["added_rtt_ms"], rtt)
        for invalid in ((0, 100), (5, 0), (7, 180)):
            with self.assertRaises(ValueError):
                standby_udp_links(*invalid)

    def test_two_live_udp_allocations_have_separate_bidirectional_loss_evidence(self):
        packet = channel_data(self.RTP)
        for loss, rtt in ((3, 100), (5, 180)):
            with self.subTest(loss=loss, rtt=rtt), contextlib.ExitStack() as stack:
                profiles = standby_udp_links(loss, rtt)
                endpoints = []
                for n in (0, 1):
                    relay = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    for endpoint in (relay, client):
                        endpoint.bind(("127.0.0.1", 0))
                        endpoint.settimeout(2)
                    port = stack.enter_context(udp_test_link(relay.getsockname()[1], profiles[n]))
                    endpoints.append((relay, client, port))
                for n, (relay, client, port) in enumerate(endpoints):
                    other = profiles[1 - n].snapshot()
                    for _ in range(100):
                        client.sendto(packet, ("127.0.0.1", port))
                    peers = [relay.recvfrom(1024) for _ in range(100 - loss)]
                    self.assertTrue(all(body == packet and peer == peers[0][1] for body, peer in peers))
                    for _ in range(100):
                        relay.sendto(packet, peers[0][1])
                    replies = [client.recvfrom(1024) for _ in range(100 - loss)]
                    self.assertTrue(all(body == packet and peer[1] == port for body, peer in replies))
                    self.assertEqual(profiles[n].snapshot(), ((100, 100), (loss, loss)))
                    self.assertEqual(profiles[1 - n].snapshot(), other)

    def test_payload_accounting_exposes_loss_aliasing_without_changing_loss_schedule(self):
        link = UdpMediaImpairment(5, 180)
        video_pt = bytes([0x80, 0x80 | 96]) + bytes(12)
        for n in range(100):
            for direction in (0, 1):
                # 5% link loss can hit only the same interleaved media type.
                packet = self.RTP if (n + 1) % 20 == 10 else video_pt
                link.drop(direction, channel_data(packet))
                self.assertFalse(link.drop(direction, channel_data(self.RTCP)))
        self.assertEqual(link.snapshot(), ((100, 100), (5, 5)))
        self.assertEqual(link.effective_loss_by_payload(), [
            {111: {"seen": 5, "dropped": 5}, 96: {"seen": 95, "dropped": 0}},
            {111: {"seen": 5, "dropped": 0}, 96: {"seen": 95, "dropped": 5}},
        ])
        before = link.snapshot_by_payload()
        self.assertEqual(link.effective_loss_by_payload(before), [{}, {}])
        link.drop(0, data_indication(self.RTP))
        self.assertEqual(link.effective_loss_by_payload(before), [{111: {"seen": 1, "dropped": 0}}, {}])

    def test_loopback_link_delays_both_directions_without_merging_datagrams(self):
        profile = UdpMediaImpairment(5, 40)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay, socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM) as client:
            relay.bind(("127.0.0.1", 0))
            client.bind(("127.0.0.1", 0))
            relay.settimeout(2)
            client.settimeout(2)
            with udp_test_link(relay.getsockname()[1], profile) as port:
                started = time.monotonic()
                client.sendto(self.STUN, ("127.0.0.1", port))
                client.sendto(self.STUN + b"other", ("127.0.0.1", port))
                first, address = relay.recvfrom(1024)
                second, again = relay.recvfrom(1024)
                self.assertEqual(address, again)
                self.assertEqual((first, second), (self.STUN, self.STUN + b"other"))
                relay.sendto(second, again)
                returned, source = client.recvfrom(1024)
                self.assertEqual(returned, second)
                self.assertEqual(source, ("127.0.0.1", port))
                self.assertGreaterEqual(time.monotonic() - started, .038)

    def test_retired_udp_allocation_discards_queued_packets_and_replacement_delivers(self):
        class ObservedImpairment(UdpMediaImpairment):
            def __init__(self):
                super().__init__(5, 180)
                self.admitted = threading.Event()

            def drop(self, direction, payload):
                result = super().drop(direction, payload)
                self.admitted.set()
                return result

        profile = ObservedImpairment()
        # A long deterministic delay keeps a packet pending until explicit
        # retirement. The old allocation must not deliver it to the relay.
        profile.delay = 2
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay, socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM) as client:
            relay.bind(("127.0.0.1", 0))
            client.bind(("127.0.0.1", 0))
            relay.settimeout(.2)
            with udp_test_link(relay.getsockname()[1], profile) as old:
                client.sendto(self.STUN, ("127.0.0.1", old))
                self.assertTrue(profile.admitted.wait(1))
            with self.assertRaises(socket.timeout):
                relay.recvfrom(1024)
            profile.delay = .02
            profile.admitted.clear()
            with udp_test_link(relay.getsockname()[1], profile) as new:
                client.sendto(self.STUN + b"replacement", ("127.0.0.1", new))
                relay.settimeout(2)
                self.assertEqual(relay.recvfrom(1024)[0], self.STUN + b"replacement")

    def test_active_udp_link_socket_error_is_not_treated_as_retirement(self):
        workers = []
        real_thread = threading.Thread

        def capture_thread(*args, **kwargs):
            worker = real_thread(*args, **kwargs)
            workers.append(worker)
            return worker

        with patch("tools.rtp_turn_handover.threading.Thread", side_effect=capture_thread), \
                patch("tools.rtp_turn_handover.select.select", side_effect=OSError("active fixture socket failed")):
            with self.assertRaisesRegex(RuntimeError, "active fixture socket failed"):
                with udp_test_link(9, UdpMediaImpairment(5, 40)):
                    self.assertEqual(len(workers), 1)
                    workers[0].join(2)
                    self.assertFalse(workers[0].is_alive())

    def test_receiver_delta_rejects_counter_rotation_reset_and_missing_proof(self):
        row = dict(audioCounterGeneration=2, audioTotalSamples=1000,
                   audioConcealedSamples=20, audioSilentSamples=10)
        newer = row | dict(audioTotalSamples=2000, audioConcealedSamples=70, audioSilentSamples=35)
        self.assertEqual(receive_concealment(row, newer), dict(
            total_samples=1000, active_concealed_samples=25, active_concealed_fraction=.025))
        for bad in (dict(audioCounterGeneration=3), dict(audioTotalSamples=500),
                    dict(audioSilentSamples=71), dict(audioSilentSamples=None)):
            self.assertIsNone(receive_concealment(row, newer | bad))


class HandoverTransportTests(unittest.TestCase):
    def test_short_udp_uses_hard_loss_without_tcp_shim(self):
        default = dict(hold=0, silent=False, rtt_ms=0, passive=False, repeat=False)
        self.assertEqual(handover_changes("udp", **default), [(0,)])
        self.assertEqual(handover_changes("tcp", **default), [(0,), (1,), (0, 1)])
        self.assertEqual(handover_changes("tcp", **(default | {"silent": True, "repeat": True})), [(0,), (0,)])
        for field in default:
            with self.subTest(field=field), self.assertRaises(ValueError):
                handover_changes("udp", **(default | {field: 1}))
        with self.assertRaises(ValueError):
            handover_changes("unsupported", **default)

    def test_tls_switches_only_the_affected_browser_to_udp_and_back(self):
        default = dict(hold=0, silent=False, rtt_ms=0, passive=False, repeat=False)
        self.assertEqual(handover_changes("tls", **default), [(0,), (0,)])
        self.assertEqual(browser_relay_protocols("tls", 3), ["tls", "udp", "tls"])
        self.assertEqual(browser_relay_protocols("tls", 1), ["tls"])
        self.assertEqual(browser_turn_url(1234, "tls"), "turns:127.0.0.1:1234?transport=tcp")
        self.assertEqual(browser_turn_url(1234, "udp"), "turn:127.0.0.1:1234?transport=udp")
        with self.assertRaises(ValueError):
            handover_changes("tls", **(default | {"silent": True}))


class ReceiptDispatchTests(unittest.TestCase):
    def test_exact_v6_both_paths_and_fresh_receipt(self):
        current = dict(version=6, age_ms=200)
        assert_current_receipt_dispatch([current, current], expected_version=6)
        for bad in ([current], [current, current | dict(version=4)],
                    [current, current | dict(version=5)], [current, current | dict(version=7)],
                    [current, current | dict(age_ms=1501)],
                    [current, current | dict(age_ms=True)], [current, current | dict(age_ms=-1)]):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                assert_current_receipt_dispatch(bad, expected_version=6)

    def test_exact_modern_v7_oracle_matches_observed_same_build_delivery(self):
        # The six real media-complete profiles in job 159416987446 were
        # rejected solely by the old hardcoded V6 version check. These
        # are the actual two final receipt ages; no camera/voice result
        # is reclassified by this isolated oracle test.
        for ages in ((102, 176), (664, 322), (29, 652), (386, 574), (576, 426), (74, 611)):
            proof = [dict(version=7, lane="audio", age_ms=age) for age in ages]
            with self.subTest(ages=ages):
                assert_current_receipt_dispatch(proof, expected_version=7)
                with self.assertRaises(AssertionError):
                    assert_current_receipt_dispatch(proof, expected_version=6)

    def test_modern_rejects_missing_stale_wrong_lane_or_version(self):
        current = dict(version=7, lane="audio", age_ms=200)
        assert_current_receipt_dispatch([current, current], expected_version=7)
        for bad in ([current], [current, current, current],
                    [current, current | dict(version=6)], [current, current | dict(version=8)],
                    [current, current | dict(version=None)],
                    [current, current | dict(lane="legacy")], [current, current | dict(lane=None)],
                    [current, dict(version=7, age_ms=200)], [current, current | dict(age_ms=1501)],
                    [current, current | dict(age_ms=True)], [current, current | dict(age_ms=-1)],
                    [current, current | dict(age_ms=float("nan"))]):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                assert_current_receipt_dispatch(bad, expected_version=7)

    def test_current_v8_exact_negotiation_is_not_a_legacy_fallback(self):
        # Actual 93f984b: twelve media-complete profiles negotiated V8 on
        # both audio lanes, then were rejected by the old V7-only oracle.
        # Pin the V8 oracle explicitly; the modern fixture is V9.
        for ages in ((568,670),(45,722),(348,281),(501,352),
                     (394,741),(334,436),(385,480),(491,93),
                     (368,240),(639,296),(510,452),(562,503)):
            proof = [dict(version=8,lane="audio",age_ms=age) for age in ages]
            assert_current_receipt_dispatch(proof, expected_version=8)
            for field in (dict(version=7),dict(version=9),dict(lane="legacy"),dict(age_ms=1501)):
                with self.subTest(ages=ages,field=field), self.assertRaises(AssertionError):
                    assert_current_receipt_dispatch([proof[0],proof[1] | field], expected_version=8)

    def test_current_v9_exact_negotiation_is_not_a_legacy_fallback(self):
        # TWCC UCRRTP09 handover proofs delivered V9 on both audio lanes
        # and were rejected by the V8-only oracle. The receipt contract is
        # now explicitly V9, never >= or fallback.
        for ages in ((61,634),(422,320),(165,221),(365,672)):
            proof = [dict(version=9,lane="audio",age_ms=age) for age in ages]
            assert_current_receipt_dispatch(proof)
            for field in (dict(version=8),dict(version=7),dict(lane="legacy"),dict(age_ms=1501)):
                with self.subTest(ages=ages,field=field), self.assertRaises(AssertionError):
                    assert_current_receipt_dispatch([proof[0],proof[1] | field])


class TransitionStageTests(unittest.TestCase):
    def test_successful_recovery_keeps_interruption_without_foreign_counters(self):
        rows = [dict(t=100 * i, path=int(i >= 5), attempt=int(i > 0),
                     cap=0 if 2 <= i <= 6 else 24000, sent=i, decoded=i, keyEncoded=1,
                     senderKey="private-id", receiverKey="before" if i <= 7 else "after",
                     admission={"recovery": {"arbiter": {"baseVeto": "local-speech"}}})
                for i in range(10)]
        stages = transition_stages({"samples": rows}, 1)
        self.assertEqual([x["ms"] for x in stages], [0, 300, 500, 800])
        self.assertEqual([x["cap"] for x in stages], [24000, 0, 0, 24000])
        self.assertEqual([x["sent"] for x in stages], [None, 3, None, 3])
        self.assertIsNone(stages[-1]["decoded"])
        self.assertEqual(stages[-1]["key_sent"], 0)
        self.assertEqual(stages[1]["veto"], "local-speech")
        self.assertNotIn("private-id", json.dumps(stages))

    def test_current_wait_is_distinct_from_the_previous_camera_veto(self):
        recovery = dict(wait="readiness", tcpFloorReturn=False, readyMs=1000, repairAgeMs=1500, repairOnSampledPair=True,
                        pairChanged=False, cleanReportStreak=2, arbiter={"baseVeto": "route-owner"},
                        publisherMotion={"ageMs": 80}, mergedAudioReport={"ageMs": 230})
        sample = dict(t=42, attempt=1, path=1, cap=0, ready=True,
                      admission=dict(recovery=recovery, pair="succeeded", bufferMs=53))
        stage, = transition_stages({"samples": [sample]}, 1)
        self.assertIs(stage["tcp_return"], False)
        self.assertEqual((stage["veto"], stage["wait"], stage["ready_ms"]), ("route-owner", "readiness", 1000))
        self.assertEqual((stage["pair"], stage["switched"], stage["repaired"]), ("succeeded", False, True))
        self.assertEqual((stage["repair_ms"], stage["clean"], stage["jb"]), (1500, 2, 53))
        self.assertEqual((stage["pm_age"], stage["raw_age"]), (80, 230))

    def test_missing_measurements_are_unknown(self):
        rows = [dict(t=i, attempt=1, path=1, sent=0, senderKey="x") for i in (0, 270, 400)]
        group, = transition_stages({"samples": rows}, 1)
        self.assertIsNone(group["sent"])
        self.assertIsNone(group["key_decoded"])
        self.assertEqual(transition_stages({"samples": rows}, 2), [])


class SampleHistoryTests(unittest.TestCase):
    def test_batches_preserve_full_evidence_and_reject_gaps(self):
        series = samples()
        history = SampleHistory()

        def poll(end):
            def evaluate(_, cursor):
                return {"cursor": end, "samples": series[cursor:end], **{k: series[min(end, len(series))-1][k] for k in ("t", "path", "attempt")}}
            return history.poll(type("Page", (), {"evaluate": staticmethod(evaluate)})())

        first = poll(4)
        with self.assertRaisesRegex(AssertionError, "discontinuity"):
            poll(4)  # a fresh reader must wait for actual new producer evidence
        last = poll(len(series))
        self.assertEqual(first["samples"], series[:4])
        self.assertEqual(last["samples"], series)
        self.assertEqual(confirmed([last], 1), [continuity(series, 1, 2)])
        with self.assertRaisesRegex(AssertionError, "discontinuity"):
            poll(len(series) + 1)

    def test_snapshot_and_last_retained_row_must_be_the_same_measurement(self):
        history = SampleHistory()
        sample = samples()[0]
        for key in ("t", "attempt", "path"):
            def evaluate(_, cursor):
                return {"cursor": 1, "samples": [sample], **{k: sample[k] for k in ("t", "path", "attempt")}, key: sample[key] + 1}
            with self.assertRaisesRegex(AssertionError, "discontinuity"):
                history.poll(type("Page", (), {"evaluate": staticmethod(evaluate)})())

    def test_actual_late_369ms_observation_never_becomes_a_pass(self):
        rows = samples()
        rows[-1].update(t=rows[-2]["t"] + 369,
                        sampling={"statsMs": 310.0, "collectMs": 311.0, "schedulerLateMs": 28.0})
        self.assertIsNone(continuity(rows, 1, 2))
        self.assertIsNone(observed_transition_gaps({"samples": rows}, 1))
        trace = camera_stage_trace(dict(t=rows[-1]["t"], path=2, samples=rows), 1)
        self.assertEqual(trace[-1]["interval_ms"], 369)
        self.assertIsNone(trace[-1]["camera"])
        self.assertEqual(trace[-1]["sampling"], rows[-1]["sampling"])

    def test_sampling_delay_still_breaks_proof(self):
        series = samples()
        series[-1]["t"] = series[-2]["t"] + 268
        self.assertIsNone(continuity(series, 1, 2))


class HandoverContinuityTests(unittest.TestCase):
    def test_sustained_output_but_not_bursts_or_flat_counters(self):
        for kind, expected in (("steady", True), ("bursty", False), ("flat", False)):
            with self.subTest(kind=kind):
                result = continuity(samples(kind), 1, 2)
                self.assertEqual(result["passed"], expected)
                if not expected:
                    self.assertGreater(result["audio_gap_ms"], 350)
                    self.assertGreater(result["camera_gap_ms"], 500)

    def test_both_directions_and_each_stream_are_required(self):
        sound = [dict(row, camera=0) for row in samples()]
        picture = [dict(row, played=0, energy=0, openedAudio=0) for row in samples()]
        for data in (sound, picture, []):
            result = confirmed([{"samples": samples(), "path": 2}, {"samples": data, "path": 2}], 1)
            self.assertFalse(all_continuous(result))
        self.assertTrue(all_continuous(confirmed([{"samples": samples(), "path": 2}] * 2, 1)))

    def test_stale_attempt_pair_missing_telemetry_and_counter_reset(self):
        for row in ({"attempt": 0}, {"path": 3}, {"ready": False}, {"camera": None},
                    {"t": 300}, {"played": 0}):
            broken = samples()
            broken[7].update(row)
            self.assertIsNone(continuity(broken, 1, 2))
        self.assertIsNone(continuity(samples(attempt=0), 1, 2))
        self.assertIsNone(continuity(samples(path=1), 1, 2))

    def test_transition_pause_is_measured_for_each_stream_and_gap_is_unknown(self):
        rows = [dict(row, camera=0) for row in samples()]
        measured = observed_transition_gaps({"samples": rows}, 1)
        self.assertEqual(measured["observed_audio_gap_ms"], 100)
        self.assertEqual(measured["observed_camera_gap_ms"], 1200)
        self.assertIsNone(observed_transition_gaps({"samples": rows[:3] + rows[6:]}, 1))

    def test_physical_audio_generation_change_cannot_fake_playout_progress(self):
        rows = [dict(row, audioGeneration=1) for row in samples()]
        # A new receiver starts with independently larger counters; that
        # discontinuity is not a real playout interval on either receiver.
        for row in rows[3:9]:
            row.update(audioGeneration=2, played=1000000, energy=100.0)
        for row in rows[9:]:
            row.update(audioGeneration=2, played=1000000+48*row["t"], energy=100+row["t"]/1000)
        measured = observed_transition_gaps({"samples": rows}, 1)
        self.assertEqual(measured["observed_audio_gap_ms"], 700)

    def test_late_catch_up_does_not_hide_a_gap(self):
        rows = samples()
        for row in rows[3:9]:
            row.update(played=rows[2]["played"], energy=rows[2]["energy"], openedAudio=rows[2]["openedAudio"])
        result = continuity(rows, 1, 2)
        self.assertFalse(result["passed"])
        self.assertGreater(result["audio_gap_ms"], 350)
        self.assertLessEqual(result["camera_gap_ms"], 500)


class IndependentHttpsAndRtpTests(unittest.TestCase):
    def setUp(self):
        row = dict(ready=True, path=2, verified=0, openedAudio=100, openedVideo=80, painted=70)
        self.before = [dict(row), dict(row)]
        self.progress = [dict(row, openedAudio=147, painted=85), dict(row, openedAudio=149, painted=84)]

    def test_https_only_outage_requires_both_media_directions_and_the_same_route(self):
        assert_media_during_https_fault(self.before, self.progress)
        for changes in ({"openedAudio": 100}, {"painted": 70}, {"path": 3}, {"verified": 1}, {"ready": False}):
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                assert_media_during_https_fault(self.before, [self.progress[0], self.progress[1] | changes])
        with self.assertRaises(AssertionError):
            assert_media_during_https_fault(self.before, self.progress[:1])

    def test_rtp_only_outage_does_not_count_an_ice_label_or_audio_buffer_as_evidence(self):
        stalled = [row | {"ready": False, "played": 100999} for row in self.before]
        assert_media_blocked_while_https_live(self.before, stalled)
        for delta in [{"openedAudio": 101}, {"openedVideo": 81}]:
            with self.subTest(delta=delta), self.assertRaises(AssertionError):
                assert_media_blocked_while_https_live(self.before, [stalled[0], stalled[1] | delta])

    def test_https_expected_status_must_be_observed_on_both_clients(self):
        from unittest.mock import Mock
        pages = [Mock(), Mock()]
        pages[0].evaluate.return_value = 204
        pages[1].evaluate.return_value = 503
        with self.assertRaises(AssertionError):
            assert_https_code(pages, 204)
        pages[1].evaluate.return_value = 204
        assert_https_code(pages, 204)


class RecoveryPhaseBoundsTests(unittest.TestCase):
    def setUp(self):
        self.markers = dict(fault_begin=[1000,2000],fault_end=[1010,2010],
                            access_begin=[1000,2000],access_end=[1010,2010],
                            notify_begin=[1170,2170],notify_end=[1180,2180])
        self.state = dict(baseline=[dict(t=1300,attempt=1,path=2,audioCounterGeneration=1),
                                    dict(t=2300,attempt=1,path=2,audioCounterGeneration=1)],
                          audio_ms=[100,100],video_ms=[200,200])
        self.rows=[]
        for base in (1000,2000):
            samples=[dict(t=base+x,attempt=1,path=2,audioGeneration=1,receiverKey="private",
                          ready=True,played=j,energy=j,openedAudio=j,camera=j,decoded=j,openedVideo=j)
                     for j,x in enumerate((300,400,500))]
            self.rows.append(dict(t=base+500,samples=samples))

    def result(self):
        from tools.rtp_turn_handover import recovery_phase_bounds
        return recovery_phase_bounds(self.markers,self.state,self.rows,1,[0],[1,2])

    def test_bounds_are_per_browser_not_cross_clock_and_privacy_safe(self):
        result=self.result()
        for row in result["directions"]:
            self.assertEqual(row["authenticated_playout_observation_ms"],[390,400])
            self.assertEqual(row["authenticated_render_observation_ms"],[490,500])
            self.assertEqual(row["notification_ms"],[160,180])
            self.assertEqual(row["continuity_confirmation_ms"],[490,500])
        self.assertNotIn("private",json.dumps(result))
        self.assertEqual(result["route_frame_provenance"],"not_established")

    def test_no_proof_for_changed_receiver_generation_or_poll_gap(self):
        for key,value in (("receiverKey","other"),("audioGeneration",2),("ready",False),
                          ("t",1300),("attempt",2),("path",3)):
            original=self.rows[0]["samples"][1][key]
            self.rows[0]["samples"][1][key]=value
            self.assertIsNone(self.result(),key)
            self.rows[0]["samples"][1][key]=original

    def test_unchanged_route_and_pre_access_progress_do_not_count(self):
        from tools.rtp_turn_handover import recovery_phase_bounds
        self.assertIsNone(recovery_phase_bounds(self.markers,self.state,self.rows,1,[0],[2,2]))
        self.markers["access_end"]=[1350,2350]
        self.assertIsNone(self.result())

    def test_explicit_release_has_its_own_clock_but_configured_alternate_does_not(self):
        for row in self.result()["directions"]:
            self.assertIsNone(row["playout_since_fixture_release_ms"])
            self.assertIsNone(row["render_since_fixture_release_ms"])
        self.markers.update(explicit_release=True,access_begin=[1200,2200],access_end=[1210,2210])
        for row in self.result()["directions"]:
            self.assertEqual(row["playout_since_fixture_release_ms"],[190,200])
            self.assertEqual(row["render_since_fixture_release_ms"],[290,300])

    def test_parser_rejects_relabelled_provenance_and_reversed_bounds(self):
        from tools.rtp_qoe_evidence import RECOVERY_PHASES, _recovery_phase_metrics
        result=self.result()
        def parse():
            line="recovery_phase_bounds="+json.dumps(result)
            return _recovery_phase_metrics(line,RECOVERY_PHASES.search(line))
        self.assertEqual(parse(),result)
        result["route_frame_provenance"]="proven"
        with self.assertRaises(ValueError):
            parse()
        result["route_frame_provenance"]="not_established"
        result["directions"][0]["verified_route_ms"]=[400,200]
        with self.assertRaises(ValueError):
            parse()


if __name__ == "__main__":
    unittest.main()
