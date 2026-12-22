#!/usr/bin/env python3
"""Only measured two-device user journeys can pass real-call quality."""
import hashlib
import importlib.util
import json
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path
from datetime import datetime, timedelta, timezone
from copy import deepcopy
from unittest import TestCase, main

FILE = Path(__file__).with_name("check_first_party_real_call_evidence.py")
spec = importlib.util.spec_from_file_location("ucr_real_call_evidence", FILE)
assert spec and spec.loader
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def fixture(elapsed=6, stall=75, audio=True, first_video_delay=1):
    events = [
        {"time": "2026-11-18T09:00:00.000Z", "safe": "Join requested"},
        {"time": "2026-11-18T09:00:02.000Z", "safe": "MLS admission ready"},
        {"time": f"2026-11-18T09:00:{elapsed:02d}.000Z",
         "safe": "Endpoint E2EE transport active"},
        {"time": f"2026-11-18T09:00:{elapsed + first_video_delay:02d}.000Z",
         "safe": "First authenticated video rendered"},
    ]
    first = datetime(2026, 11, 18, 9, 0, elapsed + first_video_delay,
                     tzinfo=timezone.utc)
    # The fixture asserts seven seconds of uninterrupted foreground rendering
    # and captures the report 75 ms after the latest real frame.
    first_ms = int(first.timestamp() * 1000)
    last_ms = first_ms + 7000
    return {
        "schema": "ucr-local-diagnostics-v1", "page": "conference",
        "capturedAt": (first + timedelta(milliseconds=7075)).isoformat(),
        "authorization": {"sessionActive": True, "mediaActive": True},
        "crypto": {"adapterReady": True, "transportOpen": True},
        "ice": {"connectionState": "connected"},
        "localMediaPolicy": {"acceptedCallMedia": "video"},
        "videoFrames": {"rendered": 120, "renderStallMs": stall,
                        "firstRenderedAt": first_ms, "lastRenderedAt": last_ms},
        "videoVisibility": {"hiddenTotalMs": 0},
        "audioFrames": {"received": 350 if audio else 0,
                        "scheduled": 345 if audio else 0, "dropped": 1},
        "audioPlayback": "running",
        "mediaFailure": {"category": None, "stopped": False},
        "recentEvents": events,
    }


class RealCallEvidenceTest(TestCase):
    @staticmethod
    def native_fixture():
        a = fixture()
        a["mediaTransport"] = "native-e2ee-rtp"
        a["audioFrames"] = {"received": 0, "scheduled": 0, "dropped": 0}
        a["firstEvents"], a["recentEvents"] = a["recentEvents"], []
        a["audioPath"] = {"playback": {"rtpElement": {
            "paused": False, "muted": False, "volume": 1,
            "trackState": "live", "trackMuted": False}}}
        end = a["videoFrames"]["lastRenderedAt"]
        a["nativeRtpHealth"] = {"recovery": {"videoState": "flowing"}, "audio": {"playout": {
            "startedAt": end - 8000, "endedAt": end,
            "authenticatedFrames": 395, "authenticatedMs": 7900, "emittedSamples": 380000,
            "concealedSamples": 500, "lastPlayoutAt": end}, "freshPlayout": True, "maxGapMs": 0}}
        a["recoveryTotals"] = {"maxAudioPlayoutGapMs": 1000, "maxVideoRenderGapMs": 90}
        return a

    def test_private_route_requires_selected_relay(self):
        a = self.native_fixture()
        a["ice"].update(privacyMode="private", iceTransportPolicy="relay",
                        localCandidateType="relay", observedPolicy="relay",
                        selectedAt=a["videoFrames"]["lastRenderedAt"], relayEvidence="relay")
        a["recoveryTotals"].update(relaySamples=12, unverifiedRelaySamples=0)
        a["nativeRtpHealth"]["path"] = {"localType": "relay"}
        gate.inspect(a, "private")
        for key, value in [("localCandidateType", "host"), ("localCandidateType", None),
                           ("localCandidateType", "prflx"), ("observedPolicy", None),
                           ("relayEvidence", "turn-reported"), ("selectedAt", None),
                           ("selectedAt", a["ice"]["selectedAt"] - 3000),
                           ("selectedAt", a["ice"]["selectedAt"] + 1000),
                           ("iceTransportPolicy", "all")]:
            bad = deepcopy(a)
            bad["ice"][key] = value
            with self.assertRaisesRegex(gate.EvidenceError, "relay-only"):
                gate.inspect(bad, key)
        for key, value in [("unverifiedRelaySamples", 1), ("unverifiedRelaySamples", False),
                           ("unverifiedRelaySamples", None), ("relaySamples", True),
                           ("relaySamples", 0)]:
            bad = deepcopy(a)
            bad["recoveryTotals"][key] = value
            with self.assertRaisesRegex(gate.EvidenceError, "relay-only"):
                gate.inspect(bad, key)
        a["nativeRtpHealth"]["path"]["localType"] = "prflx"
        with self.assertRaisesRegex(gate.EvidenceError, "relay-only"):
            gate.inspect(a, "conflict")

    def test_native_average_fps_does_not_hide_an_earlier_freeze(self):
        for gap in (None, True, -1, 501, 3500):
            report = self.native_fixture()
            report["recoveryTotals"]["maxVideoRenderGapMs"] = gap
            with self.assertRaisesRegex(gate.EvidenceError, "render gap"):
                gate.inspect(report, "recovered")

    def test_native_output_must_be_fresh_without_an_earlier_outage(self):
        a = self.native_fixture()
        current = a["nativeRtpHealth"]["audio"]
        gate.inspect(a, "current")
        for record, key, bad in [(current, "freshPlayout", False),
                                 (current, "maxGapMs", 8000),
                                 (a["recoveryTotals"], "maxAudioPlayoutGapMs", 8000)]:
            old = record[key]
            record[key] = bad
            with self.assertRaises(gate.EvidenceError):
                gate.inspect(a, key)
            del record[key]
            with self.assertRaises(gate.EvidenceError):
                gate.inspect(a, key)
            record[key] = old

    def test_native_opus_requires_real_playout_after_event_tail_rotates(self):
        a = self.native_fixture()
        result = gate.inspect(a, "native")
        self.assertEqual(result["received_audio_frames"], 395)
        self.assertNotIn("scheduled_audio_fps", result)
        for key, value in [("emittedSamples", 4800), ("concealedSamples", 50000),
                           ("lastPlayoutAt", 1), ("authenticatedFrames", 5)]:
            bad = deepcopy(a)
            bad["nativeRtpHealth"]["audio"]["playout"][key] = value
            with self.assertRaises(gate.EvidenceError):
                gate.inspect(bad, key)
        a["audioPath"]["playback"]["rtpElement"]["paused"] = True
        with self.assertRaisesRegex(gate.EvidenceError, "inactive RTP"):
            gate.inspect(a, "native")

    def test_recovered_peer_has_a_matching_audio_window_and_variable_packet_duration(self):
        for packets in (100, 150, 300, 225):
            with self.subTest(packets=packets):
                a = self.native_fixture()
                w = a["nativeRtpHealth"]["audio"]["playout"]
                w.update(startedAt=w["endedAt"] - 6000, emittedSamples=288000,
                         authenticatedFrames=packets, authenticatedMs=6000)
                result = gate.inspect(a, "recovered")
                self.assertEqual(result["audio_observation_ms"], 6000)
                self.assertEqual(result["authenticated_audio_fps"], round(packets / 6, 2))
                w.update(authenticatedFrames=80, authenticatedMs=4800)
                with self.assertRaisesRegex(gate.EvidenceError, "duration"):
                    gate.inspect(a, "missing")

    def test_native_audio_window_cannot_be_short_stale_or_before_join(self):
        a = self.native_fixture()
        w = a["nativeRtpHealth"]["audio"]["playout"]
        end = w["endedAt"]
        for start, stop in [(end-4999, end), (end-8000, end-2000),
                            (end-20000, end), (end-8000, end+200)]:
            w.update(startedAt=start, endedAt=stop)
            with self.assertRaisesRegex(gate.EvidenceError, "observation"):
                gate.inspect(a, "window")

    def test_new_join_cannot_reuse_previous_timing(self):
        a = fixture()
        a["firstEvents"] = a["recentEvents"]
        a["recentEvents"] = [a["firstEvents"][0]]
        with self.assertRaisesRegex(gate.EvidenceError, "timing evidence missing"):
            gate.inspect(a, "rejoin")

    def test_proven_call_with_measured_end_to_end_latency(self):
        r = gate.quality_gate(fixture(), fixture(), 130, 220)
        self.assertEqual(r["quality_gate"], "pass")

    def test_only_two_video_frames_never_prove_a_real_video_call(self):
        a = fixture()
        a["videoFrames"]["rendered"] = 2
        with self.assertRaisesRegex(gate.EvidenceError, "rendered video"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_thirty_frames_over_thirty_seconds_are_not_continuous_video(self):
        a = fixture()
        a["videoFrames"]["rendered"] = 30
        a["videoFrames"]["lastRenderedAt"] = a["videoFrames"]["firstRenderedAt"] + 30000
        a["capturedAt"] = datetime.fromtimestamp(
            (a["videoFrames"]["lastRenderedAt"] + 75) / 1000,
            timezone.utc).isoformat()
        with self.assertRaisesRegex(gate.EvidenceError, "rendered video"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_short_one_frame_success_is_not_enough(self):
        a = fixture()
        a["videoFrames"]["lastRenderedAt"] = a["videoFrames"]["firstRenderedAt"] + 1000
        with self.assertRaisesRegex(gate.EvidenceError, "insufficient sustained"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_hidden_tab_cannot_supply_sustained_video_proof(self):
        a = fixture()
        a["videoVisibility"]["hiddenTotalMs"] = 39000
        with self.assertRaisesRegex(gate.EvidenceError, "hidden"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_pre_disconnect_snapshot_must_be_recent_and_authenticated(self):
        original = fixture()
        post = {"authorization": {"sessionActive": False},
                "capturedAt": (datetime.fromisoformat(original["capturedAt"]) +
                               timedelta(seconds=3)).isoformat(),
                "preDisconnect": deepcopy(original)}
        self.assertEqual(gate.quality_gate(post, fixture(), 90, 120)["quality_gate"], "pass")
        post["capturedAt"] = (datetime.fromisoformat(original["capturedAt"]) +
                              timedelta(seconds=180)).isoformat()
        with self.assertRaisesRegex(gate.EvidenceError, "snapshot stale"):
            gate.quality_gate(post, fixture(), 90, 120)

    def test_missing_first_render_evidence_is_blocked(self):
        a = fixture()
        a["recentEvents"] = [e for e in a["recentEvents"]
                             if e["safe"] != "First authenticated video rendered"]
        with self.assertRaisesRegex(gate.EvidenceError, "first authenticated video render"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_slow_first_video_is_blocked_even_if_e2ee_is_fast(self):
        with self.assertRaisesRegex(gate.EvidenceError, "first video"):
            gate.quality_gate(fixture(first_video_delay=4), fixture(), 90, 120)

    def test_slow_join_to_first_frame_is_blocked(self):
        with self.assertRaisesRegex(gate.EvidenceError, "Join→first video"):
            gate.quality_gate(fixture(elapsed=8), fixture(), 90, 120)

    def test_authorized_video_before_async_e2ee_status_marker_is_valid(self):
        a = fixture(elapsed=6, first_video_delay=-1)
        r = gate.quality_gate(a, fixture(), 90, 120)
        self.assertEqual(r["device_a"]["e2ee_to_first_video_seconds"], -1.0)

    def test_missing_real_audio_video_lag_is_blocked(self):
        with self.assertRaisesRegex(gate.EvidenceError, "independent synchronized"):
            gate.quality_gate(fixture(), fixture(), None, None)

    def test_long_initial_connection_is_blocked(self):
        with self.assertRaisesRegex(gate.EvidenceError, "Join→(?:first video|E2EE)"):
            gate.quality_gate(fixture(26), fixture(), 90, 120)

    def test_audio_without_playback_is_blocked(self):
        with self.assertRaisesRegex(gate.EvidenceError, "remote audio"):
            gate.quality_gate(fixture(audio=False), fixture(), 90, 120)

    def test_audio_that_only_schedules_a_few_packets_is_not_continuous(self):
        a = fixture()
        a["audioFrames"]["scheduled"] = 9
        with self.assertRaisesRegex(gate.EvidenceError, "scheduled audio"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_audio_high_dropout_is_blocked(self):
        a = fixture()
        a["audioFrames"]["dropped"] = 50
        with self.assertRaisesRegex(gate.EvidenceError, "audio drop fraction"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_inactive_audio_context_cannot_pass(self):
        a = fixture()
        a["audioPlayback"] = "suspended"
        with self.assertRaisesRegex(gate.EvidenceError, "audio playback"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_visible_video_stall_is_blocked(self):
        with self.assertRaisesRegex(gate.EvidenceError, "video stall"):
            gate.quality_gate(fixture(stall=2800), fixture(), 90, 120)

    def test_mls_and_ice_connected_do_not_override_media_failure(self):
        a = fixture()
        a["mediaFailure"]["category"] = "MEDIA_CODEC_PRODUCER_FAILURE"
        with self.assertRaisesRegex(gate.EvidenceError, "media failure"):
            gate.quality_gate(a, fixture(), 90, 120)

    def test_one_way_latency_not_synthesized_from_playout_queue(self):
        with self.assertRaisesRegex(gate.EvidenceError, "one-way audio"):
            gate.quality_gate(fixture(), fixture(), 3000, 120)

    def test_missing_timing_is_blocked(self):
        a = fixture()
        a["recentEvents"] = []
        with self.assertRaisesRegex(gate.EvidenceError, "timing evidence missing"):
            gate.quality_gate(a, fixture(), 90, 120)


class HandoverSeriesTest(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def trial(self, index, mode="recovered"):
        marker = f"stand-{index}"
        row = dict(marker=marker, independent_session=f"session-{index}", status=mode)
        if mode != "recovered":
            return row
        row.update(path_available_ms=2000, endpoints={})
        for role in ("computer", "phone"):
            export = RealCallEvidenceTest.native_fixture()
            export["ice"].update(privacyMode="private", iceTransportPolicy="relay",
                                 localCandidateType="relay", observedPolicy="relay",
                                 selectedAt=export["videoFrames"]["lastRenderedAt"], relayEvidence="relay",
                                 relayProtocol="udp")
            export["nativeRtpHealth"]["path"] = {"localType": "relay"}
            export["recoveryTotals"].update(relaySamples=12, unverifiedRelaySamples=0)
            export["_fixture"] = f"{marker}:{role}"
            data = json.dumps(export).encode()
            name = f"{marker}-{role}.json"
            (self.root / name).write_bytes(data)
            row["endpoints"][role] = dict(
                marker=marker, role=role, device=f"fixture-{role}", diagnostics=name,
                device_clock_correction_ms=0, export_sha256=hashlib.sha256(data).hexdigest(),
                audio=dict(last_good_end_ms=1000, first_good_start_ms=2300, continuous_until_ms=3300),
                video=dict(last_good_end_ms=900, first_good_start_ms=2500, continuous_until_ms=3500),
            )
        row["stand_capture_utc"] = export["capturedAt"]
        return row

    def evaluate(self, trials, profile="restored-path"):
        return gate.handover_series(dict(schema="ucr.handover-measurements.v1", profile=profile,
            revision="ab" * 20, started=len(trials), trials=trials), self.root)

    def _bind(self, trial, revision="ab" * 20, assets="cd" * 16, role=None):
        for who, endpoint in trial["endpoints"].items():
            if role and role != who:
                continue
            path = self.root / endpoint["diagnostics"]
            data = json.loads(path.read_bytes())
            data["releaseEvidence"] = {"sourceSha":revision,"assetRevision":assets}
            blob = json.dumps(data).encode()
            path.write_bytes(blob)
            endpoint["export_sha256"] = hashlib.sha256(blob).hexdigest()

    def test_binding_detects_wrong_source_mixed_assets_and_absent_metadata(self):
        a,b = self.trial(1),self.trial(2)
        self._bind(a)
        self.assertEqual(self.evaluate([a,b])["release_binding"]["gate"],"unverified")
        self._bind(b)
        proof = self.evaluate([a,b])["release_binding"]
        self.assertEqual(proof,{"gate":"pass","bound_recovered_endpoints":4,
                                "recovered_endpoints":4,"asset_revision":"cd"*16})
        self._bind(b,revision="12"*20,role="phone")
        with self.assertRaisesRegex(gate.EvidenceError,"another source revision"):
            self.evaluate([a,b])
        self._bind(b,assets="34"*16)
        with self.assertRaisesRegex(gate.EvidenceError,"mixed source-bound assets"):
            self.evaluate([a,b])

    def test_release_binding_required_by_cli_never_uses_declared_sha_alone(self):
        trials = [self.trial(i) for i in range(100)]
        path = self.root / "series.json"
        manifest = dict(schema="ucr.handover-measurements.v1", profile="restored-path",
                        revision="ab"*20, started=len(trials), trials=trials)
        path.write_text(json.dumps(manifest))
        cmd = [sys.executable,str(FILE),"--handover-series",str(path),"--require-revision-binding"]
        result = subprocess.run(cmd,check=False,capture_output=True,text=True)
        self.assertEqual(result.returncode,1)
        self.assertEqual(json.loads(result.stdout)["release_binding"]["gate"],"unverified")
        for trial in trials:
            self._bind(trial)
        path.write_text(json.dumps(manifest))
        result = subprocess.run(cmd,check=False,capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout)["release_binding"]["bound_recovered_endpoints"],200)

    def test_short_series_reports_total_and_after_availability_but_is_insufficient(self):
        report = self.evaluate([self.trial(1)])
        self.assertEqual(report["series_gate"], "insufficient_data")
        audio = report["directions"]["received_by_phone"]["audio"]
        self.assertEqual(audio["p95_ms"], 300)
        self.assertEqual(audio["total_pause"]["p95_ms"], 1300)
        overlap = self.evaluate([self.trial(1)], "overlap")
        self.assertEqual(overlap["directions"]["received_by_phone"]["audio"]["p95_ms"], 1300)
        self.assertEqual(overlap["directions"]["received_by_phone"]["confirmed_turn_protocols"]["udp"], 1)
        with self.assertRaisesRegex(gate.EvidenceError, "TLS not observed"):
            self.evaluate([self.trial(1)], "tls-fallback")

    def test_failures_are_infinity_not_discarded(self):
        trials = [self.trial(i, "failed" if i >= 94 else "recovered") for i in range(100)]
        report = self.evaluate(trials)
        self.assertEqual(report["series_gate"], "fail")
        direction = report["directions"]["received_by_computer"]
        self.assertEqual(direction["audio"]["p95_ms"], "infinite")
        self.assertEqual(direction["in_target_fraction"], .94)
        trials[-1] = self.trial(99, "missing")
        report = self.evaluate(trials)
        self.assertEqual(report["series_gate"], "insufficient_data")
        self.assertEqual(report["outcomes"]["missing"], 1)
        self.assertEqual(report["success_fraction"], .94)
        for i in range(94, 100):
            trials[i] = self.trial(i)
        self.assertEqual(self.evaluate(trials)["series_gate"], "pass")

    def test_reliability_is_separate_from_latency_and_includes_every_started_trial(self):
        trials = [self.trial(i) for i in range(600)]
        preliminary = self.evaluate(trials[:100])
        self.assertEqual(preliminary["series_gate"], "pass")
        self.assertEqual(preliminary["success_fraction"], 1.0)
        self.assertEqual(preliminary["reliability"]["gate"], "insufficient_data")
        self.assertAlmostEqual(preliminary["reliability"]["lower_bound"], .97048695, places=7)

        report = self.evaluate(trials)
        self.assertEqual(report["reliability"]["gate"], "pass")
        self.assertGreaterEqual(report["reliability"]["lower_bound"], .995)
        self.assertEqual(report["both_directions_in_target_attempts"], 600)
        trials[-1] = self.trial(599, "failed")
        report = self.evaluate(trials)
        self.assertEqual(report["series_gate"], "pass")
        self.assertEqual(report["reliability"]["gate"], "fail")
        self.assertAlmostEqual(report["reliability"]["lower_bound"], .99211818, places=6)
        trials[-1] = self.trial(599, "missing")
        report = self.evaluate(trials)
        self.assertEqual(report["reliability"]["gate"], "insufficient_data")
        self.assertIsNone(report["reliability"]["lower_bound"])
        self.assertEqual(report["both_directions_in_target_fraction"], 599 / 600)

    def test_joint_count_requires_both_receivers_in_the_same_attempt(self):
        first, second = [self.trial(i) for i in range(2)]
        for trial, role in [(first, "phone"), (second, "computer")]:
            trial["endpoints"][role]["audio"].update(first_good_start_ms=5500, continuous_until_ms=6500)
        report = self.evaluate([first, second])
        self.assertEqual(report["directions"]["received_by_computer"]["in_target_attempts"], 1)
        self.assertEqual(report["directions"]["received_by_phone"]["in_target_attempts"], 1)
        self.assertEqual(report["both_directions_in_target_attempts"], 0)

    def paired_manifest(self, trials, revision):
        return dict(schema="ucr.handover-measurements.v1", profile="restored-path",
                    revision=revision * 40, started=len(trials), trials=trials, measurement_conditions={
                        "scenario_id": "wifi-to-lte-uplink", "trace_sha256": "c" * 64,
                        "computer": {"label": "fixture-computer", "model": "Test Desktop",
                                     "os": "Windows 11 24H2", "browser": "Chrome 150.0"},
                        "phone": {"label": "fixture-phone", "model": "Test Phone",
                                  "os": "Android 15", "browser": "Chrome 150.0"},
                    })

    def compare(self, baseline, candidate):
        return gate.compare_handover_series(baseline, self.root, candidate, self.root)

    def test_paired_cli_reports_deltas_by_direction_and_keeps_absolute_gate(self):
        old = self.paired_manifest(
            [self.trial(i, "failed" if i >= 94 else "recovered") for i in range(100)], "a",
        )
        new = self.paired_manifest([self.trial(i) for i in range(100, 200)], "b")
        a, b = self.root / "r14.json", self.root / "r15.json"
        a.write_text(json.dumps(old))
        b.write_text(json.dumps(new))
        cmd = [sys.executable, str(FILE), "--handover-series", str(b), "--baseline-handover-series", str(a)]
        result = subprocess.run(cmd, check=True, capture_output=True, text=True)
        report = json.loads(result.stdout)
        self.assertEqual(report["comparison"], "complete")
        self.assertEqual(report["baseline"]["outcomes"]["failed"], 6)
        self.assertEqual(report["candidate"]["outcomes"]["failed"], 0)
        self.assertEqual(report["p95_by_direction"]["received_by_computer"]["audio"]["profile_p95"], {
            "baseline_ms": "infinite", "candidate_ms": 300, "delta_ms": None, "relation": "better",
        })
        slower = deepcopy(new)
        for trial in slower["trials"]:
            trial["endpoints"]["phone"]["audio"].update(first_good_start_ms=5500, continuous_until_ms=6500)
        b.write_text(json.dumps(slower))
        rejected = subprocess.run(cmd, check=False, capture_output=True, text=True)
        self.assertEqual(rejected.returncode, 1)
        self.assertEqual(json.loads(rejected.stdout)["candidate"]["series_gate"], "fail")
        b.write_text(json.dumps(new))
        old = self.paired_manifest([self.trial(i) for i in range(100)], "a")
        for trial in new["trials"]:
            trial["endpoints"]["phone"]["audio"].update(first_good_start_ms=2400, continuous_until_ms=3400)
            trial["endpoints"]["computer"]["video"].update(first_good_start_ms=2400, continuous_until_ms=3400)
        deltas = self.compare(old, new)["p95_by_direction"]
        self.assertEqual(deltas["received_by_phone"]["audio"]["profile_p95"]["delta_ms"], 100)
        self.assertEqual(deltas["received_by_computer"]["video"]["total_pause_p95"]["delta_ms"], -100)

        old["trials"][-1] = self.trial(99, "missing")
        a.write_text(json.dumps(old))
        incomplete = subprocess.run(cmd, check=False, capture_output=True, text=True)
        self.assertEqual(incomplete.returncode, 1)
        self.assertEqual(json.loads(incomplete.stdout)["comparison"], "insufficient_data")
        self.assertEqual(json.loads(incomplete.stdout)["p95_by_direction"], {})

    def test_paired_series_rejects_different_stand_and_shared_trials(self):
        old = self.paired_manifest([self.trial(1)], "a")
        new = self.paired_manifest([self.trial(2)], "b")
        for key, replacement in (("trace_sha256", "d" * 64), ("scenario_id", "lte-to-wifi")):
            mismatch = deepcopy(new)
            mismatch["measurement_conditions"][key] = replacement
            with self.assertRaisesRegex(gate.EvidenceError, "same scenario, trace"):
                self.compare(old, mismatch)
        with self.assertRaisesRegex(gate.EvidenceError, "same scenario, trace"):
            self.compare(old, {**new, "profile": "overlap"})
        wrong_browser = deepcopy(new)
        wrong_browser["measurement_conditions"]["phone"]["browser"] = "Chrome 151.0"
        with self.assertRaisesRegex(gate.EvidenceError, "same scenario, trace"):
            self.compare(old, wrong_browser)
        wrong_phone = deepcopy(new)
        wrong_phone["trials"][0]["endpoints"]["phone"]["device"] = "wrong-device"
        with self.assertRaisesRegex(gate.EvidenceError, "do not match"):
            self.compare(old, wrong_phone)
        self.assertEqual(self.compare(old, new)["comparison"], "insufficient_data")
        with self.assertRaisesRegex(gate.EvidenceError, "different tested revisions"):
            self.compare(old, {**new, "revision": old["revision"]})
        repeated_session = deepcopy(new)
        repeated_session["trials"][0]["independent_session"] = old["trials"][0]["independent_session"]
        with self.assertRaisesRegex(gate.EvidenceError, "independent sessions"):
            self.compare(old, repeated_session)
        reused_export = deepcopy(new)
        for key in ("diagnostics", "export_sha256"):
            reused_export["trials"][0]["endpoints"]["phone"][key] = old["trials"][0]["endpoints"]["phone"][key]
        with self.assertRaisesRegex(gate.EvidenceError, "reused diagnostics"):
            self.compare(old, reused_export)

    def test_pairing_missing_device_duplicate_session_and_reused_export_fail_closed(self):
        trial = self.trial(1)
        no_phone = deepcopy(trial)
        del no_phone["endpoints"]["phone"]
        with self.assertRaisesRegex(gate.EvidenceError, "two marked"):
            self.evaluate([no_phone])
        wrong_marker = deepcopy(trial)
        wrong_marker["endpoints"]["phone"]["marker"] = "previous-trial"
        with self.assertRaisesRegex(gate.EvidenceError, "matching fixture marker"):
            self.evaluate([wrong_marker])
        duplicate = self.trial(2)
        duplicate["independent_session"] = trial["independent_session"]
        with self.assertRaisesRegex(gate.EvidenceError, "independent sessions"):
            self.evaluate([trial, duplicate])
        reused = deepcopy(trial)
        reused["endpoints"]["phone"]["export_sha256"] = reused["endpoints"]["computer"]["export_sha256"]
        reused["endpoints"]["phone"]["diagnostics"] = reused["endpoints"]["computer"]["diagnostics"]
        with self.assertRaisesRegex(gate.EvidenceError, "reused"):
            self.evaluate([reused])

    def test_unverified_or_stale_relay_and_bursts_never_qualify(self):
        trial = self.trial(1)
        phone = trial["endpoints"]["phone"]
        phone["audio"]["continuous_until_ms"] = 2800
        with self.assertRaisesRegex(gate.EvidenceError, "no sustained"):
            self.evaluate([trial])
        phone["audio"]["continuous_until_ms"] = 3300
        original_stamp = trial["stand_capture_utc"]
        trial["stand_capture_utc"] = "2026-11-18T09:05:00Z"
        with self.assertRaisesRegex(gate.EvidenceError, "not from this fixture capture"):
            self.evaluate([trial])
        trial["stand_capture_utc"] = original_stamp
        path = self.root / phone["diagnostics"]
        for field, value in [("relayEvidence", "turn-reported"), ("selectedAt", 1)]:
            export = json.loads(path.read_bytes())
            original = export["ice"][field]
            export["ice"][field] = value
            path.write_text(json.dumps(export))
            phone["export_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            with self.assertRaisesRegex(gate.EvidenceError, "relay-only"):
                self.evaluate([trial])
            export["ice"][field] = original
            path.write_text(json.dumps(export))


if __name__ == "__main__":
    main()
