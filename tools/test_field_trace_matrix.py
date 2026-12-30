from pathlib import Path
import tempfile
import unittest

from tools.field_trace.matrix import (SHARDS, VARIABLE, RELAY_VARIABLE, environment, expected_switches,
                                      group, marker_plan, markers_complete, numeric_failure, fixture_failure_detail, profiles, run_shard)
from tools.summarize_handover_slo import expected_profiles
from tools.rtp_turn_handover import trace_network_sequence_plan, observe_failed_call_tail, relay_startup_failure
from unittest.mock import Mock, patch


class FailureTailTests(unittest.TestCase):
    def test_native_sdk_artifact_path_is_only_explicitly_injected(self):
        out = Path("/tmp/trace")
        parent = {"UCR_FIXTURE_NATIVE_SDK_DIR": "/untrusted", "PATH": "/bin"}
        self.assertNotIn("UCR_FIXTURE_NATIVE_SDK_DIR", environment(parent, out, {}))
        self.assertEqual(environment(parent, out, {}, Path("/tmp/verified"))["UCR_FIXTURE_NATIVE_SDK_DIR"], "/tmp/verified")

    def test_normal_calls_are_not_delayed(self):
        pages = [Mock(), Mock()]
        with patch("tools.rtp_turn_handover.mark_fixture") as mark:
            observe_failed_call_tail(pages, None, 2, 3, 100, [1])
            mark.assert_not_called()
        pages[0].wait_for_timeout.assert_not_called()

    def test_diagnostic_wait_and_exact_marks_keep_original_failure(self):
        pages = [Mock(), Mock()]
        with patch("tools.rtp_turn_handover.mark_fixture") as mark:
            observe_failed_call_tail(pages, Path("/unused"), 2, 3, 100, [1])
        pages[0].wait_for_timeout.assert_called_once_with(5000)
        self.assertEqual([x.args for x in mark.call_args_list], [
            (pages[0], "failure-observation", "before", 2, 3, 100, False),
            (pages[1], "failure-observation", "before", 2, 3, 100, True),
            (pages[0], "failure-observation", "after", 2, 3, 100, False),
            (pages[1], "failure-observation", "after", 2, 3, 100, True),
        ])

    def test_unavailable_diagnostic_does_not_replace_failure(self):
        pages = [Mock(), Mock()]
        with patch("tools.rtp_turn_handover.mark_fixture", side_effect=RuntimeError("PRIVATE")):
            with patch("tools.rtp_turn_handover.print", create=True) as output:
                observe_failed_call_tail(pages, Path("/unused"), 2, 3, 100, [1])
                self.assertIn("RuntimeError", str(output.call_args))
                self.assertNotIn("PRIVATE", str(output.call_args))
        pages[0].wait_for_timeout.assert_not_called()


class TraceMatrixTests(unittest.TestCase):
    def test_relay_startup_detail_is_bounded_and_never_retains_raw_log(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "turn.log"
            log.write_text("address already in use: PRIVATE test secret")
            proc = Mock()
            proc.poll.return_value = 1
            symptom = relay_startup_failure(proc, log, OSError(98, "PRIVATE"), 2)
            self.assertEqual(symptom, {"relay_index": 2, "stage": "process-exited",
                                       "process_exit": 1, "probe_errno": 98, "symptom": "address-in-use"})
            result = fixture_failure_detail("relay_startup_failure=" + json.dumps({**symptom, "private": "PRIVATE"}), {})
            self.assertEqual(result["relay_startup"], symptom)
            self.assertNotIn("PRIVATE", str(result))
            invalid = fixture_failure_detail("relay_startup_failure=" + json.dumps({**symptom, "symptom": "PRIVATE"}), {})
            self.assertNotIn("relay_startup", invalid)
            proc.poll.return_value = None
            self.assertEqual(relay_startup_failure(proc, log, OSError(111, "x"), 0)["stage"], "readiness-timeout")

    def test_complete_known_matrix_and_three_network_sequences(self):
        cases = profiles()
        self.assertEqual(list(cases), list(expected_profiles(full=True)) + list(VARIABLE) + list(RELAY_VARIABLE))
        self.assertEqual(len(cases), 25)
        self.assertEqual({group(label) for label in cases}, set(SHARDS))
        self.assertEqual(cases["tcp-silent-uplink"], {"UCR_TEST_SILENT_UPLINK":"1", "UCR_TEST_REPEAT_LOSS":"1"})
        self.assertEqual(cases["udp-5-180-2"], {"UCR_TEST_BROWSER_RELAY":"udp", "UCR_TEST_RTP_LOSS_PCT":"5", "UCR_TEST_RTT_MS":"180"})
        for scope in ("a", "b", "both"):
            switches, conditions = trace_network_sequence_plan(scope)
            self.assertEqual([[], *map(list, switches)], expected_switches("udp-variable-" + scope))
            self.assertEqual([[], *map(list, switches)], expected_switches("relay-variable-" + scope))
            self.assertEqual(conditions[0], None)
            self.assertEqual(conditions[-1], None)
            self.assertLess(conditions[1][0], conditions[2][0])
        with self.assertRaises(ValueError):
            trace_network_sequence_plan("invalid")

    def test_environment_isolation_and_failed_case_does_not_skip_rest(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "new"
            env = environment({"UCR_TEST_SILENT_UPLINK":"1", "UCR_FIELD_TRACE_FILE":"/old",
                               "UCR_ENABLE_FIELD_TRACE_TEST":"0", "PATH":"/bin"}, out,
                              profiles()["udp-default"])
            self.assertNotIn("UCR_TEST_SILENT_UPLINK", env)
            self.assertEqual(env["UCR_ENABLE_FIELD_TRACE_TEST"], "1")
            self.assertEqual(env["UCR_FIELD_TRACE_FILE"], str(out / "sfu.tsv"))
            seen = []
            def run(label, directory, values, sha):
                seen.append(label)
                if len(seen) == 1:
                    raise RuntimeError("fixture failed")
                return {"profile":label, "passed":True}
            result = run_shard(out, "relay", "a"*40, run=run)
            self.assertEqual(seen, result["expected"])
            self.assertEqual(len(seen), 4)
            self.assertFalse(result["passed"])
            self.assertFalse(result["physical_acceptance"])
            self.assertTrue((out / "matrix.json").exists())
            with self.assertRaises(ValueError):
                run_shard(out, "relay", "a"*40, run=run)

    def test_failure_retains_only_exact_bounded_numeric_gaps(self):
        raw = 'udp_camera_failure={"turn":2,"token":"PRIVATE","directions":[{"endpoint":1,"path":"PRIVATE","continuity":{"audio_gap_ms":120,"camera_gap_ms":534.3,"audio_playout_ratio":0.95,"secret":"PRIVATE"}}]}'
        result = numeric_failure(raw)
        self.assertEqual(result, {"turn":2,"kind":"udp_camera_failure","directions":[
            {"endpoint":1,"audio_gap_ms":120,"camera_gap_ms":534.3,"audio_playout_ratio":0.95}]})
        self.assertNotIn("PRIVATE", str(result))
        self.assertIsNone(numeric_failure("media_recovery_timeout={invalid"))
        self.assertIsNone(numeric_failure('udp_camera_failure={"turn":"PRIVATE"}'))

    def test_failure_retains_both_directions_and_exact_voice_protection_observations(self):
        # Actual observed 5%/180ms profile values, synthetic identifiers only.
        import json
        before = {"end_ms_ago": 800, "cap": 24000, "audioLoss": 12/256,
                  "recovery": {"arbiter": {"action": "allow", "reason": "base-picture"},
                               "publisherMotion": {"received": 36, "sent": 38, "ageMs": 186}}}
        drop = {"end_ms_ago": 600, "cap": 0, "audioLoss": 20/256, "videoLoss": 0,
                "concealed": 5.39, "bwe": 309728, "queue": False, "playout": True,
                "recovery": {"arbiter": {"action": "drop", "reason": "motion-sample",
                                         "baseVeto": "motion-sample", "private": "PRIVATE"},
                             "publisherMotion": {"received": 32, "sent": 38, "ageMs": 182},
                             "motionSample": {"received": 11, "sent": 13, "ageMs": 180}}}
        invalid = {"end_ms_ago": 0, "cap": 0, "audioLoss": 2, "queue": "PRIVATE",
                   "recovery": {"arbiter": {"action": "PRIVATE", "baseVeto": ["PRIVATE"]},
                                "publisherMotion": {"received": 39, "sent": 38}}}
        row = {"turn": 1, "directions": [
            {"endpoint": 0, "continuity": {"camera_gap_ms": 200, "audio_gap_ms": 101.4},
             "admission": [before, drop, invalid], "camera": [
                 {"end_ms_ago": 600, "cap": 0, "encoded": 1, "sent": 2},
                 {"end_ms_ago": 399, "cap": 0, "encoded": 0, "sent": 0, "token": "PRIVATE"}]},
            {"endpoint": 1, "continuity": {"camera_gap_ms": 591.4, "audio_gap_ms": 100.1,
                                           "audio_playout_ratio": 0.947},
             "camera": [{"end_ms_ago": 500, "received": 0, "decoded": 0,
                         "frame_clock": [{"presented_ms_ago": 591.4, "private": "PRIVATE"}]},
                        {"end_ms_ago": 0, "received": 0, "decoded": 0}]}]}
        result = numeric_failure("udp_camera_failure=" + json.dumps(row))
        sender, receiver = result["directions"]
        observations = sender["observations"]["admission"]
        self.assertEqual(observations[0]["publisher"], {"received":36,"sent":38,"age_ms":186})
        self.assertEqual(observations[1]["publisher"], {"received":32,"sent":38,"age_ms":182})
        self.assertEqual(observations[1]["short_publisher"], {"received":11,"sent":13,"age_ms":180})
        self.assertEqual(observations[1]["action"], "drop")
        self.assertEqual(observations[1]["veto"], "motion-sample")
        self.assertEqual(observations[1]["remote_audio_loss"], 20/256)
        self.assertEqual(observations[2], {"end_ms_ago":0,"cap_bps":0})
        self.assertEqual(sender["observations"]["camera"][1]["sent"], 0)
        self.assertEqual(receiver["camera_gap_ms"], 591.4)
        self.assertEqual(receiver["observations"]["camera"][0]["presented_ms_ago"], [591.4])
        self.assertNotIn("PRIVATE", json.dumps(result))
        row["directions"][0]["admission"] = [drop] * 100
        bounded = numeric_failure("udp_camera_failure=" + json.dumps(row))
        self.assertEqual(len(bounded["directions"][0]["observations"]["admission"]), 40)

    def test_missing_continuity_keeps_startup_and_scheduler_evidence_without_inventing_gap(self):
        import json
        row = {"turn": 0, "directions": [
            {"endpoint": 0, "continuity": None, "admission": [
                {"end_ms_ago": 325, "cap": None, "audioLoss": 0, "playout": False},
                {"end_ms_ago": 0, "cap": None, "audioLoss": 0, "playout": True,
                 "recovery": {"arbiter": {"reason": "tier"}}}],
             "camera": [{"end_ms_ago": 0, "cap": None, "encoded": None,
                         "sampling": {"statsMs": 1.1, "collectMs": 1.8, "schedulerLateMs": 223.6},
                         "frame_clock": [{"presented_ms_ago": 283, "private": "PRIVATE"}]}]},
            {"endpoint": 1, "continuity": {"camera_gap_ms": 240.6, "audio_gap_ms": 100}}]}
        result = numeric_failure("media_continuity_failure=" + json.dumps(row))
        missing, measured = result["directions"]
        self.assertFalse(missing["continuity_present"])
        self.assertNotIn("camera_gap_ms", missing)
        self.assertEqual(missing["observations"]["camera"][0]["scheduler_late_ms"], 223.6)
        self.assertEqual(missing["observations"]["camera"][0]["presented_ms_ago"], [283])
        self.assertEqual(missing["observations"]["admission"][1]["reason"], "tier")
        self.assertEqual(measured["camera_gap_ms"], 240.6)
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_fixture_start_failure_exports_only_class_and_repository_line(self):
        raw = '  File "/private/runner/tools/rtp_turn_handover.py", line 986, in run\nplaywright._impl._errors.TargetClosedError: PRIVATE browser path or token\nthread panicked at crates/ucr-webrtc/tests/rtp_turn_handover.rs:163:5:'
        proof = fixture_failure_detail(raw, {"completed_turns":[]})
        self.assertEqual(proof["phase"], "before-first-completed-turn")
        self.assertEqual(proof["exception_class"], "TargetClosedError")
        self.assertEqual(proof["python_source"], {"file":"tools/rtp_turn_handover.py","line":986})
        self.assertEqual(proof["rust_source"], {"file":"crates/ucr-webrtc/tests/rtp_turn_handover.rs","line":163,"column":5})
        self.assertNotIn("PRIVATE", str(proof))
        self.assertNotIn("/private/runner", str(proof))

    def test_marker_gate_requires_every_direction_and_transition(self):
        report = {}
        for side, name in enumerate(("browser_A", "browser_B")):
            rows = []
            for turn, changed in enumerate(expected_switches("tcp-default")):
                affected = side in changed
                for stage in (["before", "after", "verified"] if affected else ["before", "verified"]):
                    scenario, loss, rtt = marker_plan("tcp-default", turn)
                    rows.append({"scenario":scenario, "markerOrigin":"fixture",
                                 "turn":turn,"stage":stage,"affected":affected,
                                 "configuredLossPct":loss,"configuredRttMs":rtt})
            report[name] = {"scenario_markers":rows}
        self.assertTrue(markers_complete(report, "tcp-default"))
        report["browser_A"]["scenario_markers"][1]["configuredLossPct"] = 5
        self.assertFalse(markers_complete(report, "tcp-default"))
        report["browser_A"]["scenario_markers"][1]["configuredLossPct"] = 0
        report["browser_B"]["scenario_markers"].pop()
        self.assertFalse(markers_complete(report, "tcp-default"))
