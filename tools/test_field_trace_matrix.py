from pathlib import Path
import tempfile
import unittest

from tools.field_trace.matrix import (SHARDS, VARIABLE, RELAY_VARIABLE, environment, expected_switches,
                                      group, marker_plan, markers_complete, numeric_failure, fixture_failure_detail, profiles, run_shard)
from tools.summarize_handover_slo import expected_profiles
from tools.rtp_turn_handover import trace_network_sequence_plan


class TraceMatrixTests(unittest.TestCase):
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
