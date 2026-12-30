import json
from pathlib import Path
import tempfile
import unittest

from tools.field_trace.matrix import audio_repair_observation, environment, expected_switches
from tools.field_trace.repair_experiment import PROFILE, PROFILES, VARIANTS, experiment


class SpeechRepairExperimentTests(unittest.TestCase):
    def test_explicit_mode_cannot_inherit_or_enable_on_normal_matrix(self):
        parent = {"UCR_NATIVE_TWCC_AUDIO_REPAIR": "1", "PATH": "/bin"}
        self.assertEqual(environment(parent, Path("/tmp/trace"), {})["UCR_NATIVE_TWCC_AUDIO_REPAIR"], "0")
        self.assertEqual(environment(parent, Path("/tmp/trace"), {}, repair_audio=True)["UCR_NATIVE_TWCC_AUDIO_REPAIR"], "1")
        with self.assertRaises(ValueError):
            environment(parent, Path("/tmp/trace"), {}, repair_audio="1")

    def test_counter_read_requires_single_canonical_complete_record(self):
        row = ("RtpForwardCounters { twcc_audio_received: 201, twcc_audio_lost: 20, "
               "twcc_audio_repair_selected: 3, twcc_audio_repair_written: 2 }")
        self.assertEqual(audio_repair_observation(row, True)["counters"]["twcc_audio_repair_written"], 2)
        for invalid in ("", row + "\n" + row, row.replace("written: 2", "written: 4"),
                        row.replace("lost: 20", "lost: -20"), row.replace("received: 201", "received: 888888888888888888888")):
            self.assertIsNone(audio_repair_observation(invalid, True)["counters"])

    def test_only_two_approved_profiles_and_each_has_its_own_expected_turns(self):
        for profile in PROFILES:
            self.assertTrue(expected_switches(profile))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "experiment"
            with self.assertRaises(ValueError):
                experiment(directory, "a"*40, Path(tmp), profile="unapproved")
            self.assertFalse(directory.exists())

    def test_paired_experiment_has_exact_order_and_fails_closed_without_actual_treatment(self):
        sha = "a"*40
        for mode, expected in (("valid", True), ("no-treatment", False), ("no-media", False),
                               ("baseline-active", False), ("wrong-revision", False), ("failure", False)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                calls = []
                root = Path(tmp)
                def run(label, directory, values, source, sdk_dir=None, repair_audio=False):
                    self.assertEqual(label, PROFILE)
                    self.assertEqual(source, sha)
                    calls.append(repair_audio)
                    directory.mkdir()
                    counters = {"twcc_audio_received": 201, "twcc_audio_lost": 20,
                                "twcc_audio_repair_selected": int(repair_audio),
                                "twcc_audio_repair_written": int(repair_audio)}
                    if mode == "no-treatment":
                        counters["twcc_audio_repair_written"] = 0
                    if mode == "baseline-active" and not repair_audio:
                        counters["twcc_audio_repair_selected"] = 1
                        counters["twcc_audio_repair_written"] = 1
                    (directory / "qoe.json").write_text(json.dumps({
                        "sha": sha, "profile": label,
                        "audio_repair_observation": {"enabled": repair_audio, "counters": counters},
                        "completed_turns": [{"switched": switched, "directions": [
                            {"camera_gap_ms": 240, "audio_gap_ms": 90}]} for switched in expected_switches(PROFILE)],
                    }))
                    (directory / "review.json").write_text(json.dumps({
                        "source_sha": "b"*40 if mode == "wrong-revision" else sha,
                        "complete_recording": True,
                        "isolated_fixture_trace_complete": mode != "no-media",
                        "sfu_events": {"Ingress": 20, "Egress": 20, "AudioRepairWrite": int(repair_audio)},
                    }))
                    return {"passed": mode != "failure", "exact_switch_sequence": True,
                            "scenario_markers_complete": True}
                result = experiment(root / "experiment", sha, root, run=run)
                self.assertEqual(calls, list(VARIANTS))
                self.assertEqual(result["passed"], expected)
                self.assertFalse(result["physical_acceptance"])
                self.assertEqual(len(result["trials"]), 4)
                self.assertTrue((root / "experiment" / "experiment.json").is_file())


if __name__ == "__main__":
    unittest.main()
