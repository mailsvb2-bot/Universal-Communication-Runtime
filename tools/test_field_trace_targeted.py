"""One troubleshooting profile cannot counterfeit the complete matrix."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import json
from tools.field_trace.matrix import run_target, profiles, TARGETED_PROFILE, read_trace_evidence


class TargetedTraceTests(unittest.TestCase):
    def test_exact_target_once_and_still_requires_all_profile_gates(self):
        calls=[]
        def run(label,directory,values,sha):
            calls.append((label,values,sha));directory.mkdir()
            return {"profile":label,"passed":True,"fixture_exit":0,"qoe_outcome":"passed","physical_acceptance":False,"reason_code":None,
                    "trace_complete":True,"exact_switch_sequence":True,"v9_receipt_proved":True,"relay_sequence_proved":True,"impairment_proved":True}
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"target"
            summary=run_target(path,"a"*40,run)
            self.assertEqual(calls,[(TARGETED_PROFILE,profiles()[TARGETED_PROFILE],"a"*40)])
            self.assertTrue(summary["passed"]); self.assertFalse(summary["full_matrix_acceptance"]); self.assertFalse(summary["physical_acceptance"])
            self.assertEqual(json.loads((path/"target.json").read_text()),summary)
            with self.assertRaises(ValueError):
                run_target(path,"a"*40,run)
            for i,result in enumerate(({"profile":TARGETED_PROFILE,"passed":True},{"profile":TARGETED_PROFILE,"passed":False},
                                       {"profile":"udp-default","passed":True})):
                failed=run_target(Path(temp)/f"bad{i}","a"*40,lambda *_:result)
                self.assertFalse(failed["passed"])

    def test_missing_peer_or_sfu_keeps_independent_validated_summary(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp); manifest={"sourceSha":"a"*40,"files":{},"sites":{}}; assets={"normalRelease":{}}
            (p/"manifest.json").write_text(json.dumps(manifest));(p/"test-assets.json").write_text(json.dumps(assets))
            (p/"browser-0.json").write_text('{}')
            valid={"full":False,"rejectedFields":0,"hookErrors":0,"observedTransformOverhead":{"video":{"frames":4,"totalOverheadBytes":400,"maxOverheadBytes":140}}}
            with patch("tools.field_trace.matrix.analyze",return_value=valid), \
                    patch("tools.field_trace.matrix.markers_complete",return_value=True), \
                    patch("tools.field_trace.matrix.native_media_observed",return_value=True):
                result=read_trace_evidence(p,TARGETED_PROFILE,manifest,assets,None)
            self.assertFalse(result["complete"])
            self.assertEqual(result["browser"][0]["observedTransformOverhead"],valid["observedTransformOverhead"])
            self.assertFalse(result["browser"][1]["complete"]);self.assertFalse(result["sfu"]["complete"])
            with self.assertRaises(ValueError):
                read_trace_evidence(p,TARGETED_PROFILE,{"different":True},assets,None)

    def test_ci_branch_does_not_change_ordinary_profile_inventory_or_acceptance(self):
        text=(Path(__file__).resolve().parents[1]/".github/workflows/field-trace-matrix.yml").read_text()
        self.assertIn("refs/heads/diagnostics/udp-5-180-20270101",text)
        self.assertIn('["tcp","relay","udp-low","udp-high","variable"]',text)
        self.assertIn('--profile "$TRACE_SHARD"',text)
        self.assertIn('--shard "$TRACE_SHARD"',text)
        self.assertIn('aggregate_ci',text)
        self.assertNotIn('continue-on-error',text)
        # Only the four typed target outputs are uploaded, no raw trace.
        upload=text.split('name: Upload bounded targeted evidence only',1)[1].split('aggregate:',1)[0]
        for path in ('target.json','case/qoe.json','case/observations.json','case/review.json'):
            self.assertIn(path,upload)
        self.assertNotIn('browser-0.json',upload)
        self.assertNotIn('sfu.tsv',upload)

    def test_standby_summary_requires_exact_phase_order_and_two_typed_gaps(self):
        from tools.field_trace.standby_probe import STAGES, ordered_stages, parse_gaps

        rows = [{"event": name} for name in STAGES]
        self.assertTrue(ordered_stages(rows))
        self.assertFalse(ordered_stages(rows[:-1]))
        self.assertFalse(ordered_stages(rows + rows[-1:]))
        self.assertFalse(ordered_stages(rows[::-1]))
        gaps = [{"observed_audio_gap_ms": 120.5, "observed_camera_gap_ms": 410},
                {"observed_audio_gap_ms": 0, "observed_camera_gap_ms": 499.9}]
        line = "standby_transition=" + json.dumps(gaps)
        self.assertEqual(parse_gaps("unrelated log\n" + line), gaps)
        self.assertIsNone(parse_gaps(line + "\n" + line))
        self.assertIsNone(parse_gaps("standby_transition=" + json.dumps(gaps[:1])))
        for bad in (True, -1, float("nan"), float("inf"), 60001, "100"):
            mutated = [dict(gaps[0], observed_camera_gap_ms=bad), gaps[1]]
            self.assertIsNone(parse_gaps("standby_transition=" + json.dumps(mutated)))
        self.assertIsNone(parse_gaps("standby_transition=" + json.dumps([
            dict(gaps[0], extra="not admitted"), gaps[1]])))

    def test_failed_standby_admission_preserves_only_exact_owner_enum(self):
        from tools.field_trace.standby_probe import parse_admission_failure
        def line(value):
            return "standby_admission_failure=" + json.dumps(value)
        for valid in ({"blocker": "consent", "phase": None}, {"blocker": "lease", "phase": "ready"}):
            self.assertEqual(parse_admission_failure(line(valid)), valid)
        for invalid in ({"blocker": "consent", "phase": "private detail"}, {"blocker": [], "phase": None},
                        {"blocker": "playout", "phase": None, "address": "private"},
                        {"blocker": "playout"}):
            self.assertIsNone(parse_admission_failure(line(invalid)))
        self.assertIsNone(parse_admission_failure(line(valid) + "\n" + line(valid)))

    def test_standby_profiles_require_both_independent_link_observations(self):
        from tools.field_trace.standby_probe import STANDBY_PROFILES, parse_standby_links, standby_values

        self.assertEqual(STANDBY_PROFILES, ("udp-default", "udp-3-100-1", "udp-5-180-1"))
        self.assertEqual(parse_standby_links("", "udp-default"), [])
        for invalid in ("tcp-default", "udp-variable-a", "udp-5-180-2"):
            with self.assertRaises(ValueError):
                standby_values(invalid)
        for label, loss, rtt in (("udp-3-100-1", 3, 100), ("udp-5-180-1", 5, 180)):
            self.assertEqual(standby_values(label), {**profiles()[label], "UCR_TEST_STANDBY_HANDOVER": "1"})
            rows = [dict(turn=turn, endpoint=0, rtp_seen=[100, 100], rtp_dropped=[loss, loss],
                         configured_loss_pct=loss, added_rtt_ms=rtt) for turn in (0, 1)]
            def log(values):
                return "\n".join("standby_link_evidence=" + json.dumps(x) for x in values)
            self.assertEqual(parse_standby_links(log(rows), label), rows)
            for broken in ([], rows[:1], rows[1:], rows[::-1], rows + rows[-1:],
                           [rows[0], dict(rows[1], rtp_dropped=[0, loss])],
                           [rows[0], dict(rows[1], endpoint=1)],
                           [rows[0], dict(rows[1], configured_loss_pct=1)],
                           [rows[0], dict(rows[1], turn=True)]):
                self.assertIsNone(parse_standby_links(log(broken), label))
            self.assertIsNone(parse_standby_links(log(rows), "udp-default"))

    def test_standby_suite_has_one_job_and_only_bounded_typed_artifacts(self):
        text = (Path(__file__).resolve().parents[1] / ".github/workflows/field-trace-matrix.yml").read_text()
        self.assertIn('["standby"]', text)
        branch = text.split('if [[ "$TRACE_SHARD" == standby ]]; then', 1)[1].split('elif', 1)[0]
        self.assertIn('--suite', branch)
        upload = text.split('name: Upload validated standby-only typed evidence', 1)[1].split('name: Observe two', 1)[0]
        self.assertIn("standby-suite.json", upload)
        for profile in ('udp-default', 'udp-3-100-1', 'udp-5-180-1'):
            for path in ('standby.json', 'case/qoe.json', 'case/observations.json', 'case/review.json'):
                self.assertIn(profile + '/' + path, upload)
        self.assertNotIn("trace-standby/*", upload)
        for unsafe in ('browser-0.json', 'sfu.tsv', 'manifest.json'):
            self.assertNotIn(unsafe, upload)

    def test_standby_success_never_substitutes_for_missing_gate_or_exceeds_bound(self):
        from tools.field_trace.standby_probe import accepted

        gaps = [dict(observed_audio_gap_ms=400, observed_camera_gap_ms=250),
                dict(observed_audio_gap_ms=199, observed_camera_gap_ms=334)]
        result = dict(profile="udp-default", fixture_exit=0, qoe_outcome="passed", physical_acceptance=False,
                      reason_code=None, passed=True, trace_complete=True, exact_switch_sequence=True,
                      v9_receipt_proved=True, relay_sequence_proved=True, impairment_proved=True, supplemental=gaps)
        self.assertTrue(accepted(result, "udp-default", True, []))
        for gate in ("passed", "trace_complete", "exact_switch_sequence", "v9_receipt_proved",
                     "relay_sequence_proved", "impairment_proved"):
            self.assertFalse(accepted(dict(result, **{gate: False}), "udp-default", True, []))
        for wrong in (dict(result, fixture_exit=False), dict(result, fixture_exit=1),
                      dict(result, physical_acceptance=True), dict(result, profile="udp-3-100-1"),
                      dict(result, supplemental=[gaps[0], dict(gaps[1], observed_camera_gap_ms=500)])):
            self.assertFalse(accepted(wrong, "udp-default", True, []))
        self.assertFalse(accepted(result, "udp-default", False, []))
        self.assertFalse(accepted(result, "udp-default", True, None))
        impaired = dict(result, profile="udp-3-100-1")
        self.assertFalse(accepted(impaired, "udp-3-100-1", True, []))
        rows = [dict(turn=turn, endpoint=0, rtp_seen=[100, 100], rtp_dropped=[3, 3],
                     configured_loss_pct=3, added_rtt_ms=100) for turn in (0, 1)]
        self.assertTrue(accepted(impaired, "udp-3-100-1", True, rows))

    def test_suite_runs_every_network_level_once_even_when_one_fails(self):
        from tools.field_trace.standby_probe import STANDBY_PROFILES, run_suite, standby_values

        sha = "a" * 40
        calls = []
        def run(directory, profile):
            calls.append((directory.name, profile))
            if profile == "udp-3-100-1":
                raise ValueError("synthetic failure")
            gaps = [dict(observed_audio_gap_ms=200, observed_camera_gap_ms=250)] * 2
            values = standby_values(profile)
            loss, rtt = int(values.get("UCR_TEST_RTP_LOSS_PCT", "0")), int(values.get("UCR_TEST_RTT_MS", "0"))
            links = [dict(turn=turn, endpoint=0, rtp_seen=[100, 100], rtp_dropped=[loss, loss],
                          configured_loss_pct=loss, added_rtt_ms=rtt) for turn in (0, 1)] if loss else []
            fixture = dict(profile=profile, fixture_exit=0, qoe_outcome="passed", physical_acceptance=False,
                           reason_code=None, passed=True, trace_complete=True, exact_switch_sequence=True,
                           v9_receipt_proved=True, relay_sequence_proved=True, impairment_proved=True, supplemental=gaps)
            return dict(network_profile=profile, source_sha=sha, physical_acceptance=False,
                        passed=True, fixture=fixture, exact_standby_stages=True, independent_link_evidence=links,
                        transition_observed=gaps)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "suite"
            summary = run_suite(path, sha, run)
            self.assertEqual(calls, [(profile, profile) for profile in STANDBY_PROFILES])
            self.assertEqual([row["passed"] for row in summary["results"]], [True, False, True])
            self.assertFalse(summary["passed"])
            self.assertFalse(summary["physical_acceptance"])
            self.assertFalse(summary["full_matrix_acceptance"])
            self.assertEqual(json.loads((path / "standby-suite.json").read_text()), summary)

    def test_preflight_failure_reports_no_trials_or_acceptance(self):
        from tools.field_trace.standby_probe import main
        import sys

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "suite"
            args = ["standby_probe", "--directory", str(root), "--sha", "a" * 40, "--esbuild", "/unused", "--suite"]
            with patch.object(sys, "argv", args), patch("tools.field_trace.matrix.preflight", side_effect=ValueError("rejected")):
                self.assertEqual(main(), 1)
            row = json.loads((root / "standby-suite.json").read_text())
            self.assertEqual(row["phase"], "preflight")
            self.assertEqual(row["results"], [])
            self.assertFalse(row["passed"])
            self.assertFalse(row["full_matrix_acceptance"])
            self.assertFalse(row["physical_acceptance"])
