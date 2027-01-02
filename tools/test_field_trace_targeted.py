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
