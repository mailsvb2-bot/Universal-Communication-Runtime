from pathlib import Path
import json
import tempfile
import unittest
import yaml

from tools.field_trace.aggregate_ci import collect, GATES
from tools.field_trace.matrix import SHARDS, group, profiles

SHA="a"*40


class FieldTraceCiAggregateTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        for shard in SHARDS:
            folder=self.root/f"ucr-field-summary-{SHA}-{shard}";folder.mkdir()
            expected=[label for label in profiles() if group(label)==shard]
            rows=[{"profile":label,"fixture_exit":0,"qoe_outcome":"passed","reason_code":None,
                   "physical_acceptance":False,**dict.fromkeys(GATES,True)} for label in expected]
            (folder/"matrix.json").write_text(json.dumps({"schema":"ucr-field-matrix-v2","source_sha":SHA,
                "shard":shard,"physical_acceptance":False,"expected":expected,"results":rows,"passed":True}))

    def change(self,func):
        path=self.root/f"ucr-field-summary-{SHA}-tcp"/"matrix.json"
        data=json.loads(path.read_text());func(data);path.write_text(json.dumps(data))

    def test_exact_five_shards_25_unique_profiles(self):
        result=collect(self.root,SHA)
        self.assertTrue(result["passed"]);self.assertEqual(len(result["results"]),25)
        self.assertFalse(result["physical_acceptance"])

    def test_incomplete_or_false_gate(self):
        self.change(lambda d:d["results"][0].update(trace_complete=False))
        with self.assertRaises(ValueError):collect(self.root,SHA)

    def test_wrong_source_and_non_numeric_exit(self):
        self.change(lambda d:d["results"][0].update(fixture_exit=False))
        with self.assertRaises(ValueError):collect(self.root,SHA)
        with self.assertRaises(ValueError):collect(self.root,"b"*40)

    def test_unexpected_raw_artifact(self):
        (self.root/f"ucr-field-summary-{SHA}-tcp"/"raw.json").write_text("{}")
        with self.assertRaises(ValueError):collect(self.root,SHA)

    def test_workflow_explicit_and_summaries_only(self):
        path=Path(__file__).resolve().parents[1]/".github/workflows/field-trace-matrix.yml"
        workflow=yaml.safe_load(path.read_text());triggers=workflow.get("on",workflow.get(True))
        self.assertEqual(set(triggers),{"push","workflow_dispatch"})
        self.assertEqual(triggers["push"]["branches"],["diagnostics/**"])
        job=workflow["jobs"]["trace-shard"]
        expression=job["strategy"]["matrix"]["shard"]
        # Only the two exact named troubleshooting branches get one profile.
        # The complete SHARDS inventory and aggregate remain mandatory elsewhere.
        prefix="${{ fromJSON(github.ref == 'refs/heads/diagnostics/udp-5-180-20270101' && '[\"udp-5-180-2\"]' || github.ref == 'refs/heads/diagnostics/standby-recovery-20270102' && '[\"standby\"]' || '"
        self.assertTrue(expression.startswith(prefix))
        self.assertTrue(expression.endswith("') }}"))
        self.assertCountEqual(json.loads(expression[len(prefix):-len("') }}")]),SHARDS)
        self.assertEqual(workflow["jobs"]["aggregate"]["if"],"always() && github.ref != 'refs/heads/diagnostics/udp-5-180-20270101' && github.ref != 'refs/heads/diagnostics/standby-recovery-20270102'")
        uploads=[s for s in job["steps"] if "actions/upload-artifact@" in s.get("uses","")]
        self.assertEqual(len(uploads),4)
        normal,target,standby,warm=uploads
        self.assertEqual(normal["if"],"always() && matrix.shard != 'udp-5-180-2' && matrix.shard != 'standby'")
        self.assertEqual(normal["with"]["path"],"${{ runner.temp }}/trace-${{ matrix.shard }}/matrix.json")
        self.assertEqual(target["if"],"always() && matrix.shard == 'udp-5-180-2'")
        self.assertEqual(set(target["with"]["path"].splitlines()),{f"${{{{ runner.temp }}}}/trace-udp-5-180-2/{name}" for name in ("target.json","case/qoe.json","case/observations.json","case/review.json")})
        self.assertEqual(standby["if"],"always() && matrix.shard == 'standby'")
        expected_standby = {f"${{{{ runner.temp }}}}/trace-standby/standby-suite.json"}
        expected_standby.update(f"${{{{ runner.temp }}}}/trace-standby/{profile}/{name}"
                                for profile in ("udp-default", "udp-3-100-1", "udp-5-180-1")
                                for name in ("standby.json", "case/qoe.json", "case/observations.json", "case/review.json"))
        self.assertEqual(set(standby["with"]["path"].splitlines()), expected_standby)
        self.assertEqual(warm["if"],"always() && !cancelled() && steps.warm_probe.outcome == 'success' && matrix.shard == 'udp-5-180-2' && github.ref == 'refs/heads/diagnostics/udp-5-180-20270101'")
        probe=next(s for s in job["steps"] if s.get("id")=="warm_probe")
        self.assertIn("steps.prepare_local_probe.outcome == 'success'",probe["if"])
        self.assertNotIn("continue-on-error",probe)
        cold=next(s for s in job["steps"] if s.get("name", "").startswith("Prove actual encrypted diagnostic"))
        self.assertNotIn("continue-on-error",cold)
        self.assertNotIn("if",cold)
        self.assertEqual(warm["with"]["path"],"${{ runner.temp }}/warm-relay-capability.json")
        self.assertEqual(warm["with"]["name"],"ucr-warm-relay-capability-${{ github.sha }}")
        self.assertTrue(all(u["with"]["retention-days"]==1 for u in uploads))


if __name__=="__main__":
    unittest.main()
