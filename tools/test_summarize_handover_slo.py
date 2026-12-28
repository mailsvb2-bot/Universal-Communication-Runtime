import json
import tempfile
import unittest
from pathlib import Path

from tools.summarize_handover_slo import expected_profiles, render


class SummaryTests(unittest.TestCase):
    def test_exact_profiles_and_failed_incomplete_and_missing_are_visible(self):
        self.assertEqual(len(expected_profiles()),13)
        self.assertEqual(len(expected_profiles(True)),19)
        sha="a"*40
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            def put(label,outcome,*,actual_sha=sha,hard_gap=420,missing=False):
                row={"schema":"r15-fixture-trial-v1","sha":actual_sha,"profile":label,
                     "source":"synthetic_loopback_chromium","physical_acceptance":False,
                     "outcome":outcome,"completed_turns":[]}
                if not missing:
                    direction={"audio_gap_ms":120,"camera_gap_ms":hard_gap}
                    r={"count":20,"p95_ms":310,"complete_window_max_ms":420}
                    row["completed_turns"]=[{"directions":[direction,direction],"switched":[],
                        "render_intervals":[r,r]}, {"directions":[direction,direction],
                        "switched":[0],"render_intervals":[r,r],
                        "verified_route_recovery":{"audio_observed_ms":[210,195],"video_observed_ms":[340,310]}}]
                (directory/f"{label}.json").write_text(json.dumps(row))
            put("udp-5-180-1","passed")
            put("udp-5-180-2","failed",missing=True)
            put("udp-1-40-1","passed",actual_sha="b"*40)
            put("udp-3-100-1","passed",hard_gap=501)
            put("udp-default","passed",missing=True)
            md=render(directory,sha)
            self.assertIn("| `udp-5-180-1` | severe_5_180 | 310.0 / 420.0 | 350 / 250 | — | 210.0 / 340.0 | **PASSED / goal met** |",md)
            self.assertIn("| `udp-5-180-2` | severe_5_180 | — / — | 350 / 250 | — | — / — | **FAILED** |",md)
            for label in ("udp-1-40-1","udp-3-100-1","udp-default"):
                self.assertIn("**INVALID**",next(line for line in md.splitlines() if f"`{label}`" in line))
            self.assertIn("**MISSING**",next(line for line in md.splitlines() if "`tcp-default`" in line))
            self.assertIn("500 ms camera / 350 ms audio",md)
