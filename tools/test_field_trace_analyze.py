import json
from pathlib import Path
import tempfile
import unittest

from tools.field_trace.analyze import analyze, browser_trace

SHA = "a" * 40


def browser_file(directory, side, *, sha=SHA, full=False):
    base = {"schema": "ucr-test-sidecar-v1", "sourceSha": sha, "wallStartUnixMs": 1000 + side * 3,
            "originalSources": {name: {"lines": 100, "sha256":"a"*64} for name in ("webrtc_session.js","client.js","media_arbiter.js","media_diagnostics.js")}, "active": False, "full": full}
    loc = {"file": "webrtc_session.js", "line": 10, "column": 1}
    base["rows"] = [
        {"n": 1, "ms": 0, "event": "trace-start", "source": None},
        {"n": 2, "ms": 20, "event": "rtp-sample", "source": loc, "audioGap": 120, "bweKbps": 250,
         "token": "PRIVATE_TOKEN", "reason": "PRIVATE_TOKEN"},
        {"n": 3, "ms": 30, "event": "cameraDecision", "source": loc, "cap": 24000, "state": "BASE_24K", "reason": "base-picture"},
        {"n": 4, "ms": 100, "event": "framePresented", "source": loc, "rendered": 1},
        {"n": 5, "ms": 650, "event": "cached-counters", "source": loc, "delta": 520, "hidden": False},
        {"n": 6, "ms": 700, "event": "framePresented", "source": loc, "rendered": 2},
    ]
    (directory / f"browser-{side}.json").write_text(json.dumps(base), encoding="utf-8")


def sfu_file(directory, dropped=0):
    rows = [
        "1\t1\tFixtureLink\tsrc/rtp_forward/mod.rs:10:1\t0\t0\t0\t1\t0",
        "2\t2\tFixtureLink\tsrc/rtp_forward/mod.rs:10:1\t1\t0\t0\t2\t0",
    ]
    for a, b in ((1, 2), (2, 1)):
        for kind in (0, 1):
            rows.append(f"{len(rows)+1}\t1000\tEgress\tsrc/rtp_forward/mod.rs:50:1\t{kind}\t1\t0\t{a}\t{b}")
    (directory / "sfu.tsv").write_text(f"# ucr-sfu-test-v2 unix_start_us=1000000 limit=250000 git_head={SHA} source_git_blobs=src/rtp_forward/mod.rs={SHA};\n"
                                       + "\n".join(rows) + f"\n# end attempted={len(rows)+dropped} dropped={dropped} limit=250000\n", encoding="utf-8")


class TraceReviewTests(unittest.TestCase):
    def test_exact_sources_both_directions_gap_and_no_private_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            browser_file(directory, 1)
            sfu_file(directory)
            report, timeline = analyze(directory, same_host=True)
            self.assertTrue(report["isolated_fixture_trace_complete"])
            self.assertTrue(report["complete_recording"])
            self.assertEqual(report["browser_A"]["max_observed_callback_gap_ms"], 600)
            self.assertEqual(report["browser_A"]["max_reported_audio_gap_ms"], 120)
            self.assertEqual(len(report["sfu_transmitted_direction_counts"]), 4)
            self.assertEqual(report["synthetic_endpoint_links"], {1: "A", 2: "B"})
            self.assertNotIn("PRIVATE_TOKEN", json.dumps(timeline))
            self.assertEqual(timeline[0]["timeline_ms"], 0)

    def test_missing_evidence_and_clock_skew_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0, full=True)
            browser_file(directory, 1)
            sfu_file(directory, dropped=1)
            report, timeline = analyze(directory, offsets=(10, 0, 0))
            self.assertFalse(report["isolated_fixture_trace_complete"])
            self.assertFalse(report["complete_recording"])
            self.assertIn("skew unknown", report["clock_alignment"])
            self.assertTrue(any(r["stream"] == "A" and abs(r["timeline_ms"] - 10) < 0.01 for r in timeline))

    def test_manual_and_fixture_markers_keep_only_typed_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            browser_file(directory, 1)
            sfu_file(directory)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            data["rows"].append({"n":7,"ms":702,"event":"scenario-marker","source":None,
                                 "scenario":"vpn-enable","stage":"before","markerOrigin":"operator",
                                 "token":"PRIVATE_TOKEN"})
            data["rows"].append({"n":8,"ms":703,"event":"scenario-marker","source":None,
                                 "scenario":"variable-network","stage":"after","markerOrigin":"fixture",
                                 "turn":1,"configuredLossPct":5,"configuredRttMs":180,"affected":True})
            path.write_text(json.dumps(data))
            report, timeline = analyze(directory, same_host=True)
            self.assertEqual(report["browser_A"]["scenario_markers"][0]["scenario"], "vpn-enable")
            self.assertEqual(report["browser_A"]["scenario_markers"][1]["configuredRttMs"], 180)
            self.assertNotIn("PRIVATE_TOKEN", json.dumps(timeline))
            data["rows"][-2]["stage"] = "verified"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "invalid scenario marker"):
                analyze(directory, same_host=True)

    def test_mismatched_sha_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            browser_file(directory, 1, sha="b"*40)
            sfu_file(directory)
            with self.assertRaisesRegex(ValueError, "mismatched source revision"):
                analyze(directory)

    def test_unknown_source_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            data["rows"][1]["source"]["file"] = "private-user-path"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "unexpected browser source"):
                browser_trace(path, "A")


if __name__ == "__main__":
    unittest.main()
