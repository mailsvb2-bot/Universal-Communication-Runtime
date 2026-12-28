"""Regression cases for exact and mandatory Safari evidence admission."""
import json
from pathlib import Path
import tempfile
import unittest

from tools.require_safari_evidence import require_evidence


class EvidenceGateTests(unittest.TestCase):
    def test_exact_passing_evidence_and_malformed_rejections(self):
        desktop = {
            "schema": "ucr.browser-compatibility.v1",
            "browser_requested": "safari",
            "evidence_kind": "real-desktop-browser-webdriver-smoke",
            "passed": True, "failures": [],
        }
        ios = {
            "schema": "ucr.mobile-browser-compatibility.v1",
            "browser_requested": "ios-safari",
            "evidence_kind": "real-ios-simulator-safari-self-probe",
            "passed": True,
            "probe": {
                "browser_requested": "ios-safari", "passed": True, "failures": [],
                "checks": {"browserIdentity": True},
                "endpoint_wasm_execution": {"ok": True},
                "endpoint_state_persistence": {"ok": True},
            },
        }
        for kind, filename, data in (
            ("desktop", "safari-macos-15-intel.json", desktop),
            ("ios", "ios-safari-macos-15-intel.json", ios),
        ):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / filename
                with self.assertRaises(RuntimeError):
                    require_evidence(kind, root)
                for bad in (None, [], {**data, "passed": 1},
                            {**data, "schema": "wrong"},
                            {**data, "evidence_kind": "emulated"},
                            {**data, "browser_requested": "firefox"}):
                    path.write_text(json.dumps(bad))
                    with self.assertRaises(RuntimeError):
                        require_evidence(kind, root)
                path.write_text(json.dumps(data))
                self.assertEqual(require_evidence(kind, root), path)
                extra = root / "extra.json"
                extra.write_text(json.dumps(data))
                with self.assertRaises(RuntimeError):
                    require_evidence(kind, root)
                extra.unlink()
                for bad in (
                    {**data, "failures": ["crypto"]} if kind == "desktop" else
                    {**data, "probe": {**ios["probe"], "endpoint_wasm_execution": {"ok": False}}},
                    {**data, "failures": None} if kind == "desktop" else
                    {**data, "probe": {**ios["probe"], "checks": None}},
                ):
                    path.write_text(json.dumps(bad))
                    with self.assertRaises(RuntimeError):
                        require_evidence(kind, root)
                path.write_text("{truncated")
                with self.assertRaises(RuntimeError):
                    require_evidence(kind, root)
