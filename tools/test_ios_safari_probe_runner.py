"""Regression checks for fail-closed, event-driven iOS Safari evidence."""
import json
import tempfile
import unittest
import subprocess
import sys
import socket
from pathlib import Path
from unittest.mock import patch

from tools.ios_safari_probe_runner import validated_safari_evidence, wait_for_listener, ROOT, PROBE


class SimulatorBootTests(unittest.TestCase):
    @patch("tools.ios_safari_probe_runner.run")
    def test_boot_failure_never_reaches_navigation(self, run):
        from tools.ios_safari_probe_runner import boot_simulator
        run.return_value = subprocess.CompletedProcess([], 1, "boot rejected")
        with self.assertRaisesRegex(RuntimeError, "simctl boot failed"):
            boot_simulator("device")
        self.assertEqual(run.call_count, 1)

    @patch("tools.ios_safari_probe_runner.run")
    def test_bootstatus_without_safari_launch_is_not_ready(self, run):
        from tools.ios_safari_probe_runner import boot_simulator
        run.side_effect = [
            subprocess.CompletedProcess([], 0, ""),
            subprocess.CompletedProcess([], 0, ""),
            subprocess.CompletedProcess([], 1, "launch rejected"),
        ]
        with self.assertRaisesRegex(RuntimeError, "Mobile Safari launch failed"):
            boot_simulator("device")
        self.assertEqual(run.call_count, 3)

    @patch("tools.ios_safari_probe_runner.run")
    def test_boot_and_launch_are_sequential_and_bounded(self, run):
        from tools.ios_safari_probe_runner import boot_simulator
        run.return_value = subprocess.CompletedProcess([], 0, "Safari: 42")
        boot_simulator("device")
        self.assertEqual([call.args[0][2] for call in run.call_args_list],
                         ["boot", "bootstatus", "launch"])
        self.assertTrue(all(call.kwargs["timeout"] > 0 for call in run.call_args_list))


class SafariEvidenceTests(unittest.TestCase):
    def test_real_host_readiness_does_not_create_browser_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "safari.json"
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            process = subprocess.Popen(
                [sys.executable, str(PROBE), "--browser", "ios-safari",
                 "--port", str(port), "--output", str(output), "--timeout-seconds", "20"],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                wait_for_listener(process, port)
                self.assertIsNone(process.poll())
                self.assertFalse(output.exists())
                self.assertFalse(validated_safari_evidence(output))
            finally:
                process.terminate()
                process.communicate(timeout=10)

    def test_only_completed_real_safari_evidence_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "safari.json"
            self.assertFalse(validated_safari_evidence(path))
            good = {
                "schema": "ucr.mobile-browser-compatibility.v1",
                "browser_requested": "ios-safari",
                "evidence_kind": "real-ios-simulator-safari-self-probe",
                "passed": True,
                "probe": {
                    "browser_requested": "ios-safari",
                    "passed": True,
                    "failures": [],
                    "checks": {"browserIdentity": True},
                    "endpoint_wasm_execution": {"ok": True},
                    "endpoint_state_persistence": {"ok": True},
                },
            }
            path.write_text(json.dumps(good))
            self.assertTrue(validated_safari_evidence(path))
            for edit in (
                {"browser_requested": "android-chrome"},
                {"passed": False},
                {"evidence_kind": "desktop-user-agent-emulation"},
                {"probe": {**good["probe"], "failures": ["wasm"]}},
                {"probe": {**good["probe"], "endpoint_wasm_execution": {"ok": False}}},
            ):
                path.write_text(json.dumps({**good, **edit}))
                self.assertFalse(validated_safari_evidence(path))
            path.write_text("{incomplete")
            self.assertFalse(validated_safari_evidence(path))


if __name__ == "__main__":
    unittest.main()