"""Regression checks for fail-closed, event-driven iOS Safari evidence."""
import json
import tempfile
import unittest
import subprocess
import sys
import socket
import http.client
import time
from pathlib import Path
from unittest.mock import patch, Mock
from tools.mobile_browser_compatibility_probe import ProbeServer, ProbeHandler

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
    def test_state_failure_never_reaches_navigation(self, run):
        from tools.ios_safari_probe_runner import boot_simulator
        run.side_effect = [
            subprocess.CompletedProcess([], 0, ""),
            subprocess.CompletedProcess([], 1, "state rejected"),
        ]
        with self.assertRaisesRegex(RuntimeError, "simctl device state failed"):
            boot_simulator("device")
        self.assertEqual(run.call_count, 2)

    @patch("tools.ios_safari_probe_runner.run")
    def test_state_timeout_then_selected_booted_device_allows_real_probe(self, run):
        from tools.ios_safari_probe_runner import boot_simulator
        data = {"devices": {"iOS": [
            {"udid": "other", "isAvailable": True, "state": "Booted"},
            {"udid": "device", "isAvailable": True, "state": "Booted"},
        ]}}
        run.side_effect = [
            subprocess.CompletedProcess([], 0, ""),
            subprocess.TimeoutExpired("list", 120),
            subprocess.CompletedProcess([], 0, json.dumps(data)),
        ]
        boot_simulator("device")
        self.assertEqual([call.args[0][2] for call in run.call_args_list],
                         ["boot", "list", "list"])

    @patch("tools.ios_safari_probe_runner.time.sleep")
    @patch("tools.ios_safari_probe_runner.time.monotonic", side_effect=[0, 0, 0, 0, 301])
    @patch("tools.ios_safari_probe_runner.run")
    def test_other_booted_device_does_not_prove_selected_readiness(self, run, clock, sleep):
        from tools.ios_safari_probe_runner import boot_simulator
        data = {"devices": {"iOS": [
            {"udid": "other", "isAvailable": True, "state": "Booted"},
            {"udid": "device", "isAvailable": True, "state": "Booting"},
        ]}}
        run.side_effect = [
            subprocess.CompletedProcess([], 0, ""),
            subprocess.CompletedProcess([], 0, json.dumps(data)),
        ]
        with self.assertRaisesRegex(RuntimeError, "did not reach Booted: Booting"):
            boot_simulator("device")

    @patch("tools.ios_safari_probe_runner.time.monotonic", side_effect=[0, 0, 0, 301])
    @patch("tools.ios_safari_probe_runner.run")
    def test_unresponsive_state_fails_closed_at_deadline(self, run, clock):
        from tools.ios_safari_probe_runner import boot_simulator
        run.side_effect = [
            subprocess.CompletedProcess([], 0, ""),
            subprocess.TimeoutExpired("list", 120),
        ]
        with self.assertRaisesRegex(RuntimeError, "did not reach Booted"):
            boot_simulator("device")

    @patch("tools.ios_safari_probe_runner.run")
    def test_boot_has_no_blocking_first_run_or_redundant_safari_launch_gate(self, run):
        from tools.ios_safari_probe_runner import boot_simulator
        data = {"devices": {"iOS": [
            {"udid": "device", "isAvailable": True, "state": "Booted"},
        ]}}
        run.side_effect = [
            subprocess.CompletedProcess([], 0, ""),
            subprocess.CompletedProcess([], 0, json.dumps(data)),
        ]
        boot_simulator("device")
        self.assertEqual([call.args[0][2] for call in run.call_args_list],
                         ["boot", "list"])
        self.assertTrue(all(call.kwargs["timeout"] > 0 for call in run.call_args_list))


class SimulatorShutdownTests(unittest.TestCase):
    @patch("tools.ios_safari_probe_runner.time.sleep")
    @patch("tools.ios_safari_probe_runner.run")
    def test_waits_until_every_device_is_shutdown(self, run, sleep):
        from tools.ios_safari_probe_runner import verify_simulators_shutdown
        run.side_effect = [
            subprocess.CompletedProcess([], 0, ""),
            subprocess.CompletedProcess([], 0, json.dumps(
                {"devices": {"runtime": [{"state": "Booted"}, {"state": "Shutdown"}]}})),
            subprocess.CompletedProcess([], 0, json.dumps(
                {"devices": {"runtime": [{"state": "Shutdown"}, {"state": "Shutdown"}]}})),
        ]
        verify_simulators_shutdown()
        self.assertEqual(run.call_count, 3)
        sleep.assert_called_once_with(2)

    @patch("tools.ios_safari_probe_runner.restart_coresimulator_control_plane")
    @patch("tools.ios_safari_probe_runner.time.sleep")
    @patch("tools.ios_safari_probe_runner.run")
    def test_missing_malformed_active_or_unresponsive_proof_fails_closed(self, run, sleep, restart):
        from tools.ios_safari_probe_runner import verify_simulators_shutdown
        for rejected in (
            subprocess.CompletedProcess([], 0, "{}"),
            subprocess.CompletedProcess([], 0, '{"devices":{"runtime":[]}}'),
            subprocess.CompletedProcess([], 0, '{"devices":{"runtime":[{"state":"Booted"}]}}'),
            subprocess.CompletedProcess([], 0, '{"devices":{"runtime":null}}'),
            subprocess.TimeoutExpired("simctl", 15),
        ):
            with self.subTest(rejected=rejected):
                run.reset_mock()
                restart.reset_mock()
                run.side_effect = ([subprocess.CompletedProcess([], 0, "")] + [rejected] * 3) * 2
                with self.assertRaisesRegex(RuntimeError, "shutdown not verified"):
                    verify_simulators_shutdown()
                self.assertEqual(run.call_count, 8)
                restart.assert_called_once_with()


    @patch("tools.ios_safari_probe_runner.restart_coresimulator_control_plane")
    @patch("tools.ios_safari_probe_runner.time.sleep")
    @patch("tools.ios_safari_probe_runner.run")
    def test_wedged_control_plane_recovers_only_on_exact_shutdown_proof(self, run, sleep, restart):
        from tools.ios_safari_probe_runner import verify_simulators_shutdown
        run.side_effect = [
            subprocess.TimeoutExpired("shutdown", 20),
            *[subprocess.TimeoutExpired("list", 15)] * 3,
            subprocess.CompletedProcess([], 0, ""),
            subprocess.CompletedProcess([], 0, '{"devices":{"runtime":[{"state":"Shutdown"}]}}'),
        ]
        verify_simulators_shutdown()
        restart.assert_called_once_with()
        self.assertEqual(run.call_count, 6)


class NavigationBudgetTests(unittest.TestCase):
    @patch("tools.ios_safari_probe_runner.simulator_cleanup")
    @patch("tools.ios_safari_probe_runner.wait_for_listener")
    @patch("tools.ios_safari_probe_runner.boot_simulator")
    @patch("tools.ios_safari_probe_runner.subprocess.Popen")
    @patch("tools.ios_safari_probe_runner.run")
    @patch("tools.ios_safari_probe_runner.wait_for_probe")
    def test_accepted_navigation_receives_full_budget(self, wait, run, popen,
                                                      boot, listener, cleanup):
        from tools.ios_safari_probe_runner import probe_device
        process = Mock()
        process.poll.side_effect = [None, None, 0]
        popen.return_value = process
        run.return_value = subprocess.CompletedProcess([], 0, "")
        wait.return_value = False
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "accepted navigation"):
                probe_device(udid="device", name="iPhone", output=Path(tmp)/"out.json",
                             port=8765, probe_timeout=210, openurl_timeout=90,
                             open_attempts=4)
        self.assertEqual(wait.call_args.args[2], 210)
        self.assertEqual(run.call_count, 1)
        cleanup.assert_called_once_with("device")
        self.assertEqual(listener.call_count, 2)
        self.assertEqual(listener.call_args.kwargs, {"armed": True})
        process.stdin.write.assert_called_once_with("ARM\n")


class SafariEvidenceTests(unittest.TestCase):
    def test_numeric_listener_bind_never_resolves_dns(self):
        with patch("socket.getfqdn", side_effect=AssertionError("unexpected DNS lookup")):
            with ProbeServer(("127.0.0.1", 0), ProbeHandler, "ios-safari") as server:
                self.assertEqual(server.server_name, "127.0.0.1")
                self.assertGreater(server.server_port, 0)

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
                process.communicate(timeout=90)

    def test_deferred_collector_survives_boot_budget_and_rejects_early_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "safari.json"
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            process = subprocess.Popen(
                [sys.executable, str(PROBE), "--browser", "ios-safari",
                 "--port", str(port), "--output", str(output),
                 "--timeout-seconds", "5", "--arm-on-stdin"],
                cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True,
            )
            try:
                wait_for_listener(process, port)
                def submit():
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        conn.request("POST", "/__mobile_probe_result",
                                     json.dumps({"browser_requested": "ios-safari", "passed": False}),
                                     {"Content-Type": "application/json"})
                        response = conn.getresponse()
                        response.read()
                        return response.status
                    finally:
                        conn.close()
                self.assertEqual(submit(), 409)
                time.sleep(5.2)
                self.assertIsNone(process.poll())
                self.assertFalse(output.exists())
                process.stdin.write("ARM\n")
                process.stdin.flush()
                wait_for_listener(process, port, armed=True)
                self.assertEqual(submit(), 204)
                process.communicate(timeout=90)
                self.assertNotEqual(process.returncode, 0)
                self.assertFalse(validated_safari_evidence(output))
                self.assertTrue(output.exists())
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.communicate(timeout=90)

    def test_deferred_collector_owner_eof_fails_without_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "safari.json"
            process = subprocess.Popen(
                [sys.executable, str(PROBE), "--browser", "ios-safari",
                 "--port", "0", "--output", str(output), "--arm-on-stdin"],
                cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True,
            )
            try:
                logs, _ = process.communicate(input="", timeout=90)
                self.assertNotEqual(process.returncode, 0)
                self.assertIn("owner closed without arming", logs)
                self.assertFalse(output.exists())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=30)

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