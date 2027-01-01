import unittest
from tools.field_trace.analyze import RESTART_STAGES, summarize_restart_phases


class RestartPhaseTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {"sites": {key: {} for key in (*RESTART_STAGES, "restartVerified", "restartRemoteSilent", "recoveryTimeout")}}

    def rows(self, names, step=25):
        return [{"event": name, "elapsedMs": i * step} for i, name in enumerate(names)]

    def test_ordered_stages_and_terminal(self):
        report = summarize_restart_phases(self.rows([*RESTART_STAGES, "restartVerified"]), self.manifest)
        self.assertEqual(report["attempts"][0]["outcome"], "verified")
        self.assertEqual(report["attempts"][0]["observedElapsedMs"], 200)
        self.assertEqual(report["attempts"][0]["stageDurationsMs"]["restartOfferReceived"], 25)
        self.assertFalse(report["mediaGapProven"])

    def test_incomplete_or_inconsistent_never_joined_to_new_attempt(self):
        names = [*RESTART_STAGES[:3], *RESTART_STAGES[:2], "restartRemoteDescription", *RESTART_STAGES, "restartRemoteSilent"]
        report = summarize_restart_phases(self.rows(names), self.manifest)
        self.assertEqual([attempt["outcome"] for attempt in report["attempts"]], ["incomplete", "inconsistent", "remote-silent"])
        self.assertEqual(report["orphanObservations"], 1)
        self.assertEqual(report["attempts"][2]["observedElapsedMs"], 200)

    def test_timeout_and_bounded_summary(self):
        names = [name for _ in range(65) for name in (*RESTART_STAGES, "recoveryTimeout")]
        report = summarize_restart_phases(self.rows(names), self.manifest)
        self.assertEqual(len(report["attempts"]), 64)
        self.assertEqual(report["omittedAttempts"], 1)
        self.assertEqual(report["attempts"][0]["outcome"], "timeout")

    def test_older_overlay_and_late_recording(self):
        self.assertIsNone(summarize_restart_phases([], {"sites": {}}))
        report = summarize_restart_phases(self.rows(["restartLocalDescription", "restartVerified"]), self.manifest)
        self.assertEqual(report["orphanObservations"], 2)
        self.assertEqual(report["attempts"], [])
