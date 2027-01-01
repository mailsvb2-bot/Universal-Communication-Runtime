import unittest
from tools.field_trace.analyze import RESTART_STAGES, RESTART_TICK_KEYS, summarize_restart_phases, summarize_camera_transition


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

    def test_proof_ticks_distinguish_ice_and_authenticated_progress(self):
        rows = self.rows(RESTART_STAGES)
        for i, enabled in enumerate((set(), {"restartRouteReady"}, set(), {"restartRouteReady", "restartConnected"},
                                     {"restartRouteReady", "restartConnected", "restartPlayout", "restartAudioProgress"})):
            rows.append({"event": "restartProofTick", "elapsedMs": 200 + i * 25,
                         "values": {k: k in enabled for k in RESTART_TICK_KEYS}})
        rows.append({"event": "restartVerified", "elapsedMs": 310})
        result = summarize_restart_phases(rows, self.manifest)["attempts"][0]
        self.assertEqual(result["proofTickCount"], 5)
        self.assertEqual(result["proofRouteLosses"], 1)
        self.assertEqual(result["firstProofProgressMsAfterNegotiated"]["restartRouteReady"], 50)
        self.assertEqual(result["firstProofProgressMsAfterNegotiated"]["restartAudioProgress"], 125)
        self.assertNotIn("restartVideoProgress", result["firstProofProgressMsAfterNegotiated"])

    def test_camera_transition_keeps_only_typed_decisions_and_media_observations(self):
        mark = {"turn": 1, "scenario": "relay-retire", "affected": True}
        rows = []
        def add(event, elapsed, values):
            rows.append({"event": event, "elapsedMs": elapsed, "values": values})
        add("framePresented", 90, {"rendered": 3})
        add("fixture-mark", 100, dict(mark, stage="before"))
        add("cameraDecision", 160, {"tier": 0, "reason": "route-owner", "action": "drop", "mode": "TUNNEL_HOLD", "baseVeto":"decision-context", "cameraContextReasonMask": 4, "cameraContinuityMask": 9, "bwe": 120000})
        add("frameRequest", 200, {"notified": 1})
        add("nativeFrameSealed", 220, {"route": "audio", "frameType": "unknown"})
        add("nativeFrameSealed", 250, {"route": "video", "frameType": "key"})
        add("framePresented", 300, {"rendered": 4})
        add("framePresented", 450, {"rendered": 5})
        add("fixture-mark", 500, dict(mark, stage="verified"))
        result = summarize_camera_transition(rows)[0]
        self.assertTrue(result["verifiedMarkerObserved"])
        self.assertEqual(result["observedWindowMs"], 400)
        self.assertEqual(result["cameraDecisions"][0]["reason"], "route-owner")
        self.assertEqual(result["cameraDecisions"][0]["contextReasons"], ["decisionGap"])
        self.assertTrue(result["cameraDecisions"][0]["continuityEvidence"]["flowing"])
        self.assertTrue(result["cameraDecisions"][0]["continuityEvidence"]["localSpeechOk"])
        self.assertFalse(result["cameraDecisions"][0]["continuityEvidence"]["wireOk"])
        self.assertEqual(result["frameRequests"][0]["atMs"], 100)
        self.assertEqual(result["mediaObservations"]["framePresented"]["maxObservedIntervalMs"], 150)
        self.assertEqual(result["mediaObservations"]["nativeFrameSealedKey"]["firstMs"], 150)
        self.assertFalse(result["routeFrameProvenance"])
        self.assertNotIn("rendered", str(result["mediaObservations"]))
