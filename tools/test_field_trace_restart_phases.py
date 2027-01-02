import unittest
from tools.field_trace.analyze import RESTART_STAGES, RESTART_TICK_KEYS, summarize_restart_phases, summarize_camera_transition, summarize_camera_failure, REPAIR_ADMISSION_BITS, REPAIR_IDENTITY_BITS, CONTINUITY_BITS, analyze, LIMIT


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
        add("routeContext", 150, {"routeAlive":False,"physicalConnected":True,"pairOk":False,"pairChanged":False,"iceState":"connected","dtlsState":"connected","pairState":"in-progress","reason":"route-owner"})
        add("cameraDecision", 160, {"tier": 0, "reason": "route-owner", "action": "drop", "mode": "TUNNEL_HOLD", "baseVeto":"decision-context", "cameraContextReasonMask": 4, "cameraContinuityMask": 9, "bwe": 120000})
        add("standbyPrimeMeasurement", 185, {"ready": True, "active": True, "routeAlive": True,
            "duration": 1000, "ratio": 0.03, "loss": 0.04, "cap": 24000, "fps": 12, "outboundLevel": 3, "videoLossCap": 4, "publisherCurrent": True, "publisherDeliveryRatio": .95, "receiptVersion": 9, "localHealthy": True, "secret": "not exported"})
        add("currentPlayoutRetention", 190, {"ready": True, "measured": True, "attempts": 2, "duration": 200,
            "concealment": 22.71, "routeAlive": True, "publisherCurrent": True, "wireFits": True, "secret": "not exported"})
        add("fastSpeechRecoveryDecision", 195, {"ready": True, "measured": True, "attempts": 2, "duration": 200,
            "routeAlive": True, "publisherCurrent": True, "wireFits": True, "receiptVersion": 9,
            "publisherIntervalPresent": True, "publisherScopeCurrent": True, "receiveLossHold": True, "recoveryBlock": "ready", "secret": "not exported"})
        add("frameRequest", 200, {"notified": 1})
        add("cameraDecision", 210, {"tier": 0, "reason":"route-owner"})
        add("standbyPromotionRequest", 211, {"active": True, "attempts": 1})
        add("standbyPromotionAcknowledged", 212, {"active": True})
        add("standbyActivePeerCommitted", 213, {"active": True})
        add("activeTrackBindingBegin", 214, {"route": "audio", "active": True, "ready": True})
        add("activeTrackBindingCommit", 215, {"route": "audio", "active": True, "ready": True, "secret": "not exported"})
        add("nativeFrameSealed", 220, {"route": "audio", "frameType": "unknown"})
        add("nativeFrameSealed", 240, {"route": "audio", "frameType": "unknown"})
        add("nativeFrameEnqueued", 241, {"route": "audio", "frameDirection": "send"})
        add("nativeFrameOpened", 245, {"route": "audio", "frameType": "unknown"})
        add("playoutProof", 246, {"freshPlayout": True, "openedAudio": 1, "emitted": 960, "secret": "not exported"})
        add("nativeFrameSealed", 250, {"route": "video", "frameType": "key"})
        add("framePresented", 300, {"rendered": 4})
        add("framePresented", 450, {"rendered": 5})
        add("fixture-mark", 500, dict(mark, stage="verified"))
        result = summarize_camera_transition(rows)[0]
        self.assertTrue(result["verifiedMarkerObserved"])
        self.assertEqual(result["observedWindowMs"], 400)
        self.assertEqual(result["fastSpeechRecoveryEvidence"][0]["receiptVersion"], 9)
        self.assertEqual(result["fastSpeechRecoveryEvidence"][0]["recoveryBlock"], "ready")
        self.assertTrue(result["fastSpeechRecoveryEvidence"][0]["receiveLossHold"])
        prime = result["standbyPrimeEvidence"][0]
        self.assertTrue(prime["ready"])
        self.assertEqual(prime["cap"], 24000)
        self.assertEqual(prime["outboundLevel"], 3)
        self.assertEqual(prime["videoLossCap"], 4)
        self.assertTrue(prime["publisherCurrent"])
        self.assertEqual(prime["publisherDeliveryRatio"], .95)
        self.assertEqual(prime["receiptVersion"], 9)
        self.assertEqual([r["event"] for r in result["standbyPhaseTiming"]], ["standbyPromotionRequest", "standbyPromotionAcknowledged", "standbyActivePeerCommitted", "activeTrackBindingBegin", "activeTrackBindingCommit"])
        self.assertNotIn("secret", result["standbyPhaseTiming"][-1])
        self.assertEqual(result["audioMediaObservations"]["nativeFrameSealed"]["maxObservedIntervalMs"], 20)
        self.assertEqual(result["audioMediaObservations"]["nativeFrameEnqueuedSend"]["count"], 1)
        self.assertTrue(result["audioPlayoutEvidence"][0]["freshPlayout"])
        self.assertNotIn("secret", result["audioPlayoutEvidence"][0])
        self.assertNotIn("secret", prime)
        retained = result["playoutRetentionEvidence"][0]
        self.assertEqual(retained["atMs"], 90)
        self.assertTrue(retained["ready"])
        self.assertEqual(retained["concealment"],22.71)
        self.assertNotIn("secret", retained)
        recovery = result["fastSpeechRecoveryEvidence"][0]
        self.assertEqual(recovery["atMs"],95)
        self.assertTrue(recovery["ready"])
        self.assertNotIn("secret", recovery)
        self.assertEqual(result["cameraDecisions"][0]["reason"], "route-owner")
        route = result["cameraDecisions"][0]["routeContextObservation"]
        self.assertEqual(route["ageMs"], 10)
        self.assertEqual(route["pairState"], "in-progress")
        self.assertFalse(route["pairOk"])
        self.assertTrue(route["physicalConnected"])
        self.assertNotIn("routeContextObservation", result["cameraDecisions"][1])
        self.assertEqual(result["cameraDecisions"][0]["contextReasons"], ["decisionGap"])
        self.assertTrue(result["cameraDecisions"][0]["continuityEvidence"]["flowing"])
        self.assertTrue(result["cameraDecisions"][0]["continuityEvidence"]["localSpeechOk"])
        self.assertFalse(result["cameraDecisions"][0]["continuityEvidence"]["wireOk"])
        self.assertEqual(result["frameRequests"][0]["atMs"], 100)
        self.assertEqual(result["mediaObservations"]["framePresented"]["maxObservedIntervalMs"], 150)
        self.assertEqual(result["mediaObservations"]["nativeFrameSealedKey"]["firstMs"], 150)
        self.assertFalse(result["routeFrameProvenance"])
        self.assertNotIn("rendered", str(result["mediaObservations"]))

    def test_baseline_failure_keeps_distinct_before_and_after_windows(self):
        def mark(t, scenario, stage, turn=0):
            return {"event":"fixture-mark", "elapsedMs":t, "values":{"turn":turn,"scenario":scenario,"stage":stage,"affected":False}}
        def media(t, event, **values):
            return {"event":event, "elapsedMs":t, "values":values}
        rows = [mark(0,"fixture-baseline","before"), mark(1600,"fixture-baseline","verified"),
                media(2000,"cameraDecision",tier=0,reason="route-owner",action="drop",mode="AUDIO_ONLY_LOCKED",baseVeto="camera-owner",cameraContinuityMask=0,cameraContextReasonMask=0,cameraRepairAdmissionMask=(1<<len(REPAIR_ADMISSION_BITS))-1-(1<<7)),
                media(2300,"framePresented",rendered=1), media(2881.6,"framePresented",rendered=2),
                media(2910,"nativeFrameEnqueued",route="video",frameDirection="send"),
                media(2950,"nativeFrameEnqueued",route="video",frameDirection="receive"),
                media(3000,"nativeFrameEnqueued",route="video",frameDirection="send"),
                mark(3100,"failure-observation","before"), media(3100,"cameraDecision",tier=1,reason="route-owner",action="hold",mode="BASE"),
                media(3200,"framePresented",rendered=3), mark(8100,"failure-observation","after")]
        self.assertEqual(summarize_camera_transition(rows),[])
        result = summarize_camera_failure(rows)
        self.assertEqual(result["turn"],0)
        self.assertEqual(result["phase"],"stable-observation")
        self.assertEqual(result["beforeFailure"]["cameraDecisions"][0]["tier"],0)
        repair=result["beforeFailure"]["cameraDecisions"][0]["repairAdmissionEvidence"]
        self.assertFalse(repair["verificationClampApplied"])
        self.assertTrue(repair["priorBaseCap"])
        self.assertTrue(repair["noPublisherDeficit"])
        self.assertEqual(len(result["beforeFailure"]["cameraDecisions"]),1)
        self.assertEqual(result["afterFailure"]["cameraDecisions"][0]["tier"],1)
        evidence = result["beforeFailure"]["mediaObservations"]
        self.assertEqual(evidence["framePresented"]["maxObservedIntervalMs"],581.6)
        self.assertEqual(evidence["framePresented"]["maxObservedIntervalBoundsMs"],[2300,2881.6])
        self.assertEqual(evidence["nativeFrameEnqueuedSend"]["maxObservedIntervalMs"],90)
        self.assertIsNone(evidence["nativeFrameEnqueuedReceive"]["maxObservedIntervalMs"])
        self.assertTrue(result["tailMarkerObserved"])
        self.assertFalse(result["causalQoeProven"])
        self.assertNotIn("rendered",str(result))
        self.assertIsNone(summarize_camera_failure(rows[:8]))
        self.assertIsNone(summarize_camera_failure(rows+[mark(8200,"relay-retire","before",1)]))
        wrong_turn = rows[:8]+[mark(3100,"failure-observation","before",1)]
        self.assertIsNone(summarize_camera_failure(wrong_turn))

    def test_recovery_failure_pre_window_is_bounded_and_tail_incomplete(self):
        def mark(t, scenario, stage, turn):
            return {"event":"fixture-mark","elapsedMs":t,"values":{"turn":turn,"scenario":scenario,"stage":stage,"affected":True}}
        rows = [mark(0,"fixture-baseline","before",0),mark(1000,"fixture-baseline","verified",0),
                mark(2000,"relay-retire","before",1),
                {"event":"framePresented","elapsedMs":3000,"values":{}},
                {"event":"framePresented","elapsedMs":5501,"values":{}},
                mark(10000,"failure-observation","before",1),
                {"event":"framePresented","elapsedMs":12500,"values":{}}]
        result=summarize_camera_failure(rows)
        self.assertEqual(result["phase"],"unverified-recovery")
        self.assertEqual(result["preWindowStartMs"],5500)
        self.assertEqual(result["beforeFailure"]["mediaObservations"]["framePresented"]["count"],1)
        self.assertEqual(result["beforeFailure"]["mediaObservations"]["framePresented"]["firstMs"],1)
        self.assertFalse(result["tailMarkerObserved"])
        self.assertEqual(result["afterFailure"]["observedWindowMs"],2500)

    def test_repair_admission_mask_must_match_the_existing_decision_and_owner(self):
        sites={"cameraDecision":{"file":"test"},"framePresented":{"file":"test"}}
        manifest={"sourceSha":"a"*40,"files":{},"sites":sites}
        full=(1<<len(REPAIR_ADMISSION_BITS))-1
        admitted=1<<CONTINUITY_BITS.index("repairMeasurementPause")
        def evidence(event, mask, decision):
            return {"schema":"ucr-test-browser-sidecar-v3","clock":"monotonic-ms","sourceSha":"a"*40,"originalSources":{},"sites":sites,
                "limit":LIMIT,"full":False,"active":False,"rejected":0,"rejectionCounts":[],"hookErrors":0,"nativeBundleSha256":None,
                "rows":[{"sequence":1,"event":"trace-start","site":None,"elapsedMs":0,"values":{}},
                        {"sequence":2,"event":event,"site":event,"elapsedMs":1,"values":{"cameraContextReasonMask":0,"cameraContinuityMask":decision,"cameraRepairAdmissionMask":mask}}]}
        self.assertEqual(analyze(evidence("cameraDecision",full,admitted),manifest)["observations"],2)
        self.assertEqual(analyze(evidence("cameraDecision",full-1,0),manifest)["observations"],2)
        # Identity retention can be admitted before transport is ready. Both
        # facts are preserved independently; legacy masks keep their meaning.
        missing_identity = full - (1 << REPAIR_IDENTITY_BITS.index("identityContext"))
        for ready in (False, True):
            doc = evidence("cameraDecision",full,admitted)
            row = doc["rows"][-1]["values"]
            del row["cameraRepairAdmissionMask"]
            row.update(cameraRepairIdentityMask=full, cameraRepairTransportReady=ready)
            self.assertEqual(analyze(doc,manifest)["observations"],2)
            row["cameraRepairIdentityMask"] = missing_identity
            with self.assertRaises(ValueError):
                analyze(doc,manifest)
            row["cameraContinuityMask"] = 0
            self.assertEqual(analyze(doc,manifest)["observations"],2)
            del row["cameraRepairTransportReady"]
            with self.assertRaises(ValueError):
                analyze(doc,manifest)
        for event,mask,decision in [("cameraDecision",full,0),("cameraDecision",full-1,admitted),("cameraDecision",full+1,0),
                                    ("cameraDecision",True,0),("framePresented",full,admitted)]:
            with self.assertRaises(ValueError):
                analyze(evidence(event,mask,decision),manifest)
