import json
import re
from pathlib import Path
import tempfile
import unittest

from tools.field_trace.analyze import PREDICATE_SOURCE_OWNERS, analyze, browser_trace, sfu_trace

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
    (directory / "sfu.tsv").write_text(f"# ucr-sfu-test-v3 unix_start_us=1000000 limit=250000 git_head={SHA} source_git_blobs=src/rtp_forward/mod.rs={SHA};\n"
                                       + "\n".join(rows) + f"\n# end attempted={len(rows)+dropped} dropped={dropped} limit=250000\n", encoding="utf-8")


class TraceReviewTests(unittest.TestCase):
    def test_native_reference_sfu_trace_requires_canonical_routes_and_outcomes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            sfu_file(directory)
            path = directory / "sfu.tsv"
            original = path.read_text().split("# end")[0].replace(
                "\n", f"src/rtp_forward/history.rs={SHA};\n", 1)
            rows = [
                "7\t1100\tVideoIngressFrameType\tsrc/rtp_forward/mod.rs:12:1\t1\t1\t0\t1\t0",
                "8\t1200\tVideoEgressFrameType\tsrc/rtp_forward/mod.rs:14:1\t1\t1\t1\t1\t2",
                "9\t1300\tPliReferencePending\tsrc/rtp_forward/history.rs:15:1\t1\t1\t0\t1\t2",
                "10\t1400\tPliOutcome\tsrc/rtp_forward/mod.rs:16:1\t1\t3\t0\t1\t0",
                "11\t1500\tPliReferencePending\tsrc/rtp_forward/history.rs:17:1\t1\t0\t0\t1\t2",
            ]
            def write(events):
                path.write_text(original + "\n".join(events) + "\n# end attempted=11 dropped=0 limit=250000\n")
            write(rows)
            _, parsed, complete, _, _ = sfu_trace(path)
            self.assertTrue(complete)
            self.assertEqual([row["event"] for row in parsed[-5:]], [
                "VideoIngressFrameType", "VideoEgressFrameType", "PliReferencePending", "PliOutcome", "PliReferencePending"])
            for index, replacement in ((0, rows[0].replace("\t1\t1\t0\t1\t0", "\t9\t1\t0\t1\t0")),
                                       (1, rows[1][:-1] + "0"), (2, rows[2].replace("history.rs", "mod.rs")),
                                       (3, rows[3].replace("\t1\t3\t0", "\t1\t8\t0"))):
                corrupt = list(rows)
                corrupt[index] = replacement
                write(corrupt)
                with self.assertRaises(ValueError):
                    sfu_trace(path)

    def test_native_frame_schema_requires_exact_source_and_only_typed_fields(self):
        from tools.field_trace.analyze import BROWSER_FILES, NATIVE_SDK_FILE
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            data["originalSources"] = {name: {"lines": 100, "sha256": "a"*64} for name in BROWSER_FILES | {NATIVE_SDK_FILE}}
            for row in data["rows"]:
                if row["event"] == "framePresented":
                    row["source"] = {"file": "media_visual.js", "line": 10, "column": 1}
            loc = {"file": NATIVE_SDK_FILE, "line": 10, "column": 1}
            valid = {"n": 7, "ms": 750, "event": "nativeCameraOpened", "source": loc,
                     "frameType": "key", "signedKeyframe": True}
            data["rows"].append(valid)
            path.write_text(json.dumps(data))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-1]["values"], {"frameType": "key", "signedKeyframe": True})
            for corrupt in ({"source": None}, {"source": {"file": "media_visual.js", "line": 10, "column": 1}},
                            {"frameType": "SECRET"}, {"signedKeyframe": 1}, {"ssrc": "SECRET"}, {"bwe": 1},
                            {"event": "cameraDecision"}):
                data["rows"][-1] = {**valid, **corrupt}
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    browser_trace(path, "A")

    def test_audio_wire_and_sfu_marker_observations_are_separate_and_typed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            source = {"file": "webrtc_session.js", "line": 10, "column": 1}
            data["rows"].append({"n": 7, "ms": 750, "event": "audioWireInterval", "source": source,
                "audioScopeStatus": "observed", "opusCapBps": 64000, "opusTier": 4,
                "opusCapStable": True, "audioPacketDelta": 50, "audioRetransmitDelta": 0,
                "aggregateSealedAudioBytes": 14250, "aggregatePlainAudioBytes": 8250, "trackId": "SECRET"})
            path.write_text(json.dumps(data))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-1]["values"]["audioPacketDelta"], 50)
            self.assertEqual(rows[-1]["values"]["aggregatePlainAudioBytes"], 8250)
            self.assertEqual(rows[-1]["values"]["opusCapStable"], True)
            self.assertNotIn("trackId", rows[-1]["values"])
            data["rows"][-1]["audioScopeStatus"] = "SECRET"
            path.write_text(json.dumps(data))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertNotIn("audioScopeStatus", rows[-1]["values"])
            data["rows"][-1]["source"] = None
            path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                browser_trace(path, "A")
            sfu_file(directory)
            path = directory / "sfu.tsv"
            original = path.read_text()
            stem = original.split("# end")[0]
            extra = [
                "7\t1100\tAudioIngressEnvelope\tsrc/rtp_forward/mod.rs:78:1\t2\t285\t1\t1\t0",
                "8\t1200\tAudioIngressEnvelope\tsrc/rtp_forward/mod.rs:78:1\t1\t495\t1\t1\t0",
                "9\t1300\tAudioRepairWrite\tsrc/rtp_forward/history.rs:78:1\t1\t333\t0\t1\t2"]
            valid = stem + "\n".join(extra) + "\n# end attempted=9 dropped=0 limit=250000\n"
            path.write_text(valid)
            _, rows, complete, _, _ = sfu_trace(path)
            self.assertTrue(complete)
            self.assertEqual(rows[-3]["values"], {"a": 2, "b": 285, "c": 1})
            self.assertEqual(rows[-2]["values"], {"a": 1, "b": 495, "c": 1})
            self.assertEqual(rows[-1]["values"], {"a": 1, "b": 333, "c": 0})
            for bad in (valid.replace("\t2\t285\t1\t1\t0", "\t4\t285\t1\t1\t0"),
                        valid.replace("\t1\t333\t0\t1\t2", "\t2\t333\t0\t1\t2")):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    sfu_trace(path)


    def test_rtp_observation_provenance_and_legacy_encoder_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            original["rows"].append({"n": 7, "ms": 750, "event": "encoderStatsCandidate",
                "source": {"file": "webrtc_session.js", "line": 12, "column": 2}, "candidateIdentityKnown": True})
            path.write_text(json.dumps(original))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-1]["source"]["file"], "webrtc_session.js")
            for name in ("transport_route.js", "media_recovery.js", "media_audio.js", "media_devices.js", "media_visual.js", "media_peer.js", "media_rtp_observation.js"):
                original["originalSources"][name] = {"lines": 100, "sha256": "d"*64}
            for row in original["rows"]:
                if row["event"] == "framePresented":
                    row["source"] = {"file": "media_visual.js", "line": 12, "column": 2}
            original["rows"][-1]["source"]["file"] = "media_rtp_observation.js"
            for i, event in enumerate(("rtcpCandidate", "rtcpPausedEcho", "rtcpReportClassified", "rtcpAbsent", "rtcpRouteInvalidate", "rtcpProjection"), 8):
                original["rows"].append({"n": i, "ms": 750+i, "event": event,
                    "source": {"file": "media_rtp_observation.js", "line": i, "column": 1}, "ready": True,
                    "ssrc": 123456789, "reportId": "PRIVATE_REPORT"})
            path.write_text(json.dumps(original))
            _, rows, _, manifest = browser_trace(path, "A")
            self.assertIn("media_rtp_observation.js", manifest)
            self.assertTrue(all(row["source"]["file"] == "media_rtp_observation.js" for row in rows[-7:]))
            self.assertTrue(all("ssrc" not in row["values"] and "reportId" not in row["values"] for row in rows[-7:]))
            for index in range(6, 13):
                for invalid in (None, {"file": "webrtc_session.js", "line": 12, "column": 2}):
                    wrong = json.loads(json.dumps(original))
                    wrong["rows"][index]["source"] = invalid
                    path.write_text(json.dumps(wrong))
                    with self.assertRaisesRegex(ValueError, "outside observation owner provenance"):
                        browser_trace(path, "A")

    def test_peer_owner_manifest_requires_exact_transaction_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            for name in ("transport_route.js", "media_recovery.js", "media_audio.js", "media_devices.js", "media_visual.js", "media_peer.js"):
                original["originalSources"][name] = {"lines": 100, "sha256": "d"*64}
            for row in original["rows"]:
                if row["event"] == "framePresented":
                    row["source"] = {"file": "media_visual.js", "line": 12, "column": 2}
            for i, event in enumerate(("peerNegotiationBegin", "peerOfferOwned", "peerAnswerAcknowledged", "peerPrefetchClose", "peerCloseAcknowledged", "peerLocalTeardown"), 7):
                original["rows"].append({"n": i, "ms": 750+i, "event": event,
                    "source": {"file": "media_peer.js", "line": i, "column": 1}, "ready": True,
                    "offerId": "PRIVATE_OFFER", "bearer": "PRIVATE_TOKEN"})
            path.write_text(json.dumps(original))
            _, rows, _, manifest = browser_trace(path, "A")
            self.assertIn("media_peer.js", manifest)
            self.assertTrue(all(row["source"]["file"] == "media_peer.js" for row in rows[-6:]))
            self.assertTrue(all("offerId" not in row["values"] and "bearer" not in row["values"] for row in rows[-6:]))
            for index in range(6, 12):
                for invalid in (None, {"file": "webrtc_session.js", "line": 12, "column": 2}):
                    wrong = json.loads(json.dumps(original))
                    wrong["rows"][index]["source"] = invalid
                    path.write_text(json.dumps(wrong))
                    with self.assertRaisesRegex(ValueError, "outside peer owner provenance"):
                        browser_trace(path, "A")

    def test_visual_owner_manifest_requires_exact_render_and_resume_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            for name in ("transport_route.js", "media_recovery.js", "media_audio.js", "media_devices.js", "media_visual.js"):
                original["originalSources"][name] = {"lines": 100, "sha256": "d"*64}
            location = {"file": "media_visual.js", "line": 12, "column": 2}
            for row in original["rows"]:
                if row["event"] == "framePresented":
                    row["source"] = location
            original["rows"].append({"n": 7, "ms": 750, "event": "visibleVideoResume", "source": location,
                                     "wanted": True, "ready": True, "videoTrackId": "PRIVATE_TRACK"})
            path.write_text(json.dumps(original))
            _, rows, _, manifest = browser_trace(path, "A")
            self.assertEqual(rows[3]["source"]["file"], "media_visual.js")
            self.assertEqual(rows[-1]["source"]["file"], "media_visual.js")
            self.assertTrue(rows[-1]["values"]["wanted"])
            self.assertNotIn("videoTrackId", rows[-1]["values"])
            self.assertIn("media_visual.js", manifest)
            for index in (3, 6):
                for invalid in (None, {"file": "webrtc_session.js", "line": 12, "column": 2}):
                    wrong = json.loads(json.dumps(original))
                    wrong["rows"][index]["source"] = invalid
                    path.write_text(json.dumps(wrong))
                    with self.assertRaisesRegex(ValueError, "outside visual owner provenance"):
                        browser_trace(path, "A")

    def test_transport_owner_manifest_and_no_route_identity_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            original["originalSources"]["transport_route.js"] = {"lines": 100, "sha256": "b"*64}
            original["rows"].append({"n": 7, "ms": 750, "event": "transportObservation",
                "source": {"file":"transport_route.js","line":2,"column":1},
                "privateMode":True,"privacyBlocked":True,"trafficAdvancing":True,"pairId":"private-id"})
            path.write_text(json.dumps(original))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertTrue(rows[-1]["values"]["privacyBlocked"])
            self.assertNotIn("pairId", rows[-1]["values"])
            del original["originalSources"]["transport_route.js"]
            path.write_text(json.dumps(original))
            with self.assertRaises(ValueError):
                browser_trace(path, "A")

    def test_recovery_owner_manifest_and_no_offer_identity_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            original["originalSources"]["transport_route.js"] = {"lines": 100, "sha256": "b"*64}
            original["originalSources"]["media_recovery.js"] = {"lines": 100, "sha256": "c"*64}
            original["rows"].append({"n": 7, "ms": 750, "event": "recoveryReplacement",
                "source": {"file":"media_recovery.js","line":2,"column":1},
                "failedNegotiatedRoute":True,"iceState":"disconnected","owner":"private-offer"})
            path.write_text(json.dumps(original))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertTrue(rows[-1]["values"]["failedNegotiatedRoute"])
            self.assertNotIn("owner", rows[-1]["values"])
            del original["originalSources"]["media_recovery.js"]
            path.write_text(json.dumps(original))
            with self.assertRaises(ValueError):
                browser_trace(path, "A")

    def test_audio_owner_manifest_and_distinct_source_and_delivery(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            for name in ("transport_route.js", "media_recovery.js", "media_audio.js"):
                original["originalSources"][name] = {"lines": 100, "sha256": "d"*64}
            original["rows"].extend([{"n": 7, "ms": 750, "event": "voiceReanswer",
                "source": {"file":"media_audio.js","line":2,"column":1}, "ptime":40,"trackId":"secret"},
                {"n":8,"ms":751,"event":"cadenceEvidence","source":{"file":"webrtc_session.js","line":10,"column":1},
                "sourceProduction":"current","deliveryQuality":"loss","sourceObservedFps":13,"primedRepairRetained":True,"primedRetentionCeiling":10}])
            path.write_text(json.dumps(original))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertNotIn("trackId", rows[-2]["values"])
            self.assertEqual(rows[-1]["values"]["sourceProduction"],"current")
            self.assertEqual(rows[-1]["values"]["deliveryQuality"],"loss")
            self.assertEqual(rows[-1]["values"]["primedRetentionCeiling"],10)
            del original["originalSources"]["media_audio.js"]
            path.write_text(json.dumps(original))
            with self.assertRaises(ValueError):
                browser_trace(path, "A")

    def test_device_owner_manifest_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            for name in ("transport_route.js", "media_recovery.js", "media_audio.js", "media_devices.js"):
                original["originalSources"][name] = {"lines": 100, "sha256": "d"*64}
            original["rows"].append({"n": 7, "ms": 750, "event": "deviceSwitchCommit",
                "source": {"file": "media_devices.js", "line": 12, "column": 2}, "phase": "audio",
                "enabled": True, "publishedSenders": 1, "duration": 25, "deviceId": "secret", "label": "secret"})
            path.write_text(json.dumps(original))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-1]["source"]["file"], "media_devices.js")
            self.assertEqual(rows[-1]["values"]["publishedSenders"], 1)
            self.assertNotIn("deviceId", rows[-1]["values"])
            self.assertNotIn("label", rows[-1]["values"])
            source = original["rows"][-1]["source"]
            for invalid in (None, {"file": "webrtc_session.js", "line": 12, "column": 2}):
                original["rows"][-1]["source"] = invalid
                path.write_text(json.dumps(original))
                with self.assertRaises(ValueError):
                    browser_trace(path, "A")
            original["rows"][-1]["source"] = source
            del original["originalSources"]["media_devices.js"]
            path.write_text(json.dumps(original))
            with self.assertRaises(ValueError):
                browser_trace(path, "A")

    def test_camera_predicate_provenance_and_typed_streak(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            original["rows"].extend([
                {"n": 7, "ms": 750, "event": "visualSourceProof", "source": {"file": "webrtc_session.js", "line": 12, "column": 2},
                 "encoderIdentityKnown": False, "encoderComparable": False, "sourceProduction": "recent", "primeVideoSender": "secret"},
                {"n": 8, "ms": 751, "event": "primedDeliveryProof", "source": {"file": "webrtc_session.js", "line": 13, "column": 2},
                 "partialReceived": 12, "partialSent": 13, "partialLossless": False, "publisherEpoch": "secret"},
                {"n": 9, "ms": 752, "event": "returnGate", "source": {"file": "webrtc_session.js", "line": 14, "column": 2},
                 "voiceFirstReports": 4, "voiceFirstElapsedMs": 3000, "resumeBase": True, "reportCountEligible": True, "reportSerial": "secret"}])
            path.write_text(json.dumps(original))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertFalse(rows[-3]["values"]["encoderComparable"])
            self.assertEqual(rows[-2]["values"]["partialReceived"], 12)
            self.assertEqual(rows[-1]["values"]["voiceFirstReports"], 4)
            self.assertTrue(rows[-1]["values"]["resumeBase"])
            self.assertNotIn("primeVideoSender", rows[-3]["values"])
            self.assertNotIn("publisherEpoch", rows[-2]["values"])
            self.assertNotIn("reportSerial", rows[-1]["values"])
            for invalid in (None, {"file": "media_arbiter.js", "line": 14, "column": 2}):
                original["rows"][-1]["source"] = invalid
                path.write_text(json.dumps(original))
                with self.assertRaises(ValueError):
                    browser_trace(path, "A")

    def test_predicate_analyzer_owners_match_the_actual_instrumentation(self):
        generator_path = Path(__file__).parent / "field_trace" / "generate.mjs"
        declared = re.findall(r"^p\('([^']+)','([^']+)'", generator_path.read_text(), re.M)
        for event, expected in PREDICATE_SOURCE_OWNERS.items():
            with self.subTest(event=event):
                owners = [file for file, name in declared if name == event]
                self.assertEqual(owners, [expected])

    def test_receipt_predicates_require_their_distinct_canonical_owners(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            publisher = {"n": 7, "ms": 750, "event": "publisherDeliveryGate",
                         "source": {"file": "media_arbiter.js", "line": 12, "column": 2},
                         "publisherEligible": False, "transitionGap": True,
                         "publisherId": "PRIVATE_TOKEN"}
            gap = {"n": 8, "ms": 751, "event": "verifiedReceiptGapGate",
                   "source": {"file": "webrtc_session.js", "line": 13, "column": 2},
                   "verifiedReceiptGap": False, "gapFlowing": True}
            original["rows"].extend([publisher, gap])
            path.write_text(json.dumps(original))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertTrue(rows[-2]["values"]["transitionGap"])
            self.assertFalse(rows[-2]["values"]["publisherEligible"])
            self.assertNotIn("publisherId", rows[-2]["values"])
            self.assertTrue(rows[-1]["values"]["gapFlowing"])
            for event, wrong in ((publisher, "webrtc_session.js"), (gap, "media_arbiter.js")):
                correct = event["source"]["file"]
                event["source"]["file"] = wrong
                path.write_text(json.dumps(original))
                with self.assertRaisesRegex(ValueError, "camera predicate outside"):
                    browser_trace(path, "A")
                event["source"]["file"] = correct
                source = event["source"]
                event["source"] = None
                path.write_text(json.dumps(original))
                with self.assertRaisesRegex(ValueError, "camera predicate outside"):
                    browser_trace(path, "A")
                event["source"] = source

    def test_failed_call_observation_marker_cannot_claim_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            original = json.loads(path.read_text())
            marker = {"n": 7, "ms": 750, "event": "scenario-marker", "source": None,
                      "scenario": "failure-observation", "markerOrigin": "fixture",
                      "stage": "before", "turn": 1, "configuredLossPct": 3,
                      "configuredRttMs": 100, "affected": True}
            original["rows"].append(marker)
            path.write_text(json.dumps(original))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-1]["values"]["scenario"], "failure-observation")
            marker["stage"] = "verified"
            path.write_text(json.dumps(original))
            with self.assertRaisesRegex(ValueError, "invalid scenario marker"):
                browser_trace(path, "A")

    def test_failed_tail_distinguishes_recovered_from_right_censored_and_missing(self):
        for recovered in (False, True, None):
            with self.subTest(recovered=recovered), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                browser_file(directory, 0)
                browser_file(directory, 1)
                sfu_file(directory)
                path = directory / "browser-0.json"
                data = json.loads(path.read_text())
                marker = {"event": "scenario-marker", "source": None, "scenario": "failure-observation",
                          "markerOrigin": "fixture", "turn": 1, "configuredLossPct": 3,
                          "configuredRttMs": 100, "affected": True}
                data["rows"].append({**marker, "n": 7, "ms": 750, "stage": "before"})
                if recovered is True:
                    data["rows"].append({"n": 8, "ms": 4750, "event": "framePresented",
                                         "source": data["rows"][3]["source"], "rendered": 3})
                if recovered is not None:
                    data["rows"].append({**marker, "n": len(data["rows"])+1, "ms": 5750, "stage": "after"})
                path.write_text(json.dumps(data))
                report, _ = analyze(directory, same_host=True)
                tail = report["browser_A"]["failed_observation_tails"][0]
                self.assertEqual(tail["last_before_frame_ms"], 700)
                if recovered is True:
                    self.assertEqual(tail["observed_callback_gap_ms"], 4050)
                    self.assertIsNone(tail["censored_callback_gap_lower_bound_ms"])
                elif recovered is False:
                    self.assertEqual(tail["censored_callback_gap_lower_bound_ms"], 5050)
                    self.assertIsNone(tail["observed_callback_gap_ms"])
                else:
                    self.assertEqual(tail["marker_status"], "incomplete")
                    self.assertIsNone(tail["censored_callback_gap_lower_bound_ms"])
                self.assertEqual(report["browser_B"]["failed_observation_tails"], [])

    def test_recovery_fields_are_bounded_and_clock_cannot_reverse(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            source = data["rows"][1]["source"]
            data["rows"].extend([
                {"n": 7, "ms": 750, "event": "boundaryEvidence", "source": source, "boundaryUsed": True,
                 "boundaryLocalCredit": True, "measuredBoundaryCredit": True},
                {"n": 8, "ms": 760, "event": "speechPauseEvidence", "source": source,
                 "speechPauseOwned": True, "speechPauseReady": False, "speechPauseReason": "subscriber-window",
                 "downlinkExpected": 50, "downlinkLost": 2, "downlinkIntervalMatches": False, "serial": "SECRET"},
                {"n": 9, "ms": 770, "event": "speechPauseEvidence", "source": source, "speechPauseReason": "SECRET"},
                {"n": 10, "ms": 780, "event": "floorOwnerObserved", "source": source, "ownerPhase": "active",
                 "floorOwnerStatus": "unobserved", "provedFps": 10, "speechOwnerContext": True, "publisherGeneration": "SECRET"},
                {"n": 11, "ms": 781, "event": "floorOwnerCommitted", "source": source, "ownerPhase": "speech",
                 "pausedSpeechCamera": True, "cameraSettled": True, "targetTier": 0},
                {"n": 12, "ms": 782, "event": "cadenceEvidence", "source": source, "visualMode": "constrained-return",
                 "cadenceBlock": "SECRET", "chosenFps": 10, "returnCadence": 10, "wireFits": True},

            ])
            path.write_text(json.dumps(data))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-6]["values"]["boundaryLocalCredit"], True)
            self.assertEqual(rows[-5]["values"]["speechPauseReason"], "subscriber-window")
            self.assertEqual(rows[-5]["values"]["downlinkExpected"], 50)
            self.assertNotIn("serial", rows[-5]["values"])
            self.assertNotIn("speechPauseReason", rows[-4]["values"])
            self.assertEqual(rows[-3]["values"]["floorOwnerStatus"], "unobserved")
            self.assertEqual(rows[-3]["values"]["provedFps"], 10)
            self.assertNotIn("publisherGeneration", rows[-3]["values"])
            self.assertEqual(rows[-2]["values"]["ownerPhase"], "speech")
            self.assertEqual(rows[-1]["values"]["visualMode"], "constrained-return")
            self.assertEqual(rows[-1]["values"]["chosenFps"], 10)
            self.assertNotIn("cadenceBlock", rows[-1]["values"])
            data["rows"][-1]["ms"] = 700
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "invalid browser event"):
                browser_trace(path, "A")

    def test_final_wire_ledger_is_typed_source_bound_and_not_delivery_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            source = {"file": "webrtc_session.js", "line": 10, "column": 1}
            data["rows"].extend([
                {"n": 7, "ms": 750, "event": "cameraWireSettled", "source": source,
                 "wireClassification": "degraded-unfit", "wirePlanState": "accepted-parameters",
                 "wireFits": False, "wirePayloadBps": 16000, "wireFps": 2, "wireFramingBps": 5120,
                 "wireRepairBps": 4000, "wireAvailableBps": 147351.75, "wireHeadroomBps": -13096.25,
                 "voiceReserveBps": 135328, "wire": 160448, "trackId": "SECRET"},
                {"n": 8, "ms": 751, "event": "cameraWireFailed", "source": source,
                 "wireClassification": "SECRET", "wirePlanState": "SECRET", "wirePayloadBps": "SECRET"}
            ])
            path.write_text(json.dumps(data))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-2]["values"]["wireClassification"], "degraded-unfit")
            self.assertEqual(rows[-2]["values"]["wirePlanState"], "accepted-parameters")
            self.assertEqual(rows[-2]["values"]["wireFps"], 2)
            self.assertEqual(rows[-2]["values"]["wireHeadroomBps"], -13096.25)
            self.assertFalse(rows[-2]["values"]["wireFits"])
            self.assertNotIn("trackId", rows[-2]["values"])
            self.assertNotIn("repairEstimateMs", rows[-2]["values"])
            self.assertEqual(rows[-1]["values"], {})
            data["rows"][-1]["source"] = None
            path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                browser_trace(path, "A")

    def test_camera_mid_relationship_and_floor_rejection_are_content_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            for name in ("transport_route.js", "media_recovery.js", "media_audio.js", "media_devices.js", "media_visual.js", "media_peer.js", "media_rtp_observation.js"):
                data["originalSources"][name] = {"lines": 100, "sha256": "d"*64}
            for row in data["rows"]:
                if row["event"] == "framePresented":
                    row["source"] = {"file": "media_visual.js", "line": 12, "column": 2}
            session_source = {"file": "webrtc_session.js", "line": 12, "column": 2}
            observation_source = {"file": "media_rtp_observation.js", "line": 12, "column": 2}
            data["rows"].extend([
                {"n": 7, "ms": 750, "event": "encoderStatsCandidate", "source": observation_source,
                 "candidateActiveKnown": True, "candidateInactive": False, "candidateMidKnown": True,
                 "cameraMidKnown": True, "candidateCameraMidMatches": True, "mid": "SECRET", "ssrc": 987654321},
                {"n": 8, "ms": 760, "event": "encoderStatsCandidate", "source": observation_source,
                 "candidateActiveKnown": "SECRET", "candidateInactive": 7, "candidateCameraMidMatches": "SECRET"},
                {"n": 9, "ms": 770, "event": "floorOwnerEligibility", "source": session_source,
                 "floorContextReject": "not-configured", "floorAnchorReject": "owner-context", "floorRetireReason": "none",
                 "deliverySource": "motion", "sender": "SECRET"},
                {"n": 10, "ms": 780, "event": "floorOwnerEligibility", "source": session_source,
                 "floorContextReject": "SECRET", "floorAnchorReject": "SECRET", "floorRetireReason": "SECRET"},
            ])
            path.write_text(json.dumps(data))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-4]["values"]["candidateCameraMidMatches"], True)
            self.assertEqual(rows[-4]["values"]["candidateInactive"], False)
            self.assertNotIn("mid", rows[-4]["values"])
            self.assertNotIn("ssrc", rows[-4]["values"])
            self.assertEqual(rows[-3]["values"], {})
            self.assertEqual(rows[-2]["values"]["floorContextReject"], "not-configured")
            self.assertEqual(rows[-2]["values"]["floorAnchorReject"], "owner-context")
            self.assertEqual(rows[-2]["values"]["floorRetireReason"], "none")
            self.assertNotIn("sender", rows[-2]["values"])
            self.assertEqual(rows[-1]["values"], {})
            for source in (None, observation_source):
                data["rows"][-1]["source"] = source
                path.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, "camera predicate outside"):
                    browser_trace(path, "A")

    def test_primed_gate_and_exact_rr_relationship_remain_typed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            for name in ("transport_route.js", "media_recovery.js", "media_audio.js", "media_devices.js", "media_visual.js", "media_peer.js", "media_rtp_observation.js"):
                data["originalSources"][name] = {"lines": 100, "sha256": "d"*64}
            for row in data["rows"]:
                if row["event"] == "framePresented":
                    row["source"] = {"file": "media_visual.js", "line": 12, "column": 2}
            session_source = {"file": "webrtc_session.js", "line": 12, "column": 2}
            observation_source = {"file": "media_rtp_observation.js", "line": 12, "column": 2}
            data["rows"].extend([
                {"n": 7, "ms": 750, "event": "rtcpCandidate", "source": observation_source,
                 "reportOutboundKnown": True, "reportOutboundActiveKnown": True, "reportOutboundInactive": False,
                 "reportOutboundMidKnown": True, "cameraMidKnown": True, "reportCameraMidMatches": True,
                 "localId": "SECRET", "mid": "SECRET"},
                {"n": 8, "ms": 760, "event": "primedCadenceEligibility", "source": session_source,
                 "primedRepairFps": None, "primedRepair": True, "primedLimit": 5, "receiveLost": -1,
                 "primedReceiveGate": False, "primedSpeechGate": False, "startupAdjustmentCadence": False,
                 "localConcealedPct": 5.32, "primedRepairLossRange": False, "ssrc": 987654321},
                {"n": 9, "ms": 770, "event": "primedRepairReadback", "source": session_source,
                 "singleEncoding": True, "encodingActive": True, "readbackCapMatches": True, "readbackFpsKnown": True},
                {"n": 10, "ms": 780, "event": "primedCadenceEligibility", "source": session_source,
                 "primedReceiveGate": "SECRET", "primedRepairFps": "SECRET", "primedLimit": "SECRET"},
            ])
            path.write_text(json.dumps(data))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertTrue(rows[-4]["values"]["reportCameraMidMatches"])
            self.assertNotIn("localId", rows[-4]["values"])
            self.assertNotIn("mid", rows[-4]["values"])
            self.assertEqual(rows[-3]["values"]["primedLimit"], 5)
            self.assertEqual(rows[-3]["values"]["receiveLost"], -1)
            self.assertFalse(rows[-3]["values"]["primedReceiveGate"])
            self.assertEqual(rows[-3]["values"]["localConcealedPct"], 5.32)
            self.assertNotIn("ssrc", rows[-3]["values"])
            self.assertTrue(rows[-2]["values"]["readbackFpsKnown"])
            self.assertEqual(rows[-1]["values"], {})
            for source in (None, observation_source):
                data["rows"][-1]["source"] = source
                path.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, "camera predicate outside"):
                    browser_trace(path, "A")

    def test_exact_camera_encoder_summary_is_typed_and_session_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            source = {"file": "webrtc_session.js", "line": 12, "column": 2}
            data["rows"].extend([
                {"n": 7, "ms": 750, "event": "cameraEncoderInterval", "source": source,
                 "cameraEncoderStatus": "observed", "cameraEncoderComparable": True, "cameraEncoderAdvanced": True,
                 "cameraEncoderFps": 5, "mid": "SECRET", "ssrc": 987654321},
                {"n": 8, "ms": 760, "event": "cameraEncoderInterval", "source": source,
                 "cameraEncoderStatus": "SECRET", "cameraEncoderComparable": 7, "cameraEncoderFps": "SECRET"},
            ])
            path.write_text(json.dumps(data))
            _, rows, _, _ = browser_trace(path, "A")
            self.assertEqual(rows[-2]["values"], {"cameraEncoderStatus": "observed", "cameraEncoderComparable": True,
                                                   "cameraEncoderAdvanced": True, "cameraEncoderFps": 5})
            self.assertEqual(rows[-1]["values"], {})
            data["rows"][-1]["source"] = None
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "camera predicate outside"):
                browser_trace(path, "A")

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

    def test_playout_baseline_and_proof_retained_without_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for side in (0, 1):
                browser_file(directory, side)
            path = directory / "browser-1.json"
            original = json.loads(path.read_text())
            source = original["rows"][1]["source"]
            original["rows"].extend([
                {"n": 7, "ms": 750, "event": "playoutWindow", "source": source, "baselinePresent": False, "earlyBaseline": True,
                 "receiverKnown": True, "comparable": False, "counterRollback": False,
                 "sampleElapsedMs": 1000, "neteqEmittedDelta": 46000, "receiverId": "PRIVATE_TOKEN"},
                {"n": 8, "ms": 900, "event": "playoutProof", "source": source, "freshPlayout": True,
                 "sampledNetEq": True, "adapterOpenedDelta": 42, "neteqConcealedDelta": 240, "concealment": 0.5},
            ])
            path.write_text(json.dumps(original))
            sfu_file(directory)
            report, timeline = analyze(directory, same_host=True)
            window, proof = [row for row in timeline if row["event"] in ("playoutWindow", "playoutProof")]
            self.assertEqual(window["values"]["baselinePresent"], False)
            self.assertEqual(window["values"]["earlyBaseline"], True)
            self.assertEqual(window["values"]["neteqEmittedDelta"], 46000)
            self.assertNotIn("receiverId", window["values"])
            self.assertEqual(proof["values"]["neteqConcealedDelta"], 240)
            self.assertEqual(report["browser_B"]["events"]["playoutProof"], 1)

    def test_receipt_evidence_is_scoped_and_rejects_noncanonical_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            browser_file(directory, 1)
            sfu_file(directory)
            path = directory / "sfu.tsv"
            original = path.read_text()
            event = "7\t1100\tReceiptEvidence\tsrc/rtp_forward/feedback.rs:78:1\t5\t65535\t33\t1\t2"
            source = original.replace("# end attempted=6", event + "\n# end attempted=7")
            path.write_text(source)
            report, timeline = analyze(directory, same_host=True)
            self.assertTrue(report["complete_recording"])
            row = next(item for item in timeline if item["event"] == "ReceiptEvidence")
            self.assertEqual(row["route"], [1, 2])
            self.assertEqual(row["values"], {"a": 5, "b": 65535, "c": 33})
            self.assertEqual(report["receipt_evidence_counts"], [
                {"source": "A", "target": "B", "reason": "expired", "coherent": True, "count": 1}])
            for bad in (event.replace("\t5\t65535", "\t6\t65535"),
                        event.replace("\t65535\t33", "\t65536\t33"),
                        event.replace("\t33\t1\t2", "\t64\t1\t2")):
                path.write_text(source.replace(event, bad))
                with self.assertRaisesRegex(ValueError, "invalid receipt evidence"):
                    analyze(directory, same_host=True)

    def test_receipt_mode_and_publisher_motion_are_bounded_and_source_scoped(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            browser_file(directory, 1)
            sfu_file(directory)
            path = directory / "sfu.tsv"
            original = path.read_text()
            mode = "7\t1100\tReceiptMode\tsrc/rtp_forward/feedback.rs:78:1\t6\t0\t0\t1\t0"
            motion = "8\t1200\tPublisherMotionEvidence\tsrc/rtp_forward/feedback.rs:79:1\t6\t1\t65535\t1\t0"
            success = "9\t1300\tPublisherMotionEvidence\tsrc/rtp_forward/feedback.rs:79:1\t8\t0\t30\t2\t0"
            absent = "10\t1400\tReceiptMode\tsrc/rtp_forward/feedback.rs:78:1\t9\t0\t0\t2\t0"
            source = original.replace("# end attempted=6", "\n".join([mode, motion, success, absent, "# end attempted=10"]))
            path.write_text(source)
            report, timeline = analyze(directory, same_host=True)
            self.assertTrue(report["complete_recording"])
            self.assertEqual(report["receipt_mode_counts"], [
                {"source": "A", "mode": 6, "count": 1},
                {"source": "B", "mode": None, "count": 1},
            ])
            self.assertEqual(report["publisher_motion_reason_counts"], [
                {"source": "A", "mode": 6, "reason": "mode-below-7", "count": 1},
                {"source": "B", "mode": 8, "reason": "observed", "count": 1},
            ])
            self.assertTrue(any(row["event"] == "PublisherMotionEvidence" for row in timeline))
            for old, bad in [
                (mode, mode.replace("\t6\t0", "\t10\t0")),
                (mode, mode.replace("\t1\t0", "\t1\t2")),
                (motion, motion.replace("\t6\t1", "\t6\t0")),
                (success, success.replace("\t8\t0", "\t8\t22")),
                (success, success.replace("\t0\t30", "\t0\t121")),
            ]:
                path.write_text(source.replace(old, bad))
                with self.assertRaisesRegex(ValueError, "invalid (receipt mode|publisher motion)"):
                    analyze(directory, same_host=True)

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

    def test_padding_is_not_media_delivery_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            browser_file(directory, 1)
            sfu_file(directory)
            path = directory / "sfu.tsv"
            source = path.read_text().replace("Egress\tsrc/rtp_forward/mod.rs:50:1\t1\t1\t0\t2\t1", "EgressPadding\tsrc/rtp_forward/mod.rs:50:1\t1\t1\t0\t2\t1")
            path.write_text(source)
            report, _ = analyze(directory, same_host=True)
            self.assertTrue(report["sfu_payload_distinguished"])
            self.assertFalse(report["isolated_fixture_trace_complete"])
            self.assertEqual(len(report["sfu_transmitted_direction_counts"]), 3)
            self.assertEqual(report["sfu_events"]["EgressPadding"], 1)
            path.write_text(source.replace("ucr-sfu-test-v3", "ucr-sfu-test-v2"))
            with self.assertRaisesRegex(ValueError, "invalid SFU event schema"):
                analyze(directory)

    def test_unfinished_video_gap_is_lower_bound_not_a_presented_frame(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            browser_file(directory, 0)
            browser_file(directory, 1)
            sfu_file(directory)
            path = directory / "browser-0.json"
            data = json.loads(path.read_text())
            data["rows"].append({"n": 7, "ms": 1900, "event": "cached-counters", "source": None})
            path.write_text(json.dumps(data))
            report, _ = analyze(directory, same_host=True)
            gaps = report["browser_A_gap_windows"]
            self.assertEqual(gaps["total_gaps_over_500_ms"], 1)
            self.assertTrue(gaps["open_tail_over_500_ms"])
            self.assertEqual(gaps["largest_windows"][-1]["open_tail_lower_bound_ms"], 1200)
            self.assertIsNone(gaps["largest_windows"][-1]["observed_callback_gap_ms"])
            self.assertEqual(report["browser_A"]["max_observed_callback_gap_ms"], 600)
            data["rows"][-1] = {"n": 7, "ms": 750, "event": "leave", "source": None}
            data["rows"].append({"n": 8, "ms": 1900, "event": "cached-counters", "source": None})
            path.write_text(json.dumps(data))
            report, _ = analyze(directory, same_host=True)
            self.assertFalse(report["browser_A_gap_windows"]["open_tail_over_500_ms"])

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
