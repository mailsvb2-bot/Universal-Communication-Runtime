#!/usr/bin/env python3
"""Offline, content-free three-way field trace review. No network or uploads."""
import argparse
from collections import Counter
from bisect import bisect_left, bisect_right
import json
import math
from pathlib import Path
import re

MAX_BYTES = 128 * 1024 * 1024
LEGACY_BROWSER_FILES = {"client.js", "webrtc_session.js", "media_diagnostics.js", "media_arbiter.js"}
ROUTE_BROWSER_FILES = LEGACY_BROWSER_FILES | {"transport_route.js"}
RECOVERY_BROWSER_FILES = ROUTE_BROWSER_FILES | {"media_recovery.js"}
AUDIO_BROWSER_FILES = RECOVERY_BROWSER_FILES | {"media_audio.js"}
DEVICE_BROWSER_FILES = AUDIO_BROWSER_FILES | {"media_devices.js"}
VISUAL_BROWSER_FILES = DEVICE_BROWSER_FILES | {"media_visual.js"}
PEER_BROWSER_FILES = VISUAL_BROWSER_FILES | {"media_peer.js"}
BROWSER_FILES = PEER_BROWSER_FILES | {"media_rtp_observation.js"}
EVENTS = set("""trace-start scenario-marker cached-counters rtp-sample diagnostic-other join leave network-suspension authorization-probe authorization-retry authorization-unavailable local-media-restore-failed interface-change offline online loop-pause ice-verified remote-silent-own-leg-kept ice-verification-timeout ice-server-error selected-path uplink-stalled path-stalled path-degraded audio-receive-stalled audio-receive-resumed receive-stalled receive-resumed remote-silent video-tier voice-packetization remote-video-state offer-received answer-ready ice-connected e2ee-active first-frame mls-admitted call-state media-retired controlBegin controlResult suspendRequest suspendCommit restoreAttempt heartbeatBegin heartbeatAdmitted heartbeatFailure networkHint foregroundChange voiceReanswer rtpOwner playoutWindow playoutProof cameraDecision cameraWaitReport cameraWaitReadiness routeDecision framePresented visibleVideoResume peerNegotiationBegin peerOfferOwned peerAnswerAcknowledged peerPrefetchClose peerCloseAcknowledged peerLocalTeardown speechQuorum cameraBudget cameraHold visualPlan boundaryEvidence speechPauseEvidence floorOwnerEligibility floorOwnerObserved floorOwnerCommitted cadenceEvidence audioWireInterval cameraWireRetained cameraWireDeferred cameraWireRetired cameraWireSettled cameraWireFailed transportObservation recoveryNegotiated recoveryRouteChecked recoveryTimeout recoveryReplacement audioBinding audioLoaderBypass audioPreference deviceCaptureRequest deviceCaptureRetired deviceCaptureCommit deviceSwitchBegin deviceSwitchCommit deviceStop encoderStatsCandidate rtcpCandidate rtcpPausedEcho rtcpReportClassified rtcpAbsent rtcpRouteInvalidate rtcpProjection visualSourceProof cameraEncoderInterval primedDeliveryProof primedRepairReadback primedCadenceEligibility returnStreakBefore returnStreakAfter returnGate""".split())
NATIVE_SDK_FILE = "sdk/typescript/src/native_rtp_e2ee.ts"
NATIVE_FRAME_FIELDS = {"nativeCameraSealed": {"frameType"}, "nativeCameraOpened": {"frameType", "signedKeyframe"},
                       "nativeCameraEnqueued": {"frameType", "frameDirection"}}
EVENTS.update(NATIVE_FRAME_FIELDS)
PREDICATE_EVENTS = {"visualSourceProof", "cameraEncoderInterval", "primedDeliveryProof", "returnStreakBefore", "returnStreakAfter", "returnGate", "floorOwnerEligibility", "primedRepairReadback", "primedCadenceEligibility", "cameraWireRetained", "cameraWireDeferred", "cameraWireRetired", "cameraWireSettled", "cameraWireFailed", "audioWireInterval"}
DEVICE_EVENTS = {"deviceCaptureRequest", "deviceCaptureRetired", "deviceCaptureCommit", "deviceSwitchBegin", "deviceSwitchCommit", "deviceStop"}
PEER_EVENTS = {"peerNegotiationBegin", "peerOfferOwned", "peerAnswerAcknowledged", "peerPrefetchClose", "peerCloseAcknowledged", "peerLocalTeardown"}
OBSERVATION_EVENTS = {"rtcpCandidate", "rtcpPausedEcho", "rtcpReportClassified", "rtcpAbsent", "rtcpRouteInvalidate", "rtcpProjection"}
NUMBERS = set("""bwe rtt tier cap fps ptime loss videoLoss concealment buffer audioGap wire sent received openedAudio openedVideo sealedAudio sealedVideo rendered presented observed consentAge status deadline budget attempts since age duration sample delta audioRate videoRate ratio queueMs discarded visibleGap captureLevel bweKbps wireKbps measuredWireBps captureDelta encodedDelta sealedVideoDelta sfuAudioDelta sfuAudioStallMs decodedFps receivedKbps videoSendDelayMs routeBaselineRttMs turn configuredLossPct configuredRttMs localReceiveLoss receiveLost receiveReceived receiveElapsed localConcealedPct deliveryRatio deliveryAgeMs severeTicks cleanReports waitElapsedMs waitRemainingMs constrainedPayload constrainedFps wireShare opusCapBps opusConfiguredBps opusEncoderBps opusTier budgetPtime audioPacketDelta audioRetransmitDelta audioRtpPayloadBytes audioRtpRetransmitBytes aggregateSealedAudioBytes aggregatePlainAudioBytes aggregateSealedAudioFrames wirePayloadBps wireFps wireFramingBps wireRepairBps wireAvailableBps wireHeadroomBps voiceReserveBps repairEstimateMs remoteReportAgeMs heldMergeRaw heldMergeFraction heldMergeAgeMs downlinkAgeMs downlinkFraction sampleElapsedMs adapterOpenedDelta receivePacketDelta neteqSamplesDelta neteqEmittedDelta neteqConcealedDelta speechPauseAgeMs downlinkExpected downlinkLost downlinkReceivedAgeMs ownerAgeMs provedFps targetTier priorAppliedFps chosenFps roomFps returnCadence sourceObservedFps primedRepairFps primedLimit primedPriorAppliedFps primedRetentionCeiling publishedSenders publisherSent publisherReceived partialSent partialReceived fastSent fastReceived voiceFirstReports voiceFirstElapsedMs voiceFirstReportAgeMs lastOutboundSevereAgeMs remoteLoss cameraEncoderFps""".split())
BOOLEANS = set("""hidden freshPlayout routeAlive pairChanged ownLegAlive unhealthy authenticatedMissing wanted fired cameraIntent localHealthy wireFits active enabled suspended transient ready inProgress measured continuousVoice held paused audioReportFresh videoReportFresh cameraMuted encodingActive sampledNetEq routeAdvanced affected remoteHealthy receiveExact queuePressure lossPressure lossUncertain remoteFresh remoteEcho activeConsentHold routeTransportOk physicalConnected pairOk repairMatches consentAdvanced constrainedHold constrainedReturn pausedWireReady retainedRepairInterval localRoundingWithMotion verifiedReceiptGap missingPublisher noCurrentPartialDeficit heldMergePresent heldMergeBorrowed downlinkPresent downlinkRecoveryPresent baselinePresent receiverKnown priorReceiverKnown sameReceiver reportAdvanced comparable counterRollback outputCounterAvailable adapterReady earlyBaseline boundaryEligible boundaryFreshClean boundaryUsed measuredBoundaryCredit boundaryLocalCredit measuredLocalSuccessor speechPauseOwned speechPauseReady speechPauseReturn recoveryPlayoutPresent recoveryPlayoutPostPause publisherPostPause subscriberPostPause downlinkIntervalPresent downlinkIntervalMatches downlinkWithinWindows speechOwnerContext ownerAnchor enteringAudioOnly pausedSpeechCamera cameraSettled receiptCurrent independentHigh retainedHigh measuredMotion privateMode privacyBlocked trafficAdvancing gatherComplete verifiedRouteSeen failedNegotiatedRoute sourceEncodedAdvanced sourceSealedAdvanced deliveryReportFresh primedRepairRetained captureAudio captureVideo audioOnlyFallback candidateSelected reportSelected candidateIdentityKnown multipleEncoderCandidates candidateActiveKnown candidateInactive candidateMidKnown cameraMidKnown candidateCameraMidMatches reportOutboundKnown reportOutboundActiveKnown reportOutboundInactive reportOutboundMidKnown reportCameraMidMatches singleEncoding readbackCapMatches readbackFpsKnown primedRepair startupAdjustmentCadence primedOwnerGate primedPathGate primedSpeechGate primedReceiveGate primedReportGate primedVideoGate primedEncoderGate primedPictureGate primedDeliveryGate primedRepairLossRange primedLegacyFastLossless primedLegacyPublisherLossless startupAdjustmentHold startupAdjustmentVideoGate startupAdjustmentRouteGate startupAdjustmentSpeechGate startupAdjustmentPublisherGate currentEncoderCounter priorEncoderCounter encoderIdentityKnown priorEncoderIdentityKnown encoderIdentityMatches encoderEpochMatches encoderEpochCurrent encoderActivationMatches encoderActivationCurrent pairUnchanged decisionGapFree pairSettled priorPairSettled dtlsConnected priorDtlsConnected counterWindowValid encodedDeltaValid sealedDeltaValid encoderComparable primedCurrentDelivery publisherSelected publisherEligible publisherSizeValid publisherAlmostComplete publisherPostPrime fastPostPrime fastCountsValid partialPresent partialFresh partialLossless partialSizeValid partialAfterPublisherStart partialAtAfterPublisher partialSpanValid voiceFirstCandidate accumulateVoiceProof cappedSpeechProof overlapRetired keepReturnProof freshHeldClean heldSubSevere provedEcho reportCountEligible echoOnly resumeBase repairProofNeeded currentRepairProof historicSevere boundedEchoReturn calmRepairEcho voiceFirstPicture cameraEncoderComparable cameraEncoderAdvanced opusCapStable audioActiveKnown""".split())
EVENTS.update({"publisherDeliveryGate", "verifiedReceiptGapGate"})
PREDICATE_EVENTS.add("verifiedReceiptGapGate")
# Publisher delivery is measured by the arbiter itself; all other listed
# decision predicates still belong to the session owner. Keep exact provenance
# instead of accepting either file for all events.
PREDICATE_SOURCE_OWNERS = {event: "webrtc_session.js" for event in PREDICATE_EVENTS}
PREDICATE_SOURCE_OWNERS["publisherDeliveryGate"] = "media_arbiter.js"
NUMBERS.update({'publisherAgeMs', 'receiptVersion', 'partialAgeMs', 'routeBoundaryAgeMs', 'partialStartAgeMs', 'publisherStartAgeMs'})
BOOLEANS.update({'gapNoDiscard', 'gapRepairWindow', 'repairMatches', 'noCurrentPartialDeficit', 'partialBounded', 'publisherOverlap', 'partialPostRoute', 'gapAudioSame', 'gapFlowing', 'gapPriorTransition', 'transitionGap', 'partialSpanValid', 'fallbackOverlap', 'missingPublisher', 'motionFresh', 'gapPairSucceeded', 'fastFresh', 'fallbackFresh', 'partialPresent', 'fallbackPresent', 'verifiedReceiptGap', 'motionOverlap', 'gapMotionVeto', 'gapHandover', 'gapVideoSame', 'gapConfigured', 'overlapAll', 'fastOverlap', 'deliveryMeasured', 'routeBoundaryKnown', 'motionPresent', 'publisherPresent', 'gapDecisionWindow', 'publisherEligible', 'overlapExists', 'gapBase', 'gapReceiptScopeKnown', 'gapUnused', 'routeTransportOk', 'fastPresent', 'consentAdvanced', 'publisherFresh', 'routeMatches'})
FIXTURE_SCENARIOS = set("fixture-baseline relay-retire silent-uplink silent-downlink lost-sdp-reply https-isolation variable-network https-down https-up quiet-source relay-sequence-udp relay-sequence-tcp relay-sequence-tls failure-observation".split())
OPERATOR_SCENARIOS = set("wifi-to-mobile mobile-to-wifi wifi-change vpn-enable vpn-disable vpn-change bad-network network-recovery airplane-on airplane-off tunnel-enter tunnel-exit background foreground screen-lock screen-unlock headset-change camera-toggle microphone-toggle device-load audio-problem video-problem".split())
ENUMS = {
    "scenario": FIXTURE_SCENARIOS | OPERATOR_SCENARIOS,
    "stage": {"before", "after", "verified"},
    "markerOrigin": {"fixture", "operator"},
    "ownerPhase": {"none", "active", "speech", "wire"},
    "cameraEncoderStatus": set("observed unobserved ambiguous missing inactive unknown-active invalid-counter baseline-missing source-changed epoch-changed route-unsettled clock-gap counter-rollback".split()),
    "floorOwnerStatus": {"absent", "expired", "changed", "current", "unobserved"},
    "floorContextReject": set("none camera-owner route-disconnected pair-state not-configured camera-dirty tunnel-hold hidden encoder-cpu probe small-picture".split()),
    "floorAnchorReject": set("none owner-context not-flowing not-base not-applied-floor route-unverified speech wire publisher queue scope".split()),
    "floorRetireReason": set("none owner-context scope not-flowing expired resumed".split()),
    "visualMode": set("tcp-capacity-probe tcp-capacity-unfit constrained-return constrained-continuity constrained-unfit conservative-fallback mixed-boundary startup-picture-hold sparse-video startup-receipt measured-motion retained-motion moderate-receive receive-only earned primed-unobserved verified-tcp-return proved-base primed-repair startup-adjustment receive-boundary wide-earned".split()),
    "audioScopeStatus": set("observed unobserved ambiguous missing inactive unknown-active invalid-counter baseline-missing source-changed epoch-changed route-unsettled clock-gap counter-rollback".split()),
    "wireClassification": set("inactive composition-unobserved unknown-budget degraded-unfit degraded-budgeted continuity-candidate-unfit continuity-candidate-budgeted".split()),
    "wirePlanState": set("requested retained-parameters deferred retired accepted-parameters unapplied".split()),
    "sourceProduction": set("current recent unobserved stalled seal-stalled encoder-stalled".split()),
    "deliveryQuality": {"clean", "loss", "unobserved"},
    "cadenceBlock": set("picture-mode unknown-budget no-encoded-progress route encoder-or-intent speech-pressure speech-playout speech-report video-report unproven-picture".split()),
    "speechPauseReason": {"pause-owner", "pause-context", "local-window", "speech-route", "publisher-window", "subscriber-window", "pause-wire"},
    "pairState": set("frozen waiting in-progress failed succeeded".split()),
    "iceState": set("new checking connected completed disconnected failed closed".split()),
    "dtlsState": set("new connecting connected closed failed".split()),
    "deliverySource": set("publisher motion fast fallback missing".split()),
    "phase": set("idle ice-restart peer-rebuild backoff verify pending admitted waiting_room closed connected checking failed disconnected completed in-progress succeeded new audio video transport-error timeout cancelled headers-ok http-denied http-server-error http-rejected".split()),
    "reason": set("tcp-capacity-probe route-owner camera-owner decision-context local-speech remote-speech motion-sample wire-reserve return-window speech-recovery speech-starved hold allow drop return base-picture tier background encoder-cpu adaptive none transport-silence unknown no-extra no-admission base-veto slide-mode hold-verified-gap hold-receive-interruption hold-loss-boundary hold-report-gap hold-wire-dip resume-floor pocket-hidden-audio-only thermal-throttling-guard rural-slides wire-budget healthy loss-protects-short-packets report readiness clean-return pressure speech-or-budget route delivery hold-constrained-continuity return-constrained-floor hold-verified-receipt-gap".split()),
    "network": set("wifi cellular ethernet vpn bluetooth wimax none other unknown".split()),
    "relay": set("udp tcp tls relay turn-reported unknown unverified unverified-relay-traffic host srflx prflx".split()),
    "op": set("heartbeat start restart answer close roster subscriptions".split()),
    "state": set("flowing hidden absent not-subscribed render-stalled decode-stalled sender-starved remote-video-paused source-unconfirmed normal warning congested advancing flat unknown AUDIO_ONLY_LOCKED AUDIO_ONLY_HOLD BASE_24K ADAPTIVE_HD SLIDE_1FPS TUNNEL_HOLD RURAL_SLIDE_05FPS".split()),
}
ENUMS["veto"] = ENUMS["reason"]
SFU_EVENTS = {"Ingress", "AudioIngressEnvelope", "AudioRepairWrite", "Egress", "EgressPadding", "RouteDrop", "RouteRefresh", "Pacing", "Transport", "ReceiverReport", "ReceiptDispatch", "ReceiptEvidence", "ReceiptMode", "PublisherMotionEvidence", "FixtureLink", "VideoIngressFrameType", "VideoEgressFrameType", "PliOutcome", "PliReferencePending"}
SFU_PATH = re.compile(r"(?:crates/ucr-webrtc/)?src/(?:field_trace\.rs|e2ee_bridge\.rs|rtp_forward/(?:mod|history|feedback|twcc)\.rs)")
SHA = re.compile(r"[0-9a-f]{40}")
RECEIPT_REASON = ("observed", "no-route", "no-report", "binding", "unconfirmed-zero", "expired")
MOTION_REASON = (
    "observed", "mode-below-7", "ingress-lock", "no-binding", "revision",
    "publisher-epoch", "no-ingress", "ingress-epoch", "no-media", "clock-backwards",
    "stale", "no-first-media", "row-clock", "sequence", "gap", "duration-clock",
    "expected-count", "duration", "expected-range", "too-little-media", "excess-media", "conversion",
)


def number(value):
    return type(value) in (float, int) and math.isfinite(value) and abs(value) <= 2**53


def safe_read(path):
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("trace exceeds review size limit")
    return path.read_text(encoding="utf-8")


def clean_values(row):
    result = {}
    for key, value in row.items():
        if key == "receiptVersion" and value is not None and (type(value) is not int or not 0 <= value <= 8):
            continue
        if key in NUMBERS and (value is None or number(value)):
            result[key] = value
        elif key in BOOLEANS and (value is None or type(value) is bool):
            result[key] = value
        elif key in ENUMS and (value is None or isinstance(value, str) and value in ENUMS[key]):
            result[key] = value
    return result


def browser_trace(path, label):
    data = json.loads(safe_read(path))
    if (data.get("schema") != "ucr-test-sidecar-v1" or not number(data.get("wallStartUnixMs"))
            or not SHA.fullmatch(str(data.get("sourceSha", ""))) or not isinstance(data.get("rows"), list)
            or len(data["rows"]) > 100000):
        raise ValueError("invalid browser trace envelope")
    manifest = data.get("originalSources")
    if not isinstance(manifest, dict) or set(manifest) not in (BROWSER_FILES | {NATIVE_SDK_FILE}, BROWSER_FILES, PEER_BROWSER_FILES, VISUAL_BROWSER_FILES, DEVICE_BROWSER_FILES, AUDIO_BROWSER_FILES, RECOVERY_BROWSER_FILES, ROUTE_BROWSER_FILES, LEGACY_BROWSER_FILES):
        raise ValueError("missing browser source manifest")
    fingerprints = {}
    for file, value in manifest.items():
        if not isinstance(value, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(value.get("sha256",""))) or type(value.get("lines")) is not int or value["lines"] < 1:
            raise ValueError("invalid browser source manifest")
        fingerprints[file] = value["sha256"]
    rows = []
    previous_ms = -1
    for i, original in enumerate(data["rows"], 1):
        if (not isinstance(original, dict) or original.get("n") != i or not number(original.get("ms"))
                or original["ms"] < 0 or original["ms"] < previous_ms or original.get("event") not in EVENTS):
            raise ValueError("invalid browser event sequence or schema")
        previous_ms = original["ms"]
        source = original.get("source")
        if source is not None:
            if not isinstance(source, dict) or source.get("file") not in (BROWSER_FILES | {NATIVE_SDK_FILE}):
                raise ValueError("unexpected browser source")
            file = source["file"]
            line, col = source.get("line"), source.get("column")
            bound = manifest.get(file, {}).get("lines")
            if type(line) is not int or type(col) is not int or type(bound) is not int or not 1 <= line <= bound or col < 1:
                raise ValueError("browser source outside manifest")
            source = {"file": file, "line": line, "column": col}
        native_fields = NATIVE_FRAME_FIELDS.get(original["event"])
        if native_fields is not None:
            values = {key: value for key, value in original.items() if key not in {"n", "ms", "event", "source"}}
            if (source is None or source["file"] != NATIVE_SDK_FILE or set(values) != native_fields
                    or values.get("frameType") not in ("key", "delta", "unknown")
                    or ("signedKeyframe" in native_fields and type(values["signedKeyframe"]) is not bool)
                    or ("frameDirection" in native_fields and values["frameDirection"] not in ("send", "receive"))):
                raise ValueError("invalid native frame observation or source")
        elif source is not None and source["file"] == NATIVE_SDK_FILE:
            raise ValueError("unexpected native SDK event source")
        if original["event"] in DEVICE_EVENTS and (source is None or source["file"] != "media_devices.js"):
            raise ValueError("device event outside physical owner provenance")
        predicate_owner = PREDICATE_SOURCE_OWNERS.get(original["event"])
        if predicate_owner is not None and (source is None or source["file"] != predicate_owner):
            raise ValueError("camera predicate outside session owner provenance")
        if original["event"] == "framePresented":
            expected = "media_visual.js" if "media_visual.js" in manifest else "webrtc_session.js"
            if source is None or source["file"] != expected:
                raise ValueError("render event outside visual owner provenance")
        if original["event"] == "visibleVideoResume" and (source is None or source["file"] != "media_visual.js"):
            raise ValueError("resume event outside visual owner provenance")
        if original["event"] in PEER_EVENTS and (source is None or source["file"] != "media_peer.js"):
            raise ValueError("peer event outside peer owner provenance")
        if original["event"] == "encoderStatsCandidate":
            expected = "media_rtp_observation.js" if "media_rtp_observation.js" in manifest else "webrtc_session.js"
            if source is None or source["file"] != expected:
                raise ValueError("encoder candidate outside observation owner provenance")
        if original["event"] in OBSERVATION_EVENTS and (source is None or source["file"] != "media_rtp_observation.js"):
            raise ValueError("RTCP event outside observation owner provenance")
        if original["event"] == "scenario-marker":
            values = clean_values(original)
            scenario, stage, origin = (values.get(key) for key in ("scenario", "stage", "markerOrigin"))
            if source is not None or not stage or (scenario == "failure-observation" and stage == "verified") or (
                origin == "fixture" and (scenario not in FIXTURE_SCENARIOS or type(values.get("turn")) is not int
                    or not 0 <= values["turn"] <= 1000 or values.get("configuredLossPct") not in (0, 1, 3, 5)
                    or type(values.get("configuredRttMs")) is not int or not 0 <= values["configuredRttMs"] <= 400
                    or type(values.get("affected")) is not bool)
            ) or (
                origin == "operator" and (scenario not in OPERATOR_SCENARIOS or stage == "verified"
                    or any(values.get(k) is not None for k in ("turn", "configuredLossPct", "configuredRttMs", "affected")))
            ) or origin not in ("fixture", "operator"):
                raise ValueError("invalid scenario marker")
        rows.append({"stream": label, "sequence": i, "local_ms": original["ms"],
                     "wall_ms": data["wallStartUnixMs"] + original["ms"],
                     "event": original["event"], "source": source, "values": values if native_fields is not None else clean_values(original)})
    complete = bool(rows) and data.get("active") is False and data.get("full") is False
    return data["sourceSha"], rows, complete, fingerprints


def sfu_trace(path):
    lines = safe_read(path).splitlines()
    if not lines or not re.match(r"^# ucr-sfu-test-v[123] ", lines[0]):
        raise ValueError("invalid SFU trace header")
    payload_distinguished = lines[0].startswith("# ucr-sfu-test-v3 ")
    header = dict(item.split("=", 1) for item in lines[0].split()[2:] if "=" in item)
    if not SHA.fullmatch(header.get("git_head", "")):
        raise ValueError("invalid SFU source identity")
    fingerprints = {}
    for item in header.get("source_git_blobs","").split(";"):
        if not item:
            continue
        path, digest = item.split("=",1)
        if not SFU_PATH.fullmatch(path) or not SHA.fullmatch(digest) or path in fingerprints:
            raise ValueError("invalid SFU source blob manifest")
        fingerprints[path] = digest
    if not fingerprints:
        raise ValueError("missing SFU source blob manifest")
    anchor = int(header["unix_start_us"]) / 1000
    rows, seen = [], set()
    end = None
    for line in lines[1:]:
        if line.startswith("# end "):
            if end is not None:
                raise ValueError("duplicate SFU footer")
            end = dict(item.split("=", 1) for item in line.split()[2:] if "=" in item)
            continue
        if end is not None:
            raise ValueError("unexpected SFU record after footer")
        cols = line.split("\t")
        if (len(cols) not in (7, 9) or cols[2] not in SFU_EVENTS
                or cols[2] == "EgressPadding" and not payload_distinguished):
            raise ValueError("invalid SFU event schema")
        seq, us = int(cols[0]), int(cols[1])
        file, line_no, column = cols[3].rsplit(":", 2)
        if seq <= 0 or seq in seen or us < 0 or not SFU_PATH.fullmatch(file) or min(int(line_no), int(column)) <= 0:
            raise ValueError("invalid SFU event source or sequence")
        seen.add(seq)
        values = [int(x) for x in cols[4:]]
        if any(x < 0 or x > 2**64 - 1 for x in values):
            raise ValueError("invalid SFU numeric field")
        route = values[3:] if len(values) == 5 else [0, 0]
        if cols[2] == "ReceiptEvidence" and (
                len(values) != 5 or values[0] > 5 or values[1] > 65535 or values[2] > 63):
            raise ValueError("invalid receipt evidence event")
        if cols[2] == "ReceiptMode" and (
                len(values) != 5 or values[0] > 9 or values[1] != 0 or values[2] != 0
                or route[0] == 0 or route[1] != 0):
            raise ValueError("invalid receipt mode observation")
        if cols[2] == "PublisherMotionEvidence" and (
                len(values) != 5 or not 3 <= values[0] <= 8 or values[1] > 21
                or values[2] > 65535 or route[0] == 0 or route[1] != 0
                or (values[0] < 7 and values[1] != 1)
                or (values[0] >= 7 and values[1] == 1)
                or (values[1] == 0 and values[2] > 120)):
            raise ValueError("invalid publisher motion evidence")
        if cols[2] == "AudioIngressEnvelope" and (
                len(values) != 5 or values[0] not in (1, 2, 3) or values[1] == 0
                or values[2] == 0 or route[0] == 0 or route[1] != 0):
            raise ValueError("invalid audio ingress envelope observation")
        if cols[2] == "AudioRepairWrite" and (
                len(values) != 5 or values[0] not in (0, 1) or values[1] == 0
                or values[2] not in (0, 1) or route[0] == 0 or route[1] == 0):
            raise ValueError("invalid audio repair write observation")
        if cols[2] == "VideoIngressFrameType" and (
                len(values) != 5 or values[0] not in (1, 2) or values[1] not in (0, 1) or values[2] != 0
                or route[0] == 0 or route[1] != 0 or not file.endswith("rtp_forward/mod.rs")):
            raise ValueError("invalid ingress frame-start observation")
        if cols[2] == "VideoEgressFrameType" and (
                len(values) != 5 or values[0] not in (1, 2) or values[1] not in (0, 1) or values[2] not in (0, 1)
                or route[0] == 0 or route[1] == 0 or not file.endswith("rtp_forward/mod.rs")):
            raise ValueError("invalid egress frame-start observation")
        if cols[2] == "PliOutcome" and (
                len(values) != 5 or values[0] not in (0, 1, 2) or values[1] not in (0, 1, 2, 3, 4)
                or values[2] != 0 or route[0] == 0 or route[1] != 0 or not file.endswith("rtp_forward/mod.rs")):
            raise ValueError("invalid PLI outcome")
        if cols[2] == "PliReferencePending" and (
                len(values) != 5 or values[0] not in (0, 1, 2) or values[1] not in (0, 1) or values[2] != 0
                or route[0] == 0 or route[1] == 0 or not file.endswith("rtp_forward/history.rs")):
            raise ValueError("invalid pending reference observation")
        rows.append({"stream": "SFU", "sequence": seq, "local_ms": us / 1000,
                     "wall_ms": anchor + us / 1000, "event": cols[2],
                     "source": {"file": file, "line": int(line_no), "column": int(column)},
                     "values": dict(zip(("a", "b", "c"), values[:3], strict=True)), "route": route})
        if len(rows) > 250000:
            raise ValueError("SFU trace exceeds record limit")
    complete = bool(rows) and end is not None and int(end.get("dropped", -1)) == 0 and int(end.get("attempted", -1)) == len(rows) and len(rows) == max(seen, default=0)
    return header["git_head"], rows, complete, fingerprints, payload_distinguished


def failed_observation_tails(rows):
    """Report observed callback blackouts, including a lower bound if censored.

    The fixture stops on its first failed assertion, so one before/after
    pair per endpoint is the only valid observation. Never turn ambiguous
    markers or a missing after marker into a complete measurement.
    """
    frames = [(r["local_ms"], r["sequence"]) for r in rows if r["event"] == "framePresented"]
    timers = [r for r in rows if r["event"] == "cached-counters" and number(r["values"].get("delta"))]
    markers = [r for r in rows if r["event"] == "scenario-marker" and
               r["values"].get("scenario") == "failure-observation"]
    if not markers:
        return []
    if len(markers) > 2 or markers[0]["values"].get("stage") != "before":
        return [{"marker_status": "ambiguous"}]
    before = markers[0]
    values = before["values"]
    start = before["local_ms"]
    after = markers[1] if len(markers) == 2 else None
    if after is not None and (after["values"].get("stage") != "after" or
            after["sequence"] <= before["sequence"] or after["local_ms"] < start or
            any(after["values"].get(k) != values.get(k) for k in
                ("turn", "affected", "configuredLossPct", "configuredRttMs", "markerOrigin"))):
        return [{"marker_status": "ambiguous"}]
    end = after["local_ms"] if after is not None else None
    index = bisect_left(frames, (start, before["sequence"]))
    last = frames[index-1][0] if index else None
    first = frames[index][0] if after is not None and index < len(frames) and frames[index] <= (end, after["sequence"]) else None
    return [{"marker_status": "complete" if after is not None else "incomplete",
             "turn": values.get("turn"), "before_ms": start, "after_ms": end,
             "last_before_frame_ms": last, "first_after_frame_ms": first,
             "observed_callback_gap_ms": first-last if last is not None and first is not None else None,
             "censored_callback_gap_lower_bound_ms": end-last if last is not None and first is None and end is not None else None,
             "max_observer_timer_delta_ms": max((r["values"]["delta"] for r in timers
                 if last is not None and last <= r["local_ms"] <= (first if first is not None else end if end is not None else start)), default=None)}]


def gap_stats(rows):
    frame_ms = [r["local_ms"] for r in rows if r["event"] == "framePresented"]
    # Across the entire recording, including handover, not a calibrated SLO.
    gaps = [b - a for a, b in zip(frame_ms, frame_ms[1:])]
    worst = max(gaps, default=None)
    pauses = [r for r in rows if r["event"] == "cached-counters" and (r["values"].get("delta") or 0) > 500]
    audio = [r["values"]["audioGap"] for r in rows if number(r["values"].get("audioGap"))]
    changes = []
    previous = None
    for r in rows:
        if r["event"] == "cameraDecision":
            value = (r["values"].get("cap"), r["values"].get("state"), r["values"].get("reason"))
            if value != previous:
                changes.append({"local_ms": r["local_ms"], "source": r["source"], "cap_bps": value[0], "mode": value[1], "reason": value[2]})
                previous = value
    applied = []
    prior_cap = object()
    for r in rows:
        if r["event"] == "rtp-sample" and "cap" in r["values"]:
            cap = r["values"]["cap"]
            if cap != prior_cap:
                applied.append({"local_ms":r["local_ms"], "source":r["source"], "applied_cap_bps":cap,
                                "bwe_kbps":r["values"].get("bweKbps"), "reported_loss":r["values"].get("loss")})
                prior_cap = cap
    return {"frames": len(frame_ms), "max_observed_callback_gap_ms": worst, "max_reported_audio_gap_ms": max(audio, default=None),
            "cached_timer_gaps_over_500_ms": [{"local_ms": r["local_ms"], "delta_ms": r["values"]["delta"], "hidden": r["values"].get("hidden")} for r in pauses],
            "planned_camera_changes": changes, "applied_camera_changes": applied,
            "scenario_markers": [{"local_ms":r["local_ms"], **r["values"]} for r in rows if r["event"] == "scenario-marker"],
            "failed_observation_tails": failed_observation_tails(rows),
            "events": dict(Counter(r["event"] for r in rows))}



def gap_windows(browser_rows, all_rows, same_host, links):
    """Correlate the biggest observed callback gaps without claiming causality."""
    frames = [r for r in browser_rows if r["event"] == "framePresented"]
    gaps = [(b["local_ms"]-a["local_ms"], a, b) for a,b in zip(frames,frames[1:]) if b["local_ms"]-a["local_ms"]>500]
    # A failed fixture can stop while video is still frozen. The final observed
    # timestamp is only a lower bound, not a fictional next presented frame.
    # End the observation at an explicit leave if one occurs after the frame.
    tail = None
    if frames:
        start = frames[-1]
        end = next((r for r in browser_rows if r["local_ms"] > start["local_ms"] and r["event"] == "leave"), browser_rows[-1])
        if end["local_ms"] - start["local_ms"] > 500:
            tail = (end["local_ms"] - start["local_ms"], start, end)
    times = [r["timeline_ms"] for r in all_rows]
    windows = []
    selected = sorted(gaps,key=lambda x:x[0],reverse=True)[:100]
    if tail is not None:
        selected.append(tail)
    for gap, start, end in selected:
        events = all_rows[bisect_left(times,start["timeline_ms"]-250):bisect_right(times,end["timeline_ms"]+250)]
        focus = []
        peer_focus = []
        counts = Counter()
        evidence = []
        native_reference = []
        for row in events:
            detail = {"local_ms":row["local_ms"],"timeline_ms":row["timeline_ms"],"event":row["event"],
                      "source":row["source"],"values":row["values"]}
            if row["event"] in NATIVE_FRAME_FIELDS or same_host and row["event"] in ("VideoIngressFrameType", "VideoEgressFrameType", "PliOutcome", "PliReferencePending"):
                item = {**detail, "stream": row["stream"]}
                if row["stream"] == "SFU":
                    a, b, c = (row["values"][key] for key in ("a", "b", "c"))
                    item["from"], item["to"] = (links.get(ordinal, str(ordinal)) for ordinal in row["route"])
                    if row["event"] in ("VideoIngressFrameType", "VideoEgressFrameType"):
                        item["values"] = {"visibleFrameType": ("key", "delta")[a-1], "sealedMarker": bool(b)}
                        if row["event"] == "VideoEgressFrameType":
                            item["values"]["transmitted"] = bool(c)
                    elif row["event"] == "PliOutcome":
                        item["values"] = {"kind": a, "outcome": ("peer-absent", "binding-absent", "throttled", "written", "not-written")[b]}
                    else:
                        item["values"] = {"kind": a, "pending": bool(b)}
                native_reference.append(item)
            if row["stream"] == start["stream"] and (row["event"] not in ("cached-counters","framePresented") or
                    (row["values"].get("delta") or 0)>500):
                focus.append(detail)
            elif row["stream"] in ("A","B") and row["stream"] != start["stream"] and row["event"] in (
                    "scenario-marker","rtp-sample","cameraDecision","cameraWaitReport","cameraWaitReadiness","video-tier","routeDecision","speechQuorum","boundaryEvidence","speechPauseEvidence",
                    "cameraBudget","cameraHold","visualPlan","transportObservation","recoveryNegotiated","recoveryRouteChecked","recoveryTimeout","recoveryReplacement","encoderStatsCandidate","visualSourceProof","cameraEncoderInterval","primedDeliveryProof","publisherDeliveryGate","verifiedReceiptGapGate","primedRepairReadback","primedCadenceEligibility","returnStreakBefore","returnStreakAfter","returnGate","floorOwnerEligibility","floorOwnerObserved","floorOwnerCommitted","cadenceEvidence","audioWireInterval","cameraWireRetained","cameraWireDeferred","cameraWireRetired","cameraWireSettled","cameraWireFailed","selected-path","networkHint","heartbeatFailure","network-suspension",
                    "foregroundChange","visibleVideoResume","peerNegotiationBegin","peerOfferOwned","peerAnswerAcknowledged","peerPrefetchClose","peerCloseAcknowledged","peerLocalTeardown","rtcpCandidate","rtcpPausedEcho","rtcpReportClassified","rtcpAbsent","rtcpRouteInvalidate","rtcpProjection","ice-verified","ice-verification-timeout","rtpOwner","playoutWindow","playoutProof","media-retired"):
                # Sender-side evidence is critical when the receiving browser
                # stops rendering. Clock order across physical devices is approximate.
                peer_focus.append(detail)
            elif same_host and row["stream"] == "SFU" and row["event"] in ("Ingress","AudioIngressEnvelope","AudioRepairWrite","Egress","EgressPadding","RouteDrop","ReceiverReport","ReceiptDispatch","ReceiptEvidence","ReceiptMode","PublisherMotionEvidence","Pacing","Transport","RouteRefresh"):
                route = row["route"]
                if row["event"] == "ReceiptEvidence":
                    values = row["values"]
                    evidence.append({"time_ms": row["timeline_ms"], "source": detail["source"],
                        "from": links.get(route[0], str(route[0])), "to": links.get(route[1], str(route[1])),
                        "reason": RECEIPT_REASON[values["a"]],
                        "age_ms": None if values["b"] == 65535 else values["b"],
                        "coherent": bool(values["c"] & 1), "merge": bool(values["c"] & 2),
                        "mixed": bool(values["c"] & 4), "interval": bool(values["c"] & 8),
                        "recovery": bool(values["c"] & 16), "publisher_motion": bool(values["c"] & 32)})
                if start["timeline_ms"] <= row["timeline_ms"] <= end["timeline_ms"]:
                    kind = row["values"]["a"] if row["event"] in ("Ingress","Egress","EgressPadding","Pacing","RouteRefresh") else -1
                    outcome = (("transmitted" if row["values"]["b"] == 1 else "not-transmitted")
                               if row["event"] in ("Egress", "EgressPadding") else
                               "observed-padding" if row["event"] == "Ingress" and row["values"]["b"] == 0 else "observed")
                    counts[(row["event"],links.get(route[0],str(route[0])),links.get(route[1],str(route[1])),kind,outcome)] += 1
        is_tail = end["event"] != "framePresented"
        windows.append({"observed_callback_gap_ms":None if is_tail else gap,
                        "open_tail_lower_bound_ms":gap if is_tail else None,
                        "start_local_ms":start["local_ms"],"end_local_ms":end["local_ms"],
                        "source":end["source"],"nearby_browser_events":focus[:150],
                        "nearby_events_truncated":len(focus)>150,
                        "nearby_peer_events":peer_focus[:150],"peer_events_truncated":len(peer_focus)>150,
                        "nearby_native_reference_events":native_reference[:300],"native_reference_events_truncated":len(native_reference)>300,
                        "peer_clock_same_host":same_host,
                        "nearby_receipt_evidence": evidence[:150] if same_host else None,
                        "receipt_evidence_truncated": len(evidence) > 150,
                        "same_host_sfu_window_counts":[{"event":kind,"from":src,"to":dst,"media_kind":media,"outcome":outcome,"count":n}
                            for (kind,src,dst,media,outcome),n in sorted(counts.items())] if same_host else None})
    return {"total_gaps_over_500_ms": len(gaps), "open_tail_over_500_ms": tail is not None, "largest_windows": windows,
            "note":"Whole trace includes startup/handover. These are time correlations, not causal proof. Full timeline retains every validated observation."}

def analyze(directory, offsets=(0.0, 0.0, 0.0), same_host=False):
    a_sha, a, a_complete, a_sources = browser_trace(directory / "browser-0.json", "A")
    b_sha, b, b_complete, b_sources = browser_trace(directory / "browser-1.json", "B")
    s_sha, s, s_complete, s_sources, payload_distinguished = sfu_trace(directory / "sfu.tsv")
    if len({a_sha, b_sha, s_sha}) != 1 or a_sources != b_sources:
        raise ValueError("mismatched source revision: do not compare traces from different builds")
    all_rows = a + b + s
    offset_map = dict(zip(("A", "B", "SFU"), offsets, strict=True))
    for row in all_rows:
        row["approx_wall_ms"] = row["wall_ms"] + offset_map[row["stream"]]
    origin = min(r["approx_wall_ms"] for r in all_rows)
    for row in all_rows:
        row["timeline_ms"] = round(row["approx_wall_ms"] - origin, 3)
    all_rows.sort(key=lambda r: (r["timeline_ms"], r["stream"], r["sequence"]))
    links = {}
    for row in s:
        if row["event"] == "FixtureLink" and row["values"]["a"] in (0, 1) and row["route"][0] > 0:
            label = "AB"[row["values"]["a"]]
            ordinal = row["route"][0]
            if ordinal in links and links[ordinal] != label:
                raise ValueError("conflicting synthetic endpoint linkage")
            links[ordinal] = label
    directions = Counter()
    for r in s:
        if r["event"] == "Egress" and r["values"]["b"] == 1 and all(r["route"]):
            source, target = r["route"]
            directions[(links.get(source, f"endpoint-{source}"), links.get(target, f"endpoint-{target}"), r["values"]["a"])] += 1
    evidence_counts = Counter(
        (links.get(r["route"][0], f"endpoint-{r['route'][0]}"),
         links.get(r["route"][1], f"endpoint-{r['route'][1]}"),
         RECEIPT_REASON[r["values"]["a"]], bool(r["values"]["c"] & 1))
        for r in s if r["event"] == "ReceiptEvidence")
    mode_counts = Counter(
        (links.get(r["route"][0], f"endpoint-{r['route'][0]}"), r["values"]["a"])
        for r in s if r["event"] == "ReceiptMode")
    motion_counts = Counter(
        (links.get(r["route"][0], f"endpoint-{r['route'][0]}"),
         r["values"]["a"], MOTION_REASON[r["values"]["b"]])
        for r in s if r["event"] == "PublisherMotionEvidence")
    stats_a, stats_b = gap_stats(a), gap_stats(b)
    complete = all((a_complete, b_complete, s_complete))
    both_media = all(directions[(source, target, kind)] > 0 for source, target in (("A", "B"), ("B", "A")) for kind in (0, 1))
    proof = (complete and stats_a["frames"] > 0 and stats_b["frames"] > 0 and both_media and
             stats_a["events"].get("rtp-sample", 0) > 0 and stats_b["events"].get("rtp-sample", 0) > 0)
    report = {"schema": "ucr-field-review-v1", "source_sha": a_sha, "complete_recording": complete,
              "browser_source_sha256": a_sources, "sfu_source_git_blobs": s_sources,
              "clock_alignment": "shared test host wall clock; relative times monotonic" if same_host else "approximate wall-clock alignment; cross-device skew unknown unless independently measured",
              "applied_offsets_ms": offset_map, "browser_A": stats_a, "browser_B": stats_b,
              "sfu_events": dict(Counter(r["event"] for r in s)), "synthetic_endpoint_links": links,
              "sfu_payload_distinguished": payload_distinguished,
              "receipt_evidence_counts": [
                  {"source": src, "target": dst, "reason": reason, "coherent": coherent, "count": n}
                  for (src, dst, reason, coherent), n in sorted(evidence_counts.items())],
              "receipt_mode_counts": [
                  {"source": src, "mode": None if mode == 9 else mode, "count": n}
                  for (src, mode), n in sorted(mode_counts.items())],
              "publisher_motion_reason_counts": [
                  {"source": src, "mode": mode, "reason": reason, "count": n}
                  for (src, mode, reason), n in sorted(motion_counts.items())],
              "sfu_transmitted_direction_counts": [{"source": src, "target": dst, "kind": kind, "count": n} for (src, dst, kind), n in sorted(directions.items())],
              "browser_A_gap_windows": gap_windows(a,all_rows,same_host,links), "browser_B_gap_windows": gap_windows(b,all_rows,same_host,links),
              "isolated_fixture_trace_complete": proof,
              "note": "Events are observations, not causal proof. Whole-trace gaps include startup and recovery. No physical device or production acceptance."}
    return report, all_rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--same-host", action="store_true", help="Only for the same-host synthetic fixture.")
    parser.add_argument("--offset-a-ms", type=float, default=0)
    parser.add_argument("--offset-b-ms", type=float, default=0)
    parser.add_argument("--offset-sfu-ms", type=float, default=0)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()
    offsets = (args.offset_a_ms, args.offset_b_ms, args.offset_sfu_ms)
    if not all(number(x) for x in offsets):
        raise ValueError("invalid clock offset")
    report, timeline = analyze(args.directory, offsets, args.same_host)
    with (args.directory / "review.json").open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, allow_nan=False)
    with (args.directory / "timeline.jsonl").open("x", encoding="utf-8") as file:
        for row in timeline:
            file.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")
    print(json.dumps({key: report[key] for key in ("source_sha", "complete_recording", "isolated_fixture_trace_complete")}))
    if args.require_complete and not report["isolated_fixture_trace_complete"]:
        raise SystemExit("field trace incomplete; cannot certify diagnostic coverage")


if __name__ == "__main__":
    main()
