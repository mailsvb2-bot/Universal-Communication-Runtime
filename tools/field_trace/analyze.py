"""Strict local browser diagnostic phase validation; no network or raw content."""
import argparse
import collections
import json
import math
from pathlib import Path

SCHEMA = json.loads(Path(__file__).with_name("schema.json").read_text())
LIMIT = 100_000
MAX_BYTES = 64 * 1024 * 1024


def load(path):
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("trace exceeds file bound")
    return json.loads(path.read_text(encoding="utf-8"))


# These events are emitted only in the independently generated test overlay.
# restartIce is serialized by its existing owner, so no peer/session IDs are
# needed to scope an attempt. Never pair separate attempts or invent a stage.
RESTART_STAGES = ("restartRequest", "restartOfferReceived", "restartConfigurationReady", "restartVoiceIdle",
                  "restartRemoteDescription", "restartLocalDescription", "restartAnswerAcknowledged", "recoveryNegotiated")
RESTART_TERMINALS = {"restartVerified": "verified", "restartRemoteSilent": "remote-silent", "recoveryTimeout": "timeout"}
RESTART_REPORT_LIMIT = 64
RESTART_TICK_KEYS = {"restartRouteReady", "restartConnected", "restartPlayout", "restartAudioProgress",
                     "restartVideoProgress", "restartExpectAudio", "restartExpectVideo"}
RESTART_PROGRESS_KEYS = RESTART_TICK_KEYS - {"restartExpectAudio", "restartExpectVideo"}


def summarize_restart_phases(rows, manifest):
    if "restartRequest" not in manifest["sites"]:
        return None  # earlier diagnostic overlays lacked these observations
    attempts = []
    current = None
    omitted = 0
    orphan = 0

    def finish(outcome):
        nonlocal current, omitted
        if len(attempts) >= RESTART_REPORT_LIMIT:
            omitted += 1
        else:
            times = current["times"]
            previous = times[0][1]
            phases = {}
            for name, elapsed in times[1:]:
                phases[name] = round(elapsed - previous, 3)
                previous = elapsed
            attempts.append({"outcome": outcome, "lastStage": times[-1][0],
                             "observedElapsedMs": round(previous - times[0][1], 3),
                             "stageDurationsMs": phases, "proofTickCount": current["tickCount"],
                             "firstProofProgressMsAfterNegotiated": current["firstProof"],
                             "proofRouteLosses": current["routeLosses"]})
        current = None

    for row in rows:
        event, elapsed = row["event"], row["elapsedMs"]
        if event == RESTART_STAGES[0]:
            if current is not None:
                finish("incomplete")
            current = {"times": [(event, elapsed)], "tickCount": 0, "firstProof": {},
                       "routeLosses": 0, "priorRoute": None}
        elif event == "restartProofTick":
            if current is None or current["times"][-1][0] != "recoveryNegotiated":
                orphan += 1
                continue
            values = row["values"]
            now = round(elapsed - current["times"][-1][1], 3)
            current["tickCount"] += 1
            for key in sorted(RESTART_PROGRESS_KEYS):
                if values[key]:
                    current["firstProof"].setdefault(key, now)
            if current["priorRoute"] is True and not values["restartRouteReady"]:
                current["routeLosses"] += 1
            current["priorRoute"] = values["restartRouteReady"]
        elif event in RESTART_STAGES[1:] or event in RESTART_TERMINALS:
            if current is None:
                orphan += 1  # trace recording may begin partway through an attempt
                continue
            times = current["times"]
            expected = RESTART_STAGES[len(times)] if len(times) < len(RESTART_STAGES) else None
            if event == expected:
                times.append((event, elapsed))
            elif event in RESTART_TERMINALS and expected is None:
                times.append((event, elapsed))
                finish(RESTART_TERMINALS[event])
            else:
                # Unexpected/missing phase must not be presented as complete
                # latency evidence, including if a hook failed mid-attempt.
                finish("inconsistent")
                orphan += 1
    if current is not None:
        finish("incomplete")
    return {"scope": "serialized_existing_restart_owner_test_overlay", "attempts": attempts,
            "omittedAttempts": omitted, "orphanObservations": orphan, "mediaGapProven": False}


CONTEXT_REASON_BITS = ('notDirectMedia', 'screenSender', 'decisionGap', 'documentHidden', 'qualityProbing', 'smallPicture', 'cameraIntentOff', 'videoCpuLimited', 'audioSenderChanged', 'unknownContextReason')
CONTINUITY_BITS = ('flowing', 'existing', 'trackOwned', 'localSpeechOk', 'remoteSpeechOk', 'wireOk', 'wireRawOk', 'deliveryOk', 'contextHold', 'narrowGap', 'constrainedSpeech', 'verifiedGap', 'constrainedHold', 'repairCurrent', 'concealmentOk', 'freshPlayout', 'receiveLossPressure', 'queuePressure', 'previousRouteTransition', 'repairMeasurementPause', 'repairPauseOwned', 'constrainedReturn')
CAMERA_EVIDENCE_MASKS = {"cameraContextReasonMask", "cameraContinuityMask"}
REPAIR_ADMISSION_BITS = ('priorBaseTier', 'priorBaseCap', 'trackOwned', 'notFlowing', 'canonicalOwner', 'activeAppliedBudget',
                         'configuredTrack', 'verificationClampApplied', 'verificationTrackMatch', 'intentNotInvalidated',
                         'deviceAndVisualContext', 'currentHandover', 'currentTransport', 'sameStatsSenders', 'currentSpeech',
                         'noSpeechPressure', 'wireUnmeasured', 'noPublisherDeficit')
# Preserve meaning when reviewing old source-bound traces; the newer identity
# mask replaces the transport-readiness predicate, not its historical meaning.
REPAIR_IDENTITY_BITS = tuple('identityContext' if key == 'currentTransport' else key for key in REPAIR_ADMISSION_BITS)

CAMERA_SCENARIOS = {"fixture-baseline", "relay-retire", "silent-uplink", "silent-downlink", "lost-sdp-reply", "https-isolation", "variable-network",
                    "relay-sequence-udp", "relay-sequence-tcp", "relay-sequence-tls"}
CAMERA_MEDIA_EVENTS = ("framePresented", "nativeFrameSealed", "nativeFrameOpened", "nativeFrameEnqueued")


STANDBY_AUDIO_PHASES = {"standbyPromotionRequest", "standbyPromotionAcknowledged", "standbyActivePeerCommitted", "standbyMediaVerified", "standbyFirstPictureHint", "nativeAudioSinkBound"}
ACTIVE_TRACK_PHASES = {"activeTrackBindingBegin", "activeTrackBindingCommit"}


def _record_media_interval(observations, kind, relative):
    data = observations.setdefault(kind, {"count": 0, "firstMs": relative, "lastMs": relative,
        "maxObservedIntervalMs": None, "maxObservedIntervalBoundsMs": None})
    if data["count"]:
        gap = round(relative - data["lastMs"], 3)
        if data["maxObservedIntervalMs"] is None or gap > data["maxObservedIntervalMs"]:
            data["maxObservedIntervalMs"] = gap
            data["maxObservedIntervalBoundsMs"] = [data["lastMs"], relative]
    data["count"] += 1
    data["lastMs"] = relative


def _camera_window(rows, start, end):
    """One endpoint's bounded typed observations, never a causal frame proof."""
    result = {"observedWindowMs": round(end-start, 3), "cameraDecisions": [], "omittedDecisions": 0,
              "frameRequests": [], "omittedFrameRequests": 0, "playoutRetentionEvidence": [],
              "omittedPlayoutRetention": 0, "fastSpeechRecoveryEvidence": [],
              "omittedFastSpeechRecovery": 0, "standbyPrimeEvidence": [], "omittedStandbyPrime": 0, "mediaObservations": {}, "audioMediaObservations": {},
              "standbyPhaseTiming": [], "omittedStandbyPhases": 0, "audioPlayoutEvidence": [],
              "omittedAudioPlayout": 0, "routeFrameProvenance": False}
    route_observation = None
    for row in rows:
        event, values, elapsed = row["event"], row["values"], row["elapsedMs"]
        if not start <= elapsed <= end:
            continue
        relative = round(elapsed - start, 3)
        if event == "routeContext":
            route_observation = (elapsed, values)
        elif event == "cameraDecision":
            # Associate the nearest previous physical-route observation once,
            # not evidence from an earlier sampling interval or future event.
            if len(result["cameraDecisions"]) < 48:
                decision = {"atMs": relative, **{k: values.get(k) for k in ("tier", "reason", "action", "mode", "baseVeto")}}
                if route_observation is not None:
                    sampled_at, route = route_observation
                    age = elapsed - sampled_at
                    if 0 <= age <= 500:
                        decision["routeContextObservation"] = {"ageMs": round(age, 3), **{k: route.get(k) for k in
                            ("routeAlive", "physicalConnected", "pairOk", "pairChanged", "iceState", "dtlsState", "pairState", "reason")}}
                if CAMERA_EVIDENCE_MASKS.issubset(values):
                    decision["contextReasons"] = [key for bit,key in enumerate(CONTEXT_REASON_BITS) if values["cameraContextReasonMask"] & (1 << bit)]
                    decision["continuityEvidence"] = {key: bool(values["cameraContinuityMask"] & (1 << bit)) for bit,key in enumerate(CONTINUITY_BITS)}
                    decision["measurements"] = {key: values.get(key) for key in ("bwe", "wire", "loss", "ratio", "concealment", "buffer")}
                    if "cameraRepairIdentityMask" in values:
                        decision["repairAdmissionEvidence"] = {key: bool(values["cameraRepairIdentityMask"] & (1 << bit)) for bit,key in enumerate(REPAIR_IDENTITY_BITS)}
                        decision["repairTransportReady"] = values["cameraRepairTransportReady"]
                    elif "cameraRepairAdmissionMask" in values:
                        decision["repairAdmissionEvidence"] = {key: bool(values["cameraRepairAdmissionMask"] & (1 << bit)) for bit,key in enumerate(REPAIR_ADMISSION_BITS)}
                result["cameraDecisions"].append(decision)
            else:
                result["omittedDecisions"] += 1
            route_observation = None
        elif event == "standbyPrimeMeasurement":
            if len(result["standbyPrimeEvidence"]) < 4:
                result["standbyPrimeEvidence"].append({"atMs": relative, **{key: values.get(key) for key in
                    ("ready", "active", "routeAlive", "duration", "measured", "loss", "ratio", "concealment",
                     "blocked", "outboundLevel", "videoLossCap", "bwe", "wire", "cap", "fps", "remoteHealthy",
                     "publisherCurrent", "publisherDeliveryRatio", "receiptVersion", "localHealthy")}})
            else:
                result["omittedStandbyPrime"] += 1
        elif event == "currentPlayoutRetention":
            if len(result["playoutRetentionEvidence"]) < 32:
                result["playoutRetentionEvidence"].append({"atMs": relative, **{key: values.get(key) for key in
                    ("ready", "measured", "duration", "delta", "attempts", "concealment", "active", "routeAlive",
                     "freshPlayout", "loss", "ratio", "publisherCurrent", "wireFits", "blocked", "receiveLossHold", "remoteHealthy", "cap", "tier")}})
            else:
                result["omittedPlayoutRetention"] += 1
        elif event == "fastSpeechRecoveryDecision":
            if len(result["fastSpeechRecoveryEvidence"]) < 32:
                result["fastSpeechRecoveryEvidence"].append({"atMs": relative, **{key: values.get(key) for key in
                    ("ready", "measured", "duration", "delta", "attempts", "routeAlive", "publisherCurrent",
                     "ratio", "remoteHealthy", "wireFits", "blocked", "active", "cap", "publisherIntervalPresent",
                     "publisherScopeCurrent", "receiptVersion", "receiveLossHold", "recoveryBlock")}})
            else:
                result["omittedFastSpeechRecovery"] += 1
        elif event == "frameRequest":
            if len(result["frameRequests"]) < 32:
                result["frameRequests"].append({"atMs": relative, "notified": values.get("notified")})
            else:
                result["omittedFrameRequests"] += 1
        elif event in STANDBY_AUDIO_PHASES or event in ACTIVE_TRACK_PHASES and values.get("ready") is True:
            if len(result["standbyPhaseTiming"]) < 24:
                result["standbyPhaseTiming"].append({"atMs": relative, "event": event,
                    **{key: values.get(key) for key in ("route", "active", "ready", "attempts", "retained")}})
            else:
                result["omittedStandbyPhases"] += 1
        elif event == "playoutProof":
            if len(result["audioPlayoutEvidence"]) < 32:
                result["audioPlayoutEvidence"].append({"atMs": relative, **{key: values.get(key) for key in
                    ("freshPlayout", "sampledNetEq", "openedAudio", "received", "emitted", "concealed", "concealment", "buffer")}})
            else:
                result["omittedAudioPlayout"] += 1
        elif event in CAMERA_MEDIA_EVENTS and (event == "framePresented" or values.get("route") in {"video", "audio"}):
            kind = event + ("Key" if values.get("frameType") == "key" else "")
            # Native enqueues have independent send/receive stalls. Keep the
            # legacy combined count but also report each direction separately.
            kinds = [kind]
            if event == "nativeFrameEnqueued" and values.get("frameDirection") in {"send", "receive"}:
                kinds.append(kind + ("Send" if values["frameDirection"] == "send" else "Receive"))
            observations = result["audioMediaObservations"] if event != "framePresented" and values.get("route") == "audio" else result["mediaObservations"]
            for k in kinds:
                _record_media_interval(observations, k, relative)
    return result


def summarize_camera_transition(rows):
    """Existing typed events only, per fixture marker and endpoint clock."""
    result = []
    active = None
    def finish(end, end_index, complete):
        nonlocal active
        if len(result) < 4:
            turn, affected, start, start_index = active
            result.append({"turn": turn, "affectedEndpoint": affected, "verifiedMarkerObserved": complete,
                           **_camera_window(rows[start_index:end_index], start, end)})
        active = None
    for index, row in enumerate(rows):
        event, values, elapsed = row["event"], row["values"], row["elapsedMs"]
        if event != "fixture-mark" or values["turn"] == 0 or values["scenario"] not in CAMERA_SCENARIOS:
            continue
        if values["stage"] == "before":
            if active is not None:
                finish(elapsed, index, False)
            active = (values["turn"], values["affected"], elapsed, index+1)
        elif values["stage"] == "verified" and active is not None and active[0] == values["turn"]:
            finish(elapsed, index, True)
    if active is not None:
        finish(rows[-1]["elapsedMs"], len(rows), False)
    return result


def summarize_camera_failure(rows):
    """Preserve pre-failure context even when baseline continuity fails.

    Use the existing failure marker, not a guessed time or the end of the
    five-second diagnostic tail. Never join windows across distinct turns.
    A failure marker is not a timestamp of the last decoded/rendered frame.
    """
    current = None
    failure = None
    tail_end = None
    failure_index = None
    tail_index = len(rows)
    for index, row in enumerate(rows):
        if row["event"] != "fixture-mark":
            continue
        v, at = row["values"], row["elapsedMs"]
        if v["scenario"] in CAMERA_SCENARIOS:
            if failure is not None:
                return None  # The fixture ends after the failure tail.
            if v["stage"] == "before":
                current = {"turn": v["turn"], "scenario": v["scenario"], "start": at, "verified": None,
                           "affected": v["affected"], "index": index+1}
            elif v["stage"] == "verified" and current and (current["turn"], current["scenario"]) == (v["turn"], v["scenario"]):
                current["verified"] = at
        elif v["scenario"] == "failure-observation":
            if not current or v["turn"] != current["turn"] or v["affected"] != current["affected"]:
                return None
            if v["stage"] == "before" and failure is None:
                failure = at
                failure_index = index
            elif v["stage"] == "after" and failure is not None and tail_end is None:
                tail_end = at
                tail_index = index
            else:
                return None
    if failure is None:
        return None
    start = max(current["start"], failure-4500)
    observed_end = min(tail_end if tail_end is not None else rows[-1]["elapsedMs"], failure+5000)
    return {"scope": "endpoint_clock_failure_marker_not_frame_provenance", "turn": current["turn"],
            "scenario": current["scenario"], "affectedEndpoint": current["affected"],
            "phase": "stable-observation" if current["verified"] is not None and current["verified"] <= failure else "unverified-recovery",
            "failureMarkerAtMs": round(failure, 3), "preWindowStartMs": round(start, 3),
            "beforeFailure": _camera_window(rows[current["index"]:failure_index], start, failure),
            "afterFailure": _camera_window(rows[failure_index+1:tail_index], failure, observed_end),
            "tailMarkerObserved": tail_end is not None, "causalQoeProven": False}


def analyze(trace, manifest):
    if set(trace) != {"schema", "clock", "sourceSha", "originalSources", "sites",
                       "limit", "full", "active", "rejected", "hookErrors", "rows", "nativeBundleSha256", "rejectionCounts"}:
        raise ValueError("unknown trace envelope")
    if (trace["schema"] != "ucr-test-browser-sidecar-v3" or
            trace["clock"] != "monotonic-ms" or trace["limit"] != LIMIT or
            trace["sourceSha"] != manifest["sourceSha"] or
            trace["nativeBundleSha256"] != manifest.get("nativeBundleSha256") or
            trace["originalSources"] != manifest["files"] or trace["sites"] != manifest["sites"]):
        raise ValueError("source/schema identity mismatch")
    if (type(trace["active"]) is not bool or type(trace["full"]) is not bool or
            type(trace["rejected"]) is not int or trace["rejected"] < 0 or
            type(trace["hookErrors"]) is not int or trace["hookErrors"] < 0):
        raise ValueError("invalid trace status")
    rejection_counts = trace["rejectionCounts"]
    if not isinstance(rejection_counts, list):
        raise ValueError("invalid rejection categories")
    allowed_events = set(manifest["sites"]) | {"trace-start", "cached-counters", "operator-mark", "fixture-mark"}
    seen_rejections = set()
    for entry in rejection_counts:
        if not isinstance(entry, dict) or set(entry) != {"event", "field", "reason", "count"}:
            raise ValueError("invalid rejection category")
        event, field, reason, count = (entry[key] for key in ("event", "field", "reason", "count"))
        if not all(isinstance(value, str) for value in (event, field, reason)):
            raise ValueError("invalid rejection category")
        expected = ("unknown-field" if field == "*" else
                    "invalid-number" if field in SCHEMA["numbers"] else
                    "invalid-boolean" if field in SCHEMA["booleans"] else
                    "invalid-enum" if field in SCHEMA["enums"] else None)
        identity = (event, field, reason)
        if (event not in allowed_events or expected != reason or identity in seen_rejections or
                type(count) is not int or count <= 0):
            raise ValueError("invalid rejection category")
        seen_rejections.add(identity)
    if sum(entry["count"] for entry in rejection_counts) != trace["rejected"]:
        raise ValueError("inconsistent rejection counts")
    rows = trace["rows"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= LIMIT:
        raise ValueError("invalid row count")
    if trace["full"] != (len(rows) == LIMIT) or trace["active"]:
        raise ValueError("incomplete or inconsistent trace; stop before export")
    counts = collections.Counter()
    last = -1
    max_cached_gap = 0
    overhead = collections.defaultdict(lambda: {"frames":0,"totalOverheadBytes":0,"maxOverheadBytes":0})
    previous_video = None
    video_windows = {"comparableWindows":0,"headerBytes":0,"encodedFrames":0,"rtpPackets":0}
    wire_availability = dict.fromkeys(("observations", "uniqueOwner", "sameOwner", "pairChanged", "completeCounters", "nonIncreasingOrReset"), 0)
    wire_states = collections.Counter()
    wire_count_fields = ("videoRtpReports","videoActiveReports","videoInactiveReports","videoUnknownActiveReports",
                         "videoCameraReports","videoOtherReports","videoUnboundReports","videoConflictingReports",
                         "videoAuxiliaryReports","videoIncompleteReports","videoMissingCodecReports","videoTransportUnboundReports","videoSourceUnprovedReports")
    wire_census = dict.fromkeys(wire_count_fields, 0)
    wire_delta_totals = collections.defaultdict(lambda: {"windows":0,"rtpPackets":0,"headerBytes":0,"encodedLayerFrames":0,
                                                         "retransmittedPacketsKnownWindows":0,"retransmittedPackets":0})
    wire_progress_states = {"progress","packets-only","frames-only","header-only","static-fresh","static-cached"}
    wire_baseline_states = {"baseline","route-change","camera-change","encoding-set-change","clock-regressed",
                            "stats-clock-regressed","counter-reset","stats-clock-conflict","counter-inconsistent","observation-gap"}
    for i, row in enumerate(rows, 1):
        if set(row) != {"sequence", "elapsedMs", "event", "site", "values"}:
            raise ValueError("unknown row field")
        elapsed = row["elapsedMs"]
        if (type(row["sequence"]) is not int or row["sequence"] != i or
                type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0 or elapsed < last):
            raise ValueError("invalid sequence or clock")
        last = elapsed
        event, site, values = row["event"], row["site"], row["values"]
        if (not isinstance(event, str) or not isinstance(values, dict) or
                not ((event in manifest["sites"] and site == event) or
                     (event in {"trace-start", "cached-counters", "operator-mark", "fixture-mark"} and site is None))):
            raise ValueError("unknown source site")
        if (i == 1) != (event == "trace-start"):
            raise ValueError("trace start must occur exactly once")
        for key, value in values.items():
            numeric = key in SCHEMA["numbers"] and (value is None or
                       type(value) in (int, float) and math.isfinite(value) and abs(value) <= 1e12)
            boolean = key in SCHEMA["booleans"] and type(value) is bool
            enum = key in SCHEMA["enums"] and (value is None or
                   isinstance(value, str) and value in SCHEMA["enums"][key])
            if not (numeric or boolean or enum):
                raise ValueError("unknown or invalid observation field")
        if CAMERA_EVIDENCE_MASKS.intersection(values):
            if event != "cameraDecision" or not CAMERA_EVIDENCE_MASKS.issubset(values):
                raise ValueError("camera evidence not at decision owner")
            for key, bits in (("cameraContextReasonMask", CONTEXT_REASON_BITS), ("cameraContinuityMask", CONTINUITY_BITS)):
                if type(values[key]) is not int or not 0 <= values[key] < (1 << len(bits)):
                    raise ValueError("invalid camera evidence mask")
        repair_fields = {"cameraRepairAdmissionMask", "cameraRepairIdentityMask"}.intersection(values)
        if "cameraRepairTransportReady" in values and repair_fields != {"cameraRepairIdentityMask"}:
            raise ValueError("repair transport readiness must accompany the identity mask")
        if repair_fields:
            if len(repair_fields) != 1 or event != "cameraDecision" or not CAMERA_EVIDENCE_MASKS.issubset(values):
                raise ValueError("repair admission evidence not at camera owner")
            field = next(iter(repair_fields))
            bits = REPAIR_IDENTITY_BITS if field == "cameraRepairIdentityMask" else REPAIR_ADMISSION_BITS
            if field == "cameraRepairIdentityMask" and "cameraRepairTransportReady" not in values:
                raise ValueError("repair identity evidence lacks independent transport readiness")
            mask = values[field]
            if type(mask) is not int or not 0 <= mask < (1 << len(bits)):
                raise ValueError("invalid camera repair admission mask")
            admitted = bool(values["cameraContinuityMask"] & (1 << CONTINUITY_BITS.index("repairMeasurementPause")))
            if admitted != (mask == (1 << len(bits))-1):
                raise ValueError("repair admission evidence disagrees with actual decision")
        if event == "restartProofTick":
            if set(values) != RESTART_TICK_KEYS or any(type(v) is not bool for v in values.values()):
                raise ValueError("invalid restart proof observation")
        elif RESTART_TICK_KEYS.intersection(values):
            raise ValueError("restart proof fields not at restart owner")
        if event == "operator-mark" and (set(values) != {"scenario", "stage"} or
                                         None in values.values() or values["stage"] not in {"before", "after"}):
            raise ValueError("invalid scenario mark")
        if event == "fixture-mark":
            if (set(values) != {"scenario", "stage", "turn", "configuredLossPct", "configuredRttMs", "affected"}
                    or values["scenario"] not in {"fixture-baseline","relay-retire","silent-uplink","silent-downlink","lost-sdp-reply","https-isolation","variable-network","https-down","https-up","quiet-source","relay-sequence-udp","relay-sequence-tcp","relay-sequence-tls","failure-observation"}
                    or values["stage"] not in {"before","after","verified"} or type(values["turn"]) is not int
                    or not 0 <= values["turn"] <= 3 or type(values["configuredLossPct"]) is not int
                    or values["configuredLossPct"] not in {0,1,3,5} or type(values["configuredRttMs"]) is not int
                    or values["configuredRttMs"] not in {0,40,100,140,180} or type(values["affected"]) is not bool):
                raise ValueError("invalid fixture mark")
        # Lengths are restricted to cryptographic overhead and RTP header
        # counters; no media payload length, stream ID or packet identifier.
        if "e2eeOverheadBytes" in values:
            value = values["e2eeOverheadBytes"]
            route = values.get("route")
            if event != "nativeFrameSealed" or route not in {"audio","video","screen"} or (value is not None and (type(value) is not int or not 0 <= value <= 1e12)):
                raise ValueError("invalid transform overhead observation")
            if value is not None:
                row_overhead = overhead[route]
                row_overhead["frames"] += 1
                row_overhead["totalOverheadBytes"] += value
                row_overhead["maxOverheadBytes"] = max(row_overhead["maxOverheadBytes"],value)
        wire_fields = ("sentVideoPackets","sentVideoHeaderBytes","encodedVideoFrames","retransmittedVideoPackets")
        clock_fields = ("videoSampleMs","previousVideoSampleMs")
        wire_keys = {*wire_fields,*clock_fields,*wire_count_fields,"uniqueVideoSender","sameVideoOwner","videoWireState"}
        if event == "videoWireObservation":
            if set(values) != wire_keys | {"pairChanged"} or any(type(values[k]) is not bool for k in ("uniqueVideoSender","sameVideoOwner","pairChanged")):
                raise ValueError("invalid video wire observation shape")
            if any(values[k] is not None and (type(values[k]) is not int or not 0 <= values[k] <= 1e12) for k in (*wire_fields,*clock_fields)):
                raise ValueError("invalid outbound video counter or relative clock")
            if any(type(values[k]) is not int or not 0 <= values[k] <= 1e12 for k in wire_count_fields):
                raise ValueError("invalid video wire census")
            if (values["videoRtpReports"] != sum(values[k] for k in ("videoActiveReports","videoInactiveReports","videoUnknownActiveReports")) or
                    values["videoRtpReports"] != sum(values[k] for k in ("videoCameraReports","videoOtherReports","videoUnboundReports","videoConflictingReports")) or
                    any(values[k]>values["videoCameraReports"] for k in ("videoAuxiliaryReports","videoIncompleteReports","videoMissingCodecReports","videoTransportUnboundReports","videoSourceUnprovedReports"))):
                raise ValueError("invalid video wire census partition")
            state=values["videoWireState"]
            if state not in SCHEMA["enums"]["videoWireState"]:
                raise ValueError("invalid wire observation state")
            unique=state in wire_progress_states|wire_baseline_states
            matched=state in wire_progress_states
            if (values["uniqueVideoSender"]!=unique or values["sameVideoOwner"]!=matched or
                    (matched and values["pairChanged"]) or
                    (not unique and any(values[k] is not None for k in wire_fields)) or
                    (unique and (values["videoCameraReports"]==0 or values["videoSampleMs"] is None or
                                 any(values[k] is None for k in wire_fields[:3]) or
                                 any(values[k]>0 for k in ("videoUnboundReports","videoConflictingReports","videoAuxiliaryReports",
                                                          "videoIncompleteReports","videoMissingCodecReports","videoTransportUnboundReports","videoSourceUnprovedReports"))))):
                raise ValueError("ambiguous video owner observation")
            if unique and values["retransmittedVideoPackets"] is not None and values["retransmittedVideoPackets"] > values["sentVideoPackets"]:
                raise ValueError("invalid retransmission subset")
            wire_availability["observations"] += 1
            wire_availability["uniqueOwner"] += int(unique)
            wire_availability["sameOwner"] += int(matched)
            wire_availability["pairChanged"] += int(values["pairChanged"])
            wire_availability["completeCounters"] += int(unique)
            wire_states[state]+=1
            for key in wire_count_fields:
                wire_census[key]+=values[key]
            current=(values["videoSampleMs"],tuple(values[k] for k in wire_fields),values["pairChanged"]) if unique else None
            if matched:
                if (previous_video is None or previous_video[2] or values["previousVideoSampleMs"]!=previous_video[0] or
                        current[0]<=previous_video[0]):
                    raise ValueError("non-consecutive video owner observation")
                delta=tuple(a-b if a is not None and b is not None else None for a,b in zip(current[1],previous_video[1],strict=True))
                packets,headers,frames,rtx=delta
                if min(packets,headers,frames)<0 or (rtx is not None and not 0<=rtx<=packets) or (packets>0 and headers<12*packets):
                    raise ValueError("invalid matched video counter delta")
                expected=("progress" if packets>0 and frames>0 else "packets-only" if packets>0 else
                          "frames-only" if frames>0 else "header-only" if headers>0 else None)
                if (expected is not None and state!=expected) or (expected is None and state not in {"static-fresh","static-cached"}):
                    raise ValueError("video wire state does not match observed delta")
                row=wire_delta_totals[state]
                row["windows"]+=1
                row["rtpPackets"]+=packets
                row["headerBytes"]+=headers
                row["encodedLayerFrames"]+=frames
                if rtx is not None:
                    row["retransmittedPacketsKnownWindows"]+=1
                    row["retransmittedPackets"]+=rtx
                if state=="progress":
                    video_windows["comparableWindows"]+=1
                    video_windows["rtpPackets"]+=packets
                    video_windows["headerBytes"]+=headers
                    video_windows["encodedFrames"]+=frames
                else:
                    wire_availability["nonIncreasingOrReset"]+=1
            elif state=="counter-reset":
                wire_availability["nonIncreasingOrReset"]+=1
            previous_video=current
        elif wire_keys.intersection(values):
            raise ValueError("video wire fields not at source owner")
        if event == "cached-counters":
            gap = values.get("delta")
            if type(gap) not in (float, int) or gap < 0:
                raise ValueError("invalid cached sample interval")
            max_cached_gap = max(max_cached_gap, gap)
        counts[event] += 1
    return {"sourceSha": manifest["sourceSha"], "observations": len(rows),
            "eventCounts": dict(sorted(counts.items())), "elapsedMs": last,
            "maxCachedGapMs": max_cached_gap, "full": trace["full"],
            "rejectedFields": trace["rejected"], "rejectionCounts": rejection_counts, "hookErrors": trace["hookErrors"],
            "observedTransformOverhead":dict(overhead),"uniqueOutboundVideoHeaderWindows":video_windows, "videoWireAvailability":wire_availability, "videoWireStates":dict(wire_states), "videoWireReportSamples":wire_census, "videoWireDeltaTotals":dict(wire_delta_totals),
            "restartPhases": summarize_restart_phases(rows, manifest),
            "cameraTransition": summarize_camera_transition(rows),
            "cameraFailureContext": summarize_camera_failure(rows),
            "qoeProven": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("manifest", type=Path, help="trusted generated overlay manifest")
    args = parser.parse_args()
    try:
        summary = analyze(load(args.trace), load(args.manifest))
    except (ValueError, KeyError, TypeError, OSError, OverflowError):
        parser.exit(1, "invalid field-trace evidence\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
