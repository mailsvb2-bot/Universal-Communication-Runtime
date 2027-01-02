"""Diagnostic-only allowlisted recovery gate evidence; never a pass criterion."""
import json
import math
import re

GATES = ("peerConnected", "encryptedChannelReady", "iceReady", "dtlsReady",
         "selectedRelay", "currentFragment", "recoveryConfirmed", "pairSucceeded", "audioSinkRunning")
PROGRESS = ("played", "energy", "decoded", "painted", "video", "openedVideo", "audio", "openedAudio")
CONTINUITY = ("audio_gap_ms", "camera_gap_ms", "audio_playout_ratio", "duration_ms")
MARKER = re.compile(r"media_recovery_timeout=")


def _number(value):
    return value if type(value) in (int, float) and math.isfinite(value) and abs(value) <= 10**12 else None


def _boolean(value):
    return value if type(value) is bool else None


def _fields(row, keys, convert):
    if not isinstance(row, dict):
        return None
    return {key: convert(row.get(key)) for key in keys}


def _output_probe(row):
    if not isinstance(row, dict):
        return None
    status = row.get("status")
    result = {"status": status if status in ("not_standby", "binding_missing", "track_not_live", "binding_changed",
                                             "scope_retired", "probe_exception", "rebind_unavailable", "observed") else None}
    for key in ("retained", "fresh"):
        sample = row.get(key)
        result[key] = (None if not isinstance(sample, dict) else {
            "receiverMatched": _boolean(sample.get("receiverMatched")),
            "energyDelta": _number(sample.get("energyDelta")),
            "emittedDelta": _number(sample.get("emittedDelta")),
            "capturedTone": _boolean(sample.get("capturedTone")),
        })
    return result


def review_recovery_failure(log):
    unavailable = {"available": False, "directions": []}
    lines = [line for line in log.splitlines() if MARKER.search(line)]
    if len(lines) != 1 or len(lines[0].encode("utf-8")) > 2 * 1024 * 1024:
        return unavailable
    try:
        row = json.loads(MARKER.split(lines[0], maxsplit=1)[1])
        turn, directions = row["turn"], row["directions"]
        if type(turn) is not int or not 0 <= turn <= 10 or len(directions) != 2:
            return unavailable
        by_endpoint = {d["endpoint"]: d for d in directions if type(d["endpoint"]) is int}
        if set(by_endpoint) != {0, 1}:
            return unavailable
        result = []
        for endpoint in (0, 1):
            d = by_endpoint[endpoint]
            continuity = _fields(d.get("continuity"), CONTINUITY, _number)
            if continuity is not None:
                continuity["passed"] = _boolean(d["continuity"].get("passed"))
            result.append({"endpoint": endpoint, "ready": _boolean(d.get("ready")),
                           "media_advanced": _boolean(d.get("media_advanced")),
                           "recovery_gates": _fields(d.get("recovery_gates"), GATES, _boolean),
                           "media_progress": _fields(d.get("media_progress"), PROGRESS, _number),
                           "continuity": continuity, "audio_output_probe": _output_probe(d.get("audio_output_probe"))})
        return {"available": True, "turn": turn, "directions": result,
                "scope": "synthetic_fixture_diagnostic_only"}
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return unavailable
