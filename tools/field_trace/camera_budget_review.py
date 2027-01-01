"""Content-free diagnosis of fixture camera continuity failures.

The two-frame-plus-local-RTT estimate mirrors the existing cadence owner's
repair-floor heuristic, not an end-to-end NACK or decoding deadline. It only
explains whether the observed ledger could price that estimate; it never
changes admission, passes a trial, or claims a causal explanation.
"""
from __future__ import annotations

import json
import math
import re

LIMIT_MS = 500
REPAIR_MARGIN_MS = 20
MAX_LINE_BYTES = 2 * 1024 * 1024
FAILURE = re.compile(r"(?:udp_camera_failure|media_continuity_failure)=")


def _n(value, upper=10**9):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= upper:
        raise ValueError("unbounded numeric observation")
    return value


def _same(a, b):
    return math.isclose(a, b, rel_tol=1e-8, abs_tol=0.01)


def _review_row(row):
    age = _n(row["end_ms_ago"], 10_000)
    if (age > 1000 or type(row.get("tier")) is not int or row["tier"] != 1
            or _n(row["cap"]) != 24000 or _n(row["cameraAppliedCap"]) != 24000):
        return None
    proof = row["recovery"]["cadenceProof"]
    wire, estimate = proof["wirePlan"], proof["recoveryEstimate"]
    fps = _n(row["cameraTargetFps"], 60)
    actual = _n(row["cameraActualFps"], 60)
    chosen = _n(proof["boundedChosen"], 60)
    if fps != chosen or actual != fps or not 1 <= fps <= 60 or int(fps) != fps or wire["fits"] is not True:
        return None
    if not _same(_n(estimate["frameIntervalMs"], 1000), 1000 / fps):
        return None
    rtt = _n(estimate["localRouteRttMs"], 10_000)
    if not _same(_n(estimate["framePlusRttEstimateMs"], 20_000), 1000/fps+rtt):
        return None
    voice, payload, framing, repair, available, required, headroom = (
        _n(wire[key]) for key in ("voiceBps", "payloadBps", "framingBps", "repairReserveBps",
                                 "availableBps", "requiredBps", "headroomBps"))
    share, bwe = _n(wire["share"], 1), _n(row["bwe"])
    if (share <= 0 or payload != 24000 or framing <= 0 or repair <= 0
            or not _same(available,bwe*share) or not _same(required,voice+payload+framing+repair)
            or not _same(headroom,available-required)):
        return None
    per_frame = framing/fps
    target = LIMIT_MS-REPAIR_MARGIN_MS-rtt
    # The heuristic is strict: the two-frame/RTT sum must be below 480 ms.
    needed = math.floor(2000/target)+1 if target >= 2000/60 else None
    if needed is not None and needed > 60:
        needed = None
    # The existing base repair floor requests 8 fps. Quote both it and the
    # theoretical minimum, without treating either as eligible for admission.
    def shortfall(value):
        return max(0, voice+payload+per_frame*value+repair-available)
    return {"age_ms":age,"applied_fps":fps,"local_rtt_ms":rtt,"wire_share":share,
            "bwe_bps":bwe,"voice_reserve_bps":voice,"payload_bps":payload,
            "framing_per_frame_bps":per_frame,"repair_reserve_bps":repair,
            "wire_headroom_bps":headroom,"two_frame_plus_local_rtt_ms":2000/fps+rtt,
            "heuristic_required_fps":needed,"heuristic_shortfall_bps":None if needed is None else shortfall(needed),
            "eight_fps_shortfall_bps":shortfall(8),"observed_ledger_consistent":True,
            "causal_qoe_proven":False}


def review_camera_failure(log):
    """Return only fixed numeric/enumerated evidence from one failed turn.

    Never copy arbitrary log text, device/session IDs, or route addresses.
    An unavailable or malformed failure stays unavailable, not a pass.
    """
    unavailable = {"scope":"synthetic_fixture_diagnostic_only","available":False,"directions":[],"causal_qoe_proven":False}
    matches = [line for line in log.splitlines() if FAILURE.search(line)]
    if len(matches) != 1 or len(matches[0].encode("utf-8")) > MAX_LINE_BYTES:
        return unavailable
    try:
        data = json.loads(FAILURE.split(matches[0],maxsplit=1)[1])
        turn = data["turn"]
        dirs = data["directions"]
        if type(turn) is not int or turn < 0 or turn > 10 or not isinstance(dirs,list) or len(dirs) != 2:
            return unavailable
        by_endpoint = {d["endpoint"]:d for d in dirs if type(d["endpoint"]) is int}
        if set(by_endpoint) != {0,1}:
            return unavailable
        summaries = []
        for receiver in (0,1):
            continuity = by_endpoint[receiver]["continuity"]
            observed = _n(continuity["camera_gap_ms"], 100_000)
            if observed <= LIMIT_MS:
                continue
            # The receiver's incoming picture is the OTHER endpoint's
            # outgoing camera. Never price its own unrelated outbound plan.
            publisher=1-receiver
            admission = by_endpoint[publisher]["admission"]
            if not isinstance(admission,list) or len(admission)>800:
                return unavailable
            sampled=[]
            for row in admission:
                try:
                    reviewed=_review_row(row)
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    continue
                if reviewed is not None:
                    sampled.append(reviewed)
            sample=min(sampled,key=lambda r:r["age_ms"]) if sampled else None
            summaries.append({"receiver":receiver,"publisher":publisher,"observed_camera_gap_ms":observed,
                              "camera_limit_ms":LIMIT_MS,"heuristic_margin_ms":REPAIR_MARGIN_MS,"publisher_ledger":sample})
        return {"scope":unavailable["scope"],"available":bool(summaries),"turn":turn,
                "directions":summaries,"causal_qoe_proven":False}
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError):
        return unavailable
