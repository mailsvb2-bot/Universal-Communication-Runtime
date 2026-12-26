#!/usr/bin/env python3
"""Evidence gate for a REAL two-device PetrelLink media call.

Unlike repository CI/healthz/SFU benchmarks, accepts only two independent,
local browser diagnostic exports plus explicitly measured end-to-end A/V lag.
No synthetic defaults. Missing or invalid evidence blocks production-quality
claims; it does not stop a running call or send private data anywhere.
"""
from __future__ import annotations

import argparse
import hashlib
import math
import re
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

SCHEMA = "ucr-local-diagnostics-v1"
MAX_JOIN_TO_E2EE_SECONDS = 10.0
# This is a real measured user-visible boundary, not merely a transport signal.
MAX_JOIN_TO_FIRST_VIDEO_SECONDS = 8.0
MAX_E2EE_TO_FIRST_VIDEO_SECONDS = 2.0
MAX_VIDEO_STALL_MS = 500
MIN_SUSTAINED_VIDEO_MS = 5000
MIN_SUSTAINED_VIDEO_FPS = 8
MIN_SUSTAINED_AUDIO_FPS = 20
MAX_AUDIO_DROP_FRACTION = 0.05
MAX_AUDIO_PLAYOUT_GAP_MS = 2000
MAX_ONE_WAY_AUDIO_MS = 300
MAX_GLASS_TO_GLASS_VIDEO_MS = 500


class EvidenceError(ValueError):
    pass


def require(ok: bool, why: str) -> None:
    if not ok:
        raise EvidenceError(why)


def _timestamp(value: object) -> datetime:
    require(isinstance(value, str), "missing event timestamp")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceError("invalid event timestamp") from exc
    require(result.tzinfo is not None, "event timestamp lacks timezone")
    return result.astimezone(timezone.utc)


def _events(report: dict) -> dict[str, datetime]:
    events = report.get("recentEvents")
    require(isinstance(events, list), "recent event history missing")
    # Long calls evict activation markers from the rolling event tail. The
    # client resets its head on every Join. Never borrow an older admission
    # when the tail contains a new Join.
    head = report.get("firstEvents")
    if isinstance(head, list) and not any(
        isinstance(e, dict) and e.get("safe") == "Join requested" for e in events
    ):
        events = head + events
    found: dict[str, datetime] = {}
    for item in events:
        if isinstance(item, dict) and isinstance(item.get("safe"), str):
            safe = item["safe"]
            if safe in ("Join requested", "MLS admission ready",
                        "WebRTC server offer received",
                        "Local capture ready for WebRTC",
                        "WebRTC remote SDP accepted",
                        "WebRTC ICE connected",
                        "Endpoint E2EE transport active",
                        "First authenticated video rendered"):
                stamp = _timestamp(item.get("time"))
                if safe == "Join requested":
                    # Use last Join to avoid accidental conflation of an earlier call.
                    found = {"Join requested": stamp}
                elif "Join requested" in found and safe not in found:
                    found[safe] = stamp
    return found


def _active_snapshot(report: dict, label: str) -> dict:
    # The Save diagnostics action may run just after Leave. The frozen
    # preDisconnect snapshot is the actual authenticated in-call measurement;
    # the post-Leave root intentionally has revoked media and reset counters.
    auth = report.get("authorization") or {}
    if auth.get("sessionActive") is True:
        return report
    earlier = report.get("preDisconnect")
    require(isinstance(earlier, dict), f"{label}: no active media snapshot")
    require(earlier.get("schema") == SCHEMA and earlier.get("page") == "conference",
            f"{label}: malformed pre-disconnect snapshot")
    age = (_timestamp(report.get("capturedAt")) -
           _timestamp(earlier.get("capturedAt"))).total_seconds()
    require(0 <= age <= 120, f"{label}: pre-disconnect snapshot stale")
    return earlier


def _require_relay(report: dict, label: str) -> None:
    ice = report.get("ice") or {}
    captured_ms = int(_timestamp(report.get("capturedAt")).timestamp() * 1000)
    totals = report.get("recoveryTotals") or {}
    samples = totals.get("relaySamples")
    unverified = totals.get("unverifiedRelaySamples")
    selected_at = ice.get("selectedAt")
    require(ice.get("iceTransportPolicy") == ice.get("observedPolicy") == "relay" and
            ice.get("localCandidateType") == ice.get("relayEvidence") == "relay" and
            type(selected_at) is int and 0 <= captured_ms - selected_at <= 3000 and
            type(samples) is int and samples > 0 and
            type(unverified) is int and unverified == 0,
            f"{label}: relay-only route not confirmed")
    if report.get("mediaTransport") == "native-e2ee-rtp":
        path = (report.get("nativeRtpHealth") or {}).get("path") or {}
        require(path.get("localType") == "relay",
                f"{label}: relay-only route disagrees with RTP path")


def inspect(report: dict, label: str) -> dict[str, object]:
    report = _active_snapshot(report, label)
    require(report.get("schema") == SCHEMA and report.get("page") == "conference",
            f"{label}: not a conference diagnostics export")
    auth = report.get("authorization") or {}
    crypto = report.get("crypto") or {}
    require(auth.get("sessionActive") is True and
            auth.get("mediaActive") is True, f"{label}: media not active")
    require(crypto.get("adapterReady") is True and
            crypto.get("transportOpen") is True, f"{label}: authenticated E2EE not open")
    ice = report.get("ice") or {}
    require(ice.get("connectionState") == "connected", f"{label}: WebRTC not connected")
    captured_ms = int(_timestamp(report.get("capturedAt")).timestamp() * 1000)
    if ice.get("privacyMode") == "private" or ice.get("iceTransportPolicy") == "relay":
        _require_relay(report, label)
    media_policy = report.get("localMediaPolicy") or {}
    require(media_policy.get("acceptedCallMedia") == "video",
            f"{label}: not a verified video Call")
    video = report.get("videoFrames") or {}
    audio = report.get("audioFrames") or {}
    require(isinstance(video.get("rendered"), int) and video["rendered"] > 0,
            f"{label}: no remote video rendered")
    # First-paint success is not continuous video. Require a foreground
    # observation spanning at least five seconds and meaningful rendered FPS.
    # Using two timestamps from the SAME endpoint avoids unsynchronized
    # device clocks or fabricated glass-to-glass estimates.
    first_rendered = video.get("firstRenderedAt")
    last_rendered = video.get("lastRenderedAt")
    require(isinstance(first_rendered, int) and isinstance(last_rendered, int) and
            first_rendered > 0 and last_rendered >= first_rendered,
            f"{label}: video continuity timestamps missing")
    observed_ms = last_rendered - first_rendered
    require(observed_ms >= MIN_SUSTAINED_VIDEO_MS,
            f"{label}: insufficient sustained video observation")
    fps = (video["rendered"] - 1) * 1000 / observed_ms if observed_ms else 0
    require(fps >= MIN_SUSTAINED_VIDEO_FPS,
            f"{label}: rendered video {fps:.1f}fps below {MIN_SUSTAINED_VIDEO_FPS}fps")
    visibility = report.get("videoVisibility") or {}
    require(visibility.get("hiddenTotalMs") == 0,
            f"{label}: video observation includes background/hidden time")
    require(0 <= captured_ms - last_rendered <= MAX_VIDEO_STALL_MS,
            f"{label}: final remote video frame stale")
    require(report.get("audioPlayback") == "running",
            f"{label}: audio playback not running")
    events = _events(report)
    e2ee_at = events.get("Endpoint E2EE transport active")
    require(e2ee_at is not None, f"{label}: E2EE timing evidence missing")
    audio_seconds = (_timestamp(report.get("capturedAt")) - e2ee_at).total_seconds()
    require(audio_seconds >= 5, f"{label}: insufficient sustained audio observation")
    if report.get("mediaTransport") == "native-e2ee-rtp":
        # The WebCodecs scheduling counters are intentionally zero for
        # native Opus. Require proof at each layer: authenticated frames,
        # actual NetEq output at 48 kHz, and a live, audible HTML sink.
        health = report.get("nativeRtpHealth") or {}
        audio_health = health.get("audio") or {}
        voice = audio_health.get("playout") or {}
        sink = ((report.get("audioPath") or {}).get("playback") or {}).get("rtpElement") or {}
        require(sink.get("paused") is False and sink.get("muted") is False and
                sink.get("trackState") == "live" and sink.get("trackMuted") is False and
                isinstance(sink.get("volume"), (int, float)) and 0 < sink["volume"] <= 1,
                f"{label}: inactive RTP audio sink")
        # All deltas cover the current peer's sampled interval. Admission
        # timing above remains a separate requirement across peer rebuilds.
        started = voice.get("startedAt")
        ended = voice.get("endedAt")
        joined_at = events.get("Join requested")
        require(joined_at is not None and type(started) is int and type(ended) is int and
                int(joined_at.timestamp() * 1000) <= started <= ended and
                0 <= captured_ms - ended <= 2000 and ended - started >= 5000,
                f"{label}: insufficient or stale RTP audio observation")
        observed_audio_ms = ended - started
        received = voice.get("authenticatedFrames")
        authenticated_ms = voice.get("authenticatedMs")
        emitted = voice.get("emittedSamples")
        concealed = voice.get("concealedSamples")
        last_playout = voice.get("lastPlayoutAt")
        require(type(last_playout) is int and started < last_playout <= ended and
                0 <= captured_ms - last_playout <= 2000,
                f"{label}: stale RTP audio output")
        # A fresh-looking tail after a route change cannot erase a measured
        # outage. Absence of continuity evidence cannot certify a real call.
        totals = report.get("recoveryTotals") or {}
        render_gap = totals.get("maxVideoRenderGapMs")
        require(type(render_gap) is int and 0 <= render_gap <= MAX_VIDEO_STALL_MS,
                f"{label}: missing or excessive native video render gap")
        require(audio_health.get("freshPlayout") is True,
                f"{label}: no fresh authenticated RTP audio output")
        for gap in (audio_health.get("maxGapMs"), totals.get("maxAudioPlayoutGapMs")):
            require(type(gap) is int and 0 <= gap <= MAX_AUDIO_PLAYOUT_GAP_MS,
                    f"{label}: missing or excessive RTP audio playout gap")
        # 60 ms Opus produces only 16.7 packets per second. Count the
        # duration earned in each interval, even if packetization changed.
        require(type(received) is int and type(authenticated_ms) is int and
                20 * received <= authenticated_ms <= 60 * received and
                authenticated_ms >= observed_audio_ms * 0.9,
                f"{label}: insufficient authenticated RTP audio duration")
        require(type(emitted) is int and emitted >= 48 * observed_audio_ms * 0.9 and
                type(concealed) is int and concealed >= 0,
                f"{label}: insufficient RTP audio playout samples")
        fraction = concealed / emitted
        require(fraction <= MAX_AUDIO_DROP_FRACTION,
                f"{label}: concealed RTP audio fraction {fraction:.1%} exceeds limit")
        require((health.get("recovery") or {}).get("videoState") == "flowing",
                f"{label}: RTP video not flowing")
        audio_evidence = {"received_audio_frames": received,
                          "audio_observation_ms": observed_audio_ms,
                          "estimated_authenticated_audio_ms": authenticated_ms,
                          "authenticated_audio_fps": round(1000 * received / observed_audio_ms, 2),
                          "emitted_audio_samples": emitted,
                          "concealed_audio_fraction": round(fraction, 4)}
    else:
        require(isinstance(audio.get("received"), int) and audio["received"] > 0,
                f"{label}: no remote audio received")
        require(isinstance(audio.get("scheduled"), int) and audio["scheduled"] > 0,
                f"{label}: no remote audio scheduled for playback")
        audio_fps = audio["scheduled"] / audio_seconds
        require(audio_fps >= MIN_SUSTAINED_AUDIO_FPS,
                f"{label}: scheduled audio {audio_fps:.1f}fps below {MIN_SUSTAINED_AUDIO_FPS}fps")
        dropped_audio = audio.get("dropped")
        require(isinstance(dropped_audio, int) and dropped_audio >= 0,
                f"{label}: audio drop evidence missing")
        drop_fraction = dropped_audio / (dropped_audio + audio["scheduled"])
        require(drop_fraction <= MAX_AUDIO_DROP_FRACTION,
                f"{label}: audio drop fraction {drop_fraction:.1%} exceeds {MAX_AUDIO_DROP_FRACTION:.0%}")
        audio_evidence = {"received_audio_frames": audio["received"],
                          "scheduled_audio_fps": round(audio_fps, 2),
                          "audio_drop_fraction": round(drop_fraction, 4)}
    stall = video.get("renderStallMs")
    require(isinstance(stall, (float, int)) and 0 <= stall <= MAX_VIDEO_STALL_MS,
            f"{label}: video stall {stall!r} ms exceeds {MAX_VIDEO_STALL_MS}")
    failure = report.get("mediaFailure") or {}
    require(failure.get("stopped") is not True,
            f"{label}: protected media was fail-closed")
    require(not failure.get("category"),
            f"{label}: media failure reported: {failure.get('category')}")
    require("Join requested" in events and "Endpoint E2EE transport active" in events,
            f"{label}: Join→E2EE timing evidence missing")
    start = events["Join requested"]
    end = events["Endpoint E2EE transport active"]
    first_video = events.get("First authenticated video rendered")
    require(first_video is not None,
            f"{label}: first authenticated video render timing evidence missing")
    elapsed = (end - start).total_seconds()
    first_video_elapsed = (first_video - start).total_seconds()
    e2ee_to_video_elapsed = (first_video - end).total_seconds()
    require(0 <= elapsed <= MAX_JOIN_TO_E2EE_SECONDS,
            f"{label}: Join→E2EE {elapsed:.2f}s exceeds {MAX_JOIN_TO_E2EE_SECONDS:.1f}s")
    require(0 <= first_video_elapsed <= MAX_JOIN_TO_FIRST_VIDEO_SECONDS,
            f"{label}: Join→first video {first_video_elapsed:.2f}s exceeds "
            f"{MAX_JOIN_TO_FIRST_VIDEO_SECONDS:.1f}s")
    # On a fast path the authorized adapter may render a frame while its
    # asynchronous persisted-state/diagnostic E2EE_ACTIVE marker is still
    # completing. A negative E2EE→video gap is not a slow-first-video failure;
    # Join→video remains mandatory and monotonic.
    require(e2ee_to_video_elapsed <= MAX_E2EE_TO_FIRST_VIDEO_SECONDS,
            f"{label}: E2EE→first video {e2ee_to_video_elapsed:.2f}s exceeds "
            f"{MAX_E2EE_TO_FIRST_VIDEO_SECONDS:.1f}s")
    # All reached phases are causally after Join. Timestamping order is
    # diagnostic only: ICE can finish before E2EE adapter is fully activated.
    for stage, stamp in events.items():
        if stage != "Join requested":
            require(stamp >= start, f"{label}: event order reversed at {stage}")
    return {"join_to_e2ee_seconds": round(elapsed, 3),
            "join_to_first_video_seconds": round(first_video_elapsed, 3),
            "e2ee_to_first_video_seconds": round(e2ee_to_video_elapsed, 3),
            "video_render_stall_ms": stall,
            "rendered_frames": video["rendered"],
            "sustained_video_fps": round(fps, 2),
            "sustained_observation_ms": observed_ms,
            **audio_evidence,
            "observed_phases": sorted(events)}


def quality_gate(
    pc: dict, phone: dict, audio_one_way_ms: float | None,
    video_glass_to_glass_ms: float | None,
) -> dict[str, object]:
    # Do not turn buffer occupancy or packet counts into imaginary end-to-end
    # acoustic/visual latency measurements.
    require(audio_one_way_ms is not None and video_glass_to_glass_ms is not None,
            "independent synchronized audio and video latency measurements are required")
    require(0 <= audio_one_way_ms <= MAX_ONE_WAY_AUDIO_MS,
            f"one-way audio {audio_one_way_ms}ms exceeds {MAX_ONE_WAY_AUDIO_MS}ms")
    require(0 <= video_glass_to_glass_ms <= MAX_GLASS_TO_GLASS_VIDEO_MS,
            f"glass-to-glass video {video_glass_to_glass_ms}ms exceeds {MAX_GLASS_TO_GLASS_VIDEO_MS}ms")
    return {"schema": "ucr.first-party-real-call-evidence.v1",
            "device_a": inspect(pc, "computer"),
            "device_b": inspect(phone, "phone"),
            "audio_one_way_ms": audio_one_way_ms,
            "video_glass_to_glass_ms": video_glass_to_glass_ms,
            "quality_gate": "pass",
            "limitations": "one measured call; no percentile, background, packet-loss or mobile-network switching proof"}


# Separate handover evaluation; the ordinary single-call gate above keeps
# its original latency and steady-state thresholds.
HANDOVER_PROFILES = {
    "overlap": (1000, 2500),
    "restored-path": (3000, 5000),
    "restored-path-no-hint": (3000, 5000),
    "tls-fallback": (6000, 10000),
    "fresh-admission": (6000, 10000),
}
MIN_SERIES_TRIALS = 100
RELIABILITY_TARGET = 0.995
RELIABILITY_CONFIDENCE = 0.95


def _integer_ms(value: object, label: str) -> int:
    require(type(value) is int and value >= 0, f"{label}: expected nonnegative integer milliseconds")
    return value


def _measured_gap(clock_row: dict, available: int | None, label: str) -> tuple[int, int | None]:
    require(isinstance(clock_row, dict), f"{label}: missing external receiver timeline")
    end = _integer_ms(clock_row.get("last_good_end_ms"), label)
    begin = _integer_ms(clock_row.get("first_good_start_ms"), label)
    confirmed = _integer_ms(clock_row.get("continuous_until_ms"), label)
    require(end <= begin and confirmed - begin >= 1000, f"{label}: no sustained output")
    if available is not None:
        require(begin >= available, f"{label}: restored output predates path availability")
    return begin - end, None if available is None else begin - available


def _paired_export(root: Path, endpoint: dict, marker: str, expected: str,
                   stand_capture: datetime, seen_digests: set[str], revision: str) -> tuple[str, str, str | None]:
    require(isinstance(endpoint, dict) and endpoint.get("marker") == marker and
            endpoint.get("role") == expected, f"{expected}: no matching fixture marker")
    device = endpoint.get("device")
    require(isinstance(device, str) and bool(device.strip()), f"{expected}: missing device label")
    name = endpoint.get("diagnostics")
    require(isinstance(name, str) and name.endswith(".json"), f"{expected}: missing diagnostics export")
    local = (root / name).resolve()
    require(local.is_relative_to(root) and local.is_file(), f"{expected}: diagnostics path not local")
    blob = local.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    require(digest == endpoint.get("export_sha256") and digest not in seen_digests,
            f"{expected}: unmatched or reused diagnostics export")
    seen_digests.add(digest)
    source = json.loads(blob)
    require(isinstance(source, dict), f"{expected}: not a diagnostics object")
    report = _active_snapshot(source, expected)
    correction = endpoint.get("device_clock_correction_ms")
    require(type(correction) is int and abs(correction) <= 300000,
            f"{expected}: measured stand clock correction missing")
    delta_ms = 1000 * (stand_capture - _timestamp(report.get("capturedAt"))).total_seconds() - correction
    require(abs(delta_ms) <= 5000, f"{expected}: snapshot not from this fixture capture")
    auth, crypto, ice = (report.get(k) or {} for k in ("authorization", "crypto", "ice"))
    require(report.get("schema") == SCHEMA and report.get("page") == "conference" and
            auth.get("sessionActive") is True and auth.get("mediaActive") is True and
            crypto.get("adapterReady") is True and crypto.get("transportOpen") is True and
            ice.get("connectionState") == "connected" and
            (report.get("localMediaPolicy") or {}).get("acceptedCallMedia") == "video",
            f"{expected}: no live authenticated video call snapshot")
    _require_relay(report, expected)
    protocol = ice.get("relayProtocol")
    require(protocol in ("udp", "tcp", "tls"), f"{expected}: selected TURN protocol unverified")
    release = report.get("releaseEvidence")
    asset_revision = None
    if release is not None:
        require(isinstance(release, dict), f"{expected}: invalid release metadata")
        source_sha, asset_revision = release.get("sourceSha"), release.get("assetRevision")
        if source_sha is not None:
            require(source_sha == revision, f"{expected}: export belongs to another source revision")
            require(isinstance(asset_revision, str) and re.fullmatch(r"[a-f0-9]{32}", asset_revision) is not None,
                    f"{expected}: source-bound asset revision missing")
        else:
            asset_revision = None
    return device.strip(), protocol, asset_revision


def _distribution(values: list[float]) -> dict[str, int | str | None]:
    if not values:
        return {"median_ms": None, "p95_ms": None, "p99_ms": None}
    ordered = sorted(values)
    def kth(fraction: float) -> int | str:
        value = ordered[math.ceil(fraction * len(ordered)) - 1]
        return "infinite" if math.isinf(value) else value
    return {"median_ms": kth(.5), "p95_ms": kth(.95), "p99_ms": kth(.99)}


def _exact_success_floor(successes: int, attempts: int) -> float:
    """One-sided Clopper-Pearson lower limit, treating every failure as a trial."""
    if successes == 0:
        return 0.0
    alpha = 1.0 - RELIABILITY_CONFIDENCE
    if successes == attempts:
        return math.exp(math.log(alpha) / attempts)
    # P(X >= successes) equals P(at most attempts - successes failures).
    # Invert the monotone tail, summing probabilities in log space without a
    # dependency or a large factorial. Round the bound down by using 'low'.
    failures = attempts - successes
    lo, hi = 0.0, successes / attempts
    for _ in range(56):
        prob = (lo + hi) / 2.0
        log_mass = attempts * math.log(prob)
        log_odds = math.log1p(-prob) - math.log(prob)
        tail = math.exp(log_mass)
        for k in range(1, failures + 1):
            log_mass += math.log(attempts - k + 1) - math.log(k) + log_odds
            tail += math.exp(log_mass)
            if tail > alpha:
                break
        if tail <= alpha:
            lo = prob
        else:
            hi = prob
    return lo


def handover_series(
    manifest: dict, root: Path, *,
    provenance: tuple[set[str], set[str], set[str]] | None = None,
    device_labels: dict[str, str] | None = None,
) -> dict[str, object]:
    require(isinstance(manifest, dict) and manifest.get("schema") == "ucr.handover-measurements.v1",
            "expected the handover measurement manifest")
    revision, profile, trials, started = (manifest.get(k) for k in ("revision", "profile", "trials", "started"))
    require(isinstance(revision, str) and re.fullmatch(r"[a-f0-9]{40}", revision) is not None,
            "a full tested revision is required")
    require(isinstance(profile, str) and profile in HANDOVER_PROFILES, "unknown handover profile")
    require(isinstance(trials, list) and type(started) is int and started == len(trials),
            "every started attempt must have exactly one outcome")
    root = root.resolve()
    roles = ("computer", "phone")
    limits = HANDOVER_PROFILES[profile]
    evidence = {d: [[], []] for d in roles}
    pauses = {d: [[], []] for d in roles}
    counts = dict(recovered=0, failed=0, missing=0)
    on_target = dict.fromkeys(roles, 0)
    joint_on_target = 0
    bound_endpoints = 0
    observed_asset_revisions: set[str] = set()
    protocols = {role: dict(udp=0, tcp=0, tls=0) for role in roles}
    markers, sessions, exports = provenance if provenance is not None else (set(), set(), set())
    for trial in trials:
        require(isinstance(trial, dict), "malformed attempt")
        marker, session, status = (trial.get(k) for k in ("marker", "independent_session", "status"))
        require(isinstance(marker, str) and bool(marker.strip()) and marker not in markers and
                isinstance(session, str) and bool(session.strip()) and session not in sessions,
                "fixture markers and independent sessions cannot repeat")
        require(isinstance(status, str) and status in counts, "unknown attempt outcome")
        markers.add(marker)
        sessions.add(session)
        counts[status] += 1
        if status != "recovered":
            if status == "failed":
                for role in roles:
                    for m, p in zip(evidence[role], pauses[role]):
                        m.append(math.inf)
                        p.append(math.inf)
            continue
        available = None if profile == "overlap" else _integer_ms(trial.get("path_available_ms"), marker)
        endpoints = trial.get("endpoints")
        require(isinstance(endpoints, dict) and set(endpoints) == set(roles), "two marked device exports are required")
        stand_capture = _timestamp(trial.get("stand_capture_utc"))
        devices, selected, revisions = zip(*[_paired_export(root, endpoints[role], marker, role, stand_capture, exports, revision)
                                  for role in roles])
        require(devices[0] != devices[1], "the two receiver devices must differ")
        for bound in revisions:
            if bound is not None:
                bound_endpoints += 1
                observed_asset_revisions.add(bound)
        require(len(observed_asset_revisions) <= 1, "mixed source-bound assets in one measurement series")
        if device_labels is not None:
            require(tuple(device_labels[role] for role in roles) == devices,
                    "receiver devices do not match the paired stand conditions")
        require(profile != "tls-fallback" or "tls" in selected, "fallback TLS not observed")
        for role, protocol in zip(roles, selected):
            protocols[role][protocol] += 1
        attempt_on_target = True
        for role in roles:
            endpoint = endpoints[role]
            measured = []
            for i, stream in enumerate(("audio", "video")):
                pause, since_available = _measured_gap(endpoint.get(stream), available, f"{role} {stream}")
                pauses[role][i].append(pause)
                score = pause if since_available is None else since_available
                evidence[role][i].append(score)
                measured.append(score)
            within = all(actual <= target for actual, target in zip(measured, limits))
            on_target[role] += within
            attempt_on_target = attempt_on_target and within
        joint_on_target += attempt_on_target
    summary = {}
    in_budget = True
    for role in roles:
        summary[f"received_by_{role}"] = {"confirmed_turn_protocols": protocols[role]}
        for i, stream in enumerate(("audio", "video")):
            distribution = _distribution(evidence[role][i])
            in_budget = in_budget and type(distribution["p95_ms"]) is int and distribution["p95_ms"] <= limits[i]
            summary[f"received_by_{role}"][stream] = {
                "metric": "total_pause" if profile == "overlap" else "after_path_available",
                "limit_ms": limits[i], **distribution, "total_pause": _distribution(pauses[role][i]),
            }
        summary[f"received_by_{role}"]["in_target_attempts"] = on_target[role]
        summary[f"received_by_{role}"]["in_target_fraction"] = on_target[role] / started if started else None
    enough = started >= MIN_SERIES_TRIALS and counts["missing"] == 0
    floor = _exact_success_floor(counts["recovered"], started) if started and not counts["missing"] else None
    best_possible = _exact_success_floor(started, started) if started else 0.0
    reliability_gate = "insufficient_data"
    if floor is not None and best_possible >= RELIABILITY_TARGET:
        reliability_gate = "pass" if floor >= RELIABILITY_TARGET else "fail"
    return {"schema": "ucr.handover-series-evidence.v1", "revision": revision, "profile": profile,
            "series_gate": ("pass" if in_budget else "fail") if enough else "insufficient_data",
            "started": started, "outcomes": counts, "percentile_samples": started - counts["missing"],
            "success_fraction": counts["recovered"] / started if started else None,
            "release_binding": {"gate": "pass" if counts["recovered"] and bound_endpoints == 2 * counts["recovered"] else "unverified",
                                "bound_recovered_endpoints": bound_endpoints,
                                "recovered_endpoints": 2 * counts["recovered"],
                                "asset_revision": next(iter(observed_asset_revisions), None)},
            "both_directions_in_target_attempts": joint_on_target,
            "both_directions_in_target_fraction": joint_on_target / started if started else None,
            "reliability": {"gate": reliability_gate, "confidence": RELIABILITY_CONFIDENCE,
                            "target": RELIABILITY_TARGET, "lower_bound": floor},
            "directions": summary,
            "limitations": "external stand timestamps and independent trials are inputs; not a release certificate"}


def _paired_conditions(manifest: dict) -> dict:
    require(isinstance(manifest, dict), "expected a handover measurement manifest")
    fields = {"scenario_id", "trace_sha256", "computer", "phone"}
    conditions = manifest.get("measurement_conditions")
    require(isinstance(conditions, dict) and conditions.keys() == fields,
            "paired measurement conditions are required")
    scenario, trace = conditions["scenario_id"], conditions["trace_sha256"]
    require(isinstance(scenario, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", scenario) is not None
            and isinstance(trace, str) and re.fullmatch(r"[a-f0-9]{64}", trace) is not None,
            "expected a safe scenario label and stand trace SHA256")
    for role in ("computer", "phone"):
        device = conditions[role]
        require(isinstance(device, dict) and device.keys() == {"label", "model", "os", "browser"}
                and all(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._()/+-]{0,79}", value)
                        for value in device.values()),
                f"{role}: report a stand label, device model, OS and browser version")
    require(conditions["computer"]["label"] != conditions["phone"]["label"],
            "the two paired stand labels must differ")
    return conditions


def _compare_p95(base: int | str | None, candidate: int | str | None) -> dict:
    if base is None or candidate is None:
        relation, delta = "unmeasured", None
    elif type(base) is int and type(candidate) is int:
        delta = candidate - base
        relation = "worse" if delta > 0 else "better" if delta < 0 else "equal"
    else:
        delta = None
        relation = "equal" if candidate == base else "worse" if candidate == "infinite" else "better"
    return {"baseline_ms": base, "candidate_ms": candidate, "delta_ms": delta, "relation": relation}


def compare_handover_series(baseline: dict, baseline_root: Path, candidate: dict, candidate_root: Path) -> dict:
    conditions = _paired_conditions(baseline)
    require(conditions == _paired_conditions(candidate) and baseline.get("profile") == candidate.get("profile"),
            "baseline and candidate require the same scenario, trace, profile and devices")
    require(baseline.get("revision") != candidate.get("revision"),
            "baseline and candidate must have different tested revisions")
    # Reject reuse even across the two input manifests, not just within each arm.
    used = (set(), set(), set())
    labels = {role: conditions[role]["label"] for role in ("computer", "phone")}
    old = handover_series(baseline, baseline_root, provenance=used, device_labels=labels)
    new = handover_series(candidate, candidate_root, provenance=used, device_labels=labels)
    complete = all(arm["series_gate"] != "insufficient_data" for arm in (old, new))
    delta = {}
    if complete:
        for role in ("received_by_computer", "received_by_phone"):
            delta[role] = {}
            for stream in ("audio", "video"):
                before, after = old["directions"][role][stream], new["directions"][role][stream]
                delta[role][stream] = {
                    "profile_p95": _compare_p95(before["p95_ms"], after["p95_ms"]),
                    "total_pause_p95": _compare_p95(before["total_pause"]["p95_ms"], after["total_pause"]["p95_ms"]),
                }
    return {"schema": "ucr.handover-comparison.v1", "profile": new["profile"],
            "measurement_conditions": conditions, "comparison": "complete" if complete else "insufficient_data",
            "baseline": old, "candidate": new, "p95_by_direction": delta,
            "limitations": "matched stand declarations and measured exports; not physical-device or release certification"}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pc", type=Path)
    parser.add_argument("--phone", type=Path)
    parser.add_argument("--handover-series", type=Path)
    parser.add_argument("--baseline-handover-series", type=Path,
                        help="compare the candidate series against a distinct revision on the identical stand trace")
    parser.add_argument("--require-revision-binding", action="store_true",
                        help="require source-bound browser assets in every recovered endpoint export")
    parser.add_argument("--require-reliability", action="store_true",
                        help="also require the 95%% lower success bound to reach 99.5%%")
    parser.add_argument("--audio-one-way-ms", type=float)
    parser.add_argument("--video-glass-to-glass-ms", type=float)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.handover_series:
        if any(v is not None for v in (args.pc, args.phone, args.audio_one_way_ms, args.video_glass_to_glass_ms)):
            parser.error("--handover-series is separate from the single-call gate")
        manifest, root = json.loads(args.handover_series.read_text()), args.handover_series.resolve().parent
        if args.baseline_handover_series:
            baseline_path = args.baseline_handover_series.resolve()
            evidence = compare_handover_series(json.loads(baseline_path.read_text()), baseline_path.parent,
                                               manifest, root)
        else:
            evidence = handover_series(manifest, root)
    else:
        if args.baseline_handover_series:
            parser.error("--baseline-handover-series requires --handover-series")
        if args.require_reliability or args.require_revision_binding:
            parser.error("series-specific requirements require --handover-series")
        if args.pc is None or args.phone is None:
            parser.error("--pc and --phone are required for the single-call gate")
        for value in (args.audio_one_way_ms, args.video_glass_to_glass_ms):
            if value is not None:
                require(value == value and value not in (float("inf"), float("-inf")),
                        "non-finite measured latency")
        evidence = quality_gate(
            json.loads(args.pc.read_text()), json.loads(args.phone.read_text()),
            args.audio_one_way_ms, args.video_glass_to_glass_ms,
        )
    if args.output:
        args.output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    print(json.dumps(evidence, indent=2, sort_keys=True))
    if args.handover_series:
        current = evidence["candidate"] if args.baseline_handover_series else evidence
        if (current["series_gate"] != "pass" or
                (args.baseline_handover_series and evidence["comparison"] != "complete") or
                (args.require_reliability and current["reliability"]["gate"] != "pass") or
                (args.require_revision_binding and any(arm["release_binding"]["gate"] != "pass"
                 for arm in ([evidence["baseline"], current] if args.baseline_handover_series else [current])))):
            sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (EvidenceError, OSError, ValueError) as exc:
        print(f"BLOCKED REAL CALL QUALITY: {exc}", file=sys.stderr)
        sys.exit(1)
