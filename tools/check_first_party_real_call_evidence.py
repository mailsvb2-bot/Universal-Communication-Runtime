#!/usr/bin/env python3
"""Evidence gate for a REAL two-device PetrelLink media call.

Unlike repository CI/healthz/SFU benchmarks, accepts only two independent,
local browser diagnostic exports plus explicitly measured end-to-end A/V lag.
No synthetic defaults. Missing or invalid evidence blocks production-quality
claims; it does not stop a running call or send private data anywhere.
"""
from __future__ import annotations

import argparse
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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pc", required=True, type=Path)
    parser.add_argument("--phone", required=True, type=Path)
    parser.add_argument("--audio-one-way-ms", type=float)
    parser.add_argument("--video-glass-to-glass-ms", type=float)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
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


if __name__ == "__main__":
    try:
        main()
    except (EvidenceError, OSError, ValueError) as exc:
        print(f"BLOCKED REAL CALL QUALITY: {exc}", file=sys.stderr)
        sys.exit(1)
