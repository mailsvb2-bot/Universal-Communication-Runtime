"""R15 F03/F04 evidence: keep fixture and independent device trials distinct.

A successful fixture is not a physical acceptance result. The plan must list
each intended independent trial in advance; failed or missing observations
stay in the denominator. This tool never creates measurements or joins calls.
"""

from __future__ import annotations

import argparse
import json
import math
import re
from pathlib import Path

SHA = re.compile(r"[a-f0-9]{40}")
IDENT = re.compile(r"[A-Za-z0-9_.-]{1,100}")
DIRECTIONS = ("a_to_b", "b_to_a")
MIN_TRIALS = 100
# F03/F04 recovery limits; the stricter fixture's 500ms *post-recovery*
# continuity contract is different and must not be confused with outage time.
RECOVERY_LIMITS_MS = {
    "overlap": {"audio_pause_ms": 1000, "video_pause_ms": 2500},
    "restored_active": {"audio_after_available_ms": 3000, "video_after_available_ms": 5000},
    "restored_passive": {"audio_after_available_ms": 3000, "video_after_available_ms": 5000},
    "tls_fallback": {"audio_after_available_ms": 6000, "video_after_available_ms": 10000},
    "renewed_long": {"audio_after_available_ms": 6000, "video_after_available_ms": 10000},
}
METRICS = {
    **RECOVERY_LIMITS_MS,
    "broadband": {"audio_latency_ms": 250, "video_latency_ms": 400, "absolute_av_sync_ms": 100},
    "constrained": {},
}


def _id(value):
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        raise ValueError("invalid bounded evidence identifier")
    return value


def _sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError("exact commit SHA required")
    return value


def _number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("measurement must be finite and nonnegative")
    return value


def _nearest(values, quantile):
    if not values:
        return None
    ranked = sorted(values)
    value = ranked[math.ceil(quantile * len(ranked)) - 1]
    return "infinity" if math.isinf(value) else value


def _lower_95(successes, trials):
    """Exact one-sided binomial lower confidence bound (Clopper–Pearson)."""
    if not trials or not successes:
        return 0.0
    if successes == trials:
        return .05 ** (1 / trials)
    # P_p[X >= successes] is monotone in p. Log probability avoids
    # overflow for large combinations; failures stay in the denominator.
    logs = [(k, math.lgamma(trials+1)-math.lgamma(k+1)-math.lgamma(trials-k+1))
            for k in range(successes, trials+1)]
    lo, hi = 0.0, successes / trials
    for _ in range(60):
        p = (lo + hi) / 2
        tail = math.fsum(math.exp(c + k*math.log(p) + (trials-k)*math.log1p(-p)) for k, c in logs)
        if tail < .05:
            lo = p
        else:
            hi = p
    return lo


def _ratio(rows, numerator, denominator):
    """Weighted counters; zero/missing denominator is not a zero-rate success."""
    total, count = 0, 0
    for row in rows:
        try:
            n, d = _number(row[numerator]), _number(row[denominator])
        except (KeyError, ValueError):
            return None
        if d == 0 or n > d or numerator.endswith("_samples") and (type(n) is not int or type(d) is not int):
            return None
        total += n
        count += d
    return 100 * total / count if count > 0 else None


def _concealment_counts(windows):
    """F03 active replacement from per-stream counter deltas, not silence."""
    if not isinstance(windows, list) or not 1 <= len(windows) <= 10000:
        raise ValueError("missing bounded audio observations")
    seen = set()
    active = total = 0
    for window in windows:
        identity = (_id(window["stream_generation"]), window["sample_index"])
        if type(identity[1]) is not int or identity[1] < 0 or identity in seen:
            raise ValueError("duplicate or invalid audio sample")
        seen.add(identity)
        concealed, silent, samples = (window[field] for field in
            ("concealed_delta", "silent_concealed_delta", "total_samples_delta"))
        if any(type(n) is not int or n < 0 for n in (concealed, silent, samples)) or samples == 0:
            raise ValueError("counter reset or zero denominator requires a separate complete interval")
        replaced = max(0, concealed - silent)
        if replaced > samples:
            raise ValueError("concealment exceeds observed speech interval")
        active += replaced
        total += samples
    return active, total


def _physical_statistics(planned, observed, profile):
    result = {}
    for direction in DIRECTIONS:
        rows = []
        failed = 0
        incomplete = 0
        within = 0
        values = {key: [] for key in METRICS[profile]}
        for key in planned:
            observation = observed.get(key)
            if observation is None or observation["outcome"] == "incomplete":
                incomplete += 1
                row = None
            elif observation["outcome"] == "failed":
                failed += 1
                row = None
            else:
                row = observation.get("directions", {}).get(direction)
                if not isinstance(row, dict):
                    incomplete += 1
                    row = None
                else:
                    try:
                        for name in METRICS[profile]:
                            _number(row[name])
                        if profile in ("broadband", "constrained"):
                            active, total = _concealment_counts(row["audio_windows"])
                            row = {**row, "active_concealed_samples": active, "total_samples": total}
                            concealed = _ratio([row], "active_concealed_samples", "total_samples")
                            if concealed is None:
                                raise ValueError("incomplete concealment counters")
                        if profile == "broadband":
                            frozen = _ratio([row], "frozen_visible_ms", "visible_ms")
                            if frozen is None or type(row.get("capable_720p")) is not bool:
                                raise ValueError("incomplete visible picture evidence")
                            if row["capable_720p"]:
                                _number(row["height_px"])
                                _number(row["rendered_fps"])
                    except (KeyError, ValueError):
                        incomplete += 1
                        row = None
            for name in values:
                values[name].append(row[name] if row is not None else math.inf)
            if row is not None:
                rows.append(row)
                trial_ok = all(row[name] <= limit for name, limit in METRICS[profile].items())
                if profile in ("broadband", "constrained"):
                    trial_ok &= concealed < (1 if profile == "broadband" else 5)
                if profile == "broadband":
                    trial_ok &= frozen < 1 and (not row["capable_720p"] or
                                                row["height_px"] >= 720 and 24 <= row["rendered_fps"] <= 30)
                within += bool(trial_ok)

        percentiles = {name: {"median": _nearest(items, .5), "p95": _nearest(items, .95), "p99": _nearest(items, .99)}
                       for name, items in values.items()}
        # Failures represent infinity; censored/missing data cannot pass.
        enough = len(planned) >= MIN_TRIALS
        passed = enough and not incomplete and all(
            isinstance(percentiles[name]["p95"], (int, float)) and percentiles[name]["p95"] <= limit
            for name, limit in METRICS[profile].items()
        )
        extra = {}
        if profile in ("broadband", "constrained"):
            concealed = _ratio(rows, "active_concealed_samples", "total_samples")
            extra["active_concealment_pct"] = concealed
            # A failed call has no meaningful speech denominator. It is not
            # allowed to improve a rate by disappearing from that metric.
            passed &= not failed and concealed is not None and concealed < (1 if profile == "broadband" else 5)
        if profile == "broadband":
            frozen = _ratio(rows, "frozen_visible_ms", "visible_ms")
            extra["visible_freeze_pct"] = frozen
            capable = [row for row in rows if row["capable_720p"]]
            extra["capable_device_trials"] = len(capable)
            passed &= frozen is not None and frozen < 1 and all(
                row["height_px"] >= 720 and 24 <= row["rendered_fps"] <= 30 for row in capable)
        result[direction] = {
            "started_or_planned": len(planned), "successful_observations": len(rows),
            "failed": failed, "incomplete": incomplete, "percentiles": percentiles,
            "success_fraction": len(rows) / len(planned) if planned else 0,
            "success_lower_95": _lower_95(len(rows), len(planned)),
            "reliability_995_proven": enough and not incomplete and _lower_95(len(rows), len(planned)) >= .995,
            "within_target_fraction": within / len(planned) if planned else 0,
            "quantitative_pass": bool(passed), **extra,
        }
    return result


def compare_physical(plan, observations):
    """Compare exact paired revisions, separately for every profile/direction.

    The plan is an independent start ledger, not inferred from successful
    observations. Pair metadata is fixed before trials; it excludes secrets.
    The verifier intentionally returns only aggregate physical evidence.
    """
    base, candidate = _sha(plan["baseline_sha"]), _sha(plan["candidate_sha"])
    if base == candidate or plan.get("schema") != "r15-physical-plan-v1":
        raise ValueError("R14 and candidate must be distinct exact builds")
    pairs = {}
    if not isinstance(plan["pairs"], list) or len(plan["pairs"]) > 10000:
        raise ValueError("invalid bounded planned trial registry")
    for row in plan["pairs"]:
        pair_id, profile = _id(row["pair_id"]), row["profile"]
        if pair_id in pairs or profile not in METRICS:
            raise ValueError("duplicate or unknown planned profile")
        # Same trace, transport, device and version pair across builds.
        if (row.get("transport") not in {"udp", "tcp", "tls"} or
                profile == "tls_fallback" and row["transport"] != "tls"):
            raise ValueError("invalid TURN protocol")
        fields = ("network_trace", "device_a", "os_a", "browser_a", "device_b", "os_b", "browser_b")
        for field in fields:
            _id(row[field])
        pairs[pair_id] = (profile, {field: row[field] for field in fields}, row["transport"])
    observed = {}
    sessions = set()
    for record in observations:
        key = (_id(record["pair_id"]), _sha(record["sha"]))
        if key in observed or key[0] not in pairs or key[1] not in (base, candidate):
            raise ValueError("duplicate or unplanned observation")
        session = _id(record["independent_session"])
        if session in sessions:
            raise ValueError("repeated observations of one session are not independent trials")
        sessions.add(session)
        profile, metadata, transport = pairs[key[0]]
        if (record.get("source") != "physical_external" or record.get("profile") != profile
                or record.get("transport") != transport or any(record.get(k) != v for k, v in metadata.items())):
            raise ValueError("fixture or non-comparable physical observation")
        outcome = record.get("outcome")
        if outcome not in {"passed", "failed", "incomplete"}:
            raise ValueError("unknown trial outcome")
        if outcome != "passed":
            _id(record["reason_code"])
        observed[key] = record
    profiles = {}
    passed = True
    for profile in METRICS:
        # Never pool e.g. 50 Android/Windows trials and 50 other devices
        # (or different TURN/network traces) to invent N=100 for a profile.
        groups = {}
        for identity, (kind, metadata, transport) in pairs.items():
            if kind == profile:
                key = (tuple(sorted(metadata.items())), transport)
                groups.setdefault(key, []).append(identity)
        strata = []
        for (metadata, transport), planned_ids in groups.items():
            revisions = {name: _physical_statistics([(identity, sha) for identity in planned_ids], observed, profile)
                         for name, sha in (("r14", base), ("candidate", candidate))}
            accepted = all(
                revisions["candidate"][direction]["quantitative_pass"]
                and revisions["r14"][direction]["started_or_planned"] >= MIN_TRIALS
                and not revisions["r14"][direction]["incomplete"]
                for direction in DIRECTIONS
            )
            strata.append({"device_and_trace": dict(metadata), "transport": transport,
                           "quantitative_pass": accepted, **revisions})
        profile_pass = bool(strata) and all(item["quantitative_pass"] for item in strata)
        profiles[profile] = {"quantitative_pass": profile_pass, "strata": strata}
        passed &= profile_pass
    return {"schema": "r15-physical-summary-v1", "baseline_sha": base, "candidate_sha": candidate,
            "quantitative_pass": passed, "profiles": profiles,
            "release_ready": False, "requires_separate_acceptance": [
                "blinded_R14_intelligibility_echo_and_headset_comparison",
                "60_minute_and_30_switch_session", "privacy_and_teardown_zero_violations",
                "multi_call_node_load", "exact_head_ci",
            ]}


START = re.compile(r"switched=(\[[^]]*\]).*?confirmed_av_ms=([0-9]+)\s+direction_proof=")
STABLE = re.compile(r"post_recovery_av_ms=([0-9]+)\s+direction_maxima=")


def _fixture_metrics(line, match, *, confirmed=False):
    rows, _ = json.JSONDecoder().raw_decode(line[match.end():])
    if not isinstance(rows, list) or len(rows) != 2:
        raise ValueError("two directions required")
    result = []
    for row in rows:
        measured = {key: _number(row[key]) for key in ("audio_gap_ms", "camera_gap_ms")}
        if measured["audio_gap_ms"] > 350 or measured["camera_gap_ms"] > 500:
            raise ValueError("fixture receive gap exceeds existing threshold")
        if confirmed and (row.get("passed") is not True or _number(row["duration_ms"]) < 1000 or
                          _number(row["audio_playout_ratio"]) < .8):
            raise ValueError("unconfirmed continuity")
        result.append(measured)
    return result


def _transition_metrics(line, match):
    # Decode the second JSON array independently. Never copy arbitrary log
    # fields or replace a missing transition with the later stable window.
    body = line[match.end():]
    _, end = json.JSONDecoder().raw_decode(body)
    suffix = body[end:].strip()
    if not suffix.startswith("transition_observed="):
        raise ValueError("missing transition")
    rows = json.loads(suffix.removeprefix("transition_observed="))
    if not isinstance(rows, list) or len(rows) != 2 or not all(isinstance(row, dict) for row in rows):
        raise ValueError("missing direction")
    return [{key: _number(row[key]) for key in ("observed_audio_gap_ms", "observed_camera_gap_ms")}
            for row in rows]


# Improvement goals are not substitutes for the existing hard gate. A
# synthetic profile's within-window frame distribution is not fleet P95.
FRAME_GOALS_MS = {"udp-default":100, "tcp-default":100,
                  "udp-1-40-1":200, "udp-3-100-1":250,
                  "udp-5-180-1":350, "udp-5-180-2":350}
RENDER_INTERVALS = re.compile(r"stable_render_intervals=")
VERIFIED_RECOVERY = re.compile(r"verified_route_recovery=")
RECOVERY_PHASES = re.compile(r"recovery_phase_bounds=")


def _recovery_phase_metrics(line, match):
    row, _ = json.JSONDecoder().raw_decode(line[match.end():])
    if row is None:
        return None
    if (not isinstance(row,dict) or row.get("clock") != "per_endpoint_monotonic_bracket_ms" or
            row.get("measurement") != "post_verified_route_progress_observation" or
            row.get("route_frame_provenance") != "not_established" or
            row.get("availability") not in {"fixture_release","alternate_configured"}):
        raise ValueError("invalid recovery phase type")
    directions = row.get("directions")
    if not isinstance(directions,list) or len(directions)!=2:
        raise ValueError("two directions required")
    result = []
    for direction in directions:
        if not isinstance(direction,dict):
            raise ValueError("invalid phase direction")
        item={"fault_bracket_width_ms":_number(direction["fault_bracket_width_ms"])}
        for key in ("accessibility_fixture_ms","notification_ms","verified_route_ms",
                    "authenticated_playout_observation_ms","authenticated_render_observation_ms",
                    "playout_since_fixture_release_ms","render_since_fixture_release_ms",
                    "continuity_confirmation_ms"):
            pair = direction.get(key)
            if pair is None and key in {"notification_ms","authenticated_playout_observation_ms",
                                       "authenticated_render_observation_ms","playout_since_fixture_release_ms","render_since_fixture_release_ms"}:
                item[key] = None
                continue
            if not isinstance(pair,list) or len(pair)!=2:
                raise ValueError("invalid phase bracket")
            lo,hi=map(_number,pair)
            if lo>hi:
                raise ValueError("reversed phase bracket")
            item[key]=[lo,hi]
        earlier=item["verified_route_ms"]
        later=item["continuity_confirmation_ms"]
        for key in ("authenticated_playout_observation_ms","authenticated_render_observation_ms"):
            observed=item[key]
            if observed is not None and not (earlier[0]<=observed[0]<=later[0] and
                                              earlier[1]<=observed[1]<=later[1]):
                raise ValueError("media observation outside verified window")
        # A configured alternate is not evidence that a physical path became available.
        if row["availability"] != "fixture_release" and any(item[k] is not None for k in
                ("playout_since_fixture_release_ms","render_since_fixture_release_ms")):
            raise ValueError("unproved fixture release")
        result.append(item)
    return {**{k:row[k] for k in ("clock","measurement","route_frame_provenance","availability")},
            "directions":result}


AUDIO_PROGRESS_INTERVALS = re.compile(r"stable_audio_progress_intervals=")


def fixture_profile(label):
    if label in {"udp-default","tcp-default","tls-default"}:
        return "clean"
    if label in {"udp-1-40-1","udp-3-100-1"}:
        return "moderate"
    if label in {"udp-5-180-1","udp-5-180-2"}:
        return "severe_5_180"
    if label.startswith("tcp-silent-") or label=="tcp-passive-long":
        return "outage_recovery"
    if label in {"udp-lost-sdp-reply","udp-https-isolation"}:
        return "control_fault_recovery"
    return "unclassified"


def _verified_recovery_metrics(line,match):
    row,_=json.JSONDecoder().raw_decode(line[match.end():])
    if row is None:
        return None
    if (not isinstance(row,dict) or row.get("clock")!="per_endpoint_monotonic_poll_ms" or
            row.get("origin")!="both_endpoints_verified_route"):
        raise ValueError("unverified recovery clock")
    result={"clock":row["clock"],"origin":row["origin"]}
    for key in ("audio_observed_ms","video_observed_ms"):
        values=row.get(key)
        if not isinstance(values,list) or len(values)!=2:
            raise ValueError("two directions required")
        result[key]=[None if v is None else _number(v) for v in values]
    return result



def _audio_progress_metrics(line,match):
    rows,_=json.JSONDecoder().raw_decode(line[match.end():])
    if not isinstance(rows,list) or len(rows)!=2:
        raise ValueError("two directions required")
    result=[]
    for row in rows:
        if row is None:
            result.append(None)
            continue
        if (not isinstance(row,dict) or row.get("measurement")!="sampled_authenticated_playout_progress"
                or type(row.get("count")) is not int or row["count"]<1):
            raise ValueError("invalid audio observation")
        p50,p95,p99,maximum,spacing=(_number(row[k]) for k in
            ("p50_ms","p95_ms","p99_ms","max_ms","max_poll_spacing_ms"))
        if not 0<p50<=p95<=p99<=maximum or not 0<spacing<=230:
            raise ValueError("invalid audio progress distribution")
        result.append({"measurement":row["measurement"],"count":row["count"],"p50_ms":p50,
                       "p95_ms":p95,"p99_ms":p99,"max_ms":maximum,"max_poll_spacing_ms":spacing})
    return result


def _render_interval_metrics(line, match, label):
    rows, _ = json.JSONDecoder().raw_decode(line[match.end():])
    if not isinstance(rows,list) or len(rows) != 2:
        raise ValueError("two directions required")
    result = []
    for row in rows:
        if row is None:
            result.append(None)
            continue
        if not isinstance(row,dict) or type(row.get("count")) is not int or row["count"] < 1:
            raise ValueError("invalid render interval count")
        p50,p95,p99,maximum,window_max = (_number(row[k]) for k in
            ("p50_ms","p95_ms","p99_ms","max_ms","complete_window_max_ms"))
        if not p50 <= p95 <= p99 <= maximum <= window_max:
            raise ValueError("invalid render interval distribution")
        goal = FRAME_GOALS_MS.get(label)
        result.append({"count":row["count"],"p50_ms":p50,"p95_ms":p95,"p99_ms":p99,
                       "max_ms":maximum,"complete_window_max_ms":window_max,
                       "diagnostic_goal_ms":goal,
                       "within_diagnostic_goal":None if goal is None else p95<=goal,
                       "stretch_goal_ms":250 if fixture_profile(label)=="severe_5_180" else None,
                       "within_stretch_goal":p95<=250 if fixture_profile(label)=="severe_5_180" else None})
    return result


def fixture_trial(label, log, exit_code, sha):
    """Read only numeric verification fields from local browser fixture logs."""
    _id(label)
    turns = []
    pending = None
    error = None
    try:
        for line in log.splitlines():
            if match := START.search(line):
                if pending is not None:
                    raise ValueError("previous turn lacks final continuity proof")
                switched = json.loads(match[1])
                if not isinstance(switched, list) or any(type(side) is not int or side not in (0, 1) for side in switched):
                    raise ValueError("invalid switched endpoints")
                pending = {"switched": switched, "confirmed_av_ms": int(match[2]),
                           "directions": _fixture_metrics(line, match, confirmed=True),
                           "transition_observed": _transition_metrics(line, match)}
            elif match := VERIFIED_RECOVERY.search(line):
                if pending is None or not pending["switched"] or "verified_route_recovery" in pending:
                    raise ValueError("orphaned or duplicate verified recovery")
                pending["verified_route_recovery"]=_verified_recovery_metrics(line,match)
            elif match := RECOVERY_PHASES.search(line):
                if pending is None or not pending["switched"] or "recovery_phase_bounds" in pending:
                    raise ValueError("orphaned or duplicate recovery phase bounds")
                pending["recovery_phase_bounds"]=_recovery_phase_metrics(line,match)
                phase=pending["recovery_phase_bounds"]
                # New product objective is separate from the existing hard
                # continuity gate and from first-frame route attribution.
                gaps=pending["transition_observed"]
                pending["sampled_transition_gap_goal"]={
                    "target_ms_exclusive":500,
                    "met":None if phase is None or phase["availability"]!="alternate_configured"
                        else all(value<500 for direction in gaps for value in direction.values()),
                    "scope":"observed_media_gaps_not_route_provenance",
                }
            elif match := STABLE.search(line):
                if pending is None:
                    raise ValueError("orphaned continuity window")
                stable = _fixture_metrics(line, match)
                pending["observed_ms"] = int(match[1])
                if pending["observed_ms"] < (6000 if pending["switched"] else 1600):
                    raise ValueError("short post-recovery observation")
                for earlier, later in zip(pending["directions"], stable, strict=True):
                    for key in earlier:
                        earlier[key] = max(earlier[key], later[key])
                turns.append(pending)
                pending = None
            elif match := RENDER_INTERVALS.search(line):
                if not turns or pending is not None or "render_intervals" in turns[-1]:
                    raise ValueError("orphaned or duplicate frame distribution")
                turns[-1]["render_intervals"] = _render_interval_metrics(line,match,label)
            elif match := AUDIO_PROGRESS_INTERVALS.search(line):
                if not turns or pending is not None or "audio_progress_intervals" in turns[-1]:
                    raise ValueError("orphaned or duplicate audio distribution")
                turns[-1]["audio_progress_intervals"]=_audio_progress_metrics(line,match)
        variable = label in {"udp-variable-a","udp-variable-b","udp-variable-both",
                             "relay-variable-a","relay-variable-b","relay-variable-both"}
        expected = 4 if label == "tcp-default" or variable else 3 if label in {"tcp-silent-uplink", "tls-default"} else 2
        if exit_code == 0 and (pending is not None or len(turns) != expected or turns[0]["switched"]
                               or any(not row["switched"] for row in turns[1:])):
            raise ValueError("missing exact startup or handover evidence")
    except (ValueError, KeyError, TypeError):
        error = "incomplete_numeric_evidence"
    status = "failed" if exit_code != 0 else "incomplete" if error else "passed"
    cause = ("recovery_timeout" if "media_recovery_timeout=" in log else
             "continuity_failure" if re.search(r"(?:udp_camera_failure|media_continuity_failure)=", log) else
             "standby_transition_limit" if "standby_transition_limit=" in log else "fixture_failed")
    return {"schema": "r15-fixture-trial-v1", "sha": _sha(sha), "profile": label,
            "source": "synthetic_loopback_chromium", "outcome": status,
            "quality_profile":fixture_profile(label),
            "completed_turns": turns, "unfinished_turn": pending,
            "reason_code": cause if exit_code != 0 else error,
            "physical_acceptance": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    physical = sub.add_parser("compare-physical")
    physical.add_argument("--plan", type=Path, required=True)
    physical.add_argument("--observations", type=Path, required=True)
    physical.add_argument("--output", type=Path, required=True)
    fixture = sub.add_parser("fixture-trial")
    fixture.add_argument("--label", required=True)
    fixture.add_argument("--sha", required=True)
    fixture.add_argument("--log", type=Path, required=True)
    fixture.add_argument("--exit-code", type=int, required=True)
    fixture.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "compare-physical":
        result = compare_physical(json.loads(args.plan.read_text()), json.loads(args.observations.read_text()))
        ok = result["quantitative_pass"]
    else:
        result = fixture_trial(args.label, args.log.read_text(errors="replace"), args.exit_code, args.sha)
        ok = result["outcome"] == "passed"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
