"""Strict, local validation of a source-bound SFU trace. It never proves QoE."""
import argparse
import collections
import re
import subprocess
from pathlib import Path

LIMIT = 250_000
MAX_BYTES = 96 * 1024 * 1024
CRATE = "crates/ucr-webrtc/"
FILES = ("src/field_trace.rs", "src/rtp_forward/mod.rs", "src/rtp_forward/feedback.rs",
         "src/rtp_forward/history.rs", "build.rs")
MOD, FEEDBACK, HISTORY = FILES[1:4]
U64 = 2**64 - 1
# Exact numeric event shape; no raw media, packet identifiers, network addresses,
# arbitrary text, or source filenames beyond the fixed known owner files.
EVENTS = {
    "Ingress": (MOD, (2, U64, 1)),
    "Egress": (MOD, (2, 1, 1)),
    "EgressPadding": (MOD, (2, 1, 1)),
    "RouteDrop": (MOD, (5, 0, 0)),
    "RouteRefresh": (MOD, (2, U64, 0)),
    "Pacing": (MOD, (2, U64, 0)),
    "Transport": (MOD, (6, 0, 0)),
    "ReceiverReport": (FEEDBACK, (255, 255, 1)),
    "ReceiptDispatch": (FEEDBACK, (4, 1, 9)),
    "ReceiptEvidence": (FEEDBACK, (9, 1, 1)),
    "CongestionEstimate": (FEEDBACK, (2**32-1, 65535, 255)),
    "RepairWrite": (HISTORY, (2, 1, 1)),
    "PliOutcome": (MOD, (2, 4, 0)),
    "FixtureLink": (MOD, (1, 0, 0)),
    "FixturePhase": (MOD, (3, 2, 0)),
}
HEADER = re.compile(r"# ucr-sfu-test-v4 unix_start_us=(\d+) limit=250000 git_head=([0-9a-f]{40}) source_git_blobs=(\S+)")
FOOTER = re.compile(r"# end attempted=(\d+) dropped=(\d+) limit=250000")
SITE = re.compile(r"((?:crates/ucr-webrtc/)?src/rtp_forward/(?:mod|history|feedback)\.rs):(\d+):(\d+)")


def checkout_identity(checkout):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(checkout), *args], text=True,
                                       stderr=subprocess.DEVNULL).strip()
    head = git("rev-parse", "HEAD")
    source = {}
    blobs = {}
    for file in FILES:
        relative = CRATE + file
        actual = git("hash-object", "--no-filters", relative)
        if actual != git("rev-parse", "HEAD:" + relative):
            raise ValueError("dirty instrumented owner file")
        blobs[file] = actual
        source[file] = (checkout / relative).read_text(encoding="utf-8").splitlines()
    return head, blobs, source


def _packet_cadence(timestamps):
    """SFU packet intervals on one clock, not a decoded-frame/route proof."""
    if not timestamps:
        return {"count": 0, "firstUs": None, "lastUs": None, "maxGapUs": None, "maxGapBoundsUs": None}
    ordered = sorted(timestamps)
    gap = max(zip(ordered, ordered[1:]), key=lambda pair: pair[1]-pair[0], default=None)
    return {"count": len(ordered), "firstUs": ordered[0], "lastUs": ordered[-1],
            "maxGapUs": None if gap is None else gap[1]-gap[0],
            "maxGapBoundsUs": None if gap is None else list(gap)}


def validate(lines, head, blobs, source):
    header = HEADER.fullmatch(next(lines, "").rstrip("\n"))
    if not header or header.group(2) != head:
        raise ValueError("source/schema identity mismatch")
    entries = header.group(3).split(";")
    if len(entries) != len(FILES)+1 or entries[-1] != "":
        raise ValueError("invalid source manifest")
    manifest = dict(entry.split("=", 1) for entry in entries[:-1])
    if manifest != blobs:
        raise ValueError("source blob mismatch")
    counts = collections.Counter()
    fixture_links = set()
    fixture_phases = {}
    observed_egress = collections.Counter()
    v9_receipts = collections.Counter()
    audio_ingress = collections.defaultdict(list)
    audio_egress = collections.defaultdict(list)
    audio_repair = collections.defaultdict(list)
    video_ingress = collections.defaultdict(list)
    video_egress = collections.defaultdict(list)
    video_repair = collections.defaultdict(list)
    video_egress_failures = collections.Counter()
    video_repair_failures = collections.Counter()
    video_pli = collections.defaultdict(collections.Counter)
    video_pli_at = collections.defaultdict(list)
    video_pacing = collections.defaultdict(lambda: {"count": 0, "maxWaitUs": 0})
    seen = set()
    elapsed_max = 0
    elapsed_last = -1
    reordered = 0
    footer = None
    for raw in lines:
        if footer is not None:
            raise ValueError("rows after footer")
        row = raw.rstrip("\n")
        if row.startswith("#"):
            footer = FOOTER.fullmatch(row)
            if footer is None:
                raise ValueError("invalid footer")
            continue
        if len(row) > 1024:
            raise ValueError("row too large")
        seq, elapsed, event, site, a, b, c, route_a, route_b = row.split("\t")
        seq, elapsed, a, b, c, route_a, route_b = map(int, (seq, elapsed, a, b, c, route_a, route_b))
        if not (1 <= seq <= LIMIT and seq not in seen and 0 <= elapsed <= 2**128-1):
            raise ValueError("invalid sequence or clock")
        if event not in EVENTS:
            raise ValueError("unknown event")
        expected_file, limits = EVENTS[event]
        loc = SITE.fullmatch(site)
        if not loc or loc.group(1).removeprefix(CRATE) != expected_file:
            raise ValueError("invalid source owner")
        line, column = int(loc.group(2)), int(loc.group(3))
        text = source[expected_file]
        if not (1 <= line <= len(text) and 1 <= column <= len(text[line-1])):
            raise ValueError("invalid source point")
        if not text[line-1][column-1:].startswith("column!()"):
            raise ValueError("source point not exact compiler column")
        if not any("Event::"+event in preceding for preceding in text[max(0, line-10):line]):
            raise ValueError("source event not bound to compiler point")
        if any(not 0 <= value <= bound for value, bound in zip((a,b,c), limits)):
            raise ValueError("invalid observation values")
        if not (0 <= route_a <= U64 and 0 <= route_b <= U64):
            raise ValueError("invalid anonymous ordinals")
        if event == "RouteDrop" and (a == 0 or route_a != 0 or route_b != 0):
            raise ValueError("invalid route drop observation")
        if event == "FixtureLink":
            if route_a == 0 or route_b != 0:
                raise ValueError("invalid fixture link")
            fixture_links.add((a, route_a))
        if event == "FixturePhase":
            if route_a or route_b or (a,b) in fixture_phases:
                raise ValueError("invalid or duplicate fixture phase")
            fixture_phases[(a,b)] = elapsed
        if event == "Egress" and b == 1 and route_a > 0 and route_b > 0:
            observed_egress[(route_a, route_b)] += 1
        if event == "ReceiptDispatch" and a == 2 and c == 9 and route_a > 0:
            v9_receipts[route_a] += 1
        # Audio boundaries are distinct from camera and repair. Keep exact
        # physical generations separate even when they share a fixture side.
        if a == 0 and route_a > 0:
            if event == "Ingress" and b > 0 and c == 1:
                audio_ingress[route_a].append(elapsed)
            elif event in ("Egress", "RepairWrite") and route_b > 0 and b == 1 and c == 0:
                (audio_egress if event == "Egress" else audio_repair)[(route_a, route_b)].append(elapsed)
        # Exact owner kind 1 is camera; never count probing padding, screen,
        # old ingress or failed writes as successful camera packets.
        if a == 1 and route_a > 0:
            if event == "Ingress" and b > 0 and c == 1:
                video_ingress[route_a].append(elapsed)
            elif event in ("Egress", "RepairWrite") and route_b > 0:
                leg = (route_a, route_b)
                stream, failures = ((video_egress, video_egress_failures) if event == "Egress" else
                                    (video_repair, video_repair_failures))
                if b == 1 and c == 0:
                    stream[leg].append(elapsed)
                else:
                    failures[leg] += 1
            elif event == "PliOutcome":
                video_pli[route_a][b] += 1
                video_pli_at[route_a].append((elapsed,b))
            elif event == "Pacing":
                video_pacing[route_a]["count"] += 1
                video_pacing[route_a]["maxWaitUs"] = max(video_pacing[route_a]["maxWaitUs"], b)
        # Concurrent producers may enqueue out of sequence/time order. Do not
        # invent ordering or reject legitimate concurrency; report it explicitly.
        if elapsed < elapsed_last:
            reordered += 1
        elapsed_last = elapsed
        elapsed_max = max(elapsed_max, elapsed)
        seen.add(seq)
        counts[event] += 1
        if len(seen) > LIMIT:
            raise ValueError("trace exceeds row limit")
    if footer is None:
        raise ValueError("missing trace completion footer")
    attempted, dropped = map(int, footer.groups())
    if not (0 <= attempted <= LIMIT and 0 <= dropped <= attempted and
            len(seen)+dropped == attempted and max(seen, default=0) <= attempted):
        raise ValueError("inconsistent bounded writer accounting")
    # Map only uniquely labeled synthetic fixture endpoints. Keep anonymous
    # leg ordinals to avoid blending predecessor/successor routes; no packet,
    # user, session or frame identifier is retained. Packet cadence ignores
    # padding and does not establish an end-to-end delay or causal QoE proof.
    links_by_ordinal = collections.defaultdict(set)
    for side, ordinal in fixture_links:
        links_by_ordinal[ordinal].add(side)
    def fixture_side(ordinal):
        sides = links_by_ordinal[ordinal]
        return next(iter(sides)) if len(sides) == 1 else None
    all_sources = sorted(set(video_ingress) | set(video_pli) | set(video_pacing))
    all_legs = sorted(set(video_egress) | set(video_repair) | set(video_egress_failures) | set(video_repair_failures))
    video_sources = [a for a in all_sources if fixture_side(a) is not None][:16]
    video_legs = [(a,b) for a,b in all_legs if fixture_side(a) is not None and fixture_side(b) is not None][:32]
    camera_packets = {"clock": "sfu_elapsed_us", "frameProvenance": False,
        "omittedPublishers": len(all_sources)-len(video_sources), "omittedLegs": len(all_legs)-len(video_legs),
        "publishers": [{"ordinal": a, "fixtureSide": fixture_side(a), "currentIngress": _packet_cadence(video_ingress[a]),
                        "pliOutcomes": [{"outcome": k, "count": n} for k,n in sorted(video_pli[a].items())],
                        "pacing": video_pacing[a]} for a in video_sources],
        "legs": [{"from": a, "to": b, "publisherSide": fixture_side(a), "receiverSide": fixture_side(b),
                  "ordinaryEgress": _packet_cadence(video_egress[(a,b)]), "repairEgress": _packet_cadence(video_repair[(a,b)]),
                  "ordinaryFailed": video_egress_failures[(a,b)], "repairFailed": video_repair_failures[(a,b)]}
                 for a,b in video_legs]}
    all_audio_sources = sorted(audio_ingress)
    all_audio_legs = sorted(set(audio_egress) | set(audio_repair))
    audio_sources = [a for a in all_audio_sources if fixture_side(a) is not None][:16]
    audio_legs = [(a,b) for a,b in all_audio_legs if fixture_side(a) is not None and fixture_side(b) is not None][:32]
    audio_packets = {"clock": "sfu_elapsed_us", "sampleProvenance": False,
        "omittedPublishers": len(all_audio_sources)-len(audio_sources),
        "omittedLegs": len(all_audio_legs)-len(audio_legs), "transitionWindows": []}
    failures = [(turn,t) for (turn,phase),t in fixture_phases.items() if phase == 2]
    # Strictly separate a known fixture failure window from the complete call.
    # The marker is the SFU's local receipt of the diagnostic request, not the
    # exact browser failure time or evidence of cross-clock synchronization.
    if len(failures) > 1:
        raise ValueError("more than one fixture failure phase")
    for (turn,phase),at in fixture_phases.items():
        start = fixture_phases.get((turn,0))
        verified = fixture_phases.get((turn,1))
        if start is None or start > at or (phase == 2 and verified is not None and verified > at):
            raise ValueError("out-of-order fixture phase")
    # Report the first two seconds of every actual switch on the SFU clock,
    # including when the steady window later succeeds. This reuses the
    # already recorded anonymous observations; no new packet/frame IDs.
    transition_windows = []
    for (turn,phase),start in sorted(fixture_phases.items()):
        if turn == 0 or phase != 0:
            continue
        next_start = min((value for (other,p),value in fixture_phases.items() if p == 0 and other > turn),default=elapsed_max)
        end = min(start+2_000_000,next_start,elapsed_max)
        def within_switch(values):
            return _packet_cadence([t for t in values if start <= t <= end])
        def pli_timeline(ordinal):
            rows=sorted((t,reason) for t,reason in video_pli_at[ordinal] if start <= t <= end)
            return {"count":len(rows),"omitted":max(0,len(rows)-16),
                    "events":[{"offsetUs":t-start,"outcome":reason} for t,reason in rows[:16]]}
        # Include the 500ms lead-in to expose the actual predecessor /
        # successor boundary. Ordinal-level timing, never payload or identity.
        audio_start = max(0, start-500_000)
        def within_audio(values):
            return _packet_cadence([t for t in values if audio_start <= t <= end])
        audio_packets["transitionWindows"].append({"turn":turn, "startUs":audio_start,
            "switchUs":start, "endUs":end, "sampleProvenance":False,
            "publishers":[{"ordinal":a,"fixtureSide":fixture_side(a),
                           "currentIngress":within_audio(audio_ingress[a])} for a in audio_sources],
            "legs":[{"from":a,"to":b,"publisherSide":fixture_side(a),"receiverSide":fixture_side(b),
                     "ordinaryEgress":within_audio(audio_egress[(a,b)]),
                     "repairEgress":within_audio(audio_repair[(a,b)])} for a,b in audio_legs]})
        transition_windows.append({"turn":turn,"startUs":start,"endUs":end,
            "verifiedUs":fixture_phases.get((turn,1)),"frameProvenance":False,
            "publishers":[{"ordinal":a,"fixtureSide":fixture_side(a),"currentIngress":within_switch(video_ingress[a]),
                           "pli":pli_timeline(a)} for a in video_sources],
            "legs":[{"from":a,"to":b,"publisherSide":fixture_side(a),"receiverSide":fixture_side(b),
                     "ordinaryEgress":within_switch(video_egress[(a,b)]),"repairEgress":within_switch(video_repair[(a,b)])}
                    for a,b in video_legs]})
    camera_packets["transitionWindows"] = transition_windows
    if failures:
        turn,at = failures[0]
        if any(other > turn for other,_ in fixture_phases):
            raise ValueError("fixture advanced past failure")
        start = max(fixture_phases[(turn,0)], at-4_500_000)
        verified = fixture_phases.get((turn,1))
        def within(values):
            return _packet_cadence([t for t in values if start <= t <= at])
        camera_packets["failureWindow"] = {"turn": turn, "phase": "stable-observation" if verified is not None else "unverified-recovery",
            "markerUs": at, "startUs": start, "verifiedUs": verified, "frameProvenance": False,
            "publishers": [{"ordinal": a, "fixtureSide": fixture_side(a), "currentIngress": within(video_ingress[a])} for a in video_sources],
            "legs": [{"from": a, "to": b, "publisherSide": fixture_side(a), "receiverSide": fixture_side(b),
                      "ordinaryEgress": within(video_egress[(a,b)]), "repairEgress": within(video_repair[(a,b)])} for a,b in video_legs]}
    else:
        camera_packets["failureWindow"] = None
    return {"sourceSha": head, "observations": len(seen), "attempted": attempted, "dropped": dropped,
            "full": attempted == LIMIT, "elapsedUs": elapsed_max, "reorderedRows": reordered,
            "eventCounts": dict(sorted(counts.items())),
            "fixtureLinks": [list(row) for row in sorted(fixture_links)],
            "successfulEgress": [{"from":a,"to":b,"count":n} for (a,b),n in sorted(observed_egress.items())],
            "v9AcceptedReceipts": [{"endpoint":a,"count":n} for a,n in sorted(v9_receipts.items())],
            "cameraPacketCadence": camera_packets, "audioPacketCadence": audio_packets, "qoeProven": False}


def main():
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("checkout", type=Path, help="exact source checkout named by trace header")
    args = parser.parse_args()
    try:
        if args.trace.stat().st_size > MAX_BYTES:
            raise ValueError("trace too large")
        identity = checkout_identity(args.checkout.resolve())
        with args.trace.open(encoding="utf-8") as file:
            summary = validate(iter(file), *identity)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        parser.exit(1, "invalid SFU field-trace evidence\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
