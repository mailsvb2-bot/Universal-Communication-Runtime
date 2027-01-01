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
    observed_egress = collections.Counter()
    v9_receipts = collections.Counter()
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
        if event == "Egress" and b == 1 and route_a > 0 and route_b > 0:
            observed_egress[(route_a, route_b)] += 1
        if event == "ReceiptDispatch" and a == 2 and c == 9 and route_a > 0:
            v9_receipts[route_a] += 1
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
    return {"sourceSha": head, "observations": len(seen), "attempted": attempted, "dropped": dropped,
            "full": attempted == LIMIT, "elapsedUs": elapsed_max, "reorderedRows": reordered,
            "eventCounts": dict(sorted(counts.items())),
            "fixtureLinks": [list(row) for row in sorted(fixture_links)],
            "successfulEgress": [{"from":a,"to":b,"count":n} for (a,b),n in sorted(observed_egress.items())],
            "v9AcceptedReceipts": [{"endpoint":a,"count":n} for a,n in sorted(v9_receipts.items())],
            "qoeProven": False}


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
