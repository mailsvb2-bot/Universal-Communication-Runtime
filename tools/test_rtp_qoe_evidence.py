import copy
import json
import unittest

from tools.rtp_qoe_evidence import compare_physical, fixture_trial, METRICS, _lower_95

BASE = "a" * 40
CANDIDATE = "b" * 40
META = {"network_trace": "trace", "device_a": "Android-test", "device_b": "Windows-test",
        "os_a": "Android-15", "os_b": "Windows-11", "browser_a": "Chrome-test", "browser_b": "Chrome-test"}


def evidence(count=100):
    plan = {"schema": "r15-physical-plan-v1", "baseline_sha": BASE, "candidate_sha": CANDIDATE, "pairs": []}
    observations = []
    for profile, limits in METRICS.items():
        for i in range(count):
            pair_id = f"{profile}-{i}"
            transport = "tls" if profile == "tls_fallback" else "udp"
            plan["pairs"].append({"pair_id": pair_id, "profile": profile, "transport": transport, **META})
            for rev, sha in (("r14", BASE), ("candidate", CANDIDATE)):
                row = {name: limit / 2 for name, limit in limits.items()}
                if profile in ("constrained", "broadband"):
                    row.update(audio_windows=[{"stream_generation": "s1", "sample_index": 1, "concealed_delta": 100, "silent_concealed_delta": 90, "total_samples_delta": 10000}])
                if profile == "broadband":
                    row.update(frozen_visible_ms=5, visible_ms=1000, capable_720p=True,
                               rendered_fps=25, height_px=720)
                observations.append({"pair_id": pair_id, "sha": sha, "source": "physical_external",
                                     "profile": profile, "transport": transport, "independent_session": f"{rev}-{pair_id}",
                                     "outcome": "passed", **META,
                                     "directions": {"a_to_b": dict(row), "b_to_a": dict(row)}})
    return plan, observations


class PhysicalEvidence(unittest.TestCase):
    def test_claim_of_995_success_requires_the_actual_confidence_boundary(self):
        self.assertLess(_lower_95(100, 100), .995)
        self.assertGreaterEqual(_lower_95(600, 600), .995)
        self.assertLess(_lower_95(599, 600), .995)
        self.assertEqual(_lower_95(0, 100), 0)

    def test_exact_paired_profile_statistics_are_not_release_ready(self):
        plan, observations = evidence()
        output = compare_physical(plan, observations)
        self.assertTrue(output["quantitative_pass"])
        self.assertFalse(output["release_ready"])
        one = output["profiles"]["overlap"]["strata"][0]["candidate"]["a_to_b"]
        self.assertEqual(one["percentiles"]["audio_pause_ms"], {"median": 500, "p95": 500, "p99": 500})
        self.assertEqual(one["within_target_fraction"], 1)

    def test_100_independent_runs_are_required_and_missing_attempts_remain(self):
        plan, observations = evidence(99)
        self.assertFalse(compare_physical(plan, observations)["quantitative_pass"])
        plan, observations = evidence()
        observations = [row for row in observations if not (row["pair_id"] == "overlap-0" and row["sha"] == CANDIDATE)]
        result = compare_physical(plan, observations)
        observed = result["profiles"]["overlap"]["strata"][0]["candidate"]["b_to_a"]
        self.assertEqual(observed["incomplete"], 1)
        self.assertEqual(observed["started_or_planned"], 100)
        self.assertEqual(observed["within_target_fraction"], .99)
        self.assertEqual(observed["percentiles"]["audio_pause_ms"]["p99"], 500)
        self.assertFalse(result["quantitative_pass"])

    def test_different_device_or_trace_strata_never_pool_to_100(self):
        plan, rows = evidence()
        for row in plan["pairs"] + rows:
            if row["profile"] == "overlap" and int(row["pair_id"].rsplit("-", 1)[1]) < 50:
                row["device_b"] = "different-device"
        result = compare_physical(plan, rows)
        groups = result["profiles"]["overlap"]["strata"]
        self.assertEqual(len(groups), 2)
        self.assertTrue(all(g["candidate"]["a_to_b"]["started_or_planned"] == 50 for g in groups))
        self.assertFalse(result["quantitative_pass"])

    def test_six_failures_are_infinity_not_discarded(self):
        plan, rows = evidence()
        for row in rows:
            if row["sha"] == CANDIDATE and row["profile"] == "overlap" and int(row["pair_id"].rsplit("-", 1)[1]) < 6:
                row.update(outcome="failed", reason_code="timeout")
        result = compare_physical(plan, rows)
        direction = result["profiles"]["overlap"]["strata"][0]["candidate"]["a_to_b"]
        self.assertEqual(direction["failed"], 6)
        self.assertEqual(direction["success_fraction"], .94)
        self.assertEqual(direction["percentiles"]["video_pause_ms"]["p95"], "infinity")
        self.assertFalse(result["quantitative_pass"])

    def test_bad_profile_cannot_hide_behind_good_other_direction(self):
        plan, rows = evidence()
        for row in rows:
            if row["sha"] == CANDIDATE and row["profile"] == "restored_active":
                row["directions"]["b_to_a"]["video_after_available_ms"] = 5001
        result = compare_physical(plan, rows)
        direction = result["profiles"]["restored_active"]["strata"][0]["candidate"]
        self.assertTrue(direction["a_to_b"]["quantitative_pass"])
        self.assertFalse(direction["b_to_a"]["quantitative_pass"])
        self.assertFalse(result["quantitative_pass"])

    def test_missing_counter_or_zero_denominator_never_becomes_zero_loss(self):
        plan, rows = evidence()
        for row in rows:
            if row["sha"] == CANDIDATE and row["profile"] == "constrained":
                row["directions"]["a_to_b"]["audio_windows"] = [{"stream_generation": "s1", "sample_index": 1, "concealed_delta": 0, "silent_concealed_delta": 0, "total_samples_delta": 0}]
        result = compare_physical(plan, rows)
        bad = result["profiles"]["constrained"]["strata"][0]["candidate"]["a_to_b"]
        self.assertEqual(bad["incomplete"], 100)
        self.assertIsNone(bad["active_concealment_pct"])
        self.assertFalse(result["quantitative_pass"])

    def test_fixture_duplicate_reused_session_or_different_trace_cannot_pass(self):
        plan, rows = evidence(1)
        for key, value in (("source", "synthetic_loopback_chromium"), ("sha", "c"*40), ("network_trace", "different"),
                           ("independent_session", rows[0]["independent_session"])):
            dup = copy.deepcopy(rows)
            dup[1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare_physical(plan, dup)
        with self.assertRaises(ValueError):
            compare_physical(plan, rows + rows[:1])


def fixture_log(turns=2, vgap=300):
    row = {"audio_gap_ms": 120, "camera_gap_ms": vgap, "passed": True, "audio_playout_ratio": .99, "duration_ms": 1050}
    transition = [{"observed_audio_gap_ms": 3900, "observed_camera_gap_ms": 4350, "secret": "excluded"},
                  {"observed_audio_gap_ms": 1000, "observed_camera_gap_ms": 1367}]
    out = []
    for turn in range(turns):
        out.extend([f"switched={'[0]' if turn else '[]'} relay_transport=udp confirmed_av_ms=1200 direction_proof={json.dumps([row,row])} transition_observed={json.dumps(transition)}",
                    f"post_recovery_av_ms={6000 if turn else 1600} direction_maxima={json.dumps([row,row])}"])
    return "\n".join(out)


class FixtureEvidence(unittest.TestCase):
    def test_two_complete_local_turns_never_count_as_physical(self):
        result = fixture_trial("udp-default", fixture_log(), 0, CANDIDATE)
        self.assertEqual(result["outcome"], "passed")
        self.assertFalse(result["physical_acceptance"])
        self.assertEqual(len(result["completed_turns"]), 2)

    def test_transition_survives_stable_window_and_failure_without_exporting_text(self):
        for rc, log in [(0, fixture_log()), (1, fixture_log().rsplit("\n", 1)[0])]:
            result = fixture_trial("udp-default", log, rc, CANDIDATE)
            turn = result["unfinished_turn"] if rc else result["completed_turns"][-1]
            self.assertEqual(turn["transition_observed"][0]["observed_camera_gap_ms"], 4350)
            self.assertEqual(turn["directions"][0]["camera_gap_ms"], 300)
            self.assertNotIn("excluded", json.dumps(result))
        for bad in ("null", "true", "-1", "NaN"):
            log = fixture_log().replace("3900", bad)
            self.assertEqual(fixture_trial("udp-default", log, 0, CANDIDATE)["outcome"], "incomplete")

    def test_failed_or_incomplete_browser_trial_not_a_pass(self):
        self.assertEqual(fixture_trial("udp-default", fixture_log(), 1, CANDIDATE)["outcome"], "failed")
        self.assertEqual(fixture_trial("udp-default", fixture_log(1), 0, CANDIDATE)["outcome"], "incomplete")
        self.assertEqual(fixture_trial("udp-default", fixture_log(vgap=505), 0, CANDIDATE)["outcome"], "incomplete")
        self.assertEqual(fixture_trial("udp-default", fixture_log().replace("post_recovery_av_ms=6000", "post_recovery_av_ms=100"), 0, CANDIDATE)["outcome"], "incomplete")

    def test_failure_logs_export_reason_only_not_secret(self):
        result = fixture_trial("udp-default", "media_recovery_timeout={\"token\":\"do-not-export\"}", 1, CANDIDATE)
        self.assertEqual(result["reason_code"], "recovery_timeout")
        self.assertNotIn("do-not-export", json.dumps(result))
