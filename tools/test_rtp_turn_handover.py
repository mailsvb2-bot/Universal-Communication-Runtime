import unittest

from tools.rtp_turn_handover import (
    all_continuous, browser_relay_protocols, browser_turn_url, confirmed, continuity,
    handover_changes, observed_transition_gaps, assert_media_during_https_fault,
    assert_media_blocked_while_https_live, assert_https_code,
)


def samples(kind="steady", *, attempt=1, path=2):
    series = []
    for t in range(0, 1300, 100):
        progress = t
        if kind == "bursty":
            progress = min(t, 300)
        if kind == "flat":
            progress = 0
        series.append(dict(t=t, attempt=attempt, path=path, ready=True, played=48 * progress,
                           camera=progress // 50, energy=progress / 1000, openedAudio=progress // 20))
    return series


class HandoverTransportTests(unittest.TestCase):
    def test_short_udp_uses_hard_loss_without_tcp_shim(self):
        default = dict(hold=0, silent=False, rtt_ms=0, passive=False, repeat=False)
        self.assertEqual(handover_changes("udp", **default), [(0,)])
        self.assertEqual(handover_changes("tcp", **default), [(0,), (1,), (0, 1)])
        self.assertEqual(handover_changes("tcp", **(default | {"silent": True, "repeat": True})), [(0,), (0,)])
        for field in default:
            with self.subTest(field=field), self.assertRaises(ValueError):
                handover_changes("udp", **(default | {field: 1}))
        with self.assertRaises(ValueError):
            handover_changes("unsupported", **default)

    def test_tls_switches_only_the_affected_browser_to_udp_and_back(self):
        default = dict(hold=0, silent=False, rtt_ms=0, passive=False, repeat=False)
        self.assertEqual(handover_changes("tls", **default), [(0,), (0,)])
        self.assertEqual(browser_relay_protocols("tls", 3), ["tls", "udp", "tls"])
        self.assertEqual(browser_relay_protocols("tls", 1), ["tls"])
        self.assertEqual(browser_turn_url(1234, "tls"), "turns:127.0.0.1:1234?transport=tcp")
        self.assertEqual(browser_turn_url(1234, "udp"), "turn:127.0.0.1:1234?transport=udp")
        with self.assertRaises(ValueError):
            handover_changes("tls", **(default | {"silent": True}))


class HandoverContinuityTests(unittest.TestCase):
    def test_sustained_output_but_not_bursts_or_flat_counters(self):
        for kind, expected in (("steady", True), ("bursty", False), ("flat", False)):
            with self.subTest(kind=kind):
                result = continuity(samples(kind), 1, 2)
                self.assertEqual(result["passed"], expected)
                if not expected:
                    self.assertGreater(result["audio_gap_ms"], 350)
                    self.assertGreater(result["camera_gap_ms"], 500)

    def test_both_directions_and_each_stream_are_required(self):
        sound = [dict(row, camera=0) for row in samples()]
        picture = [dict(row, played=0, energy=0, openedAudio=0) for row in samples()]
        for data in (sound, picture, []):
            result = confirmed([{"samples": samples(), "path": 2}, {"samples": data, "path": 2}], 1)
            self.assertFalse(all_continuous(result))
        self.assertTrue(all_continuous(confirmed([{"samples": samples(), "path": 2}] * 2, 1)))

    def test_stale_attempt_pair_missing_telemetry_and_counter_reset(self):
        for row in ({"attempt": 0}, {"path": 3}, {"ready": False}, {"camera": None},
                    {"t": 300}, {"played": 0}):
            broken = samples()
            broken[7].update(row)
            self.assertIsNone(continuity(broken, 1, 2))
        self.assertIsNone(continuity(samples(attempt=0), 1, 2))
        self.assertIsNone(continuity(samples(path=1), 1, 2))

    def test_transition_pause_is_measured_for_each_stream_and_gap_is_unknown(self):
        rows = [dict(row, camera=0) for row in samples()]
        measured = observed_transition_gaps({"samples": rows}, 1)
        self.assertEqual(measured["observed_audio_gap_ms"], 100)
        self.assertEqual(measured["observed_camera_gap_ms"], 1200)
        self.assertIsNone(observed_transition_gaps({"samples": rows[:3] + rows[6:]}, 1))

    def test_late_catch_up_does_not_hide_a_gap(self):
        rows = samples()
        for row in rows[3:9]:
            row.update(played=rows[2]["played"], energy=rows[2]["energy"], openedAudio=rows[2]["openedAudio"])
        result = continuity(rows, 1, 2)
        self.assertFalse(result["passed"])
        self.assertGreater(result["audio_gap_ms"], 350)
        self.assertLessEqual(result["camera_gap_ms"], 500)


class IndependentHttpsAndRtpTests(unittest.TestCase):
    def setUp(self):
        row = dict(ready=True, path=2, verified=0, openedAudio=100, openedVideo=80, painted=70)
        self.before = [dict(row), dict(row)]
        self.progress = [dict(row, openedAudio=147, painted=85), dict(row, openedAudio=149, painted=84)]

    def test_https_only_outage_requires_both_media_directions_and_the_same_route(self):
        assert_media_during_https_fault(self.before, self.progress)
        for changes in ({"openedAudio": 100}, {"painted": 70}, {"path": 3}, {"verified": 1}, {"ready": False}):
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                assert_media_during_https_fault(self.before, [self.progress[0], self.progress[1] | changes])
        with self.assertRaises(AssertionError):
            assert_media_during_https_fault(self.before, self.progress[:1])

    def test_rtp_only_outage_does_not_count_an_ice_label_or_audio_buffer_as_evidence(self):
        stalled = [row | {"ready": False, "played": 100999} for row in self.before]
        assert_media_blocked_while_https_live(self.before, stalled)
        for delta in [{"openedAudio": 101}, {"openedVideo": 81}]:
            with self.subTest(delta=delta), self.assertRaises(AssertionError):
                assert_media_blocked_while_https_live(self.before, [stalled[0], stalled[1] | delta])

    def test_https_expected_status_must_be_observed_on_both_clients(self):
        from unittest.mock import Mock
        pages = [Mock(), Mock()]
        pages[0].evaluate.return_value = 204
        pages[1].evaluate.return_value = 503
        with self.assertRaises(AssertionError):
            assert_https_code(pages, 204)
        pages[1].evaluate.return_value = 204
        assert_https_code(pages, 204)


if __name__ == "__main__":
    unittest.main()
