import unittest

from tools.rtp_turn_handover import all_continuous, confirmed, continuity, observed_transition_gaps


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


if __name__ == "__main__":
    unittest.main()
