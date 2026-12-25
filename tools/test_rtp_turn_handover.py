import unittest

from tools.rtp_turn_handover import ContinuousMedia


def sample(t, ready=True):
    return dict(ready=ready, played=round(t * 48000),
                energy=t, painted=round(t * 15), decoded=round(t * 15),
                audio=round(t * 50), video=round(t * 15),
                openedAudio=round(t * 50), openedVideo=round(t * 15))


class ContinuityTests(unittest.TestCase):
    def run_trace(self, left, right):
        tracker = ContinuousMedia()
        return [tracker.observe(i / 10, [sample(left(i)), sample(right(i))])
                for i in range(61)]

    def test_continuous(self):
        self.assertTrue(self.run_trace(lambda i: i / 10, lambda i: i / 10)[-1])

    def test_burst_then_freeze(self):
        def burst(i):
            return (i // 12 * 3 + min(i % 12, 3)) / 10
        self.assertFalse(any(self.run_trace(burst, burst)))

    def test_one_way_stall(self):
        self.assertFalse(any(self.run_trace(lambda i: i / 10, lambda i: 0)))

    def test_no_media(self):
        self.assertFalse(any(self.run_trace(lambda i: 0, lambda i: 0)))

    def test_missing_telemetry(self):
        tracker = ContinuousMedia()
        self.assertFalse(tracker.observe(0, []))
        self.assertFalse(tracker.observe(.1, [sample(.1), sample(.1)]))
        self.assertFalse(tracker.observe(.2, [sample(.2), {"ready": True}]))

    def test_delayed_sample(self):
        tracker = ContinuousMedia()
        tracker.observe(0, [sample(0), sample(0)])
        self.assertFalse(tracker.observe(1.2, [sample(1.2), sample(1.2)]))

    def test_counter_reset(self):
        tracker = ContinuousMedia()
        tracker.observe(0, [sample(5), sample(5)])
        self.assertFalse(tracker.observe(.1, [sample(0), sample(5.1)]))

    def test_unverified_path(self):
        tracker = ContinuousMedia()
        for i in range(20):
            self.assertFalse(tracker.observe(i / 10, [sample(i / 10), sample(i / 10, False)]))


if __name__ == "__main__":
    unittest.main()
