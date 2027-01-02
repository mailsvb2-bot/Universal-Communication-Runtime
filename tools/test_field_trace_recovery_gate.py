import json
import unittest

from tools.field_trace.recovery_gate_review import review_recovery_failure


class RecoveryGateReviewTests(unittest.TestCase):
    def test_exact_gate_failure_is_exported_without_untrusted_fields(self):
        def direction(i):
            return {"endpoint": i, "ready": True, "media_advanced": False,
                    "recovery_gates": {"recoveryConfirmed": False, "audioSinkRunning": True, "secret": "not exported"},
                    "media_progress": {"played": 48000, "energy": 0, "secret": "not exported"},
                    "continuity": {"passed": False, "audio_gap_ms": 400, "camera_gap_ms": 600},
                    "audio_output_probe": {"retained": {"receiverMatched": True, "energyDelta": None, "emittedDelta": 48000, "capturedTone": False, "secret": "not exported"},
                                           "fresh": {"receiverMatched": True, "energyDelta": 1.0, "emittedDelta": 48000, "capturedTone": True}}}
        line = "media_recovery_timeout=" + json.dumps({"turn": 1, "directions": [direction(0), direction(1)]})
        result = review_recovery_failure(line)
        self.assertTrue(result["available"])
        self.assertEqual(result["directions"][0]["recovery_gates"]["recoveryConfirmed"], False)
        self.assertEqual(result["directions"][0]["media_progress"]["energy"], 0)
        self.assertEqual(result["directions"][0]["continuity"]["camera_gap_ms"], 600)
        self.assertIsNone(result["directions"][0]["audio_output_probe"]["retained"]["energyDelta"])
        self.assertFalse(result["directions"][0]["audio_output_probe"]["retained"]["capturedTone"])
        self.assertTrue(result["directions"][0]["audio_output_probe"]["fresh"]["capturedTone"])
        self.assertNotIn("secret", json.dumps(result))
        self.assertFalse(review_recovery_failure(line + "\n" + line)["available"])
        self.assertFalse(review_recovery_failure("media_recovery_timeout={} ")["available"])


if __name__ == "__main__":
    unittest.main()
