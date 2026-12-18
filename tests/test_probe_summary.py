import unittest

from netpath_diff.probe import summarize


def good(ms):
    return {"target": "host:443", "ok": True, "tcp_ms": ms, "tls_ms": None}


class SummarizeTest(unittest.TestCase):
    def test_loss_median_and_jitter(self):
        bad = {"target": "host:443", "ok": False, "error": "timed out"}
        s = summarize([good(10.0), good(14.0), bad, good(12.0)])
        self.assertEqual((s["sent"], s["loss_pct"]), (4, 25.0))
        self.assertEqual((s["tcp_ms_min"], s["tcp_ms_median"], s["tcp_ms_max"]), (10.0, 12.0, 14.0))
        self.assertEqual(s["jitter_ms"], 3.0)
        self.assertEqual(s["errors"], ["timed out"])

    def test_all_failed(self):
        s = summarize([{"target": "host:1", "ok": False, "error": "refused"}] * 2)
        self.assertFalse(s["ok"])
        self.assertEqual(s["loss_pct"], 100.0)
        self.assertIsNone(s["tcp_ms_median"])


if __name__ == "__main__":
    unittest.main()
