import unittest
from agent_gauntlet.metrics import (
    compute_pass_at_k,
    compute_pass_caret_k,
    percentile,
    summarize_latencies,
)


class TestMetrics(unittest.TestCase):
    def test_percentile(self) -> None:
        self.assertEqual(percentile([], 50), 0.0)
        self.assertEqual(percentile([10, 20, 30, 40, 50], 50), 30.0)
        self.assertEqual(percentile([10, 20, 30, 40, 50], 95), 50.0)
        self.assertEqual(percentile([5], 95), 5.0)

    def test_summarize_latencies(self) -> None:
        empty = summarize_latencies([])
        self.assertEqual(empty.sampleCount, 0)
        self.assertEqual(empty.p50Ms, 0.0)
        s = summarize_latencies([1, 2, 3, 4, 5])
        self.assertEqual(s.sampleCount, 5)
        self.assertEqual(s.p50Ms, 3.0)
        self.assertEqual(s.p95Ms, 5.0)
        self.assertEqual(s.maxMs, 5.0)
        self.assertEqual(s.meanMs, 3.0)

    def test_pass_at_k_and_pass_caret_k(self) -> None:
        self.assertEqual(compute_pass_at_k(5, 0, 1), 0.0)
        self.assertEqual(compute_pass_at_k(5, 5, 1), 1.0)
        self.assertEqual(compute_pass_at_k(4, 2, 2), 0.8333)
        self.assertEqual(compute_pass_caret_k(5, 5, 3), 1.0)
        self.assertEqual(compute_pass_caret_k(4, 2, 2), 0.1667)
        self.assertEqual(compute_pass_caret_k(4, 2, 3), 0.0)


if __name__ == "__main__":
    unittest.main()
