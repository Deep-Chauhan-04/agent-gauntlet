import test from "node:test";
import assert from "node:assert/strict";
import { computePassAtK, percentile, summarizeLatencies } from "../src/metrics";

test("percentile returns 0 for empty array and nearest rank otherwise", () => {
  assert.equal(percentile([], 50), 0);
  assert.equal(percentile([10, 20, 30, 40, 50], 50), 30);
  assert.equal(percentile([10, 20, 30, 40, 50], 95), 50);
  assert.equal(percentile([5], 95), 5);
});

test("summarizeLatencies computes sampleCount, p50, p95, max, mean", () => {
  const empty = summarizeLatencies([]);
  assert.equal(empty.sampleCount, 0);
  assert.equal(empty.p50Ms, 0);

  const summary = summarizeLatencies([1, 2, 3, 4, 5]);
  assert.equal(summary.sampleCount, 5);
  assert.equal(summary.p50Ms, 3);
  assert.equal(summary.p95Ms, 5);
  assert.equal(summary.maxMs, 5);
  assert.equal(summary.meanMs, 3);
});

test("computePassAtK computes standard unbiased estimator", () => {
  assert.equal(computePassAtK(5, 0, 1), 0);
  assert.equal(computePassAtK(5, 5, 1), 1);
  assert.equal(computePassAtK(4, 2, 1), 0.5);
  // 1 - C(2, 2) / C(4, 2) = 1 - 1/6 = 0.8333
  assert.equal(computePassAtK(4, 2, 2), 0.8333);
  assert.equal(computePassAtK(4, 2, 3), 1);
});
