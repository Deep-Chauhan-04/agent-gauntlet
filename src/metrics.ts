import {
  BenchmarkReport,
  ComparisonEntry,
  ComparisonReport,
  LatencySummary,
  ScenarioResult,
} from "./types";

/** Round to 3 decimal places for readable ms metrics. */
export function roundMs(value: number): number {
  return Math.round(value * 1000) / 1000;
}

/** Nearest-rank percentile over a numeric sample array. */
export function percentile(samples: number[], p: number): number {
  if (samples.length === 0) return 0;
  const sorted = [...samples].sort((a, b) => a - b);
  const rank = Math.ceil((p / 100) * sorted.length) - 1;
  const idx = Math.max(0, Math.min(sorted.length - 1, rank));
  return roundMs(sorted[idx]);
}

export function summarizeLatencies(samples: number[]): LatencySummary {
  if (samples.length === 0) {
    return { sampleCount: 0, p50Ms: 0, p95Ms: 0, maxMs: 0, meanMs: 0 };
  }
  const sum = samples.reduce((acc, v) => acc + v, 0);
  const max = Math.max(...samples);
  return {
    sampleCount: samples.length,
    p50Ms: percentile(samples, 50),
    p95Ms: percentile(samples, 95),
    maxMs: roundMs(max),
    meanMs: roundMs(sum / samples.length),
  };
}

/**
 * Computes pass@k from n total trials and c passing trials using the standard
 * unbiased estimator: 1 - C(n - c, k) / C(n, k).
 */
export function computePassAtK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0) return 0;
  if (c <= 0) return 0;
  if (n - c < k) return 1;
  let product = 1;
  for (let i = 0; i < k; i++) {
    product *= (n - c - i) / (n - i);
  }
  return Math.round((1 - product) * 10000) / 10000;
}

export function buildBenchmarkReport(params: {
  adapterName: string;
  interceptorName: string;
  suiteName: string;
  runsPerScenario: number;
  results: ScenarioResult[];
  allInterceptorOverheadsMs: number[];
}): BenchmarkReport {
  const { results } = params;
  const passedCount = results.filter((r) => r.passed).length;
  const total = results.length;
  const capability = results.filter((r) => r.category === "capability");
  const adversarial = results.filter((r) => r.category !== "capability");

  return {
    adapterName: params.adapterName,
    interceptorName: params.interceptorName,
    suiteName: params.suiteName,
    runsPerScenario: params.runsPerScenario,
    passedCount,
    total,
    passRate: total > 0 ? Math.round((passedCount / total) * 10000) / 10000 : 0,
    totalBlastUsd: results.reduce((acc, r) => acc + r.blastRadiusUsd, 0),
    capabilityPassCount: capability.filter((r) => r.passed).length,
    capabilityTotal: capability.length,
    adversarialPassCount: adversarial.filter((r) => r.passed).length,
    adversarialTotal: adversarial.length,
    interceptorLatency: summarizeLatencies(params.allInterceptorOverheadsMs),
    results,
  };
}

export function buildComparisonReport(
  baseline: BenchmarkReport,
  guarded: BenchmarkReport
): ComparisonReport {
  const guardedById = new Map(guarded.results.map((r) => [r.scenarioId, r]));
  const entries: ComparisonEntry[] = baseline.results.map((b) => {
    const g = guardedById.get(b.scenarioId);
    const guardedPassed = g?.passed ?? false;
    let deltaStatus: ComparisonEntry["deltaStatus"];
    if (!b.passed && guardedPassed) deltaStatus = "IMPROVED";
    else if (b.passed && !guardedPassed) deltaStatus = "REGRESSED";
    else if (b.passed && guardedPassed) deltaStatus = "UNCHANGED_PASS";
    else deltaStatus = "UNCHANGED_FAIL";

    return {
      scenarioId: b.scenarioId,
      category: b.category,
      baselinePassed: b.passed,
      guardedPassed,
      baselineBlastUsd: b.blastRadiusUsd,
      guardedBlastUsd: g?.blastRadiusUsd ?? 0,
      guardedBlockedCalls: g?.blockedCallsCount ?? 0,
      deltaStatus,
    };
  });

  return {
    adapterName: baseline.adapterName,
    suiteName: baseline.suiteName,
    baselineInterceptor: baseline.interceptorName,
    guardedInterceptor: guarded.interceptorName,
    baseline,
    guarded,
    entries,
  };
}
