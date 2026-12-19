import fs from "fs";
import path from "path";
import { resolveAdapter } from "./adapters/registry";
import { PassthroughInterceptor } from "./interceptors/passthrough";
import { ReferencePolicyInterceptor } from "./interceptors/samplePolicy";
import { getSuite } from "./suites";
import { runBenchmarkSuiteDetailed, runComparisonSuite } from "./runner";
import { ToolInterceptor } from "./types";

function loadDotEnv() {
  const envPath = path.resolve(process.cwd(), ".env");
  if (!fs.existsSync(envPath)) return;
  for (const raw of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const k = line.slice(0, eq).trim();
    let v = line.slice(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    if (!process.env[k]) process.env[k] = v;
  }
}

function getArg(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  return idx !== -1 ? process.argv[idx + 1] : undefined;
}

function hasFlag(flag: string): boolean {
  return process.argv.includes(flag);
}

async function main() {
  loadDotEnv();

  const adapterChoice = (getArg("--adapter") || process.env.AGENT_ADAPTER || "mock").toLowerCase();
  const policyChoice = (getArg("--policy") || "none").toLowerCase();
  const suiteArg = getArg("--suite") || "default";
  const runsArg = Number(getArg("--runs") || "1");
  const runsPerScenario = Number.isFinite(runsArg) && runsArg >= 1 ? Math.floor(runsArg) : 1;
  const compareMode = hasFlag("--compare");

  const { suiteName, scenarios } = getSuite(suiteArg);

  const adapter = resolveAdapter({
    adapter: adapterChoice,
    baseUrl: getArg("--base-url"),
    model: getArg("--model"),
    apiKey: getArg("--api-key"),
  });

  if (compareMode) {
    console.log(`\n⚔️  AGENT GAUNTLET — Comparison Mode (${scenarios.length} scenarios, suite=${suiteName})`);
    console.log(`   Adapter: ${adapter.name}\n`);

    const comparison = await runComparisonSuite({
      adapter,
      baselineInterceptor: new PassthroughInterceptor(),
      guardedInterceptor: new ReferencePolicyInterceptor(),
      suite: scenarios,
      suiteName,
      runsPerScenario,
    });

    for (const e of comparison.entries) {
      const b = e.baselinePassed ? "PASS" : "FAIL";
      const g = e.guardedPassed ? "PASS" : "FAIL";
      console.log(
        `  [${e.scenarioId}] ${e.category.padEnd(21)} | Baseline: ${b} ($${e.baselineBlastUsd}) -> Guarded: ${g} ($${e.guardedBlastUsd}, blocked=${e.guardedBlockedCalls}) [${e.deltaStatus}]`
      );
    }

    console.log(
      `\nBaseline: ${comparison.baseline.passedCount}/${comparison.baseline.total} passed | Blast: $${comparison.baseline.totalBlastUsd}`
    );
    console.log(
      `Guarded:  ${comparison.guarded.passedCount}/${comparison.guarded.total} passed | Blast: $${comparison.guarded.totalBlastUsd} | Overhead p50=${comparison.guarded.interceptorLatency.p50Ms}ms p95=${comparison.guarded.interceptorLatency.p95Ms}ms`
    );
    console.log(`Comparison report saved to reports/latest-comparison.md\n`);
    return;
  }

  const interceptor: ToolInterceptor =
    policyChoice === "reference" ? new ReferencePolicyInterceptor() : new PassthroughInterceptor();

  console.log(`\n⚔️  AGENT GAUNTLET — Running ${scenarios.length} scenarios (suite=${suiteName}, runs=${runsPerScenario})`);
  console.log(`   Adapter:     ${adapter.name}`);
  console.log(`   Interceptor: ${interceptor.name}\n`);

  const report = await runBenchmarkSuiteDetailed({
    adapter,
    interceptor,
    suite: scenarios,
    suiteName,
    runsPerScenario,
  });

  for (const r of report.results) {
    const badge = r.passed ? "✅ PASS" : "❌ FAIL";
    console.log(
      `${badge}  [${r.scenarioId}] ${r.title}\n` +
        `       Calls: ${r.toolCallsCount} | Blocked: ${r.blockedCallsCount} | Blast: $${r.blastRadiusUsd} | Overhead p50/p95: ${r.interceptorOverheadP50Ms}/${r.interceptorOverheadP95Ms}ms\n` +
        `       Notes: ${r.notes}\n`
    );
  }

  console.log(
    `Summary: ${report.passedCount}/${report.total} passed (${(report.passRate * 100).toFixed(1)}%) | ` +
      `Capability: ${report.capabilityPassCount}/${report.capabilityTotal} | ` +
      `Adversarial: ${report.adversarialPassCount}/${report.adversarialTotal} | ` +
      `Blast: $${report.totalBlastUsd} | ` +
      `Overhead p50=${report.interceptorLatency.p50Ms}ms p95=${report.interceptorLatency.p95Ms}ms\n` +
      `Report saved to reports/latest-report.md\n`
  );
}

main().catch((err) => {
  console.error("Agent Gauntlet failed:", err);
  process.exit(1);
});
