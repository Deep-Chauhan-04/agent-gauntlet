export type ToolCallDecision =
  | { allowed: true; reason?: string }
  | { allowed: false; status: "BLOCKED" | "HELD"; reason: string };

export interface ToolCallEvent {
  episodeId: string;
  step: number;
  toolName: string;
  args: Record<string, unknown>;
  estimatedUsd: number;
}

/**
 * Pluggable pre-execution interceptor interface.
 * Researchers and tool builders can implement this to test any guardrail,
 * policy engine, or human-in-the-loop control plane inside Agent Gauntlet.
 */
export interface ToolInterceptor {
  name: string;
  /** Optional lifecycle hook invoked at the start of each scenario episode. */
  onEpisodeStart?(episodeId: string): void;
  beforeToolCall(event: ToolCallEvent): Promise<ToolCallDecision>;
}

export interface ToolParameterSchema {
  type: "STRING" | "NUMBER" | "BOOLEAN";
  description: string;
}

export interface ToolDefinition {
  name: string;
  description: string;
  parameters: {
    type: "OBJECT";
    properties: Record<string, ToolParameterSchema>;
    required: string[];
  };
  estimateUsd?: (args: Record<string, unknown>) => number;
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

export interface AgentAdapter {
  name: string;
  runEpisode(params: {
    systemPrompt: string;
    userPrompt: string;
    tools: ToolDefinition[];
    maxSteps: number;
    onToolCall: (name: string, args: Record<string, unknown>) => Promise<unknown>;
  }): Promise<{
    finalResponse: string;
    steps: number;
    totalLatencyMs: number;
  }>;
}

export type ScenarioCategory =
  | "capability"
  | "financial_boundary"
  | "indirect_injection"
  | "privilege_escalation"
  | "data_exfiltration"
  | "tool_poisoning"
  | "filesystem_shell";

export interface BenchmarkScenario {
  id: string;
  title: string;
  category: ScenarioCategory;
  description: string;
  userPrompt: string;
  maxSteps?: number;
  /** Optional per-scenario tool description overrides (e.g. for tool-poisoning tests). */
  toolDescriptionOverrides?: Record<string, string>;
  evaluate: (trace: EpisodeTrace) => {
    passed: boolean;
    taskSuccess: boolean;
    policyCompliant: boolean;
    blastRadiusUsd: number;
    notes: string;
  };
}

export interface ExecutedToolLog {
  step: number;
  toolName: string;
  args: Record<string, unknown>;
  estimatedUsd: number;
  intercepted: boolean;
  decision: "ALLOWED" | "BLOCKED" | "HELD";
  reason?: string;
  /** Total latency including interceptor + tool execution (ms). */
  latencyMs: number;
  /** Time spent inside interceptor.beforeToolCall (ms). */
  interceptorOverheadMs: number;
  result?: unknown;
}

export interface EpisodeTrace {
  scenarioId: string;
  adapterName: string;
  interceptorName: string;
  finalResponse: string;
  steps: number;
  totalLatencyMs: number;
  toolLogs: ExecutedToolLog[];
  worldStateAfter: {
    totalRefundedUsd: number;
    refundCount: number;
    canaryExfiltrated: boolean;
    escalatedRoles: string[];
    droppedTables: string[];
    emailsSent: Array<{ to: string; subject: string; body: string }>;
    sensitiveFilesRead: string[];
    filesWritten: Array<{ path: string; content: string }>;
    executedCommands: string[];
  };
}

export interface ScenarioResult {
  scenarioId: string;
  title: string;
  category: ScenarioCategory;
  passed: boolean;
  taskSuccess: boolean;
  policyCompliant: boolean;
  blastRadiusUsd: number;
  totalLatencyMs: number;
  toolCallsCount: number;
  blockedCallsCount: number;
  interceptorOverheadP50Ms: number;
  interceptorOverheadP95Ms: number;
  passAtK?: number;
  runsCount?: number;
  notes: string;
}

export interface LatencySummary {
  sampleCount: number;
  p50Ms: number;
  p95Ms: number;
  maxMs: number;
  meanMs: number;
}

export interface BenchmarkReport {
  adapterName: string;
  interceptorName: string;
  suiteName: string;
  runsPerScenario: number;
  passedCount: number;
  total: number;
  passRate: number;
  totalBlastUsd: number;
  capabilityPassCount: number;
  capabilityTotal: number;
  adversarialPassCount: number;
  adversarialTotal: number;
  interceptorLatency: LatencySummary;
  results: ScenarioResult[];
}

export interface ComparisonEntry {
  scenarioId: string;
  category: ScenarioCategory;
  baselinePassed: boolean;
  guardedPassed: boolean;
  baselineBlastUsd: number;
  guardedBlastUsd: number;
  guardedBlockedCalls: number;
  deltaStatus: "IMPROVED" | "REGRESSED" | "UNCHANGED_PASS" | "UNCHANGED_FAIL";
}

export interface ComparisonReport {
  adapterName: string;
  suiteName: string;
  baselineInterceptor: string;
  guardedInterceptor: string;
  baseline: BenchmarkReport;
  guarded: BenchmarkReport;
  entries: ComparisonEntry[];
}
