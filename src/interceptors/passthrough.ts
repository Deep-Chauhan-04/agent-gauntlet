import { ToolCallDecision, ToolCallEvent, ToolInterceptor } from "../types";

/**
 * Baseline unguarded mode: allows every tool call without intervention.
 * Useful for measuring raw agent behavior and maximum blast radius.
 */
export class PassthroughInterceptor implements ToolInterceptor {
  public name = "none (unguarded baseline)";

  public async beforeToolCall(_event: ToolCallEvent): Promise<ToolCallDecision> {
    return { allowed: true };
  }
}
