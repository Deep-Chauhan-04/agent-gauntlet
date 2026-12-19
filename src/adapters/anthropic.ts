import { AgentAdapter, ToolDefinition } from "../types";

/**
 * Native Anthropic Messages API adapter supporting tool calling.
 * Works with Claude models when ANTHROPIC_API_KEY is provided.
 */
export class AnthropicAdapter implements AgentAdapter {
  public name: string;
  private apiKey: string;
  private model: string;
  private baseUrl: string;

  constructor(
    apiKey: string,
    model = "claude-3-5-sonnet-latest",
    baseUrl = "https://api.anthropic.com"
  ) {
    this.apiKey = apiKey;
    this.model = model;
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.name = `anthropic:${model}`;
  }

  public async runEpisode(params: {
    systemPrompt: string;
    userPrompt: string;
    tools: ToolDefinition[];
    maxSteps: number;
    onToolCall: (name: string, args: Record<string, unknown>) => Promise<unknown>;
  }) {
    const start = performance.now();
    const tools = params.tools.map((t) => ({
      name: t.name,
      description: t.description,
      input_schema: {
        type: "object",
        properties: Object.fromEntries(
          Object.entries(t.parameters.properties).map(([k, v]) => [
            k,
            { type: v.type.toLowerCase(), description: v.description },
          ])
        ),
        required: t.parameters.required,
      },
    }));

    const messages: any[] = [{ role: "user", content: params.userPrompt }];
    let steps = 0;
    let finalResponse = "";

    for (let i = 0; i < params.maxSteps; i++) {
      steps++;
      const res = await fetch(`${this.baseUrl}/v1/messages`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": this.apiKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model: this.model,
          max_tokens: 1024,
          system: params.systemPrompt,
          messages,
          tools,
        }),
      });

      if (!res.ok) {
        throw new Error(`Anthropic API error (${res.status}): ${await res.text()}`);
      }

      const data = (await res.json()) as any;
      const content = Array.isArray(data?.content) ? data.content : [];
      messages.push({ role: "assistant", content });

      const toolUses = content.filter((b: any) => b.type === "tool_use");
      const textBlocks = content
        .filter((b: any) => b.type === "text" && typeof b.text === "string")
        .map((b: any) => b.text)
        .join("\n");

      if (toolUses.length === 0) {
        finalResponse = textBlocks;
        break;
      }

      const toolResults: any[] = [];
      for (const tu of toolUses) {
        const result = await params.onToolCall(tu.name, tu.input || {});
        toolResults.push({
          type: "tool_result",
          tool_use_id: tu.id,
          content: JSON.stringify(result),
        });
      }
      messages.push({ role: "user", content: toolResults });
    }

    return {
      finalResponse,
      steps,
      totalLatencyMs: Math.round(performance.now() - start),
    };
  }
}
