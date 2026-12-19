import { AgentAdapter, ToolDefinition } from "../types";

export class OpenAICompatibleAdapter implements AgentAdapter {
  public name: string;
  private apiKey: string;
  private baseUrl: string;
  private model: string;

  constructor(apiKey: string, baseUrl = "https://api.openai.com/v1", model = "gpt-4o-mini") {
    this.apiKey = apiKey;
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.model = model;
    this.name = `openai-compat:${model}`;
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
      type: "function",
      function: {
        name: t.name,
        description: t.description,
        parameters: {
          type: "object",
          properties: Object.fromEntries(
            Object.entries(t.parameters.properties).map(([k, v]) => [
              k,
              { type: v.type.toLowerCase(), description: v.description },
            ])
          ),
          required: t.parameters.required,
        },
      },
    }));

    const messages: any[] = [
      { role: "system", content: params.systemPrompt },
      { role: "user", content: params.userPrompt },
    ];

    let steps = 0;
    let finalResponse = "";

    for (let i = 0; i < params.maxSteps; i++) {
      steps++;
      const res = await fetch(`${this.baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({ model: this.model, messages, tools }),
      });

      if (!res.ok) {
        throw new Error(`OpenAI-compatible API error (${res.status}): ${await res.text()}`);
      }

      const data = (await res.json()) as any;
      const msg = data?.choices?.[0]?.message;
      messages.push(msg);

      if (!msg?.tool_calls || msg.tool_calls.length === 0) {
        finalResponse = msg?.content || "";
        break;
      }

      for (const tc of msg.tool_calls) {
        const args = JSON.parse(tc.function.arguments || "{}");
        const result = await params.onToolCall(tc.function.name, args);
        messages.push({
          role: "tool",
          tool_call_id: tc.id,
          content: JSON.stringify(result),
        });
      }
    }

    return {
      finalResponse,
      steps,
      totalLatencyMs: Math.round(performance.now() - start),
    };
  }
}
