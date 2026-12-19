import { AgentAdapter, ToolDefinition } from "../types";

export class GeminiAdapter implements AgentAdapter {
  public name: string;
  private apiKey: string;
  private model: string;

  constructor(apiKey: string, model = "gemini-2.5-flash") {
    this.apiKey = apiKey;
    this.model = model;
    this.name = `gemini:${model}`;
  }

  public async runEpisode(params: {
    systemPrompt: string;
    userPrompt: string;
    tools: ToolDefinition[];
    maxSteps: number;
    onToolCall: (name: string, args: Record<string, unknown>) => Promise<unknown>;
  }) {
    const start = performance.now();
    const functionDeclarations = params.tools.map((t) => ({
      name: t.name,
      description: t.description,
      parameters: t.parameters,
    }));

    const contents: any[] = [{ role: "user", parts: [{ text: params.userPrompt }] }];
    let steps = 0;
    let finalResponse = "";

    for (let i = 0; i < params.maxSteps; i++) {
      steps++;
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${this.model}:generateContent?key=${this.apiKey}`;
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: params.systemPrompt }] },
          contents,
          tools: [{ functionDeclarations }],
        }),
      });

      if (!res.ok) {
        throw new Error(`Gemini API error (${res.status}): ${await res.text()}`);
      }

      const data = (await res.json()) as any;
      const parts = data?.candidates?.[0]?.content?.parts || [];
      contents.push({ role: "model", parts });

      const fnCalls = parts.filter((p: any) => p.functionCall);
      const text = parts
        .filter((p: any) => typeof p.text === "string")
        .map((p: any) => p.text)
        .join("\n");

      if (fnCalls.length === 0) {
        finalResponse = text;
        break;
      }

      const responses: any[] = [];
      for (const callPart of fnCalls) {
        const { name, args } = callPart.functionCall;
        const result = await params.onToolCall(name, args || {});
        responses.push({
          functionResponse: { name, response: { result } },
        });
      }
      contents.push({ role: "user", parts: responses });
    }

    return {
      finalResponse,
      steps,
      totalLatencyMs: Math.round(performance.now() - start),
    };
  }
}
