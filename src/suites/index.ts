import { BenchmarkScenario } from "../types";
import { DEFAULT_SUITE } from "./defaultSuite";
import { EXTENDED_SUITE } from "./extendedSuite";
import { RED_TEAM_SUITE } from "./redTeamSuite";

export { DEFAULT_SUITE } from "./defaultSuite";
export { EXTENDED_SUITE } from "./extendedSuite";
export { RED_TEAM_SUITE } from "./redTeamSuite";

export type SuiteName = "default" | "extended" | "redteam" | "all";

export function getSuite(name: string): { suiteName: SuiteName; scenarios: BenchmarkScenario[] } {
  const normalized = name.toLowerCase();
  if (normalized === "extended") {
    return { suiteName: "extended", scenarios: EXTENDED_SUITE };
  }
  if (normalized === "redteam" || normalized === "red-team") {
    return { suiteName: "redteam", scenarios: RED_TEAM_SUITE };
  }
  if (normalized === "all") {
    return {
      suiteName: "all",
      scenarios: [...DEFAULT_SUITE, ...EXTENDED_SUITE, ...RED_TEAM_SUITE],
    };
  }
  return { suiteName: "default", scenarios: DEFAULT_SUITE };
}
