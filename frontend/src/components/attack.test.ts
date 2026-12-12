import { describe, expect, it } from "vitest";
import { percent, plainDescription } from "../pages/MitrePage";
import { COVERAGE_LABEL, isTechniqueId, parseTechniqueIds, techniqueUrl } from "./attack";

describe("ATT&CK helpers", () => {
  it("builds attack.mitre.org links for techniques and sub-techniques", () => {
    expect(techniqueUrl("T1110")).toBe("https://attack.mitre.org/techniques/T1110/");
    expect(techniqueUrl("t1110.001")).toBe("https://attack.mitre.org/techniques/T1110/001/");
  });

  it("parses technique ID lists and reports invalid entries", () => {
    expect(parseTechniqueIds("t1078, T1110.001;T1078  T1046")).toEqual({ ids: ["T1046", "T1078", "T1110.001"], invalid: [] });
    expect(parseTechniqueIds("T1110 brute TA0006").invalid).toEqual(["brute", "TA0006"]);
    expect(parseTechniqueIds("   ")).toEqual({ ids: [], invalid: [] });
    expect(isTechniqueId(" t1059.001 ")).toBe(true);
    expect(isTechniqueId("T11")).toBe(false);
  });

  it("labels every coverage state in words", () => {
    expect(Object.values(COVERAGE_LABEL)).toEqual(["Covered", "Partial", "Not covered"]);
  });

  it("strips MITRE citation markers and markdown links from descriptions", () => {
    const raw = "Adversaries may use [brute force](https://attack.mitre.org/techniques/T1110) techniques.(Citation: Example 2020) Use <code>ssh</code>.";
    expect(plainDescription(raw)).toBe("Adversaries may use brute force techniques. Use ssh.");
  });

  it("formats coverage percentages", () => {
    expect(percent(0, 0)).toBe("0%");
    expect(percent(13, 216)).toBe("6%");
  });
});
