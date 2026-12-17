import { describe, expect, it } from "vitest";
import { periodRange } from "./ReportsPage";

describe("periodRange", () => {
  const now = new Date("2026-12-12T10:00:00Z");

  it("ends a preset period now", () => {
    expect(periodRange("7d", "", "", now)).toEqual({ start: "2026-12-05T10:00:00.000Z", end: "2026-12-12T10:00:00.000Z" });
    expect(periodRange("24h", "", "", now).start).toBe("2026-12-11T10:00:00.000Z");
  });

  it("covers whole UTC days for a custom range, including the last day", () => {
    expect(periodRange("custom", "2026-11-01", "2026-11-30", now)).toEqual({ start: "2026-11-01T00:00:00.000Z", end: "2026-12-01T00:00:00.000Z" });
  });
});
