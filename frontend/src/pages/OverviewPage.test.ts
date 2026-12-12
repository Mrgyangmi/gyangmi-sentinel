import { describe, expect, it } from "vitest";
import { formatChange, formatDuration } from "./OverviewPage";

describe("overview formatting", () => {
  it("formats durations for mean time to acknowledge/resolve", () => {
    expect(formatDuration(null)).toBe("—");
    expect(formatDuration(42)).toBe("42 s");
    expect(formatDuration(600)).toBe("10 min");
    expect(formatDuration(7500)).toBe("2 h 5 min");
    expect(formatDuration(5 * 86400)).toBe("5 days");
  });

  it("describes change against the previous period in words", () => {
    expect(formatChange(0, 0)).toBe("no change");
    expect(formatChange(5, 0)).toBe("none in previous period");
    expect(formatChange(150, 100)).toBe("+50% vs previous period");
    expect(formatChange(50, 100)).toBe("-50% vs previous period");
    expect(formatChange(100, 100)).toBe("same as previous period");
  });
});
