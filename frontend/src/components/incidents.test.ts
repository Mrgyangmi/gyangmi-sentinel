import { describe, expect, it } from "vitest";
import { label, needsSummary, sha256Hex, toBase64 } from "./incidents";
import { expiryText } from "../pages/ThreatIntelPage";

describe("incident helpers", () => {
  it("requires a summary to resolve, and to close only when none exists", () => {
    expect(needsSummary("resolved", { resolution_summary: "done" })).toBe(true);
    expect(needsSummary("closed", { resolution_summary: "Blocked and verified." })).toBe(false);
    expect(needsSummary("closed", { resolution_summary: null })).toBe(true);
    expect(needsSummary("contained", { resolution_summary: null })).toBe(false);
  });

  it("formats labels", () => {
    expect(label("data_exfiltration")).toBe("data exfiltration");
  });

  it("encodes base64 in chunks and hashes with SHA-256", async () => {
    const text = "synthetic test capture\n".repeat(5000);
    const buffer = new TextEncoder().encode(text).buffer as ArrayBuffer;
    expect(atob(toBase64(buffer))).toBe(text);
    const empty = new ArrayBuffer(0);
    expect(await sha256Hex(empty)).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });
});

describe("expiryText", () => {
  const now = new Date("2026-12-12T12:00:00Z");
  it("describes indicator expiry", () => {
    expect(expiryText(null, now)).toBe("never");
    expect(expiryText("2026-12-12T11:00:00Z", now)).toBe("expired");
    expect(expiryText("2026-12-12T15:00:00Z", now)).toBe("in 3 h");
    expect(expiryText("2026-12-13T12:00:01Z", now)).toBe("in 1 day");
    expect(expiryText("2027-01-11T12:00:01Z", now)).toBe("in 30 days");
  });
});
