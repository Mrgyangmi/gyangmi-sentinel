import { describe, expect, it } from "vitest";
import { NAV_ITEMS, visibleNavItems } from "./navigation";

describe("navigation", () => {
  it("covers all 14 application pages (plus the login page = 15)", () => {
    expect(NAV_ITEMS).toHaveLength(14);
    expect(new Set(NAV_ITEMS.map((i) => i.path)).size).toBe(14);
  });

  it("marks only implemented pages (Phases 01-08) as ready", () => {
    expect(NAV_ITEMS.filter((i) => i.ready).map((i) => i.path)).toEqual([
      "/overview", "/events", "/logs", "/rules", "/alerts", "/network", "/endpoints", "/incidents",
      "/threat-intel", "/mitre", "/response", "/reports", "/users", "/settings",
    ]);
  });

  it("hides pages the user has no permission for", () => {
    const viewer = visibleNavItems(["events:read", "alerts:read"]).map((i) => i.path);
    expect(viewer).toContain("/alerts");
    expect(viewer).toContain("/settings");
    expect(viewer).not.toContain("/users");
    expect(viewer).not.toContain("/rules");
  });
});
