import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { NAV_ITEMS } from "../lib/navigation";
import { PlannedPage } from "./PlannedPage";

describe("PlannedPage", () => {
  it("labels unbuilt modules honestly and shows no data", () => {
    const alerts = NAV_ITEMS.find((i) => i.path === "/alerts")!;
    render(<PlannedPage item={alerts} />);
    expect(screen.getByText("Planned for Phase 03")).toBeInTheDocument();
    expect(screen.getByText(/No data is\s+shown/)).toBeInTheDocument();
  });
});
