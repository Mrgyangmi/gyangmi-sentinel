import { expect, test } from "@playwright/test";

// Phase 04: the Security Overview is built from real records only (no placeholder numbers).
const ORG = process.env.E2E_ORG ?? "gyangmi-lab";
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? "admin@gyangmi.example.com";
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "";

test("security overview shows live health and links into the alert queue", async ({ page }) => {
  test.skip(!ADMIN_PASSWORD, "Set E2E_ADMIN_PASSWORD");
  await page.goto("/login");
  await page.getByLabel("Organization").fill(ORG);
  await page.getByLabel("Email").fill(ADMIN_EMAIL);
  await page.getByLabel("Password").fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  // Signed-in users land on the overview.
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
  const health = page.getByRole("region", { name: "System health" });
  await expect(health.getByText("PostgreSQL")).toBeVisible();
  await expect(health.getByText("Elasticsearch")).toBeVisible();
  await expect(health.locator("li").filter({ hasText: "PostgreSQL" })).toContainText("ok");
  await expect(page.getByRole("region", { name: "Events over time" }).getByRole("img")).toBeVisible();

  await page.getByRole("combobox", { name: "Time range" }).selectOption("7d");
  await expect(page.getByRole("region", { name: "Detection rule health" })).toContainText("Enabled");

  await page.getByRole("region", { name: "Open alerts by severity" }).getByRole("link").filter({ hasText: "high" }).click();
  await expect(page).toHaveURL(/\/alerts\?severity=high/);
  await expect(page.getByRole("combobox", { name: "Severity" })).toHaveValue("high");
});
