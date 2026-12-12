import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

// Phase 07: ATT&CK coverage matrix, technique details, gaps, rule mapping and incident
// techniques. Needs the backend with ATT&CK loaded (python -m app.cli attack-import) and the
// built-in rules seeded (the worker does this on start).
const ORG = process.env.E2E_ORG ?? "gyangmi-lab";
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? "admin@gyangmi.example.com";
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "";
const runId = Date.now().toString(36);
const RULE = "Successful login from a new source IP for this user";

async function signIn(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Organization").fill(ORG);
  await page.getByLabel("Email").fill(ADMIN_EMAIL);
  await page.getByLabel("Password").fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("button", { name: /sign out/i })).toBeVisible();
}

function nav(page: Page, name: RegExp) {
  return page.getByRole("navigation", { name: "Main" }).getByRole("link", { name });
}

test.describe.configure({ mode: "serial" });

test.beforeAll(() => {
  if (!ADMIN_PASSWORD) throw new Error("Set E2E_ADMIN_PASSWORD to the bootstrap admin password");
});

test("coverage matrix, technique details, gaps and search", async ({ page }) => {
  await signIn(page);
  await nav(page, /MITRE ATT&CK/).click();
  await expect(page.getByRole("heading", { name: "MITRE ATT&CK" })).toBeVisible();
  await expect(page.getByText(/Enterprise ATT&CK v\d+\.\d+/)).toBeVisible();
  await expect(page.getByText("Credential Access", { exact: true })).toBeVisible();
  await expect(page.getByText("Techniques with detection")).toBeVisible();

  // Brute Force is at least partially covered by the built-in authentication rules.
  const bruteForce = page.getByRole("button", { name: /^Brute Force\s*T1110\b/ });
  await expect(bruteForce).toContainText(/Covered|Partial/);
  await bruteForce.click();
  const drawer = page.getByRole("dialog", { name: "Technique T1110" });
  await expect(drawer.getByRole("heading", { name: "Brute Force" })).toBeVisible();
  await expect(drawer).toContainText("Account locked out");
  await drawer.getByRole("button", { name: /T1110\.003/ }).click();
  await expect(page.getByRole("dialog", { name: "Technique T1110.003" }).getByRole("heading", { name: "Password Spraying" })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Technique T1110.003" })).toContainText("Password spraying: many accounts from one source");
  await page.getByRole("button", { name: "Close", exact: true }).click();

  await page.getByRole("tab", { name: "Gaps" }).click();
  await page.getByLabel("Tactic").selectOption({ label: "Initial Access" });
  await expect(page.getByRole("button", { name: /T1566 Phishing/ })).toBeVisible();

  await page.getByRole("tab", { name: "Technique search" }).click();
  await page.getByLabel("Search techniques").fill("T1059");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.getByRole("button", { name: /T1059\.001 PowerShell/ })).toBeVisible();
});

test("an analyst maps a rule to techniques and records a technique on an incident", async ({ page }) => {
  await signIn(page);
  await nav(page, /Detection Rules/).click();
  await page.getByRole("button", { name: RULE }).click();
  const drawer = page.getByRole("dialog", { name: "Rule details" });
  await expect(drawer.getByRole("link", { name: /T1078 Valid Accounts/ })).toBeVisible();

  await drawer.getByRole("button", { name: "Edit mapping" }).click();
  await drawer.getByLabel("Technique IDs").fill("T1078, T1562.001");
  await drawer.getByRole("button", { name: "Save mapping" }).click();
  await expect(drawer).toContainText("T1562.001 was revoked by MITRE; use T1685");
  await drawer.getByLabel("Technique IDs").fill("T1078, t1021.004");
  await drawer.getByRole("button", { name: "Save mapping" }).click();
  await expect(drawer.getByRole("link", { name: /T1021\.004 SSH/ })).toBeVisible();
  // Restore the built-in mapping.
  await drawer.getByRole("button", { name: "Edit mapping" }).click();
  await drawer.getByLabel("Technique IDs").fill("T1078");
  await drawer.getByRole("button", { name: "Save mapping" }).click();
  await expect(drawer.getByRole("link", { name: /T1021\.004/ })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Close", exact: true }).click();

  await nav(page, /Incident Center/).click();
  await page.getByRole("button", { name: "New incident" }).click();
  const create = page.getByRole("dialog", { name: "New incident" });
  const title = `ATT&CK mapping check ${runId}`;
  await create.getByLabel("Title").fill(title);
  await create.getByRole("button", { name: "Create incident" }).click();
  await expect(page.getByRole("heading", { name: title })).toBeVisible();

  await page.getByLabel("Technique ID").fill("T1110.003");
  await page.getByLabel("Confidence").selectOption("likely");
  await page.getByLabel("Why (optional)").fill("Many accounts from one synthetic source");
  await page.getByRole("button", { name: "Record" }).click();
  const recorded = page.getByRole("listitem").filter({ hasText: "Password Spraying" });
  await expect(recorded).toContainText("likely");
  await expect(page.getByText("ATT&CK T1110.003 recorded (likely)")).toBeVisible();
  await recorded.getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("No techniques recorded.")).toBeVisible();
});
