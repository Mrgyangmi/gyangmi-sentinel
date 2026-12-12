import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

// Phase 06: threat indicator -> matching event -> indicator alert -> incident with notes,
// hashed evidence and a resolution. Needs the backend and the detection worker.
// Events and indicators are synthetic test data from documentation IP ranges.
const ORG = process.env.E2E_ORG ?? "gyangmi-lab";
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? "admin@gyangmi.example.com";
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "";

const runId = Date.now().toString(36);
// TEST-NET-3 with a per-run last octet (the alerts suite uses other offsets in the same ranges).
const indicatorIp = `203.0.113.${(Math.floor(Date.now() / 1000) % 30) + 220}`;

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

test("an indicator match becomes an incident with evidence and a resolution", async ({ page }) => {
  test.setTimeout(150_000);
  await signIn(page);

  // 1. Add a confirmed indicator (it may exist from an earlier run on the same address).
  await nav(page, /Threat Intelligence/).click();
  await page.getByRole("button", { name: "Add indicator" }).click();
  const add = page.getByRole("dialog", { name: "Add indicator" });
  await add.getByLabel("Value").fill(indicatorIp);
  await add.getByLabel("Confidence").fill("90");
  await add.getByLabel("Category").selectOption("scanner");
  await add.getByLabel("Status").selectOption("confirmed");
  await add.getByLabel("Description").fill(`e2e ${runId} (synthetic)`);
  await add.getByRole("button", { name: "Add indicator" }).click();
  await expect(async () => {
    if (await add.isVisible()) {
      await expect(add).toContainText("already added manually", { timeout: 500 });
      await add.getByRole("button", { name: "Cancel" }).click();
    }
  }).toPass({ timeout: 5_000 });
  await page.getByLabel("Search indicators").fill(indicatorIp);
  await expect(page.getByText(indicatorIp, { exact: true })).toBeVisible();

  // 2. Send one event that contains the indicator.
  await nav(page, /Log Explorer/).click();
  await page.getByRole("tab", { name: "Sources" }).click();
  await page.getByRole("button", { name: "Add log source" }).click();
  const dialog = page.getByRole("dialog", { name: "Add log source" });
  await dialog.getByLabel("Name").fill(`e2e-intel-${runId}`);
  await dialog.getByRole("button", { name: "Create source" }).click();
  const reveal = page.getByRole("dialog", { name: "Source key created" });
  const key = (await reveal.getByTestId("source-key").textContent())?.trim() ?? "";
  await reveal.getByRole("button", { name: "Done" }).click();
  const now = new Date();
  const month = now.toLocaleString("en-US", { month: "short", timeZone: "UTC" });
  const stamp = `${month} ${String(now.getUTCDate()).padStart(2, " ")} ${now.toISOString().slice(11, 19)}`;
  const resp = await page.request.post("/api/v1/events/ingest", {
    headers: { "X-Sentinel-Source-Key": key },
    data: { events: [{ message: `${stamp} e2e-intel-${runId} sshd[9]: Failed password for admin from ${indicatorIp} port 51515 ssh2`,
                       timestamp: now.toISOString(), labels: { synthetic: "true" } }] },
  });
  expect(resp.status()).toBe(202);

  // 3. The built-in indicator rule raises an alert (the worker runs on an interval).
  await nav(page, /Alerts Center/).click();
  await expect(page.getByRole("heading", { name: "Alerts Center" })).toBeVisible();
  await page.getByLabel("Status", { exact: true }).selectOption("all");
  const title = `Threat intelligence indicator observed: ${indicatorIp}`;
  await expect(async () => {
    await page.getByLabel("Search alerts").fill("");
    await page.getByLabel("Search alerts").fill(indicatorIp);
    await expect(page.getByRole("button", { name: title }).first()).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 100_000, intervals: [4_000] });
  await page.getByRole("button", { name: title }).first().click();
  const drawer = page.getByRole("dialog", { name: "Alert details" });
  await expect(drawer).toContainText("confidence 90, confirmed");

  // 4. Create an incident from the alert.
  await drawer.getByRole("button", { name: "Create incident from alert" }).click();
  const create = page.getByRole("dialog", { name: "New incident" });
  await expect(create.getByLabel("Title")).toHaveValue(title);
  await create.getByLabel("Classification").selectOption("reconnaissance");
  await create.getByLabel("Description").fill(`Created by the e2e suite (${runId}).`);
  await create.getByRole("button", { name: "Create incident" }).click();
  await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]+$/);
  await expect(page.getByRole("heading", { name: title })).toBeVisible();
  await expect(page.getByText(/^INC-\d{4}$/)).toBeVisible();
  await expect(page.getByRole("link", { name: title })).toBeVisible(); // linked alert

  // 5. Note, evidence upload and verification.
  await page.getByRole("textbox", { name: "Note" }).fill(`Scanner traffic confirmed in lab (${runId}).`);
  await page.getByRole("button", { name: "Add note" }).click();
  await expect(page.getByText(`Scanner traffic confirmed in lab (${runId}).`)).toBeVisible();

  await page.getByLabel("Description for the next item").fill("Firewall log excerpt");
  await page.getByLabel("Upload evidence file").setInputFiles({
    name: `fw-${runId}.log`, mimeType: "text/plain", buffer: Buffer.from(`synthetic firewall log ${runId}\n`),
  });
  const evidence = page.getByRole("listitem").filter({ hasText: `fw-${runId}.log` });
  await expect(evidence).toContainText("SHA-256");
  await evidence.getByRole("button", { name: "Verify" }).click();
  await expect(evidence).toContainText("Verified: the stored content matches its SHA-256.");
  await evidence.getByRole("button", { name: /Custody/ }).click();
  await expect(evidence.getByRole("row").filter({ hasText: "verified" })).toBeVisible();

  // 6. Workflow: a resolution summary is required.
  await page.getByRole("button", { name: "Start investigating" }).click();
  await expect(page.getByText("investigating", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "Resolve…" }).click();
  await page.getByRole("textbox", { name: "Resolution summary" }).fill("Lab scanner traffic; indicator source blocked; no successful login.");
  await page.getByRole("button", { name: "Resolve incident" }).click();
  await expect(page.getByText("Lab scanner traffic; indicator source blocked; no successful login.").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Close" })).toBeVisible();
  await expect(page.getByText(/Status: investigating → resolved/)).toBeVisible();

  // 7. The indicator records the hit.
  await nav(page, /Threat Intelligence/).click();
  await page.getByLabel("Search indicators").fill(indicatorIp);
  await expect(page.getByRole("row").filter({ hasText: indicatorIp }).filter({ hasText: "×" })).toBeVisible();
});

test("the incident list filters, and the API refuses unauthenticated changes", async ({ page }) => {
  await signIn(page);
  await nav(page, /Incident Center/).click();
  // Pages load on demand: wait for this page before using its filters.
  await expect(page.getByRole("heading", { name: "Incident Center" })).toBeVisible();
  await page.getByLabel("Status", { exact: true }).selectOption("resolved");
  await page.getByLabel("Search incidents").fill(indicatorIp);
  await expect(page.getByRole("button", { name: `Threat intelligence indicator observed: ${indicatorIp}` }).first()).toBeVisible();
  // Authorization is enforced by the backend, not only by hiding buttons.
  const anon = await page.request.post("/api/v1/incidents", { data: { title: "no auth" } });
  expect(anon.status()).toBe(401);
});
