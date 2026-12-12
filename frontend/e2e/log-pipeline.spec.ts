import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

// Exercises the real Phase 02 pipeline: UI -> FastAPI -> PostgreSQL + Elasticsearch.
// The events sent here are synthetic test events and are labelled as such.
const ORG = process.env.E2E_ORG ?? "gyangmi-lab";
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? "admin@gyangmi.example.com";
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "";

const runId = Date.now().toString(36);
const sourceName = `e2e-auth-${runId}`;
const host = `e2e-host-${runId}`;

async function signIn(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Organization").fill(ORG);
  await page.getByLabel("Email").fill(ADMIN_EMAIL);
  await page.getByLabel("Password").fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("button", { name: /sign out/i })).toBeVisible();
}

/** RFC 3164 timestamp for "now" in UTC, like a syslog line written by sshd. */
function syslogNow(offsetSeconds: number): string {
  const d = new Date(Date.now() - offsetSeconds * 1000);
  const month = d.toLocaleString("en-US", { month: "short", timeZone: "UTC" });
  const day = String(d.getUTCDate()).padStart(2, " ");
  const time = d.toISOString().slice(11, 19);
  return `${month} ${day} ${time}`;
}

test.describe.configure({ mode: "serial" });

test.beforeAll(() => {
  if (!ADMIN_PASSWORD) throw new Error("Set E2E_ADMIN_PASSWORD to the bootstrap admin password");
});

test("admin creates a source, ships events and finds them", async ({ page }) => {
  await signIn(page);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /Log Explorer/ }).click();
  await page.getByRole("tab", { name: "Sources" }).click();

  await page.getByRole("button", { name: "Add log source" }).click();
  const dialog = page.getByRole("dialog", { name: "Add log source" });
  await dialog.getByLabel("Name").fill(sourceName);
  await dialog.getByLabel("Source type").selectOption("linux_auth");
  await dialog.getByRole("button", { name: "Create source" }).click();

  const reveal = page.getByRole("dialog", { name: "Source key created" });
  const key = (await reveal.getByTestId("source-key").textContent())?.trim() ?? "";
  expect(key).toMatch(/^gsk_/);
  await reveal.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("row", { name: new RegExp(sourceName) })).toContainText("Active");

  // Ship 3 failed logins and one success, plus one line that is not a linux_auth record.
  const lines = [
    `${syslogNow(40)} ${host} sshd[901]: Failed password for invalid user admin from 203.0.113.77 port 40100 ssh2`,
    `${syslogNow(30)} ${host} sshd[902]: Failed password for invalid user admin from 203.0.113.77 port 40101 ssh2`,
    `${syslogNow(20)} ${host} sshd[903]: Failed password for root from 203.0.113.77 port 40102 ssh2`,
    `${syslogNow(10)} ${host} sshd[904]: Accepted publickey for alice from 192.0.2.10 port 50122 ssh2: ED25519 SHA256:abc`,
    "this line is not a syslog record",
  ];
  const events = lines.map((message) => ({ message, labels: { synthetic: "true" } }));
  const response = await page.request.post("/api/v1/events/ingest", {
    headers: { "X-Sentinel-Source-Key": key },
    data: { events },
  });
  expect(response.status()).toBe(202);
  expect(await response.json()).toMatchObject({ accepted: 4, failed: 1, duplicates: 0 });

  // Sending the same batch again must not create duplicates.
  const again = await page.request.post("/api/v1/events/ingest", {
    headers: { "X-Sentinel-Source-Key": key },
    data: { events },
  });
  expect(await again.json()).toMatchObject({ accepted: 0, duplicates: 4 });

  // Search tab: filter by the unique host and the failure outcome.
  await page.getByRole("tab", { name: "Search" }).click();
  await page.getByLabel("Host").fill(host);
  await page.getByLabel("Outcome").selectOption("failure");
  await page.getByRole("button", { name: "Search" }).click();
  const results = page.getByRole("row").filter({ hasText: "203.0.113.77" });
  await expect(results).toHaveCount(3);
  await expect(results.first()).toContainText("synthetic");

  // Event details show the normalized fields and the raw hash.
  await results.first().click();
  const drawer = page.getByRole("dialog", { name: "Event details" });
  await expect(drawer).toContainText(host);
  await expect(drawer).toContainText("Raw SHA-256");
  await drawer.getByRole("button", { name: "Close" }).click();

  // The rejected line is kept as an ingestion failure, not silently dropped.
  await page.getByRole("tab", { name: "Ingestion failures" }).click();
  await expect(page.getByText("this line is not a syslog record").first()).toBeVisible();

  // The source counter and the batch hash chain are up to date.
  await page.getByRole("tab", { name: "Sources" }).click();
  const row = page
    .getByRole("row", { name: new RegExp(sourceName) })
    .filter({ has: page.getByRole("button", { name: "Verify" }) });
  await expect(row.getByRole("cell").nth(2)).toHaveText("4");
  await row.getByRole("button", { name: "Verify" }).click();
  await expect(row).toContainText(/Hash chain verified \(2 batches\)/);
});

test("security events overview shows the shipped events", async ({ page }) => {
  await signIn(page);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /Security Events/ }).click();
  await expect(page.getByRole("heading", { name: "Security Events" })).toBeVisible();
  await page.getByRole("button", { name: /203\.0\.113\.77/ }).first().click();
  await expect(page.getByRole("button", { name: /source_ip: 203\.0\.113\.77/ })).toBeVisible();
});
