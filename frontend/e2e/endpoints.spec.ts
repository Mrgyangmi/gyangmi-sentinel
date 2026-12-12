import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// Phase 05: enroll an endpoint with a one-time token, see it in the inventory, revoke it;
// send synthetic Zeek and Suricata logs and see them on Network Monitoring.
// The agent calls are made with the same HTTP API the Rust agent uses.
const ORG = process.env.E2E_ORG ?? "gyangmi-lab";
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? "admin@gyangmi.example.com";
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "";
const runId = Date.now().toString(36);

async function signIn(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Organization").fill(ORG);
  await page.getByLabel("Email").fill(ADMIN_EMAIL);
  await page.getByLabel("Password").fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("button", { name: /sign out/i })).toBeVisible();
}

const nav = (page: Page, name: RegExp) => page.getByRole("navigation", { name: "Main" }).getByRole("link", { name }).click();

test.describe.configure({ mode: "serial" });

test("an admin enrolls, inspects and revokes an endpoint", async ({ page }) => {
  test.skip(!ADMIN_PASSWORD, "Set E2E_ADMIN_PASSWORD");
  await signIn(page);
  await nav(page, /Endpoint Inventory/);
  await expect(page.getByRole("heading", { name: "Endpoint Inventory" })).toBeVisible();

  await page.getByRole("tab", { name: "Enrollment tokens" }).click();
  await page.getByRole("button", { name: "Create enrollment token" }).click();
  const dialog = page.getByRole("dialog", { name: "Create enrollment token" });
  await dialog.getByLabel("Name").fill(`e2e ${runId}`);
  await dialog.getByRole("button", { name: "Create" }).click();
  const token = (await page.getByTestId("new-token").textContent())?.trim() ?? "";
  expect(token).toMatch(/^gse_/);
  await expect(page.getByRole("status", { name: "New enrollment token" })).toContainText("gyangmi-agent enroll --server");

  const hostname = `e2e-host-${runId}`;
  const enroll = await page.request.post("/api/v1/agents/enroll", {
    data: { token, hostname, inventory: { os_family: "linux", os_name: "Ubuntu", os_version: "24.04", agent_version: "0.5.0", ip_addresses: ["192.0.2.10"] } },
  });
  expect(enroll.status()).toBe(201);
  const { agent_key: agentKey } = await enroll.json();
  const again = await page.request.post("/api/v1/agents/enroll", { data: { token, hostname: "second-use" } });
  expect(again.status()).toBe(401); // single-use token
  const hb = await page.request.post("/api/v1/agents/heartbeat", {
    headers: { "X-Sentinel-Agent-Key": agentKey },
    data: { metrics: { cpu_percent: 12.5, memory_total_bytes: 8589934592, memory_used_bytes: 4294967296, process_count: 140 } },
  });
  expect(hb.status()).toBe(200);
  await page.getByRole("button", { name: "Done" }).click();
  await page.getByRole("tab", { name: "Endpoints" }).click();
  await page.getByRole("tab", { name: "Enrollment tokens" }).click();
  await expect(page.getByRole("row").filter({ hasText: token.slice(0, 10) })).toContainText("used");

  await page.getByRole("tab", { name: "Endpoints" }).click();
  await page.getByLabel("Search endpoints").fill(hostname);
  const row = page.getByRole("row").filter({ hasText: hostname });
  await expect(row).toContainText("online");
  await expect(row).toContainText("12.5%");
  await row.getByRole("button", { name: hostname }).click();
  const details = page.getByRole("dialog", { name: hostname });
  await expect(details).toContainText("Ubuntu 24.04");
  await expect(details).toContainText("50% of 8.0 GB");
  await details.getByLabel("Reason").fill("e2e test complete");
  await details.getByRole("button", { name: "Revoke…" }).click();
  await details.getByRole("button", { name: "Confirm revoke" }).click();
  await expect(row).toContainText("revoked");
  const after = await page.request.post("/api/v1/agents/heartbeat", { headers: { "X-Sentinel-Agent-Key": agentKey }, data: {} });
  expect(after.status()).toBe(401);

  await page.getByRole("tab", { name: "Agent policy" }).click();
  await expect(page.getByLabel("Log files")).toHaveValue(/linux_auth \//);
});

test("Zeek and Suricata logs appear on Network Monitoring", async ({ page }) => {
  test.skip(!ADMIN_PASSWORD, "Set E2E_ADMIN_PASSWORD");
  await signIn(page);
  for (const [type, file] of [["zeek", "zeek.log"], ["suricata", "suricata_eve.log"]] as const) {
    await nav(page, /Log Explorer/);
    await page.getByRole("tab", { name: "Sources" }).click();
    await page.getByRole("button", { name: "Add log source" }).click();
    const dialog = page.getByRole("dialog", { name: "Add log source" });
    await dialog.getByLabel("Name").fill(`e2e-${type}-${runId}`);
    await dialog.getByLabel("Source type").selectOption(type);
    await dialog.getByRole("button", { name: "Create source" }).click();
    const reveal = page.getByRole("dialog", { name: "Source key created" });
    const key = (await reveal.getByTestId("source-key").textContent())?.trim() ?? "";
    await reveal.getByRole("button", { name: "Done" }).click();
    // Sample lines carry fixed past timestamps; send them as "now" so they fall in the range.
    const path = fileURLToPath(new URL(`../../samples/${file}`, import.meta.url));
    const now = Date.now();
    const events = readFileSync(path, "utf8").split("\n").filter(Boolean).map((line, i) => {
      const record = JSON.parse(line) as Record<string, unknown>;
      const ts = new Date(now - (60 - i) * 1000);
      if (type === "zeek") record.ts = ts.getTime() / 1000;
      else record.timestamp = ts.toISOString();
      return { message: JSON.stringify(record), labels: { synthetic: "true" } };
    });
    const resp = await page.request.post("/api/v1/events/ingest", { headers: { "X-Sentinel-Source-Key": key }, data: { events } });
    expect(resp.status()).toBe(202);
    expect((await resp.json()).failed).toBe(0);
  }

  await nav(page, /Network Monitoring/);
  await page.getByRole("combobox", { name: "Time range" }).selectOption("1h");
  await expect(page.getByRole("region", { name: "IDS signatures" })).toContainText("GYANGMI LAB");
  await expect(page.getByRole("region", { name: "Events by sensor log" })).toContainText("zeek");
  await expect(page.getByRole("region", { name: "Events by sensor log" })).toContainText("suricata");
  await expect(page.getByRole("region", { name: "Top DNS names queried" }).getByRole("listitem").first()).toBeVisible();
});
