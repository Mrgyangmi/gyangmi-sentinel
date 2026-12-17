import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

// Phase 08: playbook with an approval step (separation of duties: an analyst requests, an admin
// approves), a manual task, and PDF/CSV reports. Incident data is synthetic test data.
const ORG = process.env.E2E_ORG ?? "gyangmi-lab";
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? "admin@gyangmi.example.com";
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "";

const runId = Date.now().toString(36);
const analystEmail = `e2e-responder-${runId}@gyangmi.example.com`;
const analystPassword = "E2e!Responder-Passw0rd";
const playbookName = `E2E containment ${runId}`;
const incidentTitle = `E2E response drill ${runId}`;

async function signIn(page: Page, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("Organization").fill(ORG);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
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

test("admin creates a responder and a playbook with an approval step", async ({ page }) => {
  await signIn(page, ADMIN_EMAIL, ADMIN_PASSWORD);
  await nav(page, /User Management/).click();
  await page.getByRole("button", { name: "New user" }).click();
  const user = page.getByRole("dialog", { name: "Create user" });
  await user.getByLabel("Full name").fill("E2E Responder");
  await user.getByLabel("Email").fill(analystEmail);
  await user.getByLabel("Initial password").fill(analystPassword);
  await user.getByRole("checkbox", { name: /^viewer/ }).uncheck();
  await user.getByRole("checkbox", { name: /^analyst/ }).check();
  await user.getByRole("button", { name: "Create user" }).click();
  await expect(user).toBeHidden();

  await nav(page, /Response Workflows/).click();
  await expect(page.getByRole("heading", { name: "Response Workflows" })).toBeVisible();
  await expect(page.getByText(/never isolates hosts/).first()).toBeVisible();
  await page.getByRole("tab", { name: "playbooks" }).click();
  await page.getByRole("button", { name: "New playbook" }).click();
  const editor = page.getByRole("dialog", { name: "New playbook" });
  await editor.getByLabel("Name", { exact: true }).fill(playbookName);
  await editor.getByLabel("Add step").selectOption("manual_task");
  await editor.getByRole("button", { name: "Add", exact: true }).click();
  const step2 = editor.getByRole("listitem", { name: "Step 2" });
  await step2.getByLabel("Step name").fill("Isolate the host in the EDR console");
  await step2.getByLabel("Instructions for the person doing it").fill("Isolate the host named in the incident.");
  await step2.getByLabel("Kind").selectOption("isolate_host");
  await expect(step2.getByText("needs approval", { exact: true })).toBeVisible();
  await editor.getByRole("button", { name: "Save playbook" }).click();
  await expect(editor).toBeHidden();
  await expect(page.getByRole("heading", { name: playbookName })).toBeVisible();
});

test("an analyst requests the run and cannot approve it", async ({ page }) => {
  await signIn(page, analystEmail, analystPassword);
  await nav(page, /Incident Center/).click();
  await page.getByRole("button", { name: "New incident" }).click();
  const create = page.getByRole("dialog", { name: "New incident" });
  await create.getByLabel("Title").fill(incidentTitle);
  await create.getByLabel("Description").fill(`Synthetic incident for the response e2e test (${runId}).`);
  await create.getByRole("button", { name: "Create incident" }).click();
  await expect(page.getByRole("heading", { name: incidentTitle })).toBeVisible();

  await page.getByRole("combobox", { name: "Playbook", exact: true }).selectOption({ label: playbookName });
  await page.getByLabel("Justification").fill("Contain the drill host");
  await page.getByRole("button", { name: "Run playbook" }).click();
  await expect(page.getByText(/Waiting for approval of “Isolate the host in the EDR console”/)).toBeVisible();
  await expect(page.getByText(/nobody can approve their own request/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve step" })).toHaveCount(0);
});

test("an admin approves, the manual task is recorded and the run completes", async ({ page }) => {
  await signIn(page, ADMIN_EMAIL, ADMIN_PASSWORD);
  await expect(page.getByText("Steps awaiting approval")).toBeVisible(); // Overview card
  await nav(page, /Response Workflows/).click();
  await page.getByLabel("Run status").selectOption("awaiting_approval");
  await page.getByRole("row", { name: new RegExp(incidentTitle) }).click();
  const runDialog = page.getByRole("dialog", { name: "Playbook run" });
  await runDialog.getByLabel("Decision reason (required)").fill("Drill host may be isolated");
  await runDialog.getByRole("button", { name: "Approve step" }).click();
  await expect(runDialog.getByText("waiting manual").first()).toBeVisible();
  await runDialog.getByLabel("What was done (required)").fill("Isolated in the lab EDR console (drill)");
  await runDialog.getByRole("button", { name: "Mark task done" }).click();
  await expect(runDialog.getByText("completed", { exact: true })).toBeVisible();
  await expect(runDialog.getByText(/Decision by .*Drill host may be isolated/)).toBeVisible();
  await expect(runDialog.getByText(/Done by .*Isolated in the lab EDR console/)).toBeVisible();
});

test("reports are generated, listed with a hash and downloaded", async ({ page }) => {
  await signIn(page, ADMIN_EMAIL, ADMIN_PASSWORD);
  await nav(page, /Reports/).click();
  await expect(page.getByRole("heading", { name: "Reports" })).toBeVisible();
  await page.getByRole("combobox", { name: "Report", exact: true }).selectOption("compliance");
  await expect(page.getByText(/not an audit result and not a certification/)).toBeVisible();
  await page.getByRole("combobox", { name: "Report", exact: true }).selectOption("response");
  await page.getByLabel("Format").selectOption("csv");
  await page.getByRole("button", { name: "Generate" }).click();
  const row = page.getByRole("row", { name: /Response activity/ }).filter({ hasText: "CSV" }).first();
  await expect(row).toContainText("SHA-256");
  const download = page.waitForEvent("download");
  await row.getByRole("button", { name: /Download/ }).click();
  expect((await download).suggestedFilename()).toMatch(/\.csv$/);

  await page.getByLabel("Format").selectOption("pdf");
  await page.getByRole("button", { name: "Generate" }).click();
  await expect(page.getByRole("row", { name: /Response activity/ }).filter({ hasText: "PDF" }).first()).toBeVisible();
});
