import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

// Credentials of the admin created with `python -m app.cli bootstrap`.
const ORG = process.env.E2E_ORG ?? "gyangmi-lab";
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? "admin@gyangmi.example.com";
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "";

const analystEmail = `e2e-analyst-${Date.now()}@gyangmi.example.com`;
const analystPassword = "E2e!Analyst-Passw0rd";

async function signIn(page: Page, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("Organization").fill(ORG);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

test.describe.configure({ mode: "serial" });

test.beforeAll(() => {
  if (!ADMIN_PASSWORD) throw new Error("Set E2E_ADMIN_PASSWORD to the bootstrap admin password");
});

test("rejects wrong credentials", async ({ page }) => {
  await signIn(page, ADMIN_EMAIL, "Wrong!Passw0rd-123");
  await expect(page.getByRole("alert")).toContainText("Invalid organization, email or password");
});

test("admin creates an analyst user", async ({ page }) => {
  await signIn(page, ADMIN_EMAIL, ADMIN_PASSWORD);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /User Management/ }).click();
  await expect(page.getByRole("heading", { name: "User Management" })).toBeVisible();

  await page.getByRole("button", { name: "New user" }).click();
  const dialog = page.getByRole("dialog", { name: "Create user" });
  await dialog.getByLabel("Full name").fill("E2E Analyst");
  await dialog.getByLabel("Email").fill(analystEmail);
  await dialog.getByLabel("Initial password").fill(analystPassword);
  await dialog.getByRole("checkbox", { name: /^viewer/ }).uncheck();
  await dialog.getByRole("checkbox", { name: /^analyst/ }).check();
  await dialog.getByRole("button", { name: "Create user" }).click();
  await expect(dialog).toBeHidden();

  await page.getByLabel("Search users").fill(analystEmail);
  const row = page.getByRole("row", { name: new RegExp(analystEmail) });
  await expect(row).toContainText("analyst");
  await expect(row).toContainText("Active");

  await page.getByRole("tab", { name: "Audit log" }).click();
  await expect(page.getByText("user.create").first()).toBeVisible();
});

test("all modules are implemented; none shows a planned placeholder", async ({ page }) => {
  await signIn(page, ADMIN_EMAIL, ADMIN_PASSWORD);
  const main = page.getByRole("navigation", { name: "Main" });
  for (const [link, heading] of [[/Response Workflows/, "Response Workflows"], [/Reports/, "Reports"]] as const) {
    await main.getByRole("link", { name: link }).click();
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
    await expect(page.getByText(/Planned for Phase/)).toHaveCount(0);
  }
});

test("MFA setup shows a locally rendered QR code and the manual key", async ({ page }) => {
  await signIn(page, ADMIN_EMAIL, ADMIN_PASSWORD);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /System Settings/ }).click();
  await page.getByRole("button", { name: "Set up authenticator app" }).click();
  await expect(page.getByRole("img", { name: "MFA setup QR code" }).locator("svg")).toBeVisible();
  await expect(page.getByTestId("mfa-secret")).toHaveText(/^[A-Z2-7]{16,}$/);
});

test("analyst cannot reach user management", async ({ page }) => {
  await signIn(page, analystEmail, analystPassword);
  // Analysts land on the first module they can use.
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
  await expect(page.getByRole("link", { name: /User Management/ })).toHaveCount(0);
  await page.goto("/users");
  await expect(page.getByText("Restoring session…").or(page.getByText("Access denied"))).toBeVisible();
  await expect(page.getByText("Access denied")).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
});
