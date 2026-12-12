import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../lib/auth";
import { LoginPage } from "./LoginPage";

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function renderLogin() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <LoginPage />
      </AuthProvider>
    </MemoryRouter>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("LoginPage", () => {
  it("shows the generic error message from the backend", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(401, { error: "invalid_credentials", message: "Invalid organization, email or password" })));
    renderLogin();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Organization"), "lab");
    await user.type(screen.getByLabelText("Email"), "admin@lab.example.com");
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid organization, email or password");
  });

  it("asks for an MFA code when the backend requires it and sends it", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(json(401, { error: "mfa_required", message: "Multi-factor code required" }))
      .mockResolvedValueOnce(json(401, { error: "mfa_invalid", message: "Invalid multi-factor code" }));
    vi.stubGlobal("fetch", fetchMock);
    renderLogin();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Organization"), "lab");
    await user.type(screen.getByLabelText("Email"), "admin@lab.example.com");
    await user.type(screen.getByLabelText("Password"), "Correct!Passw0rd");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    const codeInput = await screen.findByLabelText(/Authentication code/);
    await user.type(codeInput, "12a3456");
    expect(codeInput).toHaveValue("123456");
    await user.click(screen.getByRole("button", { name: "Verify" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid multi-factor code");
    const body = JSON.parse((fetchMock.mock.calls[1]![1] as RequestInit).body as string);
    expect(body).toEqual({ organization: "lab", email: "admin@lab.example.com", password: "Correct!Passw0rd", totp_code: "123456" });
  });

  it("remembers the organization after a successful sign-in", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(json(200, { access_token: "a", refresh_token: "r".repeat(30), token_type: "bearer", expires_in: 900 }))
        .mockResolvedValueOnce(json(200, { id: "1", organization_id: "o", email: "a@lab.example.com", full_name: "A", mfa_enabled: false, roles: ["admin"], permissions: [] })),
    );
    renderLogin();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Organization"), "My-Lab");
    await user.type(screen.getByLabelText("Email"), "a@lab.example.com");
    await user.type(screen.getByLabelText("Password"), "Correct!Passw0rd");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await vi.waitFor(() => expect(localStorage.getItem("sentinel.last_organization")).toBe("my-lab"));
  });
});
