import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, apiRequest, tokens } from "./api";

function json(status: number, body: unknown): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const pair = (n: number) => ({
  access_token: `access-${n}`,
  refresh_token: `refresh-${n}-xxxxxxxxxxxxxxxxxxxx`,
  token_type: "bearer",
  expires_in: 900,
});

afterEach(() => {
  vi.unstubAllGlobals();
  tokens.clear();
});

describe("apiRequest", () => {
  it("sends the bearer token and builds query strings without empty values", async () => {
    tokens.set(pair(1));
    const fetchMock = vi.fn().mockResolvedValue(json(200, { ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    await apiRequest("/users", { query: { page: 2, search: "", role: undefined, is_active: false } });

    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("/api/v1/users?page=2&is_active=false");
    expect((init as RequestInit).headers).toMatchObject({ Authorization: "Bearer access-1" });
  });

  it("refreshes once on 401 and retries with the new token", async () => {
    tokens.set(pair(1));
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(json(401, { error: "unauthorized", message: "expired" }))
      .mockResolvedValueOnce(json(200, pair(2)))
      .mockResolvedValueOnce(json(200, { email: "a@example.com" }));
    vi.stubGlobal("fetch", fetchMock);

    const result = await apiRequest<{ email: string }>("/auth/me");

    expect(result.email).toBe("a@example.com");
    expect(fetchMock.mock.calls[1]![0]).toBe("/api/v1/auth/refresh");
    expect((fetchMock.mock.calls[2]![1] as RequestInit).headers).toMatchObject({
      Authorization: "Bearer access-2",
    });
    expect(tokens.access).toBe("access-2");
  });

  it("clears tokens when the refresh token is rejected", async () => {
    tokens.set(pair(1));
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(json(401, { error: "unauthorized", message: "expired" }))
        .mockResolvedValueOnce(json(401, { error: "unauthorized", message: "invalid" })),
    );

    await expect(apiRequest("/auth/me")).rejects.toBeInstanceOf(ApiError);
    expect(tokens.access).toBeNull();
    expect(tokens.hasRefresh()).toBe(false);
  });

  it("exposes the backend error code", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(403, { error: "forbidden", message: "Missing permission: users:write" })));
    await expect(apiRequest("/users", { method: "POST", body: {} })).rejects.toMatchObject({
      status: 403,
      code: "forbidden",
      message: "Missing permission: users:write",
    });
  });
});
