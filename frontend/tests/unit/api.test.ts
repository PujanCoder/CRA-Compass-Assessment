import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, ORG_STORAGE_KEY, api, apiFetch, errorMessage, getActiveOrgId } from "@/lib/api";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("apiFetch", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("serialises query parameters and drops empty values", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    await api.get("/api/v1/products", { page: 2, page_size: 25, q: "", product_id: undefined });

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/products?page=2&page_size=25");
    expect(init.credentials).toBe("include");
  });

  it("sends the CSRF header on unsafe methods only", async () => {
    document.cookie = "cra_csrf=token-123";
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    await api.post("/api/v1/products", { name: "Widget" });
    await api.get("/api/v1/products");

    const postHeaders = fetchMock.mock.calls[0][1].headers as Record<string, string>;
    const getHeaders = fetchMock.mock.calls[1][1].headers as Record<string, string>;
    expect(postHeaders["X-CSRF-Token"]).toBe("token-123");
    expect(getHeaders["X-CSRF-Token"]).toBeUndefined();
    expect(postHeaders["Content-Type"]).toBe("application/json");
  });

  it("attaches the selected organisation as a header", async () => {
    window.localStorage.setItem(ORG_STORAGE_KEY, "org-42");
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    expect(getActiveOrgId()).toBe("org-42");
    await api.get("/api/v1/products");

    const headers = fetchMock.mock.calls[0][1].headers as Record<string, string>;
    expect(headers["X-Org-Id"]).toBe("org-42");
  });

  it("maps API errors to ApiError with code and details", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse({ error: { code: "forbidden", message: "Not allowed", details: [{ message: "role" }] } }, 403),
      ),
    );

    await expect(api.get("/api/v1/products")).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
      code: "forbidden",
      message: "Not allowed",
    });

    const error = new ApiError(403, "forbidden", "Not allowed", [{ message: "role missing" }]);
    expect(errorMessage(error)).toBe("Not allowed: role missing");
  });

  it("returns a blob for binary responses", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response(new Blob(["%PDF-1.7"]), { status: 200, headers: { "content-type": "application/pdf" } })),
    );

    const blob = await api.post<Blob>("/api/v1/reports/1/export", undefined, { format: "pdf" });
    expect(blob).toBeInstanceOf(Blob);
  });

  it("does not treat a 401 from the session probe as a session expiry", async () => {
    const dispatch = vi.spyOn(window, "dispatchEvent");
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ error: { message: "Not authenticated" } }, 401)));

    await expect(api.get("/api/v1/auth/me")).rejects.toBeInstanceOf(ApiError);
    expect(dispatch).not.toHaveBeenCalledWith(expect.objectContaining({ type: "cra:unauthorized" }));
  });

  it("signals session expiry for other endpoints", async () => {
    const listener = vi.fn();
    window.addEventListener("cra:unauthorized", listener);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ error: { message: "Not authenticated" } }, 401)));

    await expect(api.get("/api/v1/products")).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalled();

    window.removeEventListener("cra:unauthorized", listener);
  });
});
