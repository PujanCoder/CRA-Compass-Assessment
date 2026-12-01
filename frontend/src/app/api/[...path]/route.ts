import type { NextRequest } from "next/server";

/**
 * Runtime proxy to the FastAPI backend.
 *
 * Next.js serialises `rewrites()` destinations at build time, which would bake
 * BACKEND_URL into the image. A catch-all route handler reads the variable per
 * request instead, so the same build works in development, in Docker Compose
 * and behind a reverse proxy.
 */
export const dynamic = "force-dynamic";

function backendBase(): string {
  return (process.env.BACKEND_URL ?? "http://127.0.0.1:8000").replace(/\/+$/, "");
}

type Context = { params: Promise<{ path: string[] }> };

async function proxy(request: NextRequest, context: Context): Promise<Response> {
  const { path } = await context.params;
  const search = request.nextUrl.search;
  const target = `${backendBase()}/api/${path.join("/")}${search}`;

  const headers = new Headers(request.headers);
  for (const header of ["host", "connection", "content-length", "accept-encoding"]) {
    headers.delete(header);
  }

  const init: RequestInit = {
    method: request.method,
    headers,
    redirect: "manual",
    cache: "no-store",
  };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = await request.arrayBuffer();
  }

  let upstream: Response;
  try {
    upstream = await fetch(target, init);
  } catch {
    return Response.json(
      { error: { code: "backend_unavailable", message: "The API is not reachable." } },
      { status: 502 },
    );
  }

  const outHeaders = new Headers();
  upstream.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower === "set-cookie" || lower === "content-encoding" || lower === "content-length" || lower === "transfer-encoding") {
      return;
    }
    outHeaders.set(key, value);
  });
  const cookieHeaders = (upstream.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie?.() ?? [];
  for (const cookie of cookieHeaders) {
    outHeaders.append("set-cookie", cookie);
  }

  return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
}

export {
  proxy as GET,
  proxy as POST,
  proxy as PUT,
  proxy as PATCH,
  proxy as DELETE,
  proxy as OPTIONS,
  proxy as HEAD,
};
