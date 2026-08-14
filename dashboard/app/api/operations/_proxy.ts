const BACKEND = process.env.SXDR_API_URL || process.env.NEXT_PUBLIC_API_BASE || "http://localhost:8000";

type CacheEntry = { at: number; status: number; contentType: string; text: string };
const g = globalThis as any;
const store: Map<string, CacheEntry> = g.__sxdrOpsCache || new Map<string, CacheEntry>();
g.__sxdrOpsCache = store;

function ttlFor(path: string) {
  if (path.includes("/operations/alerts") || path.includes("/operations/search")) return 2500;
  if (path.includes("/operations/overview") || path.includes("/operations/reports")) return 6000;
  return 3500;
}

function sessionToken(req?: Request) {
  const raw = req?.headers.get("cookie") || "";
  const match = raw.match(/(?:^|;\s*)sxdr_session=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}

function authHeaders(req?: Request, init?: HeadersInit) {
  const headers = new Headers(init);
  const token = sessionToken(req);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return headers;
}

export async function proxyGet(path: string, req?: Request) {
  const token = sessionToken(req);
  if (!token) {
    return new Response(JSON.stringify({ ok: false, message: "not authenticated" }), {
      status: 401,
      headers: { "content-type": "application/json" },
    });
  }
  const url = new URL(req?.url || "http://localhost");
  const qs = url.search || "";
  const key = `${path}${qs}`;
  const now = Date.now();
  const hit = store.get(key);
  if (hit && now - hit.at < ttlFor(path)) {
    return new Response(hit.text, { status: hit.status, headers: { "content-type": hit.contentType, "x-sxdr-cache": "hit" } });
  }
  const r = await fetch(`${BACKEND}${path}${qs}`, { cache: "no-store", headers: authHeaders(req) });
  const text = await r.text();
  const contentType = r.headers.get("content-type") || "application/json";
  if (r.ok) store.set(key, { at: now, status: r.status, contentType, text });
  return new Response(text, { status: r.status, headers: { "content-type": contentType, "x-sxdr-cache": "miss" } });
}

export async function proxyPost(path: string, req: Request) {
  const token = sessionToken(req);
  if (!token) {
    return new Response(JSON.stringify({ ok: false, message: "not authenticated" }), {
      status: 401,
      headers: { "content-type": "application/json" },
    });
  }
  const body = await req.text();
  const r = await fetch(`${BACKEND}${path}`, { method: "POST", headers: authHeaders(req, { "content-type": "application/json" }), body, cache: "no-store" });
  const text = await r.text();
  // invalidate operations cache after any response action
  for (const key of Array.from(store.keys())) if (key.startsWith("/operations/")) store.delete(key);
  return new Response(text, { status: r.status, headers: { "content-type": r.headers.get("content-type") || "application/json" } });
}
