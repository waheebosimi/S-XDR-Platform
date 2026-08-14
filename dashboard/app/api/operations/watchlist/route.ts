const CORE =
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  process.env.NEXT_PUBLIC_SXDR_API_BASE ||
  "http://127.0.0.1:8000";

function coreUrl(path: string, req?: Request) {
  const base = CORE.replace(/\/$/, "");
  const qs = req ? new URL(req.url).search : "";
  return `${base}${path}${qs}`;
}

function sessionToken(req: Request) {
  const raw = req.headers.get("cookie") || "";
  const match = raw.match(/(?:^|;\s*)sxdr_session=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}

function authHeaders(req: Request, init?: HeadersInit) {
  const headers = new Headers(init);
  const token = sessionToken(req);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return headers;
}

async function forward(path: string, req: Request, method: "GET" | "POST") {
  const token = sessionToken(req);
  if (!token) {
    return new Response(JSON.stringify({ ok: false, message: "not authenticated" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  const init: RequestInit = { method, cache: "no-store", headers: authHeaders(req) };
  if (method !== "GET") {
    const text = await req.text();
    init.body = text || "{}";
    init.headers = authHeaders(req, { "Content-Type": "application/json" });
  }
  const res = await fetch(coreUrl(path, method === "GET" ? req : undefined), init);
  const text = await res.text();
  return new Response(text, {
    status: res.status,
    headers: { "Content-Type": res.headers.get("Content-Type") || "application/json" },
  });
}

export async function GET(req: Request) {
  return forward("/operations/watchlist", req, "GET");
}

export async function POST(req: Request) {
  return forward("/operations/watchlist", req, "POST");
}
