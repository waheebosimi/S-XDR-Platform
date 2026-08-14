import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

const CORE =
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  process.env.NEXT_PUBLIC_SXDR_API_BASE ||
  "http://127.0.0.1:8000";

function url(req: Request, parts: string[]) {
  const qs = new URL(req.url).search;
  return `${CORE.replace(/\/$/, "")}/operations/active-response/${parts.join("/")}${qs}`;
}

async function forward(req: Request, parts: string[], method: "GET" | "POST") {
  if (!sessionToken()) {
    return Response.json({ ok: false, message: "not authenticated" }, { status: 401 });
  }
  const init: RequestInit = { method, cache: "no-store", headers: backendAuthHeaders() };
  if (method !== "GET") {
    const text = await req.text();
    init.body = text || "{}";
    init.headers = backendAuthHeaders({ "Content-Type": "application/json" });
  }
  const res = await fetch(url(req, parts), init);
  const text = await res.text();
  return new Response(text, {
    status: res.status,
    headers: { "Content-Type": res.headers.get("Content-Type") || "application/json" },
  });
}

export async function GET(req: Request, { params }: { params: { path: string[] } }) {
  return forward(req, params.path || [], "GET");
}

export async function POST(req: Request, { params }: { params: { path: string[] } }) {
  return forward(req, params.path || [], "POST");
}
