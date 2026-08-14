import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

const CORE =
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  process.env.NEXT_PUBLIC_SXDR_API_BASE ||
  "http://127.0.0.1:8000";

export async function POST(req: Request, { params }: { params: { id: string } }) {
  if (!sessionToken()) return Response.json({ ok: false, message: "not authenticated" }, { status: 401 });
  const body = await req.text();
  const res = await fetch(`${CORE.replace(/\/$/, "")}/operations/watchlist/${encodeURIComponent(params.id)}/verify`, {
    method: "POST",
    cache: "no-store",
    headers: backendAuthHeaders({ "Content-Type": "application/json" }),
    body: body || "{}",
  });
  const text = await res.text();
  return new Response(text, { status: res.status, headers: { "Content-Type": res.headers.get("Content-Type") || "application/json" } });
}
