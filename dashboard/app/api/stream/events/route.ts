import { backendAuthHeaders, CORE_BASE, sessionToken } from "@/app/api/_lib/core";

export const dynamic = "force-dynamic";

export async function GET() {
  if (!sessionToken()) {
    return new Response("not authenticated", { status: 401 });
  }
  const res = await fetch(`${CORE_BASE}/stream/events`, {
    cache: "no-store",
    headers: backendAuthHeaders({ Accept: "text/event-stream" }),
  });
  return new Response(res.body, {
    status: res.status,
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    },
  });
}
