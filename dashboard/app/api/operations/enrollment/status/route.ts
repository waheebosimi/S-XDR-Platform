import { NextRequest, NextResponse } from "next/server";

function coreBase() {
  return process.env.SXDR_CORE_BASE || process.env.NEXT_PUBLIC_SXDR_CORE_BASE || "http://127.0.0.1:8000";
}

export async function GET(req: NextRequest) {
  const src = new URL(req.url);
  const agent = src.searchParams.get("agent") || src.searchParams.get("name") || "";
  const period = src.searchParams.get("period") || "7d";

  const qs = new URLSearchParams();
  if (agent) {
    qs.set("agent", agent);
    qs.set("name", agent);
  }
  qs.set("period", period);

  const res = await fetch(`${coreBase()}/operations/enrollment/status?${qs.toString()}`, { cache: "no-store" });
  const text = await res.text();

  return new NextResponse(text, {
    status: res.status,
    headers: { "content-type": res.headers.get("content-type") || "application/json" },
  });
}
