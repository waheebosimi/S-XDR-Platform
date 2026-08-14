import { NextRequest, NextResponse } from "next/server";

function coreBase() {
  return process.env.SXDR_CORE_BASE || process.env.NEXT_PUBLIC_SXDR_CORE_BASE || "http://127.0.0.1:8000";
}

export async function GET(req: NextRequest, ctx: { params: { id: string } }) {
  const src = new URL(req.url);
  const coreUrl = new URL(`${coreBase()}/operations/cases/${encodeURIComponent(ctx.params.id)}/timeline`);
  src.searchParams.forEach((value, key) => coreUrl.searchParams.set(key, value));
  const res = await fetch(coreUrl.toString(), { cache: "no-store" });
  const text = await res.text();
  return new NextResponse(text, {
    status: res.status,
    headers: { "content-type": res.headers.get("content-type") || "application/json" },
  });
}
