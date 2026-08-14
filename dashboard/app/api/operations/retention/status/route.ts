import { NextResponse } from "next/server";

function coreBase() {
  return process.env.SXDR_CORE_BASE || process.env.NEXT_PUBLIC_SXDR_CORE_BASE || "http://127.0.0.1:8000";
}

export async function GET() {
  const res = await fetch(`${coreBase()}/operations/retention/status`, { cache: "no-store" });
  const text = await res.text();
  return new NextResponse(text, {
    status: res.status,
    headers: { "content-type": res.headers.get("content-type") || "application/json" },
  });
}
