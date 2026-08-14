import { NextRequest, NextResponse } from "next/server";
import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

const BACKEND = process.env.SXDR_API_URL || process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

export async function POST(req: NextRequest, { params }: { params: { id: string } }) {
  if (!sessionToken()) {
    return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
  }
  const body = await req.text();
  const upstream = await fetch(`${BACKEND}/operations/response/${encodeURIComponent(params.id)}`, {
    method: "POST",
    headers: backendAuthHeaders({ "content-type": "application/json" }),
    body,
    cache: "no-store",
  });
  const text = await upstream.text();
  return new NextResponse(text, {
    status: upstream.status,
    headers: { "content-type": upstream.headers.get("content-type") || "application/json" },
  });
}
