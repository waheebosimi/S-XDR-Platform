import { NextResponse } from "next/server";
import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

const CORE_BASE = process.env.SXDR_API_URL || process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";
export async function GET(_req: Request, { params }: { params: { id: string } }) {
  if (!sessionToken()) return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
  const r = await fetch(`${CORE_BASE}/reports/case/${encodeURIComponent(params.id)}`, { cache: "no-store", headers: backendAuthHeaders() });
  return NextResponse.json(await r.json().catch(() => ({})), { status: r.status });
}
