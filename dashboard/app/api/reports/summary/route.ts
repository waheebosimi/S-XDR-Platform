import { NextRequest, NextResponse } from "next/server";
import { backendAuthHeaders, CORE_BASE, sessionToken } from "@/app/api/_lib/core";

async function forwardJson(path: string) {
  if (!sessionToken()) {
    return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
  }

  try {
    const res = await fetch(`${CORE_BASE}${path}`, { cache: "no-store", headers: backendAuthHeaders() });
    const text = await res.text();
    let data: unknown = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    return NextResponse.json(data, { status: res.status });
  } catch (error) {
    return NextResponse.json(
      {
        ok: false,
        error: "core_unreachable",
        detail: error instanceof Error ? error.message : "unknown error",
      },
      { status: 502 }
    );
  }
}

export async function GET(req: NextRequest) {
  const qs = req.nextUrl.searchParams.toString();
  return forwardJson(`/reports/summary${qs ? `?${qs}` : ""}`);
}
