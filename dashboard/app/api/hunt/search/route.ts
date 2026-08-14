import { NextRequest, NextResponse } from "next/server";
import { CORE_BASE } from "@/app/api/_lib/core";

async function forwardJson(path: string, init?: RequestInit) {
  try {
    const res = await fetch(`${CORE_BASE}${path}`, {
      cache: "no-store",
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers || {}),
      },
    });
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
  return forwardJson(`/hunt/search${qs ? `?${qs}` : ""}`);
}
