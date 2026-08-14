import { NextRequest, NextResponse } from "next/server";
import { backendAuthHeaders, CORE_BASE, sessionToken } from "@/app/api/_lib/core";

async function parseResponse(res: Response) {
  const text = await res.text();
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    return { raw: text };
  }
}

export async function GET(req: NextRequest) {
  if (!sessionToken()) return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
  try {
    const url = new URL(req.url);
    const res = await fetch(`${CORE_BASE}/rules${url.search}`, { cache: "no-store", headers: backendAuthHeaders() });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "core_unreachable", detail: error instanceof Error ? error.message : "unknown error" }, { status: 502 });
  }
}

export async function POST(req: NextRequest) {
  if (!sessionToken()) return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
  try {
    const body = await req.json();
    const res = await fetch(`${CORE_BASE}/rules`, {
      method: "POST",
      cache: "no-store",
      headers: backendAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(body),
    });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "rule_save_failed", detail: error instanceof Error ? error.message : "unknown error" }, { status: 500 });
  }
}
