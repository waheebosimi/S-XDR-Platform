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

export async function GET(_req: NextRequest, ctx: { params: { id: string } }) {
  if (!sessionToken()) return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
  try {
    const id = encodeURIComponent(ctx.params.id);
    const res = await fetch(`${CORE_BASE}/rules/${id}`, { cache: "no-store", headers: backendAuthHeaders() });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "core_unreachable", detail: error instanceof Error ? error.message : "unknown error" }, { status: 502 });
  }
}

export async function DELETE(_req: NextRequest, ctx: { params: { id: string } }) {
  if (!sessionToken()) return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
  try {
    const id = encodeURIComponent(ctx.params.id);
    const res = await fetch(`${CORE_BASE}/rules/${id}`, { method: "DELETE", cache: "no-store", headers: backendAuthHeaders() });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "rule_delete_failed", detail: error instanceof Error ? error.message : "unknown error" }, { status: 500 });
  }
}

export async function PATCH(req: NextRequest, ctx: { params: { id: string } }) {
  if (!sessionToken()) return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
  try {
    const id = encodeURIComponent(ctx.params.id);
    const body = await req.text();
    const res = await fetch(`${CORE_BASE}/rules/${id}`, { method: "PATCH", cache: "no-store", headers: backendAuthHeaders({ "Content-Type": "application/json" }), body });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "rule_update_failed", detail: error instanceof Error ? error.message : "unknown error" }, { status: 500 });
  }
}
