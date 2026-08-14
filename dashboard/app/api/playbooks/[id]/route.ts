import { NextRequest, NextResponse } from "next/server";
import { CORE_BASE } from "@/app/api/_lib/core";

async function parseResponse(res: Response) {
  const text = await res.text();
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    return { raw: text };
  }
}

export async function GET(_req: NextRequest, ctx: { params: { id: string } }) {
  try {
    const id = encodeURIComponent(ctx.params.id);
    const res = await fetch(`${CORE_BASE}/playbooks/${id}`, { cache: "no-store" });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "core_unreachable", detail: error instanceof Error ? error.message : "unknown error" }, { status: 502 });
  }
}

export async function DELETE(_req: NextRequest, ctx: { params: { id: string } }) {
  try {
    const id = encodeURIComponent(ctx.params.id);
    const res = await fetch(`${CORE_BASE}/playbooks/${id}`, { method: "DELETE", cache: "no-store" });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "playbook_delete_failed", detail: error instanceof Error ? error.message : "unknown error" }, { status: 500 });
  }
}
