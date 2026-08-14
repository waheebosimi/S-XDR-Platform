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

export async function GET() {
  try {
    const res = await fetch(`${CORE_BASE}/playbooks`, { cache: "no-store" });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "core_unreachable", detail: error instanceof Error ? error.message : "unknown error" }, { status: 502 });
  }
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const res = await fetch(`${CORE_BASE}/playbooks`, {
      method: "POST",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return NextResponse.json(await parseResponse(res), { status: res.status });
  } catch (error) {
    return NextResponse.json({ ok: false, error: "playbook_save_failed", detail: error instanceof Error ? error.message : "unknown error" }, { status: 500 });
  }
}
