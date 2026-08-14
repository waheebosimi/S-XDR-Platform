import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

const CORE_BASE =
  process.env.CORE_BASE ||
  process.env.SXDR_CORE_BASE ||
  process.env.NEXT_PUBLIC_CORE_BASE ||
  "http://localhost:8000";

async function readJsonSafe(res: Response) {
  const text = await res.text();
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { ok: false, error: "upstream_non_json_response", body: text.slice(0, 1000) };
  }
}

export async function DELETE(_req: NextRequest, { params }: { params: { agent: string } }) {
  const res = await fetch(`${CORE_BASE}/identity/assets/${encodeURIComponent(params.agent)}`, {
    method: "DELETE",
    cache: "no-store",
  });
  const data = await readJsonSafe(res);
  return NextResponse.json(data, { status: res.ok ? 200 : res.status });
}
