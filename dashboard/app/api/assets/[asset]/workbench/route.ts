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
    return {
      ok: false,
      error: "upstream_non_json_response",
      status: res.status,
      body: text.slice(0, 1000),
    };
  }
}

export async function GET(_req: NextRequest, ctx: { params: { asset: string } }) {
  const asset = encodeURIComponent(ctx.params.asset || "");
  try {
    const res = await fetch(`${CORE_BASE}/assets/${asset}/workbench`, { cache: "no-store" });
    const data = await readJsonSafe(res);
    return NextResponse.json(data, { status: res.ok ? 200 : res.status });
  } catch (error) {
    return NextResponse.json(
      {
        ok: false,
        error: "core_unreachable",
        detail: error instanceof Error ? error.message : String(error),
      },
      { status: 502 }
    );
  }
}
