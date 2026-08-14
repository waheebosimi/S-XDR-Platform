import { NextRequest, NextResponse } from "next/server";

const BACKEND = process.env.SXDR_API_URL || process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";
let cache: { expires: number; text: string } | null = null;

export async function GET(req: NextRequest) {
  const url = new URL(req.url);
  const period = url.searchParams.get("period") || "7d";
  const limit = url.searchParams.get("limit") || "100";
  const now = Date.now();
  if (cache && cache.expires > now) {
    return new NextResponse(cache.text, { headers: { "content-type": "application/json", "x-sxdr-cache": "hit" } });
  }
  const upstream = await fetch(`${BACKEND}/operations/snapshot?period=${encodeURIComponent(period)}&limit=${encodeURIComponent(limit)}`, { cache: "no-store" });
  const text = await upstream.text();
  if (upstream.ok) cache = { expires: now + 10000, text };
  return new NextResponse(text, { status: upstream.status, headers: { "content-type": upstream.headers.get("content-type") || "application/json", "x-sxdr-cache": "miss" } });
}
