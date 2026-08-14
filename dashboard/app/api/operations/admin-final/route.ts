export const dynamic = "force-dynamic";
export const revalidate = 0;

const API = process.env.SXDR_API_BASE_URL || process.env.NEXT_PUBLIC_SXDR_API_URL || "http://localhost:8000";
let cache: { at: number; data: any } | null = null;
const TTL = 10_000;

export async function GET() {
  const now = Date.now();
  if (cache && now - cache.at < TTL) return Response.json(cache.data);
  const res = await fetch(`${API}/operations/admin-final`, { cache: "no-store" });
  const data = await res.json();
  cache = { at: now, data };
  return Response.json(data, { status: res.status });
}
