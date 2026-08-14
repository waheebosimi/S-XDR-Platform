import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

export const dynamic = "force-dynamic";
export const revalidate = 0;

const API = process.env.SXDR_API_BASE_URL || process.env.NEXT_PUBLIC_SXDR_API_URL || "http://localhost:8000";

export async function GET(_: Request, { params }: { params: { asset: string } }) {
  if (!sessionToken()) {
    return Response.json({ ok: false, message: "not authenticated" }, { status: 401 });
  }

  const res = await fetch(`${API}/operations/reports/asset/${encodeURIComponent(params.asset)}`, { cache: "no-store", headers: backendAuthHeaders() });
  const data = await res.json();
  return Response.json(data, { status: res.status });
}
