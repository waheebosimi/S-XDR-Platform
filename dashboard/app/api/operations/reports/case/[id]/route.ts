import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

export const dynamic = "force-dynamic";
export const revalidate = 0;

const API =
  process.env.SXDR_API_BASE_URL ||
  process.env.NEXT_PUBLIC_SXDR_API_URL ||
  process.env.NEXT_PUBLIC_SXDR_API_BASE ||
  "http://localhost:8000";

export async function GET(_: Request, { params }: { params: { id: string } }) {
  if (!sessionToken()) {
    return Response.json({ ok: false, message: "not authenticated" }, { status: 401 });
  }

  const url = `${API}/operations/reports/case/${encodeURIComponent(params.id)}`;

  const res = await fetch(url, { cache: "no-store", headers: backendAuthHeaders() });
  const text = await res.text();

  let data: any;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = {
      ok: false,
      error: "Backend returned non-JSON response",
      status: res.status,
      body: text,
      backend_url: url,
    };
  }

  return Response.json(data, { status: res.status });
}
