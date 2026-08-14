import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

export const dynamic = "force-dynamic";
export const revalidate = 0;

const API = process.env.SXDR_API_BASE_URL || process.env.NEXT_PUBLIC_SXDR_API_URL || "http://localhost:8000";

export async function GET(request: Request, { params }: { params: { id: string } }) {
  if (!sessionToken()) {
    return Response.json({ ok: false, message: "not authenticated" }, { status: 401 });
  }
  const url = new URL(request.url);
  const password = url.searchParams.get("password") || "sxdr";
  const res = await fetch(`${API}/operations/cases/${encodeURIComponent(params.id)}/evidence.zip?password=${encodeURIComponent(password)}`, { cache: "no-store", headers: backendAuthHeaders() });
  const body = await res.arrayBuffer();
  const headers = new Headers();
  headers.set("content-type", res.headers.get("content-type") || "application/zip");
  headers.set("content-disposition", res.headers.get("content-disposition") || `attachment; filename="sxdr-evidence-case-${params.id}.zip"`);
  const encrypted = res.headers.get("x-sxdr-zip-encrypted");
  const hint = res.headers.get("x-sxdr-zip-password-hint");
  if (encrypted) headers.set("x-sxdr-zip-encrypted", encrypted);
  if (hint) headers.set("x-sxdr-zip-password-hint", hint);
  return new Response(body, { status: res.status, headers });
}
