export const dynamic = "force-dynamic";
export const revalidate = 0;
function coreBase() { return (process.env.SXDR_CORE_URL || process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000").replace(/\/$/, ""); }
export async function POST(req: Request) {
  const payload = await req.text();
  const res = await fetch(`${coreBase()}/operations/enrollment/command`, { method: "POST", headers: { "content-type": "application/json" }, body: payload || "{}", cache: "no-store" });
  const body = await res.text();
  return new Response(body, { status: res.status, headers: { "content-type": res.headers.get("content-type") || "application/json" } });
}
