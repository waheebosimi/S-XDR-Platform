export const dynamic = "force-dynamic";
export const revalidate = 0;

function coreBase() {
  return (process.env.SXDR_CORE_URL || process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000").replace(/\/$/, "");
}

export async function GET(req: Request, ctx: { params: { groupId: string } }) {
  const url = new URL(req.url);
  const qs = url.searchParams.toString();
  const target = `${coreBase()}/operations/alerts/${encodeURIComponent(ctx.params.groupId)}/events${qs ? `?${qs}` : ""}`;
  const res = await fetch(target, { cache: "no-store" });
  const body = await res.text();
  return new Response(body, {
    status: res.status,
    headers: { "content-type": res.headers.get("content-type") || "application/json" },
  });
}
