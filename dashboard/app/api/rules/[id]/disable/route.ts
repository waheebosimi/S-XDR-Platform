import { coreRequest } from "@/app/api/_lib/core";
export async function POST(_req: Request, ctx: { params: { id: string } }) {
  return coreRequest(`/rules/${encodeURIComponent(ctx.params.id)}/disable`, { method: "POST" });
}
