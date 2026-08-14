import { proxyGet } from "../../_proxy";
export const dynamic = "force-dynamic";
export async function GET(req: Request, { params }: { params: { id: string } }) { return proxyGet(`/operations/cases/${encodeURIComponent(params.id)}`, req); }
