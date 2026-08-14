import { proxyGet } from "../../_proxy";
export const dynamic = "force-dynamic";
export async function GET(req: Request) { return proxyGet("/operations/reports/summary", req); }
