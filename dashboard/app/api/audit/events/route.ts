import { coreRequest } from "@/app/api/_lib/core";
export async function GET(req: Request) { const url = new URL(req.url); return coreRequest(`/audit/events${url.search}`); }
