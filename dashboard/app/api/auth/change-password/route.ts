import { coreRequest } from "@/app/api/_lib/core";
export async function POST(req: Request) { return coreRequest("/auth/change-password", { method: "POST", headers: { "content-type": "application/json" }, body: await req.text() }); }
