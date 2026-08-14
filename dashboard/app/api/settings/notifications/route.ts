import { coreRequest } from "@/app/api/_lib/core";
export async function GET() { return coreRequest("/settings/notifications"); }
export async function PATCH(req: Request) { return coreRequest("/settings/notifications", { method: "PATCH", headers: { "content-type": "application/json" }, body: await req.text() }); }
