import { coreRequest } from "@/app/api/_lib/core";
export async function GET() { return coreRequest("/settings/protected-assets"); }
export async function PATCH(req: Request) { return coreRequest("/settings/protected-assets", { method: "PATCH", headers: { "content-type": "application/json" }, body: await req.text() }); }
