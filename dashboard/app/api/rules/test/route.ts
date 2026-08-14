import { coreRequest } from "@/app/api/_lib/core";
export async function POST(req: Request) {
  return coreRequest("/rules/test", { method: "POST", headers: { "content-type": "application/json" }, body: await req.text() });
}
