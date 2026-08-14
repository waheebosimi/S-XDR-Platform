import { maybeCoreGet, json, sessionToken } from "../../_lib/core";

export async function GET(req: Request) {
  if (!sessionToken()) return Response.json({ ok: false, message: "not authenticated" }, { status: 401 });
  const url = new URL(req.url);
  const asset = url.searchParams.get("asset");
  const includeTelemetry = url.searchParams.get("include_telemetry") || "false";
  const path = asset
    ? `/rules/evaluate?asset=${encodeURIComponent(asset)}&include_telemetry=${encodeURIComponent(includeTelemetry)}`
    : `/rules/evaluate?include_telemetry=${encodeURIComponent(includeTelemetry)}`;
  const data = await maybeCoreGet(path);
  return json(data || { type: "rules_evaluation", matches: [], summary: {} });
}
