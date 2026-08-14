import { maybeCoreGet, json } from "../../../_lib/core";

type Params = { params: { asset: string } };

export async function GET(req: Request, { params }: Params) {
  const url = new URL(req.url);
  const includeTelemetry = url.searchParams.get("include_telemetry") || "true";
  const data = await maybeCoreGet(`/intelligence/assets/${encodeURIComponent(params.asset)}?include_telemetry=${encodeURIComponent(includeTelemetry)}`);
  return json(data || { type: "asset_enrichment", asset: params.asset, metrics: {}, top_rules: [], rules: [], playbooks: [] });
}
