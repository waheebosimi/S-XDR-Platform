import { maybeCoreGet, json } from "../../_lib/core";

export async function GET() {
  const data = await maybeCoreGet("/intelligence/overview");
  return json(data || { type: "intelligence_overview", metrics: {}, top_assets: [], top_rules: [], top_external_ips: [] });
}
