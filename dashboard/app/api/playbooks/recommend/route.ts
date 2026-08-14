import { maybeCoreGet, json } from "../../_lib/core";

export async function GET(req: Request) {
  const url = new URL(req.url);
  const qs = new URLSearchParams();
  const asset = url.searchParams.get("asset");
  const caseId = url.searchParams.get("case_id");
  if (asset) qs.set("asset", asset);
  if (caseId) qs.set("case_id", caseId);
  const data = await maybeCoreGet(`/playbooks/recommend${qs.toString() ? `?${qs.toString()}` : ""}`);
  return json(data || { type: "playbook_recommendations", items: [] });
}
