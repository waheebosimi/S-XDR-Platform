import { json, maybeCoreGet, nowIso } from "../../_lib/core";
import { aggregateSummaryAlerts } from "@/lib/ux/alerts";

function pickList(res: any, keys: string[]) {
  for (const key of keys) {
    if (Array.isArray(res?.[key])) return res[key];
  }
  return [];
}

function detectSource(item: any) {
  const groups = Array.isArray(item?.groups) ? item.groups.map(String) : [];
  if (groups.some((g: string) => g.toLowerCase().includes("suricata"))) {
    return "Suricata";
  }
  return item?.source || item?.source_label || "Wazuh";
}

function normalizeAlert(item: any) {
  const source = detectSource(item);

  return {
    ...item,
    id:
      item?.id ||
      item?._id ||
      item?.uuid ||
      `${item?.agent || item?.agent_name || "unknown"}-${item?.rule || item?.title || "alert"}-${item?.event_timestamp || item?.timestamp || item?.last_seen || Math.random()}`,
    agent:
      item?.agent ||
      item?.agent_name ||
      item?.hostname ||
      item?.target_value ||
      item?.agent_id ||
      "",
    rule:
      item?.rule ||
      item?.rule_description ||
      item?.description ||
      item?.full_log ||
      item?.title ||
      "",
    title_ar: item?.title_ar || item?.title || null,
    severity: Number(item?.severity || item?.level || item?.rule_level || 0),
    source,
    source_label: source,
    event_timestamp:
      item?.event_timestamp ||
      item?.timestamp ||
      item?.last_seen ||
      item?.created_at ||
      null,
    count: Number(item?.count || item?.count_total || 1),
    raw: item,
  };
}

async function loadHistoryWithFallback() {
  const attempts = [
    "/wazuh/alerts/history?limit=200&offset=0",
    "/wazuh/alerts/history?limit=100&offset=0",
    "/wazuh/alerts/history?limit=50&offset=0",
    "/wazuh/alerts/latest?limit=200",
    "/wazuh/alerts/latest?limit=100",
    "/wazuh/alerts/latest?limit=50",
  ];

  for (const path of attempts) {
    const res = await maybeCoreGet(path);
    const list = pickList(res, ["alerts", "items", "data"]);
    if (list.length) return list.map(normalizeAlert);
  }

  return [];
}

export async function GET() {
  const summaryRes = await maybeCoreGet(
    "/wazuh/alerts/latest?view=summary&limit=250"
  );

  const summaryRaw = pickList(summaryRes, ["alerts", "items", "data"]).map(
    normalizeAlert
  );

  const historyRaw = await loadHistoryWithFallback();

  const summary = aggregateSummaryAlerts(summaryRaw);

  const history = historyRaw.sort(
    (a: any, b: any) =>
      new Date(b?.event_timestamp || 0).getTime() -
      new Date(a?.event_timestamp || 0).getTime()
  );

  return json({
    serverNowIso: nowIso(),
    summary,
    history,
  });
}