export function computeAssetRiskScore(input: {
  maxSeverity?: number;
  alertsCount?: number;
  openCases?: number;
  pending?: number;
  "جاهز للتنفيذ"?: number;
  watched?: boolean;
  freshness?: "online" | "stale" | "offline" | "unknown";
}) {
  const maxSeverity = Number(input.maxSeverity || 0);
  const alertsCount = Number(input.alertsCount || 0);
  const openCases = Number(input.openCases || 0);
  const pending = Number(input.pending ?? input["جاهز للتنفيذ"] ?? 0);
  let score = 0;
  score += maxSeverity * 10;
  score += Math.min(20, alertsCount * 2);
  score += openCases * 40;
  score += pending * 20;
  if (input.watched) score += 15;
  if (input.freshness === "stale") score += 5;
  if (input.freshness === "offline") score -= 5;
  return score;
}

export function computeCasePriorityScore(input: {
  riskLevel?: string;
  confidence?: number;
  evidenceCount?: number;
  pending?: number;
  "جاهز للتنفيذ"?: number;
  watched?: boolean;
}) {
  const riskMap: Record<string, number> = { critical: 100, high: 70, medium: 40, low: 20 };
  const risk = riskMap[String(input.riskLevel || "").toLowerCase()] || 20;
  const confidence = Math.round(Number(input.confidence || 0) * 20);
  const evidence = Math.min(20, Number(input.evidenceCount || 0) * 5);
  const pending = Number(input.pending ?? input["جاهز للتنفيذ"] ?? 0) * 10;
  const watch = input.watched ? 10 : 0;
  return risk + confidence + evidence + pending + watch;
}
