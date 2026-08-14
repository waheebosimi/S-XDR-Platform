export type EvidenceSource = "wazuh" | "suricata" | "unknown";
export type EvidenceKind = "host" | "network" | "mixed" | "unknown";
export type CaseSourceClass =
  | "host_only"
  | "network_only"
  | "hybrid"
  | "unknown";

function normalizeSource(value: any): EvidenceSource {
  const key = String(value || "").toLowerCase();
  if (key.includes("wazuh")) return "wazuh";
  if (key.includes("suricata")) return "suricata";
  return "unknown";
}

function normalizeKind(value: any): EvidenceKind {
  const key = String(value || "").toLowerCase();
  if (key === "host") return "host";
  if (key === "network") return "network";
  return "unknown";
}

export function getEvidenceSources(evidence: any): EvidenceSource[] {
  const set = new Set<EvidenceSource>();

  for (const src of evidence?.sources || []) {
    set.add(normalizeSource(src));
  }

  for (const event of evidence?.events || []) {
    set.add(normalizeSource(event?.source));
  }

  if (!set.size) set.add("unknown");
  return Array.from(set);
}

export function getEvidenceKind(evidence: any): EvidenceKind {
  const kinds = new Set<EvidenceKind>();

  for (const event of evidence?.events || []) {
    const kind = normalizeKind(event?.source_type);
    if (kind !== "unknown") kinds.add(kind);
  }

  if (!kinds.size) {
    const sources = getEvidenceSources(evidence);
    if (sources.includes("wazuh") && !sources.includes("suricata")) return "host";
    if (sources.includes("suricata") && !sources.includes("wazuh")) return "network";
    if (sources.includes("wazuh") && sources.includes("suricata")) return "mixed";
    return "unknown";
  }

  if (kinds.size === 1) return Array.from(kinds)[0];
  return "mixed";
}

export function extractCaseSourceSummary(caseItem: any) {
  const evidence = Array.isArray(caseItem?.evidence) ? caseItem.evidence : [];
  let wazuhEvidence = 0;
  let suricataEvidence = 0;
  const caseSourceSet = new Set<EvidenceSource>();
  const timeline: any[] = [];

  for (const ev of evidence) {
    const sources = getEvidenceSources(ev);

    if (sources.includes("wazuh")) wazuhEvidence += 1;
    if (sources.includes("suricata")) suricataEvidence += 1;

    for (const src of sources) caseSourceSet.add(src);

    for (const event of ev?.events || []) {
      timeline.push({
        ...event,
        parent_title_ar: ev?.title_ar,
        parent_rule: ev?.rule,
        derived_source: normalizeSource(event?.source),
        derived_kind: normalizeKind(event?.source_type),
      });
    }
  }

  timeline.sort(
    (a, b) =>
      new Date(b?.event_timestamp || 0).getTime() -
      new Date(a?.event_timestamp || 0).getTime()
  );

  let classification: CaseSourceClass = "unknown";
  if (caseSourceSet.has("wazuh") && caseSourceSet.has("suricata")) {
    classification = "hybrid";
  } else if (caseSourceSet.has("wazuh")) {
    classification = "host_only";
  } else if (caseSourceSet.has("suricata")) {
    classification = "network_only";
  }

  return {
    classification,
    caseSources: Array.from(caseSourceSet),
    counts: {
      wazuhEvidence,
      suricataEvidence,
      totalEvidence: evidence.length,
      totalEvents: timeline.length,
    },
    groupedEvidence: {
      host: evidence.filter((ev: any) => getEvidenceKind(ev) === "host"),
      network: evidence.filter((ev: any) => getEvidenceKind(ev) === "network"),
      mixed: evidence.filter((ev: any) => getEvidenceKind(ev) === "mixed"),
      unknown: evidence.filter((ev: any) => getEvidenceKind(ev) === "unknown"),
    },
    timeline,
  };
}

export function liteCaseSourceClass(caseItem: any): CaseSourceClass {
  return extractCaseSourceSummary(caseItem).classification;
}

export function sourceLabel(locale: string, source: EvidenceSource) {
  if (locale !== "ar") return source;
  if (source === "wazuh") return "Wazuh";
  if (source === "suricata") return "Suricata";
  return "غير معروف";
}

export function kindLabel(locale: string, kind: EvidenceKind) {
  if (locale !== "ar") return kind;
  if (kind === "host") return "جهاز / Host";
  if (kind === "network") return "شبكة / Network";
  if (kind === "mixed") return "مختلط";
  return "غير معروف";
}

export function caseSourceClassLabel(locale: string, kind: CaseSourceClass) {
  if (locale !== "ar") return kind;
  if (kind === "host_only") return "قضية جهاز فقط";
  if (kind === "network_only") return "قضية شبكة فقط";
  if (kind === "hybrid") return "قضية هجينة Wazuh + Suricata";
  return "غير محدد";
}