export type AlertBucket = {
  id: string;
  title_ar: string;
  rule: string;
  agent: string;
  severity: number;
  source_label: string;
  source_raw: string;
  bucket_time: string | null;
  first_seen: string | null;
  last_seen: string | null;
  count: number;
  groups: string[];
  items: any[];
};

function normalizeStringArray(value: any): string[] {
  return Array.isArray(value) ? value.map((x) => String(x)) : [];
}

const GENERIC_ALERT_TITLES_AR = new Set([
  "تنبيه أمني على الجهاز",
  "تنبيه أمني",
  "حدث أمني",
  "إنذار أمني",
]);

export function normalizeAlertSource(item: any): "Wazuh" | "Suricata" | "Unknown" {
  const direct = String(item?.source || item?.decoder || "").toLowerCase();
  if (direct.includes("suricata")) return "Suricata";
  if (direct.includes("wazuh")) return "Wazuh";

  const groups = normalizeStringArray(item?.groups).map((g) => g.toLowerCase());
  if (groups.some((g) => g.includes("suricata"))) return "Suricata";
  if (groups.some((g) => g.includes("ossec") || g.includes("wazuh"))) return "Wazuh";

  const rule = String(item?.rule || "").toLowerCase();
  if (rule.includes("et ") || rule.includes("suricata")) return "Suricata";
  return "Wazuh";
}

export function humanAlertTitle(item: any, locale = "ar") {
  const rule = String(item?.rule || "");
  const current = String(item?.title_ar || item?.title || "").trim();

  const currentIsGeneric =
    !current ||
    GENERIC_ALERT_TITLES_AR.has(current) ||
    current.toLowerCase() === "security alert";

  if (locale !== "ar") return current || rule || "Security alert";

  if (rule.includes("Host-based anomaly detection event (rootcheck)")) {
    return "فحص جذور النظام (Rootkit)";
  }
  if (rule.includes("Interface entered in promiscuous(sniffing) mode")) {
    return "وضع التنصت الشبكي";
  }
  if (rule.includes("Systemd: Service exited due to a failure")) {
    return "توقف خدمة بسبب قيد التحقق";
  }
  if (rule.includes("PAM: Login session opened")) {
    return "جلسة دخول ناجحة";
  }
  if (rule.includes("authentication failure")) {
    return "محاولة تسجيل دخول فاشلة";
  }
  if (rule.includes("Apparmor DENIED")) {
    return "منع صلاحية بواسطة AppArmor";
  }
  if (rule.includes("Attached USB Storage")) {
    return "تم توصيل وحدة تخزين USB";
  }
  if (rule.includes("USB device disconnected")) {
    return "تم فصل جهاز USB";
  }
  if (rule.includes("Wazuh agent started")) {
    return "بدء وكيل Wazuh";
  }
  if (rule.includes("Wazuh server started")) {
    return "بدء خادم Wazuh";
  }
  if (rule.includes("Suspicious outbound connection")) {
    return "اتصال خارجي مشبوه";
  }
  if (rule.includes("C2-like HTTPS")) {
    return "اتصال شبيه بقناة تحكم وسيطرة";
  }

  if (!currentIsGeneric) return current;
  return "تنبيه أمني";
}

export function severityVisualClass(severity: number) {
  const n = Number(severity || 0);
  if (n >= 10) return "border-r-4 border-r-red-500 bg-red-500/[0.06]";
  if (n >= 7) return "border-r-4 border-r-orange-400 bg-orange-500/[0.05]";
  if (n >= 4) return "border-r-4 border-r-amber-400 bg-amber-500/[0.04]";
  return "border-r-4 border-r-cyan-400 bg-cyan-500/[0.03]";
}

export function minuteBucket(value?: string | null, sizeMinutes = 1) {
  if (!value) return null;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return null;
  const minute = d.getUTCMinutes();
  const bucketMinute = minute - (minute % sizeMinutes);
  d.setUTCMinutes(bucketMinute, 0, 0);
  return d.toISOString();
}

export function buildAlertBuckets(items: any[], bucketMinutes = 1): AlertBucket[] {
  const map = new Map<string, AlertBucket>();

  for (const item of items || []) {
    const sourceLabel = normalizeAlertSource(item);
    const bucketTime = minuteBucket(item?.event_timestamp || item?.timestamp || item?.last_seen, bucketMinutes);
    const severity = Number(item?.severity || 0);
    const agent = String(item?.agent || item?.agent_name || item?.host || "-");
    const rule = String(item?.rule || "-");
    const groups = normalizeStringArray(item?.groups);
    const title_ar = humanAlertTitle(item);

    const key = [
      sourceLabel,
      agent.toLowerCase(),
      severity,
      rule.toLowerCase(),
      bucketTime || "-",
    ].join("::");

    if (!map.has(key)) {
      map.set(key, {
        id: key,
        title_ar,
        rule,
        agent,
        severity,
        source_label: sourceLabel,
        source_raw: String(item?.source || ""),
        bucket_time: bucketTime,
        first_seen: item?.event_timestamp || item?.timestamp || item?.last_seen || null,
        last_seen: item?.event_timestamp || item?.timestamp || item?.last_seen || null,
        count: Number(item?.count || 1),
        groups,
        items: [{ ...item, title_ar, source_label: sourceLabel }],
      });
      continue;
    }

    const current = map.get(key)!;
    current.count += Number(item?.count || 1);

    const eventTime = item?.event_timestamp || item?.timestamp || item?.last_seen || null;
    if (eventTime) {
      if (!current.first_seen || new Date(eventTime).getTime() < new Date(current.first_seen).getTime()) {
        current.first_seen = eventTime;
      }
      if (!current.last_seen || new Date(eventTime).getTime() > new Date(current.last_seen).getTime()) {
        current.last_seen = eventTime;
      }
    }

    for (const g of groups) {
      if (!current.groups.includes(g)) current.groups.push(g);
    }

    current.items.push({ ...item, title_ar, source_label: sourceLabel });
    map.set(key, current);
  }

  return Array.from(map.values()).sort(
    (a, b) => new Date(b.last_seen || 0).getTime() - new Date(a.last_seen || 0).getTime()
  );
}

export function aggregateSummaryAlerts(items: any[]) {
  return (items || [])
    .map((item: any) => ({
      ...item,
      title_ar: humanAlertTitle(item),
      count_total: Number(item?.count || 1),
      source_label: normalizeAlertSource(item),
      event_timestamp: item?.event_timestamp || item?.last_seen || item?.timestamp || null,
      groups: normalizeStringArray(item?.groups),
    }))
    .sort(
      (a: any, b: any) =>
        new Date(b.event_timestamp || 0).getTime() - new Date(a.event_timestamp || 0).getTime()
    );
}

function addPair(rows: Array<{ key: string; value: string }>, key: string, value: any) {
  if (value === undefined || value === null || value === "") return;
  rows.push({ key, value: String(value) });
}

export function buildEvidenceContextRows(value: any, locale = "ar") {
  const rows: Array<{ key: string; value: string }> = [];
  const raw = value?.raw || {};

  addPair(rows, locale === "ar" ? "الأصل" : "Asset", value?.agent || value?.target_value || raw?.agent?.name);
  addPair(rows, locale === "ar" ? "المستخدم" : "User", value?.user || raw?.data?.user || raw?.user);
  addPair(rows, "PID", value?.pid || raw?.data?.pid || raw?.pid);
  addPair(rows, locale === "ar" ? "العملية" : "Process", value?.process_name || raw?.data?.process || raw?.process);
  addPair(rows, locale === "ar" ? "الخدمة" : "Service", value?.service_name || raw?.data?.service || raw?.service);
  addPair(rows, locale === "ar" ? "المسار" : "Path", value?.file_path || raw?.syscheck?.path || raw?.path);
  addPair(rows, "IP", value?.src_ip || raw?.srcip || raw?.src_ip);
  addPair(rows, locale === "ar" ? "الوجهة" : "Destination", value?.dest_ip || raw?.dest_ip || raw?.dstip);
  addPair(rows, locale === "ar" ? "المنفذ" : "Port", value?.dest_port || raw?.dest_port || raw?.port);
  addPair(rows, locale === "ar" ? "المصدر" : "Source", value?.source_label || value?.source || raw?.source);
  addPair(rows, locale === "ar" ? "الوقت" : "Time", value?.event_timestamp || value?.timestamp || value?.last_seen);

  return rows;
}

export function buildSummaryRows(value: any, locale = "ar") {
  if (!value || typeof value !== "object") return [];
  const rows: Array<{ key: string; value: string }> = [];
  const preferred = [
    ["العنوان", "title_ar"],
    ["القاعدة", "rule"],
    ["الأصل", "agent"],
    ["المصدر", "source_label"],
    ["الشدة", "severity"],
    ["العدد", "count"],
    ["الوقت", "event_timestamp"],
  ];

  for (const [label, key] of preferred) {
    if (value[key] !== undefined && value[key] !== null && value[key] !== "") {
      rows.push({ key: locale === "ar" ? label : key, value: String(value[key]) });
    }
  }

  if (!rows.length) {
    for (const [k, v] of Object.entries(value)) {
      if (typeof v !== "object" && v !== undefined && v !== null && v !== "") {
        rows.push({ key: String(k), value: String(v) });
      }
    }
  }

  return rows;
}

export function evidenceConfidenceLabel(item: any, locale = "ar") {
  const severity = Number(item?.max_severity || item?.severity || 0);
  const count = Number(item?.count || 1);
  const sourceCount = Array.isArray(item?.sources) ? item.sources.length : 1;

  if (severity >= 8 && sourceCount >= 2) {
    return locale === "ar" ? "ثقة عالية جدًا" : "Very high confidence";
  }
  if (severity >= 7 || count >= 5) {
    return locale === "ar" ? "دليل قوي" : "Strong evidence";
  }
  if (severity >= 4) {
    return locale === "ar" ? "دليل داعم" : "Supporting evidence";
  }
  return locale === "ar" ? "إشارة أولية" : "Early signal";
}
