import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

type Obj = Record<string, unknown>;

type WorkbenchChild = {
  title?: string;
  source?: string;
  source_label?: string;
  event_type?: string;
  target?: string;
  severity?: number;
  time?: string | null;
  src_ip?: string;
  dst_ip?: string;
  description?: string;
};

type WorkbenchItem = Obj & {
  id?: string;
  title?: string;
  target?: string;
  source?: string;
  sources?: string[];
  source_label?: string;
  event_type?: string;
  severity?: number;
  count?: number;
  first_seen?: string | null;
  last_seen?: string | null;
  children?: WorkbenchChild[];
  children_sample?: WorkbenchChild[];
  children_count?: number;
  classification?: "host" | "network" | "hybrid" | string;
  hybrid_context?: {
    wazuh_events?: number;
    suricata_events?: number;
    sources?: string[];
  };
  operational_priority?: number;
  relationship_summary?: string;
  why_ar?: string;
  recommendation_ar?: string;
};

type WorkbenchResponse = Obj & {
  items?: WorkbenchItem[];
  summary?: Obj;
};

const CORE_BASE =
  process.env.CORE_BASE ||
  process.env.SXDR_CORE_BASE ||
  process.env.NEXT_PUBLIC_CORE_BASE ||
  "http://localhost:8000";

function asObj(value: unknown): Obj {
  return value && typeof value === "object" ? (value as Obj) : {};
}

function asItems(value: unknown): WorkbenchItem[] {
  return Array.isArray(value) ? (value as WorkbenchItem[]) : [];
}

function n(value: unknown, fallback = 0): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function sourceSet(item: WorkbenchItem): string[] {
  const sources = new Set<string>();

  for (const s of Array.isArray(item.sources) ? item.sources : []) {
    if (s) sources.add(String(s).toLowerCase());
  }

  if (item.source) sources.add(String(item.source).toLowerCase());

  for (const child of Array.isArray(item.children) ? item.children : []) {
    if (child.source) sources.add(String(child.source).toLowerCase());
  }

  return Array.from(sources);
}

function classify(item: WorkbenchItem): "host" | "network" | "hybrid" {
  const sources = sourceSet(item);

  const hasWazuh = sources.includes("wazuh");
  const hasSuricata = sources.includes("suricata");

  if (hasWazuh && hasSuricata) return "hybrid";
  if (hasSuricata) return "network";
  return "host";
}

function why(item: WorkbenchItem, classification: string): string {
  const count = n(item.count);
  const severity = n(item.severity);

  if (classification === "hybrid") {
    return "تم ربط أدلة من الجهاز والشبكة على نفس الأصل، وهذا يعطي سياقًا أقوى من تنبيه منفرد.";
  }

  if (classification === "network") {
    return "تنبيه شبكي مرتبط بالأصل بعد حل هوية IP، ويحتاج مراجعة الوجهة أو المصدر وتكرار الاتصال.";
  }

  if (severity >= 7) {
    return "تنبيه عالي من Wazuh على مستوى الجهاز، وتكراره أو شدته قد يدل على سلوك غير طبيعي.";
  }

  if (count > 50) {
    return "حدث متكرر بكثافة على نفس الأصل، وقد يكون ضجيجًا أو مؤشرًا يحتاج ضبط قاعدة أو تحقيق.";
  }

  return "حدث مرتبط بالأصل يحتاج مراجعة ضمن سياقه الزمني وبقية الأدلة.";
}

function recommendation(item: WorkbenchItem, classification: string): string {
  const severity = n(item.severity);

  if (classification === "hybrid" && severity >= 5) {
    return "افتح تقرير الأصل، راجع القضية المرتبطة، وضع الأصل تحت مراقبة قصيرة إذا لم يكن مراقبًا.";
  }

  if (classification === "network") {
    return "راجع IPs المرتبطة، وتأكد أن الوجهة ليست خدمة موثوقة قبل أي حظر.";
  }

  if (severity >= 7) {
    return "راجع أدلة Wazuh، ثم اربطها بقضية أو فعّل مراقبة الأصل قبل تنفيذ إجراء عالي التأثير.";
  }

  return "راقب التكرار، ولا تنفذ استجابة مؤثرة قبل وجود سياق إضافي.";
}

function priority(item: WorkbenchItem, classification: string): number {
  const severity = n(item.severity);
  const count = n(item.count);
  const classBoost = classification === "hybrid" ? 35 : classification === "network" ? 18 : 10;
  const severityBoost = Math.min(50, severity * 6);
  const countBoost = Math.min(25, Math.log10(Math.max(1, count)) * 10);

  return Math.round(classBoost + severityBoost + countBoost);
}

function transformItem(item: WorkbenchItem, sampleLimit: number): WorkbenchItem {
  const children = Array.isArray(item.children) ? item.children : [];
  const classification = classify(item);
  const sources = sourceSet(item);
  const wazuhEvents = children.filter((child) => String(child.source || "").toLowerCase() === "wazuh").length;
  const suricataEvents = children.filter((child) => String(child.source || "").toLowerCase() === "suricata").length;
  const sample = children.slice(0, sampleLimit);

  const cleaned: WorkbenchItem = {
    ...item,
    classification: item.classification || classification,
    children_count: item.children_count ?? children.length,
    children_sample: item.children_sample || sample,
    hybrid_context: item.hybrid_context || {
      wazuh_events: wazuhEvents,
      suricata_events: suricataEvents,
      sources,
    },
    relationship_summary:
      item.relationship_summary ||
      (classification === "hybrid"
        ? `ارتباط بين ${wazuhEvents} حدث Wazuh و ${suricataEvents} حدث Suricata على ${item.target || "الأصل"}`
        : classification === "network"
          ? `تنبيه شبكة مرتبط بـ ${item.target || "أصل غير محدد"}`
          : `تنبيه جهاز مرتبط بـ ${item.target || "أصل غير محدد"}`),
    why_ar: item.why_ar || why(item, classification),
    recommendation_ar: item.recommendation_ar || recommendation(item, classification),
    operational_priority: item.operational_priority ?? priority(item, classification),
  };

  delete cleaned.children;
  return cleaned;
}

function counts(items: WorkbenchItem[]) {
  return {
    host: items.filter((item) => item.classification === "host").length,
    network: items.filter((item) => item.classification === "network").length,
    hybrid: items.filter((item) => item.classification === "hybrid").length,
    high: items.filter((item) => n(item.severity) >= 7).length,
  };
}

async function jsonSafe(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text.trim()) return {};

  try {
    return JSON.parse(text) as unknown;
  } catch {
    return { ok: false, error: "upstream_non_json", status: res.status, body: text.slice(0, 800) };
  }
}

export async function GET(req: NextRequest) {
  const url = new URL(req.url);
  const sampleLimit = Math.max(1, Math.min(25, n(url.searchParams.get("sample_limit"), 8)));
  const includeChildren = url.searchParams.get("include_children") === "true";

  const upstream = new URL("/alerts/workbench", CORE_BASE);
  upstream.search = url.search;
  upstream.searchParams.delete("sample_limit");
  upstream.searchParams.delete("include_children");

  try {
    const res = await fetch(upstream.toString(), { cache: "no-store" });
    const raw = (await jsonSafe(res)) as WorkbenchResponse;
    const rawItems = asItems(asObj(raw).items);
    const transformed = rawItems
      .map((item) => {
        const next = transformItem(item, sampleLimit);
        if (includeChildren && Array.isArray(item.children)) {
          next.children = item.children;
        }
        return next;
      })
      .sort((a, b) => n(b.operational_priority) - n(a.operational_priority));

    const body: WorkbenchResponse = {
      ...raw,
      items: transformed,
      ui_quality: {
        children_mode: includeChildren ? "full" : "sample",
        sample_limit: sampleLimit,
        counts: counts(transformed),
      },
    };

    return NextResponse.json(body, { status: res.ok ? 200 : res.status });
  } catch (error) {
    return NextResponse.json(
      {
        ok: false,
        error: "core_unreachable",
        detail: error instanceof Error ? error.message : String(error),
      },
      { status: 502 }
    );
  }
}
