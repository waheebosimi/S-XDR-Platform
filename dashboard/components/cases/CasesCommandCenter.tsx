"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { SilentLivePulse } from "@/components/realtime/SilentLivePulse";
import { formatDate, truncate } from "@/lib/ux/format";
import { caseStatusLabel, severityLabel } from "@/lib/ux/status";

type UnknownRecord = Record<string, unknown>;
type SourceClass = "hybrid" | "host" | "network" | "unknown";
type ViewMode = "active" | "hybrid" | "high" | "closed";

type CasesPayload = {
  serverNowIso?: string;
  cases?: unknown[];
  recommendations?: unknown[];
  pending?: unknown[];
  "جاهز للتنفيذ"?: unknown[];
};

type CaseRow = {
  id: string;
  title: string;
  summary: string;
  status: string;
  risk: number;
  confidence: number;
  target: string;
  updatedAt: string;
  evidenceCount: number;
  pendingCount: number;
  sourceClass: SourceClass;
  recommendationTitle: string;
  story: string[];
  priority: number;
};

const asRecord = (value: unknown): UnknownRecord =>
  value && typeof value === "object" && !Array.isArray(value) ? (value as UnknownRecord) : {};
const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const text = (value: unknown, fallback = ""): string => {
  const out = String(value ?? "").trim();
  return out || fallback;
};
const num = (value: unknown, fallback = 0): number => {
  const out = Number(value);
  return Number.isFinite(out) ? out : fallback;
};
const firstText = (item: UnknownRecord, keys: string[], fallback = "") => {
  for (const key of keys) {
    const value = text(item[key]);
    if (value) return value;
  }
  return fallback;
};
const caseIdOf = (item: UnknownRecord) => firstText(item, ["id", "case_id", "incident_id"], "case-unknown");

function sourceClassOf(item: UnknownRecord): SourceClass {
  const evidence = asArray(item.evidence).map(asRecord);
  const joined = [item.classification, item.source_class, item.case_type, item.title_ar, item.summary_ar, ...evidence.map((ev) => `${ev.source || ""} ${ev.event_source || ""} ${ev.type || ""}`)]
    .join(" ")
    .toLowerCase();
  const host = /wazuh|host|endpoint|agent|process|file|rootcheck|syscheck|usb|apparmor/.test(joined);
  const network = /suricata|network|flow|dns|http|tls|src_ip|dst_ip|beacon|connection/.test(joined);
  if (host && network) return "hybrid";
  if (host) return "host";
  if (network) return "network";
  return "unknown";
}

function sourceLabel(value: SourceClass) {
  if (value === "hybrid") return "جهاز + شبكة";
  if (value === "host") return "جهاز";
  if (value === "network") return "شبكة";
  return "غير محدد";
}

function riskClass(risk: number) {
  if (risk >= 8) return "border-red-400/30 bg-red-500/10 text-red-100";
  if (risk >= 6) return "border-amber-400/30 bg-amber-500/10 text-amber-100";
  if (risk >= 4) return "border-sky-400/25 bg-sky-500/10 text-sky-100";
  return "border-white/10 bg-white/[0.04] text-slate-200";
}

function statusClass(status: string) {
  const value = status.toLowerCase();
  if (["closed", "resolved"].includes(value)) return "border-emerald-400/20 bg-emerald-500/10 text-emerald-100";
  if (["in_review", "investigating"].includes(value)) return "border-cyan-400/20 bg-cyan-500/10 text-cyan-100";
  return "border-amber-400/20 bg-amber-500/10 text-amber-100";
}

function makeStory(item: UnknownRecord, recTitle: string, pendingCount: number): string[] {
  const source = sourceClassOf(item);
  const target = firstText(item, ["target_value", "target", "agent", "asset"], "الأصل");
  const evidenceCount = asArray(item.evidence).length;
  const story: string[] = [];
  if (source === "hybrid") story.push("تم ربط دليل من الجهاز مع دليل من الشبكة ضمن نفس التحقيق.");
  if (source === "host") story.push("القضية مبنية أساسًا على مؤشر من الجهاز أو الوكيل.");
  if (source === "network") story.push("القضية مبنية أساسًا على نشاط شبكي يحتاج ربطه بجهاز.");
  if (target !== "-") story.push(`الأصل المحوري: ${target}.`);
  if (evidenceCount > 0) story.push(`عدد الأدلة المجمعة: ${evidenceCount}.`);
  if (pendingCount > 0) story.push("يوجد قرار استجابة ينتظر المراجعة.");
  if (recTitle) story.push(`التوصية الحالية: ${recTitle}.`);
  return story.slice(0, 4);
}

function normalizeRows(payload: CasesPayload): CaseRow[] {
  const recommendations = asArray(payload.recommendations).map(asRecord);
  const pending = asArray(payload.pending || payload["جاهز للتنفيذ"]).map(asRecord);

  return asArray(payload.cases)
    .map(asRecord)
    .map((item) => {
      const id = caseIdOf(item);
      const target = firstText(item, ["target_value", "target", "agent", "agent_name", "asset"], "-");
      const evidenceCount = asArray(item.evidence).length;
      const risk = num(item.risk_level ?? item.severity ?? item.score, 0);
      const confidence = num(item.confidence, 0);
      const status = firstText(item, ["status"], "open");
      const rec = recommendations.find((r) => text(r.case_id) === id || text(r.target_value) === target) || null;
      const pendingCount = pending.filter((p) => text(p.case_id || p.incident_id) === id || text(p.target_value) === target).length;
      const recommendationTitle = rec ? firstText(rec, ["title_ar", "action_ar", "action", "kind"], "توصية متاحة") : "";
      const priority = risk * 100 + confidence * 10 + evidenceCount * 8 + pendingCount * 25 + (sourceClassOf(item) === "hybrid" ? 40 : 0);
      return {
        id,
        title: firstText(item, ["title_ar", "title", "name"], "قضية أمنية"),
        summary: firstText(item, ["summary_ar", "summary", "description"], "لا يوجد ملخص كافٍ."),
        status,
        risk,
        confidence,
        target,
        updatedAt: firstText(item, ["updated_at", "last_seen", "created_at", "event_timestamp"], ""),
        evidenceCount,
        pendingCount,
        sourceClass: sourceClassOf(item),
        recommendationTitle,
        story: makeStory(item, recommendationTitle, pendingCount),
        priority,
      } satisfies CaseRow;
    })
    .sort((a, b) => b.priority - a.priority);
}

export function CasesCommandCenter({ locale }: { locale: string }) {
  const [payload, setPayload] = useState<CasesPayload | null>(null);
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<ViewMode>("active");
  const [selectedId, setSelectedId] = useState("");

  const fetchAll = useCallback(async () => {
    const res = await fetch("/api/overview/cases", { cache: "no-store" });
    setPayload((await res.json()) as CasesPayload);
  }, []);

  useEffect(() => {
    fetchAll();
  }, [fetchAll]);

  const allRows = useMemo(() => (payload ? normalizeRows(payload) : []), [payload]);
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return allRows.filter((row) => {
      const matchesQuery = !q || `${row.title} ${row.summary} ${row.target} ${row.id}`.toLowerCase().includes(q);
      const closed = ["closed", "resolved"].includes(row.status.toLowerCase());
      const matchesMode =
        mode === "active" ? !closed : mode === "closed" ? closed : mode === "hybrid" ? row.sourceClass === "hybrid" : row.risk >= 7;
      return matchesQuery && matchesMode;
    });
  }, [allRows, mode, query]);

  useEffect(() => {
    if (!selectedId && rows[0]?.id) setSelectedId(rows[0].id);
    if (selectedId && rows.length && !rows.some((row) => row.id === selectedId)) setSelectedId(rows[0].id);
  }, [rows, selectedId]);

  const selected = rows.find((row) => row.id === selectedId) || rows[0] || null;
  const activeCount = allRows.filter((row) => !["closed", "resolved"].includes(row.status.toLowerCase())).length;
  const hybridCount = allRows.filter((row) => row.sourceClass === "hybrid").length;
  const pendingCount = allRows.reduce((sum, row) => sum + row.pendingCount, 0);

  if (!payload) return <main className="p-4 text-sm text-slate-300">جارِ تحميل القضايا...</main>;

  return (
    <main className="h-[calc(100vh-2rem)] min-h-[720px] overflow-hidden text-sm text-slate-200" dir="rtl">
      <SilentLivePulse onPulse={fetchAll} intervalMs={12000} throttleMs={1200} />
      <section className="grid h-full grid-cols-[360px_minmax(0,1fr)] gap-3">
        <aside className="grid min-h-0 grid-rows-[auto_auto_minmax(0,1fr)] rounded-2xl border border-white/10 bg-slate-950/55">
          <header className="border-b border-white/10 p-3">
            <div className="text-base font-black text-white">القضايا</div>
            <div className="mt-1 text-[11px] text-slate-500">قائمة تشغيل للمحلل، مرتبة حسب الأولوية وليس حسب الشكل.</div>
            <div className="mt-3 grid grid-cols-3 gap-2 text-center text-[11px]">
              <Metric label="نشطة" value={activeCount} />
              <Metric label="هجينة" value={hybridCount} tone="cyan" />
              <Metric label="قرارات" value={pendingCount} tone="amber" />
            </div>
          </header>

          <div className="border-b border-white/10 p-3">
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="بحث بعنوان، أصل، أو رقم قضية..."
              className="w-full rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-xs text-white outline-none placeholder:text-slate-600 focus:border-cyan-300/35"
            />
            <div className="mt-2 grid grid-cols-4 gap-1 text-[10px]">
              <ModeButton active={mode === "active"} onClick={() => setMode("active")}>نشطة</ModeButton>
              <ModeButton active={mode === "hybrid"} onClick={() => setMode("hybrid")}>هجينة</ModeButton>
              <ModeButton active={mode === "high"} onClick={() => setMode("high")}>مرتفعة</ModeButton>
              <ModeButton active={mode === "closed"} onClick={() => setMode("closed")}>مغلقة</ModeButton>
            </div>
          </div>

          <div className="min-h-0 overflow-auto p-2">
            {rows.length ? rows.map((row) => (
              <button
                key={row.id}
                type="button"
                onClick={() => setSelectedId(row.id)}
                className={`mb-2 block w-full rounded-xl border p-3 text-right transition ${selected?.id === row.id ? "border-cyan-300/35 bg-cyan-400/[0.08]" : "border-white/8 bg-white/[0.025] hover:bg-white/[0.045]"}`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate text-[13px] font-black text-white">{row.title}</div>
                    <div className="mt-1 truncate text-[11px] text-slate-500">{row.target} • {sourceLabel(row.sourceClass)}</div>
                  </div>
                  <span className={`rounded-full border px-2 py-1 text-[10px] ${riskClass(row.risk)}`}>{severityLabel(locale, row.risk)}</span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1 text-[10px]">
                  <Tag className={statusClass(row.status)}>
                    {caseStatusLabel(locale, row.status)}
                  </Tag>

                  <Tag>{`${row.evidenceCount} أدلة`}</Tag>

                  {row.pendingCount ? (
                    <Tag className="border-amber-400/20 bg-amber-500/10 text-amber-100">
                      {`${row.pendingCount} قرار`}
                    </Tag>
                  ) : null}
                </div>
              </button>
            )) : <div className="p-4 text-center text-xs text-slate-500">لا توجد قضايا مطابقة.</div>}
          </div>
        </aside>

        <section className="min-w-0 overflow-hidden rounded-2xl border border-white/10 bg-slate-950/45">
          {selected ? <CasePreview locale={locale} item={selected} /> : <div className="p-6 text-slate-400">اختر قضية.</div>}
        </section>
      </section>
    </main>
  );
}

function CasePreview({ locale, item }: { locale: string; item: CaseRow }) {
  return (
    <div className="grid h-full grid-rows-[auto_minmax(0,1fr)]">
      <header className="border-b border-white/10 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="text-[11px] text-slate-500">Case • {item.id}</div>
            <h1 className="mt-1 text-2xl font-black leading-9 text-white">{item.title}</h1>
            <p className="mt-1 max-w-5xl text-xs leading-6 text-slate-300">{truncate(item.summary, 320)}</p>
          </div>
          <div className="flex gap-2">
            <Link href={`/${locale}/cases/${encodeURIComponent(item.id)}`} className="rounded-xl border border-cyan-300/25 bg-cyan-400/10 px-3 py-2 text-xs font-bold text-cyan-100">فتح التحقيق</Link>
            <Link href={`/${locale}/response`} className="rounded-xl border border-white/10 bg-white/[0.035] px-3 py-2 text-xs font-bold text-slate-200 hover:bg-white/[0.06]">الاستجابة</Link>
          </div>
        </div>
        <div className="mt-4 grid grid-cols-5 gap-2">
          <Info label="الأصل" value={item.target} />
          <Info label="المصدر" value={sourceLabel(item.sourceClass)} />
          <Info label="الحالة" value={caseStatusLabel(locale, item.status)} className={statusClass(item.status)} />
          <Info label="الخطورة" value={severityLabel(locale, item.risk)} className={riskClass(item.risk)} />
          <Info label="الثقة" value={`${Math.round(item.confidence * 100) / 100}`} />
        </div>
      </header>
      <div className="min-h-0 overflow-auto p-4">
        <div className="grid gap-3 xl:grid-cols-[minmax(0,1.3fr)_minmax(320px,0.7fr)]">
          <section className="rounded-2xl border border-white/10 bg-black/10">
            <div className="border-b border-white/8 px-4 py-3 text-xs font-black text-white">قصة التحقيق المختصرة</div>
            <div className="space-y-2 p-4">
              {item.story.length ? item.story.map((line, index) => (
                <div key={line} className="grid grid-cols-[34px_minmax(0,1fr)] gap-3 rounded-xl border border-white/8 bg-white/[0.025] p-3">
                  <div className="flex h-7 w-7 items-center justify-center rounded-full border border-cyan-300/20 bg-cyan-400/10 text-[11px] font-black text-cyan-100">{index + 1}</div>
                  <div className="text-xs leading-6 text-slate-200">{line}</div>
                </div>
              )) : <div className="text-xs text-slate-500">لا توجد قصة كافية لهذه القضية.</div>}
            </div>
          </section>

          <section className="rounded-2xl border border-white/10 bg-black/10">
            <div className="border-b border-white/8 px-4 py-3 text-xs font-black text-white">القرار التالي</div>
            <div className="p-4">
              <div className="text-sm font-black text-white">{item.recommendationTitle || "التحقيق قبل التنفيذ"}</div>
              <p className="mt-2 text-xs leading-6 text-slate-400">
                {item.pendingCount ? "يوجد قرار يحتاج مراجعة. افتح مركز الاستجابة للاعتماد أو التأجيل." : "لا يوجد قرار معلق. راجع الأدلة ثم أنشئ توصية أو اربط القضية بحادث."}
              </p>
              <div className="mt-4 grid gap-2">
                <Link href={`/${locale}/cases/${encodeURIComponent(item.id)}`} className="rounded-xl border border-cyan-300/25 bg-cyan-400/10 px-3 py-2 text-center text-xs font-bold text-cyan-100">افتح مسار التحقيق</Link>
                <Link href={`/${locale}/alerts?case=${encodeURIComponent(item.id)}`} className="rounded-xl border border-white/10 bg-white/[0.035] px-3 py-2 text-center text-xs font-bold text-slate-200">اعرض أدلة التنبيهات</Link>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

function Metric({ label, value, tone = "default" }: { label: string; value: number; tone?: "default" | "cyan" | "amber" }) {
  const color = tone === "cyan" ? "text-cyan-100" : tone === "amber" ? "text-amber-100" : "text-white";
  return <div className="rounded-xl border border-white/8 bg-white/[0.025] p-2"><div className={`text-base font-black ${color}`}>{value}</div><div className="text-[10px] text-slate-500">{label}</div></div>;
}
function ModeButton({ active, onClick, children }: { active: boolean; onClick: () => void; children: string }) {
  return <button onClick={onClick} className={`rounded-lg border px-2 py-1.5 ${active ? "border-cyan-300/30 bg-cyan-400/10 text-cyan-100" : "border-white/8 bg-white/[0.02] text-slate-400 hover:text-white"}`}>{children}</button>;
}
function Tag({ children, className = "border-white/10 bg-white/[0.04] text-slate-300" }: { children: string | number; className?: string }) {
  return <span className={`rounded-full border px-2 py-0.5 ${className}`}>{children}</span>;
}
function Info({ label, value, className = "border-white/10 bg-white/[0.035] text-slate-200" }: { label: string; value: string; className?: string }) {
  return <div className={`rounded-xl border p-3 ${className}`}><div className="text-[10px] text-slate-500">{label}</div><div className="mt-1 truncate text-xs font-black">{value}</div></div>;
}
