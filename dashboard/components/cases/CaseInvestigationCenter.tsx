"use client";

function sxdrClassLabelAr(value: any, source?: any, title?: any) {
  const v = String(value || "").toLowerCase();
  const s = String(source || "").toLowerCase();
  const text = `${v} ${String(title || "").toLowerCase()}`;
  if (v === "critical_signal") return "إشارة حرجة";
  if (v === "security_signal") return "إشارة أمنية";
  if (v === "compliance_baseline") return "معيار امتثال";
  if (v === "operational") return "تشغيلي";
  if (v === "security_context") return "سياق أمني";
  if (v === "network_stream") return "سلوك اتصال";
  if (v === "security_signature") return "توقيع أمني";
  if ((v === "unknown" || !v) && (s.includes("suricata") || text.includes("gpl attack_response") || text.includes("signature"))) return "توقيع أمني";
  if (v === "unknown") return "غير مصنف";
  return String(value || "—");
}


import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { SilentLivePulse } from "@/components/realtime/SilentLivePulse";
import { formatDate, truncate } from "@/lib/ux/format";
import { caseStatusLabel, severityLabel } from "@/lib/ux/status";
import { normalizeRecommendationPayload } from "@/lib/ux/actions";
import { normalizeTruth, truthLabel } from "@/lib/ux/response";

type UnknownRecord = Record<string, unknown>;
type TabName = "story" | "evidence" | "timeline" | "actions";
type CaseDetailPayload = { serverNowIso?: string; caseItem?: unknown; actions?: unknown[]; recommendation?: unknown };
type EvidenceBuckets = { host: UnknownRecord[]; network: UnknownRecord[]; mixed: UnknownRecord[] };
type ActionRow = { id: string; kind: string; label: string; target: string; actor: string; truth: string; reason: string; createdAt: string; count: number };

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

function classifyEvidence(item: UnknownRecord) {
  const joined = `${item.source || ""} ${item.event_source || ""} ${item.type || ""} ${item.rule || ""} ${item.title_ar || ""}`.toLowerCase();
  if (/suricata|network|flow|dns|http|tls|src_ip|dst_ip|alert/.test(joined)) return "network";
  if (/wazuh|host|endpoint|agent|process|file|rootcheck|syscheck|apparmor|usb/.test(joined)) return "host";
  return "mixed";
}

function evidenceBuckets(caseItem: UnknownRecord): EvidenceBuckets {
  const evidence = asArray(caseItem.evidence).map(asRecord);
  const sourceSummary = asRecord(caseItem.sourceSummary || caseItem.source_summary);
  const grouped = asRecord(sourceSummary.groupedEvidence || sourceSummary.grouped_evidence || caseItem.groupedEvidence);
  const explicit = {
    host: asArray(grouped.host).map(asRecord),
    network: asArray(grouped.network).map(asRecord),
    mixed: asArray(grouped.mixed).map(asRecord),
  };
  if (explicit.host.length || explicit.network.length || explicit.mixed.length) return explicit;
  return evidence.reduce<EvidenceBuckets>((acc, item) => {
    acc[classifyEvidence(item)].push(item);
    return acc;
  }, { host: [], network: [], mixed: [] });
}

function evidenceTitle(item: UnknownRecord) {
  return firstText(item, ["title_ar", "title", "rule", "signature", "event_type", "alert"], "دليل");
}
function evidenceSource(item: UnknownRecord) {
  return firstText(item, ["source", "event_source", "agent", "src_ip", "dst_ip"], "-");
}
function evidenceTime(item: UnknownRecord) {
  return firstText(item, ["event_timestamp", "timestamp", "created_at", "ts"], "");
}
function riskClass(risk: number) {
  if (risk >= 8) return "border-red-400/30 bg-red-500/10 text-red-100";
  if (risk >= 6) return "border-amber-400/30 bg-amber-500/10 text-amber-100";
  if (risk >= 4) return "border-sky-400/25 bg-sky-500/10 text-sky-100";
  return "border-white/10 bg-white/[0.04] text-slate-200";
}
function actionLabel(value: string) {
  const key = value.toLowerCase();
  if (key.includes("apply_recommendation")) return "تنفيذ توصية";
  if (key.includes("isolate")) return "عزل أصل";
  if (key.includes("watch") || key.includes("monitor")) return "مراقبة أصل";
  if (key.includes("block")) return "block_ip";
  if (key.includes("kill")) return "إيقاف عملية";
  if (key.includes("queue")) return "تنفيذ من الطابور";
  return value || "إجراء";
}
function truthClass(value: string) {
  const key = value.toLowerCase();
  if (["تم التنفيذ", "success", "done"].includes(key)) return "border-emerald-400/20 bg-emerald-500/10 text-emerald-100";
  if (["queued_for_review", "جاهز للتنفيذ", "queued"].includes(key)) return "border-amber-400/20 bg-amber-500/10 text-amber-100";
  if (["blocked", "blocked_by_guardrail"].includes(key)) return "border-red-400/20 bg-red-500/10 text-red-100";
  return "border-white/10 bg-white/[0.04] text-slate-200";
}

function normalizeActions(items: unknown[]): ActionRow[] {
  const rows = items.map(asRecord).map((item, idx) => {
    const kind = firstText(item, ["kind", "action", "action_type"], "action");
    const target = firstText(item, ["target_value", "target", "agent", "ip"], "-");
    const actor = firstText(item, ["actor", "user", "created_by"], "system");
    const truth = firstText(item, ["truth", "status", "result"], "queued_for_review");
    const reason = firstText(item, ["reason", "rationale_ar", "summary", "description"], "-");
    const createdAt = firstText(item, ["created_at", "executed_at", "timestamp"], "");
    return { id: firstText(item, ["id", "action_id"], `action-${idx}`), kind, label: actionLabel(kind), target, actor, truth, reason, createdAt, count: 1 };
  });
  const map = new Map<string, ActionRow>();
  for (const row of rows) {
    const key = `${row.label}|${row.target}|${row.actor}|${row.truth}|${row.reason}`;
    const existing = map.get(key);
    if (existing) {
      existing.count += 1;
      if (new Date(row.createdAt || 0).getTime() > new Date(existing.createdAt || 0).getTime()) existing.createdAt = row.createdAt;
    } else {
      map.set(key, { ...row });
    }
  }
  return Array.from(map.values()).sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime());
}

function attackStory(item: UnknownRecord, buckets: EvidenceBuckets, recommendation: UnknownRecord): string[] {
  const title = firstText(item, ["title_ar", "title"], "قضية أمنية");
  const target = firstText(item, ["target_value", "target", "agent", "asset"], "الأصل");
  const story: string[] = [];
  story.push(`بدأ التحقيق من: ${title}.`);
  if (target !== "-") story.push(`الأصل المحوري في القضية هو ${target}.`);
  if (buckets.host.length && buckets.network.length) story.push("تم جمع دليل من الجهاز ودليل من الشبكة، وهذا يجعلها قضية هجينة وليست إنذارًا منفصلًا.");
  else if (buckets.host.length) story.push("الأدلة الحالية تأتي من الجهاز؛ نحتاج ربطها بسياق الشبكة إن وجد.");
  else if (buckets.network.length) story.push("الأدلة الحالية من الشبكة؛ نحتاج تحديد الجهاز أو المستخدم المتأثر بدقة.");
  if (Object.keys(recommendation).length) story.push(`المحرك يقترح: ${firstText(recommendation, ["title_ar", "action", "kind"], "إجراء مراجعة")}.`);
  return story;
}

export function CaseInvestigationCenter({ locale, caseId }: { locale: string; caseId: string }) {
  const [payload, setPayload] = useState<CaseDetailPayload | null>(null);
  const [tab, setTab] = useState<TabName>("story");
  const [feedback, setFeedback] = useState("");

  const fetchAll = useCallback(async () => {
    const res = await fetch(`/api/overview/cases/${encodeURIComponent(caseId)}`, { cache: "no-store" });
    setPayload((await res.json()) as CaseDetailPayload);
  }, [caseId]);

  useEffect(() => {
    fetchAll();
  }, [fetchAll]);

  const item = asRecord(payload?.caseItem);
  const buckets = useMemo(() => evidenceBuckets(item), [item]);
  const evidence = [...buckets.host, ...buckets.network, ...buckets.mixed];
  const recommendation = asRecord(payload?.recommendation);
  const actions = useMemo(() => normalizeActions(asArray(payload?.actions)), [payload?.actions]);
  const story = useMemo(() => attackStory(item, buckets, recommendation), [item, buckets, recommendation]);

  const title = firstText(item, ["title_ar", "title", "name"], "قضية أمنية");
  const summary = firstText(item, ["summary_ar", "summary", "description"], "لا يوجد ملخص كافٍ.");
  const target = firstText(item, ["target_value", "target", "agent", "asset"], "-");
  const risk = num(item.risk_level ?? item.severity, 0);
  const status = firstText(item, ["status"], "open");
  const confidence = firstText(item, ["confidence"], "-");

  async function executeRecommendation() {
    if (!Object.keys(recommendation).length) return;
    setFeedback("جارِ إرسال التوصية إلى محرك الاستجابة...");
    const body = normalizeRecommendationPayload({ ...recommendation, case_id: caseId, target_value: target });
    const res = await fetch("/api/response/execute", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const parsed = asRecord(await res.json());
    setFeedback(`النتيجة: ${truthLabel(locale, normalizeTruth(text(parsed.truth, "queued_for_review")))}`);
    await fetchAll();
  }

  if (!payload) return <main className="p-4 text-sm text-slate-300">جارِ تحميل القضية...</main>;
  if (!Object.keys(item).length) return <main className="p-4 text-sm text-slate-300">القضية غير موجودة.</main>;

  return (
    <main className="h-[calc(100vh-2rem)] min-h-[720px] overflow-hidden text-sm text-slate-200" dir="rtl">
      <SilentLivePulse onPulse={fetchAll} intervalMs={12000} throttleMs={1200} />
      <section className="grid h-full grid-cols-[minmax(0,1fr)_320px] gap-3">
        <div className="grid min-w-0 grid-rows-[auto_minmax(0,1fr)] overflow-hidden rounded-2xl border border-white/10 bg-slate-950/45">
          <header className="border-b border-white/10 p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[11px] text-slate-500">Case • {caseId}</div>
                <h1 className="mt-1 text-2xl font-black leading-9 text-white">{title}</h1>
                <p className="mt-1 max-w-5xl text-xs leading-6 text-slate-300">{truncate(summary, 360)}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Link href={`/${locale}/cases`} className="rounded-xl border border-white/10 bg-white/[0.035] px-3 py-2 text-xs font-bold text-slate-200">كل القضايا</Link>
                <Link href={`/${locale}/response`} className="rounded-xl border border-white/10 bg-white/[0.035] px-3 py-2 text-xs font-bold text-slate-200">مركز الاستجابة</Link>
                <button onClick={executeRecommendation} disabled={!Object.keys(recommendation).length} className="rounded-xl border border-cyan-300/25 bg-cyan-400/10 px-3 py-2 text-xs font-bold text-cyan-100 disabled:opacity-40">تنفيذ التوصية</button>
              </div>
            </div>
            {feedback ? <div className="mt-3 rounded-xl border border-cyan-300/20 bg-cyan-400/10 p-2 text-xs text-cyan-100">{feedback}</div> : null}
            <div className="mt-4 grid grid-cols-5 gap-2">
              <Info label="الأصل" value={target} />
              <Info label="الحالة" value={caseStatusLabel(locale, status)} />
              <Info label="الخطورة" value={severityLabel(locale, risk)} className={riskClass(risk)} />
              <Info label="الثقة" value={confidence} />
              <Info label="الأدلة" value={`${evidence.length}`} />
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              <Tab active={tab === "story"} onClick={() => setTab("story")}>قصة الهجوم</Tab>
              <Tab active={tab === "evidence"} onClick={() => setTab("evidence")}>الأدلة</Tab>
              <Tab active={tab === "timeline"} onClick={() => setTab("timeline")}>الزمنية</Tab>
              <Tab active={tab === "actions"} onClick={() => setTab("actions")}>الإجراءات</Tab>
            </div>
          </header>

          <div className="min-h-0 overflow-auto p-4">
            {tab === "story" ? <StoryView story={story} recommendation={recommendation} buckets={buckets} /> : null}
            {tab === "evidence" ? <EvidenceView buckets={buckets} /> : null}
            {tab === "timeline" ? <EvidenceTimelineView locale={locale} items={evidence} /> : null}
            {tab === "actions" ? <ActionsView locale={locale} actions={actions} /> : null}
          </div>
        </div>

        <aside className="min-h-0 overflow-auto rounded-2xl border border-white/10 bg-slate-950/55 p-3">
          <Panel title="قرار المحلل">
            <div className="text-xs leading-6 text-slate-300">
              {buckets.host.length && buckets.network.length ? "هذه قضية هجينة: لا تتعامل معها كإنذار منفصل. راجع التسلسل ثم قرر الاحتواء." : "القضية تحتاج ربطًا إضافيًا قبل اتخاذ إجراء عالي الأثر."}
            </div>
          </Panel>
          <Panel title="إجراءات سريعة" className="mt-3">
            <div className="grid gap-2">
              <SideButton>إضافة ملاحظة</SideButton>
              <SideButton>طلب مراقبة الأصل</SideButton>
              <SideButton danger>طلب عزل الأصل</SideButton>
              <SideButton>المساعد الذكي لاحقًا</SideButton>
            </div>
          </Panel>
          <Panel title="أحدث الإجراءات" className="mt-3">
            <ActionsView locale={locale} actions={actions.slice(0, 4)} compact />
          </Panel>
        </aside>
      </section>
    </main>
  );
}

function StoryView({ story, recommendation, buckets }: { story: string[]; recommendation: UnknownRecord; buckets: EvidenceBuckets }) {
  return (
    <div className="grid gap-3 xl:grid-cols-[minmax(0,1.25fr)_minmax(340px,0.75fr)]">
      <Panel title="قصة الهجوم المختصرة">
        <div className="space-y-2">
          {story.map((line, index) => <div key={line} className="grid grid-cols-[34px_minmax(0,1fr)] gap-3 rounded-xl border border-white/8 bg-white/[0.025] p-3"><div className="flex h-7 w-7 items-center justify-center rounded-full border border-cyan-300/20 bg-cyan-400/10 text-[11px] font-black text-cyan-100">{index + 1}</div><div className="text-xs leading-6 text-slate-200">{line}</div></div>)}
        </div>
      </Panel>
      <Panel title="ملخص الأدلة والقرار">
        <div className="grid grid-cols-3 gap-2 text-center text-xs">
          <MiniMetric label="جهاز" value={buckets.host.length} />
          <MiniMetric label="شبكة" value={buckets.network.length} />
          <MiniMetric label="مشتركة" value={buckets.mixed.length} />
        </div>
        <div className="mt-4 rounded-xl border border-white/8 bg-white/[0.025] p-3">
          <div className="text-xs font-black text-white">{firstText(recommendation, ["title_ar", "action", "kind"], "لا توجد توصية جاهزة")}</div>
          <p className="mt-2 text-[11px] leading-6 text-slate-400">{truncate(firstText(recommendation, ["rationale_ar", "reason", "summary", "description"], "راجع الأدلة قبل تنفيذ أي إجراء عالي الأثر."), 260)}</p>
        </div>
      </Panel>
    </div>
  );
}

function EvidenceView({ buckets }: { buckets: EvidenceBuckets }) {
  return <div className="grid gap-3 lg:grid-cols-3"><EvidenceColumn title="أدلة الجهاز" rows={buckets.host} /><EvidenceColumn title="أدلة الشبكة" rows={buckets.network} /><EvidenceColumn title="أدلة مشتركة/أخرى" rows={buckets.mixed} /></div>;
}
function EvidenceColumn({ title, rows }: { title: string; rows: UnknownRecord[] }) {
  return <Panel title={`${title} (${rows.length})`}><div className="max-h-[62vh] space-y-2 overflow-auto">{rows.length ? rows.map((row, index) => <EvidenceCard key={`${evidenceTitle(row)}-${index}`} item={row} />) : <div className="text-xs text-slate-500">لا توجد أدلة.</div>}</div></Panel>;
}
function EvidenceCard({ item }: { item: UnknownRecord }) {
  const details = [firstText(item, ["rule", "signature", "event_type"]), firstText(item, ["src_ip"]), firstText(item, ["dst_ip"]), firstText(item, ["process", "process_name"]), firstText(item, ["file", "path"])].filter(Boolean).slice(0, 3);
  return <div className="rounded-xl border border-white/8 bg-white/[0.025] p-3"><div className="text-xs font-black text-white">{evidenceTitle(item)}</div><div className="mt-1 text-[11px] text-slate-500">{evidenceSource(item)}</div>{details.length ? <div className="mt-2 flex flex-wrap gap-1">{details.map((x) => <span key={x} className="rounded-full border border-white/8 bg-black/20 px-2 py-0.5 text-[10px] text-slate-400">{x}</span>)}</div> : null}</div>;
}
function EvidenceTimelineView({ locale, items }: { locale: string; items: UnknownRecord[] }) {
  const rows = [...items].sort((a, b) => new Date(evidenceTime(a) || 0).getTime() - new Date(evidenceTime(b) || 0).getTime());
  return <Panel title="الزمنية الموحدة"><div className="space-y-2">{rows.length ? rows.map((row, index) => <div key={index} className="grid grid-cols-[150px_minmax(0,1fr)] gap-3 rounded-xl border border-white/8 bg-white/[0.025] p-3"><div className="text-[11px] text-slate-500">{formatDate(locale, evidenceTime(row))}</div><div><div className="text-xs font-black text-white">{evidenceTitle(row)}</div><div className="mt-1 text-[11px] text-slate-500">{evidenceSource(row)}</div></div></div>) : <div className="text-xs text-slate-500">لا توجد أحداث.</div>}</div></Panel>;
}
function ActionsView({ locale, actions, compact = false }: { locale: string; actions: ActionRow[]; compact?: boolean }) {
  if (!actions.length) return <div className="text-xs text-slate-500">لا توجد إجراءات.</div>;
  return <div className="space-y-2">{actions.map((row) => <div key={`${row.id}-${row.count}`} className="rounded-xl border border-white/8 bg-white/[0.025] p-3"><div className="flex items-center justify-between gap-2"><div className="min-w-0"><div className="truncate text-xs font-black text-white">{row.label}{row.count > 1 ? ` × ${row.count}` : ""}</div><div className="mt-1 truncate text-[11px] text-slate-500">{row.target} • {row.actor}</div></div><span className={`rounded-full border px-2 py-1 text-[10px] ${truthClass(row.truth)}`}>{truthLabel(locale, normalizeTruth(row.truth))}</span></div>{!compact ? <div className="mt-2 text-[11px] leading-5 text-slate-400">{truncate(row.reason, 170)}</div> : null}<div className="mt-2 text-[10px] text-slate-600">{formatDate(locale, row.createdAt)}</div></div>)}</div>;
}
function Panel({ title, children, className = "" }: { title: string; children: React.ReactNode; className?: string }) { return <section className={`rounded-2xl border border-white/10 bg-slate-950/35 ${className}`}><div className="border-b border-white/8 px-4 py-3 text-xs font-black text-white">{title}</div><div className="p-4">{children}</div></section>; }
function Info({ label, value, className = "border-white/10 bg-white/[0.035] text-slate-200" }: { label: string; value: string; className?: string }) { return <div className={`rounded-xl border p-3 ${className}`}><div className="text-[10px] text-slate-500">{label}</div><div className="mt-1 truncate text-xs font-black">{value}</div></div>; }
function Tab({ active, onClick, children }: { active: boolean; onClick: () => void; children: string }) { return <button onClick={onClick} className={`rounded-lg border px-3 py-1.5 text-xs font-bold ${active ? "border-cyan-300/30 bg-cyan-400/10 text-cyan-100" : "border-white/8 bg-white/[0.02] text-slate-400 hover:text-white"}`}>{children}</button>; }
function MiniMetric({ label, value }: { label: string; value: number }) { return <div className="rounded-xl border border-white/8 bg-white/[0.025] p-3"><div className="text-base font-black text-white">{value}</div><div className="text-[10px] text-slate-500">{label}</div></div>; }
function SideButton({ children, danger = false }: { children: string; danger?: boolean }) { return <button className={`rounded-xl border px-3 py-2 text-xs font-bold ${danger ? "border-red-400/25 bg-red-500/10 text-red-100" : "border-white/10 bg-white/[0.035] text-slate-200 hover:bg-white/[0.06]"}`}>{children}</button>; }
