"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Printer } from "lucide-react";
import { evidenceClassificationLabel, normalizeResponseStatus, responseActionLabel, responseStatusLabel, responseSafetyLabel, shouldShowExecutionProof, targetTypeLabel } from "@/lib/sxdr/ops-contract";

type AnyObj = Record<string, any>;

async function api(path: string) {
  const res = await fetch(path, { cache: "no-store" });
  const text = await res.text();
  let data: any = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  if (!res.ok) throw new Error(data?.detail || data?.error || data?.raw || `${res.status}`);
  return data;
}

function arr(v: any): AnyObj[] {
  if (Array.isArray(v)) return v.filter(Boolean);
  if (Array.isArray(v?.items)) return v.items;
  if (Array.isArray(v?.groups)) return v.groups;
  if (Array.isArray(v?.cases)) return v.cases;
  if (Array.isArray(v?.response)) return v.response;
  return [];
}

function s(v: any, fallback = "—") {
  if (v === null || v === undefined || v === "") return fallback;
  if (Array.isArray(v)) return v.length ? v.join("، ") : fallback;
  return String(v);
}

function n(v: any) {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

function fmtDate(v: any) {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return s(v);
  return new Intl.DateTimeFormat("ar", { dateStyle: "short", timeStyle: "short" }).format(d);
}

function sourceLabel(v: any) {
  const key = s(v, "").toLowerCase();
  if (key === "wazuh") return "Wazuh";
  if (key === "suricata") return "Suricata";
  return s(v);
}

function classificationLabel(g: AnyObj) {
  return evidenceClassificationLabel(g);
}

function proofValue(item: AnyObj) {
  const proof = item?.result?.proof || item?.proof || item?.result || {};
  return s(proof.verification_method || proof.method || item.verification_method || item.verify_method || "دليل تشغيلي");
}

function responseTime(item: AnyObj) {
  const proof = item?.result?.proof || item?.proof || {};
  return item.executed_at || proof.executed_at || item.updated_at || item.created_at;
}

function responseActor(item: AnyObj) {
  const proof = item?.result?.proof || item?.proof || {};
  return item.executed_by || proof.actor || item.actor || item.requested_by || item.created_by;
}

function watchVerificationLabel(w: AnyObj) {
  const result = s(w.verification?.result || w.verification_result, "").toLowerCase();
  if (result.includes("matched")) return "مطابق";
  if (result.includes("no_recent")) return "بلا تطابق حديث";
  if (!result) return "غير مفحوص";
  return s(w.verification?.label_ar || w.verification?.result || w.verification_result);
}

function Badge({ children, tone = "" }: { children: any; tone?: string }) {
  return <span className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-black ${tone || "border-white/10 bg-white/[0.05] text-slate-200"}`}>{children}</span>;
}

function Metric({ label, value }: { label: string; value: any }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#080b17]/85 p-3 print:border-slate-300 print:bg-white">
      <div className="text-2xl font-black text-cyan-100 print:text-slate-950">{s(value)}</div>
      <div className="mt-1 text-[11px] text-slate-500">{label}</div>
    </div>
  );
}

function Panel({ title, children }: { title: string; children: any }) {
  return (
    <section className="report-section rounded-3xl border border-white/10 bg-[#080b17]/85 print:rounded-none print:border-slate-300 print:bg-white">
      <div className="border-b border-white/10 px-4 py-3 print:border-slate-300"><h2 className="font-black print:text-slate-950">{title}</h2></div>
      <div className="p-4">{children}</div>
    </section>
  );
}

export default function AssetReportPage({ params }: { params: { locale: string; asset: string } }) {
  const locale = params.locale === "en" ? "en" : "ar";
  const asset = decodeURIComponent(params.asset);
  const [state, setState] = useState<{ loading: boolean; error?: string; alerts?: AnyObj; cases?: AnyObj; response?: AnyObj; watchlist?: AnyObj; activeAudit?: AnyObj; blockRegistry?: AnyObj; isolation?: AnyObj }>({ loading: true });

  useEffect(() => {
    let alive = true;
    Promise.all([
      api("/api/operations/alerts").catch(() => ({ items: [] })),
      api("/api/operations/cases").catch(() => ({ items: [] })),
      api("/api/operations/response").catch(() => ({ items: [] })),
      api("/api/operations/watchlist").catch(() => ({ items: [] })),
      api("/api/operations/active-response/audit?limit=100").catch(() => ({ items: [] })),
      api("/api/operations/active-response/block-ip/registry").catch(() => ({ items: [] })),
      api(`/api/operations/active-response/isolation/readiness?asset=${encodeURIComponent(asset)}`).catch(() => ({})),
    ])
      .then(([alerts, cases, response, watchlist, activeAudit, blockRegistry, isolation]) => alive && setState({ loading: false, alerts, cases, response, watchlist, activeAudit, blockRegistry, isolation }))
      .catch((err) => alive && setState({ loading: false, error: String(err) }));
    return () => { alive = false; };
  }, [asset]);

  const alerts = arr(state.alerts).filter((x) => s(x.asset || x.target) === asset);
  const cases = arr(state.cases).filter((x) => s(x.asset) === asset);
  const responses = arr(state.response).filter((x) => s(x.asset) === asset);
  const watch = arr(state.watchlist).filter((x) => s(x.value || x.display_name) === asset || s(x.case_id) && cases.some((c) => s(c.id || c.case_id) === s(x.case_id)));
  const activeAudit = arr(state.activeAudit).filter((x) => s(x.asset || x.proof?.asset) === asset);
  const blocked = arr(state.blockRegistry).filter((x) => s(x.asset) === asset);
  const isolation = state.isolation || {};

  const samples = useMemo(() => alerts.flatMap((g) => arr(g.samples).map((sample) => ({ ...sample, __group: g }))).slice(0, 100), [alerts]);

  if (state.loading) return <main className="p-5 text-slate-100">جاري تجهيز تقرير الأصل...</main>;
  if (state.error) return <main className="p-5 text-rose-100">تعذر تحميل التقرير: {state.error}</main>;

  return (
    <main dir="rtl" className="min-h-screen bg-[#050713] px-5 py-4 text-slate-100 print:bg-white print:text-slate-950">
      <style>{`
          /* S-XDR report screen theme */
          html, body { background: #050713 !important; }
          .sxdr-report-mode {
            background:
              radial-gradient(circle at 85% 0%, rgba(34,211,238,.10), transparent 28%),
              radial-gradient(circle at 10% 12%, rgba(168,85,247,.08), transparent 28%),
              linear-gradient(180deg, #050713 0%, #070b18 55%, #050713 100%) !important;
          }
          .sxdr-report-mode header,
          .sxdr-report-mode .report-section {
            background: rgba(8, 11, 23, .94) !important;
            border-color: rgba(255,255,255,.10) !important;
          }
          .sxdr-report-mode table thead {
            background: rgba(255,255,255,.045) !important;
          }
          .sxdr-report-mode table tr {
            border-color: rgba(255,255,255,.10) !important;
          }
          .sxdr-report-mode a,
          .sxdr-report-mode button {
            border-color: rgba(34,211,238,.28);
          }
@media print{@page{size:A4;margin:12mm}.print-hidden{display:none!important}.report-section{break-inside:avoid;margin-bottom:12px}}`}</style>
      <header className="mb-3 rounded-3xl border border-white/10 bg-[#080b17]/90 px-5 py-4 print:rounded-none print:border-slate-300 print:bg-white">
        <div className="flex flex-wrap justify-between gap-3">
          <div>
            <div className="text-xs text-slate-500">S-XDR / تقرير أصل</div>
            <h1 className="mt-2 text-3xl font-black print:text-slate-950">{asset}</h1>
          </div>
          <button onClick={() => window.print()} className="print-hidden inline-flex items-center gap-2 rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-xs font-black text-cyan-100"><Printer className="h-4 w-4" /> طباعة / PDF</button>
        </div>
      </header>

      <section className="mb-3 grid gap-2 md:grid-cols-5">
        <Metric label="التنبيهات" value={alerts.length} />
        <Metric label="القضايا" value={cases.length} />
        <Metric label="الاستجابات" value={responses.length} />
        <Metric label="المراقبة" value={watch.length} />
        <Metric label="عينات الأحداث" value={samples.length} />
      </section>

      <section className="grid gap-3">
        <Panel title="ملخص تنفيذي للأصل">
          <div className="grid gap-3 md:grid-cols-3">
            <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-3 text-sm print:border-slate-300 print:bg-slate-50">
              <div className="text-[11px] font-bold text-slate-500">حالة الأصل</div>
              <div className="mt-1 font-black text-slate-100 print:text-slate-950">{cases.length ? "توجد قضايا مرتبطة" : alerts.length ? "توجد تنبيهات دون قضية مفتوحة" : "لا توجد مؤشرات بارزة"}</div>
            </div>
            <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-3 text-sm print:border-slate-300 print:bg-slate-50">
              <div className="text-[11px] font-bold text-slate-500">نطاق الرؤية</div>
              <div className="mt-1 font-black text-slate-100 print:text-slate-950">{alerts.filter((x) => s(x.source || x.detection_source).toLowerCase() === "wazuh").length ? "Wazuh" : "—"}{alerts.filter((x) => s(x.source || x.detection_source).toLowerCase() === "suricata").length ? " / Suricata" : ""}</div>
            </div>
            <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-3 text-sm print:border-slate-300 print:bg-slate-50">
              <div className="text-[11px] font-bold text-slate-500">الإجراءات</div>
              <div className="mt-1 font-black text-slate-100 print:text-slate-950">{responses.length ? `${responses.length} إجراء استجابة` : "لا توجد استجابات"}</div>
            </div>
          </div>
          <p className="mt-3 text-sm leading-7 text-slate-400 print:text-slate-700">
            يقدم هذا التقرير حالة الأصل من زاوية التنبيهات، القضايا، الاستجابة، المراقبة، والاستجابة النشطة. الهدف منه إعطاء صورة تشغيلية واضحة للإدارة والفريق الفني حول وضع الأصل وما تم اتخاذه أو ما يحتاج متابعة.
          </p>
        </Panel>

        <Panel title="القضايا المرتبطة">
          <div className="grid gap-2">
            {cases.map((c) => (
              <Link key={s(c.id || c.case_id)} href={`/${locale}/reports/case/${encodeURIComponent(s(c.id || c.case_id))}`} className="rounded-2xl border border-white/10 p-3 hover:bg-white/[0.04] print:border-slate-300">
                <div className="flex justify-between gap-3"><b>{s(c.title_ar)}</b><Badge>{n(c.risk_score)} خطر</Badge></div>
                <div className="mt-1 text-xs text-slate-500">{s(c.case_type)} · {fmtDate(c.updated_at)}</div>
              </Link>
            ))}
            {!cases.length ? <div className="text-xs text-slate-500">لا توجد قضايا مرتبطة.</div> : null}
          </div>
        </Panel>

        <Panel title="كل التنبيهات على الأصل">
          <div className="overflow-x-auto">
            <table className="w-full text-right text-xs">
              <thead className="bg-white/[0.035] text-slate-500 print:bg-slate-100"><tr><th className="px-3 py-2">التنبيه</th><th>المصدر</th><th>التصنيف</th><th>الخطر</th><th>العدد</th><th>آخر ظهور</th></tr></thead>
              <tbody>
                {alerts.map((g) => <tr key={s(g.group_id || g.id)} className="border-t border-white/10 print:border-slate-200"><td className="px-3 py-3"><b>{s(g.title_ar)}</b><div className="text-[10px] text-slate-500">{s(g.rule || g.original_rule || g.signature)}</div></td><td>{sourceLabel(g.source || g.sources)}</td><td>{classificationLabel(g)}</td><td>{n(g.risk_score)}</td><td>{n(g.count || g.event_count)}</td><td>{fmtDate(g.last_seen)}</td></tr>)}
                {!alerts.length ? <tr><td colSpan={6} className="p-4 text-center text-slate-500">لا توجد تنبيهات.</td></tr> : null}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title="الاستجابة والمراقبة">
          <div className="grid gap-3 xl:grid-cols-2">
            <div className="rounded-2xl border border-white/10 p-3 print:border-slate-300">
              <h3 className="mb-2 font-black">الاستجابات</h3>
              <div className="grid gap-2">{responses.map((r) => {
                const status = normalizeResponseStatus(r.status_key || r.status);
                const showProof = shouldShowExecutionProof(r);
                return (
                  <div key={s(r.id)} className="rounded-xl border border-white/10 p-2 text-xs print:border-slate-300">
                    <div className="flex flex-wrap items-center justify-between gap-2"><b>{responseActionLabel(r.action || r.action_label_ar || r.title_ar)}</b><Badge>{responseStatusLabel(status)}</Badge></div>
                    <div className="mt-1 text-slate-500">{responseSafetyLabel(r.safety_key || r.safety_level)} · {targetTypeLabel(r)}</div>
                    {showProof ? <div className="mt-1 text-slate-500">الدليل: {proofValue(r)} · المنفذ: {s(responseActor(r), "—")} · {fmtDate(responseTime(r))}</div> : null}
                  </div>
                );
              })}{!responses.length ? <div className="text-xs text-slate-500">لا توجد استجابات.</div> : null}</div>
            </div>
            <div className="rounded-2xl border border-white/10 p-3 print:border-slate-300">
              <h3 className="mb-2 font-black">المراقبة</h3>
              <div className="grid gap-2">{watch.map((w) => <div key={s(w.id)} className="rounded-xl border border-white/10 p-2 text-xs print:border-slate-300"><b>{s(w.display_name || w.value)}</b><div className="mt-1 text-slate-500">{w.active === false ? "غير نشط" : "نشط"} · مطابقات {n(w.hit_count)} · {watchVerificationLabel(w)}</div></div>)}{!watch.length ? <div className="text-xs text-slate-500">لا توجد مراقبة مرتبطة.</div> : null}</div>
            </div>
          </div>
        </Panel>

        <Panel title="الاستجابة النشطة على الأصل">
          <div className="grid gap-3 xl:grid-cols-3">
            <div className="rounded-2xl border border-rose-400/20 bg-rose-500/[0.04] p-3 print:border-slate-300 print:bg-white">
              <h3 className="mb-2 font-black text-rose-100 print:text-slate-950">IPs محظورة</h3>
              <div className="grid gap-2">{blocked.map((b) => <div key={s(b.ip)} className="rounded-xl border border-white/10 p-2 text-xs print:border-slate-300"><b>{s(b.ip)}</b><div className="mt-1 text-slate-500">{s(b.status_label_ar || b.status)} · {s(b.message_ar)}</div></div>)}{!blocked.length ? <div className="text-xs text-slate-500">لا توجد IPs محظورة لهذا الأصل.</div> : null}</div>
            </div>
            <div className="rounded-2xl border border-amber-400/20 bg-amber-500/[0.04] p-3 print:border-slate-300 print:bg-white">
              <h3 className="mb-2 font-black text-amber-100 print:text-slate-950">جاهزية العزل</h3>
              <div className="grid gap-1 text-xs text-slate-400 print:text-slate-700"><div>الحالة: {isolation.جاهز || isolation.ready ? "جاهز" : "غير جاهز"}</div><div>السبب: {s(isolation.message_ar || isolation.reason)}</div><div>الوكيل: {s(isolation.agent?.name)} / {s(isolation.agent?.status)} / {s(isolation.agent?.id)}</div></div>
            </div>
            <div className="rounded-2xl border border-white/10 p-3 print:border-slate-300">
              <h3 className="mb-2 font-black">آخر سجل حوكمة</h3>
              <div className="grid gap-2">{activeAudit.slice(-4).reverse().map((a, i) => <div key={i} className="rounded-xl border border-white/10 p-2 text-xs print:border-slate-300"><b>{s(a.action)}</b><div className="mt-1 text-slate-500">{responseStatusLabel(a.status_key || a.status)} · {s(a.message_ar)}</div></div>)}{!activeAudit.length ? <div className="text-xs text-slate-500">لا توجد محاولات استجابة نشطة على هذا الأصل.</div> : null}</div>
            </div>
          </div>
        </Panel>
      </section>
    </main>
  );
}
