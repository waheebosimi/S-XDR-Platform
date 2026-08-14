"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Card, LoadingBlock, PageHeader, Pill, Stat, n, s, scoreTone } from "@/components/soc/SocUI";
import { normalizeResponseStatus, responseStatusLabel } from "@/lib/sxdr/ops-contract";

type AnyObj = Record<string, any>;

async function api(path: string) {
  const res = await fetch(path, { cache: "no-store" });
  if (!res.ok) throw new Error(`${res.status}`);
  return res.json();
}

function arr(v: any): AnyObj[] {
  if (Array.isArray(v)) return v.filter(Boolean);
  if (Array.isArray(v?.items)) return v.items;
  if (Array.isArray(v?.cases)) return v.cases;
  return [];
}

function fmtSources(v: any) {
  if (Array.isArray(v)) return v.join(" / ");
  return s(v, "—");
}

export default function ReportsCenter({ params }: { params: { locale: string } }) {
  const locale = params.locale === "en" ? "en" : "ar";
  const [state, setState] = useState<{ loading: boolean; error?: string; snap?: AnyObj; response?: AnyObj }>({ loading: true });

  useEffect(() => {
    let alive = true;
    Promise.all([
      api("/api/operations/snapshot").catch(() => ({})),
      api("/api/operations/response").catch(() => ({ items: [] })),
    ])
      .then(([snap, response]) => alive && setState({ loading: false, snap, response }))
      .catch((err) => alive && setState({ loading: false, error: String(err) }));
    return () => { alive = false; };
  }, []);

  const snap = state.snap || {};
  const cases = arr(snap.cases);
  const responseRows = arr(state.response);
  const topAssets = arr(snap.overview?.top_assets || snap.metrics?.top_targeted_assets).filter((x) => !x.is_system_component && x.entity_group !== "system_component");
  const executed = responseRows.filter((x) => normalizeResponseStatus(x.status_key || x.status) === "executed").length;
  const pendingApproval = responseRows.filter((x) => normalizeResponseStatus(x.status_key || x.status) === "pending_approval").length;
  const ready = responseRows.filter((x) => normalizeResponseStatus(x.status_key || x.status) === "ready").length;
  const evidenceCount = cases.reduce((x, c) => x + n(c.evidence_count), 0);

  const caseRows = useMemo(() => {
    return [...cases].sort((a, b) => n(b.risk_score) - n(a.risk_score)).slice(0, 12);
  }, [cases]);

  if (state.loading) return <main className="min-h-screen bg-[#050713] p-4 text-slate-100"><LoadingBlock /></main>;

  return (
    <main className="min-h-screen bg-[#050713] p-4 text-slate-100">
      <PageHeader eyebrow="الرئيسية / التقارير" title="التقارير والأدلة" />

      {state.error ? <div className="mb-3 rounded-2xl border border-rose-400/30 bg-rose-500/10 p-3 text-sm text-rose-100">{state.error}</div> : null}

      <section className="mb-3 grid gap-2 md:grid-cols-5">
        <Stat label="القضايا" value={cases.length} />
        <Stat label="عالية" value={cases.filter((c) => n(c.risk_score) >= 80).length} tone="rose" />
        <Stat label="الأدلة" value={evidenceCount} />
        <Stat label="استجابات منفذة" value={executed} tone="emerald" />
        <Stat label="جاهزة / اعتماد" value={`${ready} / ${pendingApproval}`} tone="amber" />
      </section>

      <section className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_370px]">
        <Card title="تقارير القضايا">
          <div className="overflow-hidden rounded-2xl border border-white/10">
            <table className="w-full text-right text-xs">
              <thead className="bg-white/[0.035] text-slate-500">
                <tr>
                  <th className="px-3 py-2">القضية</th>
                  <th>الأصل</th>
                  <th>الخطر</th>
                  <th>الثقة</th>
                  <th>الأدلة</th>
                  <th>المصادر</th>
                  <th>إجراء</th>
                </tr>
              </thead>
              <tbody>
                {caseRows.map((c) => (
                  <tr key={s(c.id || c.case_id)} className="border-t border-white/10 hover:bg-white/[0.025]">
                    <td className="px-3 py-3">
                      <div className="font-black text-slate-100">{s(c.title_ar)}</div>
                      <div className="mt-1 text-[10px] text-slate-500">{s(c.case_type)} · {s(c.status_label_ar || c.status, "قيد المراجعة")}</div>
                    </td>
                    <td className="font-bold text-cyan-100">{s(c.asset)}</td>
                    <td><Pill tone={scoreTone(c.risk_score)}>{n(c.risk_score)}</Pill></td>
                    <td>{n(c.confidence_score)}%</td>
                    <td>{n(c.evidence_count)}</td>
                    <td className="text-slate-400">{fmtSources(c.effective_sources)}</td>
                    <td>
                      <Link href={`/${locale}/reports/case/${encodeURIComponent(s(c.id || c.case_id))}`} className="rounded-xl border border-cyan-400/25 bg-cyan-500/10 px-3 py-1.5 text-[11px] font-bold text-cyan-100">
                        فتح التقرير
                      </Link>
                    </td>
                  </tr>
                ))}
                {!caseRows.length ? <tr><td colSpan={7} className="p-6 text-center text-slate-500">لا توجد قضايا جاهزة للتقرير.</td></tr> : null}
              </tbody>
            </table>
          </div>
        </Card>

        <aside className="space-y-3">
          <Card title="تقارير الأصول">
            <div className="grid gap-2">
              {topAssets.slice(0, 10).map((a: AnyObj) => {
	                const value = s(a.asset_display || a.value || a.asset, "unknown");
                return (
                  <Link key={value} href={`/${locale}/reports/asset/${encodeURIComponent(value)}`} className="rounded-2xl border border-white/10 p-3 text-sm hover:bg-white/[0.04]">
                    <div className="flex justify-between gap-3">
                      <span className="font-black text-slate-100">{value}</span>
                      <Pill>{n(a.count || a.events || a.cases)}</Pill>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500">تنبيهات وقضايا مرتبطة بالأصل</div>
                  </Link>
                );
              })}
              {!topAssets.length ? <div className="rounded-xl border border-white/10 p-3 text-xs text-slate-500">لا توجد أصول كافية بعد.</div> : null}
            </div>
          </Card>

          <Card title="محتوى التقرير">
            <div className="grid gap-2 text-xs leading-6 text-slate-400">
              <div className="rounded-xl border border-white/10 p-3">ملخص تنفيذي مع درجة الخطر والثقة.</div>
              <div className="rounded-xl border border-white/10 p-3">الأدلة المرتبطة من Wazuh و Suricata.</div>
              <div className="rounded-xl border border-white/10 p-3">قرارات الاستجابة، التنفيذ، وسجل التدقيق.</div>
              <div className="rounded-xl border border-white/10 p-3">التوصيات التشغيلية القابلة للمتابعة.</div>
            </div>
          </Card>
        </aside>
      </section>
    </main>
  );
}
