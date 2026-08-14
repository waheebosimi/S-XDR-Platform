"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  canExecuteDecision,
  detectTargetType,
  isActionCompatibleWithTarget,
  normalizeResponseSafety,
  normalizeResponseStatus,
  responseActionLabel,
  responseNotReadyReason,
  responseSafetyLabel,
  responseSafetyTone,
  responseSortScore,
  responseStatusLabel,
  responseStatusTone,
  shouldShowExecutionProof,
  sxdrArabicNumber,
  sxdrNum,
  sxdrText,
  targetTypeLabel,
  type AnyObj,
  type ResponseStatusKey,
} from "@/lib/sxdr/ops-contract";

type Decision = {
  id: string;
  case_id?: string;
  asset?: string;
  target?: string;
  target_type?: string;
  action?: string;
  action_label_ar?: string;
  title_ar?: string;
  reason_ar?: string;
  automation_reason_ar?: string;
  status?: string;
  risk?: number | string;
  risk_score?: number | string;
  risk_level?: string;
  case_type?: string;
  safety_level?: string;
  requires_approval?: boolean;
  rollback_supported?: boolean;
  rollback_action?: string;
  executor?: string;
  verification_method?: string;
  updated_at?: string;
  created_at?: string;
  executed_at?: string;
  result?: AnyObj;
  audit?: AnyObj[];
};

type FilterMode = "all" | ResponseStatusKey | "safe" | "guarded" | "dangerous";

function fmtDate(value?: string) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return new Intl.DateTimeFormat("ar", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(d);
}

function actionLabel(item: Decision) {
  return sxdrText(item.action_label_ar || item.title_ar || responseActionLabel(item.action), "إجراء");
}

function arr(v: unknown): AnyObj[] {
  return Array.isArray(v) ? (v.filter((x) => x && typeof x === "object") as AnyObj[]) : [];
}

function proofPayload(item: Decision) {
  return (item.result && typeof item.result === "object" && item.result.proof && typeof item.result.proof === "object") ? item.result.proof : (item.result || {});
}

function proofActor(item: Decision) {
  const proof = proofPayload(item);
  const audit = arr(item.audit);
  const lastAudit = audit.length ? audit[audit.length - 1] : {};
  return sxdrText(proof.actor || proof.executed_by || proof.user || proof.operator || item.executor || lastAudit.actor, "—");
}

function proofTime(item: Decision) {
  const proof = proofPayload(item);
  const audit = arr(item.audit);
  const lastAudit = audit.length ? audit[audit.length - 1] : {};
  return sxdrText(proof.executed_at || proof.timestamp || proof.time || item.executed_at || item.updated_at || lastAudit.at || lastAudit.updated_at, "");
}

function proofFile(item: Decision) {
  const proof = proofPayload(item);
  return sxdrText(proof.evidence_file || proof.file || proof.path || proof.file_path || proof.evidence_path || item.result?.evidence_file || item.result?.file || item.result?.path, "غير مرفق");
}

function proofSummary(item: Decision) {
  const proof = proofPayload(item);
  return sxdrText(item.result?.summary_ar || item.result?.message_ar || proof.summary_ar || proof.result_ar || proof.message_ar || item.result?.message, "تم تنفيذ الإجراء وتسجيل الدليل التنفيذي.");
}

function rollbackText(item: Decision) {
  return item.rollback_supported ? `متاح: ${sxdrText(item.rollback_action, "تراجع")}` : "حسب السياسة";
}

function executionModeLabel(item: Decision) {
  const proof = proofPayload(item);
  const mode = String((item as AnyObj).origin || (item as AnyObj).execution_mode || proof.mode || "manual").toLowerCase();
  return mode.includes("auto") ? "تنفيذ تلقائي" : "تنفيذ يدوي";
}

function Pill({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-black ${className}`}>{children}</span>;
}

function Card({ label, value, tone = "" }: { label: string; value: ReactNode; tone?: string }) {
  return <div className={`rounded-2xl border border-white/10 bg-[#090d19]/85 px-4 py-3 ${tone}`}><div className="text-[11px] text-slate-500">{label}</div><div className="mt-1 text-2xl font-black text-cyan-100">{value}</div></div>;
}

function RiskPill({ value }: { value: unknown }) {
  const score = sxdrNum(value);
  const cls = score >= 85 ? "border-rose-400/35 bg-rose-500/15 text-rose-100" : score >= 70 ? "border-amber-400/35 bg-amber-500/15 text-amber-100" : "border-cyan-400/25 bg-cyan-500/10 text-cyan-100";
  return <Pill className={cls}>{sxdrArabicNumber(score)}</Pill>;
}

function PendingProof({ item }: { item: Decision }) {
  const status = normalizeResponseStatus(item.status);
  const title = status === "pending_approval" ? "بانتظار الاعتماد" : status === "ready" ? "جاهز للتنفيذ" : responseStatusLabel(item.status);
  return (
    <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-3 text-xs leading-6 text-slate-300">
      <div className="font-black text-slate-100">{title}</div>
      <div className="mt-1 text-slate-400">{responseNotReadyReason(item)}</div>
    </div>
  );
}

function HumanProof({ item }: { item: Decision }) {
  const raw = { result: item.result || {}, audit: item.audit || [] };
  const rows: [string, ReactNode][] = [
    ["منفذ بواسطة", proofActor(item)],
    ["وقت التنفيذ", fmtDate(proofTime(item))],
    ["الإجراء", actionLabel(item)],
    ["النتيجة", proofSummary(item)],
    ["ملف الدليل", proofFile(item)],
    ["التراجع", rollbackText(item)],
  ];
  return <div className="rounded-2xl border border-emerald-400/20 bg-emerald-500/[0.04] p-3">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div><div className="text-[11px] text-emerald-200">الدليل التنفيذي</div><div className="mt-0.5 font-black text-emerald-100">{actionLabel(item)}</div></div>
      <Pill className="border-cyan-400/25 bg-cyan-500/10 text-cyan-100">{executionModeLabel(item)}</Pill>
    </div>
    <div className="mt-3 grid grid-cols-2 gap-2">
      {rows.map(([label, value]) => <div key={label} className="rounded-xl border border-white/10 bg-black/10 p-2"><div className="text-[10px] text-slate-500">{label}</div><div className="mt-1 break-words text-xs font-bold text-slate-200">{value}</div></div>)}
    </div>
    <details className="mt-3 rounded-xl border border-white/10 bg-black/20 p-2">
      <summary className="cursor-pointer text-[11px] font-black text-cyan-100">عرض JSON الخام</summary>
      <pre dir="ltr" className="mt-2 max-h-64 overflow-auto rounded-lg bg-black/30 p-2 text-left text-[10px] text-slate-300">{JSON.stringify(raw, null, 2)}</pre>
    </details>
  </div>;
}

async function getJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { cache: "no-store", ...init });
  const text = await res.text();
  let data: any = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  if (!res.ok) throw new Error(data?.detail || data?.error || `request_failed_${res.status}`);
  return data as T;
}

function statusOrder(item: Decision) {
  const status = normalizeResponseStatus(item.status);
  const order: Record<ResponseStatusKey, number> = { pending_approval: 6, ready: 5, approved: 4, failed: 3, rejected: 2, executed: 1, unknown: 0 };
  return order[status] || 0;
}

function targetValue(item: Decision) {
  const data = item as AnyObj;
  return sxdrText(data.asset_display || data.external_observable || data.internal_ip || item.asset || item.target || data.target_value, "—");
}

export function DecisionCenterLive({ locale }: { locale: string }) {
  const [items, setItems] = useState<Decision[]>([]);
  const [filter, setFilter] = useState<FilterMode>("all");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string>("");
  const [busy, setBusy] = useState<string>("");
  const [error, setError] = useState("");
  const [toast, setToast] = useState("");
  const [permissions, setPermissions] = useState<Set<string>>(new Set());

  const load = useCallback(async () => {
    const data = await getJson<{ items?: Decision[]; response?: Decision[] }>("/api/operations/response");
    const rows = Array.isArray(data.items) ? data.items : Array.isArray(data.response) ? data.response : [];
    setItems(rows);
    setSelected((current) => current || rows[0]?.id || "");
  }, []);

  useEffect(() => {
    getJson<{ user?: AnyObj }>("/api/auth/me")
      .then((data) => setPermissions(new Set(data.user?.permissions || [])))
      .catch(() => setPermissions(new Set()));
    load().catch((e) => setError(e instanceof Error ? e.message : "تعذر تحميل قرارات الاستجابة"));
  }, [load]);

  const stats = useMemo(() => ({
    total: items.length,
    ready: items.filter((x) => normalizeResponseStatus(x.status) === "ready").length,
    pending: items.filter((x) => normalizeResponseStatus(x.status) === "pending_approval").length,
    executed: items.filter((x) => normalizeResponseStatus(x.status) === "executed").length,
    guarded: items.filter((x) => normalizeResponseSafety(x.safety_level) === "guarded").length,
  }), [items]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items
      .filter((item) => {
        const st = normalizeResponseStatus(item.status);
        const safety = normalizeResponseSafety(item.safety_level);
        if (filter === "all") return true;
        if (["safe", "guarded", "dangerous"].includes(filter)) return safety === filter;
        return st === filter;
      })
      .filter((item) => !q || [item.id, item.case_id, targetValue(item), item.action, item.action_label_ar, item.status, item.safety_level, item.reason_ar].join(" ").toLowerCase().includes(q))
      .sort((a, b) => statusOrder(b) - statusOrder(a) || responseSortScore(b) - responseSortScore(a) || String(b.updated_at || b.executed_at || b.created_at || "").localeCompare(String(a.updated_at || a.executed_at || a.created_at || "")));
  }, [items, filter, query]);

  const current = rows.find((x) => x.id === selected) || rows[0];

  const canApprove = permissions.has("approve_response");
  const canExecute = permissions.has("execute_response");

  function isProtectedDecision(item: Decision) {
    const data = item as AnyObj;
    return Boolean(data.protected_asset || data.protected_agent || data.is_protected || data.readiness?.protected || data.readiness?.protected_asset);
  }

  function isValidExternalIp(item: Decision) {
    const action = String(item.action || "").toLowerCase();
    if (!action.includes("block") && !action.includes("unblock")) return true;
    const ip = sxdrText(item.target || item.asset || (item as AnyObj).target_value, "");
    return /^(?!10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)(\d{1,3}\.){3}\d{1,3}$/.test(ip);
  }

  async function act(item: Decision, mode: "approve" | "reject" | "execute" | "rollback") {
    if (!item?.id) return;
    if ((mode === "execute" || mode === "rollback") && !canExecute) {
      setError("لا تملك صلاحية تنفيذ هذا الإجراء");
      return;
    }
    if ((mode === "approve" || mode === "reject") && !canApprove) {
      setError("لا تملك صلاحية تنفيذ هذا الإجراء");
      return;
    }
    if (mode === "execute" && (!isActionCompatibleWithTarget(item.action, item) || isProtectedDecision(item) || !isValidExternalIp(item))) {
      setError(responseNotReadyReason(item));
      return;
    }
    const safety = normalizeResponseSafety(item.safety_level);
    if ((mode === "execute" || mode === "rollback") && (safety === "dangerous" || String(item.action || "").includes("isolate") || String(item.action || "").includes("block"))) {
      const ok = window.confirm(mode === "rollback" ? "تأكيد تنفيذ التراجع؟" : "تأكيد تنفيذ إجراء مؤثر؟");
      if (!ok) return;
    }
    setBusy(`${item.id}:${mode}`);
    setToast("");
    try {
      const endpoint = `/api/response/decisions/${encodeURIComponent(item.id)}/${mode}`;
      await getJson(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: mode === "rollback" ? "تراجع من مركز الاستجابة" : mode === "approve" ? "اعتماد من مركز الاستجابة" : mode === "reject" ? "رفض من مركز الاستجابة" : "تنفيذ من مركز الاستجابة" }),
      });
      await load();
      setToast(mode === "rollback" ? "تم تنفيذ التراجع وتحديث الحالة." : mode === "approve" ? "تم اعتماد القرار." : mode === "reject" ? "تم رفض القرار." : "تم تنفيذ الإجراء وتسجيل الدليل.");
    } catch (e) {
      const message = e instanceof Error ? e.message : "تعذر تنفيذ الاستجابة";
      setError(message.includes("403") || message.includes("permission") ? "لا تملك صلاحية تنفيذ هذا الإجراء" : message);
    } finally {
      setBusy("");
    }
  }

  const filters: [FilterMode, string][] = [["all", "الكل"], ["ready", "جاهزة"], ["pending_approval", "تحتاج اعتماد"], ["executed", "منفذة"], ["safe", "آمنة"], ["guarded", "محميّة"]];

  return (
    <main className="p-4 text-slate-100" dir="rtl">
      <header className="mb-3 rounded-2xl border border-white/10 bg-[#080b17]/90 px-4 py-3">
        <div className="text-[11px] text-slate-500">الرئيسية / الاستجابة</div>
        <div className="mt-1 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-2xl font-black">مركز الاستجابة</h1>
            <div className="mt-1 text-xs text-slate-500">إدارة قرارات الاستجابة المرتبطة بالقضايا والأصول.</div>
          </div>
          <div className="flex flex-wrap gap-2 text-[11px]">
            <Pill className="border-emerald-400/25 bg-emerald-500/10 text-emerald-100">تنفيذ آمن</Pill>
            <Pill className="border-amber-400/25 bg-amber-500/10 text-amber-100">اعتماد للمؤثرة</Pill>
            <Pill className="border-cyan-400/25 bg-cyan-500/10 text-cyan-100">تدقيق</Pill>
          </div>
        </div>
      </header>

      <section className="mb-3 grid gap-2 md:grid-cols-5">
        <Card label="القرارات" value={sxdrArabicNumber(stats.total)} />
        <Card label="جاهزة" value={sxdrArabicNumber(stats.ready)} />
        <Card label="تحتاج اعتماد" value={sxdrArabicNumber(stats.pending)} tone="border-amber-400/15" />
        <Card label="منفذة" value={sxdrArabicNumber(stats.executed)} tone="border-emerald-400/15" />
        <Card label="محميّة" value={sxdrArabicNumber(stats.guarded)} tone="border-amber-400/15" />
      </section>

      <section className="rounded-2xl border border-white/10 bg-[#080b17]/90">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 p-3">
          <div className="flex flex-wrap gap-1">
            {filters.map(([key, label]) => <button key={key} onClick={() => setFilter(key)} className={`rounded-full border px-3 py-1 text-[11px] font-black ${filter === key ? "border-cyan-400/40 bg-cyan-500/15 text-cyan-100" : "border-white/10 bg-white/[0.03] text-slate-400 hover:text-slate-100"}`}>{label}</button>)}
          </div>
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="بحث بالإجراء، الأصل، القضية..." className="min-w-[280px] rounded-full border border-white/10 bg-black/20 px-4 py-2 text-xs outline-none focus:border-cyan-400/40" />
        </div>

        {error ? <div className="m-3 rounded-xl border border-rose-400/20 bg-rose-500/10 p-3 text-sm text-rose-100">{error}</div> : null}
        {toast ? <div className="m-3 rounded-xl border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-100">{toast}</div> : null}

        <div className="grid min-h-[520px] lg:grid-cols-[minmax(0,1fr)_400px]">
          <div className="overflow-auto">
            <table className="w-full text-right text-xs">
              <thead className="sticky top-0 bg-[#111322] text-[11px] text-slate-400">
                <tr>
                  <th className="px-3 py-2">القرار</th><th>الأصل</th><th>الحالة</th><th>الأمان</th><th>الخطر</th><th>آخر تحديث</th><th>إجراء</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((item) => {
                  const canRun = canExecuteDecision(item);
                  const status = normalizeResponseStatus(item.status);
                  const canRunFinal = canExecute && (canRun || status === "approved") && !isProtectedDecision(item) && isValidExternalIp(item);
                  const canApproveFinal = canApprove && status === "pending_approval";
                  const canRollback = canExecute && status === "executed" && item.rollback_supported;
                  const incompatible = !isActionCompatibleWithTarget(item.action, item);
                  return <tr key={item.id} onClick={() => setSelected(item.id)} className={`cursor-pointer border-t border-white/10 align-top hover:bg-white/[0.03] ${current?.id === item.id ? "bg-cyan-500/[0.05]" : ""}`}>
                    <td className="px-3 py-3"><div className="font-black text-slate-100">{actionLabel(item)}</div><div dir="ltr" className="mt-1 max-w-[360px] truncate text-[10px] text-slate-500">{item.id}</div>{item.reason_ar ? <div className="mt-1 max-w-[420px] truncate text-[11px] text-slate-400">{item.reason_ar}</div> : null}</td>
                    <td className="py-3"><div className="font-black text-cyan-100">{targetValue(item)}</div><div className="mt-1 text-[10px] text-slate-500">{targetTypeLabel(item)}</div>{incompatible ? <div className="mt-1 text-[10px] text-amber-200">غير متاح</div> : null}</td>
                    <td className="py-3"><Pill className={responseStatusTone(item.status)}>{responseStatusLabel(item.status)}</Pill></td>
                    <td className="py-3"><Pill className={responseSafetyTone(item.safety_level)}>{responseSafetyLabel(item.safety_level)}</Pill></td>
                    <td className="py-3"><RiskPill value={item.risk || item.risk_score} /></td>
                    <td className="py-3 text-slate-500">{fmtDate(item.updated_at || item.executed_at || item.created_at)}</td>
                    <td className="py-3 pl-3"><div className="flex flex-wrap gap-1">
                      {canApproveFinal ? <button onClick={(e) => { e.stopPropagation(); act(item, "approve"); }} disabled={busy.startsWith(item.id)} className="rounded-full border border-cyan-400/30 bg-cyan-500/10 px-2 py-1 text-[10px] font-black text-cyan-100">اعتماد</button> : null}
                      {canApproveFinal ? <button onClick={(e) => { e.stopPropagation(); act(item, "reject"); }} disabled={busy.startsWith(item.id)} className="rounded-full border border-rose-400/30 bg-rose-500/10 px-2 py-1 text-[10px] font-black text-rose-100">رفض</button> : null}
                      {canRunFinal ? <button onClick={(e) => { e.stopPropagation(); act(item, "execute"); }} disabled={busy.startsWith(item.id)} className="rounded-full border border-emerald-400/30 bg-emerald-500/10 px-2 py-1 text-[10px] font-black text-emerald-100">تنفيذ</button> : null}
                      {canRollback ? <button onClick={(e) => { e.stopPropagation(); act(item, "rollback"); }} disabled={busy.startsWith(item.id)} className="rounded-full border border-amber-400/30 bg-amber-500/10 px-2 py-1 text-[10px] font-black text-amber-100">تراجع</button> : null}
                      {item.case_id ? <Link onClick={(e) => e.stopPropagation()} href={`/${locale}/cases/${item.case_id}`} className="rounded-full border border-white/10 px-2 py-1 text-[10px] text-slate-200">القضية</Link> : null}
                    </div></td>
                  </tr>;
                })}
                {!rows.length ? <tr><td colSpan={7} className="p-8 text-center text-slate-500">لا توجد قرارات مطابقة.</td></tr> : null}
              </tbody>
            </table>
          </div>

          <aside className="border-t border-white/10 bg-[#070b16]/70 p-3 lg:border-r lg:border-t-0">
            {current ? <div className="space-y-3">
              <div className="rounded-2xl border border-white/10 p-3">
                <div className="flex items-start justify-between gap-2"><div><div className="text-[11px] text-slate-500">تفاصيل القرار</div><h2 className="mt-1 text-lg font-black">{actionLabel(current)}</h2></div><Pill className={responseStatusTone(current.status)}>{responseStatusLabel(current.status)}</Pill></div>
                <div className="mt-3 grid grid-cols-2 gap-2 text-[11px]">
                  <div className="rounded-xl border border-white/10 p-2"><div className="text-slate-500">الأصل / الهدف</div><div className="mt-1 font-black">{targetValue(current)}</div></div>
                  <div className="rounded-xl border border-white/10 p-2"><div className="text-slate-500">نوع الهدف</div><div className="mt-1 font-black">{targetTypeLabel(current)}</div></div>
                  <div className="rounded-xl border border-white/10 p-2"><div className="text-slate-500">المنفذ</div><div className="mt-1 font-black">{sxdrText(current.executor)}</div></div>
                  <div className="rounded-xl border border-white/10 p-2"><div className="text-slate-500">التحقق</div><div className="mt-1 font-black">{sxdrText(current.verification_method)}</div></div>
                  <div className="rounded-xl border border-white/10 p-2"><div className="text-slate-500">التراجع</div><div className="mt-1 font-black">{current.rollback_supported ? sxdrText(current.rollback_action, "متاح") : "حسب السياسة"}</div></div>
                  <div className="rounded-xl border border-white/10 p-2"><div className="text-slate-500">الجاهزية</div><div className="mt-1 font-black">{responseNotReadyReason(current)}</div></div>
                </div>
              </div>

              {current.case_id ? <Link href={`/${locale}/cases/${current.case_id}`} className="block rounded-2xl border border-cyan-400/25 bg-cyan-500/10 px-3 py-2 text-center text-xs font-black text-cyan-100">فتح القضية</Link> : null}

              {shouldShowExecutionProof(current) ? <HumanProof item={current} /> : <PendingProof item={current} />}

              {current.audit?.length ? <div className="rounded-2xl border border-white/10 p-3"><div className="text-sm font-black">التدقيق</div><div className="mt-2 space-y-2">{current.audit.slice(-5).reverse().map((a, i) => <div key={i} className="rounded-xl border border-white/10 bg-white/[0.03] p-2 text-[11px]"><div className="font-black">{sxdrText(a.status)}</div><div className="text-slate-500">{sxdrText(a.actor)} · {fmtDate(a.at || a.updated_at)}</div><div className="mt-1 text-slate-400">{sxdrText(a.reason || a.result_summary)}</div></div>)}</div></div> : null}
            </div> : <div className="rounded-2xl border border-white/10 p-4 text-sm text-slate-500">اختر قرارًا لعرض التفاصيل.</div>}
          </aside>
        </div>
      </section>
    </main>
  );
}
