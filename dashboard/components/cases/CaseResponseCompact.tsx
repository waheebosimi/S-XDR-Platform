"use client";

import { usePathname } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import {
  normalizeResponseStatus,
  responseActionLabel,
  responseNotReadyReason,
  responseSafetyLabel,
  responseSafetyTone,
  responseStatusLabel,
  responseStatusTone,
  shouldShowExecutionProof,
  sxdrText,
  type AnyObj,
} from "@/lib/sxdr/ops-contract";

function fmt(x: any) {
  if (!x) return "—";
  try {
    const d = new Date(String(x));
    if (Number.isNaN(d.getTime())) return String(x);
    return new Intl.DateTimeFormat("ar", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(d);
  } catch {
    return String(x);
  }
}

async function getJson(url: string) {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function pickCase(payload: AnyObj | null): AnyObj {
  if (!payload) return {};
  if (payload.case && typeof payload.case === "object") return payload.case;
  return payload;
}

function cleanTitle(x: AnyObj) {
  return sxdrText(x.title_ar || x.title || x.name_ar || x.name || x.action_ar || x.action || responseActionLabel(x.action), "إجراء استجابة");
}

function Badge({ children, className = "" }: { children: any; className?: string }) {
  return <span className={`rounded-full border px-3 py-1 text-[11px] font-black ${className}`}>{children}</span>;
}

export default function CaseResponseCompact() {
  const path = usePathname();
  const [payload, setPayload] = useState<AnyObj | null>(null);

  const caseId = useMemo(() => {
    const parts = String(path || "").split("/").filter(Boolean);
    const i = parts.indexOf("cases");
    const id = i >= 0 ? parts[i + 1] : "";
    try { return decodeURIComponent(id || ""); } catch { return id || ""; }
  }, [path]);

  async function load() {
    if (!caseId) return;
    const data = await getJson(`/api/operations/cases/${encodeURIComponent(caseId)}`);
    setPayload(data);
  }

  useEffect(() => {
    load();
    const t = window.setInterval(load, 20000);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [caseId]);

  const c = pickCase(payload);
  const rawLists = [c.recommended_responses, c.responses, c.response_actions, c.decisions, c.actions].filter(Array.isArray) as AnyObj[][];

  const seen = new Map<string, AnyObj>();
  for (const list of rawLists) {
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const key = String(item.id || item.action_id || item.action || item.title_ar || item.title || JSON.stringify(item).slice(0, 80));
      if (!seen.has(key)) seen.set(key, item);
    }
  }

  const actions = Array.from(seen.values()).slice(0, 6);
  if (!actions.length) return null;

  const pending = actions.filter((x) => normalizeResponseStatus(x.status || x.state || x.execution_status) === "pending_approval");
  const ready = actions.filter((x) => normalizeResponseStatus(x.status || x.state || x.execution_status) === "ready");
  const executed = actions.filter((x) => normalizeResponseStatus(x.status || x.state || x.execution_status) === "executed");

  return (
    <section className="mb-4 rounded-3xl border border-white/10 bg-white/[0.025] p-5 text-slate-100">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-black">استجابة القضية</h2>
          <p className="mt-1 text-xs text-slate-500">ملخص تنفيذي: ما هو جاهز، ما يحتاج اعتماد، وما تم تنفيذه.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Badge className="border-cyan-400/30 bg-cyan-500/10 text-cyan-100">جاهز {ready.length}</Badge>
          <Badge className="border-amber-400/30 bg-amber-500/10 text-amber-100">اعتماد {pending.length}</Badge>
          <Badge className="border-emerald-400/30 bg-emerald-500/10 text-emerald-100">منفذ {executed.length}</Badge>
        </div>
      </div>

      <div className="grid gap-3 lg:grid-cols-2">
        {actions.map((x: AnyObj, idx: number) => {
          const statusValue = x.status || x.state || x.execution_status;
          const showProof = shouldShowExecutionProof({ ...x, status: statusValue });
          const proof = x.proof || x.result || {};
          return (
            <div key={`${idx}-${cleanTitle(x)}`} className="rounded-2xl border border-white/10 bg-black/15 p-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="font-black text-cyan-100">{cleanTitle(x)}</div>
                  <div className="mt-1 text-xs leading-6 text-slate-400">{sxdrText(x.reason_ar || x.reason || responseNotReadyReason({ ...x, status: statusValue }))}</div>
                </div>
                <div className="flex flex-wrap gap-1">
                  <Badge className={responseStatusTone(statusValue)}>{responseStatusLabel(statusValue)}</Badge>
                  <Badge className={responseSafetyTone(x.safety_level)}>{responseSafetyLabel(x.safety_level)}</Badge>
                </div>
              </div>

              <div className="mt-3 grid gap-2 text-xs text-slate-400 md:grid-cols-2">
                <div><span className="text-slate-500">المنفذ: </span>{showProof ? sxdrText(x.executed_by || x.actor || proof.actor, "admin") : "ينتظر التنفيذ"}</div>
                <div><span className="text-slate-500">الوقت: </span>{showProof ? fmt(x.executed_at || x.updated_at || x.created_at || proof.time) : "—"}</div>
                <div><span className="text-slate-500">الدليل: </span>{showProof ? sxdrText(proof.evidence_file || proof.file || x.evidence_file, "غير مرفق") : "يظهر بعد التنفيذ"}</div>
                <div><span className="text-slate-500">التراجع: </span>{x.rollback_supported || x.rollback || x.rollback_action ? "متاح" : "حسب السياسة"}</div>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
