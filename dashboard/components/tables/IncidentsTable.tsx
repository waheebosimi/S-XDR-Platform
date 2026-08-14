import Link from "next/link";
import { AlertTriangle, Network, Route, ShieldAlert } from "lucide-react";
import type { Incident } from "@/lib/api/types";
import { fmtDateTime } from "@/lib/utils/format";

type IncidentLike = Incident & {
  evidence?: unknown[];
  recommended_actions?: string[] | null;
  description?: string | null;
};

function severityText(value?: number | null) {
  const v = Number(value || 0);
  if (v >= 8) return "حرج";
  if (v >= 6) return "مرتفع";
  if (v >= 4) return "متوسط";
  return "منخفض";
}

function severityTone(value?: number | null) {
  const v = Number(value || 0);
  if (v >= 8) return "border-red-400/25 bg-red-500/10 text-red-100";
  if (v >= 6) return "border-amber-400/25 bg-amber-500/10 text-amber-100";
  return "border-cyan-400/20 bg-cyan-500/10 text-cyan-100";
}

function statusLabel(status?: string | null) {
  const s = String(status || "open").toLowerCase();
  const map: Record<string, string> = {
    open: "مفتوح",
    in_review: "قيد المراجعة",
    investigating: "قيد التحقيق",
    contained: "محتوى",
    closed: "مغلق",
    resolved: "تم الحل",
  };
  return map[s] || status || "مفتوح";
}

function Pill({ children, className = "" }: { children: string | number; className?: string }) {
  return <span className={`inline-flex rounded-full border px-2 py-1 text-[10px] font-bold ${className || "border-white/10 bg-white/[0.04] text-slate-300"}`}>{children}</span>;
}

function short(value?: string | null) {
  const text = String(value || "").trim();
  return text.length > 140 ? `${text.slice(0, 140)}...` : text || "حادث أمني يحتاج مراجعة وربطًا بالأدلة المتاحة.";
}

export function IncidentsTable({ locale, incidents }: { locale: string; incidents: IncidentLike[] }) {
  if (!incidents.length) {
    return <div className="rounded-3xl border border-white/8 bg-white/[0.03] p-10 text-center text-sm text-slate-500">لا توجد حوادث حاليًا.</div>;
  }

  return (
    <div className="grid gap-3">
      {incidents.map((incident) => {
        const evidenceCount = Array.isArray(incident.evidence) ? incident.evidence.length : 0;
        const actionCount = Array.isArray(incident.recommended_actions) ? incident.recommended_actions.length : 0;
        return (
          <Link key={incident.id} href={`/${locale}/incidents/${encodeURIComponent(incident.id)}`} className="group grid gap-3 rounded-3xl border border-white/8 bg-[#080d1a]/80 p-4 transition hover:border-cyan-400/25 hover:bg-cyan-500/[0.045] xl:grid-cols-[minmax(0,1fr)_270px]">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <Pill className={severityTone(incident.severity)}>{severityText(incident.severity)}</Pill>
                <Pill>{statusLabel(incident.status)}</Pill>
                {incident.source_ip ? <Pill>{incident.source_ip}</Pill> : null}
              </div>
              <h3 className="mt-3 truncate text-lg font-black text-white group-hover:text-cyan-100">{incident.title || incident.id}</h3>
              <p className="mt-2 text-xs leading-6 text-slate-400">{short(incident.description)}</p>
              <div className="mt-3 flex flex-wrap gap-2 text-[10px] text-slate-500">
                <span>إنشاء: {fmtDateTime(incident.created_at)}</span>
                <span>آخر تحديث: {fmtDateTime(incident.updated_at || incident.created_at)}</span>
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2 text-center xl:grid-cols-1">
              <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><AlertTriangle className="mx-auto h-4 w-4 text-amber-300" /><div className="mt-1 font-black text-white">{evidenceCount}</div><div className="text-[10px] text-slate-500">أدلة</div></div>
              <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><ShieldAlert className="mx-auto h-4 w-4 text-red-300" /><div className="mt-1 font-black text-white">{actionCount}</div><div className="text-[10px] text-slate-500">إجراءات</div></div>
              <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-3"><Route className="mx-auto h-4 w-4 text-cyan-300" /><div className="mt-1 font-black text-white">{incident.source_ip ? 1 : 0}</div><div className="text-[10px] text-slate-500">مصادر</div></div>
            </div>
          </Link>
        );
      })}
    </div>
  );
}
