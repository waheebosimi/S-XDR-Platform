function toneFromStatus(status: string) {
  const key = String(status || "").toLowerCase();
  if (["حرج", "critical", "offline", "غير متصل"].some((x) => key.includes(x))) return "border-rose-400/20 bg-rose-500/10 text-rose-100";
  if (["مرتفع", "high", "جاهز للتنفيذ", "معلّق", "خامل", "stale"].some((x) => key.includes(x))) return "border-amber-400/20 bg-amber-500/10 text-amber-100";
  if (["متوسط", "medium", "مفتوحة", "open", "قيد المراجعة", "in_review"].some((x) => key.includes(x))) return "border-cyan-400/20 bg-cyan-500/10 text-cyan-100";
  if (["منخفض", "low", "success", "متصل", "online", "watched", "مراقب"].some((x) => key.includes(x))) return "border-emerald-400/20 bg-emerald-500/10 text-emerald-100";
  return "border-white/10 bg-white/[0.05] text-slate-200";
}

export function StatusPill({ status, className = "" }: { status: string; className?: string }) {
  return <span className={`inline-flex items-center rounded-full border px-3 py-1 text-xs font-bold ${toneFromStatus(status)} ${className}`}>{status}</span>;
}
