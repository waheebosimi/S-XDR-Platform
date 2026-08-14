import { ContainmentStatusPill } from "./ContainmentStatusPill";
import { ShieldStatusBadge } from "./ShieldStatusBadge";

function postureLabel(value?: string) {
  if (value === "containing") return "احتواء نشط";
  if (value === "investigating") return "تحقيق جارٍ";
  if (value === "remediating") return "معالجة";
  if (value === "recovered") return "تعافٍ";
  return "سلبي";
}

export function AssetStateBanner({ state }: { state?: any }) {
  if (!state) return null;
  const containment = String(state.containment_status || "normal");
  const active = ["isolated", "restricted", "monitored"].includes(containment);
  const tone =
    containment === "isolated"
      ? "border-fuchsia-500/20 bg-fuchsia-500/10"
      : containment === "restricted"
      ? "border-red-500/20 bg-red-500/10"
      : containment === "monitored"
      ? "border-amber-500/20 bg-amber-500/10"
      : "border-emerald-500/20 bg-emerald-500/10";

  return (
    <div className={`rounded-2xl border p-4 ${tone}`}>
      <div className="flex flex-wrap items-center gap-2">
        <ShieldStatusBadge status={state.shield_status} />
        <ContainmentStatusPill status={state.containment_status} />
        <span className="inline-flex items-center rounded-full border border-white/10 bg-white/[0.05] px-3 py-1 text-xs font-bold text-white">
          {postureLabel(state.response_posture)}
        </span>
        <span className="inline-flex items-center rounded-full border border-white/10 bg-white/[0.05] px-3 py-1 text-xs font-bold text-white">
          Health: {state.health_score ?? "-"}
        </span>
      </div>
      <div className="mt-3 text-sm leading-7 text-slate-200">
        {active
          ? "هذا الأصل تحت وضع أمني نشط، وتغيّر حالته يجب أن يظهر في كل الشاشات المرتبطة به."
          : "الأصل في وضع طبيعي حاليًا، لكن يمكن رفع مستوى المراقبة أو فرض احتواء عند الحاجة."}
      </div>
    </div>
  );
}
