export function containmentStatusLabel(status?: string) {
  if (status === "isolated") return "معزول";
  if (status === "restricted") return "مقيّد";
  if (status === "monitored") return "مراقبة مشددة";
  if (status === "recovering") return "استعادة";
  return "طبيعي";
}

export function containmentStatusClass(status?: string) {
  if (status === "isolated") return "border-fuchsia-500/30 bg-fuchsia-500/15 text-fuchsia-100";
  if (status === "restricted") return "border-red-500/30 bg-red-500/15 text-red-100";
  if (status === "monitored") return "border-amber-500/30 bg-amber-500/15 text-amber-100";
  if (status === "recovering") return "border-sky-500/30 bg-sky-500/15 text-sky-100";
  return "border-emerald-500/30 bg-emerald-500/15 text-emerald-100";
}

export function ContainmentStatusPill({ status }: { status?: string }) {
  return (
    <span className={`inline-flex items-center rounded-full border px-3 py-1 text-xs font-bold ${containmentStatusClass(status)}`}>
      {containmentStatusLabel(status)}
    </span>
  );
}
