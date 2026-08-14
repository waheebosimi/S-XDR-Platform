function label(status?: string) {
  if (status === "quarantined") return "محجور صحيًا";
  if (status === "watch") return "مراقب";
  if (status === "degraded") return "متدهور";
  return "محمي";
}

function ring(status?: string) {
  if (status === "quarantined") return "ring-fuchsia-400/50 bg-fuchsia-500/15 text-fuchsia-100";
  if (status === "watch") return "ring-amber-400/50 bg-amber-500/15 text-amber-100";
  if (status === "degraded") return "ring-red-400/50 bg-red-500/15 text-red-100";
  return "ring-emerald-400/50 bg-emerald-500/15 text-emerald-100";
}

export function ShieldStatusBadge({ status }: { status?: string }) {
  return (
    <span className={`inline-flex items-center rounded-full px-3 py-1 text-xs font-black ring-1 ${ring(status)}`}>
      {label(status)}
    </span>
  );
}
