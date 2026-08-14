export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="rounded-3xl border border-dashed border-white/12 bg-white/[0.02] px-4 py-10 text-center">
      <div className="text-sm font-bold text-slate-100">{title}</div>
      {hint ? <div className="mt-2 text-xs leading-6 text-slate-400">{hint}</div> : null}
    </div>
  );
}