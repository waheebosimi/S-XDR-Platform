"use client";

export function EntityChip({ label, onClick }: { label: string; onClick?: () => void }) {
  return (
    <button type="button" onClick={onClick} className="inline-flex items-center rounded-full border border-cyan-400/14 bg-cyan-500/10 px-3 py-1 text-xs font-bold text-cyan-100 hover:bg-cyan-500/20">
      {label}
    </button>
  );
}
