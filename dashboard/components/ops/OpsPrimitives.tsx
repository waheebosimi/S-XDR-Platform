import Link from "next/link";
import type { ReactNode } from "react";

export type Tone = "cyan" | "red" | "amber" | "emerald" | "slate" | "violet";

const toneMap: Record<Tone, string> = {
  cyan: "border-cyan-400/20 bg-cyan-500/10 text-cyan-100",
  red: "border-red-400/20 bg-red-500/10 text-red-100",
  amber: "border-amber-400/20 bg-amber-500/10 text-amber-100",
  emerald: "border-emerald-400/20 bg-emerald-500/10 text-emerald-100",
  slate: "border-slate-400/20 bg-slate-500/10 text-slate-200",
  violet: "border-violet-400/20 bg-violet-500/10 text-violet-100",
};

export function toneClass(tone: Tone = "slate") {
  return toneMap[tone];
}

export function PageFrame({ children }: { children: ReactNode }) {
  return <div className="min-h-[calc(100vh-40px)] space-y-4 text-sm" dir="rtl">{children}</div>;
}

export function MiniHeader({ title, meta }: { title: string; meta?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-3xl border border-white/8 bg-[#080d1a]/90 px-4 py-3">
      <div className="text-lg font-black text-white">{title}</div>
      {meta ? <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">{meta}</div> : null}
    </div>
  );
}

export function Stat({ label, value, tone = "slate" }: { label: string; value: string | number; tone?: Tone }) {
  return (
    <div className={`rounded-2xl border px-4 py-3 ${toneClass(tone)}`}>
      <div className="text-xl font-black">{value}</div>
      <div className="mt-1 text-[11px] opacity-75">{label}</div>
    </div>
  );
}

export function Panel({ title, href, children }: { title: string; href?: string; children: ReactNode }) {
  return (
    <section className="overflow-hidden rounded-3xl border border-white/8 bg-[#080d1a]/90">
      <div className="flex items-center justify-between border-b border-white/8 px-4 py-3">
        <div className="font-black text-white">{title}</div>
        {href ? <Link href={href} className="text-[11px] font-bold text-cyan-200 hover:text-cyan-100">فتح</Link> : null}
      </div>
      <div className="p-3">{children}</div>
    </section>
  );
}

export function Pill({
  children,
  tone = "slate",
}: {
  children: React.ReactNode;
  tone?: "cyan" | "red" | "emerald" | "amber" | "slate";
}) {
  const map: Record<string, string> = {
    cyan: "bg-cyan-500/10 text-cyan-100",
    red: "bg-red-500/10 text-red-100",
    emerald: "bg-emerald-500/10 text-emerald-100",
    amber: "bg-amber-500/10 text-amber-100",
    slate: "bg-slate-500/10 text-slate-200",
  };

  return (
    <span className={`rounded-full px-2 py-1 text-[10px] ${map[tone]}`}>
      {children}
    </span>
  );
}

export function Empty({ text = "لا توجد بيانات." }: { text?: string }) {
  return <div className="rounded-2xl border border-white/8 bg-white/[0.025] p-4 text-center text-xs text-slate-500">{text}</div>;
}

export function QuickLink({ href, text }: { href: string; text: string }) {
  return (
    <Link href={href} className="rounded-2xl border border-white/8 bg-white/[0.03] px-3 py-2 text-center text-xs font-bold text-slate-200 transition hover:border-cyan-400/25 hover:bg-cyan-500/10">
      {text}
    </Link>
  );
}

export function TextInput({ value, onChange, placeholder }: { value: string; onChange: (value: string) => void; placeholder: string }) {
  return (
    <input
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      className="w-full rounded-2xl border border-white/8 bg-black/20 px-3 py-2 text-xs text-slate-100 outline-none placeholder:text-slate-600 focus:border-cyan-400/30"
    />
  );
}
