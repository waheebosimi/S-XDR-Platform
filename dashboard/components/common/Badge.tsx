import { cx } from "@/lib/utils/cx";

export function Badge({ children, tone = "default" }: { children: React.ReactNode; tone?: "default" | "danger" | "warn" | "success" | "info" }) {
  const toneMap = {
    default: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200",
    danger: "bg-red-100 text-red-700 dark:bg-red-500/15 dark:text-red-300",
    warn: "bg-amber-100 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300",
    success: "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300",
    info: "bg-cyan-100 text-cyan-700 dark:bg-cyan-500/15 dark:text-cyan-300",
  };
  return <span className={cx("inline-flex items-center rounded-full px-2.5 py-1 text-[11px] font-extrabold", toneMap[tone])}>{children}</span>;
}
