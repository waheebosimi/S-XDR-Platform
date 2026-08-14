import { cx } from "@/lib/utils/cx";

export function Button({ children, className = "", variant = "primary", ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "danger" | "ghost" }) {
  const variants = {
    primary: "bg-indigo-600 text-white hover:bg-indigo-500 border border-indigo-500/60",
    secondary: "bg-cyan-600 text-white hover:bg-cyan-500 border border-cyan-500/60",
    danger: "bg-red-600 text-white hover:bg-red-500 border border-red-500/60",
    ghost: "bg-transparent hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-300 dark:border-slate-700",
  };
  return <button className={cx("rounded-xl px-3 py-2 text-xs font-bold transition", variants[variant], className)} {...props}>{children}</button>;
}
