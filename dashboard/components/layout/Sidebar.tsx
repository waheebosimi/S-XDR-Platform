"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BellRing,
  Briefcase,
  ClipboardList,
  ChevronLeft,
  ChevronRight,
  FileText,
  Globe2,
  LayoutDashboard,
  LogOut,
  MonitorDot,
  Plus,
  Radar,
  Search,
  Settings,
  ShieldCheck,
  ServerCog,
  UserCircle,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";

type Locale = "ar" | "en";

function label(locale: string, ar: string, en: string) {
  return locale === "ar" ? ar : en;
}

const navItems = [
  { key: "home", href: "", ar: "الرئيسية", en: "Home", icon: LayoutDashboard },
  { key: "alerts", href: "/alerts", ar: "التنبيهات", en: "Alerts", icon: BellRing },
  { key: "cases", href: "/cases", ar: "القضايا", en: "Cases", icon: Briefcase },
  { key: "response", href: "/response", ar: "الاستجابة", en: "Response", icon: ShieldCheck },
  { key: "watchlist", href: "/watchlist", ar: "المراقبة", en: "Watchlist", icon: Radar },
  { key: "endpoints", href: "/endpoints", ar: "الأصول", en: "Assets", icon: MonitorDot },
  { key: "reports", href: "/reports", ar: "التقارير", en: "Reports", icon: FileText },
  { key: "audit", href: "/audit", ar: "التدقيق", en: "Audit", icon: ClipboardList },
  { key: "system", href: "/system", ar: "الصحة", en: "Health", icon: ServerCog },
  { key: "search", href: "/search", ar: "البحث", en: "Search", icon: Search },
  { key: "settings", href: "/settings", ar: "الإدارة", en: "Admin", icon: Settings },
];

function normalizePath(pathname: string, locale: string) {
  const prefix = `/${locale}`;
  if (pathname === prefix) return "";
  if (pathname.startsWith(prefix + "/")) return pathname.slice(prefix.length);
  return pathname;
}

function isActive(pathname: string, locale: string, href: string) {
  const p = normalizePath(pathname, locale);
  if (href === "") return p === "" || p === "/";
  return p === href || p.startsWith(href + "/");
}

function switchLocaleHref(pathname: string, locale: Locale) {
  const next = locale === "ar" ? "en" : "ar";
  if (pathname === `/${locale}`) return `/${next}`;
  if (pathname.startsWith(`/${locale}/`)) return `/${next}${pathname.slice(locale.length + 1)}`;
  return `/${next}`;
}

export function Sidebar({ locale = "ar" }: { locale?: string }) {
  const pathname = usePathname() || `/${locale}`;
  const safeLocale: Locale = locale === "en" ? "en" : "ar";
  const [collapsed, setCollapsed] = useState(false);
  const [currentUser, setCurrentUser] = useState<any>(null);
  const [logoutMessage, setLogoutMessage] = useState("");

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem("sxdr.sidebar.collapsed");
      if (saved === "1") setCollapsed(true);
    } catch {}
  }, []);

  useEffect(() => {
    try {
      window.localStorage.setItem("sxdr.sidebar.collapsed", collapsed ? "1" : "0");
    } catch {}
  }, [collapsed]);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/auth/me", { cache: "no-store" })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled) setCurrentUser(data?.user || null);
      })
      .catch(() => {
        if (!cancelled) setCurrentUser(null);
      });
    return () => {
      cancelled = true;
    };
  }, [pathname]);

  const languageHref = useMemo(() => switchLocaleHref(pathname, safeLocale), [pathname, safeLocale]);
  const base = `/${safeLocale}`;
  const roleLabel = label(
    safeLocale,
    currentUser?.role === "admin" ? "مدير النظام" : currentUser?.role === "analyst" ? "محلل أمني" : currentUser?.role === "viewer" ? "مشاهد" : currentUser?.role || "مستخدم",
    currentUser?.role || "User"
  );

  async function logout() {
    setLogoutMessage(label(safeLocale, "جاري تسجيل الخروج...", "Signing out..."));
    try {
      await fetch("/api/auth/logout", { method: "POST", cache: "no-store" });
    } finally {
      setLogoutMessage(label(safeLocale, "تم تسجيل الخروج", "Signed out"));
      window.location.href = `${base}/login?logged_out=1`;
    }
  }

  return (
    <aside
      className={[
        "sticky top-0 z-40 flex h-screen shrink-0 flex-col overflow-hidden border-l border-white/10 bg-[#070a14]/95 text-slate-100 shadow-2xl shadow-black/30 backdrop-blur-xl",
        collapsed ? "w-[76px]" : "w-[260px]",
      ].join(" ")}
      dir={safeLocale === "ar" ? "rtl" : "ltr"}
    >
      <div className="flex min-h-0 flex-1 flex-col">
        <header className="border-b border-white/10 px-3 py-4">
          <div className={`flex items-center ${collapsed ? "justify-center" : "justify-between"} gap-2`}>
            <Link href={base} className={`flex items-center gap-3 ${collapsed ? "justify-center" : ""}`}>
              <span className="grid h-10 w-10 place-items-center rounded-2xl border border-cyan-400/25 bg-cyan-400/10">
                <Activity className="h-5 w-5 text-cyan-200" />
              </span>
              {!collapsed ? (
                <span>
                  <span className="block text-[13px] font-black uppercase tracking-[0.26em] text-cyan-300">S-XDR</span>
                  <span className="mt-1 block text-[10px] font-bold text-slate-500">
                    {label(safeLocale, "تنبيه ← قضية ← استجابة", "Alert → Case → Response")}
                  </span>
                </span>
              ) : null}
            </Link>

            <button
              type="button"
              onClick={() => setCollapsed((x) => !x)}
              className="rounded-xl border border-white/10 bg-white/[0.03] p-2 text-slate-400 hover:border-cyan-300/30 hover:text-cyan-100"
              title={label(safeLocale, "طي القائمة", "Collapse")}
            >
              {collapsed ? <ChevronLeft className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <nav className="min-h-0 flex-1 space-y-1 overflow-y-auto px-2 py-3">
          {navItems.map((item) => {
            const Icon = item.icon;
            const href = `${base}${item.href}`;
            const active = isActive(pathname, safeLocale, item.href);
            return (
              <Link
                key={item.key}
                href={href}
                prefetch
                className={[
                  "group flex items-center gap-3 rounded-2xl border px-3 py-2.5 text-[13px] font-extrabold transition",
                  collapsed ? "justify-center" : "",
                  active
                    ? "border-cyan-400/35 bg-cyan-400/12 text-cyan-100 shadow-lg shadow-cyan-950/20"
                    : "border-transparent text-slate-400 hover:border-white/10 hover:bg-white/[0.045] hover:text-slate-100",
                ].join(" ")}
                title={label(safeLocale, item.ar, item.en)}
              >
                <Icon className={["h-4 w-4", active ? "text-cyan-200" : "text-slate-500 group-hover:text-slate-300"].join(" ")} />
                {!collapsed ? <span className="truncate">{label(safeLocale, item.ar, item.en)}</span> : null}
              </Link>
            );
          })}
        </nav>

        <footer className="mt-auto space-y-2 border-t border-white/10 px-2 py-3">
          {currentUser ? (
            <div
              className={[
                "rounded-2xl border border-white/10 bg-white/[0.03] px-3 py-2 text-xs text-slate-300",
                collapsed ? "flex justify-center" : "",
              ].join(" ")}
              title={`${currentUser.username || currentUser.id || ""} · ${roleLabel}`}
            >
              {collapsed ? (
                <UserCircle className="h-4 w-4 text-cyan-200" />
              ) : (
                <div className="min-w-0">
                  <div className="truncate font-black text-slate-100">{currentUser.display_name || currentUser.username || label(safeLocale, "مستخدم", "User")}</div>
                  <div className="mt-0.5 truncate text-[11px] font-bold text-cyan-200">{roleLabel}</div>
                </div>
              )}
            </div>
          ) : null}

          <Link
            href={`${base}/endpoints/enroll`}
            className={[
              "flex items-center gap-3 rounded-2xl border border-cyan-400/25 bg-cyan-500/10 px-3 py-2.5 text-xs font-black text-cyan-100 hover:bg-cyan-500/15",
              collapsed ? "justify-center" : "justify-between",
            ].join(" ")}
            title={label(safeLocale, "إضافة جهاز", "Add Device")}
          >
            {!collapsed ? <span>{label(safeLocale, "إضافة جهاز", "Add Device")}</span> : null}
            <Plus className="h-4 w-4" />
          </Link>

          <Link
            href={languageHref}
            className={[
              "flex items-center gap-3 rounded-2xl border border-white/10 bg-white/[0.03] px-3 py-2.5 text-xs font-bold text-slate-300 hover:bg-white/[0.07]",
              collapsed ? "justify-center" : "justify-between",
            ].join(" ")}
            title={label(safeLocale, "English", "العربية")}
          >
            {!collapsed ? <span>{label(safeLocale, "English", "العربية")}</span> : null}
            <Globe2 className="h-4 w-4" />
          </Link>

          <button
            type="button"
            onClick={logout}
            className={[
              "flex w-full items-center gap-3 rounded-2xl border border-rose-400/20 bg-rose-500/10 px-3 py-2.5 text-xs font-black text-rose-100 hover:bg-rose-500/15",
              collapsed ? "justify-center" : "justify-between",
            ].join(" ")}
            title={label(safeLocale, "تسجيل خروج", "Sign out")}
          >
            {!collapsed ? <span>{logoutMessage || label(safeLocale, "تسجيل خروج", "Sign out")}</span> : null}
            <LogOut className="h-4 w-4" />
          </button>
        </footer>
      </div>
    </aside>
  );
}

export default Sidebar;
