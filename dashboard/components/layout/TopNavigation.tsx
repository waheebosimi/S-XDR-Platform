"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { BarChart3, BellRing, FileText, Globe, Laptop2, LayoutDashboard, Search, Settings2, Shield, ShieldCheck, Siren, Workflow, ExternalLink } from "lucide-react";

type Item = { key: string; href: string; labelAr: string; labelEn: string; icon: React.ReactNode };

export function TopNavigation({ locale }: { locale: string }) {
  const pathname = usePathname() || "/";
  const nextLocale = locale === "ar" ? "en" : "ar";
  const switchedPath = pathname.replace(`/${locale}`, `/${nextLocale}`) || `/${nextLocale}`;
  const wazuhBase = process.env.NEXT_PUBLIC_WAZUH_DASHBOARD_URL || "https://localhost";
  const items: Item[] = [
    { key: "home", href: `/${locale}`, labelAr: "الرئيسية", labelEn: "Home", icon: <LayoutDashboard className="h-4 w-4" /> },
    { key: "alerts", href: `/${locale}/alerts`, labelAr: "التنبيهات", labelEn: "Alerts", icon: <BellRing className="h-4 w-4" /> },
    { key: "cases", href: `/${locale}/cases`, labelAr: "القضايا", labelEn: "Cases", icon: <Workflow className="h-4 w-4" /> },
    { key: "endpoints", href: `/${locale}/endpoints`, labelAr: "الأصول", labelEn: "Assets", icon: <Laptop2 className="h-4 w-4" /> },
    { key: "response", href: `/${locale}/response`, labelAr: "الاستجابة", labelEn: "Response", icon: <Siren className="h-4 w-4" /> },
    { key: "reports", href: `/${locale}/reports`, labelAr: "التقارير", labelEn: "Reports", icon: <FileText className="h-4 w-4" /> },
    { key: "search", href: `/${locale}/search`, labelAr: "البحث", labelEn: "Search", icon: <Search className="h-4 w-4" /> },
    { key: "settings", href: `/${locale}/settings`, labelAr: "النظام", labelEn: "System", icon: <Settings2 className="h-4 w-4" /> },
  ];
  const isActive = (href: string) => pathname === href || (href !== `/${locale}` && pathname.startsWith(href));

  return <header className="sticky top-0 z-40 border-b border-white/8 bg-[#050a18]/90 backdrop-blur">
    <div className="px-4 py-3 md:px-6">
      <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
        <div className="flex items-start gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-cyan-400/20 bg-cyan-500/10 text-cyan-300"><Shield className="h-5 w-5" /></div>
          <div><div className="text-base font-black tracking-tight text-white">S-XDR Console</div><div className="mt-1 text-xs leading-6 text-slate-400">{locale === "ar" ? "مركز عمليات: تنبيه → قضية → استجابة → تقرير" : "Operations workflow: Alert → Case → Response → Report"}</div></div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-2 rounded-full border border-emerald-400/20 bg-emerald-500/10 px-3 py-2 text-xs font-bold text-emerald-300"><ShieldCheck className="h-4 w-4" />{locale === "ar" ? "تشغيلي" : "Operational"}</span>
          <Link prefetch={false} href={`${wazuhBase}/app/wz-home#/agents-preview`} target="_blank" className="sx-btn sx-btn-primary"><Laptop2 className="h-4 w-4" />{locale === "ar" ? "Wazuh Agents" : "Wazuh Agents"}<ExternalLink className="h-4 w-4" /></Link>
          <Link prefetch={false} href={`${wazuhBase}/app/wz-home#/manager`} target="_blank" className="sx-btn sx-btn-secondary"><BarChart3 className="h-4 w-4" />{locale === "ar" ? "Wazuh Manager" : "Wazuh Manager"}<ExternalLink className="h-4 w-4" /></Link>
          <Link prefetch href={switchedPath} className="sx-btn sx-btn-secondary"><Globe className="h-4 w-4" />{nextLocale === "en" ? "English" : "العربية"}</Link>
        </div>
      </div>
    </div>
    <div className="border-t border-white/6 px-4 md:px-6">
      <nav className="flex flex-wrap items-center gap-2 py-3">
        {items.map((item)=>{ const active=isActive(item.href); return <Link prefetch key={item.key} href={item.href} className={["inline-flex items-center gap-2 rounded-full px-4 py-2 text-sm font-bold transition-all", active ? "border border-cyan-400/20 bg-cyan-500/12 text-cyan-200" : "border border-transparent text-slate-300 hover:border-white/8 hover:bg-white/[0.03] hover:text-white"].join(" ")}>{item.icon}<span>{locale === "ar" ? item.labelAr : item.labelEn}</span></Link>; })}
      </nav>
    </div>
  </header>;
}
