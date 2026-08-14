"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { BellRing, Globe, ShieldCheck } from "lucide-react";

export function Topbar({ locale }: { locale: string }) {
  const pathname = usePathname() || "/";
  const nextLocale = locale === "ar" ? "en" : "ar";
  const switchedPath =
    pathname.replace(`/${locale}`, `/${nextLocale}`) || `/${nextLocale}`;

  return (
    <header className="sticky top-0 z-30 flex items-center justify-between border-b border-white/8 bg-[#050a18]/80 px-4 py-4 backdrop-blur md:px-6">
      <div>
        <div className="text-sm font-black tracking-tight text-slate-100">S-XDR Console</div>
        <div className="mt-1 text-xs text-slate-400">
          {locale === "ar"
            ? "واجهة موحدة للأجهزة والتنبيهات والاستجابة"
            : "Unified interface for endpoints, alerts, and response"}
        </div>
      </div>

      <div className="flex items-center gap-3">
        <Link href={`/${locale}/alerts`} className="sx-btn sx-btn-secondary hidden md:inline-flex">
          <BellRing className="h-4 w-4" />
          <span>{locale === "ar" ? "التنبيهات" : "Alerts"}</span>
        </Link>

        <span className="sx-btn sx-btn-secondary hidden md:inline-flex">
          <ShieldCheck className="h-4 w-4" />
          <span>{locale === "ar" ? "وضع داكن" : "Dark Mode"}</span>
        </span>

        <Link href={switchedPath} className="sx-btn sx-btn-secondary">
          <Globe className="h-4 w-4" />
          <span>{nextLocale === "en" ? "English" : "العربية"}</span>
        </Link>
      </div>
    </header>
  );
}