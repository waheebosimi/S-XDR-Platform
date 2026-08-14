"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { BellRing, FileText, Laptop2, LayoutDashboard, Search, Settings2, Siren, Workflow } from "lucide-react";

const COMMANDS = [
  { id: "home", ar: "الرئيسية", en: "Home", href: "", icon: LayoutDashboard, keywords: "dashboard command center" },
  { id: "alerts", ar: "التنبيهات", en: "Alerts", href: "/alerts", icon: BellRing, keywords: "alerts detections wazuh suricata" },
  { id: "cases", ar: "القضايا", en: "Cases", href: "/cases", icon: Workflow, keywords: "cases investigation workbench" },
  { id: "fleet", ar: "الأصول والأسطول", en: "Fleet", href: "/endpoints", icon: Laptop2, keywords: "fleet assets endpoints devices" },
  { id: "response", ar: "الاستجابة", en: "Response", href: "/response", icon: Siren, keywords: "response decisions isolate approve execute" },
  { id: "reports", ar: "التقارير", en: "Reports", href: "/reports", icon: FileText, keywords: "reports pdf evidence" },
  { id: "search", ar: "البحث", en: "Search", href: "/search", icon: Search, keywords: "search hunt query" },
  { id: "system", ar: "النظام", en: "System", href: "/settings", icon: Settings2, keywords: "settings admin users rules playbooks" },
];

function normalizeLocale(pathname: string): "ar" | "en" {
  return pathname.startsWith("/en") ? "en" : "ar";
}

export function CommandPalette() {
  const router = useRouter();
  const pathname = usePathname() || "/ar";
  const locale = normalizeLocale(pathname);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const key = e.key.toLowerCase();
      if ((e.ctrlKey || e.metaKey) && key === "k") {
        e.preventDefault();
        setOpen((v) => !v);
      }
      if (e.key === "Escape") setOpen(false);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    const base = COMMANDS.filter((cmd) => {
      if (!q) return true;
      return `${cmd.ar} ${cmd.en} ${cmd.keywords}`.toLowerCase().includes(q);
    });

    const extra: Array<{ id: string; ar: string; en: string; href: string; icon: any; keywords: string; hint?: string }> = [];
    const caseMatch = query.match(/(?:case|قضية|#)\s*([a-zA-Z0-9_-]{6,})/i);
    if (caseMatch?.[1]) {
      extra.push({ id: "case-direct", ar: `فتح القضية ${caseMatch[1]}`, en: `Open case ${caseMatch[1]}`, href: `/cases/${caseMatch[1]}`, icon: Workflow, keywords: query, hint: "Direct case open" });
    }
    const ipMatch = query.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    if (ipMatch?.[0]) {
      extra.push({ id: "ip-search", ar: `البحث عن IP ${ipMatch[0]}`, en: `Search IP ${ipMatch[0]}`, href: `/search?q=${encodeURIComponent(ipMatch[0])}`, icon: Search, keywords: query, hint: "Threat hunt" });
    }
    if (/isolate|عزل/i.test(query)) {
      extra.push({ id: "isolate-safe", ar: "فتح مركز الاستجابة لاعتماد العزل", en: "Open Response Center for isolation approval", href: "/response", icon: Siren, keywords: query, hint: "Requires approval" });
    }
    return [...extra, ...base].slice(0, 10);
  }, [query]);

  function go(href: string) {
    router.push(`/${locale}${href}`);
    setOpen(false);
    setQuery("");
  }

  if (!open) {
    return (
      <button
        onClick={() => setOpen(true)}
        className="fixed bottom-4 left-4 z-40 hidden rounded-2xl border border-white/10 bg-[#08111f]/95 px-3 py-2 text-xs text-slate-300 shadow-2xl backdrop-blur lg:block"
        title="Ctrl + K"
      >
        Ctrl K
      </button>
    );
  }

  return (
    <div className="fixed inset-0 z-50 bg-black/50 p-4 backdrop-blur-sm" onMouseDown={() => setOpen(false)}>
      <div className="mx-auto mt-20 max-w-2xl overflow-hidden rounded-3xl border border-white/10 bg-[#07101f] shadow-2xl" onMouseDown={(e) => e.stopPropagation()} dir={locale === "ar" ? "rtl" : "ltr"}>
        <div className="border-b border-white/10 p-3">
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={locale === "ar" ? "اكتب: قضية، أصل، IP، استجابة..." : "Type: case, asset, IP, response..."}
            className="w-full rounded-2xl border border-white/10 bg-black/30 px-4 py-3 text-sm outline-none focus:border-cyan-400/60"
          />
        </div>
        <div className="max-h-[420px] overflow-y-auto p-2">
          {results.map((cmd) => {
            const Icon = cmd.icon;
            return (
              <button key={cmd.id} onClick={() => go(cmd.href)} className="flex w-full items-center gap-3 rounded-2xl px-3 py-3 text-start hover:bg-white/[0.06]">
                <span className="rounded-xl border border-cyan-400/20 bg-cyan-500/10 p-2 text-cyan-100"><Icon className="h-4 w-4" /></span>
                <span className="min-w-0 flex-1">
                  <span className="block font-black text-slate-100">{locale === "ar" ? cmd.ar : cmd.en}</span>
                  <span className="block truncate text-xs text-slate-500">/{locale}{cmd.href} {"hint" in cmd && cmd.hint ? `· ${cmd.hint}` : ""}</span>
                </span>
              </button>
            );
          })}
          {!results.length ? <div className="p-6 text-center text-sm text-slate-500">لا توجد أوامر مطابقة.</div> : null}
        </div>
        <div className="border-t border-white/10 px-4 py-2 text-[11px] text-slate-500">Ctrl + K · Enter/click to navigate · Esc to close</div>
      </div>
    </div>
  );
}
