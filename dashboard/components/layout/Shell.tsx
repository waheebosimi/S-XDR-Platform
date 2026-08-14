"use client";

import { usePathname } from "next/navigation";
import { Sidebar } from "./Sidebar";
import { CommandPalette } from "./CommandPalette";

export function Shell({ children, locale }: { children: React.ReactNode; locale: string }) {
  const pathname = usePathname() || "";
  const isArabic = locale !== "en";
  const isLogin = pathname.endsWith("/login");

  if (isLogin) {
    return (
      <div dir={isArabic ? "rtl" : "ltr"} className="min-h-screen bg-[#050812] text-slate-100">
        {children}
      </div>
    );
  }

  return (
    <div dir={isArabic ? "rtl" : "ltr"} className="h-screen overflow-hidden bg-[#050812] text-slate-100">
      <div className="flex h-screen min-h-0">
        <Sidebar locale={locale} />
        <main className="h-screen min-h-0 min-w-0 flex-1 overflow-y-auto overscroll-contain px-3 py-3 lg:px-4">
          <div className="mx-auto min-h-full w-full max-w-none">{children}</div>
        </main>
        <CommandPalette />
      </div>
    </div>
  );
}
