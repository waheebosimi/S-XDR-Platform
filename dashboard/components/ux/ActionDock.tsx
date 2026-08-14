"use client";

import Link from "next/link";
import { BellRing, BrainCircuit, Monitor, Workflow } from "lucide-react";

export function ActionDock({
  locale, agentName, caseId,
}: { locale: string; agentName?: string; caseId?: string }) {
  return (
    <div className="sticky top-3 z-30 rounded-2xl border border-white/10 bg-[#0a1320]/90 p-3 backdrop-blur">
      <div className="flex flex-wrap gap-2">
        {caseId ? <Link href={`/${locale}/cases/${encodeURIComponent(caseId)}`} className="sx-btn sx-btn-secondary"><BrainCircuit className="h-4 w-4" /><span>{locale === "ar" ? "فتح القضية" : "Open case"}</span></Link> : null}
        {agentName ? <>
          <Link href={`/${locale}/endpoints/${encodeURIComponent(agentName)}`} className="sx-btn sx-btn-secondary"><Monitor className="h-4 w-4" /><span>{locale === "ar" ? "فتح الأصل" : "Open asset"}</span></Link>
          <Link href={`/${locale}/alerts?agent=${encodeURIComponent(agentName)}&view=history`} className="sx-btn sx-btn-secondary"><BellRing className="h-4 w-4" /><span>{locale === "ar" ? "أدلة الأصل" : "Asset evidence"}</span></Link>
          <Link href={`/${locale}/response?q=${encodeURIComponent(agentName)}`} className="sx-btn sx-btn-secondary"><Workflow className="h-4 w-4" /><span>{locale === "ar" ? "طابور القرار" : "Decision queue"}</span></Link>
        </> : null}
      </div>
    </div>
  );
}
