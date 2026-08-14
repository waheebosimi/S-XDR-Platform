"use client";

import Link from "next/link";
import { StatusPill } from "@/components/common/StatusPill";
import { caseSourceClassLabel } from "@/lib/ux/sources";

export function DecisionPendingCard({
    locale,
    item,
    sourceClass,
    caseId,
}: {
    locale: string;
    item: any;
    sourceClass: string;
    caseId?: string | null;
}) {
    return (
        <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                    <div
                        style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}
                        className="font-bold text-white"
                    >
                        {item.action}
                    </div>
                    <div className="mt-1 text-sm text-slate-300">
                        {item.target_value}
                    </div>
                    <div className="mt-2 text-sm text-slate-400">
                        {item.reason}
                    </div>
                </div>

                <div className="flex flex-wrap gap-2">
                    <StatusPill status={item.risk || item.status || "-"} />
                    <StatusPill status={item.mode || "-"} />
                    <StatusPill status={caseSourceClassLabel(locale, sourceClass as any)} />
                </div>
            </div>

            <div className="mt-4 flex flex-wrap gap-2">
                {caseId ? (
                    <Link
                        href={`/${locale}/cases/${encodeURIComponent(caseId)}`}
                        className="sx-btn sx-btn-secondary"
                    >
                        فتح القضية
                    </Link>
                ) : null}

                <Link
                    href={`/${locale}/alerts?agent=${encodeURIComponent(item.target_value)}&view=history`}
                    className="sx-btn sx-btn-secondary"
                >
                    أدلة الهدف
                </Link>
            </div>
        </div>
    );
}