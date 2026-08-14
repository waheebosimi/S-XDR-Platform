"use client";

import Link from "next/link";
import { StatusPill } from "@/components/common/StatusPill";
import { truncate } from "@/lib/ux/format";
import { severityLabel, caseStatusLabel } from "@/lib/ux/status";
import { caseSourceClassLabel } from "@/lib/ux/sources";
import { cardGlowStyle } from "@/lib/ux/theme";

export function DecisionCaseCard({
    locale,
    item,
    priorityScore,
    sourceClass,
    recommendation,
    pendingCount,
}: {
    locale: string;
    item: any;
    priorityScore: number;
    sourceClass: string;
    recommendation?: any;
    pendingCount?: number;
}) {
    const glow = cardGlowStyle(priorityScore);

    return (
        <div
            className={`rounded-3xl border border-white/8 bg-gradient-to-br from-[#0f1828] to-[#121f34] p-5 ${glow.className}`}
            style={glow.style}
        >
            <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                    <div
                        style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}
                        className="text-lg font-black text-white"
                    >
                        {item.title_ar}
                    </div>

                    <div
                        style={{ fontFamily: "Tajawal, Cairo, system-ui, sans-serif" }}
                        className="mt-2 text-sm leading-8 text-slate-300"
                    >
                        {truncate(item.summary_ar, 150)}
                    </div>
                </div>

                <div className="text-sm font-black text-fuchsia-300">
                    {priorityScore}
                </div>
            </div>

            <div className="mt-4 flex flex-wrap gap-2">
                <StatusPill status={severityLabel(locale, item.risk_level)} />
                <StatusPill status={caseStatusLabel(locale, item.status)} />
                <StatusPill status={caseSourceClassLabel(locale, sourceClass as any)} />
                <StatusPill status={`الهدف: ${item.target_value}`} />
                {pendingCount ? <StatusPill status={`${pendingCount} معلّق`} /> : null}
            </div>

            {recommendation ? (
                <div className="mt-4 rounded-2xl border border-cyan-400/14 bg-cyan-500/10 p-4">
                    <div
                        style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}
                        className="font-bold text-white"
                    >
                        {recommendation.title_ar || recommendation.action}
                    </div>
                    <div className="mt-1 text-sm text-cyan-100">
                        {truncate(recommendation.rationale_ar || recommendation.reason, 110)}
                    </div>
                </div>
            ) : null}

            <div className="mt-4 flex flex-wrap gap-2">
                <Link
                    href={`/${locale}/cases/${encodeURIComponent(item.id)}`}
                    className="sx-btn sx-btn-secondary"
                >
                    فتح القضية
                </Link>

                <Link
                    href={`/${locale}/alerts?agent=${encodeURIComponent(item.target_value)}&view=history`}
                    className="sx-btn sx-btn-secondary"
                >
                    فتح التنبيهات
                </Link>
            </div>
        </div>
    );
}