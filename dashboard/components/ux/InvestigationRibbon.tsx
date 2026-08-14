"use client";

import { formatRelative } from "@/lib/ux/format";
import { StatusPill } from "@/components/common/StatusPill";

export function InvestigationRibbon({
  title,
  subtitle,
  pills = [],
  lastUpdatedAt,
  serverNowIso,
  compact = true,
}: {
  title: string;
  subtitle?: string;
  pills?: string[];
  lastUpdatedAt?: string;
  serverNowIso?: string;
  compact?: boolean;
}) {
  return (
    <div
      className={`rounded-2xl border border-white/8 bg-[#0a1320] ${compact ? "px-4 py-4" : "px-5 py-5"
        }`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div
            className={`${compact ? "text-xl" : "text-2xl"} font-black text-white`}
            style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}
          >
            {title}
          </div>

          {subtitle ? (
            <div
              style={{ fontFamily: "Tajawal, Cairo, system-ui, sans-serif" }}
              className={`mt-1 max-w-4xl ${compact ? "text-sm leading-7" : "text-base leading-8"} text-slate-300`}
            >
              {subtitle}
            </div>
          ) : null}
        </div>

        {lastUpdatedAt ? (
          <div className="rounded-xl border border-white/10 bg-white/[0.04] px-3 py-2 text-xs text-slate-300">
            آخر تحديث: {formatRelative("ar", lastUpdatedAt, serverNowIso)}
          </div>
        ) : null}
      </div>

      {pills.length ? (
        <div className="mt-3 flex flex-wrap gap-2">
          {pills.map((pill, idx) => (
            <StatusPill key={`${pill}-${idx}`} status={pill} />
          ))}
        </div>
      ) : null}
    </div>
  );
}