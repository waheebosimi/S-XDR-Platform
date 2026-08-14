"use client";

import { useMemo, useState } from "react";
import { Card, CardBody, CardHeader } from "@/components/common/Card";
import { StatusPill } from "@/components/common/StatusPill";
import { sourceLabel, kindLabel } from "@/lib/ux/sources";
import { evidenceConfidenceLabel, severityVisualClass } from "@/lib/ux/alerts";
import { formatDate, truncate } from "@/lib/ux/format";

export function EvidenceEvidencePanel({
  locale,
  timeline,
  onOpen,
}: {
  locale: string;
  timeline: any[];
  onOpen: (item: any) => void;
}) {
  const [windowMode, setWindowMode] = useState<"all" | "hour" | "five">("all");

  const filtered = useMemo(() => {
    if (windowMode === "all") return timeline || [];
    const now = timeline?.length
      ? new Date(timeline[0].event_timestamp || 0).getTime()
      : Date.now();
    const minutes = windowMode === "five" ? 5 : 60;
    const cutoff = now - minutes * 60 * 1000;
    return (timeline || []).filter(
      (item: any) => new Date(item.event_timestamp || 0).getTime() >= cutoff
    );
  }, [timeline, windowMode]);

  return (
    <Card className="border-white/8 bg-[#0a1423]">
      <CardHeader title={locale === "ar" ? "الزمنية الموحدة للأحداث" : "Unified event timeline"} />
      <CardBody>
        <div className="mb-4 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setWindowMode("five")}
            className={`sx-btn ${windowMode === "five" ? "sx-btn-primary" : "sx-btn-secondary"}`}
          >
            آخر 5 دقائق
          </button>
          <button
            type="button"
            onClick={() => setWindowMode("hour")}
            className={`sx-btn ${windowMode === "hour" ? "sx-btn-primary" : "sx-btn-secondary"}`}
          >
            آخر ساعة
          </button>
          <button
            type="button"
            onClick={() => setWindowMode("all")}
            className={`sx-btn ${windowMode === "all" ? "sx-btn-primary" : "sx-btn-secondary"}`}
          >
            كل الزمنية
          </button>
        </div>

        {filtered.length ? (
          <div className="space-y-3">
            {filtered.slice(0, 24).map((item: any, idx: number) => {
              const sev = Number(item?.severity || item?.max_severity || 0);
              return (
                <button
                  key={`${item.id || item.rule}-${idx}`}
                  type="button"
                  onClick={() => onOpen(item)}
                  className={`w-full rounded-2xl border border-white/8 p-4 text-start transition hover:bg-white/[0.05] ${severityVisualClass(sev)}`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div
                        style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}
                        className="font-bold text-white"
                      >
                        {item.parent_title_ar || item.title_ar || item.rule}
                      </div>
                      <div
                        style={{ fontFamily: "Tajawal, Cairo, system-ui, sans-serif" }}
                        className="mt-1 text-sm text-slate-300"
                      >
                        {truncate(item.rule || item.parent_rule || "-", 120)}
                      </div>

                      <div className="mt-3 flex flex-wrap gap-2">
                        <div className="rounded-full border border-cyan-400/14 bg-cyan-500/10 px-3 py-1 text-xs text-cyan-100">
                          {evidenceConfidenceLabel(item, locale)}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      <StatusPill status={sourceLabel(locale, item.derived_source || item.source)} />
                      <StatusPill status={kindLabel(locale, item.derived_kind || item.source_type)} />
                      <StatusPill status={formatDate(locale, item.event_timestamp)} />
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        ) : (
          <div className="text-sm text-slate-400">
            {locale === "ar" ? "لا توجد أحداث زمنية متاحة." : "No timeline events available."}
          </div>
        )}
      </CardBody>
    </Card>
  );
}
