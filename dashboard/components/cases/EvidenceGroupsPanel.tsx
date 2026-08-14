"use client";

import { Card, CardBody, CardHeader } from "@/components/common/Card";
import { StatusPill } from "@/components/common/StatusPill";
import { kindLabel, sourceLabel, getEvidenceKind, getEvidenceSources } from "@/lib/ux/sources";
import { evidenceConfidenceLabel, severityVisualClass } from "@/lib/ux/alerts";
import { formatDate } from "@/lib/ux/format";

function GroupBlock({
  locale,
  title,
  items,
  onOpen,
}: {
  locale: string;
  title: string;
  items: any[];
  onOpen: (item: any) => void;
}) {
  if (!items.length) return null;

  return (
    <div className="space-y-3">
      <div
        style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}
        className="text-sm font-black text-white"
      >
        {title}
      </div>

      <div className="space-y-3">
        {items.map((ev: any, idx: number) => {
          const sources = getEvidenceSources(ev);
          const kind = getEvidenceKind(ev);
          const sev = Number(ev?.max_severity || ev?.severity || 0);

          return (
            <button
              key={`${ev.id || ev.rule}-${idx}`}
              type="button"
              onClick={() => onOpen(ev)}
              className={`w-full rounded-2xl border border-white/8 p-4 text-start transition hover:bg-white/[0.05] ${severityVisualClass(sev)}`}
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div
                    style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}
                    className="font-bold text-white"
                  >
                    {ev.title_ar || ev.rule}
                  </div>
                  <div
                    style={{ fontFamily: "Tajawal, Cairo, system-ui, sans-serif" }}
                    className="mt-1 text-sm text-slate-300"
                  >
                    {ev.rule}
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  <StatusPill status={kindLabel(locale, kind)} />
                  {sources.map((src) => (
                    <StatusPill key={src} status={sourceLabel(locale, src as any)} />
                  ))}
                  <StatusPill status={`× ${ev.count ?? 1}`} />
                  <StatusPill status={formatDate(locale, ev.last_seen)} />
                </div>
              </div>

              <div className="mt-3 flex flex-wrap gap-2">
                <div className="rounded-full border border-cyan-400/14 bg-cyan-500/10 px-3 py-1 text-xs text-cyan-100">
                  {evidenceConfidenceLabel(ev, locale)}
                </div>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}

export function EvidenceGroupsPanel({
  locale,
  groupedEvidence,
  onOpen,
}: {
  locale: string;
  groupedEvidence: any;
  onOpen: (item: any) => void;
}) {
  return (
    <Card className="border-white/8 bg-[#0a1423]">
      <CardHeader title={locale === "ar" ? "الأدلة حسب المصدر والسياق" : "Evidence by source & context"} />
      <CardBody className="space-y-5">
        <GroupBlock
          locale={locale}
          title={locale === "ar" ? "أدلة الجهاز" : "Host evidence"}
          items={groupedEvidence.host || []}
          onOpen={onOpen}
        />
        <GroupBlock
          locale={locale}
          title={locale === "ar" ? "أدلة الشبكة" : "Network evidence"}
          items={groupedEvidence.network || []}
          onOpen={onOpen}
        />
        <GroupBlock
          locale={locale}
          title={locale === "ar" ? "أدلة مشتركة" : "Mixed evidence"}
          items={groupedEvidence.mixed || []}
          onOpen={onOpen}
        />
        <GroupBlock
          locale={locale}
          title={locale === "ar" ? "أدلة غير مصنفة" : "Unknown evidence"}
          items={groupedEvidence.unknown || []}
          onOpen={onOpen}
        />
      </CardBody>
    </Card>
  );
}
