import { Card, CardBody, CardHeader } from "@/components/common/Card";
import { StatusPill } from "@/components/common/StatusPill";
import { caseSourceClassLabel, sourceLabel } from "@/lib/ux/sources";
import { formatNumber } from "@/lib/ux/format";

export function SourceSummaryCard({ locale, summary }: { locale: string; summary: any; }) {
  return (
    <Card className="border-cyan-400/14 bg-gradient-to-br from-[#0a1525] to-[#102038]">
      <CardHeader title={locale === "ar" ? "ملخص المصادر" : "Source Summary"} />
      <CardBody className="space-y-4">
        <div className="flex flex-wrap gap-2">
          <StatusPill status={caseSourceClassLabel(locale, summary.classification)} />
          {(summary.caseSources || []).map((src: string) => (
            <StatusPill key={src} status={sourceLabel(locale, src as any)} />
          ))}
        </div>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4"><div className="text-xs text-slate-400">Wazuh</div><div className="mt-2 text-2xl font-black text-white">{formatNumber(locale, summary.counts.wazuhEvidence)}</div></div>
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4"><div className="text-xs text-slate-400">Suricata</div><div className="mt-2 text-2xl font-black text-white">{formatNumber(locale, summary.counts.suricataEvidence)}</div></div>
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4"><div className="text-xs text-slate-400">{locale === "ar" ? "الأدلة" : "Evidence"}</div><div className="mt-2 text-2xl font-black text-white">{formatNumber(locale, summary.counts.totalEvidence)}</div></div>
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4"><div className="text-xs text-slate-400">{locale === "ar" ? "الأحداث" : "Events"}</div><div className="mt-2 text-2xl font-black text-white">{formatNumber(locale, summary.counts.totalEvents)}</div></div>
        </div>
      </CardBody>
    </Card>
  );
}
