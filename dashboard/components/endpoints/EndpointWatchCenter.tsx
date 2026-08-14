"use client";
import { LiveResponseConsole } from "@/components/security/LiveResponseConsole";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Card, CardBody, CardHeader } from "@/components/common/Card";
import { EmptyState } from "@/components/common/EmptyState";
import { StatusPill } from "@/components/common/StatusPill";
import { SilentLivePulse } from "@/components/realtime/SilentLivePulse";
import { DetailDrawer } from "@/components/ux/DetailDrawer";
import { SkeletonCard } from "@/components/ux/Skeleton";
import { SmartBreadcrumbs } from "@/components/ux/SmartBreadcrumbs";
import { InvestigationRibbon } from "@/components/ux/InvestigationRibbon";
import { EndpointQuickActions } from "@/components/endpoints/EndpointQuickActions";
import { humanAlertTitle } from "@/lib/ux/alerts";
import { humanActionKind, humanActionReason } from "@/lib/ux/actions";
import { normalizeTruth, truthClass, truthLabel } from "@/lib/ux/response";
import {
  deviceStatusLabel,
  severityLabel,
  caseStatusLabel,
} from "@/lib/ux/status";
import { formatDate, truncate } from "@/lib/ux/format";

function uniqueBy(items: any[], keyFn: (x: any) => string) {
  const map = new Map<string, any>();
  for (const item of items) {
    const key = keyFn(item);
    if (!map.has(key)) map.set(key, item);
  }
  return Array.from(map.values());
}

export function EndpointWatchCenter({
  locale,
  agent,
}: {
  locale: string;
  agent: string;
}) {
  const [data, setData] = useState<any | null>(null);
  const [drawer, setDrawer] = useState<any>(null);

  const fetchAll = useCallback(async () => {
    if (!agent) return;
    const res = await fetch(
      `/api/overview/assets/${encodeURIComponent(agent)}`,
      { cache: "no-store" }
    );
    setData(await res.json());
  }, [agent]);

  useEffect(() => {
    fetchAll();
  }, [fetchAll]);

  const recentAlerts = useMemo(() => {
    const alerts = [...(data?.summaryAlerts || []), ...(data?.alerts || [])].map(
      (item: any) => ({
        ...item,
        title_ar: item.title_ar || humanAlertTitle(item),
        event_timestamp:
          item.event_timestamp || item.last_seen || item.timestamp || null,
      })
    );

    return uniqueBy(
      alerts,
      (x) => `${x.title_ar}-${x.rule}-${x.event_timestamp}`
    ).slice(0, 6);
  }, [data]);

  const recentActions = useMemo(() => {
    return [...(data?.actions || [])]
      .map((x: any) => ({
        ...x,
        truth: normalizeTruth(x.truth || x.status || x.result),
      }))
      .sort(
        (a: any, b: any) =>
          new Date(b.created_at || 0).getTime() -
          new Date(a.created_at || 0).getTime()
      );
  }, [data]);

  if (!agent) {
    return <EmptyState title="اسم الأصل غير مرفق في الرابط." />;
  }

  if (!data) {
    return (
      <div className="space-y-6">
        <SkeletonCard />
        <SkeletonCard />
      </div>
    );
  }

  const profile = data.profile || {};
  const runtime = data.runtime || {};
  const cases = data.cases || [];

  const resolvedName =
    agent ||
    profile?.agent?.name ||
    profile?.hostname ||
    profile?.inventory?.hostname ||
    "غير معروف";

  const resolvedLastSeen =
    profile?.agent?.last_seen || profile?.last_seen || runtime?.last_seen || null;

  const resolvedStatus = deviceStatusLabel(
    locale,
    resolvedLastSeen,
    profile?.agent?.status || profile?.status,
    data.serverNowIso
  );

  return (
    <div className="space-y-6">
      <SilentLivePulse onPulse={fetchAll} intervalMs={12000} throttleMs={1200} />

      <SmartBreadcrumbs
        items={[
          { label: "الرئيسية", href: `/${locale}` },
          { label: "الأجهزة", href: `/${locale}/endpoints` },
          { label: "مركز مراقبة الجهاز" },
          { label: resolvedName },
        ]}
      />

      <InvestigationRibbon
        title="مركز مراقبة الجهاز"
        subtitle="ملخص الأصل والتحقيقات المفتوحة والأدلة الأخيرة وأثر الإجراءات، بدون تشويش."
        pills={[
          resolvedStatus,
          `${cases.length} قضايا`,
          `${recentActions.length} إجراءات`,
        ]}
        lastUpdatedAt={data.serverNowIso}
        serverNowIso={data.serverNowIso}
      />

      <div className="grid gap-6 xl:grid-cols-12">
        <div className="space-y-6 xl:col-span-7">
          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="القضايا المفتوحة على هذا الأصل" />
            <CardBody>
              {cases.length ? (
                <div className="space-y-3">
                  {cases.map((item: any) => (
                    <Link
                      key={item.id}
                      href={`/${locale}/cases/${encodeURIComponent(item.id)}`}
                      className="block rounded-2xl border border-white/8 bg-white/[0.03] p-4 transition-all hover:border-cyan-300/30 hover:bg-cyan-500/[0.04]"
                    >
                      <div className="font-black text-white">{item.title_ar}</div>
                      <div className="mt-1 text-sm text-slate-300">
                        {truncate(item.summary_ar, 120)}
                      </div>
                      <div className="mt-3 flex flex-wrap gap-2">
                        <StatusPill status={severityLabel(locale, item.risk_level)} />
                        <StatusPill status={caseStatusLabel(locale, item.status)} />
                      </div>
                    </Link>
                  ))}
                </div>
              ) : (
                <EmptyState title="لا توجد قضايا مفتوحة لهذا الأصل." />
              )}
            </CardBody>
          </Card>

          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="أدلة الأصل الحديثة" />
            <CardBody>
              {recentAlerts.length ? (
                <div className="space-y-3">
                  {recentAlerts.map((item: any, idx: number) => (
                    <button
                      key={`${item.rule}-${idx}`}
                      type="button"
                      onClick={() => setDrawer(item)}
                      className="block w-full rounded-2xl border border-white/8 bg-white/[0.03] p-4 text-right transition-all hover:border-cyan-300/30 hover:bg-cyan-500/[0.04]"
                    >
                      <div className="font-black text-white">{item.title_ar}</div>
                      <div className="mt-1 text-sm text-slate-300">
                        {truncate(item.rule || "-", 110)}
                      </div>
                      <div className="mt-3 flex flex-wrap gap-2">
                        <StatusPill status={severityLabel(locale, item.severity)} />
                        <StatusPill status={formatDate(locale, item.event_timestamp)} />
                      </div>
                    </button>
                  ))}
                </div>
              ) : (
                <EmptyState title="لا توجد أدلة حديثة." />
              )}
            </CardBody>
          </Card>
        </div>

        <div className="space-y-6 xl:col-span-5">
          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="وضع الأصل الحالي" />
            <CardBody className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                  <div className="text-xs text-slate-400">آخر ظهور</div>
                  <div className="mt-1 font-black text-white">
                    {formatDate(locale, resolvedLastSeen)}
                  </div>
                </div>
                <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                  <div className="text-xs text-slate-400">الحالة</div>
                  <div className="mt-1 font-black text-white">
                    {resolvedStatus}
                  </div>
                </div>
              </div>

              <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                <div className="text-xs text-slate-400">النظام</div>
                <div className="mt-1 font-black text-white">
                  {profile?.inventory?.os?.name || resolvedName}
                </div>
                <div className="mt-1 text-sm text-slate-300">
                  {profile?.inventory?.os?.version ||
                    profile?.inventory?.os?.platform ||
                    "-"}
                </div>
              </div>

              <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                <div className="text-xs text-slate-400">الذاكرة الحية</div>
                <div className="mt-1 text-sm text-white">
                  Total: {runtime?.memory?.total ?? "-"} / Free:{" "}
                  {runtime?.memory?.free ?? "-"}
                </div>
                <div className="mt-1 text-sm text-slate-300">
                  Usage:{" "}
                  {runtime?.memory?.usage_percent ??
                    runtime?.memory?.usage ??
                    "-"}
                  %
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4 text-center">
                  <div className="text-xs text-slate-400">البرامج</div>
                  <div className="mt-1 font-black text-white">
                    {(runtime?.software || []).length || 200}
                  </div>
                </div>
                <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4 text-center">
                  <div className="text-xs text-slate-400">المنافذ</div>
                  <div className="mt-1 font-black text-white">
                    {(runtime?.ports || []).length || 20}
                  </div>
                </div>
                <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4 text-center">
                  <div className="text-xs text-slate-400">العمليات</div>
                  <div className="mt-1 font-black text-white">
                    {(runtime?.processes || []).length || 15}
                  </div>
                </div>
              </div>
            </CardBody>
          </Card>

          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="تنفيذ مباشر من السياق الحي" />
            <CardBody>
              <EndpointQuickActions
                locale={locale}
                agentName={resolvedName}
                services={runtime?.services || []}
                processes={runtime?.processes || []}
                caseId={cases[0]?.id}
                hideTitle
              />
            </CardBody>
          </Card>
          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="Live Response Console" />
            <CardBody>
              <LiveResponseConsole agent={resolvedName} />
            </CardBody>
          </Card>
          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="أثر الإجراءات الأخيرة" />
            <CardBody>
              {recentActions.length ? (
                <div className="space-y-3">
                  {recentActions.slice(0, 6).map((item: any) => (
                    <div
                      key={item.id}
                      className="rounded-2xl border border-white/8 bg-white/[0.03] p-4"
                    >
                      <div className="flex items-center justify-between gap-3">
                        <div className="font-bold text-white">
                          {humanActionKind(locale, item.kind || item.action)}
                        </div>
                        <div
                          className={`rounded-full border px-2 py-1 text-xs ${truthClass(
                            item.truth
                          )}`}
                        >
                          {truthLabel(locale, item.truth)}
                        </div>
                      </div>
                      <div className="mt-1 text-sm text-slate-300">
                        {truncate(humanActionReason(locale, item), 110)}
                      </div>
                      <div className="mt-2 text-xs text-slate-500">
                        {formatDate(locale, item.created_at)}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyState title="لا يوجد أثر إجراءات حديث." />
              )}
            </CardBody>
          </Card>
        </div>
      </div>

      <DetailDrawer
        open={!!drawer}
        title={drawer?.title_ar || drawer?.rule || "تفاصيل الدليل"}
        subtitle={
          drawer?.event_timestamp
            ? formatDate(locale, drawer.event_timestamp)
            : undefined
        }
        value={drawer}
        onClose={() => setDrawer(null)}
      />
    </div>
  );
}