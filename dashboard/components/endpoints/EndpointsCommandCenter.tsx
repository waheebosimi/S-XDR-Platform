"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Card, CardBody, CardHeader } from "@/components/common/Card";
import { EmptyState } from "@/components/common/EmptyState";
import { StatusPill } from "@/components/common/StatusPill";
import { SilentLivePulse } from "@/components/realtime/SilentLivePulse";
import { EntityDrawer, drawerShiftClass } from "@/components/ux/EntityDrawer";
import { SkeletonCard } from "@/components/ux/Skeleton";
import { SmartBreadcrumbs } from "@/components/ux/SmartBreadcrumbs";
import { InvestigationRibbon } from "@/components/ux/InvestigationRibbon";
import { formatDate } from "@/lib/ux/format";
import { deviceStatusLabel, severityLabel } from "@/lib/ux/status";
import { EndpointQuickActions } from "@/components/endpoints/EndpointQuickActions";
import { AssetStateBanner } from "@/components/security/AssetStateBanner";
import { ContainmentStatusPill } from "@/components/security/ContainmentStatusPill";

function endpointNameOf(item: any): string {
  return String(
    item?.agent ||
    item?.agent_name ||
    item?.name ||
    item?.id ||
    item?.hostname ||
    ""
  ).trim();
}

function endpointIpOf(item: any): string {
  return String(
    item?.ip ||
    item?.ip_address ||
    item?.address ||
    item?.agent_ip ||
    ""
  ).trim();
}

function pickItems(data: any) {
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.agents)) return data.agents;
  if (Array.isArray(data?.endpoints)) return data.endpoints;
  return [];
}

export function EndpointsCommandCenter({ locale }: { locale: string }) {
  const [data, setData] = useState<any | null>(null);
  const [fleet, setFleet] = useState<any | null>(null);
  const [selected, setSelected] = useState<any | null>(null);

  const fetchAll = useCallback(async () => {
    const [res, fleetRes] = await Promise.all([
      fetch("/api/overview/endpoints", { cache: "no-store" }),
      fetch("/api/overview/fleet", { cache: "no-store" }),
    ]);
    setData(await res.json());
    setFleet(await fleetRes.json());
  }, []);

  useEffect(() => {
    fetchAll();
  }, [fetchAll]);

  const fleetMap = useMemo(() => {
    const map = new Map<string, any>();
    const items = Array.isArray(fleet?.items) ? fleet.items : [];
    for (const item of items) map.set(String(item.agent), item);
    return map;
  }, [fleet]);

  const rows = useMemo(() => {
    const items = pickItems(data);
    return items
      .map((item: any) => {
        const name = endpointNameOf(item);
        return {
          ...item,
          __agentName: name,
          __ip: endpointIpOf(item),
          __fleet: fleetMap.get(name) || null,
        };
      })
      .filter((item: any) => item.__agentName)
      .sort(
        (a: any, b: any) =>
          Number(a.__fleet?.security_state?.health_score || 100) -
          Number(b.__fleet?.security_state?.health_score || 100)
      );
  }, [data, fleetMap]);

  const watchAgents = Array.isArray(data?.watchAgents) ? data.watchAgents : [];

  if (!data) {
    return (
      <div className="space-y-6">
        <SkeletonCard />
        <SkeletonCard />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <SilentLivePulse onPulse={fetchAll} intervalMs={12000} throttleMs={1200} />

      <SmartBreadcrumbs
        items={[
          { label: "الرئيسية", href: `/${locale}` },
          { label: "الأجهزة" },
        ]}
      />

      <InvestigationRibbon
        title="غرفة فرز الأصول"
        subtitle="قائمة تشغيلية سريعة للأجهزة مع إشارات الحالة الأمنية المرتبطة بالأسطول."
        pills={[
          `${rows.length} أصل`,
          `${watchAgents.length} تحت المراقبة`,
          `${rows.filter((x: any) => x.__fleet?.security_state?.containment_status === "isolated").length} معزول`,
        ]}
        lastUpdatedAt={data.serverNowIso}
        serverNowIso={data.serverNowIso}
        compact
      />

      <div className={`grid gap-6 xl:grid-cols-12 transition-all duration-300 ${drawerShiftClass(!!selected, "xl")}`}>
        <div className="space-y-6 xl:col-span-8">
          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="قائمة الأجهزة" />
            <CardBody>
              {rows.length ? (
                <div className="space-y-3">
                  {rows.map((item: any, idx: number) => {
                    const state = item.__fleet?.security_state || null;
                    return (
                      <button
                        key={`${item.__agentName}-${idx}`}
                        type="button"
                        onClick={() => setSelected(item)}
                        className={`block w-full rounded-2xl border p-4 text-right transition-all hover:border-cyan-300/30 hover:bg-cyan-500/[0.04] ${selected?.__agentName === item.__agentName
                            ? "border-cyan-300/30 bg-cyan-500/[0.05]"
                            : "border-white/8 bg-white/[0.03]"
                          } ${state?.containment_status === "isolated" ? "bg-fuchsia-500/[0.08]" : ""
                          }`}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="font-black text-white">{item.__agentName}</div>
                            <div className="mt-1 text-xs text-slate-400">{item.__ip || "-"}</div>
                            <div className="mt-3 flex flex-wrap gap-2">
                              <StatusPill
                                status={deviceStatusLabel(
                                  locale,
                                  item.last_seen,
                                  item.status,
                                  data.serverNowIso
                                )}
                              />
                              <StatusPill
                                status={severityLabel(
                                  locale,
                                  item.max_severity || item.severity || 0
                                )}
                              />
                              <StatusPill status={`${item.open_cases || item.openCases || 0} قضايا`} />
                              {state ? (
                                <ContainmentStatusPill status={state.containment_status} />
                              ) : null}
                              {watchAgents.includes(item.__agentName) || item.watched ? (
                                <StatusPill status="مراقب" />
                              ) : null}
                            </div>
                          </div>
                          <div className="text-xs text-slate-500">
                            {formatDate(locale, item.last_seen)}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              ) : (
                <EmptyState title="لا توجد أجهزة مطابقة." />
              )}
            </CardBody>
          </Card>
        </div>

        <div className="space-y-6 xl:col-span-4">
          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="الأصول تحت المراقبة" />
            <CardBody>
              {watchAgents.length ? (
                <div className="space-y-3">
                  {watchAgents.map((name: string) => (
                    <button
                      key={name}
                      type="button"
                      onClick={() => {
                        const match = rows.find((x: any) => String(x.__agentName) === String(name));
                        if (match) setSelected(match);
                      }}
                      className="block w-full rounded-2xl border border-white/8 bg-white/[0.03] p-4 text-right transition-all hover:border-cyan-300/30 hover:bg-cyan-500/[0.04]"
                    >
                      <div className="font-bold text-white">{name}</div>
                    </button>
                  ))}
                </div>
              ) : (
                <EmptyState title="لا توجد أصول مراقبة حاليًا." />
              )}
            </CardBody>
          </Card>

          <Card className="border-white/8 bg-[#0a1423]">
            <CardHeader title="الدخول السريع" />
            <CardBody>
              <Link href={`/${locale}/fleet`} className="sx-btn sx-btn-secondary w-full justify-center">
                فتح الأسطول الأمني
              </Link>
            </CardBody>
          </Card>
        </div>
      </div>

      <EntityDrawer
        open={!!selected}
        onClose={() => setSelected(null)}
        title={selected?.__agentName || "معاينة أصل"}
        subtitle="تحقيق سريع على الأصل دون مغادرة قائمة الأجهزة."
        trail={selected ? ["معاينة سريعة", "أصل"] : undefined}
        fullHref={
          selected ? `/${locale}/endpoints/${encodeURIComponent(selected.__agentName)}` : undefined
        }
        fullLabel="فتح صفحة الأصل"
        size="xl"
        footer={
          selected ? (
            <div className="flex flex-wrap gap-2">
              <Link
                href={`/${locale}/endpoints/${encodeURIComponent(selected.__agentName)}`}
                className="sx-btn sx-btn-secondary"
              >
                فتح الأصل
              </Link>
              <Link
                href={`/${locale}/alerts?agent=${encodeURIComponent(selected.__agentName)}&view=history`}
                className="sx-btn sx-btn-secondary"
              >
                أدلة الأصل
              </Link>
              <Link href={`/${locale}/fleet`} className="sx-btn sx-btn-secondary">
                الأسطول الأمني
              </Link>
            </div>
          ) : null
        }
      >
        {selected ? (
          <div className="space-y-5">
            <AssetStateBanner state={selected.__fleet?.security_state} />

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                <div className="text-xs text-slate-400">الحالة</div>
                <div className="mt-1 font-black text-white">
                  {deviceStatusLabel(locale, selected.last_seen, selected.status, data.serverNowIso)}
                </div>
              </div>
              <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                <div className="text-xs text-slate-400">آخر ظهور</div>
                <div className="mt-1 font-black text-white">{formatDate(locale, selected.last_seen)}</div>
              </div>
            </div>

            <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
              <div className="mb-3 font-black text-white">تنفيذ مباشر من السياق الحي</div>
              <EndpointQuickActions
                locale={locale}
                agentName={selected.__agentName}
                services={selected.runtime_services || []}
                processes={selected.runtime_processes || []}
                hideTitle
              />
            </div>
          </div>
        ) : null}
      </EntityDrawer>
    </div>
  );
}