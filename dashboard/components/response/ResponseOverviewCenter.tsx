"use client";
import { GlobalQuarantinePanel } from "@/components/fleet/GlobalQuarantinePanel";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Card, CardBody, CardHeader } from "@/components/common/Card";
import { EmptyState } from "@/components/common/EmptyState";
import { SilentLivePulse } from "@/components/realtime/SilentLivePulse";
import { SmartBreadcrumbs } from "@/components/ux/SmartBreadcrumbs";
import { InvestigationRibbon } from "@/components/ux/InvestigationRibbon";
import { formatDate } from "@/lib/ux/format";
import { AssetStateBanner } from "@/components/security/AssetStateBanner";
import { ResponseTimeline } from "@/components/security/ResponseTimeline";
import { ContainmentStatusPill } from "@/components/security/ContainmentStatusPill";

export function ResponseOverviewCenter({ locale }: { locale: string }) {
    const [data, setData] = useState<any | null>(null);
    const [fleet, setFleet] = useState<any[]>([]);
    const [timeline, setEvidence] = useState<any[]>([]);

    const fetchAll = useCallback(async () => {
        const [resRes, fleetRes] = await Promise.all([
            fetch("/api/overview/response", { cache: "no-store" }),
            fetch("/api/overview/fleet", { cache: "no-store" }),
        ]);

        const responseJson = await resRes.json();
        const fleetJson = await fleetRes.json();

        setData(responseJson);
        setFleet(Array.isArray(fleetJson?.items) ? fleetJson.items : []);

        const eventsArrays = await Promise.all(
            (Array.isArray(fleetJson?.items) ? fleetJson.items : [])
                .slice(0, 6)
                .map((item: any) =>
                    fetch(`/api/overview/response-timeline/${encodeURIComponent(item.agent)}`, {
                        cache: "no-store",
                    }).then((r) => r.json())
                )
        );

        setEvidence(
            eventsArrays
                .flatMap((x: any) => x?.events || [])
                .sort(
                    (a: any, b: any) =>
                        new Date(b.timestamp || 0).getTime() -
                        new Date(a.timestamp || 0).getTime()
                )
                .slice(0, 20)
        );
    }, []);

    useEffect(() => {
        fetchAll();
    }, [fetchAll]);

    const activeContainments = useMemo(() => {
        return fleet.filter((x: any) =>
            ["isolated", "restricted"].includes(
                String(x?.security_state?.containment_status || "")
            )
        );
    }, [fleet]);

    const monitoredAssets = useMemo(() => {
        return fleet.filter((x: any) =>
            ["monitored", "recovering"].includes(
                String(x?.security_state?.containment_status || "")
            )
        );
    }, [fleet]);

    if (!data) {
        return (
            <div className="space-y-4">
                <Card><CardBody>جارِ التحميل...</CardBody></Card>
            </div>
        );
    }

    return (
        <div className="space-y-4">
            <SilentLivePulse onPulse={fetchAll} intervalMs={12000} throttleMs={1200} />

            <SmartBreadcrumbs
                items={[
                    { label: "الرئيسية", href: `/${locale}` },
                    { label: "الاستجابة" },
                ]}
            />

            <InvestigationRibbon
                title="مركز القرار والاستجابة"
                subtitle="غرفة تنفيذ حيّة: ترى القضايا والتوصيات والقرارات، وتتابع الأصول التي تغيّر وضعها الأمني فعليًا."
                pills={[
                    `${activeContainments.length} احتواء نشط`,
                    `${monitoredAssets.length} تحت مراقبة مشددة`,
                    `${timeline.length} أحداث timeline`,
                ]}
                lastUpdatedAt={data.serverNowIso}
                serverNowIso={data.serverNowIso}
                compact
            />

            <div className="grid gap-4 xl:grid-cols-12">
                <div className="space-y-4 xl:col-span-7">
                    <Card className="border-white/8 bg-[#0a1423]">
                        <CardHeader title="الاحتواءات النشطة" />
                        <CardBody>
                            {activeContainments.length ? (
                                <div className="space-y-3">
                                    {activeContainments.map((item: any) => (
                                        <div
                                            key={item.agent}
                                            className="rounded-2xl border border-white/8 bg-fuchsia-500/[0.08] p-4"
                                        >
                                            <div className="flex items-center justify-between gap-3">
                                                <div>
                                                    <div className="font-black text-white">{item.agent}</div>
                                                    <div className="mt-1 text-xs text-slate-400">
                                                        {formatDate(locale, item.security_state?.last_containment_change_at)}
                                                    </div>
                                                </div>
                                                <ContainmentStatusPill status={item.security_state?.containment_status} />
                                            </div>

                                            <div className="mt-3">
                                                <AssetStateBanner state={item.security_state} />
                                            </div>

                                            <div className="mt-3 flex flex-wrap gap-2">
                                                <Link
                                                    href={`/${locale}/endpoints/${encodeURIComponent(item.agent)}`}
                                                    className="sx-btn sx-btn-secondary"
                                                >
                                                    فتح الأصل
                                                </Link>
                                                <Link href={`/${locale}/fleet`} className="sx-btn sx-btn-secondary">
                                                    الأسطول الأمني
                                                </Link>
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            ) : (
                                <EmptyState title="لا يوجد احتواء نشط حاليًا." />
                            )}
                        </CardBody>
                    </Card>

                    <Card className="border-white/8 bg-[#0a1423]">
                        <CardHeader title="الأصول تحت مراقبة مشددة" />
                        <CardBody>
                            {monitoredAssets.length ? (
                                <div className="space-y-3">
                                    {monitoredAssets.map((item: any) => (
                                        <div
                                            key={item.agent}
                                            className="rounded-2xl border border-white/8 bg-white/[0.03] p-4"
                                        >
                                            <div className="flex items-center justify-between gap-3">
                                                <div className="font-black text-white">{item.agent}</div>
                                                <ContainmentStatusPill status={item.security_state?.containment_status} />
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            ) : (
                                <EmptyState title="لا توجد أصول تحت مراقبة مشددة." />
                            )}
                        </CardBody>
                    </Card>
                </div>
                <Card className="border-white/8 bg-[#0a1423]">
                    <CardHeader title="إجراءات الطوارئ" />
                    <CardBody>
                        <GlobalQuarantinePanel onDone={fetchAll} />
                    </CardBody>
                </Card>
                <div className="space-y-4 xl:col-span-5">
                    <Card className="border-white/8 bg-[#0a1423]">
                        <CardHeader title="الخط الزمني المركزي" />
                        <CardBody>
                            <ResponseTimeline locale={locale} events={timeline} title="مجموعات الأدلة مركزي" />
                        </CardBody>
                    </Card>
                </div>
            </div>
        </div>
    );
}