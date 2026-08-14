import Link from "next/link";
import {
    Activity,
    BellRing,
    ChevronLeft,
    Laptop2,
    ShieldAlert,
    ShieldCheck,
    Siren,
    Wand2,
} from "lucide-react";
import { Card, CardBody, CardHeader } from "@/components/common/Card";
import { EmptyState } from "@/components/common/EmptyState";
import { StatusPill } from "@/components/common/StatusPill";
import {
    sxdr,
    type HealthResponse,
    type ResponseAction,
    type ResponseQueueItem,
    type WazuhAgent,
    type WazuhAlert,
} from "@/lib/api/sxdr";

function n(locale: string, value: number) {
    return new Intl.NumberFormat(locale).format(Number(value || 0));
}

function d(locale: string, value?: string | null) {
    if (!value) return locale === "ar" ? "غير مرفق" : "N/A";
    try {
        return new Intl.DateTimeFormat(locale, {
            dateStyle: "medium",
            timeStyle: "short",
        }).format(new Date(value));
    } catch {
        return value;
    }
}

function isActive(status?: string | null) {
    return String(status || "").toLowerCase() === "active";
}

function riskLevel(agent: WazuhAgent) {
    const sev = Number(agent.max_severity || 0);
    const alerts = Number(agent.alerts_count || 0);

    if (sev >= 8 || alerts >= 20) return "high";
    if (sev >= 4 || alerts >= 5) return "medium";
    return "low";
}

function severityTone(sev: number) {
    if (sev >= 8) return "text-rose-300";
    if (sev >= 5) return "text-amber-300";
    if (sev >= 3) return "text-yellow-300";
    return "text-emerald-300";
}

function responseLabel(item: ResponseQueueItem | ResponseAction, locale: string) {
    const isAction = "kind" in item;
    if (locale === "ar") {
        return isAction
            ? `${item.kind} → ${item.target || "-"}`
            : `${item.action} → ${item.target_value || "-"}`;
    }
    return isAction
        ? `${item.kind} → ${item.target || "-"}`
        : `${item.action} → ${item.target_value || "-"}`;
}

function kpiTone(name: string) {
    if (name === "danger") return "border-rose-400/14 bg-rose-500/10 text-rose-300";
    if (name === "warn") return "border-amber-400/14 bg-amber-500/10 text-amber-300";
    if (name === "success") return "border-emerald-400/14 bg-emerald-500/10 text-emerald-300";
    return "border-cyan-400/14 bg-cyan-500/10 text-cyan-300";
}

function MetricCard({
    title,
    value,
    hint,
    icon,
    tone = "info",
}: {
    title: string;
    value: string;
    hint: string;
    icon: React.ReactNode;
    tone?: "info" | "success" | "warn" | "danger";
}) {
    return (
        <Card className="sx-kpi">
            <CardBody>
                <div className="flex items-start justify-between gap-3">
                    <div>
                        <div className="text-xs font-bold text-slate-400">{title}</div>
                        <div className="mt-2 text-3xl font-black tracking-tight text-white">{value}</div>
                        <div className="mt-2 text-xs text-slate-400">{hint}</div>
                    </div>
                    <div className={["rounded-2xl border p-3", kpiTone(tone)].join(" ")}>{icon}</div>
                </div>
            </CardBody>
        </Card>
    );
}

export default async function OverviewPage({
    params,
}: {
    params: { locale: string };
}) {
    const locale = params.locale === "en" ? "en" : "ar";

    const labels =
        locale === "ar"
            ? {
                title: "نظرة عامة تشغيلية",
                subtitle:
                    "ملخص أمني سريع يربط الأجهزة والتنبيهات والاستجابة بدل التركيز على عدّاد المعالجة فقط.",
                monitoredEndpoints: "الأجهزة المراقبة",
                activeEndpoints: "الأجهزة النشطة",
                recentAlerts: "تنبيهات الأجهزة الأخيرة",
                watchlistAssets: "الأصول في watchlist",
                responseBacklog: "الاستجابة المعلقة",
                topEndpoints: "الأجهزة الأكثر أهمية الآن",
                latestAlerts: "أحدث التنبيهات",
                responseActivity: "آخر نشاطات الاستجابة",
                platformSignals: "إشارات المنصة",
                watchlistSummary: "ملخص الـ watchlist",
                openEndpoint: "فتح الجهاز",
                openAlerts: "فتح التنبيهات",
                openResponse: "فتح الاستجابة",
                noEndpoints: "لا توجد أجهزة بعد.",
                noAlerts: "لا توجد تنبيهات حديثة.",
                noResponse: "لا توجد نشاطات استجابة حديثة.",
                endpoint: "الجهاز",
                status: "الحالة",
                alerts: "التنبيهات",
                severity: "الشدة",
                lastRule: "آخر قاعدة",
                time: "الوقت",
                rule: "القاعدة",
                action: "الإجراء",
                result: "النتيجة",
                systemHealthy: "صحة الخدمات",
                core: "Core",
                redis: "Redis",
                wazuh: "Wazuh",
                incidents: "الحوادث",
                correlations: "الترابطات",
                suricataProcessed: "Suricata Processed",
                wazuhProcessed: "Wazuh Processed",
                startedAt: "بدء التشغيل",
                watchedAgents: "الأجهزة في watchlist",
                watchedIps: "عناوين IP في watchlist",
                latestAlertHint: "آخر 20 تنبيه من Wazuh",
                activeHint: "مستنتجة من حالة الـ agents نفسها",
                responseHint: "عدد العناصر المنتظرة للتنفيذ",
                watchHint: "أجهزة و IPs مراقبة",
            }
            : {
                title: "Operational Overview",
                subtitle:
                    "A security-first summary that ties endpoints, alerts, and response together.",
                monitoredEndpoints: "Monitored Endpoints",
                activeEndpoints: "Active Endpoints",
                recentAlerts: "Recent Endpoint Alerts",
                watchlistAssets: "Watchlisted Assets",
                responseBacklog: "Pending Response",
                topEndpoints: "Most Important Endpoints",
                latestAlerts: "Latest Alerts",
                responseActivity: "Recent Response Activity",
                platformSignals: "Platform Signals",
                watchlistSummary: "Watchlist Summary",
                openEndpoint: "Open Endpoint",
                openAlerts: "Open Alerts",
                openResponse: "Open Response",
                noEndpoints: "No endpoints found yet.",
                noAlerts: "No recent alerts.",
                noResponse: "No recent response activity.",
                endpoint: "Endpoint",
                status: "Status",
                alerts: "Alerts",
                severity: "Severity",
                lastRule: "Last Rule",
                time: "Time",
                rule: "Rule",
                action: "Action",
                result: "Result",
                systemHealthy: "Service Health",
                core: "Core",
                redis: "Redis",
                wazuh: "Wazuh",
                incidents: "Incidents",
                correlations: "Correlations",
                suricataProcessed: "Suricata Processed",
                wazuhProcessed: "Wazuh Processed",
                startedAt: "Started At",
                watchedAgents: "Watchlisted Agents",
                watchedIps: "Watchlisted IPs",
                latestAlertHint: "Latest 20 alerts from Wazuh",
                activeHint: "Derived from actual agent status",
                responseHint: "Items waiting to be تم التنفيذ",
                watchHint: "Agents and IPs under watch",
            };

    const [
        healthRes,
        statsRes,
        agentsRes,
        alertsRes,
        watchlistAgentsRes,
        watchlistIpsRes,
        pendingRes,
        historyRes,
        incidentsRes,
    ] = await Promise.allSettled([
        sxdr.health(),
        sxdr.stats(),
        sxdr.wazuhAgents(100),
        sxdr.wazuhAlertsLatest(20),
        sxdr.watchlistAgents(),
        sxdr.watchlistIps(),
        sxdr.responsePending(50),
        sxdr.responseHistory(20),
        sxdr.incidents(20),
    ]);

    const health: HealthResponse | null = healthRes.status === "fulfilled" ? healthRes.value : null;
    const stats = statsRes.status === "fulfilled" ? statsRes.value : null;
    const agents: WazuhAgent[] = agentsRes.status === "fulfilled" ? agentsRes.value.agents : [];
    const alerts: WazuhAlert[] = alertsRes.status === "fulfilled" ? alertsRes.value.alerts : [];
    const watchAgents =
        watchlistAgentsRes.status === "fulfilled" ? watchlistAgentsRes.value.agents : [];
    const watchIps = watchlistIpsRes.status === "fulfilled" ? watchlistIpsRes.value.ips : [];
    const pending =
        pendingRes.status === "fulfilled" ? pendingRes.value.items : [];
    const history =
        historyRes.status === "fulfilled" ? historyRes.value.items : [];
    const incidents =
        incidentsRes.status === "fulfilled" ? incidentsRes.value.incidents : [];

    const activeEndpoints = agents.filter((agent) => isActive(agent.status)).length;
    const watchlistedAssets = watchAgents.length + watchIps.length;
    const topEndpoints = [...agents].sort((a, b) => {
        const bySeverity = Number(b.max_severity || 0) - Number(a.max_severity || 0);
        if (bySeverity !== 0) return bySeverity;
        return Number(b.alerts_count || 0) - Number(a.alerts_count || 0);
    });

    const responseActivity = [...history].sort((a, b) =>
        String(b.created_at || "").localeCompare(String(a.created_at || ""))
    );

    return (
        <div className="space-y-6">
            <Card className="overflow-hidden">
                <CardBody>
                    <div className="grid gap-6 xl:grid-cols-12">
                        <div className="xl:col-span-8">
                            <div className="text-xs font-bold uppercase tracking-[0.24em] text-cyan-300/80">
                                S-XDR
                            </div>
                            <div className="mt-3 text-3xl font-black tracking-tight text-white">
                                {labels.title}
                            </div>
                            <div className="mt-3 max-w-3xl text-sm leading-7 text-slate-300">
                                {labels.subtitle}
                            </div>

                            <div className="mt-5 flex flex-wrap items-center gap-2">
                                <StatusPill
                                    status={`${labels.core}: ${health?.status === "healthy" ? "healthy" : "unknown"}`}
                                />
                                <StatusPill status={`${labels.redis}: ${health?.redis || "unknown"}`} />
                                <StatusPill status={`${labels.wazuh}: ${health?.wazuh || "unknown"}`} />
                            </div>
                        </div>

                        <div className="xl:col-span-4">
                            <div className="grid gap-3 sm:grid-cols-3 xl:grid-cols-1">
                                <div className="sx-mini-stat">
                                    <div className="text-xs font-bold text-slate-400">{labels.incidents}</div>
                                    <div className="mt-2 text-2xl font-black text-white">{n(locale, incidents.length)}</div>
                                </div>
                                <div className="sx-mini-stat">
                                    <div className="text-xs font-bold text-slate-400">{labels.correlations}</div>
                                    <div className="mt-2 text-2xl font-black text-white">
                                        {n(locale, stats?.stats.correlated_events || 0)}
                                    </div>
                                </div>
                                <div className="sx-mini-stat">
                                    <div className="text-xs font-bold text-slate-400">{labels.startedAt}</div>
                                    <div className="mt-2 text-sm font-bold text-slate-200">
                                        {d(locale, stats?.stats.start_time)}
                                    </div>
                                </div>
                            </div>

                            <div className="mt-4 flex flex-wrap gap-2">
                                <Link href={`/${locale}/alerts`} className="sx-btn sx-btn-primary">
                                    <BellRing className="h-4 w-4" />
                                    <span>{labels.openAlerts}</span>
                                </Link>
                                <Link href={`/${locale}/response`} className="sx-btn sx-btn-secondary">
                                    <Wand2 className="h-4 w-4" />
                                    <span>{labels.openResponse}</span>
                                </Link>
                            </div>
                        </div>
                    </div>
                </CardBody>
            </Card>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-5">
                <MetricCard
                    title={labels.monitoredEndpoints}
                    value={n(locale, agents.length)}
                    hint={locale === "ar" ? "عدد الأجهزة الظاهرة من Wazuh" : "Devices discovered from Wazuh"}
                    icon={<Laptop2 className="h-5 w-5" />}
                />
                <MetricCard
                    title={labels.activeEndpoints}
                    value={n(locale, activeEndpoints)}
                    hint={labels.activeHint}
                    icon={<ShieldCheck className="h-5 w-5" />}
                    tone="success"
                />
                <MetricCard
                    title={labels.recentAlerts}
                    value={n(locale, alerts.length)}
                    hint={labels.latestAlertHint}
                    icon={<ShieldAlert className="h-5 w-5" />}
                    tone="warn"
                />
                <MetricCard
                    title={labels.watchlistAssets}
                    value={n(locale, watchlistedAssets)}
                    hint={labels.watchHint}
                    icon={<Activity className="h-5 w-5" />}
                />
                <MetricCard
                    title={labels.responseBacklog}
                    value={n(locale, pending.length)}
                    hint={labels.responseHint}
                    icon={<Siren className="h-5 w-5" />}
                    tone={pending.length > 0 ? "danger" : "success"}
                />
            </div>

            <div className="grid gap-6 xl:grid-cols-12">
                <div className="space-y-6 xl:col-span-7">
                    <Card>
                        <CardHeader
                            title={labels.topEndpoints}
                            hint={locale === "ar" ? "ترتيب بحسب أعلى شدة ثم عدد التنبيهات" : "Sorted by severity then alert volume"}
                        />
                        <CardBody>
                            {topEndpoints.length ? (
                                <div className="overflow-x-auto">
                                    <table className="sx-table">
                                        <thead>
                                            <tr>
                                                <th className="text-right">{labels.endpoint}</th>
                                                <th className="text-right">{labels.status}</th>
                                                <th className="text-right">{labels.alerts}</th>
                                                <th className="text-right">{labels.severity}</th>
                                                <th className="text-right">{labels.lastRule}</th>
                                                <th className="text-right"></th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {topEndpoints.slice(0, 6).map((agent) => (
                                                <tr key={`${agent.name}-${agent.agent_id || "na"}`}>
                                                    <td>
                                                        <div className="font-bold text-white">{agent.name}</div>
                                                        <div className="mt-1 text-xs text-slate-400">
                                                            {agent.hostname || agent.ip || "-"}
                                                        </div>
                                                    </td>
                                                    <td>
                                                        <StatusPill status={agent.status} />
                                                    </td>
                                                    <td>{n(locale, agent.alerts_count)}</td>
                                                    <td className={`font-black ${severityTone(Number(agent.max_severity || 0))}`}>
                                                        {n(locale, agent.max_severity)}
                                                    </td>
                                                    <td className="text-slate-300">{agent.last_rule || "-"}</td>
                                                    <td>
                                                        <Link
                                                            href={`/${locale}/endpoints/${encodeURIComponent(agent.name)}`}
                                                            className="sx-btn sx-btn-secondary"
                                                        >
                                                            <span>{labels.openEndpoint}</span>
                                                            <ChevronLeft className="h-4 w-4" />
                                                        </Link>
                                                    </td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            ) : (
                                <EmptyState title={labels.noEndpoints} />
                            )}
                        </CardBody>
                    </Card>

                    <Card>
                        <CardHeader title={labels.latestAlerts} hint={labels.latestAlertHint} />
                        <CardBody>
                            {alerts.length ? (
                                <div className="overflow-x-auto">
                                    <table className="sx-table">
                                        <thead>
                                            <tr>
                                                <th className="text-right">{labels.endpoint}</th>
                                                <th className="text-right">{labels.rule}</th>
                                                <th className="text-right">{labels.severity}</th>
                                                <th className="text-right">{labels.time}</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {alerts.slice(0, 8).map((alert, index) => (
                                                <tr key={`${alert.agent}-${alert.timestamp}-${index}`}>
                                                    <td>
                                                        <Link
                                                            href={`/${locale}/endpoints/${encodeURIComponent(alert.agent)}`}
                                                            className="font-bold text-white transition hover:text-cyan-300"
                                                        >
                                                            {alert.agent}
                                                        </Link>
                                                    </td>
                                                    <td className="text-slate-300">{alert.rule}</td>
                                                    <td className={`font-black ${severityTone(Number(alert.severity || 0))}`}>
                                                        {n(locale, alert.severity)}
                                                    </td>
                                                    <td className="text-slate-400">{d(locale, alert.timestamp)}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            ) : (
                                <EmptyState title={labels.noAlerts} />
                            )}
                        </CardBody>
                    </Card>
                </div>

                <div className="space-y-6 xl:col-span-5">
                    <Card>
                        <CardHeader title={labels.responseActivity} />
                        <CardBody>
                            {responseActivity.length ? (
                                <div className="space-y-3">
                                    {responseActivity.slice(0, 6).map((item) => (
                                        <div key={item.id} className="rounded-2xl border border-white/8 bg-white/[0.03] p-3">
                                            <div className="flex items-start justify-between gap-3">
                                                <div>
                                                    <div className="font-bold text-white">
                                                        {responseLabel(item, locale)}
                                                    </div>
                                                    <div className="mt-1 text-xs text-slate-400">
                                                        {d(locale, item.created_at)}
                                                    </div>
                                                </div>
                                                <StatusPill status={item.status} />
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            ) : (
                                <EmptyState title={labels.noResponse} />
                            )}
                        </CardBody>
                    </Card>

                    <Card>
                        <CardHeader title={labels.platformSignals} />
                        <CardBody className="space-y-3">
                            <div className="sx-mini-stat">
                                <div className="text-xs font-bold text-slate-400">{labels.wazuhProcessed}</div>
                                <div className="mt-2 text-2xl font-black text-white">
                                    {n(locale, stats?.stats.wazuh_events_processed || 0)}
                                </div>
                            </div>
                            <div className="sx-mini-stat">
                                <div className="text-xs font-bold text-slate-400">{labels.suricataProcessed}</div>
                                <div className="mt-2 text-2xl font-black text-white">
                                    {n(locale, stats?.stats.suricata_events_processed || 0)}
                                </div>
                            </div>
                            <div className="sx-mini-stat">
                                <div className="text-xs font-bold text-slate-400">{labels.correlations}</div>
                                <div className="mt-2 text-2xl font-black text-white">
                                    {n(locale, stats?.stats.correlated_events || 0)}
                                </div>
                            </div>
                        </CardBody>
                    </Card>

                    <Card>
                        <CardHeader title={labels.watchlistSummary} />
                        <CardBody className="space-y-3">
                            <div className="sx-mini-stat">
                                <div className="text-xs font-bold text-slate-400">{labels.watchedAgents}</div>
                                <div className="mt-2 text-2xl font-black text-white">
                                    {n(locale, watchAgents.length)}
                                </div>
                            </div>
                            <div className="sx-mini-stat">
                                <div className="text-xs font-bold text-slate-400">{labels.watchedIps}</div>
                                <div className="mt-2 text-2xl font-black text-white">
                                    {n(locale, watchIps.length)}
                                </div>
                            </div>
                        </CardBody>
                    </Card>
                </div>
            </div>
        </div>
    );
}