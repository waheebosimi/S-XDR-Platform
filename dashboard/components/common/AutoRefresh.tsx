"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { RefreshCcw, Wifi } from "lucide-react";

type Props = {
    locale: string;
    intervalMs?: number;
};

export function AutoRefresh({
    locale,
    intervalMs = 10000,
}: Props) {
    const router = useRouter();
    const [lastRefresh, setLastRefresh] = useState<Date>(new Date());
    const [countdown, setCountdown] = useState<number>(Math.floor(intervalMs / 1000));
    const [refreshing, setRefreshing] = useState(false);

    const labels = useMemo(
        () =>
            locale === "ar"
                ? {
                    title: "تحديث حي",
                    subtitle: "تحديث تلقائي للصفحة",
                    now: "تحديث الآن",
                    last: "آخر تحديث",
                    every: "كل",
                    seconds: "ثانية",
                }
                : {
                    title: "Live Refresh",
                    subtitle: "Automatic page refresh",
                    now: "Refresh now",
                    last: "Last refresh",
                    every: "Every",
                    seconds: "seconds",
                },
        [locale]
    );

    useEffect(() => {
        const tick = setInterval(() => {
            setCountdown((prev) => {
                if (prev <= 1) {
                    setRefreshing(true);
                    router.refresh();
                    setLastRefresh(new Date());
                    setTimeout(() => setRefreshing(false), 600);
                    return Math.floor(intervalMs / 1000);
                }
                return prev - 1;
            });
        }, 1000);

        return () => clearInterval(tick);
    }, [intervalMs, router]);

    function handleManualRefresh() {
        setRefreshing(true);
        router.refresh();
        setLastRefresh(new Date());
        setCountdown(Math.floor(intervalMs / 1000));
        setTimeout(() => setRefreshing(false), 600);
    }

    return (
        <div className="rounded-2xl border border-cyan-400/14 bg-cyan-500/10 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                    <div className="flex items-center gap-2 text-sm font-bold text-white">
                        <Wifi className="h-4 w-4 text-cyan-300" />
                        <span>{labels.title}</span>
                    </div>
                    <div className="mt-1 text-xs leading-6 text-slate-300">
                        {labels.subtitle} — {labels.every} {countdown} {labels.seconds}
                    </div>
                    <div className="mt-1 text-xs text-slate-400">
                        {labels.last}: {lastRefresh.toLocaleString(locale === "ar" ? "ar" : "en")}
                    </div>
                </div>

                <button
                    onClick={handleManualRefresh}
                    className="sx-btn sx-btn-secondary"
                    disabled={refreshing}
                >
                    <RefreshCcw className={`h-4 w-4 ${refreshing ? "animate-spin" : ""}`} />
                    <span>{labels.now}</span>
                </button>
            </div>
        </div>
    );
}