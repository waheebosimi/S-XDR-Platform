"use client";

import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { ShieldPlus, ShieldMinus, Ban, RotateCcw, Loader2 } from "lucide-react";

function isPublicIPv4(ip?: string | null) {
    if (!ip) return false;
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
        return false;
    }

    if (parts[0] === 10) return false;
    if (parts[0] === 127) return false;
    if (parts[0] === 192 && parts[1] === 168) return false;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return false;
    if (parts[0] === 169 && parts[1] === 254) return false;

    return true;
}

export function ManualResponsePanel({
    locale,
    agentName,
    agentIp,
    inWatchlist,
}: {
    locale: string;
    agentName: string;
    agentIp?: string | null;
    inWatchlist: boolean;
}) {
    const router = useRouter();
    const base = process.env.NEXT_PUBLIC_SXDR_API_BASE || "http://localhost:8000";

    const [loading, setLoading] = useState<string | null>(null);
    const [message, setMessage] = useState<string>("");

    const labels = useMemo(
        () =>
            locale === "ar"
                ? {
                    title: "إجراءات يدوية",
                    subtitle:
                        "هذه هي نقطة التحكم اليدوي الأساسية الآن: إدارة قائمة المراقبة وتنفيذ إجراءات IP عند الحاجة.",
                    addWatch: "إضافة الجهاز إلى قائمة المراقبة",
                    removeWatch: "إزالة الجهاز من قائمة المراقبة",
                    blockIp: "حظر IP",
                    unblockIp: "فك حظر IP",
                    noPublicIp: "لا يوجد IP عام صالح للحظر من هذه الصفحة.",
                    success: "تم تنفيذ الإجراء بنجاح.",
                    failed: "قيد التحقق تنفيذ الإجراء.",
                }
                : {
                    title: "Manual Actions",
                    subtitle:
                        "This is the current manual control point for watchlist and IP actions.",
                    addWatch: "Add endpoint to watchlist",
                    removeWatch: "Remove endpoint from watchlist",
                    blockIp: "Block IP",
                    unblockIp: "Unblock IP",
                    noPublicIp: "No public IP available for block/unblock here.",
                    success: "Action completed successfully.",
                    failed: "Action failed.",
                },
        [locale]
    );

    async function runAction(actionKey: string, run: () => Promise<void>) {
        try {
            setLoading(actionKey);
            setMessage("");
            await run();
            setMessage(labels.success);
            router.refresh();
        } catch (error: any) {
            setMessage(error?.message || labels.failed);
        } finally {
            setLoading(null);
        }
    }

    async function addWatchlistAgent() {
        const res = await fetch(`${base}/response/watchlist/agent`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ agent: agentName, reason: "manual_ui_add" }),
        });
        if (!res.ok) {
            const text = await res.text();
            throw new Error(text || labels.failed);
        }
    }

    async function removeWatchlistAgent() {
        const res = await fetch(
            `${base}/response/watchlist/agent/${encodeURIComponent(agentName)}`,
            { method: "DELETE" }
        );
        if (!res.ok) {
            const text = await res.text();
            throw new Error(text || labels.failed);
        }
    }

    async function applyIpAction(action: "block_ip" | "unblock_ip") {
        if (!agentIp) throw new Error(labels.noPublicIp);

        const res = await fetch(`${base}/response/recommendation/apply`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                action,
                target_type: "ip",
                target_value: agentIp,
                reason: action === "block_ip" ? "manual_ui_block" : "manual_ui_unblock",
            }),
        });

        if (!res.ok) {
            const text = await res.text();
            throw new Error(text || labels.failed);
        }
    }

    const canBlockIp = isPublicIPv4(agentIp);

    return (
        <div className="rounded-3xl border border-white/8 bg-white/[0.03] p-4">
            <div className="text-sm font-extrabold text-white">{labels.title}</div>
            <div className="mt-2 text-xs leading-6 text-slate-400">{labels.subtitle}</div>

            <div className="mt-4 grid gap-3">
                {!inWatchlist ? (
                    <button
                        onClick={() => runAction("add-watch", addWatchlistAgent)}
                        disabled={loading !== null}
                        className="sx-btn sx-btn-primary w-full justify-center"
                    >
                        {loading === "add-watch" ? (
                            <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                            <ShieldPlus className="h-4 w-4" />
                        )}
                        <span>{labels.addWatch}</span>
                    </button>
                ) : (
                    <button
                        onClick={() => runAction("remove-watch", removeWatchlistAgent)}
                        disabled={loading !== null}
                        className="sx-btn sx-btn-secondary w-full justify-center"
                    >
                        {loading === "remove-watch" ? (
                            <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                            <ShieldMinus className="h-4 w-4" />
                        )}
                        <span>{labels.removeWatch}</span>
                    </button>
                )}

                <button
                    onClick={() => runAction("block-ip", () => applyIpAction("block_ip"))}
                    disabled={loading !== null || !canBlockIp}
                    className="sx-btn sx-btn-secondary w-full justify-center disabled:cursor-not-allowed disabled:opacity-50"
                >
                    {loading === "block-ip" ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                        <Ban className="h-4 w-4" />
                    )}
                    <span>{labels.blockIp}</span>
                </button>

                <button
                    onClick={() => runAction("unblock-ip", () => applyIpAction("unblock_ip"))}
                    disabled={loading !== null || !canBlockIp}
                    className="sx-btn sx-btn-secondary w-full justify-center disabled:cursor-not-allowed disabled:opacity-50"
                >
                    {loading === "unblock-ip" ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                        <RotateCcw className="h-4 w-4" />
                    )}
                    <span>{labels.unblockIp}</span>
                </button>
            </div>

            {!canBlockIp ? (
                <div className="mt-3 text-xs text-slate-500">{labels.noPublicIp}</div>
            ) : null}

            {message ? (
                <div className="mt-3 text-xs font-bold text-cyan-300">{message}</div>
            ) : null}
        </div>
    );
}