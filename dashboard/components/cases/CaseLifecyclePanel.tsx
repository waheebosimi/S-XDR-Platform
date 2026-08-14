"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { CheckCircle2, Eye, PauseCircle, RotateCcw, Workflow } from "lucide-react";

type Props = {
    locale: string;
    caseId: string;
    currentStatus: string;
};

const API_BASE =
    process.env.NEXT_PUBLIC_API_BASE_URL ||
    "http://localhost:8000";

function statusLabel(status: string, locale: string) {
    const key = String(status || "").toLowerCase();
    if (locale === "ar") {
        if (key === "in_review") return "قيد المراجعة";
        if (key === "resolved") return "محلولة";
        if (key === "suppressed") return "مخفية / Suppressed";
        return "مفتوحة";
    }
    return status;
}

export function CaseLifecyclePanel({ locale, caseId, currentStatus }: Props) {
    const router = useRouter();
    const [message, setMessage] = useState("");
    const [isPending, startTransition] = useTransition();

    async function post(url: string, body?: any) {
        const res = await fetch(`${API_BASE}${url}`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
            },
            body: body ? JSON.stringify(body) : undefined,
        });

        const text = await res.text();
        let data: any = {};
        try {
            data = text ? JSON.parse(text) : {};
        } catch {
            data = { raw: text };
        }

        if (!res.ok) {
            throw new Error(data?.detail || data?.message || "request_failed");
        }

        return data;
    }

    function run(action: () => Promise<any>, successMessage: string) {
        startTransition(async () => {
            try {
                setMessage("");
                await action();
                setMessage(successMessage);
                router.refresh();
            } catch (err: any) {
                setMessage(err?.message || "حدث خطأ");
            }
        });
    }

    return (
        <div className="space-y-4">
            <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                <div className="text-xs font-bold text-slate-400">
                    {locale === "ar" ? "الحالة الحالية" : "Current Status"}
                </div>
                <div className="mt-2 text-sm font-bold text-white">
                    {statusLabel(currentStatus, locale)}
                </div>
            </div>

            <div className="grid gap-2">
                <button
                    disabled={isPending}
                    onClick={() =>
                        run(
                            () => post(`/cases/${caseId}/review`),
                            locale === "ar" ? "تم نقل القضية إلى قيد المراجعة." : "Case moved to in review."
                        )
                    }
                    className="sx-btn sx-btn-secondary w-full justify-center"
                >
                    <Eye className="h-4 w-4" />
                    <span>{locale === "ar" ? "قيد المراجعة" : "Mark In Review"}</span>
                </button>

                <button
                    disabled={isPending}
                    onClick={() =>
                        run(
                            () => post(`/cases/${caseId}/queue-primary`),
                            locale === "ar" ? "تم إرسال التوصية الأساسية إلى الطابور." : "Primary recommendation queued."
                        )
                    }
                    className="sx-btn sx-btn-secondary w-full justify-center"
                >
                    <Workflow className="h-4 w-4" />
                    <span>{locale === "ar" ? "إرسال التوصية الأساسية للطابور" : "Queue Primary Recommendation"}</span>
                </button>

                <button
                    disabled={isPending}
                    onClick={() =>
                        run(
                            () => post(`/cases/${caseId}/resolve`),
                            locale === "ar" ? "تم إغلاق القضية كمحلولة." : "Case resolved."
                        )
                    }
                    className="sx-btn sx-btn-secondary w-full justify-center"
                >
                    <CheckCircle2 className="h-4 w-4" />
                    <span>{locale === "ar" ? "حلّ القضية" : "Resolve Case"}</span>
                </button>

                <button
                    disabled={isPending}
                    onClick={() =>
                        run(
                            () => post(`/cases/${caseId}/suppress`),
                            locale === "ar" ? "تم suppress للقضية." : "Case suppressed."
                        )
                    }
                    className="sx-btn sx-btn-secondary w-full justify-center"
                >
                    <PauseCircle className="h-4 w-4" />
                    <span>{locale === "ar" ? "Suppress" : "Suppress"}</span>
                </button>

                <button
                    disabled={isPending}
                    onClick={() =>
                        run(
                            () => post(`/cases/${caseId}/reopen`),
                            locale === "ar" ? "تمت إعادة فتح القضية." : "Case reopened."
                        )
                    }
                    className="sx-btn sx-btn-secondary w-full justify-center"
                >
                    <RotateCcw className="h-4 w-4" />
                    <span>{locale === "ar" ? "إعادة فتح القضية" : "Reopen Case"}</span>
                </button>
            </div>

            {message ? (
                <div className="rounded-2xl border border-cyan-400/14 bg-cyan-500/10 p-3 text-sm text-cyan-100">
                    {message}
                </div>
            ) : null}
        </div>
    );
}