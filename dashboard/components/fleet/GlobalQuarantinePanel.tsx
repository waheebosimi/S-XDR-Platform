"use client";

import { useState } from "react";

export function GlobalQuarantinePanel({
    onDone,
}: {
    onDone?: () => Promise<void> | void;
}) {
    const [scope, setScope] = useState("all");
    const [reason, setReason] = useState("");
    const [armed, setArmed] = useState(false);
    const [loading, setLoading] = useState(false);
    const [feedback, setFeedback] = useState<string | null>(null);

    async function run() {
        if (!reason.trim()) {
            setFeedback("يجب كتابة سبب واضح قبل التنفيذ.");
            return;
        }

        if (!armed) {
            setFeedback("فعّل وضع التأكيد أولًا.");
            return;
        }

        const ok = window.confirm("هذا إجراء جماعي حساس جدًا. هل تريد المتابعة فعلًا؟");
        if (!ok) return;

        setLoading(true);
        setFeedback(null);

        try {
            const res = await fetch("/api/response/global-quarantine", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ scope, reason, actor: "analyst" }),
            });
            const parsed = await res.json();

            if (parsed?.ok) {
                setFeedback(`تم تنفيذ العزل الجماعي على ${parsed.count} أصل.`);
                setReason("");
                setArmed(false);
                await onDone?.();
            } else {
                setFeedback("تعذر تنفيذ العزل الجماعي.");
            }
        } catch {
            setFeedback("تعذر تنفيذ العزل الجماعي.");
        } finally {
            setLoading(false);
        }
    }

    return (
        <div className="rounded-2xl border border-red-500/20 bg-red-500/10 p-4">
            <div className="font-black text-white">Global Quarantine</div>
            <div className="mt-2 text-sm leading-7 text-slate-200">
                إجراء طارئ لعزل مجموعة أصول دفعة واحدة عند انتشار تهديد واسع.
            </div>

            <div className="mt-4 grid gap-3">
                <select
                    value={scope}
                    onChange={(e) => setScope(e.target.value)}
                    className="rounded-xl border border-white/10 bg-[#0b1220] px-3 py-2 text-sm text-white outline-none"
                >
                    <option value="all">كل الأصول</option>
                    <option value="watched">الأصول المراقبة فقط</option>
                    <option value="high_risk">الأصول عالية الخطر</option>
                    <option value="isolatable_only">غير المعزولة فقط</option>
                </select>

                <textarea
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="سبب التنفيذ الإجباري"
                    className="min-h-[90px] rounded-xl border border-white/10 bg-[#0b1220] px-3 py-3 text-sm text-white outline-none"
                />

                <label className="flex items-center gap-2 rounded-xl border border-white/10 bg-white/[0.03] px-3 py-3 text-sm text-white">
                    <input
                        type="checkbox"
                        checked={armed}
                        onChange={(e) => setArmed(e.target.checked)}
                    />
                    <span>أفهم أن هذا الإجراء جماعي وحساس</span>
                </label>

                <button
                    type="button"
                    onClick={run}
                    disabled={loading}
                    className="sx-btn sx-btn-primary"
                >
                    {loading ? "جارٍ التنفيذ..." : "تنفيذ العزل الجماعي"}
                </button>

                {feedback ? (
                    <div className="rounded-xl border border-white/10 bg-black/10 p-3 text-sm text-slate-200">
                        {feedback}
                    </div>
                ) : null}
            </div>
        </div>
    );
}