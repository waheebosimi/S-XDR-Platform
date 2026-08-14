"use client";

import { useState } from "react";
import { formatDate, truncate } from "@/lib/ux/format";
import { EntityDrawer } from "@/components/ux/EntityDrawer";

function titleTone(type?: string) {
    if (type === "state_change") return "text-fuchsia-200";
    if (type === "contained") return "text-red-200";
    if (type === "recommended") return "text-amber-200";
    if (type === "detected") return "text-cyan-200";
    return "text-slate-200";
}

export function ResponseTimeline({
    locale,
    events,
    title = "الخط الزمني للاستجابة",
}: {
    locale: string;
    events: any[];
    title?: string;
}) {
    const [selected, setSelected] = useState<any | null>(null);

    return (
        <>
            <div className="space-y-3">
                <div className="font-black text-white">{title}</div>

                {events?.length ? (
                    <div className="space-y-2">
                        {events.map((event: any) => (
                            <button
                                key={event.id}
                                type="button"
                                onClick={() => setSelected(event)}
                                className="block w-full rounded-xl border border-white/8 bg-white/[0.03] p-3 text-right transition-all hover:border-cyan-300/30 hover:bg-cyan-500/[0.04]"
                            >
                                <div className={`font-bold ${titleTone(event.type)}`}>
                                    {event.title || event.type}
                                </div>

                                <div className="mt-1 text-xs text-slate-400">
                                    {truncate(event.reason || "-", 110)}
                                </div>

                                <div className="mt-2 text-[11px] text-slate-500">
                                    {formatDate(locale, event.timestamp)}
                                </div>
                            </button>
                        ))}
                    </div>
                ) : (
                    <div className="rounded-xl border border-white/8 bg-white/[0.03] p-4 text-sm text-slate-400">
                        لا يوجد مجموعات الأدلة ظاهر حاليًا.
                    </div>
                )}
            </div>

            <EntityDrawer
                open={!!selected}
                onClose={() => setSelected(null)}
                title={selected?.title || "حدث استجابة"}
                subtitle={selected?.timestamp ? formatDate(locale, selected.timestamp) : undefined}
                trail={selected ? ["مجموعات الأدلة", "حدث"] : undefined}
                size="lg"
            >
                {selected ? (
                    <div className="space-y-4">
                        <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                            <div className="font-black text-white">ملخص الحدث</div>
                            <div className="mt-2 text-sm leading-7 text-slate-200">
                                {selected.reason || "لا يوجد وصف إضافي."}
                            </div>
                        </div>

                        <div className="grid gap-3 sm:grid-cols-2">
                            <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                                <div className="text-xs text-slate-400">المنفذ</div>
                                <div className="mt-1 font-black text-white">
                                    {selected.actor || "system"}
                                </div>
                            </div>

                            <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                                <div className="text-xs text-slate-400">النوع</div>
                                <div className="mt-1 font-black text-white">
                                    {selected.type || "-"}
                                </div>
                            </div>
                        </div>

                        {selected.previous_state || selected.new_state ? (
                            <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                                <div className="font-black text-white">تغيّر الحالة</div>
                                <div className="mt-2 text-sm text-slate-200">
                                    السابق: {selected.previous_state || "-"} → الجديد: {selected.new_state || "-"}
                                </div>
                            </div>
                        ) : null}

                        {selected.linked_case_id ? (
                            <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4 text-sm text-slate-200">
                                القضية المرتبطة: {selected.linked_case_id}
                            </div>
                        ) : null}

                        <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
                            <div className="font-black text-white">متقدم</div>
                            <pre className="mt-3 overflow-auto whitespace-pre-wrap break-all text-xs text-slate-300">
                                {JSON.stringify(selected, null, 2)}
                            </pre>
                        </div>
                    </div>
                ) : null}
            </EntityDrawer>
        </>
    );
}