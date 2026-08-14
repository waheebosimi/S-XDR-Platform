export function BlastRadiusPanel({
    data,
}: {
    data?: any;
}) {
    const radius = data?.blast_radius;

    return (
        <div className="rounded-2xl border border-red-500/15 bg-red-500/8 p-4">
            <div className="font-black text-white">Blast Radius</div>

            <div className="mt-2 text-sm leading-7 text-slate-200">
                {radius?.summary || "لا توجد مؤشرات كافية لحساب نطاق الانتشار المحتمل حاليًا."}
            </div>

            <div className="mt-3 grid gap-3 sm:grid-cols-3">
                <div className="rounded-xl border border-white/8 bg-black/10 p-3 text-center">
                    <div className="text-xs text-slate-400">أصول قريبة</div>
                    <div className="mt-1 font-black text-white">
                        {radius?.connected_assets_last_5m ?? 0}
                    </div>
                </div>

                <div className="rounded-xl border border-white/8 bg-black/10 p-3 text-center">
                    <div className="text-xs text-slate-400">تنبيهات مجاورة</div>
                    <div className="mt-1 font-black text-white">
                        {radius?.recent_neighbor_alerts ?? 0}
                    </div>
                </div>

                <div className="rounded-xl border border-white/8 bg-black/10 p-3 text-center">
                    <div className="text-xs text-slate-400">النطاق</div>
                    <div className="mt-1 font-black text-white">
                        {radius?.same_subnet || "-"}
                    </div>
                </div>
            </div>

            {Array.isArray(radius?.suspected_neighbors) && radius.suspected_neighbors.length ? (
                <div className="mt-4 space-y-2">
                    {radius.suspected_neighbors.map((item: any) => (
                        <div
                            key={`${item.agent}-${item.ip}`}
                            className="rounded-xl border border-white/8 bg-white/[0.03] p-3"
                        >
                            <div className="font-bold text-white">{item.agent}</div>
                            <div className="mt-1 text-xs text-slate-400">{item.ip || "-"}</div>
                            {item.last_seen ? (
                                <div className="mt-1 text-[11px] text-slate-500">
                                    آخر ظهور: {item.last_seen}
                                </div>
                            ) : null}
                        </div>
                    ))}
                </div>
            ) : null}
        </div>
    );
}