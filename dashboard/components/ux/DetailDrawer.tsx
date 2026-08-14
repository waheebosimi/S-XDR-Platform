"use client";

import { useMemo, useState } from "react";
import { EntityDrawer } from "@/components/ux/EntityDrawer";
import { buildEvidenceContextRows, buildSummaryRows } from "@/lib/ux/alerts";

export function DetailDrawer({
  open,
  title,
  subtitle,
  value,
  onClose,
}: {
  open: boolean;
  title: string;
  subtitle?: string;
  value: any;
  onClose: () => void;
}) {
  const [tab, setTab] = useState<"summary" | "advanced">("summary");

  const rows = useMemo(() => {
    const summary = buildSummaryRows(value, "ar");
    const merged = [...summary, ...buildEvidenceContextRows(value, "ar")];
    const map = new Map<string, string>();
    for (const row of merged) {
      if (!map.has(row.key)) map.set(row.key, row.value);
    }
    return Array.from(map.entries()).map(([key, val]) => ({ key, value: val }));
  }, [value]);

  return (
    <EntityDrawer
      open={open}
      onClose={onClose}
      title={title}
      subtitle={subtitle}
      trail={["معاينة سريعة", "الدليل"]}
      size="md"
    >
      <div className="space-y-4">
        <div className="flex flex-wrap gap-2">
          <button type="button" className={`sx-btn ${tab === "summary" ? "sx-btn-primary" : "sx-btn-secondary"}`} onClick={() => setTab("summary")}>
            ملخص الدليل
          </button>
          <button type="button" className={`sx-btn ${tab === "advanced" ? "sx-btn-primary" : "sx-btn-secondary"}`} onClick={() => setTab("advanced")}>
            متقدم
          </button>
        </div>

        {tab === "summary" ? (
          rows.length ? (
            <div className="overflow-hidden rounded-2xl border border-white/8">
              <table className="w-full text-right text-sm">
                <tbody>
                  {rows.map((row, idx) => (
                    <tr key={`${row.key}-${idx}`} className="border-b border-white/8 last:border-b-0">
                      <td className="w-40 bg-white/[0.03] px-4 py-3 font-bold text-white">{row.key}</td>
                      <td className="px-4 py-3 text-slate-300">{row.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4 text-sm text-slate-400">
              لا توجد بيانات ملخصة كافية.
            </div>
          )
        ) : (
          <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4 text-xs text-slate-300">
            <pre className="whitespace-pre-wrap break-all">{JSON.stringify(value, null, 2)}</pre>
          </div>
        )}
      </div>
    </EntityDrawer>
  );
}
