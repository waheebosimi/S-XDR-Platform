import type { Correlation } from "@/lib/api/types";
import { fmtDateTime, fmtNumber } from "@/lib/utils/format";

export function CorrelationsTable({ locale, rows }: { locale: string; rows: Correlation[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="sx-table w-full">
        <thead>
          <tr>
            <th>{locale === 'ar' ? 'مصدر النشاط' : 'Source IP'}</th>
            <th>{locale === 'ar' ? 'عدد الأحداث' : 'Events'}</th>
            <th>{locale === 'ar' ? 'آخر ترابط' : 'Correlated At'}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((c) => (
            <tr key={`${c.source_ip}-${c.correlated_at}`}>
              <td className="font-mono text-xs">{c.source_ip}</td>
              <td className="font-extrabold">{fmtNumber(c.event_count)}</td>
              <td className="text-xs text-slate-500 dark:text-slate-400">{fmtDateTime(c.correlated_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
