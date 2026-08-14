import Link from "next/link";

export function SmartBreadcrumbs({ items }: { items: Array<{ label: string; href?: string }> }) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
      {items.map((item, index) => (
        <div key={`${item.label}-${index}`} className="flex items-center gap-2">
          {item.href ? <Link href={item.href} className="hover:text-white">{item.label}</Link> : <span className="text-white">{item.label}</span>}
          {index < items.length - 1 ? <span>/</span> : null}
        </div>
      ))}
    </div>
  );
}
