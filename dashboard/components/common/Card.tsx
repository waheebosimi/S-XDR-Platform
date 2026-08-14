import { cx } from "@/lib/utils/cx";

export function Card({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cx("sx-card p-[1px]", className)}>
      <div className="sx-card-inner p-4 md:p-5">{children}</div>
    </div>
  );
}

export function CardHeader({
  title,
  hint,
  right,
}: {
  title: string;
  hint?: string;
  right?: React.ReactNode;
}) {
  return (
    <div className="mb-4 flex items-start justify-between gap-3">
      <div>
        <div className="sx-title text-sm font-extrabold tracking-wide text-slate-100">
          {title}
        </div>
        {hint ? <div className="mt-1 text-xs leading-6 text-slate-400">{hint}</div> : null}
      </div>
      {right}
    </div>
  );
}

export function CardBody({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return <div className={cx("text-sm text-slate-200", className)}>{children}</div>;
}