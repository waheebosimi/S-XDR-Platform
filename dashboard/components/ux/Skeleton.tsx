export function SkeletonBox({ className = "" }: { className?: string }) {
  return <div className={`animate-pulse rounded-2xl bg-white/[0.06] ${className}`} />;
}
export function SkeletonCard() {
  return (
    <div className="rounded-3xl border border-white/8 bg-white/[0.03] p-5">
      <SkeletonBox className="h-5 w-40" />
      <SkeletonBox className="mt-4 h-4 w-5/6" />
      <SkeletonBox className="mt-2 h-4 w-4/6" />
      <div className="mt-5 flex gap-2">
        <SkeletonBox className="h-7 w-20" />
        <SkeletonBox className="h-7 w-24" />
      </div>
    </div>
  );
}
