"use client";

export function Sparkline({ values, height = 32 }: { values: number[]; height?: number }) {
  const safe = values.filter((v) => Number.isFinite(v));
  const data = safe.length ? safe : [0, 0, 0, 0];
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const width = 140;
  const points = data.map((value, index) => {
    const x = data.length === 1 ? 0 : (index / (data.length - 1)) * width;
    const normalized = max === min ? 0.5 : (value - min) / (max - min);
    const y = height - normalized * height;
    return `${x},${y}`;
  }).join(" ");
  return (
    <svg width="100%" viewBox={`0 0 ${width} ${height}`} className="overflow-visible">
      <polyline fill="none" stroke="currentColor" strokeWidth="2" points={points} className="text-cyan-300" />
    </svg>
  );
}
