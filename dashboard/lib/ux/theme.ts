export function cardGlowStyle(score: number) {
  if (score >= 150) return { className: "animate-pulse", style: { boxShadow: "0 0 0 1px rgba(239,68,68,0.28), 0 0 20px rgba(239,68,68,0.22)" } };
  if (score >= 100) return { className: "", style: { boxShadow: "0 0 0 1px rgba(249,115,22,0.24), 0 0 16px rgba(249,115,22,0.14)" } };
  if (score >= 60) return { className: "", style: { boxShadow: "0 0 0 1px rgba(234,179,8,0.18), 0 0 12px rgba(234,179,8,0.10)" } };
  return { className: "", style: { boxShadow: "0 0 0 1px rgba(34,211,238,0.14), 0 0 10px rgba(34,211,238,0.08)" } };
}
