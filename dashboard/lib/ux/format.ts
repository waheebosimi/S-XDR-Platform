export function formatNumber(locale: string, value: number | string | null | undefined) {
  return new Intl.NumberFormat(locale).format(Number(value || 0));
}
export function formatDate(locale: string, value?: string | null) {
  if (!value) return locale === "ar" ? "غير مرفق" : "N/A";
  try {
    return new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
  } catch { return value; }
}
export function truncate(value: string | null | undefined, max = 120) {
  const text = String(value || "");
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}
export function formatRelative(locale: string, value?: string | null, serverNowIso?: string | null) {
  if (!value) return locale === "ar" ? "غير مرفق" : "N/A";
  const nowMs = serverNowIso ? new Date(serverNowIso).getTime() : Date.now();
  const targetMs = new Date(value).getTime();
  if (Number.isNaN(nowMs) || Number.isNaN(targetMs)) return formatDate(locale, value);
  const diffSec = Math.max(0, Math.round((nowMs - targetMs) / 1000));
  if (locale === "ar") {
    if (diffSec < 5) return "الآن";
    if (diffSec < 60) return `منذ ${diffSec} ثانية`;
    const diffMin = Math.round(diffSec / 60);
    if (diffMin < 60) return `منذ ${diffMin} دقيقة`;
    const diffHour = Math.round(diffMin / 60);
    if (diffHour < 24) return `منذ ${diffHour} ساعة`;
    return `منذ ${Math.round(diffHour / 24)} يوم`;
  }
  if (diffSec < 5) return "now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHour = Math.round(diffMin / 60);
  if (diffHour < 24) return `${diffHour}h ago`;
  return `${Math.round(diffHour / 24)}d ago`;
}
