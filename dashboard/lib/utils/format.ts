export function fmtNumber(value: number | string | undefined | null) {
  const n = Number(value || 0);
  return new Intl.NumberFormat().format(n);
}

export function fmtDateTime(value?: string | null) {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString();
}
