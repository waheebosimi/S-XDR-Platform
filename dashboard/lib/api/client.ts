export function getApiBase(): string {
  return process.env.NEXT_PUBLIC_SXDR_API_BASE || "http://localhost:8000";
}

export async function apiGet<T>(path: string): Promise<T> {
  const url = getApiBase().replace(/\/$/, "") + path;
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`API ${res.status}`);
  return res.json() as Promise<T>;
}
