import { cookies } from "next/headers";
import { NextResponse } from "next/server";

const CORE_BASE =
  process.env.SXDR_API_URL ||
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  "http://localhost:8000";

export async function GET() {
  const token = cookies().get("sxdr_session")?.value || "";
  if (!token) return NextResponse.json({ ok: false }, { status: 401 });

  const res = await fetch(`${CORE_BASE}/auth/me`, {
    cache: "no-store",
    headers: { Authorization: `Bearer ${token}` },
  });
  const data = await res.json().catch(() => ({}));
  return NextResponse.json(data, { status: res.status });
}
