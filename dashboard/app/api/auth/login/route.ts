import { NextResponse } from "next/server";

const CORE_BASE =
  process.env.SXDR_API_URL ||
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  "http://localhost:8000";

export async function POST(req: Request) {
  const body = await req.json().catch(() => ({}));

  const res = await fetch(`${CORE_BASE}/auth/login`, {
    method: "POST",
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  const data = await res.json().catch(() => ({}));

  if (!res.ok || !data?.token) {
    return NextResponse.json(
      { ok: false, message: "بيانات الدخول غير صحيحة." },
      { status: 401 }
    );
  }

  const response = NextResponse.json({ ok: true, user: data.user });
  response.cookies.set("sxdr_session", String(data.token), {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    path: "/",
    maxAge: Number(data.expires_in || 43200),
  });

  return response;
}
