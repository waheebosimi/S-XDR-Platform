import { cookies } from "next/headers";
import { NextResponse } from "next/server";

const CORE_BASE =
  process.env.SXDR_API_URL ||
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  "http://localhost:8000";

export async function POST() {
  const token = cookies().get("sxdr_session")?.value || "";
  if (token) {
    await fetch(`${CORE_BASE}/auth/logout`, {
      method: "POST",
      cache: "no-store",
      headers: { Authorization: `Bearer ${token}` },
    }).catch(() => null);
  }

  const response = NextResponse.json({ ok: true });
  response.cookies.set("sxdr_session", "", {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    path: "/",
    maxAge: 0,
  });
  return response;
}
