import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

const PUBLIC_FILE = /\.(.*)$/;
const SUPPORTED_LOCALES = new Set(["ar", "en"]);
const PUBLIC_API_ROUTES = new Set([
  "/api/auth/login",
  "/api/auth/logout",
  "/api/auth/me",
]);

export function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;

  if (pathname.startsWith("/_next") || pathname.startsWith("/favicon") || PUBLIC_FILE.test(pathname)) {
    return NextResponse.next();
  }

  const hasSession = Boolean(req.cookies.get("sxdr_session")?.value);

  if (pathname.startsWith("/api")) {
    if (PUBLIC_API_ROUTES.has(pathname)) {
      return NextResponse.next();
    }
    if (!hasSession) {
      return NextResponse.json(
        { ok: false, message: "not authenticated" },
        { status: 401 }
      );
    }
    return NextResponse.next();
  }

  const parts = pathname.split("/").filter(Boolean);
  const locale = SUPPORTED_LOCALES.has(parts[0] || "") ? parts[0] : "ar";
  const isLogin = pathname === `/${locale}/login` || pathname === "/login";

  if (!hasSession && !isLogin) {
    const url = req.nextUrl.clone();
    url.pathname = `/${locale}/login`;
    url.searchParams.set("next", pathname + req.nextUrl.search);
    return NextResponse.redirect(url);
  }

  if (hasSession && isLogin) {
    const url = req.nextUrl.clone();
    url.pathname = `/${locale}`;
    url.search = "";
    return NextResponse.redirect(url);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
