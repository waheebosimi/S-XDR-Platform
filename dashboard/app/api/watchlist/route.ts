import { NextResponse } from "next/server";
import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

const CORE_BASE = process.env.SXDR_API_URL || process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";
function unauthorized() { return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 }); }
export async function GET(req: Request) { if (!sessionToken()) return unauthorized(); const url = new URL(req.url); const qs = url.search || ""; const r = await fetch(`${CORE_BASE}/watchlist${qs}`, { cache: "no-store", headers: backendAuthHeaders() }); return NextResponse.json(await r.json().catch(() => ({})), { status: r.status }); }
export async function POST(req: Request) { if (!sessionToken()) return unauthorized(); const body = await req.json().catch(() => ({})); const r = await fetch(`${CORE_BASE}/watchlist`, { method: "POST", cache: "no-store", headers: backendAuthHeaders({ "Content-Type": "application/json" }), body: JSON.stringify(body) }); return NextResponse.json(await r.json().catch(() => ({})), { status: r.status }); }
