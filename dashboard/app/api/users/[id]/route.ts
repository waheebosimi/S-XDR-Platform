import { NextResponse } from "next/server";
import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

const CORE_BASE = process.env.SXDR_API_URL || process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";
function unauthorized() { return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 }); }
export async function PATCH(req: Request, { params }: { params: { id: string } }) { if (!sessionToken()) return unauthorized(); const body = await req.json().catch(() => ({})); const r = await fetch(`${CORE_BASE}/users/${encodeURIComponent(params.id)}`, { method: "PATCH", cache: "no-store", headers: backendAuthHeaders({ "Content-Type": "application/json" }), body: JSON.stringify(body) }); return NextResponse.json(await r.json().catch(() => ({})), { status: r.status }); }
export async function DELETE(_req: Request, { params }: { params: { id: string } }) { if (!sessionToken()) return unauthorized(); const r = await fetch(`${CORE_BASE}/users/${encodeURIComponent(params.id)}`, { method: "DELETE", cache: "no-store", headers: backendAuthHeaders() }); return NextResponse.json(await r.json().catch(() => ({})), { status: r.status }); }
