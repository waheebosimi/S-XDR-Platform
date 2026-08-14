import { cookies } from "next/headers";
import { NextResponse } from "next/server";

export const CORE_BASE =
  process.env.SXDR_API_URL ||
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  "http://localhost:8000";

export function sessionToken() {
  return cookies().get("sxdr_session")?.value || "";
}

export function backendAuthHeaders(init?: HeadersInit) {
  const headers = new Headers(init);
  const token = sessionToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  return headers;
}

export async function maybeCoreGet(path: string) {
  try {
    const res = await fetch(`${CORE_BASE}${path}`, {
      cache: "no-store",
      headers: backendAuthHeaders(),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function corePost(path: string, body?: any) {
  const res = await fetch(`${CORE_BASE}${path}`, {
    method: "POST",
    cache: "no-store",
    headers: backendAuthHeaders({ "Content-Type": "application/json" }),
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) throw new Error(JSON.stringify(data));
  return data;
}

export async function coreRequest(path: string, init?: RequestInit) {
  if (!sessionToken()) return new Response(JSON.stringify({ ok: false, message: "not authenticated" }), { status: 401, headers: { "content-type": "application/json" } });
  const res = await fetch(`${CORE_BASE}${path}`, {
    cache: "no-store",
    ...init,
    headers: backendAuthHeaders(init?.headers),
  });
  const text = await res.text();
  return new Response(text, {
    status: res.status,
    headers: { "content-type": res.headers.get("content-type") || "application/json" },
  });
}

export function nowIso() {
  return new Date().toISOString();
}

export function json(data: any) {
  return NextResponse.json(data);
}
