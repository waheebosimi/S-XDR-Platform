import { NextRequest, NextResponse } from "next/server";
import { backendAuthHeaders, sessionToken } from "@/app/api/_lib/core";

export const dynamic = "force-dynamic";

const CORE_BASE =
    process.env.CORE_BASE ||
    process.env.SXDR_CORE_BASE ||
    process.env.NEXT_PUBLIC_CORE_BASE ||
    "http://localhost:8000";

async function readJsonSafe(res: Response) {
    const text = await res.text();

    if (!text.trim()) {
        return {};
    }

    try {
        return JSON.parse(text);
    } catch {
        return {
            ok: false,
            error: "upstream_non_json_response",
            status: res.status,
            body: text.slice(0, 1000),
        };
    }
}

export async function GET(req: NextRequest) {
    if (!sessionToken()) {
        return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
    }

    const url = new URL(req.url);
    const upstreamUrl = `${CORE_BASE}/response/decisions${url.search}`;

    try {
        const res = await fetch(upstreamUrl, {
            method: "GET",
            cache: "no-store",
            headers: backendAuthHeaders(),
        });

        const data = await readJsonSafe(res);

        return NextResponse.json(data, { status: res.ok ? 200 : res.status });
    } catch (error) {
        return NextResponse.json(
            {
                ok: false,
                error: "core_unreachable",
                detail: error instanceof Error ? error.message : String(error),
            },
            { status: 502 }
        );
    }
}

export async function POST(req: NextRequest) {
    if (!sessionToken()) {
        return NextResponse.json({ ok: false, message: "not authenticated" }, { status: 401 });
    }

    let body: unknown = {};

    try {
        body = await req.json();
    } catch {
        body = {};
    }

    try {
        const res = await fetch(`${CORE_BASE}/response/decisions`, {
            method: "POST",
            headers: backendAuthHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify(body),
            cache: "no-store",
        });

        const data = await readJsonSafe(res);

        return NextResponse.json(data, { status: res.ok ? 200 : res.status });
    } catch (error) {
        return NextResponse.json(
            {
                ok: false,
                error: "core_unreachable",
                detail: error instanceof Error ? error.message : String(error),
            },
            { status: 502 }
        );
    }
}
