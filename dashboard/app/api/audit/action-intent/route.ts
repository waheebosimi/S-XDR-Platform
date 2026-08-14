import { NextResponse } from "next/server";
import { corePost } from "../../_lib/core";

export async function POST(request: Request) {
  try {
    const payload = await request.json();
    const data = await corePost("/audit/actions/intent", payload);
    return NextResponse.json(data);
  } catch (error: any) {
    return NextResponse.json({ ok: false, error: String(error?.message || error) }, { status: 500 });
  }
}
