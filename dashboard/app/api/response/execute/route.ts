import { NextRequest, NextResponse } from "next/server";
import { corePost } from "../../_lib/core";
import { normalizeRecommendationPayload, payloadLooksExecutable } from "@/lib/ux/actions";

function normalizeTruth(value?: string | null) {
  const key = String(value || "").toLowerCase();
  if (["تم التنفيذ", "success", "done"].includes(key)) return "تم التنفيذ";
  if (["queued_for_review", "queued", "جاهز للتنفيذ_review"].includes(key)) return "queued_for_review";
  if (["blocked_by_guardrail", "blocked"].includes(key)) return "blocked_by_guardrail";
  return "failed";
}

async function tryApply(payload: any) {
  const result = await corePost("/response/recommendation/apply", payload);
  return {
    ok: true,
    truth: normalizeTruth(result?.truth || result?.status || result?.result || "تم التنفيذ"),
    upstream: result,
  };
}

export async function POST(request: NextRequest) {
  let body: any;

  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { ok: false, truth: "failed", message: "invalid_json" },
      { status: 400 }
    );
  }

  if (!body) {
    return NextResponse.json(
      { ok: false, truth: "failed", message: "missing_body" },
      { status: 400 }
    );
  }

  const attempts: any[] = [];

  if (payloadLooksExecutable(body)) {
    attempts.push(body);
  } else {
    attempts.push(body);
    const normalized = normalizeRecommendationPayload(body);
    if (payloadLooksExecutable(normalized)) {
      attempts.push(normalized);
    }
  }

  let lastParsed: any = null;

  for (const payload of attempts) {
    try {
      const result = await tryApply(payload);
      return NextResponse.json(result);
    } catch (error: any) {
      try {
        lastParsed = JSON.parse(error?.message || "{}");
      } catch {
        lastParsed = null;
      }
    }
  }

  const suggestedTruth = normalizeTruth(
    lastParsed?.truth || lastParsed?.status || lastParsed?.result || "queued_for_review"
  );

  return NextResponse.json(
    {
      ok: false,
      truth: suggestedTruth === "failed" ? "queued_for_review" : suggestedTruth,
      upstream: lastParsed,
    },
    { status: 200 }
  );
}
