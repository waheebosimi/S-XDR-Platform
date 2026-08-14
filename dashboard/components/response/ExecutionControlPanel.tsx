"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import {
  CheckCircle2,
  Eye,
  PauseCircle,
  PlayCircle,
  RotateCcw,
  Shield,
  ShieldOff,
  Workflow,
} from "lucide-react";

type RecommendationLite = {
  id?: string;
  case_id?: string | null;
  action?: string;
  target_type?: string;
  target_value?: string | null;
  rationale_ar?: string | null;
  title_ar?: string | null;
};

type Props = {
  locale: string;
  caseId: string;
  currentStatus: string;
  targetType: string;
  targetValue: string;
  primaryRecommendation?: RecommendationLite | null;
  redirectTo?: string;
};

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  "http://localhost:8000";

function statusLabel(status: string, locale: string) {
  const key = String(status || "").toLowerCase();
  if (locale === "ar") {
    if (key === "in_review") return "قيد المراجعة";
    if (key === "resolved") return "محلولة";
    if (key === "suppressed") return "مخفية / Suppressed";
    return "مفتوحة";
  }
  return status;
}

function normalizeError(err: any, locale: string) {
  const fallback = locale === "ar" ? "حدث خطأ أثناء تنفيذ الإجراء." : "Action failed.";
  const msg = err?.message;
  if (!msg) return fallback;
  if (typeof msg === "string" && msg !== "[object Object]") return msg;
  try {
    return JSON.stringify(msg, null, 2);
  } catch {
    return fallback;
  }
}

export function ExecutionControlPanel({
  locale,
  caseId,
  currentStatus,
  targetType,
  targetValue,
  primaryRecommendation,
  redirectTo,
}: Props) {
  const router = useRouter();
  const [message, setMessage] = useState("");
  const [isPending, startTransition] = useTransition();

  const labels =
    locale === "ar"
      ? {
          current: "الحالة الحالية",
          executeNow: "تنفيذ التوصية الأساسية الآن",
          queuePrimary: "إرسال التوصية الأساسية للطابور",
          review: "قيد المراجعة",
          resolve: "حلّ القضية",
          suppress: "إخفاء القضية / Suppress",
          reopen: "إعادة فتح القضية",
          blockIp: "حظر IP الآن",
          unblockIp: "فك حظر IP الآن",
          successExecute: "تم تنفيذ التوصية الأساسية.",
          successQueue: "تم إرسال التوصية الأساسية إلى الطابور.",
          successReview: "تم نقل القضية إلى قيد المراجعة.",
          successResolve: "تم حلّ القضية.",
          successSuppress: "تم إخفاء القضية.",
          successReopen: "تمت إعادة فتح القضية.",
          successBlock: "تم طلب حظر الـIP.",
          successUnblock: "تم طلب فك حظر الـIP.",
          noPrimary: "لا توجد توصية أساسية قابلة للتنفيذ بعد.",
        }
      : {
          current: "Current status",
          executeNow: "Execute Primary Recommendation Now",
          queuePrimary: "Queue Primary Recommendation",
          review: "Mark In Review",
          resolve: "Resolve Case",
          suppress: "Suppress",
          reopen: "Reopen Case",
          blockIp: "Block IP Now",
          unblockIp: "Unblock IP Now",
          successExecute: "Primary recommendation executed.",
          successQueue: "Primary recommendation queued.",
          successReview: "Case moved to in review.",
          successResolve: "Case resolved.",
          successSuppress: "Case suppressed.",
          successReopen: "Case reopened.",
          successBlock: "IP block requested.",
          successUnblock: "IP unblock requested.",
          noPrimary: "No executable primary recommendation yet.",
        };

  async function post(url: string, body?: any) {
    const res = await fetch(`${API_BASE}${url}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
    });

    const text = await res.text();
    let data: any = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }

    if (!res.ok) {
      const detail = data?.detail;
      if (typeof detail === "string") throw new Error(detail);
      try {
        throw new Error(JSON.stringify(detail || data || "request_failed", null, 2));
      } catch {
        throw new Error("request_failed");
      }
    }

    return data;
  }

  function afterSuccess(shouldRedirect = false) {
    router.refresh();
    if (shouldRedirect && redirectTo) {
      router.push(redirectTo);
    }
  }

  function run(action: () => Promise<any>, successMessage: string, shouldRedirect = false) {
    startTransition(async () => {
      try {
        setMessage("");
        await action();
        setMessage(successMessage);
        afterSuccess(shouldRedirect);
      } catch (err: any) {
        setMessage(normalizeError(err, locale));
      }
    });
  }

  function executePrimaryNow() {
    if (!primaryRecommendation?.action || !primaryRecommendation?.target_type || !primaryRecommendation?.target_value) {
      setMessage(labels.noPrimary);
      return;
    }

    run(
      () =>
        post("/response/recommendation/apply", {
          action: primaryRecommendation.action,
          target_type: primaryRecommendation.target_type,
          target_value: primaryRecommendation.target_value,
          reason:
            primaryRecommendation.rationale_ar ||
            primaryRecommendation.title_ar ||
            "execute_primary_recommendation",
          metadata: {
            case_id: caseId,
          },
        }),
      labels.successExecute,
      true
    );
  }

  return (
    <div className="space-y-4">
      <div className="rounded-3xl border border-emerald-400/14 bg-emerald-500/10 p-4">
        <div className="text-xs font-bold text-slate-300">{labels.current}</div>
        <div className="mt-2 text-base font-black text-white">
          {statusLabel(currentStatus, locale)}
        </div>
      </div>

      <div className="grid gap-2">
        <button
          disabled={isPending}
          onClick={executePrimaryNow}
          className="sx-btn sx-btn-primary w-full justify-center"
        >
          <PlayCircle className="h-4 w-4" />
          <span>{labels.executeNow}</span>
        </button>

        <button
          disabled={isPending}
          onClick={() =>
            run(
              () => post(`/cases/${caseId}/queue-primary`),
              labels.successQueue
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <Workflow className="h-4 w-4" />
          <span>{labels.queuePrimary}</span>
        </button>

        <button
          disabled={isPending}
          onClick={() =>
            run(
              () => post(`/cases/${caseId}/review`),
              labels.successReview
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <Eye className="h-4 w-4" />
          <span>{labels.review}</span>
        </button>

        <button
          disabled={isPending}
          onClick={() =>
            run(
              () => post(`/cases/${caseId}/resolve`),
              labels.successResolve,
              true
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <CheckCircle2 className="h-4 w-4" />
          <span>{labels.resolve}</span>
        </button>

        <button
          disabled={isPending}
          onClick={() =>
            run(
              () => post(`/cases/${caseId}/suppress`),
              labels.successSuppress,
              true
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <PauseCircle className="h-4 w-4" />
          <span>{labels.suppress}</span>
        </button>

        <button
          disabled={isPending}
          onClick={() =>
            run(
              () => post(`/cases/${caseId}/reopen`),
              labels.successReopen
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <RotateCcw className="h-4 w-4" />
          <span>{labels.reopen}</span>
        </button>

        {targetType === "ip" ? (
          <>
            <button
              disabled={isPending}
              onClick={() =>
                run(
                  () =>
                    post("/response/recommendation/apply", {
                      action: "block_ip",
                      target_type: "ip",
                      target_value: targetValue,
                      reason: "manual_case_ip_block",
                      metadata: { case_id: caseId },
                    }),
                  labels.successBlock,
                  true
                )
              }
              className="sx-btn sx-btn-secondary w-full justify-center"
            >
              <Shield className="h-4 w-4" />
              <span>{labels.blockIp}</span>
            </button>

            <button
              disabled={isPending}
              onClick={() =>
                run(
                  () =>
                    post("/response/recommendation/apply", {
                      action: "unblock_ip",
                      target_type: "ip",
                      target_value: targetValue,
                      reason: "manual_case_ip_unblock",
                      metadata: { case_id: caseId },
                    }),
                  labels.successUnblock,
                  true
                )
              }
              className="sx-btn sx-btn-secondary w-full justify-center"
            >
              <ShieldOff className="h-4 w-4" />
              <span>{labels.unblockIp}</span>
            </button>
          </>
        ) : null}
      </div>

      {message ? (
        <div className="rounded-2xl border border-cyan-400/14 bg-cyan-500/10 p-3 text-sm whitespace-pre-wrap text-cyan-100">
          {message}
        </div>
      ) : null}
    </div>
  );
}
