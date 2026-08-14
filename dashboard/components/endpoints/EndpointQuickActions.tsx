"use client";

import { useMemo, useState, useTransition } from "react";
import { Shield, ShieldOff, Skull, Square, CheckCircle2, AlertTriangle, Lock } from "lucide-react";
import { useRouter } from "next/navigation";
import { ConfirmationModal } from "@/components/ux/ConfirmationModal";
import { LOCAL_OVERVIEW } from "@/lib/ux/api";
import {
  classifyProcessSafety,
  classifyServiceSafety,
  guardrailReason,
  outcomeMessage,
  safetyHelp,
  safetyLabel,
  truthClass,
  truthLabel,
  type ResponseTruth,
} from "@/lib/ux/response";

type Proc = {
  name?: string;
  pid?: number | null;
  user?: string;
  state?: string;
};

type Feedback = {
  truth: ResponseTruth;
  text: string;
};

export function EndpointQuickActions({
  locale,
  agentName,
  services,
  processes,
  caseId,
  hideTitle = false,
}: {
  locale: string;
  agentName: string;
  services: string[];
  processes: Proc[];
  caseId?: string;
  hideTitle?: boolean;
}) {
  const router = useRouter();
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [confirm, setConfirm] = useState<any>(null);
  const [isPending, startTransition] = useTransition();

  const t = locale === "ar"
    ? {
        title: "السياق الحي القابل للتنفيذ",
        isolate: "عزل الجهاز",
        unisolate: "فك عزل الجهاز",
        services: "الخدمات المرشحة",
        processes: "العمليات الظاهرة",
        stop: "إيقاف",
        kill: "قتل",
        blocked: "محجوب",
        cancel: "إلغاء",
        confirm: "تنفيذ",
        confirmTitle: "تأكيد الإجراء",
        empty: "لا توجد عناصر ظاهرة حاليًا.",
      }
    : {
        title: "Live actionable context",
        isolate: "Isolate endpoint",
        unisolate: "Unisolate endpoint",
        services: "Candidate services",
        processes: "Visible processes",
        stop: "Stop",
        kill: "Kill",
        blocked: "Blocked",
        cancel: "Cancel",
        confirm: "Execute",
        confirmTitle: "Confirm action",
        empty: "No visible items.",
      };

  const serviceRows = useMemo(
    () =>
      (services || []).slice(0, 10).map((name) => ({
        name,
        safety: classifyServiceSafety(name),
      })),
    [services]
  );

  const processRows = useMemo(
    () =>
      (processes || []).slice(0, 12).map((proc) => ({
        ...proc,
        safety: classifyProcessSafety(proc),
      })),
    [processes]
  );

  async function auditIntent(body: any) {
    await fetch(LOCAL_OVERVIEW.auditIntent, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SXDR-Actor": "ui",
      },
      body: JSON.stringify({
        confirmed: true,
        case_id: caseId || null,
        action: body.action,
        target_type: body.target_type,
        target_value: body.target_value,
        reason: body.reason,
        metadata: body.metadata || {},
      }),
    }).catch(() => null);
  }

  async function proxyExecute(body: any) {
    const res = await fetch("/api/response/execute", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });

    const text = await res.text();
    let data: any = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = {};
    }

    return {
      ok: !!data?.ok,
      truth: (data?.truth || "failed") as ResponseTruth,
      data,
    };
  }

  function openConfirm(body: any, label: string) {
    setConfirm({ body, label });
  }

  function executeGuarded(body: any, label: string) {
    startTransition(async () => {
      setFeedback(null);

      if (body?.metadata?.guardrail === "blocked") {
        const truth: ResponseTruth = "blocked_by_guardrail";
        setFeedback({
          truth,
          text: guardrailReason(locale, body.action, body?.metadata?.service_name || body?.metadata?.process_name),
        });
        setConfirm(null);
        return;
      }

      await auditIntent(body);
      const result = await proxyExecute(body);

      setFeedback({
        truth: result.truth,
        text: outcomeMessage(locale, result.truth, label),
      });

      setConfirm(null);
      router.refresh();
    });
  }

  return (
    <div className="space-y-4">
      {!hideTitle ? (
        <div className="rounded-3xl border border-amber-400/14 bg-amber-500/10 p-4">
          <div className="mb-3 text-sm font-black text-white" style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}>
            {t.title}
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              disabled={isPending}
              onClick={() =>
                openConfirm(
                  {
                    action: "عزل الأصل",
                    target_type: "agent",
                    target_value: agentName,
                    reason: "manual_isolate_from_ui",
                    metadata: {},
                    case_id: caseId || null,
                  },
                  t.isolate
                )
              }
              className="sx-btn sx-btn-secondary"
            >
              <Shield className="h-4 w-4" />
              <span>{t.isolate}</span>
            </button>

            <button
              disabled={isPending}
              onClick={() =>
                openConfirm(
                  {
                    action: "unعزل الأصل",
                    target_type: "agent",
                    target_value: agentName,
                    reason: "manual_unisolate_from_ui",
                    metadata: {},
                    case_id: caseId || null,
                  },
                  t.unisolate
                )
              }
              className="sx-btn sx-btn-secondary"
            >
              <ShieldOff className="h-4 w-4" />
              <span>{t.unisolate}</span>
            </button>
          </div>
        </div>
      ) : (
        <div className="flex flex-wrap gap-2">
          <button
            disabled={isPending}
            onClick={() =>
              openConfirm(
                {
                  action: "عزل الأصل",
                  target_type: "agent",
                  target_value: agentName,
                  reason: "manual_isolate_from_ui",
                  metadata: {},
                  case_id: caseId || null,
                },
                t.isolate
              )
            }
            className="sx-btn sx-btn-secondary"
          >
            <Shield className="h-4 w-4" />
            <span>{t.isolate}</span>
          </button>

          <button
            disabled={isPending}
            onClick={() =>
              openConfirm(
                {
                  action: "unعزل الأصل",
                  target_type: "agent",
                  target_value: agentName,
                  reason: "manual_unisolate_from_ui",
                  metadata: {},
                  case_id: caseId || null,
                },
                t.unisolate
              )
            }
            className="sx-btn sx-btn-secondary"
          >
            <ShieldOff className="h-4 w-4" />
            <span>{t.unisolate}</span>
          </button>
        </div>
      )}

      <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
        <div className="mb-3 text-xs font-bold text-slate-400" style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}>
          {t.services}
        </div>

        {serviceRows.length ? (
          <div className="space-y-2">
            {serviceRows.map((service) => {
              const isBlocked = service.safety === "blocked";
              return (
                <div key={service.name} className="rounded-xl border border-white/6 bg-black/10 p-3">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <div className="text-sm text-white">{service.name}</div>
                      <div className="mt-1 text-xs text-slate-400">
                        {safetyLabel(locale, service.safety)} — {safetyHelp(locale, service.safety)}
                      </div>
                    </div>

                    <button
                      disabled={isPending || isBlocked}
                      onClick={() =>
                        openConfirm(
                          {
                            action: "stop_service",
                            target_type: "agent",
                            target_value: agentName,
                            reason: "manual_stop_service_from_ui",
                            metadata: {
                              service_name: service.name,
                              guardrail: service.safety,
                            },
                            case_id: caseId || null,
                          },
                          `${t.stop}: ${service.name}`
                        )
                      }
                      className="sx-btn sx-btn-secondary disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      {isBlocked ? <Lock className="h-4 w-4" /> : <Square className="h-4 w-4" />}
                      <span>{isBlocked ? t.blocked : t.stop}</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="text-sm text-slate-400">{t.empty}</div>
        )}
      </div>

      <div className="rounded-2xl border border-white/8 bg-white/[0.03] p-4">
        <div className="mb-3 text-xs font-bold text-slate-400" style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}>
          {t.processes}
        </div>

        {processRows.length ? (
          <div className="space-y-2">
            {processRows.map((proc, idx) => {
              const isBlocked = proc.safety === "blocked";
              return (
                <div key={`${proc.name}-${proc.pid}-${idx}`} className="rounded-xl border border-white/6 bg-black/10 p-3">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <div className="text-sm text-white">{proc.name || "-"}</div>
                      <div className="text-xs text-slate-400">
                        {[proc.pid ? `PID ${proc.pid}` : null, proc.user || null, proc.state || null].filter(Boolean).join(" / ")}
                      </div>
                      <div className="mt-1 text-xs text-slate-400">
                        {safetyLabel(locale, proc.safety)} — {safetyHelp(locale, proc.safety)}
                      </div>
                    </div>

                    <button
                      disabled={isPending || isBlocked}
                      onClick={() =>
                        openConfirm(
                          {
                            action: "kill_process",
                            target_type: "agent",
                            target_value: agentName,
                            reason: "manual_kill_process_from_ui",
                            metadata: {
                              process_name: proc.name || "",
                              pid: proc.pid || "",
                              guardrail: proc.safety,
                            },
                            case_id: caseId || null,
                          },
                          `${t.kill}: ${proc.name || proc.pid}`
                        )
                      }
                      className="sx-btn sx-btn-secondary disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      {isBlocked ? <Lock className="h-4 w-4" /> : <Skull className="h-4 w-4" />}
                      <span>{isBlocked ? t.blocked : t.kill}</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="text-sm text-slate-400">{t.empty}</div>
        )}
      </div>

      {feedback ? (
        <div className={`rounded-2xl border p-3 text-sm ${truthClass(feedback.truth)}`}>
          <div className="flex items-start gap-2">
            {feedback.truth === "blocked_by_guardrail" ? (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            ) : (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            )}
            <div>
              <div className="font-bold">{truthLabel(locale, feedback.truth)}</div>
              <div className="mt-1">{feedback.text}</div>
            </div>
          </div>
        </div>
      ) : null}

      <ConfirmationModal
        open={!!confirm}
        title={t.confirmTitle}
        message={confirm ? `${locale === "ar" ? "سيتم تنفيذ" : "You are about to execute"}: ${confirm.label}` : ""}
        confirmLabel={t.confirm}
        cancelLabel={t.cancel}
        danger
        onCancel={() => setConfirm(null)}
        onConfirm={() => confirm && executeGuarded(confirm.body, confirm.label)}
      />
    </div>
  );
}
