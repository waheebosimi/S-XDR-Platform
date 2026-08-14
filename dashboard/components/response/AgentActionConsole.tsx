"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Shield, ShieldOff, Square, Skull } from "lucide-react";

type Props = {
  locale: string;
  agentName: string;
  caseId?: string;
  redirectTo?: string;
};

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  "http://localhost:8000";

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

export function AgentActionConsole({ locale, agentName, caseId, redirectTo }: Props) {
  const router = useRouter();
  const [serviceName, setServiceName] = useState("");
  const [processName, setProcessName] = useState("");
  const [pid, setPid] = useState("");
  const [message, setMessage] = useState("");
  const [isPending, startTransition] = useTransition();

  const labels =
    locale === "ar"
      ? {
          title: "تنفيذ إجراءات الجهاز",
          isolate: "عزل الجهاز",
          unisolate: "فك عزل الجهاز",
          stopService: "إيقاف خدمة",
          killProcess: "قتل عملية",
          servicePlaceholder: "اسم الخدمة مثل ssh أو apache2",
          processPlaceholder: "اسم العملية مثل nmap أو malware",
          pidPlaceholder: "أو PID",
          okIsolate: "تم طلب عزل الجهاز.",
          okUnisolate: "تم طلب فك عزل الجهاز.",
          okStopService: "تم طلب إيقاف الخدمة.",
          okKillProcess: "تم طلب قتل العملية.",
        }
      : {
          title: "Agent Actions",
          isolate: "Isolate Endpoint",
          unisolate: "Unisolate Endpoint",
          stopService: "Stop Service",
          killProcess: "Kill Process",
          servicePlaceholder: "Service name e.g. ssh or apache2",
          processPlaceholder: "Process name e.g. nmap or malware",
          pidPlaceholder: "or PID",
          okIsolate: "Endpoint isolate requested.",
          okUnisolate: "Endpoint unisolate requested.",
          okStopService: "Service stop requested.",
          okKillProcess: "Process kill requested.",
        };

  async function post(body: any) {
    const res = await fetch(`${API_BASE}/response/recommendation/apply`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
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

  function afterSuccess() {
    router.refresh();
    if (redirectTo) router.push(redirectTo);
  }

  function run(body: any, successMessage: string) {
    startTransition(async () => {
      try {
        setMessage("");
        await post(body);
        setMessage(successMessage);
        afterSuccess();
      } catch (err: any) {
        setMessage(normalizeError(err, locale));
      }
    });
  }

  return (
    <div className="space-y-4">
      <div className="rounded-3xl border border-amber-400/14 bg-amber-500/10 p-4">
        <div className="text-sm font-black text-white">{labels.title}</div>
        <div className="mt-2 text-xs text-slate-300">{agentName}</div>
      </div>

      <div className="grid gap-2">
        <button
          disabled={isPending}
          onClick={() =>
            run(
              {
                action: "عزل الأصل",
                target_type: "agent",
                target_value: agentName,
                reason: "manual_agent_isolate",
                metadata: { case_id: caseId },
              },
              labels.okIsolate
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <Shield className="h-4 w-4" />
          <span>{labels.isolate}</span>
        </button>

        <button
          disabled={isPending}
          onClick={() =>
            run(
              {
                action: "unعزل الأصل",
                target_type: "agent",
                target_value: agentName,
                reason: "manual_agent_unisolate",
                metadata: { case_id: caseId },
              },
              labels.okUnisolate
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <ShieldOff className="h-4 w-4" />
          <span>{labels.unisolate}</span>
        </button>
      </div>

      <div className="space-y-2 rounded-2xl border border-white/8 bg-white/[0.03] p-4">
        <input
          value={serviceName}
          onChange={(e) => setServiceName(e.target.value)}
          className="sx-input"
          placeholder={labels.servicePlaceholder}
        />
        <button
          disabled={isPending || !serviceName.trim()}
          onClick={() =>
            run(
              {
                action: "stop_service",
                target_type: "agent",
                target_value: agentName,
                reason: "manual_stop_service",
                metadata: { case_id: caseId, service_name: serviceName.trim() },
              },
              labels.okStopService
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <Square className="h-4 w-4" />
          <span>{labels.stopService}</span>
        </button>
      </div>

      <div className="space-y-2 rounded-2xl border border-white/8 bg-white/[0.03] p-4">
        <input
          value={processName}
          onChange={(e) => setProcessName(e.target.value)}
          className="sx-input"
          placeholder={labels.processPlaceholder}
        />
        <input
          value={pid}
          onChange={(e) => setPid(e.target.value)}
          className="sx-input"
          placeholder={labels.pidPlaceholder}
        />
        <button
          disabled={isPending || (!processName.trim() && !pid.trim())}
          onClick={() =>
            run(
              {
                action: "kill_process",
                target_type: "agent",
                target_value: agentName,
                reason: "manual_kill_process",
                metadata: {
                  case_id: caseId,
                  process_name: processName.trim(),
                  pid: pid.trim(),
                },
              },
              labels.okKillProcess
            )
          }
          className="sx-btn sx-btn-secondary w-full justify-center"
        >
          <Skull className="h-4 w-4" />
          <span>{labels.killProcess}</span>
        </button>
      </div>

      {message ? (
        <div className="rounded-2xl border border-cyan-400/14 bg-cyan-500/10 p-3 text-sm whitespace-pre-wrap text-cyan-100">
          {message}
        </div>
      ) : null}
    </div>
  );
}
