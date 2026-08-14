"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import type { ActionRecord, QueueItem, WatchlistAgentsResponse, WatchlistResponse } from "@/lib/api/types";
import { getApiBase } from "@/lib/api/client";
import { Card, CardBody, CardHeader } from "@/components/common/Card";
import { Button } from "@/components/common/Button";
import { StatusPill } from "@/components/common/StatusPill";
import { EmptyState } from "@/components/common/EmptyState";

async function post(path: string, body?: unknown) {
  const res = await fetch(`${getApiBase().replace(/\/$/, "")}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`API ${res.status}`);
  return res.json();
}

export function ResponseConsole({
  locale,
  pending,
  history,
  actions,
  ips,
  agents,
}: {
  locale: string;
  pending: QueueItem[];
  history: QueueItem[];
  actions: ActionRecord[];
  ips: WatchlistResponse;
  agents: WatchlistAgentsResponse;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [isPending, startTransition] = useTransition();
  const router = useRouter();
  const refresh = () => startTransition(() => router.refresh());

  const executeOne = async (id: string) => {
    try { setBusy(id); await post(`/response/queue/${id}/execute`); refresh(); }
    finally { setBusy(null); }
  };
  const rejectOne = async (id: string) => {
    try { setBusy(id); await post(`/response/queue/${id}/reject`); refresh(); }
    finally { setBusy(null); }
  };
  const executeAuto = async () => {
    try { setBusy('auto'); await post(`/response/queue/execute-auto`); refresh(); }
    finally { setBusy(null); }
  };

  return (
    <div className="sx-grid-main">
      <div className="xl:col-span-8 space-y-4">
        <Card>
          <CardHeader
            title={locale === 'ar' ? 'الاستجابات المعلقة' : 'Pending Response Queue'}
            hint={locale === 'ar' ? 'نفّذ يدويًا أو فعّل العناصر الآلية دفعة واحدة.' : 'Execute manually or trigger all auto-safe items.'}
            right={<Button variant="secondary" onClick={executeAuto} disabled={busy === 'auto' || isPending}>{locale === 'ar' ? 'تنفيذ الآلي' : 'Execute Auto'}</Button>}
          />
          <CardBody>
            {pending.length ? (
              <div className="space-y-3">
                {pending.map((item) => (
                  <div key={item.id} className="rounded-2xl border border-slate-200/70 p-4 dark:border-slate-700/40">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="text-sm font-extrabold">{item.action}</div>
                        <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{item.target_type}: {item.target_value || '-'}</div>
                        <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{item.reason}</div>
                      </div>
                      <div className="flex items-center gap-2">
                        <StatusPill status={item.mode} />
                        <StatusPill status={item.status} />
                      </div>
                    </div>
                    <div className="mt-4 flex items-center gap-2">
                      <Button onClick={() => executeOne(item.id)} disabled={busy === item.id || isPending}>{locale === 'ar' ? 'تنفيذ' : 'Execute'}</Button>
                      <Button variant="ghost" onClick={() => rejectOne(item.id)} disabled={busy === item.id || isPending}>{locale === 'ar' ? 'رفض' : 'Reject'}</Button>
                    </div>
                  </div>
                ))}
              </div>
            ) : <EmptyState title={locale === 'ar' ? 'لا توجد عناصر معلقة' : 'No جاهز للتنفيذ items'} />}
          </CardBody>
        </Card>

        <Card>
          <CardHeader title={locale === 'ar' ? 'سجل الإجراءات' : 'Response Action Log'} />
          <CardBody>
            {actions.length ? (
              <div className="space-y-3">
                {actions.map((a) => (
                  <div key={a.id} className="rounded-2xl border border-slate-200/70 p-4 dark:border-slate-700/40">
                    <div className="flex items-center justify-between gap-3">
                      <div>
                        <div className="font-extrabold">{a.kind}</div>
                        <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{a.target_type}: {a.target || '-'}</div>
                        <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{a.reason || '-'}</div>
                      </div>
                      <StatusPill status={a.result} />
                    </div>
                  </div>
                ))}
              </div>
            ) : <EmptyState title={locale === 'ar' ? 'لا يوجد سجل بعد' : 'No actions yet'} />}
          </CardBody>
        </Card>
      </div>

      <div className="xl:col-span-4 space-y-4">
        <Card>
          <CardHeader title={locale === 'ar' ? 'سجل الـQueue' : 'Queue History'} />
          <CardBody>
            {history.length ? (
              <div className="space-y-3">
                {history.map((item) => (
                  <div key={item.id} className="rounded-2xl border border-slate-200/70 p-4 dark:border-slate-700/40">
                    <div className="font-extrabold">{item.action}</div>
                    <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{item.target_value || '-'}</div>
                    <div className="mt-3"><StatusPill status={item.status} /></div>
                  </div>
                ))}
              </div>
            ) : <EmptyState title={locale === 'ar' ? 'لا يوجد تاريخ بعد' : 'No queue history yet'} />}
          </CardBody>
        </Card>

        <Card>
          <CardHeader title={locale === 'ar' ? 'قائمة مراقبة الأجهزة' : 'Watched Agents'} />
          <CardBody>
            {agents.agents.length ? (
              <div className="space-y-2">
                {agents.agents.map((agent) => <div key={agent} className="rounded-xl bg-slate-100 px-3 py-2 dark:bg-slate-800/60">{agent}</div>)}
              </div>
            ) : <EmptyState title={locale === 'ar' ? 'لا توجد أجهزة مراقبة' : 'No watched agents'} />}
          </CardBody>
        </Card>

        <Card>
          <CardHeader title={locale === 'ar' ? 'قائمة مراقبة العناوين' : 'Watched IPs'} />
          <CardBody>
            {ips.ips.length ? (
              <div className="space-y-2">
                {ips.ips.map((ip) => <div key={ip} className="rounded-xl bg-slate-100 px-3 py-2 font-mono dark:bg-slate-800/60">{ip}</div>)}
              </div>
            ) : <EmptyState title={locale === 'ar' ? 'لا توجد عناوين مراقبة' : 'No watched IPs'} />}
          </CardBody>
        </Card>
      </div>
    </div>
  );
}
