"use client";

import { useMemo, useState } from "react";
import { Card, PageHeader, Pill, RouteLink, s } from "@/components/soc/SocUI";

type AnyObj = Record<string, any>;
type OsKind = "linux" | "windows" | "macos";

function fmtDate(v: unknown) {
  if (!v) return "—";
  const d = new Date(String(v));
  if (Number.isNaN(d.getTime())) return String(v);
  return new Intl.DateTimeFormat("ar", { dateStyle: "short", timeStyle: "short" }).format(d);
}

function statusTone(found: boolean, status: string, checked: boolean) {
  if (!checked) return "slate";
  if (!found) return "amber";
  if (status.toLowerCase() === "active") return "emerald";
  return "rose";
}

function statusLabel(found: boolean, status: string, checked: boolean) {
  if (!checked) return "لم يتم الفحص";
  if (!found) return "غير مسجل";
  if (status.toLowerCase() === "active") return "متصل";
  if (status) return "مرتبط غير متصل";
  return "مرتبط";
}

function Box({ label, value, tone = "" }: { label: string; value: React.ReactNode; tone?: string }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-white/[0.025] p-3">
      <div className="text-[10px] font-bold text-slate-500">{label}</div>
      <div className={`mt-1 min-h-[22px] break-words text-sm font-black ${tone || "text-slate-100"}`}>{value}</div>
    </div>
  );
}

function Step({ active, done, children }: { active?: boolean; done?: boolean; children: React.ReactNode }) {
  return (
    <span className={`rounded-full border px-3 py-1 text-[11px] font-black ${
      done
        ? "border-emerald-400/35 bg-emerald-500/10 text-emerald-100"
        : active
          ? "border-cyan-400/40 bg-cyan-500/10 text-cyan-100"
          : "border-white/10 bg-white/[0.025] text-slate-500"
    }`}>
      {children}
    </span>
  );
}

function humanCommandFallback(data: AnyObj | null) {
  if (!data) return "";
  const cmd = s(data.deployment_command || data.command, "");
  if (!cmd) return "";
  if (cmd.toLowerCase().includes("use wazuh agent enrollment command")) {
    return "";
  }
  return cmd;
}

export default function EnrollAssetPage({ params }: { params: { locale: string } }) {
  const locale = params.locale || "ar";

  const [os, setOs] = useState<OsKind>("linux");
  const [name, setName] = useState("");
  const [mode, setMode] = useState<"normal" | "lab">("normal");
  const [busy, setBusy] = useState(false);
  const [data, setData] = useState<AnyObj | null>(null);
  const [status, setStatus] = useState<AnyObj | null>(null);
  const [checkedName, setCheckedName] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  const checked = Boolean(checkedName);
  const agent = status?.agent || null;
  const found = Boolean(status?.found);
  const wzStatus = s(agent?.status, "");
  const shownName = s(agent?.name || checkedName || name, "—");
  const command = humanCommandFallback(data);

  const currentStep = useMemo(() => {
    if (!checked && !data) return 1;
    if (data && !checked) return 2;
    if (checked && !found) return 3;
    if (found && wzStatus.toLowerCase() !== "active") return 4;
    return 5;
  }, [checked, data, found, wzStatus]);

  async function readJson(res: Response) {
    const text = await res.text();
    try {
      return text ? JSON.parse(text) : {};
    } catch {
      return { raw: text };
    }
  }

  function onNameChange(v: string) {
    setName(v);
    setStatus(null);
    setCheckedName("");
    setError("");
    // لا نمسح أمر الربط إلا إذا المستخدم غيّر الاسم جذريًا؛ حتى لا يختلط أمر قديم مع اسم جديد.
    setData(null);
    setCopied(false);
  }

  async function refresh(target?: string) {
    const q = (target || name).trim();
    if (!q) {
      setError("اكتب اسم الجهاز أولًا.");
      return;
    }

    setBusy(true);
    setError("");

    try {
      const res = await fetch(`/api/operations/enrollment/status?agent=${encodeURIComponent(q)}&name=${encodeURIComponent(q)}`, { cache: "no-store" });
      const js = await readJson(res);
      setStatus(js);
      setCheckedName(q);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function generate() {
    const q = name.trim();
    if (!q) {
      setError("اكتب اسم الجهاز أولًا.");
      return;
    }

    setBusy(true);
    setError("");
    setData(null);
    setStatus(null);
    setCheckedName("");
    setCopied(false);

    try {
      const res = await fetch("/api/operations/enrollment/command", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ os, name: q, mode, test_device: mode === "lab" }),
      });
      const js = await readJson(res);
      setData(js);
      await refresh(String(js?.agent_name || q));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  function copyCommand() {
    if (!command) return;
    try {
      navigator.clipboard?.writeText(command);
      setCopied(true);
    } catch {}
  }

  const tone = statusTone(found, wzStatus, checked);
  const label = statusLabel(found, wzStatus, checked);

  return (
    <main className="p-4 text-slate-100">
      <PageHeader
        eyebrow="الأصول"
        title="إضافة أو إعادة ربط جهاز"
        subtitle="افحص حالة أي جهاز أو ولّد أمر ربط جديد عند الحاجة."
        action={<RouteLink href={`/${locale}/endpoints`} tone="cyan">الأصول</RouteLink>}
      />

      <section className="mb-3 flex flex-wrap gap-2">
        <Step active={currentStep === 1} done={currentStep > 1}>1. الاسم</Step>
        <Step active={currentStep === 2} done={currentStep > 2}>2. الأمر</Step>
        <Step active={currentStep === 3} done={currentStep > 3}>3. التسجيل</Step>
        <Step active={currentStep === 4} done={currentStep > 4}>4. الاتصال</Step>
        <Step active={currentStep === 5} done={currentStep >= 5}>5. جاهز</Step>
      </section>

      <section className="grid gap-3 xl:grid-cols-[400px_minmax(0,1fr)]">
        <Card title="الجهاز">
          <div className="space-y-3">
            <label className="block">
              <span className="mb-1 block text-xs text-slate-400">اسم الجهاز</span>
              <input
                value={name}
                onChange={(e) => onNameChange(e.target.value)}
                placeholder="مثال: qqq أو laptop-01"
                className="w-full rounded-2xl border border-white/10 bg-black/25 px-3 py-2 text-sm outline-none focus:border-cyan-400/40"
              />
            </label>

            <div>
              <div className="mb-2 text-xs text-slate-400">نظام التشغيل</div>
              <div className="grid grid-cols-3 gap-2">
                {(["linux", "windows", "macos"] as OsKind[]).map((x) => (
                  <button key={x} onClick={() => setOs(x)} className={`rounded-2xl border px-3 py-2 text-xs font-black ${os === x ? "border-cyan-400/40 bg-cyan-500/10 text-cyan-100" : "border-white/10 text-slate-300 hover:bg-white/[0.04]"}`}>
                    {x}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-2 text-xs text-slate-400">نوع الاستخدام</div>
              <div className="grid grid-cols-2 gap-2">
                <button onClick={() => setMode("normal")} className={`rounded-2xl border px-3 py-2 text-xs font-black ${mode === "normal" ? "border-cyan-400/40 bg-cyan-500/10 text-cyan-100" : "border-white/10 text-slate-300"}`}>عادي</button>
                <button onClick={() => setMode("lab")} className={`rounded-2xl border px-3 py-2 text-xs font-black ${mode === "lab" ? "border-amber-400/40 bg-amber-500/10 text-amber-100" : "border-white/10 text-slate-300"}`}>اختبار</button>
              </div>
            </div>

            {error ? <div className="rounded-2xl border border-rose-400/30 bg-rose-500/10 p-3 text-xs text-rose-100">{error}</div> : null}

            <div className="grid gap-2 md:grid-cols-2">
              <button disabled={busy || !name.trim()} onClick={() => refresh()} className="rounded-2xl border border-white/10 px-4 py-2 text-sm font-black text-slate-200 hover:bg-white/[0.04] disabled:opacity-40">
                {busy ? "جار الفحص..." : "فحص الحالة"}
              </button>
              <button disabled={busy || !name.trim()} onClick={generate} className="rounded-2xl border border-cyan-400/30 bg-cyan-500/10 px-4 py-2 text-sm font-black text-cyan-100 disabled:opacity-40">
                توليد أمر
              </button>
            </div>
          </div>
        </Card>

        <div className="space-y-3">
          <Card title="الحالة" action={<Pill tone={tone as any}>{label}</Pill>}>
            <div className="grid gap-2 md:grid-cols-5">
              <Box label="الاسم" value={shownName} />
              <Box label="معرف الوكيل" value={s(agent?.id, "—")} />
              <Box label="IP" value={s(agent?.ip, "—")} />
              <Box label="Wazuh" value={wzStatus || "—"} tone={wzStatus.toLowerCase() === "active" ? "text-emerald-100" : found ? "text-rose-100" : "text-amber-100"} />
              <Box label="آخر اتصال" value={fmtDate(agent?.lastKeepAlive)} />
            </div>

            {status?.message_ar ? (
              <div className="mt-3 rounded-2xl border border-white/10 bg-white/[0.025] p-3 text-xs leading-6 text-slate-300">
                {s(status.message_ar)}
              </div>
            ) : null}

            <div className="mt-3 flex flex-wrap gap-2">
              {found ? <RouteLink href={`/${locale}/endpoints/${encodeURIComponent(shownName)}`} tone="cyan">فتح الأصل</RouteLink> : null}
              <RouteLink href={`/${locale}/alerts`} tone="slate">التنبيهات</RouteLink>
              <RouteLink href={`/${locale}/watchlist`} tone="slate">المراقبة</RouteLink>
            </div>

            {status ? (
              <details className="mt-3 rounded-2xl border border-white/10 p-3 text-xs">
                <summary className="cursor-pointer font-bold text-slate-300">تفاصيل تقنية</summary>
                <pre dir="ltr" className="mt-3 max-h-72 overflow-auto text-[11px] text-slate-400">{JSON.stringify(status, null, 2)}</pre>
              </details>
            ) : null}
          </Card>

          <Card
            title="أمر الربط"
            action={data?.status ? <Pill tone={String(data.status).includes("not-available") ? "amber" : "emerald"}>{String(data.status).includes("command_template") ? "أمر جاهز" : String(data.status).includes("not-available") ? "إرشادي" : s(data.status)}</Pill> : undefined}
          >
            {!data ? (
              <div className="text-sm text-slate-500">لا تحتاج توليد أمر إذا كان الجهاز مرتبطًا بالفعل. استخدمه فقط عند الربط أو إعادة الربط.</div>
            ) : command ? (
              <div className="space-y-3">
                <pre dir="ltr" className="max-h-72 overflow-auto rounded-2xl border border-white/10 bg-black/35 p-4 text-xs leading-6 text-cyan-100"><code>{command}</code></pre>
                <button onClick={copyCommand} className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 px-3 py-2 text-xs font-black text-cyan-100">
                  {copied ? "تم النسخ" : "نسخ الأمر"}
                </button>
              </div>
            ) : (
              <div className="rounded-2xl border border-amber-400/25 bg-amber-500/10 p-3 text-xs leading-6 text-amber-100">
                لم يرجع Wazuh أمرًا مباشرًا من API. تأكد من إعدادات Wazuh ثم استخدم أمر الربط المناسب لنظام الجهاز.
              </div>
            )}
          </Card>
        </div>
      </section>
    </main>
  );
}
