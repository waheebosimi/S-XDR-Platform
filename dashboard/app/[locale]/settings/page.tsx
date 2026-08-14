"use client";

import { useEffect, useMemo, useState } from "react";
import { AdminControlCenter } from "./AdminControlCenter";

type AnyObj = Record<string, any>;
type Tab = "status" | "users" | "rules" | "readiness";

function val(v: any, fallback = "—") {
  if (v === null || v === undefined || v === "") return fallback;
  return String(v);
}

function num(v: any) {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

function fmtTime(v: any, locale = "ar") {
  if (!v) return "—";
  try {
    const d = new Date(String(v));
    if (Number.isNaN(d.getTime())) return String(v);
    return new Intl.DateTimeFormat(locale === "ar" ? "ar" : "en", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }).format(d);
  } catch {
    return String(v);
  }
}

function ageText(seconds: any) {
  const s = num(seconds);
  if (!s) return "—";
  if (s < 60) return "منذ أقل من دقيقة";
  if (s < 3600) return `منذ ${Math.round(s / 60)} دقيقة`;
  if (s < 86400) return `منذ ${Math.round(s / 3600)} ساعة`;
  return `منذ ${Math.round(s / 86400)} يوم`;
}

async function apiJson(url: string, init?: RequestInit) {
  const res = await fetch(url, {
    cache: "no-store",
    headers: { "content-type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    throw new Error(data?.message || data?.detail || `${res.status} ${res.statusText}`);
  }
  return data;
}

function listFrom(payload: any): AnyObj[] {
  if (Array.isArray(payload)) return payload.filter((x) => x && typeof x === "object");
  if (Array.isArray(payload?.items)) return payload.items;
  if (Array.isArray(payload?.users)) return payload.users;
  if (Array.isArray(payload?.rules)) return payload.rules;
  if (Array.isArray(payload?.data)) return payload.data;
  return [];
}

function Card({ label, value, sub, tone = "normal" }: { label: string; value: any; sub?: string; tone?: "normal" | "ok" | "warn" | "bad" }) {
  const color =
    tone === "ok"
      ? "text-emerald-100"
      : tone === "warn"
      ? "text-amber-100"
      : tone === "bad"
      ? "text-rose-100"
      : "text-cyan-100";

  return (
    <div className="rounded-3xl border border-white/10 bg-white/[0.025] p-4">
      <div className="text-xs font-bold text-slate-500">{label}</div>
      <div className={`mt-2 text-2xl font-black ${color}`}>{val(value)}</div>
      {sub ? <div className="mt-2 text-xs leading-6 text-slate-500">{sub}</div> : null}
    </div>
  );
}

function Pill({ children, tone = "default" }: { children: React.ReactNode; tone?: "default" | "ok" | "warn" | "bad" | "cyan" }) {
  const cls =
    tone === "ok"
      ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-100"
      : tone === "warn"
      ? "border-amber-400/30 bg-amber-500/10 text-amber-100"
      : tone === "bad"
      ? "border-rose-400/30 bg-rose-500/10 text-rose-100"
      : tone === "cyan"
      ? "border-cyan-400/30 bg-cyan-500/10 text-cyan-100"
      : "border-white/10 bg-white/[0.04] text-slate-300";
  return <span className={`inline-flex rounded-full border px-3 py-1 text-xs font-black ${cls}`}>{children}</span>;
}

function TabButton({ tab, active, onClick, children }: { tab: Tab; active: Tab; onClick: (t: Tab) => void; children: React.ReactNode }) {
  const isActive = tab === active;
  return (
    <button
      type="button"
      onClick={() => onClick(tab)}
      className={[
        "rounded-2xl border px-4 py-2 text-xs font-black transition",
        isActive ? "border-cyan-400/30 bg-cyan-500/10 text-cyan-100" : "border-white/10 bg-white/[0.03] text-slate-400 hover:bg-white/[0.06] hover:text-slate-100",
      ].join(" ")}
    >
      {children}
    </button>
  );
}

function sourceLabel(src: string) {
  const x = String(src || "").toLowerCase();
  if (x === "wazuh") return "الجهاز";
  if (x === "suricata") return "الشبكة";
  return src || "—";
}

export default function SettingsPage({ params }: { params: { locale: string } }) {
  const locale = params?.locale || "ar";
  return <AdminControlCenter locale={locale} />;

  const [tab, setTab] = useState<Tab>("status");

  const [health, setHealth] = useState<AnyObj | null>(null);
  const [fresh, setFresh] = useState<AnyObj | null>(null);
  const [identity, setIdentity] = useState<AnyObj | null>(null);
  const [usersPayload, setUsersPayload] = useState<AnyObj | AnyObj[] | null>(null);
  const [rulesPayload, setRulesPayload] = useState<AnyObj | AnyObj[] | null>(null);

  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(false);

  const [newUser, setNewUser] = useState({ username: "", password: "", role: "analyst", name: "" });
  const [newRule, setNewRule] = useState({ name: "", pattern: "", severity: "medium", enabled: true });

  const users = useMemo(() => listFrom(usersPayload), [usersPayload]);
  const rules = useMemo(() => listFrom(rulesPayload), [rulesPayload]);

  async function load() {
    setLoading(true);
    setError("");
    try {
      const [h, f, i, u, r] = await Promise.allSettled([
        apiJson("/api/system/health"),
        apiJson("/api/operations/runtime/freshness?period=7d"),
        apiJson("/api/operations/assets/identity-map?period=7d"),
        apiJson("/api/users"),
        apiJson("/api/rules"),
      ]);

      if (h.status === "fulfilled") setHealth(h.value);
      if (f.status === "fulfilled") setFresh(f.value);
      if (i.status === "fulfilled") setIdentity(i.value);
      if (u.status === "fulfilled") setUsersPayload(u.value);
      if (r.status === "fulfilled") setRulesPayload(r.value);

      const failures = [h, f, i, u, r].filter((x) => x.status === "rejected") as PromiseRejectedResult[];
      if (failures.length) setError(`تعذر تحميل بعض البيانات (${failures.length}).`);
    } catch (e: any) {
      setError(e?.message || "تعذر تحميل صفحة النظام.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 20000);
    return () => window.clearInterval(timer);
  }, []);

  async function addUser(e: React.FormEvent) {
    e.preventDefault();
    setNotice("");
    setError("");
    try {
      await apiJson("/api/users", {
        method: "POST",
        body: JSON.stringify({
          username: newUser.username,
          password: newUser.password,
          role: newUser.role,
          name: newUser.name || newUser.username,
        }),
      });
      setNewUser({ username: "", password: "", role: "analyst", name: "" });
      setNotice("تم حفظ المستخدم.");
      await load();
    } catch (e: any) {
      setError(`تعذر إضافة المستخدم: ${e?.message || "خطأ غير معروف"}`);
    }
  }

  async function deleteUser(id: any) {
    if (!id) return;
    setNotice("");
    setError("");
    try {
      await apiJson(`/api/users/${encodeURIComponent(String(id))}`, { method: "DELETE" });
      setNotice("تم حذف المستخدم.");
      await load();
    } catch (e: any) {
      setError(`تعذر حذف المستخدم: ${e?.message || "خطأ غير معروف"}`);
    }
  }

  async function addRule(e: React.FormEvent) {
    e.preventDefault();
    setNotice("");
    setError("");
    try {
      await apiJson("/api/rules", {
        method: "POST",
        body: JSON.stringify({
          name: newRule.name,
          pattern: newRule.pattern,
          severity: newRule.severity,
          enabled: newRule.enabled,
        }),
      });
      setNewRule({ name: "", pattern: "", severity: "medium", enabled: true });
      setNotice("تم حفظ القاعدة.");
      await load();
    } catch (e: any) {
      setError(`تعذر إضافة القاعدة: ${e?.message || "خطأ غير معروف"}`);
    }
  }

  async function deleteRule(id: any) {
    if (!id) return;
    setNotice("");
    setError("");
    try {
      await apiJson(`/api/rules/${encodeURIComponent(String(id))}`, { method: "DELETE" });
      setNotice("تم حذف القاعدة.");
      await load();
    } catch (e: any) {
      setError(`تعذر حذف القاعدة: ${e?.message || "خطأ غير معروف"}`);
    }
  }

  const summary = fresh?.summary || {};
  const sources = fresh?.sources || {};
  const assets = identity?.items || [];
  const readiness = num(fresh?.readiness_score);
  const highUnlinked = num(summary.high_unlinked_alerts);
  const healthStatus = String(health?.status || fresh?.status || "").toLowerCase();

  return (
    <main dir={locale === "ar" ? "rtl" : "ltr"} className="space-y-4 p-6 text-slate-100">
      <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="text-xs font-bold text-slate-500">الرئيسية / النظام</div>
            <h1 className="mt-2 text-2xl font-black">النظام</h1>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Pill tone={readiness >= 85 || healthStatus === "healthy" ? "ok" : readiness >= 60 ? "warn" : "bad"}>
              {readiness >= 85 || healthStatus === "healthy" ? "مستقر" : readiness >= 60 ? "يحتاج متابعة" : "غير مستقر"}
            </Pill>
            <button
              onClick={load}
              className="rounded-2xl border border-cyan-400/30 bg-cyan-500/10 px-4 py-2 text-xs font-black text-cyan-100 hover:bg-cyan-500/15"
            >
              {loading ? "تحديث..." : "تحديث"}
            </button>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          <TabButton tab="status" active={tab} onClick={setTab}>الحالة</TabButton>
          <TabButton tab="users" active={tab} onClick={setTab}>المستخدمون</TabButton>
          <TabButton tab="rules" active={tab} onClick={setTab}>القواعد</TabButton>
          <TabButton tab="readiness" active={tab} onClick={setTab}>الجاهزية</TabButton>
        </div>

        {notice ? <div className="mt-4 rounded-2xl border border-emerald-400/30 bg-emerald-500/10 p-3 text-sm text-emerald-100">{notice}</div> : null}
        {error ? <div className="mt-4 rounded-2xl border border-amber-400/30 bg-amber-500/10 p-3 text-sm text-amber-100">{error}</div> : null}
      </section>

      {tab === "status" ? (
        <>
          <section className="grid gap-3 md:grid-cols-4">
            <Card label="حالة الخدمة" value={health?.status === "healthy" ? "سليمة" : health?.status || "—"} tone={health?.status === "healthy" ? "ok" : "warn"} />
            <Card label="Redis" value={health?.redis || "—"} />
            <Card label="Wazuh" value={health?.wazuh || "—"} />
            <Card label="مدة التشغيل" value={health?.uptime ? `${Math.round(num(health?.uptime) / 60)} دقيقة` : "—"} />
          </section>

          <section className="grid gap-3 md:grid-cols-4">
            <Card label="التنبيهات" value={summary.visible_alert_groups || 0} />
            <Card label="مرتبطة بقضايا" value={summary.linked_alert_groups || 0} tone="ok" />
            <Card label="عالية غير مرتبطة" value={highUnlinked} tone={highUnlinked > 0 ? "bad" : "ok"} />
            <Card label="القضايا" value={summary.case_registry_cases || 0} />
          </section>

          <section className="grid gap-3 md:grid-cols-3">
            <Card label="آخر حدث من الجهاز" value={fmtTime(sources?.wazuh?.latest_seen, locale)} sub={ageText(sources?.wazuh?.latest_age_seconds)} />
            <Card label="آخر حدث من الشبكة" value={fmtTime(sources?.suricata?.latest_seen, locale)} sub={ageText(sources?.suricata?.latest_age_seconds)} />
            <Card label="آخر تحديث عام" value={fmtTime(summary.latest_alert_seen, locale)} sub={ageText(summary.latest_alert_age_seconds)} />
          </section>
        </>
      ) : null}

      {tab === "users" ? (
        <section className="grid gap-4 lg:grid-cols-[420px_minmax(0,1fr)]">
          <form onSubmit={addUser} className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
            <h2 className="text-lg font-black">إضافة مستخدم</h2>
            <div className="mt-4 space-y-3">
              <input
                required
                value={newUser.username}
                onChange={(e) => setNewUser((x) => ({ ...x, username: e.target.value }))}
                placeholder="اسم المستخدم"
                className="w-full rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none focus:border-cyan-400/40"
              />
              <input
                value={newUser.name}
                onChange={(e) => setNewUser((x) => ({ ...x, name: e.target.value }))}
                placeholder="الاسم"
                className="w-full rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none focus:border-cyan-400/40"
              />
              <input
                required
                type="password"
                value={newUser.password}
                onChange={(e) => setNewUser((x) => ({ ...x, password: e.target.value }))}
                placeholder="كلمة المرور"
                className="w-full rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none focus:border-cyan-400/40"
              />
              <select
                value={newUser.role}
                onChange={(e) => setNewUser((x) => ({ ...x, role: e.target.value }))}
                className="w-full rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none"
              >
                <option value="admin">مدير</option>
                <option value="analyst">محلل</option>
                <option value="viewer">مشاهد</option>
              </select>
              <button className="w-full rounded-2xl border border-cyan-400/30 bg-cyan-500/10 px-4 py-3 text-sm font-black text-cyan-100 hover:bg-cyan-500/15">
                حفظ المستخدم
              </button>
            </div>
          </form>

          <div className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
            <h2 className="text-lg font-black">المستخدمون</h2>
            <div className="mt-4 overflow-hidden rounded-2xl border border-white/10">
              <div className="grid grid-cols-[1fr_120px_90px] bg-white/[0.035] px-4 py-3 text-xs font-black text-slate-400">
                <div>المستخدم</div>
                <div>الدور</div>
                <div>إجراء</div>
              </div>
              {users.length === 0 ? (
                <div className="p-6 text-center text-sm text-slate-500">لا توجد بيانات مستخدمين ظاهرة.</div>
              ) : (
                users.map((u: AnyObj, i: number) => {
                  const id = u.id || u._id || u.username || u.email || i;
                  return (
                    <div key={String(id)} className="grid grid-cols-[1fr_120px_90px] border-t border-white/5 px-4 py-3 text-xs">
                      <div>
                        <div className="font-black text-cyan-100">{val(u.username || u.email || u.name)}</div>
                        <div className="mt-1 text-slate-500">{val(u.name || u.displayName || "")}</div>
                      </div>
                      <div className="font-bold text-slate-300">{val(u.role || u.type)}</div>
                      <button onClick={() => deleteUser(id)} className="rounded-xl border border-rose-400/20 bg-rose-500/10 px-3 py-1 font-black text-rose-100">
                        حذف
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </section>
      ) : null}

      {tab === "rules" ? (
        <section className="grid gap-4 lg:grid-cols-[420px_minmax(0,1fr)]">
          <form onSubmit={addRule} className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
            <h2 className="text-lg font-black">إضافة قاعدة</h2>
            <div className="mt-4 space-y-3">
              <input
                required
                value={newRule.name}
                onChange={(e) => setNewRule((x) => ({ ...x, name: e.target.value }))}
                placeholder="اسم القاعدة"
                className="w-full rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none focus:border-cyan-400/40"
              />
              <textarea
                value={newRule.pattern}
                onChange={(e) => setNewRule((x) => ({ ...x, pattern: e.target.value }))}
                placeholder="الوصف أو النمط"
                rows={4}
                className="w-full rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none focus:border-cyan-400/40"
              />
              <select
                value={newRule.severity}
                onChange={(e) => setNewRule((x) => ({ ...x, severity: e.target.value }))}
                className="w-full rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm outline-none"
              >
                <option value="low">منخفض</option>
                <option value="medium">متوسط</option>
                <option value="high">عالٍ</option>
                <option value="critical">حرج</option>
              </select>
              <label className="flex items-center gap-2 rounded-2xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-slate-300">
                <input
                  type="checkbox"
                  checked={newRule.enabled}
                  onChange={(e) => setNewRule((x) => ({ ...x, enabled: e.target.checked }))}
                />
                مفعلة
              </label>
              <button className="w-full rounded-2xl border border-cyan-400/30 bg-cyan-500/10 px-4 py-3 text-sm font-black text-cyan-100 hover:bg-cyan-500/15">
                حفظ القاعدة
              </button>
            </div>
          </form>

          <div className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
            <h2 className="text-lg font-black">القواعد</h2>
            <div className="mt-4 overflow-hidden rounded-2xl border border-white/10">
              <div className="grid grid-cols-[1fr_120px_100px_90px] bg-white/[0.035] px-4 py-3 text-xs font-black text-slate-400">
                <div>القاعدة</div>
                <div>الشدة</div>
                <div>الحالة</div>
                <div>إجراء</div>
              </div>
              {rules.length === 0 ? (
                <div className="p-6 text-center text-sm text-slate-500">لا توجد قواعد ظاهرة.</div>
              ) : (
                rules.map((r: AnyObj, i: number) => {
                  const id = r.id || r._id || r.rule_id || r.name || i;
                  const enabled = r.enabled ?? r.is_enabled ?? r.active;
                  return (
                    <div key={String(id)} className="grid grid-cols-[1fr_120px_100px_90px] border-t border-white/5 px-4 py-3 text-xs">
                      <div>
                        <div className="font-black text-cyan-100">{val(r.name || r.title || r.rule || r.id)}</div>
                        <div className="mt-1 truncate text-slate-500">{val(r.description || r.pattern || r.summary || "")}</div>
                      </div>
                      <div className="font-bold text-slate-300">{val(r.severity || r.level || "—")}</div>
                      <div>{enabled === false ? <Pill tone="warn">متوقفة</Pill> : <Pill tone="ok">مفعلة</Pill>}</div>
                      <button onClick={() => deleteRule(id)} className="rounded-xl border border-rose-400/20 bg-rose-500/10 px-3 py-1 font-black text-rose-100">
                        حذف
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </section>
      ) : null}

      {tab === "readiness" ? (
        <>
          <section className="grid gap-3 md:grid-cols-4">
            <Card label="درجة الجاهزية" value={`${val(readiness, "0")}%`} tone={readiness >= 85 ? "ok" : readiness >= 60 ? "warn" : "bad"} />
            <Card label="الأصول" value={identity?.summary?.assets || 0} />
            <Card label="لديها قضايا" value={identity?.summary?.with_cases || 0} />
            <Card label="سجلات الشبكة الحالية" value={`${val(fresh?.files?.suricata_eve?.size_mb, "0")} MB`} />
          </section>

          <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
            <div className="mb-4 flex items-center justify-between gap-3">
              <h2 className="text-lg font-black">الأصول</h2>
              <span className="text-xs text-slate-500">{val(identity?.summary?.assets, "0")} أصل</span>
            </div>
            <div className="overflow-hidden rounded-2xl border border-white/10">
              <div className="grid grid-cols-[1.2fr_1fr_90px_90px_1.2fr] bg-white/[0.035] px-4 py-3 text-xs font-black text-slate-400">
                <div>الأصل</div>
                <div>المصدر</div>
                <div>الخطر</div>
                <div>تنبيهات</div>
                <div>آخر ظهور</div>
              </div>
              {assets.length === 0 ? (
                <div className="p-6 text-center text-sm text-slate-500">لا توجد أصول ظاهرة.</div>
              ) : (
                assets.slice(0, 12).map((x: AnyObj) => (
                  <div key={val(x.asset)} className="grid grid-cols-[1.2fr_1fr_90px_90px_1.2fr] border-t border-white/5 px-4 py-3 text-xs">
                    <div className="font-black text-cyan-100">{val(x.asset)}</div>
                    <div>{(x.sources || []).map(sourceLabel).join("، ") || "—"}</div>
                    <div className={num(x.risk_max) >= 75 ? "font-black text-rose-200" : "font-black"}>{val(x.risk_max, "0")}</div>
                    <div>{val(x.alert_groups, "0")}</div>
                    <div className="truncate text-slate-400">{fmtTime(x.latest_seen, locale)}</div>
                  </div>
                ))
              )}
            </div>
          </section>

          <section className="rounded-3xl border border-white/10 bg-white/[0.025] p-5">
            <h2 className="text-lg font-black">ملاحظات</h2>
            <div className="mt-3 flex flex-wrap gap-2">
              {(fresh?.warnings || []).length === 0 ? (
                <Pill tone="ok">لا توجد ملاحظات</Pill>
              ) : (
                (fresh?.warnings || []).map((_: string, i: number) => <Pill key={i} tone="warn">يحتاج متابعة</Pill>)
              )}
            </div>
          </section>
        </>
      ) : null}
    </main>
  );
}
