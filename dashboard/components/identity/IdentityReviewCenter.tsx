"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

type ReviewItem = {
  ip?: string;
  classification?: string;
  candidate?: string | null;
  confidence?: number;
  reason_ar?: string;
  action_hint_ar?: string;
  events?: number;
  sample_title?: string;
  sample_source?: string;
  sample_time?: string | null;
};

type IpHistory = {
  ip?: string;
  ip_kind?: string;
  count?: number;
  first_seen?: string | null;
  last_seen?: string | null;
  sources?: string[];
  source_override?: boolean;
};

type Profile = {
  agent?: string;
  agent_id?: string;
  fingerprint?: string;
  hostnames?: string[];
  known_ips?: string[];
  ip_history?: IpHistory[];
  last_seen?: string | null;
  confidence?: number;
  needs_review?: boolean;
  manual_override?: boolean;
  sources?: string[];
};

type ReviewPayload = {
  items?: ReviewItem[];
  profiles?: Profile[];
  total?: number;
  needs_review?: number;
  known_agents?: number;
  known_ip_mappings?: number;
};

type AssetPayload = {
  items?: Array<{ agent?: string; ips?: string[]; hostnames?: string[]; notes?: string }>;
  profiles?: Profile[];
};

type SortKey = "events" | "confidence" | "ip" | "candidate" | "sample_time";
type SortDir = "asc" | "desc";
type FilterKey = "all" | "internal" | "external" | "ignored";

const nf = new Intl.NumberFormat("ar");

function text(value: unknown, fallback = "—") {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

function n(value: unknown) {
  const num = Number(value || 0);
  return Number.isFinite(num) ? nf.format(num) : "0";
}

function formatDate(locale: string, value?: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(locale || "ar", {
    dateStyle: "short",
    timeStyle: "short",
  }).format(date);
}

function classLabel(value?: string) {
  const v = String(value || "").toLowerCase();
  if (v.includes("candidate")) return "داخلي يحتاج مراجعة";
  if (v.includes("external")) return "خارجي";
  if (v.includes("multicast")) return "Multicast";
  if (v.includes("broadcast")) return "Broadcast";
  if (v.includes("loopback")) return "Loopback";
  return value || "غير مصنف";
}

function tone(value?: string) {
  const v = String(value || "").toLowerCase();
  if (v.includes("candidate")) return "border-amber-400/25 bg-amber-500/10 text-amber-100";
  if (v.includes("external")) return "border-sky-400/20 bg-sky-500/10 text-sky-100";
  if (v.includes("multicast") || v.includes("broadcast")) return "border-slate-400/20 bg-slate-500/10 text-slate-300";
  return "border-white/10 bg-white/5 text-slate-200";
}

function confidenceTone(value?: number) {
  const v = Number(value || 0);
  if (v >= 80) return "border-emerald-400/25 bg-emerald-500/10 text-emerald-100";
  if (v >= 50) return "border-cyan-400/20 bg-cyan-500/10 text-cyan-100";
  if (v > 0) return "border-amber-400/25 bg-amber-500/10 text-amber-100";
  return "border-white/10 bg-white/5 text-slate-300";
}

function Pill({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-bold ${className}`}>{children}</span>;
}

function Empty({ text: label }: { text: string }) {
  return <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-6 text-center text-sm text-slate-500">{label}</div>;
}

export default function IdentityReviewCenter({ locale }: { locale: string }) {
  const [payload, setPayload] = useState<ReviewPayload | null>(null);
  const [assets, setAssets] = useState<AssetPayload | null>(null);
  const [selected, setSelected] = useState<ReviewItem | null>(null);
  const [filter, setFilter] = useState<FilterKey>("all");
  const [sortKey, setSortKey] = useState<SortKey>("events");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [query, setQuery] = useState("");
  const [targets, setTargets] = useState<Record<string, string>>({});
  const [busyIp, setBusyIp] = useState<string | null>(null);
  const [message, setMessage] = useState<string>("");
  const [ignored, setIgnored] = useState<string[]>([]);

  async function load() {
    setMessage("");
    const [reviewRes, assetsRes] = await Promise.all([
      fetch("/api/identity/review", { cache: "no-store" }),
      fetch("/api/identity/assets", { cache: "no-store" }),
    ]);
    const reviewJson = await reviewRes.json().catch(() => ({}));
    const assetsJson = await assetsRes.json().catch(() => ({}));
    setPayload(reviewJson);
    setAssets(assetsJson);
  }

  useEffect(() => {
    try {
      const raw = localStorage.getItem("sxdr.identity.ignored_ips");
      if (raw) setIgnored(JSON.parse(raw));
    } catch {}
    load().catch((error) => setMessage(error instanceof Error ? error.message : String(error)));
  }, []);

  const profiles = useMemo(() => {
    const byAgent = new Map<string, Profile>();
    for (const p of payload?.profiles || []) {
      if (p.agent) byAgent.set(p.agent, p);
    }
    for (const p of assets?.profiles || []) {
      if (p.agent && !byAgent.has(p.agent)) byAgent.set(p.agent, p);
    }
    return Array.from(byAgent.values()).sort((a, b) => text(a.agent).localeCompare(text(b.agent)));
  }, [payload, assets]);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    let rows = payload?.items || [];

    rows = rows.filter((item) => {
      const ip = text(item.ip, "");
      const isIgnored = ignored.includes(ip);
      if (filter === "ignored") return isIgnored;
      if (isIgnored) return false;
      if (filter === "internal" && !String(item.classification || "").includes("candidate")) return false;
      if (filter === "external" && !String(item.classification || "").includes("external")) return false;
      if (!q) return true;
      return [item.ip, item.candidate, item.sample_title, item.sample_source, item.reason_ar]
        .map((x) => String(x || "").toLowerCase())
        .some((x) => x.includes(q));
    });

    rows = [...rows].sort((a, b) => {
      const dir = sortDir === "desc" ? -1 : 1;
      if (sortKey === "events" || sortKey === "confidence") {
        return ((Number(a[sortKey] || 0) - Number(b[sortKey] || 0)) * dir);
      }
      return text(a[sortKey], "").localeCompare(text(b[sortKey], "")) * dir;
    });

    return rows;
  }, [payload, filter, ignored, query, sortDir, sortKey]);

  function chooseSort(key: SortKey) {
    if (sortKey === key) setSortDir((d) => (d === "desc" ? "asc" : "desc"));
    else {
      setSortKey(key);
      setSortDir(key === "ip" || key === "candidate" ? "asc" : "desc");
    }
  }

  function ignoreIp(ip?: string) {
    if (!ip) return;
    const next = Array.from(new Set([...ignored, ip]));
    setIgnored(next);
    localStorage.setItem("sxdr.identity.ignored_ips", JSON.stringify(next));
    if (selected?.ip === ip) setSelected(null);
  }

  function restoreIp(ip?: string) {
    if (!ip) return;
    const next = ignored.filter((x) => x !== ip);
    setIgnored(next);
    localStorage.setItem("sxdr.identity.ignored_ips", JSON.stringify(next));
  }

  async function linkIp(item: ReviewItem, mode: "agent" | "self") {
    const ip = text(item.ip, "");
    if (!ip) return;

    const chosen = mode === "self" ? ip : (targets[ip] || item.candidate || profiles[0]?.agent || "");
    if (!chosen) {
      setMessage("اختر الأصل قبل الربط.");
      return;
    }

    setBusyIp(ip);
    setMessage("");
    try {
      let res: Response;
      if (mode === "self") {
        res = await fetch("/api/identity/assets", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            agent: ip,
            ips: [ip],
            hostnames: [ip],
            notes: "اعتُبر هذا العنوان أصلًا مستقلًا من مركز مراجعة الهوية.",
            actor: "admin",
          }),
        });
      } else {
        res = await fetch(`/api/identity/assets/${encodeURIComponent(chosen)}/ips`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ip,
            actor: "admin",
            notes: `ربط ${ip} بالأصل ${chosen} من مركز مراجعة الهوية.`,
          }),
        });
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok || data?.ok === false) throw new Error(data?.detail || data?.error || "قيد التحقق الربط");
      setMessage(mode === "self" ? `تم اعتماد ${ip} كأصل مستقل.` : `تم ربط ${ip} بالأصل ${chosen}.`);
      await load();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : String(error));
    } finally {
      setBusyIp(null);
    }
  }

  const selectedProfile = useMemo(() => {
    if (!selected) return null;
    const candidate = targets[text(selected.ip, "")] || selected.candidate || "";
    return profiles.find((p) => p.agent === candidate) || null;
  }, [profiles, selected, targets]);

  return (
    <div className="min-h-screen bg-[#060913] px-5 py-5 text-slate-100" dir="rtl">
      <div className="mx-auto max-w-[1500px] space-y-4">
        <header className="flex flex-wrap items-end justify-between gap-3 border-b border-white/10 pb-4">
          <div>
            <div className="mb-2 text-xs text-slate-500">
              <Link href={`/${locale}`} className="hover:text-cyan-100">الرئيسية</Link>
              <span className="mx-2">/</span>
              <span>مراجعة الهوية</span>
            </div>
            <h1 className="text-2xl font-black tracking-tight">مركز مراجعة الهوية</h1>
            <p className="mt-1 max-w-3xl text-sm leading-6 text-slate-400">
              اربط العناوين الداخلية بالأصول الصحيحة قبل اعتماد القضايا الهجينة أو تنفيذ الاستجابة.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <Pill className="border-cyan-400/20 bg-cyan-500/10 text-cyan-100">أصول معروفة {n(payload?.known_agents || profiles.length)}</Pill>
            <Pill className="border-amber-400/25 bg-amber-500/10 text-amber-100">تحتاج مراجعة {n(payload?.needs_review)}</Pill>
            <Pill className="border-white/10 bg-white/5 text-slate-300">خرائط IP {n(payload?.known_ip_mappings)}</Pill>
          </div>
        </header>

        {message ? <div className="rounded-2xl border border-cyan-400/20 bg-cyan-500/10 px-4 py-3 text-sm text-cyan-100">{message}</div> : null}

        <section className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
          <main className="rounded-3xl border border-white/10 bg-[#0a1020]/95 shadow-2xl shadow-black/30">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 px-4 py-3">
              <div className="flex flex-wrap gap-2">
                <FilterButton active={filter === "all"} onClick={() => setFilter("all")}>الكل</FilterButton>
                <FilterButton active={filter === "internal"} onClick={() => setFilter("internal")}>داخلي يحتاج ربط</FilterButton>
                <FilterButton active={filter === "external"} onClick={() => setFilter("external")}>خارجي</FilterButton>
                <FilterButton active={filter === "ignored"} onClick={() => setFilter("ignored")}>مخفي محليًا</FilterButton>
              </div>
              <div className="flex items-center gap-2">
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="بحث IP / أصل / عنوان"
                  className="h-9 w-64 rounded-2xl border border-white/10 bg-black/20 px-3 text-xs outline-none ring-cyan-400/20 placeholder:text-slate-600 focus:ring-2"
                />
                <button onClick={() => load()} className="h-9 rounded-2xl border border-white/10 bg-white/5 px-3 text-xs font-bold text-slate-200 hover:bg-white/10">تحديث</button>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full min-w-[980px] text-right text-xs">
                <thead className="bg-white/[0.04] text-slate-400">
                  <tr>
                    <Th label="IP" k="ip" sortKey={sortKey} sortDir={sortDir} onSort={chooseSort} />
                    <Th label="التصنيف" k="confidence" sortKey={sortKey} sortDir={sortDir} onSort={chooseSort} />
                    <Th label="المرشح" k="candidate" sortKey={sortKey} sortDir={sortDir} onSort={chooseSort} />
                    <Th label="الأحداث" k="events" sortKey={sortKey} sortDir={sortDir} onSort={chooseSort} />
                    <Th label="آخر عينة" k="sample_time" sortKey={sortKey} sortDir={sortDir} onSort={chooseSort} />
                    <th className="px-3 py-2">الإجراء</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => {
                    const ip = text(item.ip, "");
                    const target = targets[ip] || item.candidate || profiles[0]?.agent || "";
                    const isIgnored = ignored.includes(ip);
                    return (
                      <tr
                        key={ip}
                        onClick={() => setSelected(item)}
                        className={`cursor-pointer border-t border-white/10 hover:bg-white/[0.04] ${selected?.ip === ip ? "bg-cyan-500/10" : ""}`}
                      >
                        <td className="px-3 py-2 font-black text-slate-100">{ip}</td>
                        <td className="px-3 py-2">
                          <div className="flex flex-wrap gap-1">
                            <Pill className={tone(item.classification)}>{classLabel(item.classification)}</Pill>
                            <Pill className={confidenceTone(item.confidence)}>ثقة {n(item.confidence)}%</Pill>
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          <select
                            value={target}
                            onClick={(e) => e.stopPropagation()}
                            onChange={(e) => setTargets((prev) => ({ ...prev, [ip]: e.target.value }))}
                            className="h-8 min-w-40 rounded-xl border border-white/10 bg-[#080d1a] px-2 text-xs text-slate-100 outline-none"
                          >
                            {profiles.map((p) => <option key={p.agent} value={p.agent}>{p.agent}</option>)}
                          </select>
                          {item.candidate ? <div className="mt-1 text-[10px] text-slate-500">اقتراح: {item.candidate}</div> : null}
                        </td>
                        <td className="px-3 py-2 font-bold">{n(item.events)}</td>
                        <td className="px-3 py-2 text-slate-500">
                          <div>{formatDate(locale, item.sample_time)}</div>
                          <div className="mt-1 truncate text-[10px] text-slate-600">{text(item.sample_title)}</div>
                        </td>
                        <td className="px-3 py-2">
                          <div className="flex flex-wrap gap-1" onClick={(e) => e.stopPropagation()}>
                            <button
                              disabled={busyIp === ip || !target}
                              onClick={() => linkIp(item, "agent")}
                              className="rounded-xl border border-cyan-400/20 bg-cyan-500/10 px-2 py-1 font-bold text-cyan-100 disabled:opacity-40"
                            >
                              ربط
                            </button>
                            <button
                              disabled={busyIp === ip}
                              onClick={() => linkIp(item, "self")}
                              className="rounded-xl border border-white/10 bg-white/5 px-2 py-1 font-bold text-slate-200 disabled:opacity-40"
                            >
                              أصل مستقل
                            </button>
                            {isIgnored ? (
                              <button onClick={() => restoreIp(ip)} className="rounded-xl border border-emerald-400/20 bg-emerald-500/10 px-2 py-1 font-bold text-emerald-100">إظهار</button>
                            ) : (
                              <button onClick={() => ignoreIp(ip)} className="rounded-xl border border-white/10 bg-white/5 px-2 py-1 font-bold text-slate-400">إخفاء</button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {!items.length ? <div className="p-4"><Empty text="لا توجد عناوين مطابقة للفلتر الحالي." /></div> : null}
          </main>

          <aside className="space-y-4">
            <Panel title="تفاصيل العنوان">
              {selected ? (
                <div className="space-y-3 text-xs">
                  <div className="flex flex-wrap gap-2">
                    <Pill className={tone(selected.classification)}>{classLabel(selected.classification)}</Pill>
                    <Pill className={confidenceTone(selected.confidence)}>ثقة {n(selected.confidence)}%</Pill>
                  </div>
                  <div className="text-xl font-black text-slate-100">{selected.ip}</div>
                  <div className="leading-6 text-slate-400">{text(selected.reason_ar)}</div>
                  <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-3">
                    <div className="text-slate-500">آخر عينة</div>
                    <div className="mt-1 font-bold text-slate-200">{text(selected.sample_title)}</div>
                    <div className="mt-1 text-slate-500">{text(selected.sample_source)} · {formatDate(locale, selected.sample_time)}</div>
                  </div>
                  <div className="leading-6 text-amber-100/90">{text(selected.action_hint_ar)}</div>
                </div>
              ) : (
                <Empty text="اختر عنوانًا من الجدول لعرض التفاصيل." />
              )}
            </Panel>

            <Panel title="الأصل المرشح">
              {selectedProfile ? (
                <div className="space-y-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <Link href={`/${locale}/endpoints/${encodeURIComponent(text(selectedProfile.agent, ""))}`} className="text-lg font-black text-cyan-100 hover:underline">{selectedProfile.agent}</Link>
                    <Pill className={confidenceTone(selectedProfile.confidence)}>ثقة {n(selectedProfile.confidence)}%</Pill>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <MiniStat label="البصمة" value={selectedProfile.fingerprint || "—"} />
                    <MiniStat label="آخر ظهور" value={formatDate(locale, selectedProfile.last_seen)} />
                  </div>
                  <div>
                    <div className="mb-2 text-slate-500">العناوين المعروفة</div>
                    <div className="flex flex-wrap gap-1">
                      {(selectedProfile.known_ips || []).map((ip) => <Pill key={ip}>{ip}</Pill>)}
                    </div>
                  </div>
                </div>
              ) : (
                <Empty text="اختر عنوانًا له أصل مرشح." />
              )}
            </Panel>

            <Panel title="الأصول المعروفة">
              <div className="max-h-[360px] space-y-2 overflow-auto pr-1">
                {profiles.map((p) => (
                  <Link key={p.agent} href={`/${locale}/endpoints/${encodeURIComponent(text(p.agent, ""))}`} className="block rounded-2xl border border-white/10 bg-white/[0.03] p-3 hover:bg-white/[0.06]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-black text-slate-100">{p.agent}</span>
                      <span className="text-[11px] text-slate-500">{n(p.known_ips?.length)} IP</span>
                    </div>
                    <div className="mt-1 truncate text-[11px] text-slate-500">{p.fingerprint}</div>
                  </Link>
                ))}
              </div>
            </Panel>
          </aside>
        </section>
      </div>
    </div>
  );
}

function FilterButton({ children, active, onClick }: { children: React.ReactNode; active: boolean; onClick: () => void }) {
  return (
    <button onClick={onClick} className={`rounded-2xl border px-3 py-1.5 text-xs font-bold ${active ? "border-cyan-400/40 bg-cyan-500/15 text-cyan-100" : "border-white/10 bg-white/5 text-slate-400 hover:text-slate-100"}`}>
      {children}
    </button>
  );
}

function Th({ label, k, sortKey, sortDir, onSort }: { label: string; k: SortKey; sortKey: SortKey; sortDir: SortDir; onSort: (key: SortKey) => void }) {
  const active = sortKey === k;
  return (
    <th className="px-3 py-2">
      <button onClick={() => onSort(k)} className={`inline-flex items-center gap-1 font-bold ${active ? "text-cyan-100" : "text-slate-400 hover:text-slate-100"}`}>
        {label}
        {active ? <span>{sortDir === "desc" ? "↓" : "↑"}</span> : null}
      </button>
    </th>
  );
}

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-3xl border border-white/10 bg-[#0a1020]/95 p-4 shadow-2xl shadow-black/20">
      <div className="mb-3 text-sm font-black text-slate-100">{title}</div>
      {children}
    </section>
  );
}

function MiniStat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-3">
      <div className="text-[10px] text-slate-500">{label}</div>
      <div className="mt-1 truncate text-xs font-bold text-slate-200">{value}</div>
    </div>
  );
}
