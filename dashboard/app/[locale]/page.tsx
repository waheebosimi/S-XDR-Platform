"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

type AnyObj = Record<string, any>;
function s(v:any,d="—"){ if(v===null||v===undefined||v==="") return d; if(Array.isArray(v)) return v.join(" + "); return String(v); }
function n(v:any){ const x=Number(v); return Number.isFinite(x)?Math.round(x):0; }
function fmt(v:any,locale="ar"){ try{ if(!v) return "—"; return new Intl.DateTimeFormat(locale==="ar"?"ar-SA":"en-US",{dateStyle:"short",timeStyle:"short"}).format(new Date(v)); }catch{return s(v);} }
function tone(score:any){ const x=n(score); return x>=85?"rose":x>=70?"amber":x>=40?"cyan":"emerald"; }
function actionLabel(v:any){ const m:AnyObj={"add_watchlist":"إضافة للمراقبة","collect_evidence":"جمع أدلة","isolate_endpoint":"عزل الأصل",run_full_scan:"فحص كامل"}; return m[s(v,"")]||s(v); }
function statusLabel(v:any){ const x=s(v,"").toLowerCase(); const m:AnyObj={"جاهز للتنفيذ_approval":"ينتظر اعتماد",approved:"معتمد","جاهز":"جاهز","تم التنفيذ":"تم التنفيذ",rejected:"مرفوض",rolled_back:"تم التراجع"}; return m[x]||s(v); }
function Pill({children,tone="slate"}:{children:React.ReactNode;tone?:string}){ const cls:AnyObj={rose:"border-rose-400/30 bg-rose-500/10 text-rose-100",amber:"border-amber-400/30 bg-amber-500/10 text-amber-100",cyan:"border-cyan-400/30 bg-cyan-500/10 text-cyan-100",emerald:"border-emerald-400/30 bg-emerald-500/10 text-emerald-100",violet:"border-violet-400/30 bg-violet-500/10 text-violet-100",slate:"border-white/10 bg-white/[0.04] text-slate-200"}; return <span className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-black ${cls[tone]||cls.slate}`}>{children}</span>; }
function Card({title,children,action}:{title:string;children:React.ReactNode;action?:React.ReactNode}){ return <section className="rounded-2xl border border-white/10 bg-[#080b17]/85 p-3 shadow-xl"><div className="mb-2 flex items-center justify-between gap-2"><h2 className="font-black text-slate-100">{title}</h2>{action}</div>{children}</section>; }
function Stat({label,value,tone:t="slate"}:{label:string;value:any;tone?:string}){ return <div className="rounded-2xl border border-white/10 bg-[#080b17]/85 p-3"><div className="text-xl font-black"><Pill tone={t}>{value}</Pill></div><div className="mt-1 text-[10px] text-slate-500">{label}</div></div>; }
function Progress({value}:{value:any}){ return <div className="h-1.5 overflow-hidden rounded-full bg-white/10"><div className="h-full bg-cyan-300/70" style={{width:`${Math.max(0,Math.min(100,n(value)))}%`}}/></div>; }

export default function HomeCommandCenter({ params }: { params: { locale: string } }) {
  const locale=params.locale==="en"?"en":"ar";
  const [data,setData]=useState<AnyObj>({loading:true});
  useEffect(()=>{let alive=true; fetch("/api/operations/snapshot?period=7d&limit=120",{cache:"no-store"}).then(r=>r.json()).then(snapshot=>{if(alive)setData({loading:false,snapshot});}).catch(e=>{if(alive)setData({loading:false,error:e.message});}); return()=>{alive=false};},[]);
  const snap=data.snapshot||{};
  const overview=snap.overview||{};
  const cases=snap.cases?.items||[];
  const alerts=snap.alerts?.items||[];
  const responses=snap.response?.items||[];
  const auto=snap.auto_responses||responses.filter((r:any)=>s(r.origin,"auto")==="auto");
  const topCase=useMemo(()=>[...cases].sort((a:any,b:any)=>n(b.risk_score)-n(a.risk_score))[0],[cases]);
  const highAlerts=useMemo(()=>alerts.filter((a:any)=>n(a.severity)>=7),[alerts]);
  const pending =useMemo(()=>responses.filter((r:any)=>!["تم التنفيذ","rejected","rolled_back"].includes(s(r.status,"").toLowerCase())),[responses]);
  const topAssets=(overview.top_assets||[]).filter((x:any)=>!x.is_system_component && x.entity_group!=="system_component");
  const wazuh=overview.alerts_summary?.wazuh_events||0;
  const suricata=overview.alerts_summary?.suricata_events||0;
  const maxAsset=Math.max(1,...topAssets.map((x:any)=>n(x.count)));

  if(data.loading) return <main className="p-4 text-slate-100"><div className="rounded-3xl border border-white/10 bg-[#080b17]/85 p-6 text-sm text-slate-400">جار تحميل snapshot سريع...</div></main>;

  return <main className="p-4 text-slate-100">
    <header className="mb-3 rounded-2xl border border-white/10 bg-[#080b17]/85 px-4 py-3"><div className="text-xs text-slate-500">الرئيسية</div><div className="mt-1 flex flex-wrap items-end justify-between gap-3"><div><h1 className="text-2xl font-black">S-XDR Command Center</h1><p className="mt-1 text-xs text-slate-500">تعتمد هذه الصفحة على /operations/snapshot فقط لتقليل التأخير ومنع البحث الفارغ.</p></div><div className="flex gap-2"><Link href={`/${locale}/alerts`} className="rounded-xl border border-cyan-400/30 px-3 py-2 text-xs text-cyan-100">التنبيهات</Link>{topCase?<Link href={`/${locale}/cases/${topCase.id}`} className="rounded-xl border border-rose-400/30 px-3 py-2 text-xs text-rose-100">أهم قضية</Link>:null}</div></div></header>
    <section className="mb-3 grid gap-2 md:grid-cols-5"><Stat label="القضايا" value={cases.length} tone="amber"/><Stat label="هجينة" value={cases.filter((c:any)=>c.is_hybrid).length} tone="violet"/><Stat label="تنبيهات عالية" value={highAlerts.length} tone="rose"/><Stat label="قرارات تنتظر" value={pending.length} tone="cyan"/><Stat label="Wazuh / Suricata" value={`${wazuh} / ${suricata}`} /></section>
    <section className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_380px]">
      <div className="space-y-3">
        <Card title="آخر الاستجابات التلقائية" action={<Link href={`/${locale}/response`} className="text-xs text-cyan-200">كل القرارات</Link>}>
          <div className="grid gap-2">{auto.length?auto.slice(0,5).map((r:any)=><Link key={r.id} href={`/${locale}/cases/${r.case_id}?tab=response`} className="rounded-2xl border border-white/10 bg-white/[0.03] p-3 hover:bg-white/[0.06]"><div className="flex flex-wrap items-center justify-between gap-2"><div className="font-black">{actionLabel(r.action)}</div><div className="flex gap-1"><Pill tone={s(r.status).includes("جاهز للتنفيذ")?"amber":s(r.status)==="تم التنفيذ"?"emerald":"cyan"}>{statusLabel(r.status)}</Pill><Pill tone={s(r.safety_level)==="guarded"?"amber":"emerald"}>{s(r.safety_level)}</Pill></div></div><div className="mt-1 text-xs text-slate-400">{s(r.asset)} · القضية {s(r.case_id)}</div><div className="mt-1 text-[11px] leading-5 text-slate-500">{s(r.automation_reason_ar||r.reason_ar)}</div></Link>):<div className="rounded-xl border border-white/10 p-4 text-sm text-slate-500">لا توجد استجابات تلقائية حالية.</div>}</div>
        </Card>
        <Card title="أهم القضايا الآن" action={<Link href={`/${locale}/cases`} className="text-xs text-cyan-200">كل القضايا</Link>}>
          <div className="overflow-hidden rounded-xl border border-white/10"><table className="w-full text-right text-xs"><thead className="bg-white/[0.04] text-slate-400"><tr><th className="px-3 py-2">القضية</th><th>الأصل</th><th>الخطر</th><th>الجاهزية</th><th>القرار التالي</th></tr></thead><tbody>{cases.slice(0,5).map((c:any)=><tr key={c.id} onClick={()=>location.href=`/${locale}/cases/${c.id}`} className="cursor-pointer border-t border-white/10 hover:bg-white/[0.03]"><td className="px-3 py-2"><div className="font-black">{s(c.title_ar)}</div><div className="mt-0.5 text-[10px] text-slate-500">{s(c.effective_sources)}</div></td><td>{s(c.asset)}</td><td><Pill tone={tone(c.risk_score)}>{n(c.risk_score)}</Pill></td><td className="min-w-[120px]"><Progress value={c.readiness_score}/><span className="text-[10px] text-slate-500">{n(c.readiness_score)}%</span></td><td className="max-w-[320px] truncate text-slate-400">{s(c.next_best_action_ar)}</td></tr>)}</tbody></table></div>
        </Card>
      </div>
      <aside className="space-y-3"><Card title="Wazuh / Suricata"><div className="space-y-3 text-xs"><div><div className="mb-1 flex justify-between"><span>Wazuh</span><span>{wazuh}</span></div><Progress value={(wazuh/Math.max(1,wazuh+suricata))*100}/></div><div><div className="mb-1 flex justify-between"><span>Suricata</span><span>{suricata}</span></div><Progress value={(suricata/Math.max(1,wazuh+suricata))*100}/></div></div></Card><Card title="أعلى الأصول"><div className="space-y-2">{topAssets.slice(0,6).map((a:any)=>{const value=s(a.asset_display||a.value||a.asset,"unknown"); return <Link key={value} href={`/${locale}/endpoints/${encodeURIComponent(value)}`} className="block rounded-xl border border-white/10 p-2 hover:bg-white/[0.04]"><div className="flex justify-between text-xs"><span className="font-bold">{value}</span><span>{n(a.count)}</span></div><div className="mt-1"><Progress value={(n(a.count)/maxAsset)*100}/></div></Link>})}</div></Card><Card title="تنبيهات عالية"><div className="grid gap-2">{highAlerts.slice(0,4).map((a:any)=><Link key={a.id} href={`/${locale}/alerts?focus=${encodeURIComponent(s(a.id,""))}`} className="rounded-xl border border-white/10 p-2 hover:bg-white/[0.04]"><div className="flex justify-between gap-2"><span className="text-xs font-black">{s(a.title_ar)}</span><Pill tone={tone(a.severity)}>{n(a.severity)}</Pill></div><div className="mt-1 text-[10px] text-slate-500">{s(a.asset_display||a.asset)} · {s(a.source).toUpperCase()} · {fmt(a.last_seen, locale)}</div></Link>)}</div></Card></aside>
    </section>
  </main>;
}
