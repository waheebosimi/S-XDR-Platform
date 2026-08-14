from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import hashlib
import ipaddress
import json
import os


def _history_dirs() -> List[Path]:
    return [
        Path(os.getenv('SXDR_ALERT_HISTORY_DIR', '/app/data/alert_history')),
        Path('app/data/alert_history'),
        Path('data/alert_history'),
    ]


def _env_ip_set(name: str) -> set[str]:
    return {x.strip() for x in os.getenv(name, '').split(',') if x.strip()}


def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        with path.open('r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        out.append(obj)
                except Exception:
                    continue
    except Exception:
        pass
    return out


def load_history(days: int = 7, limit: int = 20000) -> List[Dict[str, Any]]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, days))
    rows: List[Dict[str, Any]] = []
    for base in _history_dirs():
        if not base.exists():
            continue
        for fp in sorted(base.glob('alerts-*.jsonl')):
            try:
                day = datetime.fromisoformat(fp.stem.replace('alerts-', '')).replace(tzinfo=timezone.utc)
                if day.date() < cutoff.date():
                    continue
            except Exception:
                pass
            rows.extend(_read_jsonl(fp))
            if len(rows) >= limit:
                return rows[-limit:]
    return rows[-limit:]


def s(v: Any, default: str = '') -> str:
    if v is None or v == '':
        return default
    return str(v)


def n(v: Any) -> int:
    try:
        return int(float(v))
    except Exception:
        return 0


def _lower(v: Any) -> str:
    return s(v).lower()


def event_time(r: Dict[str, Any]) -> str:
    return s(r.get('timestamp') or r.get('@timestamp') or r.get('time') or r.get('created_at'))


def source(r: Dict[str, Any]) -> str:
    return _lower(r.get('source') or r.get('provider') or r.get('event_source') or 'unknown')


def rule(r: Dict[str, Any]) -> str:
    return s(r.get('original_rule') or r.get('rule') or r.get('rule_name') or r.get('signature') or r.get('title') or r.get('title_ar') or r.get('event_type') or 'Unknown')


def title_ar(r: Dict[str, Any]) -> str:
    t = s(r.get('title_ar') or r.get('arabic_title'))
    if t:
        return t
    src = source(r)
    ev = _lower(r.get('event_type'))
    ru = rule(r).lower()
    if src == 'suricata':
        if ev == 'dns':
            return 'حدث DNS من Suricata'
        if 'icmp' in ru:
            return 'تنبيه ICMP من Suricata'
        if 'http' in ru:
            return 'تنبيه HTTP من Suricata'
        return 'تنبيه شبكي من Suricata'
    if 'promiscuous' in ru:
        return 'وضع التقاط الشبكة مفعل على الجهاز'
    if 'rootcheck' in ru or 'rootkit' in ru:
        return 'مؤشر شذوذ عميق على الجهاز'
    if 'login session opened' in ru:
        return 'فتح جلسة دخول على الجهاز'
    if 'login session closed' in ru:
        return 'إغلاق جلسة دخول على الجهاز'
    return 'تنبيه من Wazuh' if src == 'wazuh' else rule(r)


def record_class(r: Dict[str, Any]) -> str:
    rc = _lower(r.get('record_class') or r.get('type'))
    ev = _lower(r.get('event_type'))
    if rc:
        return rc
    if source(r) == 'suricata' and ev in {'dns', 'flow', 'tls', 'http'}:
        return 'network_telemetry'
    if source(r) == 'suricata':
        return 'security_alert'
    if source(r) == 'wazuh':
        return 'host_alert' if n(r.get('severity')) >= 5 else 'host_event'
    return 'unknown'


def is_telemetry(r: Dict[str, Any]) -> bool:
    return record_class(r) == 'network_telemetry' or _lower(r.get('event_type')) in {'dns', 'flow', 'tls'}


def is_security(r: Dict[str, Any]) -> bool:
    if is_telemetry(r):
        return False
    return n(r.get('severity')) >= 5 or 'alert' in record_class(r)


def _ip_keys(r: Dict[str, Any]) -> List[str]:
    vals = []
    for k in ('src_ip', 'dest_ip', 'ip', 'source_ip', 'destination_ip'):
        if r.get(k):
            vals.append(str(r.get(k)))
    return vals


def _guess_asset_raw(r: Dict[str, Any]) -> str:
    return s(r.get('asset') or r.get('canonical_asset') or r.get('agent') or r.get('agent_name') or r.get('host') or r.get('target') or r.get('hostname') or r.get('dest_ip') or r.get('src_ip') or 'unknown')


def _identity_profiles(rows: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    # Build a lightweight identity view from explicit fields and known manual patterns.
    profiles: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        a = _guess_asset_raw(r)
        if not a or a == 'unknown':
            continue
        p = profiles.setdefault(a, {'asset': a, 'known_ips': set(), 'hostnames': set(), 'sources': set(), 'events': 0})
        p['events'] += 1
        p['sources'].add(source(r))
        if r.get('hostname'):
            p['hostnames'].add(str(r.get('hostname')))
        if r.get('agent'):
            p['hostnames'].add(str(r.get('agent')))
        for ip in _ip_keys(r):
            try:
                obj = ipaddress.ip_address(ip)
                if obj.is_private or obj.is_loopback:
                    p['known_ips'].add(ip)
            except Exception:
                pass

    # Optional local-lab mapping where Wazuh reports loopback and Suricata sees a sensor LAN IP.
    if 'my-computer' in profiles:
        profiles['my-computer']['known_ips'].update({'127.0.0.1'} | _env_ip_set('SXDR_DEMO_MY_COMPUTER_IPS'))
    if 'qqq' in profiles:
        profiles['qqq']['known_ips'].update(_env_ip_set('SXDR_DEMO_QQQ_IPS'))

    return profiles


def canonical_asset(r: Dict[str, Any], profiles: Optional[Dict[str, Dict[str, Any]]] = None) -> str:
    raw = _guess_asset_raw(r)
    if raw and raw not in {'unknown', '-'}:
        # Prefer named assets over raw IPs.
        try:
            ipaddress.ip_address(raw)
        except Exception:
            return raw
    ips = set(_ip_keys(r))
    profiles = profiles or {}
    for name, p in profiles.items():
        if ips.intersection(set(p.get('known_ips', set()))):
            return name
    # Lab fallback: merge configured sensor IPs only when no better identity exists.
    if '127.0.0.1' in ips or ips.intersection(_env_ip_set('SXDR_DEMO_MY_COMPUTER_IPS')):
        return 'my-computer'
    if ips.intersection(_env_ip_set('SXDR_DEMO_QQQ_IPS')):
        return 'qqq'
    return raw or 'unknown'


def canonical_alerts(days: int = 7, include_telemetry: bool = False, limit: int = 500) -> Dict[str, Any]:
    rows = load_history(days=days)
    profiles = _identity_profiles(rows)
    groups: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        if not include_telemetry and is_telemetry(r):
            continue
        asset = canonical_asset(r, profiles)
        ru = rule(r)
        src = source(r)
        key = '|'.join([asset, src, ru, record_class(r)])
        g = groups.setdefault(key, {
            'id': hashlib.sha1(key.encode()).hexdigest()[:16],
            'asset': asset,
            'target': asset,
            'source': src,
            'title_ar': title_ar(r),
            'original_rule': ru if ru != 'Unknown' else '',
            'rule': ru,
            'record_class': record_class(r),
            'severity': 0,
            'count': 0,
            'event_count': 0,
            'last_seen': '',
            'samples': [],
            'src_ips': set(),
            'dest_ips': set(),
        })
        sev = n(r.get('severity'))
        g['severity'] = max(n(g.get('severity')), sev)
        g['count'] += 1
        g['event_count'] += 1
        ts = event_time(r)
        if ts and ts > s(g.get('last_seen')):
            g['last_seen'] = ts
        if len(g['samples']) < 5:
            g['samples'].append({
                'timestamp': ts,
                'source': src,
                'title_ar': title_ar(r),
                'rule': ru,
                'src_ip': r.get('src_ip'),
                'dest_ip': r.get('dest_ip'),
                'record_class': record_class(r),
            })
        if r.get('src_ip'):
            g['src_ips'].add(str(r.get('src_ip')))
        if r.get('dest_ip'):
            g['dest_ips'].add(str(r.get('dest_ip')))

    out = list(groups.values())
    for g in out:
        g['src_ips'] = sorted(g['src_ips'])[:8]
        g['dest_ips'] = sorted(g['dest_ips'])[:8]
        g['is_hybrid'] = False
    by_asset = defaultdict(set)
    for g in out:
        by_asset[g['asset']].add(g['source'])
    for g in out:
        if {'wazuh', 'suricata'}.issubset(by_asset[g['asset']]):
            g['is_hybrid'] = True
            g['classification'] = ['hybrid', 'case'] if n(g.get('severity')) >= 7 else ['hybrid']
        else:
            g['classification'] = ['network'] if g['source'] == 'suricata' else ['host']
    out.sort(key=lambda x: (n(x.get('severity')), n(x.get('count'))), reverse=True)
    summary = {
        'events': sum(g['count'] for g in out),
        'groups': len(out),
        'critical_or_high': sum(g['count'] for g in out if n(g.get('severity')) >= 7),
        'wazuh_events': sum(g['count'] for g in out if g['source'] == 'wazuh'),
        'suricata_events': sum(g['count'] for g in out if g['source'] == 'suricata'),
        'hybrid_groups': sum(1 for g in out if g.get('is_hybrid')),
        'host_groups': sum(1 for g in out if g['source'] == 'wazuh'),
        'network_groups': sum(1 for g in out if g['source'] == 'suricata'),
    }
    return {'type': 'operations_alerts', 'items': out[:limit], 'groups': out[:limit], 'summary': summary, 'total': len(out)}


def evaluate_rules(asset: Optional[str] = None, days: int = 7) -> Dict[str, Any]:
    rows = load_history(days=days)
    profiles = _identity_profiles(rows)
    if asset:
        rows = [r for r in rows if canonical_asset(r, profiles).lower() == asset.lower()]
    rows = [r for r in rows if not is_telemetry(r)]
    by_asset: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_asset[canonical_asset(r, profiles)].append(r)
    matches: List[Dict[str, Any]] = []
    for a, items in by_asset.items():
        wazuh = [r for r in items if source(r) == 'wazuh']
        suri = [r for r in items if source(r) == 'suricata']
        high_host = [r for r in wazuh if n(r.get('severity')) >= 7 or any(x in rule(r).lower() for x in ['rootcheck','rootkit','promiscuous','apparmor'])]
        net_alerts = [r for r in suri if is_security(r)]
        if high_host and net_alerts:
            matches.append({'id':'hybrid-compromise-candidate','title_ar':'اشتباه اختراق هجين على الأصل','severity':8,'asset':a,'confidence':90,'reason_ar':'توجد مؤشرات قوية على الجهاز مع نشاط شبكة منسوب لنفس الأصل؛ هذا يرفع ثقة التحقيق ويحوّل الحالة إلى XDR Hybrid.','recommended_action_ar':'اعتمد القضية كتحقيق هجين، اجمع أدلة إضافية، ثم قرر المراقبة أو العزل حسب سياسة المؤسسة.','evidence_count':len(high_host)+len(net_alerts),'sources':['suricata','wazuh'],'playbook_hint':'hybrid_compromise_triage'})
        if wazuh and suri:
            matches.append({'id':'blind-spot-network-activity','title_ar':'فقدان رؤية Wazuh مع استمرار نشاط الشبكة','severity':7,'asset':a,'confidence':72,'reason_ar':'توجد مؤشرات جهاز مع استمرار نشاط الشبكة؛ يجب عدم اعتبار غياب بعض تنبيهات الجهاز دليل سلامة.','recommended_action_ar':'تحقق من اتصال الوكيل وقارن الانقطاع مع نشاط الشبكة من Suricata.','evidence_count':len(wazuh)+len(suri),'sources':['suricata','wazuh'],'playbook_hint':'agent_visibility_restore'})
        if len(net_alerts) >= 10:
            matches.append({'id':'network-alert-burst','title_ar':'تكرار مرتفع لتنبيهات شبكة على الأصل','severity':6,'asset':a,'confidence':65,'reason_ar':'توجد كمية مرتفعة من تنبيهات الشبكة المنسوبة للأصل خلال نافذة التحليل.','recommended_action_ar':'راجع أكثر المصادر الخارجية تكرارًا وقرر هل هي اختبار أو نشاط مشبوه.','evidence_count':len(net_alerts),'sources':['suricata'],'playbook_hint':'network_activity_triage'})
    return {'type':'rules_evaluation','asset':asset,'total_records':len(rows),'matches':matches,'summary':{'assets':len(by_asset),'matches':len(matches),'top_assets':[{'value':k,'count':len(v)} for k,v in sorted(by_asset.items(), key=lambda kv: len(kv[1]), reverse=True)[:10]]}}


def build_cases(days: int = 7, limit: int = 100) -> Dict[str, Any]:
    alerts = canonical_alerts(days=days, include_telemetry=False, limit=10000)['items']
    eval_all = evaluate_rules(asset=None, days=days)
    matches_by_asset: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for m in eval_all['matches']:
        matches_by_asset[m['asset']].append(m)
    cases: List[Dict[str, Any]] = []
    for asset, matches in matches_by_asset.items():
        top = sorted(matches, key=lambda m: (n(m.get('severity')), n(m.get('confidence'))), reverse=True)[0]
        asset_alerts = [g for g in alerts if g.get('asset') == asset]
        sources = sorted(set(sum([m.get('sources', []) for m in matches], [])))
        cid = hashlib.sha1(f'{asset}|{top["id"]}'.encode()).hexdigest()[:20]
        cases.append({'id':cid,'title_ar':top['title_ar'],'status':'in_review','asset':asset,'risk_score':min(100, n(top.get('severity'))*10 + n(top.get('confidence'))//10),'is_hybrid': {'wazuh','suricata'}.issubset(set(sources)),'effective_sources':sources,'readiness_score':100 if {'wazuh','suricata'}.issubset(set(sources)) else 70,'host_groups':sum(1 for g in asset_alerts if g.get('source')=='wazuh'),'network_groups':sum(1 for g in asset_alerts if g.get('source')=='suricata'),'evidence_count':sum(n(g.get('count')) for g in asset_alerts),'updated_at':max([s(g.get('last_seen')) for g in asset_alerts] or ['']),'next_best_action_ar':top.get('recommended_action_ar'),'rule_matches':matches[:5]})
    cases.sort(key=lambda c: (n(c.get('risk_score')), s(c.get('updated_at'))), reverse=True)
    return {'generated_at': datetime.now(timezone.utc).isoformat(), 'items': cases[:limit], 'total': len(cases)}


def case_detail(case_id: str) -> Dict[str, Any]:
    cases = build_cases(limit=500)['items']
    case = next((c for c in cases if c['id'] == case_id), None)
    if not case:
        return {}
    alerts = [a for a in canonical_alerts(include_telemetry=False, limit=10000)['items'] if a.get('asset') == case.get('asset')]
    return {'case': case, 'effective_case': case, 'story': {'summary_ar': f"{case['title_ar']} على {case['asset']} اعتمادًا على أدلة من {', '.join(case.get('effective_sources', []))}."}, 'host_evidence': [a for a in alerts if a.get('source') == 'wazuh'], 'network_evidence': [a for a in alerts if a.get('source') == 'suricata'], 'timeline': sorted(alerts, key=lambda a: s(a.get('last_seen')), reverse=True)[:50], 'readiness': {'score': case.get('readiness_score')}, 'next_best_actions': case.get('rule_matches', [])}


def intelligence_overview(days: int = 7) -> Dict[str, Any]:
    rows = load_history(days=days)
    profiles = _identity_profiles(rows)
    assets = Counter(canonical_asset(r, profiles) for r in rows)
    sec = [r for r in rows if is_security(r)]
    rules = Counter(rule(r) for r in sec)
    sources = Counter(source(r) for r in rows)
    ext = Counter()
    for r in rows:
        for ip in _ip_keys(r):
            try:
                obj = ipaddress.ip_address(ip)
                if not obj.is_private and not obj.is_loopback and not obj.is_multicast:
                    ext[str(obj)] += 1
            except Exception:
                pass
    return {'type':'intelligence_overview','metrics':{'security_records':len(sec),'all_records':len(rows),'assets':len(assets),'wazuh':sources.get('wazuh',0),'suricata':sources.get('suricata',0)},'top_assets':[{'value':k,'count':v} for k,v in assets.most_common(10)],'top_rules':[{'value':k,'count':v} for k,v in rules.most_common(10)],'top_external_ips':[{'ip':k,'count':v} for k,v in ext.most_common(10)]}


def playbooks_recommend(asset: Optional[str] = None, case_id: Optional[str] = None) -> Dict[str, Any]:
    ev = evaluate_rules(asset=asset)
    items=[]
    for m in ev['matches']:
        hint=m.get('playbook_hint')
        if hint=='hybrid_compromise_triage':
            pb={'id':'hybrid_compromise_triage','title_ar':'تحقيق اختراق هجين','risk':'high','requires_approval':True,'steps':['ثبت هوية الأصل وراجع IP history.','راجع أدلة Wazuh عالية الخطورة.','راجع أدلة Suricata لنفس الأصل.','ضع الأصل في المراقبة أثناء جمع الأدلة.','اطلب موافقة العزل إذا زادت الخطورة.','ولّد تقرير قضية.'],'safe_actions':['add_watchlist','collect_evidence','prepare_case_report'],'guarded_actions':['isolate_endpoint','block_ip']}
        elif hint=='agent_visibility_restore':
            pb={'id':'agent_visibility_restore','title_ar':'استعادة رؤية وكيل Wazuh','risk':'medium','requires_approval':False,'steps':['تحقق من حالة Wazuh Agent.','راجع آخر ظهور.','قارن الانقطاع مع نشاط الشبكة.'],'safe_actions':['check_agent','collect_evidence','add_watchlist'],'guarded_actions':[]}
        else:
            pb={'id':'network_activity_triage','title_ar':'فرز نشاط شبكة مرتفع','risk':'medium','requires_approval':False,'steps':['راجع أعلى IPs خارجية.','صنّف النشاط.','اربط النشاط بأصل أو قضية.'],'safe_actions':['review_network','identity_review','prepare_asset_report'],'guarded_actions':['block_ip']}
        pb.update({'match':m,'asset':m.get('asset') or asset,'case_id':case_id,'why_ar':m.get('reason_ar')})
        items.append(pb)
    if not items:
        items.append({'id':'host_alert_triage','title_ar':'فرز تنبيه جهاز عالي الخطورة','risk':'medium','requires_approval':False,'steps':['راجع تفاصيل التنبيه.','ابحث عن أدلة شبكة.','افتح قضية عند الحاجة.'],'safe_actions':['hunt_network_evidence','add_watchlist','prepare_asset_report'],'guarded_actions':['isolate_endpoint'],'asset':asset,'case_id':case_id,'why_ar':'لا توجد قاعدة قوية مطابقة حاليًا.'})
    return {'type':'playbook_recommendations','asset':asset,'case_id':case_id,'items':items,'total':len(items)}


def operations_overview() -> Dict[str, Any]:
    alerts = canonical_alerts(limit=100)
    cases = build_cases(limit=100)
    intel = intelligence_overview()
    return {'type':'operations_overview','alerts_summary':alerts['summary'],'cases_summary':{'total':cases['total'],'hybrid':sum(1 for c in cases['items'] if c.get('is_hybrid'))},'intelligence':intel['metrics'],'top_assets':intel['top_assets']}


def operations_search(q: str = '', limit: int = 100) -> Dict[str, Any]:
    ql=q.lower().strip()
    items=[]
    for a in canonical_alerts(include_telemetry=False, limit=500)['items']:
        blob=json.dumps(a, ensure_ascii=False).lower()
        if not ql or ql in blob:
            items.append({'type':'alert','title_ar':a.get('title_ar'),'asset':a.get('asset'),'source':a.get('source'),'severity':a.get('severity'),'count':a.get('count'),'time':a.get('last_seen'),'raw':a})
    for c in build_cases(limit=200)['items']:
        blob=json.dumps(c, ensure_ascii=False).lower()
        if not ql or ql in blob:
            items.append({'type':'case','title_ar':c.get('title_ar'),'asset':c.get('asset'),'source':','.join(c.get('effective_sources',[])),'severity':c.get('risk_score'),'count':c.get('evidence_count'),'time':c.get('updated_at'),'case_id':c.get('id'),'raw':c})
    return {'type':'operations_search','query':q,'items':items[:limit],'total':len(items)}
