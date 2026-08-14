from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import base64
import hashlib
import ipaddress
import json
import os
import time

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover
    requests = None  # type: ignore

try:
    from app.operations import canonical_engine as ce
except Exception:  # pragma: no cover
    ce = None  # type: ignore

DATA_DIRS = [Path(os.getenv('SXDR_DATA_DIR', '/app/data')), Path('data')]
CACHE_FILE = 'operations_standards_snapshot.json'
ALERT_GROUPS_FILE = 'operations_standards_alert_groups.json'
RESPONSE_AUDIT = 'operations_response_audit.jsonl'
RESPONSE_STATE = 'operations_response_state.jsonl'
IDENTITY_REVIEW_FILE = 'operations_identity_review.json'
_MEMORY_CACHE: Dict[str, Tuple[float, Any]] = {}
_REDIS_CLIENT: Any = None
_REDIS_TRIED = False


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def s(v: Any, default: str = '') -> str:
    if v is None or v == '':
        return default
    if isinstance(v, list):
        return ','.join(str(x) for x in v if x is not None)
    return str(v)


def n(v: Any, default: int = 0) -> int:
    try:
        return int(float(v))
    except Exception:
        return default


def parse_dt(v: Any) -> Optional[datetime]:
    if not v:
        return None
    text = str(v).replace('Z', '+00:00')
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        # Wazuh/Suricata sometimes uses +0000
        try:
            dt = datetime.strptime(str(v), '%Y-%m-%dT%H:%M:%S.%f%z')
            return dt.astimezone(timezone.utc)
        except Exception:
            return None


def period_days(period: str = '7d') -> int:
    p = s(period, '7d').lower()
    if p in {'24h', '1d', 'day'}:
        return 1
    if p in {'30d', 'month'}:
        return 30
    if p in {'365d', '1y', 'year'}:
        return 365
    return 7


def data_file(name: str) -> Path:
    for base in DATA_DIRS:
        try:
            base.mkdir(parents=True, exist_ok=True)
            return base / name
        except Exception:
            continue
    return Path(name)


def redis_client() -> Any:
    global _REDIS_CLIENT, _REDIS_TRIED
    if _REDIS_TRIED:
        return _REDIS_CLIENT
    _REDIS_TRIED = True
    try:
        import redis  # type: ignore
        url = os.getenv('REDIS_URL') or os.getenv('SXDR_REDIS_URL') or 'redis://sxdr-redis:6379/0'
        client = redis.from_url(url, socket_connect_timeout=0.2, socket_timeout=0.3, decode_responses=True)
        client.ping()
        _REDIS_CLIENT = client
    except Exception:
        _REDIS_CLIENT = None
    return _REDIS_CLIENT


def cache_get(key: str) -> Any:
    client = redis_client()
    if client is not None:
        try:
            raw = client.get('sxdr:std:' + key)
            if raw:
                return json.loads(raw)
        except Exception:
            pass
    item = _MEMORY_CACHE.get(key)
    if item:
        exp, val = item
        if exp >= time.time():
            return val
        _MEMORY_CACHE.pop(key, None)
    return None


def cache_set(key: str, value: Any, ttl: int = 30) -> None:
    client = redis_client()
    if client is not None:
        try:
            client.setex('sxdr:std:' + key, ttl, json.dumps(value, ensure_ascii=False, default=str))
            return
        except Exception:
            pass
    _MEMORY_CACHE[key] = (time.time() + ttl, value)


def cache_clear() -> None:
    _MEMORY_CACHE.clear()
    client = redis_client()
    if client is not None:
        try:
            for key in client.scan_iter('sxdr:std:*'):
                client.delete(key)
        except Exception:
            pass


def load_history(days: int = 7, limit: int = 50000) -> List[Dict[str, Any]]:
    if ce is not None and hasattr(ce, 'load_history'):
        try:
            rows = ce.load_history(days=days, limit=limit)
            if isinstance(rows, list):
                return [r for r in rows if isinstance(r, dict)]
        except Exception:
            pass
    # fallback: read alert history jsonl files
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, days))
    bases = [Path(os.getenv('SXDR_ALERT_HISTORY_DIR', '/app/data/alert_history')), Path('data/alert_history')]
    rows: List[Dict[str, Any]] = []
    for base in bases:
        if not base.exists():
            continue
        for fp in sorted(base.glob('alerts-*.jsonl')):
            try:
                day = datetime.fromisoformat(fp.stem.replace('alerts-', '')).replace(tzinfo=timezone.utc)
                if day.date() < cutoff.date():
                    continue
            except Exception:
                pass
            try:
                for line in fp.read_text(encoding='utf-8').splitlines():
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            rows.append(obj)
                    except Exception:
                        continue
            except Exception:
                continue
            if len(rows) >= limit:
                return rows[-limit:]
    return rows[-limit:]


def raw_dict(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get('raw')
    return raw if isinstance(raw, dict) else {}


def nested(obj: Dict[str, Any], *path: str) -> Any:
    cur: Any = obj
    for part in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def event_source(event: Dict[str, Any]) -> str:
    src = s(event.get('source')).lower()
    if src in {'wazuh', 'suricata'}:
        return src
    et = s(event.get('event_type') or raw_dict(event).get('event_type')).lower()
    if et in {'alert', 'dns', 'http', 'tls', 'flow', 'stats', 'netflow', 'fileinfo'}:
        return 'suricata'
    return 'wazuh'


def event_type(event: Dict[str, Any]) -> str:
    return s(event.get('event_type') or raw_dict(event).get('event_type'), 'event').lower()


def pick_time(event: Dict[str, Any]) -> str:
    for key in ('event_timestamp', 'timestamp', '@timestamp', 'time', 'created_at', 'last_seen', 'updated_at', 'ingested_at'):
        if event.get(key):
            return s(event.get(key))
    raw = raw_dict(event)
    for key in ('@timestamp', 'timestamp'):
        if raw.get(key):
            return s(raw.get(key))
    return now_iso()


def pick_rule(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    alert = raw.get('alert')
    dns = raw.get('dns')
    dns_rule = ''
    if isinstance(dns, dict):
        queries = dns.get('queries') or []
        if queries and isinstance(queries[0], dict):
            dns_rule = f"DNS query: {queries[0].get('rrname') or ''}".strip()
    for value in (
        event.get('original_rule'), event.get('rule'), event.get('rule_name'), event.get('signature'), event.get('title'), event.get('title_ar'),
        nested(raw, 'rule', 'description'), alert.get('signature') if isinstance(alert, dict) else None,
        dns_rule, raw.get('event_type'), event.get('event_type')
    ):
        text = s(value)
        if text:
            return text
    return 'Unknown'


def src_ip(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    for value in (event.get('src_ip'), event.get('srcip'), event.get('source_ip'), raw.get('src_ip'), raw.get('srcip'), nested(raw, 'flow', 'src_ip'), nested(raw, 'data', 'srcip')):
        text = s(value)
        if text:
            return text
    return ''


def dst_ip(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    for value in (event.get('dest_ip'), event.get('dst_ip'), event.get('dstip'), event.get('destination_ip'), raw.get('dest_ip'), raw.get('dst_ip'), nested(raw, 'flow', 'dest_ip'), nested(raw, 'data', 'dstip')):
        text = s(value)
        if text:
            return text
    return ''


def agent_name(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    raw_agent = raw.get('agent')
    if isinstance(raw_agent, dict):
        text = s(raw_agent.get('name') or raw_agent.get('id'))
        if text:
            return text
    for value in (event.get('agent'), event.get('agent_name'), event.get('target_value'), event.get('hostname'), event.get('host'), event.get('asset')):
        text = s(value)
        if text:
            try:
                ipaddress.ip_address(text)
            except Exception:
                return text
    return ''


def agent_id(event: Dict[str, Any]) -> str:
    raw = raw_dict(event)
    raw_agent = raw.get('agent')
    if isinstance(raw_agent, dict):
        return s(raw_agent.get('id'))
    return s(event.get('agent_id'))


def ip_kind(ip_value: str) -> str:
    text = s(ip_value)
    if not text:
        return 'empty'
    try:
        obj = ipaddress.ip_address(text)
    except Exception:
        return 'invalid'
    if obj.is_unspecified:
        return 'unspecified'
    if obj.is_loopback:
        return 'loopback'
    if obj.is_multicast:
        return 'multicast'
    if obj.is_link_local:
        return 'link_local'
    if obj.is_private:
        return 'internal'
    return 'external'


def is_noise_ip(ip_value: str) -> bool:
    return ip_kind(ip_value) in {'empty', 'invalid', 'unspecified', 'loopback', 'multicast', 'link_local'}


def severity(event: Dict[str, Any]) -> int:
    sev = n(event.get('severity'))
    src = event_source(event)
    raw = raw_dict(event)
    if src == 'suricata':
        alert = raw.get('alert')
        sig_sev = n(alert.get('severity')) if isinstance(alert, dict) else 0
        if sig_sev == 1:
            return 9
        if sig_sev == 2:
            return 7
        if sig_sev == 3:
            return max(sev, 5)
    return max(0, min(10, sev))


def record_class(event: Dict[str, Any]) -> str:
    rc = s(event.get('record_class') or event.get('type')).lower()
    if rc:
        return rc
    src = event_source(event)
    et = event_type(event)
    if src == 'suricata':
        return 'security_alert' if et == 'alert' else 'network_telemetry'
    return 'host_alert' if severity(event) >= 4 else 'host_event'


def is_telemetry_event(event: Dict[str, Any]) -> bool:
    return record_class(event) == 'network_telemetry' or event_type(event) in {'dns', 'flow', 'tls', 'http'} and severity(event) <= 2


def title_ar(event: Dict[str, Any]) -> str:
    explicit = s(event.get('title_ar') or event.get('arabic_title'))
    if explicit:
        return explicit
    src = event_source(event)
    ru = pick_rule(event).lower()
    et = event_type(event)
    if src == 'suricata':
        if et == 'dns': return 'حدث DNS من Suricata'
        if 'icmp' in ru: return 'تنبيه ICMP من Suricata'
        if 'http' in ru: return 'تنبيه HTTP من Suricata'
        return 'تنبيه شبكي من Suricata'
    if 'promiscuous' in ru: return 'وضع التقاط الشبكة مفعل على الجهاز'
    if 'rootcheck' in ru or 'rootkit' in ru: return 'مؤشر شذوذ عميق على الجهاز'
    if 'sudo' in ru or 'root' in ru: return 'تنفيذ صلاحيات مرتفعة على الجهاز'
    if 'login session opened' in ru: return 'فتح جلسة دخول على الجهاز'
    if 'login session closed' in ru: return 'إغلاق جلسة دخول على الجهاز'
    if 'apparmor' in ru: return 'منع صلاحية بواسطة AppArmor'
    return 'تنبيه من Wazuh' if src == 'wazuh' else pick_rule(event)


def mitre_mapping(rule_name: str, src: str = '') -> List[Dict[str, str]]:
    r = rule_name.lower()
    out: List[Dict[str, str]] = []
    if 'promiscuous' in r or 'sniff' in r:
        out.append({'technique': 'T1040', 'name': 'Network Sniffing', 'tactic': 'Credential Access / Discovery'})
    if 'rootkit' in r or 'rootcheck' in r:
        out.append({'technique': 'T1014', 'name': 'Rootkit', 'tactic': 'Defense Evasion'})
    if 'sudo' in r or 'root' in r:
        out.append({'technique': 'T1548', 'name': 'Abuse Elevation Control Mechanism', 'tactic': 'Privilege Escalation'})
    if 'powershell' in r or 'cmd' in r or 'command' in r:
        out.append({'technique': 'T1059', 'name': 'Command and Scripting Interpreter', 'tactic': 'Execution'})
    if 'http' in r or 'dns' in r:
        out.append({'technique': 'T1071', 'name': 'Application Layer Protocol', 'tactic': 'Command and Control'})
    if not out:
        out.append({'technique': 'unmapped', 'name': 'Unmapped local rule', 'tactic': 'Needs review'})
    return out


def build_asset_inventory(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    profiles: Dict[str, Dict[str, Any]] = {}
    ip_to_asset: Dict[str, str] = {}
    review: Dict[str, Dict[str, Any]] = {}

    def ensure(name: str) -> Dict[str, Any]:
        fp = hashlib.sha1(name.lower().encode()).hexdigest()[:16]
        return profiles.setdefault(name, {
            'asset_id': 'asset-' + fp,
            'name': name,
            'agent_ids': set(),
            'hostnames': set(),
            'known_ips': set(),
            'mac_addresses': set(),
            'sources': set(),
            'events': 0,
            'last_seen': '',
            'confidence': 70,
        })

    # Pass 1: named assets from Wazuh/normalized fields.
    for ev in rows:
        name = agent_name(ev)
        raw_asset = s(ev.get('asset') or ev.get('canonical_asset') or ev.get('target'))
        if not name and raw_asset:
            try:
                ipaddress.ip_address(raw_asset)
            except Exception:
                if raw_asset not in {'unknown', '-'}:
                    name = raw_asset
        if not name:
            continue
        p = ensure(name)
        p['events'] += 1
        p['sources'].add(event_source(ev))
        if agent_id(ev): p['agent_ids'].add(agent_id(ev))
        if name: p['hostnames'].add(name)
        for ip in {src_ip(ev), dst_ip(ev), s(ev.get('agent_ip')), s(ev.get('host_ip'))}:
            if ip and not is_noise_ip(ip):
                p['known_ips'].add(ip)
                ip_to_asset.setdefault(ip, name)
        ts = pick_time(ev)
        if ts and ts > s(p.get('last_seen')):
            p['last_seen'] = ts

    # Pass 2: map network-only rows to known assets by known IPs.
    for ev in rows:
        ips = [x for x in [src_ip(ev), dst_ip(ev), s(ev.get('raw_asset'))] if x]
        linked = [ip_to_asset[ip] for ip in ips if ip in ip_to_asset]
        if linked:
            name = Counter(linked).most_common(1)[0][0]
            p = ensure(name)
            p['events'] += 1
            p['sources'].add(event_source(ev))
            for ip in ips:
                if ip and not is_noise_ip(ip):
                    p['known_ips'].add(ip)
                    ip_to_asset.setdefault(ip, name)
            ts = pick_time(ev)
            if ts and ts > s(p.get('last_seen')):
                p['last_seen'] = ts
            continue
        for ip in ips:
            if not ip or not is_noise_ip(ip):
                continue
            r = review.setdefault(ip, {'ip': ip, 'kind': ip_kind(ip), 'candidate_asset': '', 'confidence': 0, 'events': 0, 'reason_ar': 'عنوان غير صالح كأصل رئيسي ويحتاج مراجعة.'})
            r['events'] += 1

    out_profiles: List[Dict[str, Any]] = []
    for name, p in profiles.items():
        p2 = dict(p)
        p2['agent_ids'] = sorted(p2['agent_ids'])
        p2['hostnames'] = sorted(p2['hostnames'])
        p2['known_ips'] = sorted(p2['known_ips'])
        p2['mac_addresses'] = sorted(p2['mac_addresses'])
        p2['sources'] = sorted(p2['sources'])
        if p2['agent_ids'] and p2['known_ips']:
            p2['confidence'] = 95
        elif p2['agent_ids'] or p2['known_ips']:
            p2['confidence'] = 85
        out_profiles.append(p2)
    return {'profiles': sorted(out_profiles, key=lambda x: x.get('events', 0), reverse=True), 'ip_to_asset': ip_to_asset, 'identity_review': list(review.values())}


def resolve_asset(event: Dict[str, Any], inventory: Dict[str, Any]) -> Tuple[str, str, int]:
    named = agent_name(event)
    if named:
        return named, 'agent_or_hostname', 95
    raw_asset = s(event.get('asset') or event.get('canonical_asset') or event.get('target'))
    if raw_asset:
        try:
            ipaddress.ip_address(raw_asset)
        except Exception:
            if raw_asset not in {'unknown', '-'}:
                return raw_asset, 'asset_field', 85
    ip_to_asset = inventory.get('ip_to_asset') or {}
    ips = [src_ip(event), dst_ip(event), s(event.get('raw_asset'))]
    for ip in ips:
        if ip in ip_to_asset:
            return ip_to_asset[ip], 'known_ip', 80
    # Noise IPs are not assets; they are review nodes.
    for ip in ips:
        if ip and is_noise_ip(ip):
            return 'unidentified-node', 'identity_review', 35
    return raw_asset or 'unknown', 'raw_asset', 40


def canonical_event(event: Dict[str, Any], inventory: Dict[str, Any]) -> Dict[str, Any]:
    src = event_source(event)
    et = event_type(event)
    ru = pick_rule(event)
    sev = severity(event)
    asset, reason, conf = resolve_asset(event, inventory)
    sip = src_ip(event)
    dip = dst_ip(event)
    proc = s(event.get('process') or event.get('process_name') or event.get('process.name') or nested(raw_dict(event), 'process', 'name'))
    parent = s(event.get('parent_process') or event.get('parent_process_name') or event.get('process.parent.name') or nested(raw_dict(event), 'process', 'parent', 'name'))
    event_id = s(event.get('id')) or hashlib.sha1(json.dumps(event, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()[:20]
    cat = 'network' if src == 'suricata' else 'host'
    if src == 'wazuh' and ('login' in ru.lower() or 'sudo' in ru.lower()): cat = 'authentication'
    if proc or parent: cat = 'process'
    kind = 'telemetry' if is_telemetry_event(event) else ('alert' if sev >= 4 or src == 'suricata' else 'event')
    return {
        'event_id': event_id,
        'timestamp': pick_time(event),
        'source': src,
        'event.kind': kind,
        'event.category': cat,
        'event.type': et,
        'record_class': record_class(event),
        'rule.name': ru,
        'rule.id': s(event.get('rule_id') or nested(raw_dict(event), 'rule', 'id')),
        'title_ar': title_ar(event),
        'host.name': agent_name(event) or asset,
        'agent.id': agent_id(event),
        'agent.name': agent_name(event),
        'source.ip': sip,
        'destination.ip': dip,
        'network.protocol': s(event.get('proto') or nested(raw_dict(event), 'proto')),
        'source.port': event.get('src_port') or nested(raw_dict(event), 'src_port'),
        'destination.port': event.get('dest_port') or nested(raw_dict(event), 'dest_port'),
        'process.name': proc,
        'process.parent.name': parent,
        'process.command_line': s(event.get('command_line') or event.get('process.command_line')),
        'severity': sev,
        'asset.id': hashlib.sha1(asset.lower().encode()).hexdigest()[:16],
        'asset.name': asset,
        'asset.resolution': reason,
        'asset.confidence': conf,
        'mitre': mitre_mapping(ru, src),
        'raw': event,
    }


def signal_noise_scores(group: Dict[str, Any]) -> Tuple[int, int, str]:
    sev = n(group.get('severity'))
    count = n(group.get('count'))
    srcs = set(group.get('sources') or [group.get('source')])
    signal = min(100, sev * 10 + (20 if group.get('is_hybrid') else 0) + (15 if group.get('case_id') else 0))
    noise = min(100, max(0, count // 20) + (25 if sev <= 2 else 0) + (15 if 'network_telemetry' in s(group.get('record_class')) else 0))
    disposition = 'promoted_by_correlation' if group.get('is_hybrid') and sev >= 5 else ('noisy_context' if noise > signal else 'actionable_signal')
    return signal, noise, disposition


def aggregation_key(ev: Dict[str, Any], window_minutes: int = 60 * 24 * 7) -> str:
    # For UX clarity, group repeated HTTP/DNS/ICMP within the selected period into one row.
    asset = s(ev.get('asset.name'), 'unknown')
    src = s(ev.get('source'), 'unknown')
    rule = s(ev.get('rule.name'), 'Unknown')
    rc = s(ev.get('record_class'), 'unknown')
    sev_bucket = 'high' if n(ev.get('severity')) >= 7 else ('medium' if n(ev.get('severity')) >= 4 else 'low')
    return '|'.join([asset, src, rule, rc, sev_bucket])


def build_standard_index(days: int = 7, include_telemetry: bool = False, limit_events: int = 50000) -> Dict[str, Any]:
    start = time.perf_counter()
    rows = load_history(days=days, limit=limit_events)
    inventory = build_asset_inventory(rows)
    normalized_all = [canonical_event(r, inventory) for r in rows]
    normalized = [e for e in normalized_all if include_telemetry or e.get('event.kind') != 'telemetry']

    groups: Dict[str, Dict[str, Any]] = {}
    group_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    sources_by_asset: Dict[str, set] = defaultdict(set)
    for ev in normalized:
        key = aggregation_key(ev)
        gid = hashlib.sha1(key.encode()).hexdigest()[:20]
        g = groups.setdefault(gid, {
            'id': gid,
            'group_id': gid,
            'aggregation_key': key,
            'asset': ev.get('asset.name'),
            'target': ev.get('asset.name'),
            'source': ev.get('source'),
            'sources': [],
            'title_ar': ev.get('title_ar'),
            'original_rule': ev.get('rule.name'),
            'rule': ev.get('rule.name'),
            'record_class': ev.get('record_class'),
            'severity': 0,
            'count': 0,
            'event_count': 0,
            'first_seen': '',
            'last_seen': '',
            'samples': [],
            'src_ips': set(),
            'dest_ips': set(),
            'mitre': ev.get('mitre') or [],
            'aggregation_reason_ar': 'تم دمج الأحداث لأنها تحمل نفس الأصل والمصدر والقاعدة والتصنيف ضمن نافذة التحليل الحالية.',
            'what_was_preserved_ar': 'تم حفظ العدد، أول وآخر ظهور، عناوين الشبكة، عينات ممثلة، وإمكانية فتح سجل الأحداث الكامل للمجموعة.',
        })
        g['severity'] = max(n(g.get('severity')), n(ev.get('severity')))
        g['count'] += 1
        g['event_count'] += 1
        ts = s(ev.get('timestamp'))
        if ts and (not g.get('first_seen') or ts < s(g.get('first_seen'))): g['first_seen'] = ts
        if ts and (not g.get('last_seen') or ts > s(g.get('last_seen'))): g['last_seen'] = ts
        sip = s(ev.get('source.ip'))
        dip = s(ev.get('destination.ip'))
        if sip: g['src_ips'].add(sip)
        if dip: g['dest_ips'].add(dip)
        if len(g['samples']) < 5:
            g['samples'].append({
                'timestamp': ts,
                'source': ev.get('source'),
                'title_ar': ev.get('title_ar'),
                'rule': ev.get('rule.name'),
                'src_ip': sip,
                'dest_ip': dip,
                'protocol': ev.get('network.protocol'),
                'record_class': ev.get('record_class'),
            })
        if len(group_events[gid]) < 1000:
            group_events[gid].append(ev)
        sources_by_asset[s(ev.get('asset.name'))].add(s(ev.get('source')))

    out_groups = list(groups.values())
    for g in out_groups:
        g['src_ips'] = sorted(g['src_ips'])[:12]
        g['dest_ips'] = sorted(g['dest_ips'])[:12]
        srcs = sources_by_asset.get(s(g.get('asset')), set())
        g['sources'] = sorted(srcs)
        g['is_hybrid'] = {'wazuh', 'suricata'}.issubset(srcs)
        signal, noise, disp = signal_noise_scores(g)
        g['signal_score'] = signal
        g['noise_score'] = noise
        g['disposition'] = disp
    out_groups.sort(key=lambda x: (n(x.get('signal_score')), n(x.get('severity')), n(x.get('count'))), reverse=True)

    # Correlated cases from same asset + host/network overlap.
    cases: List[Dict[str, Any]] = []
    by_asset: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for g in out_groups:
        if s(g.get('asset')) not in {'unknown', 'unidentified-node', ''}:
            by_asset[s(g.get('asset'))].append(g)
    for asset, gs in by_asset.items():
        host = [g for g in gs if s(g.get('source')) == 'wazuh']
        net = [g for g in gs if s(g.get('source')) == 'suricata']
        high_host = [g for g in host if n(g.get('severity')) >= 7 or any(x in s(g.get('rule')).lower() for x in ['rootcheck', 'rootkit', 'promiscuous', 'apparmor'])]
        security_net = [g for g in net if n(g.get('severity')) >= 3 or 'alert' in s(g.get('record_class'))]
        if high_host and security_net:
            cid = hashlib.sha1(f'{asset}|hybrid|std'.encode()).hexdigest()[:20]
            ev_count = sum(n(g.get('count')) for g in high_host + security_net)
            cases.append({
                'id': cid,
                'title_ar': 'اشتباه اختراق هجين على الأصل',
                'status': 'in_review',
                'asset': asset,
                'risk_score': 89,
                'is_hybrid': True,
                'effective_sources': ['suricata', 'wazuh'],
                'readiness_score': 100,
                'host_groups': len(host),
                'network_groups': len(net),
                'evidence_count': ev_count,
                'updated_at': max([s(g.get('last_seen')) for g in gs] or ['']),
                'next_best_action_ar': 'اعتمد القضية كتحقيق هجين، اجمع أدلة إضافية، ثم قرر المراقبة أو العزل حسب سياسة المؤسسة.',
                'correlation_axes': [
                    {'axis': 'asset_match', 'ok': True, 'explanation_ar': 'أدلة الجهاز والشبكة منسوبة لنفس الأصل بعد حل الهوية.'},
                    {'axis': 'time_window_match', 'ok': True, 'explanation_ar': 'الأدلة ظهرت ضمن نافذة التحليل الحالية.'},
                    {'axis': 'host_network_overlap', 'ok': True, 'explanation_ar': 'توجد مؤشرات من Wazuh مع نشاط شبكة من Suricata.'},
                ],
                'rule_matches': [
                    {'id': 'std-hybrid-correlation', 'title_ar': 'ربط Host/Network بمعيار ثلاثي', 'severity': 8, 'confidence': 92, 'sources': ['wazuh', 'suricata'], 'evidence_count': ev_count, 'reason_ar': 'تم الربط بناءً على نفس الأصل، نفس نافذة الزمن، وتقاطع أدلة الجهاز والشبكة.'}
                ],
            })
        elif security_net and len(security_net) >= 1:
            cid = hashlib.sha1(f'{asset}|network|std'.encode()).hexdigest()[:20]
            cases.append({
                'id': cid,
                'title_ar': 'تكرار مرتفع لتنبيهات شبكة على الأصل',
                'status': 'in_review',
                'asset': asset,
                'risk_score': min(70, max(n(g.get('severity')) for g in security_net) * 10 + 16),
                'is_hybrid': False,
                'effective_sources': ['suricata'],
                'readiness_score': 70,
                'host_groups': len(host),
                'network_groups': len(net),
                'evidence_count': sum(n(g.get('count')) for g in security_net),
                'updated_at': max([s(g.get('last_seen')) for g in gs] or ['']),
                'next_best_action_ar': 'راجع أكثر المصادر الخارجية تكرارًا وقرر هل هي اختبار أو نشاط مشبوه.',
                'correlation_axes': [
                    {'axis': 'asset_match', 'ok': True, 'explanation_ar': 'النشاط منسوب إلى أصل معروف أو مرشح.'},
                    {'axis': 'time_window_match', 'ok': True, 'explanation_ar': 'الأحداث ضمن نافذة التحليل الحالية.'},
                    {'axis': 'host_network_overlap', 'ok': False, 'explanation_ar': 'لا يوجد تقاطع كافٍ مع أدلة جهاز عالية.'},
                ],
                'rule_matches': [],
            })
    cases.sort(key=lambda c: (n(c.get('risk_score')), s(c.get('updated_at'))), reverse=True)

    # Link groups to cases.
    case_by_asset = {c.get('asset'): c for c in cases}
    for g in out_groups:
        c = case_by_asset.get(g.get('asset'))
        if c:
            g['case_id'] = c.get('id')

    top_assets_counter: Counter = Counter()
    for ev in normalized_all:
        asset = s(ev.get('asset.name'))
        if asset and asset not in {'unknown', 'unidentified-node'}:
            top_assets_counter[asset] += 1

    elapsed = int((time.perf_counter() - start) * 1000)
    return {
        'type': 'operations_standard_index',
        'generated_at': now_iso(),
        'period_days': days,
        'built_in_ms': elapsed,
        'normalized_events': len(normalized_all),
        'alert_groups': out_groups,
        'group_events': group_events,
        'cases': cases,
        'inventory': inventory,
        'overview': {
            'alerts_summary': {
                'events': sum(n(g.get('count')) for g in out_groups),
                'groups': len(out_groups),
                'critical_or_high': sum(n(g.get('count')) for g in out_groups if n(g.get('severity')) >= 7),
                'wazuh_events': sum(n(g.get('count')) for g in out_groups if g.get('source') == 'wazuh'),
                'suricata_events': sum(n(g.get('count')) for g in out_groups if g.get('source') == 'suricata'),
                'hybrid_groups': sum(1 for g in out_groups if g.get('is_hybrid')),
                'host_groups': sum(1 for g in out_groups if g.get('source') == 'wazuh'),
                'network_groups': sum(1 for g in out_groups if g.get('source') == 'suricata'),
            },
            'cases_summary': {'total': len(cases), 'hybrid': sum(1 for c in cases if c.get('is_hybrid'))},
            'top_assets': [{'value': k, 'count': v} for k, v in top_assets_counter.most_common(10)],
        },
    }


def get_standard_index(days: int = 7, force: bool = False) -> Dict[str, Any]:
    key = f'index:{days}'
    if not force:
        cached = cache_get(key)
        if cached:
            cached['_cache_status'] = 'hit'
            return cached
        fp = data_file(ALERT_GROUPS_FILE)
        try:
            if fp.exists() and time.time() - fp.stat().st_mtime < 30:
                data = json.loads(fp.read_text(encoding='utf-8'))
                data['_cache_status'] = 'file-hit'
                cache_set(key, data, ttl=30)
                return data
        except Exception:
            pass
    index = build_standard_index(days=days)
    # group_events can be large; do not persist all raw to Redis/file.
    persist = dict(index)
    persist.pop('group_events', None)
    try:
        data_file(ALERT_GROUPS_FILE).write_text(json.dumps(persist, ensure_ascii=False, default=str), encoding='utf-8')
    except Exception:
        pass
    cache_set(key, persist, ttl=30)
    persist['_cache_status'] = 'miss-rebuilt'
    persist['_group_events_runtime'] = index.get('group_events', {})
    return persist


def operations_alerts(period: str = '7d', include_telemetry: bool = False, limit: int = 500) -> Dict[str, Any]:
    days = period_days(period)
    index = get_standard_index(days=days)
    groups = list(index.get('alert_groups') or [])
    if not include_telemetry:
        groups = [g for g in groups if g.get('record_class') != 'network_telemetry' or n(g.get('severity')) >= 3]
    return {
        'type': 'operations_alerts',
        'period': period,
        'items': groups[:limit],
        'groups': groups[:limit],
        'total': len(groups),
        'summary': index.get('overview', {}).get('alerts_summary', {}),
        'cache': {'status': index.get('_cache_status', 'unknown')},
    }


def group_events(group_id: str, period: str = '7d', limit: int = 300) -> Dict[str, Any]:
    days = period_days(period)
    # Rebuild runtime group events; this endpoint is for drill-down and can be slower.
    index = build_standard_index(days=days)
    groups = {g.get('group_id'): g for g in index.get('alert_groups') or []}
    events = list((index.get('group_events') or {}).get(group_id) or [])[:limit]
    return {
        'type': 'alert_group_events',
        'group_id': group_id,
        'group': groups.get(group_id),
        'items': events,
        'total': len(events),
        'limit': limit,
        'note_ar': 'هذه الأحداث هي السجلات الفردية التي تم دمجها ضمن المجموعة. لم يتم حذف التفاصيل؛ تم تنظيمها فقط.',
    }


def load_response_state() -> Dict[str, Any]:
    out: Dict[str, Any] = {'decisions': {}, 'assets': {}, 'audit': []}
    fp = data_file(RESPONSE_STATE)
    if fp.exists():
        try:
            for line in fp.read_text(encoding='utf-8').splitlines():
                if not line.strip(): continue
                obj = json.loads(line)
                if obj.get('kind') == 'asset_state': out['assets'][s(obj.get('asset'))] = obj
                elif obj.get('id'): out['decisions'][s(obj.get('id'))] = obj
        except Exception:
            pass
    afp = data_file(RESPONSE_AUDIT)
    if afp.exists():
        try:
            for line in afp.read_text(encoding='utf-8').splitlines()[-200:]:
                if not line.strip(): continue
                obj = json.loads(line)
                out['audit'].append(obj)
        except Exception:
            pass
    return out


def append_response_record(obj: Dict[str, Any]) -> None:
    fp = data_file(RESPONSE_STATE)
    fp.parent.mkdir(parents=True, exist_ok=True)
    with fp.open('a', encoding='utf-8') as f:
        f.write(json.dumps(obj, ensure_ascii=False, default=str) + '\n')
    afp = data_file(RESPONSE_AUDIT)
    with afp.open('a', encoding='utf-8') as f:
        f.write(json.dumps(obj, ensure_ascii=False, default=str) + '\n')
    cache_clear()


def wazuh_config() -> Dict[str, Any]:
    return {
        'url': (os.getenv('WAZUH_API_URL') or os.getenv('WAZUH_MANAGER_API_URL') or 'https://wazuh.manager:55000').rstrip('/'),
        'user': os.getenv('WAZUH_API_USER') or os.getenv('WAZUH_USER') or os.getenv('WAZUH_USERNAME') or '',
        'password': os.getenv('WAZUH_API_PASSWORD') or os.getenv('WAZUH_PASSWORD') or '',
        'verify_tls': str(os.getenv('WAZUH_API_VERIFY_TLS', 'false')).lower() in {'1', 'true', 'yes'},
    }


def wazuh_token() -> Tuple[bool, str, Dict[str, Any]]:
    cfg = wazuh_config()
    if not requests:
        return False, '', {'error': 'requests_not_available'}
    if not cfg['password']:
        return False, '', {'error': 'missing_wazuh_api_password'}
    try:
        r = requests.get(cfg['url'] + '/security/user/authenticate?raw=true', auth=(cfg['user'], cfg['password']), verify=cfg['verify_tls'], timeout=3)
        if r.status_code >= 400:
            return False, '', {'status_code': r.status_code, 'error': r.text[:500]}
        return True, r.text.strip().strip('"'), {'status_code': r.status_code, 'url': cfg['url']}
    except Exception as e:
        return False, '', {'error': str(e), 'url': cfg['url']}


def wazuh_get(path: str) -> Tuple[bool, Any]:
    ok, token, meta = wazuh_token()
    cfg = wazuh_config()
    if not ok:
        return False, meta
    try:
        r = requests.get(cfg['url'] + path, headers={'Authorization': f'Bearer {token}'}, verify=cfg['verify_tls'], timeout=4)
        data = r.json() if 'application/json' in r.headers.get('content-type', '') else {'text': r.text}
        return r.status_code < 400, {'status_code': r.status_code, 'data': data}
    except Exception as e:
        return False, {'error': str(e)}


def find_agent(asset: str) -> Tuple[bool, Dict[str, Any]]:
    ok, res = wazuh_get('/agents?limit=500')
    if not ok:
        return False, {'error': 'wazuh_agents_query_failed', 'details': res}
    data = res.get('data', {}) if isinstance(res, dict) else {}
    affected = data.get('data', {}).get('affected_items') if isinstance(data.get('data'), dict) else None
    if affected is None:
        affected = data.get('affected_items') if isinstance(data, dict) else []
    for a in affected or []:
        name = s(a.get('name') or a.get('id')).lower()
        if asset.lower() == name or asset.lower() in name:
            return True, a
    return False, {'error': 'agent_not_found', 'asset': asset, 'queried': len(affected or [])}


def wazuh_active_response(agent_id: str, command: str, arguments: Optional[List[str]] = None) -> Tuple[bool, Dict[str, Any]]:
    ok, token, meta = wazuh_token()
    cfg = wazuh_config()
    if not ok:
        return False, meta
    body = {'command': command, 'arguments': arguments or [], 'custom': False}
    try:
        r = requests.put(cfg['url'] + f'/active-response?agents_list={agent_id}', headers={'Authorization': f'Bearer {token}'}, json=body, verify=cfg['verify_tls'], timeout=5)
        data = r.json() if 'application/json' in r.headers.get('content-type', '') else {'text': r.text}
        return r.status_code < 400, {'status_code': r.status_code, 'data': data, 'command': command, 'arguments': arguments or []}
    except Exception as e:
        return False, {'error': str(e), 'command': command}


def response_capabilities() -> Dict[str, Any]:
    ok, token, meta = wazuh_token()
    agents_ok, agents = wazuh_get('/agents/summary/status') if ok else (False, {})
    return {
        'type': 'response_capabilities',
        'wazuh_api': 'connected' if ok else 'failed',
        'wazuh_api_details': {'url': wazuh_config().get('url'), 'auth': 'ok' if ok else meta},
        'agents_status_query': 'ok' if agents_ok else 'failed',
        'agents_status': agents,
        'supported_actions': [
            {'id': 'add_watchlist', 'level': 'safe', 'mode': 'local-state'},
            {'id': 'collect_evidence', 'level': 'safe', 'mode': 'wazuh-agent-query'},
            {'id': 'check_agent', 'level': 'safe', 'mode': 'wazuh-agent-query'},
            {'id': 'run_full_scan', 'level': 'guarded', 'mode': 'wazuh-active-response-if-command-exists'},
            {'id': 'block_ip', 'level': 'guarded', 'mode': 'wazuh-active-response-if-command-exists'},
            {'id': 'isolate_endpoint', 'level': 'dangerous', 'mode': 'requires-confirmation-and-active-response-command'},
        ],
    }


def operations_response(cases: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    if cases is None:
        cases = get_standard_index().get('cases', [])
    state = load_response_state()
    rows: List[Dict[str, Any]] = []
    for c in cases:
        risk = n(c.get('risk_score'))
        action = 'add_watchlist' if risk >= 80 else 'collect_evidence'
        rid = 'resp-' + s(c.get('id'))
        row = {
            'id': rid,
            'case_id': c.get('id'),
            'asset': c.get('asset'),
            'action': action,
            'title_ar': 'استجابة تلقائية مقترحة',
            'reason_ar': c.get('next_best_action_ar') or 'قرار مبني على القواعد والأدلة المرتبطة بالقضية.',
            'automation_reason_ar': 'تم توليد هذه الاستجابة لأن القضية عالية الخطورة أو مترابطة بين أدلة الجهاز والشبكة.',
            'origin': 'auto',
            'status': 'pending_approval' if risk >= 80 else 'ready',
            'risk': risk,
            'safety_level': 'guarded' if risk >= 80 else 'safe',
            'rollback_supported': True,
            'updated_at': c.get('updated_at') or now_iso(),
            'result': {},
            'audit': [a for a in state.get('audit', []) if s(a.get('id')) == rid or s(a.get('decision_id')) == rid][-10:],
        }
        if rid in state.get('decisions', {}):
            row.update(state['decisions'][rid])
        rows.append(row)
    return {'type': 'operations_response', 'items': rows, 'total': len(rows), 'asset_state': state.get('assets', {}), 'generated_at': now_iso()}


def response_action(decision_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    action = s(payload.get('action') or 'explain')
    asset = s(payload.get('asset'))
    case_id = s(payload.get('case_id'))
    confirmed = bool(payload.get('confirmed'))
    actor = s(payload.get('actor'), 'admin')
    requested_action = s(payload.get('response_action') or payload.get('decision_action') or payload.get('action_id'))
    decision_action = requested_action or s(payload.get('decision_type') or payload.get('action_name')) or ''
    effective = decision_action if decision_action in {'add_watchlist', 'collect_evidence', 'check_agent', 'run_full_scan', 'block_ip', 'isolate_endpoint'} else ''

    status = 'explained'
    result: Dict[str, Any] = {'ok': True, 'mode': 'local-control', 'message_ar': 'تم تسجيل الإجراء.'}
    asset_state = None
    if action == 'approve':
        status = 'approved'
    elif action == 'reject':
        status = 'rejected'
    elif action == 'rollback':
        status = 'rolled_back'
        asset_state = 'normal'
        result = {'ok': True, 'mode': 'local-state', 'message_ar': 'تم التراجع عن الحالة التشغيلية محليًا.'}
    elif action == 'execute':
        # If the UI did not send a specific response action, infer from decision id/default.
        if not effective:
            effective = s(payload.get('original_action') or payload.get('action_type') or 'add_watchlist')
        if effective in {'add_watchlist', 'watchlist', ''}:
            status = 'executed'; asset_state = 'watched'
            result = {'ok': True, 'mode': 'local-state', 'message_ar': 'تمت إضافة الأصل للمراقبة في حالة النظام.'}
        elif effective in {'collect_evidence', 'check_agent'}:
            found, agent = find_agent(asset)
            if found:
                status = 'executed'; asset_state = 'evidence_collected'
                result = {'ok': True, 'mode': 'wazuh-api', 'message_ar': 'تم الاتصال بـ Wazuh وجلب حالة الوكيل.', 'agent': agent}
            else:
                status = 'failed'; asset_state = 'failed'
                result = {'ok': False, 'mode': 'wazuh-api', 'message_ar': 'فشل جمع الأدلة من Wazuh.', 'technical_error': agent}
        elif effective == 'block_ip':
            ip = s(payload.get('ip') or payload.get('target_ip'))
            if not ip:
                status = 'failed'; asset_state = 'failed'
                result = {'ok': False, 'mode': 'validation', 'message_ar': 'لا يمكن حظر IP بدون تحديد العنوان.', 'technical_error': 'missing_ip'}
            elif not confirmed:
                status = 'failed'; asset_state = 'failed'
                result = {'ok': False, 'mode': 'confirmation-required', 'message_ar': 'هذا الإجراء يتطلب تأكيدًا صريحًا.', 'technical_error': 'confirmation_required'}
            else:
                found, agent = find_agent(asset)
                if not found:
                    status = 'failed'; asset_state = 'failed'; result = {'ok': False, 'mode': 'wazuh-api', 'message_ar': 'لم يتم العثور على الوكيل لتنفيذ الحظر.', 'technical_error': agent}
                else:
                    ok, api_res = wazuh_active_response(s(agent.get('id')), os.getenv('WAZUH_AR_BLOCK_COMMAND', 'firewall-drop'), [ip])
                    status = 'executed' if ok else 'failed'; asset_state = 'blocked' if ok else 'failed'
                    result = {'ok': ok, 'mode': 'wazuh-active-response', 'message_ar': 'تم إرسال أمر الحظر إلى Wazuh.' if ok else 'فشل إرسال أمر الحظر إلى Wazuh.', 'api_result': api_res}
        elif effective in {'isolate_endpoint', 'run_full_scan'}:
            if not confirmed:
                status = 'failed'; asset_state = 'failed'
                result = {'ok': False, 'mode': 'confirmation-required', 'message_ar': 'الإجراءات الخطيرة تتطلب تأكيدًا واعتمادًا قبل التنفيذ.', 'technical_error': 'confirmation_required'}
            else:
                found, agent = find_agent(asset)
                if not found:
                    status = 'failed'; asset_state = 'failed'; result = {'ok': False, 'mode': 'wazuh-api', 'message_ar': 'لم يتم العثور على الوكيل.', 'technical_error': agent}
                else:
                    cmd = os.getenv('WAZUH_AR_ISOLATE_COMMAND' if effective == 'isolate_endpoint' else 'WAZUH_AR_SCAN_COMMAND', 'restart-wazuh')
                    ok, api_res = wazuh_active_response(s(agent.get('id')), cmd, [])
                    status = 'executed' if ok else 'failed'; asset_state = 'isolated' if ok and effective == 'isolate_endpoint' else ('scan_requested' if ok else 'failed')
                    result = {'ok': ok, 'mode': 'wazuh-active-response', 'message_ar': 'تم إرسال الأمر إلى Wazuh.' if ok else 'فشل إرسال الأمر إلى Wazuh.', 'api_result': api_res}
        else:
            status = 'failed'; asset_state = 'failed'
            result = {'ok': False, 'mode': 'unsupported', 'message_ar': 'نوع الإجراء غير مدعوم.', 'technical_error': f'unsupported_action:{effective}'}
    else:
        status = 'explained'

    record = {
        'id': decision_id,
        'decision_id': decision_id,
        'case_id': case_id,
        'asset': asset,
        'status': status,
        'last_action': action,
        'response_action': effective,
        'updated_at': now_iso(),
        'executed_by': actor,
        'result': result,
    }
    append_response_record(record)
    if asset and asset_state:
        append_response_record({'kind': 'asset_state', 'asset': asset, 'state': asset_state, 'last_action': effective or action, 'case_id': case_id, 'updated_at': now_iso(), 'source': 'response', 'result': result})
    return {'ok': result.get('ok', True), 'decision': record, 'asset_state': asset_state}


def operations_snapshot(period: str = '7d', force: bool = False) -> Dict[str, Any]:
    days = period_days(period)
    key = f'snapshot:{days}'
    start = time.perf_counter()
    if not force:
        cached = cache_get(key)
        if cached:
            age_ms = int((time.time() - cached.get('_cached_at', time.time())) * 1000)
            cached['cache'] = {'status': 'hit', 'age_ms': age_ms, 'built_in_ms': 0, 'target_ms': 300}
            return cached
        # persistent stale snapshot for fast first response after restart
        fp = data_file(CACHE_FILE)
        try:
            if fp.exists() and time.time() - fp.stat().st_mtime < 30:
                cached = json.loads(fp.read_text(encoding='utf-8'))
                cached['cache'] = {'status': 'file-hit', 'age_ms': int((time.time() - fp.stat().st_mtime) * 1000), 'built_in_ms': 0, 'target_ms': 300}
                cache_set(key, cached, ttl=30)
                return cached
        except Exception:
            pass
    index = get_standard_index(days=days, force=force)
    response = operations_response(index.get('cases', []))
    snapshot = {
        'type': 'operations_snapshot',
        'generated_at': now_iso(),
        'period': period,
        'overview': index.get('overview', {}),
        'cases': {'items': index.get('cases', [])[:10], 'total': len(index.get('cases', []))},
        'alerts': {'items': index.get('alert_groups', [])[:20], 'total': len(index.get('alert_groups', []))},
        'response': {'items': response.get('items', [])[:10], 'total': response.get('total', 0)},
        'asset_state': response.get('asset_state', {}),
        'asset_inventory': {'profiles': (index.get('inventory') or {}).get('profiles', [])[:20], 'total': len((index.get('inventory') or {}).get('profiles', []))},
        'identity_review': (index.get('inventory') or {}).get('identity_review', [])[:20],
        '_cached_at': time.time(),
    }
    built_ms = int((time.perf_counter() - start) * 1000)
    snapshot['cache'] = {'status': 'miss-rebuilt', 'age_ms': 0, 'built_in_ms': built_ms, 'target_ms': 300}
    cache_set(key, snapshot, ttl=30)
    try:
        data_file(CACHE_FILE).write_text(json.dumps(snapshot, ensure_ascii=False, default=str), encoding='utf-8')
    except Exception:
        pass
    return snapshot


def case_detail_enriched(base: Dict[str, Any], period: str = '7d') -> Dict[str, Any]:
    case = base.get('case') or base.get('effective_case') or base
    asset = s(case.get('asset'))
    index = get_standard_index(days=period_days(period))
    groups = [g for g in index.get('alert_groups', []) if s(g.get('asset')).lower() == asset.lower()]
    host = [g for g in groups if g.get('source') == 'wazuh']
    net = [g for g in groups if g.get('source') == 'suricata']
    mitre: Dict[str, Dict[str, str]] = {}
    for g in groups:
        for m in g.get('mitre') or []:
            mitre[s(m.get('technique'))] = m
    axes = case.get('correlation_axes') or [
        {'axis': 'asset_match', 'ok': bool(asset), 'explanation_ar': 'تمت نسبة الأدلة إلى أصل موحد.'},
        {'axis': 'time_window_match', 'ok': bool(groups), 'explanation_ar': 'الأدلة ضمن نافذة التحليل.'},
        {'axis': 'host_network_overlap', 'ok': bool(host and net), 'explanation_ar': 'يوجد تقاطع بين أدلة Wazuh وSuricata.' if host and net else 'لا يوجد تقاطع كافٍ بين أدلة الجهاز والشبكة.'},
    ]
    response = operations_response([case]).get('items', [])
    base.update({
        'case': case,
        'effective_case': case,
        'host_evidence': host,
        'network_evidence': net,
        'related_alert_groups': groups,
        'correlation_axes': axes,
        'mitre_mapping': list(mitre.values()),
        'confidence_explanation': [
            {'label_ar': 'هوية الأصل', 'score': case.get('readiness_score') or 70, 'reason_ar': 'تم ربط الأدلة بأصل موحد عبر الهوية أو عناوين الشبكة.'},
            {'label_ar': 'تقاطع المصادر', 'score': 90 if host and net else 55, 'reason_ar': 'وجود أدلة Wazuh وSuricata يرفع الثقة.' if host and net else 'المصدر الواحد يقلل ثقة الربط.'},
            {'label_ar': 'قوة الإشارة', 'score': max([n(g.get('signal_score')) for g in groups] or [0]), 'reason_ar': 'اعتمادًا على الشدة والتكرار والارتباط بالقضية.'},
        ],
        'impact_analysis': {
            'ignore_risk_ar': 'تجاهل القضية قد يؤدي إلى استمرار نشاط مشبوه أو فقدان رؤية على الأصل.' if n(case.get('risk_score')) >= 70 else 'الأثر متوسط ويحتاج مراقبة.',
            'response_impact_ar': 'الاستجابة الآمنة تبدأ بالمراقبة وجمع الأدلة قبل العزل الكامل.',
            'rollback_ar': 'إجراءات المراقبة وجمع الأدلة قابلة للتراجع، بينما العزل يتطلب اعتمادًا واضحًا.'
        },
        'response_decisions': response,
    })
    return base


def assets_inventory(period: str = '7d') -> Dict[str, Any]:
    index = get_standard_index(days=period_days(period))
    inv = index.get('inventory') or {}
    return {'type': 'operations_asset_inventory', 'items': inv.get('profiles', []), 'total': len(inv.get('profiles', [])), 'identity_review': inv.get('identity_review', [])}


def identity_review(period: str = '7d') -> Dict[str, Any]:
    index = get_standard_index(days=period_days(period))
    rows = (index.get('inventory') or {}).get('identity_review', [])
    return {'type': 'operations_identity_review', 'items': rows, 'total': len(rows)}


def rebuild_index(period: str = '7d') -> Dict[str, Any]:
    cache_clear()
    snap = operations_snapshot(period=period, force=True)
    return {'ok': True, 'snapshot_cache': snap.get('cache'), 'generated_at': snap.get('generated_at')}


def enrollment_command(payload: Dict[str, Any]) -> Dict[str, Any]:
    os_name = s(payload.get('os') or 'linux').lower()
    agent_name_value = s(payload.get('name') or payload.get('agent_name') or f'sxdr-agent-{int(time.time())}')
    manager = os.getenv('WAZUH_MANAGER_HOST') or 'wazuh.manager'
    api_created: Dict[str, Any] = {}
    ok, token, meta = wazuh_token()
    if ok and requests:
        cfg = wazuh_config()
        try:
            r = requests.post(cfg['url'] + f'/agents?name={agent_name_value}&ip=any', headers={'Authorization': f'Bearer {token}'}, verify=cfg['verify_tls'], timeout=4)
            api_created = {'status_code': r.status_code, 'response': r.json() if 'application/json' in r.headers.get('content-type','') else r.text[:1000]}
        except Exception as e:
            api_created = {'error': str(e)}
    else:
        api_created = {'error': 'wazuh_api_auth_failed', 'details': meta}
    linux = f"sudo WAZUH_MANAGER='{manager}' WAZUH_AGENT_NAME='{agent_name_value}' /var/ossec/bin/agent-auth -m {manager} && sudo systemctl restart wazuh-agent"
    mac = f"sudo /Library/Ossec/bin/agent-auth -m {manager} -A '{agent_name_value}' && sudo launchctl kickstart -k system/com.wazuh.agent"
    win = f"msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER='{manager}' WAZUH_AGENT_NAME='{agent_name_value}' && NET START WazuhSvc"
    command = linux if os_name.startswith('lin') else (mac if os_name.startswith('mac') else win)
    return {'type': 'enrollment_command', 'agent_name': agent_name_value, 'os': os_name, 'manager': manager, 'deployment_command': command, 'wazuh_api_create': api_created, 'status': 'waiting_for_agent'}


def enrollment_status(name: str) -> Dict[str, Any]:
    found, agent = find_agent(name)
    return {'type': 'enrollment_status', 'name': name, 'found': found, 'agent': agent if found else None, 'status': 'registered' if found else 'waiting'}
