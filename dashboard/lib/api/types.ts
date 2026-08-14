export type HealthResponse = { status: string; timestamp: string; redis: string; wazuh: string; uptime: number };
export type StatsResponse = { stats: { wazuh_events_processed?: number; suricata_events_processed?: number; correlated_events?: number; incidents_created?: number; start_time?: string; }; cached_keys: number };

export type Correlation = { source_ip: string; event_count: number; correlated_at: string; events?: any[] | null };
export type CorrelationsResponse = { correlations: Correlation[]; total: number };

export type Incident = { id: string; title: string; status: string; severity: number; source_ip?: string | null; updated_at?: string; created_at?: string; evidence?: any[]; recommendation_id?: string | null; incident_id?: string | null };
export type IncidentsResponse = { incidents: Incident[]; total: number };

export type Recommendation = { id: string; action: string; target_type: 'ip'|'agent'|'none'; target_value?: string | null; source: string; risk: 'low'|'medium'|'high'; reason: string; executable: boolean; event_type?: string | null; rule?: string | null; severity?: number | null; agent?: string | null; src_ip?: string | null };
export type RecommendationResponse = { recommendations: Recommendation[]; total: number };

export type ActionRecord = { id: string; kind: string; target?: string | null; target_type?: string | null; reason?: string | null; result: 'success'|'denied'|'error'; details: Record<string, any>; created_at: string };
export type ActionsResponse = { actions: ActionRecord[]; total: number };

export type QueueItem = { id: string; action: string; target_type: 'ip'|'agent'|'none'; target_value?: string | null; risk: 'low'|'medium'|'high'; mode: 'manual'|'auto'; status: 'جاهز للتنفيذ'|'تم التنفيذ'|'rejected'; reason: string; source: string; recommendation_id?: string | null; incident_id?: string | null; created_at: string };
export type QueueResponse = { items: QueueItem[]; total: number };

export type WatchlistResponse = { ips: string[]; total: number };
export type WatchlistAgentsResponse = { agents: string[]; total: number };

export type WazuhEvent = { type: string; timestamp: string; rule?: string; severity?: number; agent?: string; src_ip?: string | null };
export type WazuhLatestResponse = { events: WazuhEvent[]; total: number };
