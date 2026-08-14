import { apiGet } from "./client";

export type HealthResponse = {
  status: string;
  timestamp: string;
  redis: string;
  wazuh: string;
  uptime: number;
};

export type AgentInventory = {
  agent: {
    id: string;
    name: string;
    ip?: string | null;
    status?: string | null;
    last_keepalive?: string | null;
    version?: string | null;
    os_name?: string | null;
    os_version?: string | null;
    os_platform?: string | null;
    os_arch?: string | null;
  };
  os: Record<string, any>;
  hardware: Record<string, any>;
  counts: {
    packages: number;
    ports: number;
    processes: number;
  };
  samples: {
    packages: Record<string, any>[];
    ports: Record<string, any>[];
    processes: Record<string, any>[];
  };
};

export type AiCaseAnalysis = {
  case_id: string;
  engine_mode: string;
  analyzed_at: string;
  summary_ar: string;
  scenario_ar: string;
  analyst_notes_ar: string;
  chosen_playbook: string;
  playbook_steps_ar: string[];
  priority_delta: number;
  final_priority_score: number;
  next_steps_ar: string[];
  recommended_actions: string[];
  safe_auto_action?: string | null;
  tuning_suggestions: string[];
  similar_cases: {
    id: string;
    title_ar: string;
    case_type: string;
    risk_level: string;
    similarity: number;
  }[];
};

export type StatsResponse = {
  stats: {
    wazuh_events_processed: number;
    suricata_events_processed: number;
    correlated_events: number;
    incidents_created: number;
    start_time: string;
  };
  cached_keys: number;
};

export type CorrelationItem = {
  source_ip: string;
  event_count: number;
  severity_sum?: number;
  correlated_at: string;
  events?: any[] | null;
};

export type CorrelationsResponse = {
  correlations: CorrelationItem[];
  total: number;
};

export type IncidentItem = {
  id: string;
  title?: string;
  status?: string;
  severity?: number;
  evidence?: any[];
  source_ip?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  description?: string | null;
  recommended_actions?: string[] | null;
};

export type IncidentsResponse = {
  incidents: IncidentItem[];
  total: number;
};

export type WazuhLatestEvent = {
  type?: string;
  timestamp?: string;
  rule?: string;
  severity?: number;
  agent?: string | null;
  src_ip?: string | null;
  raw?: any;
};

export type WazuhLatestResponse = {
  events: WazuhLatestEvent[];
  total: number;
};

export type ResponseQueueItem = {
  id: string;
  action: string;
  target_type: "ip" | "agent" | "none";
  target_value?: string | null;
  risk: "low" | "medium" | "high";
  mode: "manual" | "auto";
  status: "جاهز للتنفيذ" | "تم التنفيذ" | "rejected";
  reason: string;
  source: "wazuh" | "suricata" | "sxdr";
  recommendation_id?: string | null;
  incident_id?: string | null;
  created_at: string;
};

export type ResponseQueueResponse = {
  items: ResponseQueueItem[];
  total: number;
};


export type RecommendationItem = {
  id?: string;
  recommendation_id?: string | null;
  case_id?: string | null;

  action: string;
  target_type: "ip" | "agent" | "host" | "none";
  target_value?: string | null;

  risk: "low" | "medium" | "high" | "critical";
  confidence?: number;

  source: "wazuh" | "suricata" | "sxdr";
  reason?: string | null;

  title_ar?: string | null;
  rationale_ar?: string | null;
  mode?: "manual" | "auto";

  incident_id?: string | null;
  created_at?: string | null;
};

export type ResponseAction = {
  id: string;
  kind: string;
  target?: string | null;
  target_type?: string | null;
  reason?: string | null;
  result: "success" | "denied" | "error";
  details?: Record<string, any>;
  created_at: string;
};



export type ActionsResponse = {
  actions: ResponseAction[];
  total: number;
};

export type WatchlistIpsResponse = {
  ips: string[];
  total: number;
};

export type WatchlistAgentsResponse = {
  agents: string[];
  total: number;
};

export type WazuhAlert = {
  timestamp: string;
  first_seen?: string;
  last_seen?: string;
  count?: number;
  title_ar?: string | null;
  category_ar?: string | null;
  rule: string;
  severity: number;
  agent: string;
  agent_id?: string | null;
  agent_ip?: string | null;
  hostname?: string | null;
  src_ip?: string | null;
  groups: string[];
  mitre: {
    id: string[];
    tactic: string[];
    technique: string[];
  };
  raw: any;
};

export type WazuhAlertsResponse = {
  alerts: WazuhAlert[];
  total: number;
  agent?: string;
};

export type WazuhAgent = {
  name: string;
  agent_id?: string | null;
  ip?: string | null;
  hostname?: string | null;
  last_seen: string;
  alerts_count: number;
  max_severity: number;
  last_rule: string;
  status: string;
};

export type WazuhAgentsResponse = {
  agents: WazuhAgent[];
  total: number;
};

export type WazuhAgentSummaryResponse = {
  agent: WazuhAgent;
};


export type CaseItem = {
  id: string;
  case_type: string;
  title_ar: string;
  summary_ar: string;
  target_type: string;
  target_value: string;
  entity_key: string;
  status: string;
  risk_score: number;
  risk_level: "low" | "medium" | "high" | "critical";
  confidence: number;
  opened_at: string;
  updated_at: string;
  pattern_ids: string[];
  families: string[];
  sources: string[];
  evidence: any[];
  reasons_ar: string[];
};

export type DecisionQueueItem = {
  id: string;
  action: string;
  target_type: string;
  target_value?: string | null;
  risk: "low" | "medium" | "high";
  mode: "manual" | "auto";
  status: string;
  reason: string;
  source: string;
  recommendation_id?: string | null;
  incident_id?: string | null;
  created_at: string;
};

export const sxdr = {
  health(): Promise<HealthResponse> {
    return apiGet("/health");
  },


  caseById(id: string): Promise<{ case: CaseItem | null }> {
    return apiGet(`/cases/${id}`);
  },

  aiCaseAnalysis(caseId: string): Promise<{ analysis: AiCaseAnalysis }> {
    return apiGet(`/ai/cases/${caseId}/analysis`);
  },

  agentInventory(agentName: string, sampleLimit = 10): Promise<AgentInventory> {
    return apiGet(`/wazuh/agents/${encodeURIComponent(agentName)}/inventory?sample_limit=${sampleLimit}`);
  },

  stats(): Promise<StatsResponse> {
    return apiGet("/stats");
  },

  correlations(limit = 50): Promise<CorrelationsResponse> {
    return apiGet(`/correlations/active?limit=${limit}&include_events=0`);
  },

  incidents(limit = 50): Promise<IncidentsResponse> {
    return apiGet(`/incidents?limit=${limit}&include_evidence=0`);
  },

  incidentById(id: string): Promise<{ incident: IncidentItem | null }> {
    return apiGet(`/incidents/${id}`);
  },

  wazuhLatest(limit = 20): Promise<WazuhLatestResponse> {
    return apiGet(`/events/wazuh/latest?limit=${limit}`);
  },

  wazuhAgentAlertsHistory(
    agentName: string,
    options?: { limit?: number; page?: number; severityMin?: number; q?: string }
  ): Promise<{ alerts: WazuhAlert[]; total: number; page: number; limit: number; agent: string }> {
    const params = new URLSearchParams();
    params.set("limit", String(options?.limit || 50));
    params.set("page", String(options?.page || 1));
    if ((options?.severityMin || 0) > 0) params.set("severity_min", String(options?.severityMin));
    if (options?.q) params.set("q", options.q);
    return apiGet(`/wazuh/agents/${encodeURIComponent(agentName)}/alerts/history?${params.toString()}`);
  },

  wazuhAlertsLatest(
    limit = 20,
    options?: { mode?: "summary" | "timeline"; includeOperational?: boolean }
  ): Promise<WazuhAlertsResponse> {
    const params = new URLSearchParams();
    params.set("limit", String(limit));
    params.set("mode", options?.mode || "summary");
    if (options?.includeOperational) params.set("include_operational", "true");
    return apiGet(`/wazuh/alerts/latest?${params.toString()}`);
  },

  wazuhAgentAlerts(
    agentName: string,
    limit = 50,
    options?: { mode?: "summary" | "timeline"; includeOperational?: boolean }
  ): Promise<WazuhAlertsResponse> {
    const params = new URLSearchParams();
    params.set("limit", String(limit));
    params.set("mode", options?.mode || "summary");
    if (options?.includeOperational) params.set("include_operational", "true");
    return apiGet(`/wazuh/agents/${encodeURIComponent(agentName)}/alerts?${params.toString()}`);
  },
  wazuhAgents(limit = 100): Promise<WazuhAgentsResponse> {
    return apiGet(`/wazuh/agents?limit=${limit}`);
  },

  wazuhAgent(agentName: string): Promise<WazuhAgentSummaryResponse> {
    return apiGet(`/wazuh/agents/${encodeURIComponent(agentName)}`);
  },



  casesLatest(limit = 30): Promise<{ cases: CaseItem[]; total: number }> {
    return apiGet(`/cases/latest?limit=${limit}`);
  },

  decisionPending(limit = 30): Promise<{ items: DecisionQueueItem[]; total: number }> {
    return apiGet(`/decision/جاهز للتنفيذ?limit=${limit}`);
  },

  decisionHistory(limit = 30): Promise<{ items: DecisionQueueItem[]; total: number }> {
    return apiGet(`/decision/history?limit=${limit}`);
  },


  responsePending(limit = 50): Promise<ResponseQueueResponse> {
    return apiGet(`/response/queue/جاهز للتنفيذ?limit=${limit}`);
  },

  responseHistory(limit = 50): Promise<ResponseQueueResponse> {
    return apiGet(`/response/queue/history?limit=${limit}`);
  },

  responseActions(limit = 50): Promise<ActionsResponse> {
    return apiGet(`/response/actions?limit=${limit}`);
  },

  recommendationsLatest(limit = 30): Promise<{ recommendations: RecommendationItem[]; total: number }> {
    return apiGet(`/recommendations/latest?limit=${limit}`);
  },

  watchlistIps(): Promise<WatchlistIpsResponse> {
    return apiGet(`/response/watchlist/ips`);
  },

  watchlistAgents(): Promise<WatchlistAgentsResponse> {
    return apiGet(`/response/watchlist/agents`);
  },

  async executeQueueItem(id: string) {
    const base = process.env.NEXT_PUBLIC_SXDR_API_BASE || "http://localhost:8000";
    const res = await fetch(`${base}/response/queue/${id}/execute`, {
      method: "POST",
      cache: "no-store",
    });
    if (!res.ok) throw new Error(`Failed to execute queue item ${id}`);
    return res.json();
  },

  async rejectQueueItem(id: string) {
    const base = process.env.NEXT_PUBLIC_SXDR_API_BASE || "http://localhost:8000";
    const res = await fetch(`${base}/response/queue/${id}/reject`, {
      method: "POST",
      cache: "no-store",
    });
    if (!res.ok) throw new Error(`Failed to reject queue item ${id}`);
    return res.json();
  },

  async executeAutoQueue() {
    const base = process.env.NEXT_PUBLIC_SXDR_API_BASE || "http://localhost:8000";
    const res = await fetch(`${base}/response/queue/execute-auto`, {
      method: "POST",
      cache: "no-store",
    });
    if (!res.ok) throw new Error("Failed to execute auto queue");
    return res.json();
  },
};

