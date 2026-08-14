import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

export type ShieldStatus = "protected" | "watch" | "degraded" | "quarantined";
export type ContainmentStatus = "normal" | "monitored" | "restricted" | "isolated" | "recovering";
export type MonitoringLevel = "standard" | "elevated" | "high" | "critical";
export type ResponsePosture = "passive" | "investigating" | "containing" | "remediating" | "recovered";

export type AssetSecurityState = {
  agent: string;
  shield_status: ShieldStatus;
  containment_status: ContainmentStatus;
  monitoring_level: MonitoringLevel;
  response_posture: ResponsePosture;
  health_score: number;
  policy_version: string;
  policy_sync_status: "ok" | "stale" | "unknown";
  last_policy_sync_at?: string | null;
  last_containment_change_at?: string | null;
  last_response_action?: string | null;
  notes?: string | null;
};

type Persisted = {
  assets: Record<string, AssetSecurityState>;
  timeline: ResponseTimelineEvent[];
};
const DATA_DIR = path.join(process.cwd(), ".data");
const STATE_FILE = path.join(DATA_DIR, "security-state.json");

function nowIso() {
  return new Date().toISOString();
}

function defaultState(agent: string): AssetSecurityState {
  return {
    agent,
    shield_status: "protected",
    containment_status: "normal",
    monitoring_level: "standard",
    response_posture: "passive",
    health_score: 92,
    policy_version: "2026.04-default",
    policy_sync_status: "unknown",
    last_policy_sync_at: null,
    last_containment_change_at: null,
    last_response_action: null,
    notes: null,
  };
}

export async function addTimelineEvent(
  agent: string,
  event: Omit<ResponseTimelineEvent, "id" | "timestamp" | "agent">
) {
  const store = await ensureStore();
  store.timeline.unshift({
    id: `${agent}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: nowIso(),
    agent,
    ...event,
  });
  await saveStore(store);
}

async function ensureStore(): Promise<Persisted> {
  try {
    const raw = await readFile(STATE_FILE, "utf-8");
    const parsed = JSON.parse(raw);
    return {
      assets: parsed?.assets || {},
      timeline: Array.isArray(parsed?.timeline) ? parsed.timeline : [],
    };
  } catch {
    await mkdir(DATA_DIR, { recursive: true });
    const seed: Persisted = { assets: {}, timeline: [] };
    await writeFile(STATE_FILE, JSON.stringify(seed, null, 2), "utf-8");
    return seed;
  }
}

async function saveStore(store: Persisted) {
  await mkdir(DATA_DIR, { recursive: true });
  await writeFile(STATE_FILE, JSON.stringify(store, null, 2), "utf-8");
}

export async function ensureAssetSeed(agent: string, hints?: Partial<AssetSecurityState>) {
  const store = await ensureStore();
  if (!store.assets[agent]) {
    store.assets[agent] = { ...defaultState(agent), ...(hints || {}), agent };
    await saveStore(store);
  }
  return store.assets[agent];
}

export async function listAssetStates() {
  const store = await ensureStore();
  return store.assets || {};
}

export async function upsertAssetState(
  agent: string,
  patch: Partial<AssetSecurityState>,
  event?: Omit<ResponseTimelineEvent, "id" | "timestamp" | "agent">
) {
  const store = await ensureStore();
  const previous = store.assets[agent] || defaultState(agent);

  const next: AssetSecurityState = {
    ...previous,
    ...patch,
    agent,
  };

  store.assets[agent] = next;

  if (event) {
    store.timeline.unshift({
      id: `${agent}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: nowIso(),
      agent,
      ...event,
    });
  }

  await saveStore(store);
  return next;
}

export type ResponseTimelineEvent = {
  id: string;
  agent: string;
  timestamp: string;
  actor: string;
  type:
  | "detected"
  | "recommended"
  | "approved"
  | "state_change"
  | "contained"
  | "remediated"
  | "policy_sync"
  | "manual_note";
  title: string;
  reason?: string | null;
  linked_case_id?: string | null;
  linked_alert_id?: string | null;
  previous_state?: string | null;
  new_state?: string | null;
  metadata?: Record<string, any>;
};