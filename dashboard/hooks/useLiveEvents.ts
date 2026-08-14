"use client";

import { useEffect, useRef, useState } from "react";

export type LiveStatus = "live" | "reconnecting" | "offline";
export type LiveEvent = {
  id?: string;
  type?: string;
  kind?: string;
  time?: string;
  created_at?: string;
  source?: string;
  asset?: string;
  case_id?: string;
  risk_score?: number;
  summary?: string;
  payload?: Record<string, any>;
};

function eventKey(ev: LiveEvent) {
  return [ev.type || ev.kind || "event", ev.id || ev.payload?.id || ev.case_id || ev.asset || "", ev.time || ev.payload?.time || ""].join(":");
}

export function liveStatusLabel(status: LiveStatus) {
  if (status === "live") return "مباشر";
  if (status === "reconnecting") return "يعيد الاتصال";
  return "غير متصل";
}

export function useLiveEvents(options?: {
  types?: string[];
  onEvent?: (event: LiveEvent) => void;
  onFallback?: () => void;
  fallbackMs?: number;
  throttleMs?: number;
}) {
  const [status, setStatus] = useState<LiveStatus>("reconnecting");
  const [lastEventAt, setLastEventAt] = useState("");
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [newItemsCount, setNewItemsCount] = useState(0);
  const statusRef = useRef<LiveStatus>("reconnecting");
  const seen = useRef<Map<string, number>>(new Map());
  const lastEmit = useRef(0);
  const lastRealEventAt = useRef(0);
  const onEventRef = useRef(options?.onEvent);
  const onFallbackRef = useRef(options?.onFallback);
  onEventRef.current = options?.onEvent;
  onFallbackRef.current = options?.onFallback;

  useEffect(() => {
    const fallbackMs = Math.max(30000, options?.fallbackMs || 30000);
    const throttleMs = Math.max(10000, options?.throttleMs || 12000);
    const allowed = new Set((options?.types || []).filter(Boolean));
    let source: EventSource | null = null;
    let closed = false;
    let authBlocked = false;
    let reconnectTimer: number | undefined;

    async function isAuthenticated() {
      try {
        const res = await fetch("/api/auth/me", { cache: "no-store" });
        return res.ok;
      } catch {
        return true;
      }
    }

    function accept(raw: MessageEvent) {
      let ev: LiveEvent;
      try {
        ev = JSON.parse(raw.data || "{}");
      } catch {
        return;
      }
      ev.type = ev.type || ev.kind;
      if (allowed.size && ev.type && !allowed.has(ev.type) && ev.type !== "heartbeat" && ev.type !== "hello") return;
      const key = eventKey(ev);
      if (seen.current.has(key)) return;
      seen.current.set(key, Date.now());
      if (seen.current.size > 300) {
        for (const old of Array.from(seen.current.keys()).slice(0, 80)) seen.current.delete(old);
      }
      statusRef.current = "live";
      setStatus("live");
      setLastEventAt(ev.time || ev.created_at || new Date().toISOString());
      if (ev.type !== "heartbeat" && ev.type !== "hello") {
        lastRealEventAt.current = Date.now();
        setNewItemsCount((x) => x + 1);
        setEvents((rows) => [ev, ...rows].slice(0, 50));
        const now = Date.now();
        if (now - lastEmit.current >= throttleMs) {
          lastEmit.current = now;
          onEventRef.current?.(ev);
        }
      }
    }

    async function connect() {
      if (closed || authBlocked) return;
      if (!(await isAuthenticated())) {
        authBlocked = true;
        statusRef.current = "offline";
        setStatus("offline");
        return;
      }
      try {
        source = new EventSource("/api/stream/events");
        source.onopen = () => { statusRef.current = "live"; setStatus("live"); };
        source.onmessage = accept;
        source.onerror = async () => {
          source?.close();
          source = null;
          if (closed) return;
          if (!(await isAuthenticated())) {
            authBlocked = true;
            statusRef.current = "offline";
            setStatus("offline");
            return;
          }
          statusRef.current = "reconnecting";
          setStatus("reconnecting");
          window.clearTimeout(reconnectTimer);
          reconnectTimer = window.setTimeout(connect, 5000);
        };
      } catch {
        statusRef.current = "offline";
        setStatus("offline");
      }
    }

    connect();
    const poll = window.setInterval(() => {
      if (authBlocked) return;
      const quiet = Date.now() - lastRealEventAt.current;
      if (statusRef.current !== "live" || quiet >= fallbackMs) onFallbackRef.current?.();
    }, fallbackMs);

    return () => {
      closed = true;
      window.clearInterval(poll);
      window.clearTimeout(reconnectTimer);
      source?.close();
    };
  }, [options?.fallbackMs, options?.throttleMs, JSON.stringify(options?.types || [])]);

  return { status, label: liveStatusLabel(status), lastEventAt, events, newItemsCount, resetNewItemsCount: () => setNewItemsCount(0) };
}
