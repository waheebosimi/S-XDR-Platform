"use client";
import { useEffect, useRef } from "react";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

export function SilentLivePulse({
  onPulse,
  intervalMs = 15000,
  throttleMs = 1000,
}: {
  onPulse: () => void;
  intervalMs?: number;
  throttleMs?: number;
}) {
  const lastRunRef = useRef(0);
  const scheduledRef = useRef<any>(null);

  useEffect(() => {
    let source: EventSource | null = null;
    let timer: any = null;

    const run = () => {
      const now = Date.now();
      const since = now - lastRunRef.current;
      if (since >= throttleMs) {
        lastRunRef.current = now;
        onPulse();
        return;
      }
      if (scheduledRef.current) return;
      scheduledRef.current = setTimeout(() => {
        lastRunRef.current = Date.now();
        scheduledRef.current = null;
        onPulse();
      }, throttleMs - since);
    };

    timer = setInterval(run, intervalMs);

    try {
      source = new EventSource(`${API_BASE}/stream/events`);
      source.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (!data?.kind || data.kind === "ping" || data.kind === "hello") return;
        } catch {}
        run();
      };
    } catch {}

    const onFocus = () => run();
    const onVisible = () => { if (document.visibilityState === "visible") run(); };

    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisible);

    return () => {
      try { source?.close(); } catch {}
      try { clearInterval(timer); } catch {}
      try { if (scheduledRef.current) clearTimeout(scheduledRef.current); } catch {}
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [onPulse, intervalMs, throttleMs]);

  return null;
}
