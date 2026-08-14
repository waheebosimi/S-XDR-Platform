"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  "http://localhost:8000";

export function LiveEventsBridge() {
  const router = useRouter();

  useEffect(() => {
    let source: EventSource | null = null;

    try {
      source = new EventSource(`${API_BASE}/stream/events`);
      source.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (!data?.kind) return;
          if (data.kind === "ping" || data.kind === "hello") return;
          router.refresh();
        } catch {
          router.refresh();
        }
      };
    } catch {
      //
    }

    return () => {
      try {
        source?.close();
      } catch {
        //
      }
    };
  }, [router]);

  return null;
}
