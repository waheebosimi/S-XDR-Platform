"use client";

import { Check, Loader2 } from "lucide-react";
import { ReactNode, useState } from "react";

export function DrawerActionButton({
  label,
  onAction,
  icon,
  variant = "primary",
  className = "",
}: {
  label: string;
  onAction: () => Promise<void> | void;
  icon?: ReactNode;
  variant?: "primary" | "secondary";
  className?: string;
}) {
  const [state, setState] = useState<"idle" | "loading" | "success" | "error">("idle");

  async function run() {
    if (state === "loading") return;
    setState("loading");
    try {
      await onAction();
      setState("success");
      setTimeout(() => setState("idle"), 1400);
    } catch {
      setState("error");
      setTimeout(() => setState("idle"), 1800);
    }
  }

  const base =
    variant === "primary" ? "sx-btn sx-btn-primary" : "sx-btn sx-btn-secondary";

  return (
    <button type="button" onClick={run} className={`${base} ${className}`} disabled={state === "loading"}>
      {state === "loading" ? (
        <Loader2 className="h-4 w-4 animate-spin" />
      ) : state === "success" ? (
        <Check className="h-4 w-4 text-emerald-300" />
      ) : (
        icon || null
      )}
      <span>{state === "success" ? "تم" : label}</span>
    </button>
  );
}
