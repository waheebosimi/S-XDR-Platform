"use client";

import Link from "next/link";
import { X } from "lucide-react";
import { ReactNode, useEffect } from "react";

type DrawerSize = "md" | "lg" | "xl";

function sizeClass(size: DrawerSize) {
  if (size === "md") return "xl:w-[30rem]";
  if (size === "xl") return "xl:w-[44rem]";
  return "xl:w-[36rem]";
}

export function drawerShiftClass(open: boolean, size: DrawerSize = "lg") {
  if (!open) return "";
  if (size === "md") return "xl:pr-[30rem]";
  if (size === "xl") return "xl:pr-[44rem]";
  return "xl:pr-[36rem]";
}

export function EntityDrawer({
  open,
  onClose,
  title,
  subtitle,
  trail,
  fullHref,
  fullLabel,
  size = "lg",
  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  trail?: string[];
  fullHref?: string;
  fullLabel?: string;
  size?: DrawerSize;
  footer?: ReactNode;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;

    function onKey(event: KeyboardEvent) {
      if (event.key === "Escape") onClose();
    }

    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  return (
    <>
      <div
        onClick={onClose}
        className={`fixed inset-0 z-40 bg-slate-950/40 transition-opacity duration-300 ${open ? "opacity-100" : "pointer-events-none opacity-0"}`}
      />
      <aside
        className={`fixed inset-y-0 right-0 z-50 w-full max-w-[94vw] ${sizeClass(size)} transform border-l border-white/8 bg-[#07101f]/96 shadow-2xl backdrop-blur transition-transform duration-300 ${open ? "translate-x-0" : "translate-x-full"}`}
        dir="rtl"
      >
        <div className="flex h-full flex-col">
          <div className="border-b border-white/8 px-5 py-4">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                {trail?.length ? (
                  <div className="mb-2 text-[11px] text-slate-400">
                    {trail.join(" > ")}
                  </div>
                ) : null}
                <div
                  className="text-lg font-black text-white"
                  style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }}
                >
                  {title}
                </div>
                {subtitle ? (
                  <div className="mt-1 text-sm leading-7 text-slate-300">{subtitle}</div>
                ) : null}
              </div>

              <div className="flex items-center gap-2">
                {fullHref ? (
                  <Link href={fullHref} className="sx-btn sx-btn-secondary">
                    {fullLabel || "فتح كامل"}
                  </Link>
                ) : null}
                <button type="button" onClick={onClose} className="sx-btn sx-btn-secondary">
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-5">
            {children}
          </div>

          {footer ? (
            <div className="border-t border-white/8 bg-[#07101f]/95 px-5 py-4">
              {footer}
            </div>
          ) : null}
        </div>
      </aside>
    </>
  );
}
