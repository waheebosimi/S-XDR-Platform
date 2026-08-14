"use client";
export function ConfirmationModal({
  open, title, message, confirmLabel, cancelLabel, danger = false, onCancel, onConfirm,
}: { open: boolean; title: string; message: string; confirmLabel: string; cancelLabel: string; danger?: boolean; onCancel: () => void; onConfirm: () => void; }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-[70]">
      <button type="button" className="absolute inset-0 bg-black/60" onClick={onCancel} />
      <div className="absolute left-1/2 top-1/2 w-full max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-3xl border border-white/10 bg-[#0b1220] p-6 shadow-2xl">
        <div style={{ fontFamily: "Cairo, Tajawal, system-ui, sans-serif" }} className="text-xl font-black text-white">{title}</div>
        <div style={{ fontFamily: "Tajawal, Cairo, system-ui, sans-serif" }} className="mt-3 text-sm leading-8 text-slate-300">{message}</div>
        <div className="mt-6 flex flex-wrap justify-end gap-2">
          <button type="button" onClick={onCancel} className="sx-btn sx-btn-secondary">{cancelLabel}</button>
          <button type="button" onClick={onConfirm} className={`sx-btn ${danger ? "bg-rose-600 hover:bg-rose-500" : "sx-btn-primary"}`}>{confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}
