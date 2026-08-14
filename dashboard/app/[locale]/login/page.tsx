"use client";

import { useState } from "react";

export default function LoginPage({ params }: { params: { locale: string } }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function login() {
    setBusy(true);
    setError("");
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      if (!res.ok) throw new Error("قيد التحقق تسجيل الدخول");
      window.location.href = `/${params.locale}`;
    } catch (e) {
      setError("تعذر تسجيل الدخول. تحقق من المستخدم وكلمة المرور.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main dir="rtl" className="min-h-screen bg-[#050816] text-slate-100 flex items-center justify-center p-6">
      <section className="w-full max-w-md rounded-3xl border border-white/10 bg-[#080b17] p-6 shadow-2xl">
        <div className="mb-6">
          <div className="text-xs text-cyan-300">S-XDR Console</div>
          <h1 className="mt-2 text-2xl font-black">تسجيل الدخول</h1>
          <p className="mt-1 text-sm text-slate-500">ادخل إلى مركز العمليات والتحقيق والاستجابة.</p>
        </div>

        <label className="mb-3 block">
          <span className="mb-1 block text-xs text-slate-400">المستخدم</span>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="w-full rounded-2xl border border-white/10 bg-black/30 px-3 py-2 outline-none focus:border-cyan-400/50"
          />
        </label>

        <label className="mb-4 block">
          <span className="mb-1 block text-xs text-slate-400">كلمة المرور</span>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") login();
            }}
            className="w-full rounded-2xl border border-white/10 bg-black/30 px-3 py-2 outline-none focus:border-cyan-400/50"
          />
        </label>

        {error ? <div className="mb-3 rounded-2xl border border-rose-400/30 bg-rose-500/10 p-3 text-xs text-rose-200">{error}</div> : null}

        <button
          onClick={login}
          disabled={busy}
          className="w-full rounded-2xl bg-cyan-400 px-4 py-2 font-black text-slate-950 disabled:opacity-50"
        >
          {busy ? "جار التحقق..." : "دخول"}
        </button>
      </section>
    </main>
  );
}
