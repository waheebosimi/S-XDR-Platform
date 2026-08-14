"use client";

import { useState } from "react";

const COMMANDS = [
    { key: "ps", label: "ps (العمليات)" },
    { key: "sockets", label: "ss -tulpn (المنافذ)" },
    { key: "tmp", label: "ls /tmp" },
    { key: "journal", label: "journalctl -n 50" },
    { key: "authlog", label: "tail auth.log" },
];

export function LiveResponseConsole({
    agent,
}: {
    agent: string;
}) {
    const [command, setCommand] = useState("ps");
    const [pid, setPid] = useState("");
    const [reason, setReason] = useState("live_console");
    const [loading, setLoading] = useState(false);
    const [stdout, setStdout] = useState("");
    const [stderr, setStderr] = useState("");
    const [history, setHistory] = useState<string[]>([]);

    async function run() {
        setLoading(true);
        setStderr("");

        try {
            const payload: any = {
                agent,
                command,
                actor: "analyst",
                reason,
            };

            if (command === "kill_pid") payload.pid = pid;

            const res = await fetch("/api/response/live-console", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
            });

            const parsed = await res.json();
            setStdout(parsed?.stdout || "");
            setStderr(parsed?.stderr || "");
            setHistory((prev) => [`${command}${pid ? ` ${pid}` : ""}`, ...prev].slice(0, 8));
        } catch (e: any) {
            setStderr(String(e?.message || e));
            setStdout("");
        } finally {
            setLoading(false);
        }
    }

    return (
        <div className="rounded-2xl border border-white/8 bg-[#050814] p-4">
            <div className="font-black text-white">Live Response Console</div>
            <div className="mt-2 text-sm leading-7 text-slate-300">
                Console موجهة وآمنة لتنفيذ أوامر استجابة أساسية على الأصل.
            </div>

            <div className="mt-4 grid gap-3">
                <select
                    value={command}
                    onChange={(e) => setCommand(e.target.value)}
                    className="rounded-xl border border-white/10 bg-[#0b1220] px-3 py-2 text-sm text-white outline-none"
                >
                    {COMMANDS.map((item) => (
                        <option key={item.key} value={item.key}>
                            {item.label}
                        </option>
                    ))}
                    <option value="kill_pid">kill PID</option>
                </select>

                {command === "kill_pid" ? (
                    <input
                        value={pid}
                        onChange={(e) => setPid(e.target.value)}
                        placeholder="PID"
                        className="rounded-xl border border-white/10 bg-[#0b1220] px-3 py-2 text-sm text-white outline-none"
                    />
                ) : null}

                <input
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="سبب التنفيذ"
                    className="rounded-xl border border-white/10 bg-[#0b1220] px-3 py-2 text-sm text-white outline-none"
                />

                <button
                    type="button"
                    onClick={run}
                    disabled={loading}
                    className="sx-btn sx-btn-primary"
                >
                    {loading ? "جارٍ التنفيذ..." : "تشغيل الأمر"}
                </button>
            </div>

            {history.length ? (
                <div className="mt-4 rounded-xl border border-white/8 bg-black/20 p-3">
                    <div className="mb-2 text-xs font-bold text-slate-400">آخر الأوامر</div>
                    <div className="flex flex-wrap gap-2">
                        {history.map((item, idx) => (
                            <span
                                key={`${item}-${idx}`}
                                className="rounded-full border border-white/10 bg-white/[0.04] px-2 py-1 text-xs text-slate-300"
                            >
                                {item}
                            </span>
                        ))}
                    </div>
                </div>
            ) : null}

            <div className="mt-4 rounded-2xl border border-white/8 bg-black p-4 font-mono text-xs text-emerald-300">
                <div className="mb-2 text-slate-400">$ output</div>
                <pre className="max-h-[260px] overflow-auto whitespace-pre-wrap break-all">
                    {stdout || "لا يوجد خرج بعد."}
                </pre>
            </div>

            {stderr ? (
                <div className="mt-3 rounded-xl border border-red-500/20 bg-red-500/10 p-3 font-mono text-xs text-red-200">
                    <pre className="overflow-auto whitespace-pre-wrap break-all">{stderr}</pre>
                </div>
            ) : null}
        </div>
    );
}