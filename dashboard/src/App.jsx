import { useCallback, useEffect, useState } from "react";

// SECURITY: tool names, arguments and sources can be written by an attacker.
// React shows {values} as plain text. Never use dangerouslySetInnerHTML here,
// and never turn an address from an event into a clickable link.

const STATUS = {
  ALLOWED: ["Allowed", "bg-emerald-950 text-emerald-300"],
  APPROVED: ["You approved", "bg-emerald-950 text-emerald-300"],
  WAITING: ["Waiting for you", "bg-amber-400 text-slate-950"],
  BLOCKED: ["Blocked", "bg-rose-950 text-rose-300"],
  DENIED: ["You denied", "bg-rose-950 text-rose-300"],
  EXPIRED: ["Timed out, blocked", "bg-rose-950 text-rose-300"],
};
const STOPPED = ["BLOCKED", "DENIED", "EXPIRED"];

function readToken() {
  const match = window.location.hash.match(/token=([^&]+)/);
  if (match) {
    sessionStorage.setItem("token", match[1]);
    window.history.replaceState(null, "", "/");
  }
  return sessionStorage.getItem("token") ?? "";
}
const TOKEN = readToken();

async function api(path, options = {}) {
  const headers = { "X-Quaywall-Token": TOKEN, "Content-Type": "application/json" };
  const response = await fetch(`/api${path}`, { ...options, headers });
  const data = await response.json();
  if (!response.ok) throw new Error(data.detail ?? "Request failed");
  return data;
}

function Args({ args }) {
  return (
    <dl className="mt-2 max-h-60 space-y-1 overflow-y-auto font-mono text-xs">
      {Object.entries(args).map(([name, value]) => (
        <div key={name} className="flex gap-2">
          <dt className="shrink-0 text-slate-400">{name}</dt>
          <dd className="min-w-0 break-words whitespace-pre-wrap text-slate-200">
            {typeof value === "string" ? value : JSON.stringify(value)}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Sources({ sources }) {
  if (!sources.length) return null;
  return (
    <p className="mt-2 text-sm break-words text-amber-300">
      Untrusted content read before this: {sources.join(", ")}
    </p>
  );
}

function Approval({ event, now, onAnswer }) {
  const seconds = Math.max(0, Math.ceil(event.expires - now));
  return (
    <li className="rounded-lg border border-amber-400/60 bg-slate-900 p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="font-mono font-semibold break-all text-white">{event.tool}</h3>
        <span className="text-sm text-amber-300 tabular-nums">Blocked in {seconds}s if you do nothing</span>
      </div>
      <p className="mt-1 text-sm">{event.reason}</p>
      <Args args={event.args} />
      <Sources sources={event.sources} />
      <div className="mt-4 flex gap-3">
        <button
          onClick={() => onAnswer(event.id, "DENIED")}
          className="rounded-md bg-slate-100 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-white"
        >
          Deny
        </button>
        <button
          onClick={() => onAnswer(event.id, "APPROVED")}
          className="rounded-md border border-slate-500 px-4 py-2 text-sm font-semibold hover:bg-slate-800"
        >
          Approve
        </button>
      </div>
    </li>
  );
}

function Event({ event }) {
  const [label, colour] = STATUS[event.status];
  const critical = event.severity === "critical";
  return (
    <li className={`grid gap-x-4 gap-y-2 px-4 py-3 md:grid-cols-[5.5rem_10rem_1fr] ${critical ? "bg-rose-950/40" : ""}`}>
      <time className="text-sm text-slate-400 tabular-nums">
        {new Date(event.time * 1000).toLocaleTimeString()}
      </time>
      <div className="space-y-1">
        <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ${colour}`}>{label}</span>
        {critical && <p className="text-xs font-bold text-rose-300">CRITICAL ALERT</p>}
      </div>
      <div className="min-w-0">
        <h3 className="font-mono text-sm font-semibold break-all text-white">{event.tool}</h3>
        <p className="mt-1 text-sm">{event.reason}</p>
        <Args args={event.args} />
        <Sources sources={event.sources} />
        {event.findings.length > 0 && (
          <p className="mt-2 text-sm text-orange-300">Found in the result: {event.findings.join(", ")}</p>
        )}
        <p className="mt-2 text-xs text-slate-400">
          Rule {event.rules.join(", ")} · session {event.session} · risk {event.risk}/100
        </p>
      </div>
    </li>
  );
}

export default function App() {
  const [events, setEvents] = useState([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [now, setNow] = useState(Date.now() / 1000);

  const refresh = useCallback(async () => {
    try {
      setEvents(await api("/events"));
      setError("");
    } catch (problem) {
      setError(problem.message);
    }
    setNow(Date.now() / 1000);
  }, []);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 1000);
    return () => clearInterval(timer);
  }, [refresh]);

  async function answer(id, value) {
    setNotice("");
    try {
      await api(`/events/${id}/answer`, { method: "POST", body: JSON.stringify({ answer: value }) });
    } catch (problem) {
      setNotice(problem.message);
    }
    refresh();
  }

  const waiting = events.filter((event) => event.status === "WAITING");
  const critical = events.filter((event) => event.severity === "critical").length;
  const stopped = events.filter((event) => STOPPED.includes(event.status)).length;

  return (
    <main className="mx-auto max-w-5xl px-4 py-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Quaywall</h1>
          <p className="text-sm text-slate-400">Every action your AI agent tried, newest first</p>
        </div>
        <p className="text-sm text-slate-300 tabular-nums">
          {events.length} actions, {stopped} stopped, {critical} critical
        </p>
      </header>

      <div role="alert">
        {error && (
          <p className="mt-6 rounded-lg bg-rose-950 p-4 text-sm text-rose-200">
            Not connected: {error} Actions that need approval will time out and be blocked.
          </p>
        )}
        {notice && <p className="mt-6 rounded-lg bg-slate-800 p-4 text-sm">{notice}</p>}
      </div>

      {waiting.length > 0 && (
        <section className="mt-8">
          <h2 className="font-semibold text-white">Needs your answer</h2>
          <ul className="mt-3 space-y-3">
            {waiting.map((event) => (
              <Approval key={event.id} event={event} now={now} onAnswer={answer} />
            ))}
          </ul>
        </section>
      )}

      <section className="mt-8">
        <h2 className="font-semibold text-white">Activity</h2>
        {events.length === 0 ? (
          <p className="mt-3 text-sm text-slate-400">Nothing yet. Actions appear here when an agent uses a tool.</p>
        ) : (
          <ul className="mt-3 divide-y divide-slate-800 rounded-lg border border-slate-800">
            {events.map((event) => (
              <Event key={event.id} event={event} />
            ))}
          </ul>
        )}
      </section>
    </main>
  );
}
