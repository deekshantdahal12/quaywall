import { useCallback, useEffect, useState } from "react";
import { api, loadAll } from "./api.js";
import { Approval, EventDetail, Panel, Row, Tag, Timeline, ToolReview } from "./parts.jsx";
import { clock, RESULT } from "./words.js";

const EMPTY = { status: null, events: [], attacks: [], tools: [] };

function Tab({ name, count, current, onOpen }) {
  const active = name === current;
  return (
    <button
      onClick={() => onOpen(name)}
      aria-current={active ? "page" : undefined}
      className={`h-12 border-b-2 ${active ? "border-primary font-semibold text-primary" : "border-transparent text-soft hover:text-ink"}`}
    >
      {name}
      {count > 0 && <span className="ml-1.5 rounded bg-wait-pale px-1.5 text-xs font-semibold text-wait">{count}</span>}
    </button>
  );
}

function Label({ name, value }) {
  return <span className="text-xs text-soft">{name} <strong className="text-ink">{value}</strong></span>;
}

export default function App() {
  const [data, setData] = useState(EMPTY);
  const [tab, setTab] = useState("Live");
  const [eventId, setEventId] = useState(null);
  const [attackId, setAttackId] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [now, setNow] = useState(Date.now() / 1000);

  const refresh = useCallback(async () => {
    try {
      setData(await loadAll());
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

  async function send(path, body) {
    setNotice("");
    try {
      await api(path, body);
    } catch (problem) {
      setNotice(problem.message);
    }
    refresh();
  }
  const answer = (id, value) => send(`/events/${id}/answer`, { answer: value });
  const review = (tool, approve) =>
    send(`/tools/${encodeURIComponent(tool.name)}/review`, { hash: tool.hash, approve });

  const { status, events, attacks, tools } = data;
  const waiting = events.filter((event) => event.status === "WAITING");
  const toReview = tools.filter((tool) => !tool.usable && tool.decision === "REVIEW");
  const rejected = tools.filter((tool) => !tool.usable && tool.decision === "REJECTED");

  const event = events.find((item) => item.id === eventId);
  const attackOfEvent = event
    ? attacks.find((attack) => attack.id === event.id || attack.steps.some((step) => step.id === event.id))
    : attacks[0];
  const attack = attacks.find((item) => item.id === attackId) ?? attacks[0];

  const reviews = (list) => (
    <ul className="space-y-3">
      {list.map((tool) => <ToolReview key={tool.name} tool={tool} onReview={review} />)}
    </ul>
  );

  return (
    <div className="flex min-h-screen flex-col lg:h-screen">
      <header className="flex flex-wrap items-center gap-x-6 border-b border-line bg-panel px-4">
        <h1 className="text-xl font-semibold">Quaywall</h1>
        <nav className="flex gap-5">
          <Tab name="Live" count={waiting.length} current={tab} onOpen={setTab} />
          <Tab name="Attacks" count={attacks.length} current={tab} onOpen={setTab} />
          <Tab name="Tools" count={toReview.length} current={tab} onOpen={setTab} />
        </nav>
        {status && (
          <p className="flex flex-wrap gap-x-4 py-2 lg:ml-auto">
            <Label name="Mode" value={status.mode} />
            <Label name="Rules" value={status.rules} />
            <Label name="Servers" value={status.servers.join(", ")} />
          </p>
        )}
      </header>

      {status?.mode === "monitor" && (
        <p className="bg-wait-pale px-4 py-2 font-semibold text-wait">
          Monitor mode: Quaywall only writes a log. Nothing is being stopped.
        </p>
      )}
      <div role="alert">
        {error && (
          <p className="bg-stop-pale px-4 py-2 text-stop">
            Not connected. {error} Actions that need approval will time out and be blocked.
          </p>
        )}
        {notice && <p className="bg-wait-pale px-4 py-2 text-wait">{notice}</p>}
      </div>

      {tab === "Live" && (
        <main className="grid min-h-0 flex-1 lg:grid-cols-[2fr_3fr]">
          <div className="border-line bg-panel lg:overflow-y-auto lg:border-r">
            {waiting.length > 0 && (
              <section className="border-b border-line bg-wait-wash p-4">
                <h2 className="mb-3 text-base font-semibold">Needs your answer</h2>
                <ul className="space-y-3">
                  {waiting.map((item) => <Approval key={item.id} event={item} now={now} onAnswer={answer} />)}
                </ul>
              </section>
            )}
            <h2 className="border-b border-line px-4 py-3 text-base font-semibold">Activity</h2>
            {events.length === 0 && (
              <p className="p-4 text-soft">Nothing yet. Actions appear here when an agent uses a tool.</p>
            )}
            <ul>
              {events.map((item) => (
                <Row key={item.id} event={item} selected={item.id === eventId} onSelect={setEventId} />
              ))}
            </ul>
          </div>
          <div className="p-4 lg:overflow-y-auto lg:p-6">
            {attackOfEvent && <Panel title="Possible attack"><Timeline attack={attackOfEvent} /></Panel>}
            {event && !attackOfEvent && (
              <Panel title="Action">
                <div className="rounded-md border border-line bg-panel p-4"><EventDetail event={event} /></div>
              </Panel>
            )}
            {toReview.length > 0 && <Panel title="Tools to review">{reviews(toReview)}</Panel>}
            {!attackOfEvent && !event && toReview.length === 0 && (
              <p className="text-soft">No possible attacks and no tools to review.</p>
            )}
          </div>
        </main>
      )}

      {tab === "Attacks" && (
        <main className="grid min-h-0 flex-1 lg:grid-cols-[2fr_3fr]">
          <ul className="border-line bg-panel lg:overflow-y-auto lg:border-r">
            {attacks.length === 0 && <li className="p-4 text-soft">No possible attacks so far.</li>}
            {attacks.map((item) => (
              <li key={item.id}>
                <button
                  onClick={() => setAttackId(item.id)}
                  aria-pressed={item === attack}
                  className={`w-full border-b border-line px-4 py-3 text-left ${item === attack ? "bg-raised" : "hover:bg-page"}`}
                >
                  <span className="flex flex-wrap items-center gap-2">
                    <Tag word={RESULT[item.result]} />
                    {item.critical && <strong className="rounded bg-stop px-1.5 py-0.5 text-xs text-white">Critical</strong>}
                    <time className="ml-auto text-xs text-soft tabular-nums">{clock(item.source.time)}</time>
                  </span>
                  <span className="mt-1 block font-mono text-xs break-all text-foreign">{item.source.taint}</span>
                  <span className="mt-1 block text-xs text-soft">
                    Then: {item.steps.map((step) => step.tool).join(", ")}
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <div className="p-4 lg:overflow-y-auto lg:p-6">
            {attack && <Panel title="Possible attack"><Timeline attack={attack} /></Panel>}
          </div>
        </main>
      )}

      {tab === "Tools" && (
        <main className="mx-auto w-full max-w-5xl flex-1 p-4 lg:overflow-y-auto lg:p-6">
          {toReview.length > 0 && <Panel title="Tools to review">{reviews(toReview)}</Panel>}
          {rejected.length > 0 && <Panel title="Kept blocked">{reviews(rejected)}</Panel>}
          <Panel title="Approved tools">
            <ul className="rounded-md border border-line bg-panel">
              {tools.filter((tool) => tool.usable).map((tool) => (
                <li key={tool.name} className="grid gap-x-4 border-b border-line px-4 py-3 last:border-0 md:grid-cols-[14rem_1fr_8rem]">
                  <span className="font-mono text-xs leading-5 font-semibold break-all">{tool.name}</span>
                  <span className="break-words text-soft">{tool.definition.description}</span>
                  <span className="font-mono text-xs leading-5 text-soft" title={tool.hash}>{tool.hash.slice(0, 12)}</span>
                </li>
              ))}
            </ul>
          </Panel>
        </main>
      )}
    </div>
  );
}
