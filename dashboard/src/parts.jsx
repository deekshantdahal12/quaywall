import { useState } from "react";
import { ALERT, clock, RESULT, STATUS } from "./words.js";

// SECURITY: tool names, arguments, sources and descriptions can be written by an
// attacker. React shows {values} as plain text. Never use dangerouslySetInnerHTML,
// and never turn an address from an event into a link or an image.

export function Tag({ word }) {
  const [label, colour] = word;
  return (
    <span className={`inline-block rounded px-1.5 py-0.5 text-xs font-semibold whitespace-nowrap ${colour}`}>
      {label}
    </span>
  );
}

export function Button({ primary, ...props }) {
  const look = primary
    ? "bg-primary text-white hover:bg-primary-dark"
    : "border border-primary text-primary hover:bg-raised";
  return <button {...props} className={`h-9 rounded px-4 font-semibold transition-colors duration-100 ${look}`} />;
}

export function Panel({ title, children }) {
  return (
    <section className="mb-8">
      <h2 className="mb-3 text-base font-semibold">{title}</h2>
      {children}
    </section>
  );
}

function Args({ args, evidence = [], foreign = false }) {
  return (
    <dl className="mt-2 max-h-60 space-y-1 overflow-y-auto font-mono text-xs">
      {Object.entries(args).map(([name, value]) => {
        const text = typeof value === "string" ? value : JSON.stringify(value);
        const marked = foreign || evidence.includes(text);
        return (
          <div key={name} className="flex gap-3">
            <dt className="w-16 shrink-0 text-soft">{name}</dt>
            <dd className={`min-w-0 break-words whitespace-pre-wrap ${marked ? "rounded bg-foreign-pale px-1 text-foreign" : ""}`}>
              {text}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

export function Approval({ event, now, onAnswer, allowed }) {
  const seconds = Math.max(0, Math.ceil(event.expires - now));
  return (
    <li className="rounded-md border border-wait bg-panel p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="font-mono font-semibold break-all">{event.tool}</h3>
        <span className="text-xs text-wait tabular-nums">Blocked in {seconds} s if you do nothing</span>
      </div>
      <p className="mt-1">{event.reason}</p>
      <Args args={event.args} evidence={event.evidence} />
      {event.sources.length > 0 && (
        <p className="mt-2 text-xs break-words text-foreign">Untrusted content read before: {event.sources.join(", ")}</p>
      )}
      {allowed ? (
        <div className="mt-4 flex gap-3">
          <Button primary onClick={() => onAnswer(event.id, "DENIED")}>Deny</Button>
          <Button onClick={() => onAnswer(event.id, "APPROVED")}>Approve</Button>
        </div>
      ) : <p className="mt-3 text-xs text-soft">An analyst or admin must answer this.</p>}
    </li>
  );
}

export function Row({ event, selected, onSelect }) {
  const critical = event.severity === "critical";
  return (
    <li>
      <button
        onClick={() => onSelect(event.id)}
        aria-pressed={selected}
        className={`grid w-full grid-cols-[4.5rem_6.5rem_1fr] gap-x-2 border-b border-line px-4 py-3 text-left transition-colors duration-100 ${selected ? "bg-raised" : "hover:bg-page"}`}
      >
        <time className="text-xs leading-5 text-soft tabular-nums">{clock(event.time)}</time>
        <span><Tag word={STATUS[event.status]} /></span>
        <span className="min-w-0">
          <span className="block truncate font-mono text-xs leading-5 font-semibold">{event.tool}</span>
          {critical && <strong className="mr-1 rounded bg-stop px-1.5 text-xs text-white">Critical</strong>}
          <span className="text-xs text-soft">{event.reason}</span>
        </span>
      </button>
    </li>
  );
}

function Notes({ event }) {
  return (
    <dl className="mt-2 space-y-0.5 rounded bg-page px-3 py-2 text-xs">
      {event.findings.length > 0 && <Note name="Found in the result">{event.findings.join(", ")}</Note>}
      {event.evidence.length > 0 && (
        <Note name="Evidence">The text marked violet also appears in the untrusted content.</Note>
      )}
      <Note name="Rule">{event.rules.join(", ")}</Note>
      {event.answered_by && <Note name="Answered by">{event.answered_by}</Note>}
      <Note name="Session">{event.session}, risk {event.risk} of 100</Note>
    </dl>
  );
}

function Note({ name, children }) {
  return (
    <div>
      <dt className="inline font-semibold">{name}: </dt>
      <dd className="inline break-words text-soft">{children}</dd>
    </div>
  );
}

function Step({ event, foreign = false, last = false }) {
  return (
    <li className="relative pb-6 pl-6 last:pb-0">
      {!last && <span aria-hidden="true" className="absolute top-3 bottom-0 left-[3px] w-px translate-y-1 bg-line" />}
      <span
        aria-hidden="true"
        className={`absolute top-1.5 left-0 size-2 rounded-full ${foreign ? "bg-foreign" : event.status === "ALLOWED" || event.status === "APPROVED" ? "bg-ok" : event.status === "WAITING" || event.status.startsWith("WOULD") ? "bg-wait" : "bg-stop"}`}
      />
      <EventDetail event={event} foreign={foreign} />
    </li>
  );
}

export function EventDetail({ event, foreign = false }) {
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <Tag word={STATUS[event.status]} />
        {event.severity === "critical" && <strong className="rounded bg-stop px-1.5 py-0.5 text-xs text-white">Critical</strong>}
        <h3 className="min-w-0 font-mono font-semibold break-all">{event.tool}</h3>
        <time className="ml-auto text-xs text-soft tabular-nums">{clock(event.time)}</time>
      </div>
      <Args args={event.args} evidence={event.evidence} foreign={foreign} />
      <p className="mt-2">{foreign ? "This brought untrusted content into the session." : event.reason}</p>
      <Notes event={event} />
    </div>
  );
}

export function Timeline({ attack }) {
  const linked = attack.steps.some((step) => step.evidence.length > 0);
  return (
    <div className="rounded-md border border-line bg-panel p-4">
      <p className="mb-4 flex flex-wrap items-center gap-2">
        <Tag word={RESULT[attack.result]} />
        <span className="text-soft">
          {!attack.source ? "Nothing untrusted was read before this action." : linked
            ? "At least one action uses text from the untrusted content."
            : "No text match was found. This was the last untrusted content read before the action."}
        </span>
      </p>
      <ol>
        {attack.source && <Step event={attack.source} foreign />}
        {attack.steps.map((step, index) => (
          <Step key={step.id} event={step} last={index === attack.steps.length - 1} />
        ))}
      </ol>
    </div>
  );
}

const inputs = (definition) => JSON.stringify(definition?.input_schema ?? {}, null, 2);

function Version({ title, definition, showInputs, isNew }) {
  return (
    <div className={`min-w-0 rounded border p-3 ${isNew ? "border-wait bg-wait-wash" : "border-line bg-page"}`}>
      <h4 className="text-xs font-semibold">{title}</h4>
      <p className="mt-1 max-h-60 overflow-y-auto font-mono text-xs break-words whitespace-pre-wrap">
        {definition.description ?? "(no description)"}
      </p>
      {showInputs && (
        <pre className="mt-2 max-h-60 overflow-auto border-t border-line pt-2 font-mono text-xs">{inputs(definition)}</pre>
      )}
    </div>
  );
}

export function ToolReview({ tool, onReview, allowed }) {
  const before = tool.approved_definition;
  const showInputs = !before || inputs(before) !== inputs(tool.definition);
  return (
    <li className="rounded-md border border-line bg-panel p-4">
      <h3 className="font-mono font-semibold break-all">{tool.name}</h3>
      <p className="mt-1 text-soft">
        {before ? "This tool changed after it was approved." : "This tool has not been approved yet."}{" "}
        {tool.decision === "REJECTED" ? "You keep it blocked." : "It is blocked and hidden from the agent until you decide."}
      </p>
      {tool.findings.length > 0 && (
        <p className="mt-2 text-stop"><strong>Warning:</strong> {tool.findings.join(", ")}</p>
      )}
      <div className={`mt-3 grid gap-3 ${before ? "md:grid-cols-2" : ""}`}>
        {before && <Version title="Approved version" definition={before} showInputs={showInputs} />}
        <Version title={before ? "New version" : "What the server offers"} definition={tool.definition} showInputs={showInputs} isNew />
      </div>
      {!allowed && <p className="mt-3 text-xs text-soft">Only an admin can review tools.</p>}
      {allowed && <div className="mt-4 flex flex-wrap gap-3">
        {tool.decision !== "REJECTED" && <Button primary onClick={() => onReview(tool, false)}>Keep blocked</Button>}
        <Button onClick={() => onReview(tool, true)}>Approve this version</Button>
      </div>}
    </li>
  );
}

const FIELD = "rounded border border-line bg-panel px-3 text-ink placeholder:text-soft";

export function SearchBox({ value, onChange }) {
  return (
    <input
      type="search" value={value} onChange={(change) => onChange(change.target.value)} maxLength={200}
      aria-label="Search actions and alerts" placeholder="Search actions and alerts"
      className={`${FIELD} h-8 w-full sm:w-64`}
    />
  );
}

export function AlertWork({ alert, allowed, onStatus, onNote, onExport }) {
  const [text, setText] = useState("");
  return (
    <div className="mb-4 rounded-md border border-line bg-panel p-4">
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-2">
          <span className="text-soft">Status</span>
          <select
            value={alert.status} disabled={!allowed} onChange={(change) => onStatus(change.target.value)}
            className={`${FIELD} h-9 disabled:bg-page`}
          >
            {Object.entries(ALERT).map(([value, [label]]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        {alert.changed_by && <span className="text-xs break-all text-soft">Set by {alert.changed_by}</span>}
        <span className="ml-auto"><Button onClick={onExport}>Save report</Button></span>
      </div>
      {alert.notes.length > 0 && (
        <ul className="mt-4 space-y-2">
          {alert.notes.map((note) => (
            <li key={note.id} className="rounded bg-page px-3 py-2">
              <p className="text-xs break-all text-soft">{note.author}, {clock(note.time)}</p>
              <p className="break-words whitespace-pre-wrap">{note.text}</p>
            </li>
          ))}
        </ul>
      )}
      {allowed && (
        <form
          className="mt-4 flex flex-wrap items-end gap-3"
          onSubmit={async (submit) => {
            submit.preventDefault();
            if (await onNote(text)) setText("");
          }}
        >
          <label className="min-w-0 flex-1 basis-60">
            <span className="mb-1 block text-soft">Add a note</span>
            <textarea
              required rows={2} maxLength={2000} value={text} onChange={(change) => setText(change.target.value)}
              className={`${FIELD} block w-full py-2`}
            />
          </label>
          <Button type="submit">Save note</Button>
        </form>
      )}
    </div>
  );
}

export function SignIn({ onSignIn, error }) {
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  return (
    <main className="grid min-h-screen place-items-center p-4">
      <form
        className="w-full max-w-sm rounded-md border border-line bg-panel p-6"
        onSubmit={(submit) => {
          submit.preventDefault();
          onSignIn(name, password);
          setPassword("");
        }}
      >
        <h1 className="text-xl font-semibold">Quaywall</h1>
        <label className="mt-5 block">Name
          <input
            required autoFocus autoComplete="username" value={name}
            onChange={(change) => setName(change.target.value)} className={`${FIELD} mt-1 block h-9 w-full`}
          />
        </label>
        <label className="mt-3 block">Password
          <input
            required type="password" autoComplete="current-password" value={password}
            onChange={(change) => setPassword(change.target.value)} className={`${FIELD} mt-1 block h-9 w-full`}
          />
        </label>
        <p role="alert" className="mt-3 min-h-5 text-stop">{error}</p>
        <Button primary type="submit">Sign in</Button>
      </form>
    </main>
  );
}
