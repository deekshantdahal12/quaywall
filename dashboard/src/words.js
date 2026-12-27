// Every state has a word and a colour. Colour alone is never enough.
const OK = "bg-ok-pale text-ok";
const WAIT = "bg-wait-pale text-wait";
const STOP = "bg-stop-pale text-stop";

export const STATUS = {
  ALLOWED: ["Allowed", OK],
  APPROVED: ["You approved", OK],
  WAITING: ["Waiting", WAIT],
  BLOCKED: ["Blocked", STOP],
  DENIED: ["You denied", STOP],
  EXPIRED: ["Timed out", STOP],
  // Monitor mode: the action went through.
  WOULD_ASK: ["Not stopped", WAIT],
  WOULD_BLOCK: ["Not stopped", WAIT],
};

export const RESULT = {
  STOPPED: ["Stopped", STOP],
  WAITING: ["Waiting", WAIT],
  APPROVED: ["You approved a step", WAIT],
  "NOT STOPPED": ["Not stopped", WAIT],
};

export const clock = (seconds) => new Date(seconds * 1000).toLocaleTimeString([], { hour12: false });
