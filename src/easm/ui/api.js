// Talking to the service. An answer that arrives after we left the customer it is about never arrives at all.

import { visiting } from "./place.js";

const NEVER = new Promise(() => {});
const TELL = { "Content-Type": "application/json" };
let signedOut = () => {};
export const onSignedOut = (fn) => (signedOut = fn);

export class Refused extends Error {
  constructor(status, body) {
    const text = body.message || `Something went wrong (${status})`;
    super(/^[\w-]+:/.test(text) ? text : text[0].toUpperCase() + text.slice(1)); // a name before a colon stays as it is
    Object.assign(this, { status, code: body.error });
  }
}

// `stop` drops a request that something newer has overtaken.
async function ask(path, method, body, stop) {
  const visit = stop ? AbortSignal.any([visiting(), stop]) : visiting(), change = method !== "GET";
  let reply, answer;
  try {
    reply = await fetch(path, { method, credentials: "same-origin", ...(change ? { headers: TELL, body: JSON.stringify(body || {}) } : { signal: visit }) });
    answer = await reply.json().catch(() => ({}));
  } catch {
    if (visit.aborted) return NEVER;
    throw new Error("The service doesn't answer. Check your connection.");
  }
  if (visit.aborted) return NEVER;
  if (reply.ok) return answer;
  if (reply.status === 401 && answer.error === "signed_out" && path !== "/api/auth/me") {
    signedOut();
    return NEVER;
  }
  throw new Refused(reply.status, answer);
}

export const get = (path, stop) => ask(path, "GET", null, stop);
export const post = (path, body) => ask(path, "POST", body);
export const put = (path, body) => ask(path, "PUT", body);
export const patch = (path, body) => ask(path, "PATCH", body);
export const del = (path) => ask(path, "DELETE");

// A long answer, line by line.
export async function* openStream(path, body, stop) {
  const visit = visiting();
  const reply = await fetch(path, { method: "POST", headers: TELL, body: JSON.stringify(body), credentials: "same-origin", signal: AbortSignal.any([stop, visit]) });
  if (!reply.ok) throw new Refused(reply.status, await reply.json().catch(() => ({})));
  const reader = reply.body.pipeThrough(new TextDecoderStream()).getReader();
  for (let rest = ""; ;) {
    const { done, value } = await reader.read();
    if (done || visit.aborted) return;
    const lines = (rest + value).split("\n");
    rest = lines.pop();
    for (const line of lines) if (line) yield JSON.parse(line);
  }
}
