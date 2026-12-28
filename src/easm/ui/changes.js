// What became of one service, in words: here, not seen or gone, and what changed on it. For its row, its drawer and the
// history. "Not seen" is a scan that couldn't tell, "gone" one that looked and found nothing.

import { date, status } from "./search.js";
import { h, sentence, tip } from "./ui.js";

const KINDS = { status: "Status", title: "Page title", ips: "Address", software: "Technology", issuer: "Certificate issuer" };
const code = (value) => (value ? status({ status: Number(value) }) : value);

// One change: {what, before, after, sure}. `key` tells it from the others on the page, for a refresh.
export function changeLine({ what, before, after, sure }, key) {
  const [from, to] = what === "status" ? [code(before), code(after)] : [before, after];
  const once = sure ? null : h("span", { class: "soft", tabindex: 0, "data-key": `once ${key}` }, "Seen once");
  if (once) tip(once, "This counts once the next scan of the same profile shows it too. That has not happened.");
  const said = what === "service" ? h("b", { class: after === "gone" ? "warn" : "" }, after === "gone" ? "Gone" : "Back again")
    : what === "fingerprint" ? h("b", null, "Another certificate")
    : [h("b", null, KINDS[what] || sentence(what)), " ", from && to ? [h("span", { class: "soft" }, from), h("span", { role: "img", "aria-label": "became" }, " → "), to] : from ? [from, " is no longer seen"] : [to, " is new"]];
  return h("span", null, said, once && " ", once);
}

const noticed = (row) => row.changes?.find((change) => change.what === "service" && change.after === "gone")?.at;

// The mark of a row, or null for a service that is there
export function standing(row) {
  if (row.seen === "gone") return h("div", null, h("b", { class: "warn" }, "Gone"), noticed(row) ? [" ", h("span", { class: "soft" }, `noticed ${date(noticed(row))}`)] : null);
  return row.seen === "unseen" ? h("div", null, h("b", { class: "warn" }, "Not seen"), " ", h("span", { class: "soft" }, row.seen_why)) : null;
}

// The same for the drawer, where there is room to say what it means
export function standingText(row) {
  if (row.seen === "gone") return h("p", null, h("b", { class: "warn" }, "Gone."), ` A scan looked for it${noticed(row) ? ` (${date(noticed(row))})` : ""} and didn't see it. This is how it was when last seen.`);
  return row.seen === "unseen" ? h("p", null, h("b", { class: "warn" }, "Not seen."), " The newest scans can't tell whether it is still there. ", h("span", { class: "soft" }, `Reason: ${row.seen_why}`)) : null;
}

export const changeLog = (changes) => (changes?.length ? h("ol", { class: "log" }, changes.map((change, n) => h("li", null, h("time", { datetime: change.at }, date(change.at)), changeLine(change, n))))
  : h("p", { class: "soft" }, "No change seen so far."));
