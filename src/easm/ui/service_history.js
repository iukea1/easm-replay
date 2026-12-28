// The tab History of Assets: what changed on the services from scan to scan, the newest first. Also on those that are
// gone, which the inventory leaves out.

import { back, tabs } from "./assets.js";
import { changeLine } from "./changes.js";
import { ALL_SERVICES, PAGE, arrived, filtered, keep, load, named, query } from "./search.js";
import { serviceSheet } from "./service.js";
import { day, fill, h, keyed, keyedAt, plural, toast } from "./ui.js";

// Neighbours for which `same` holds, together
const runs = (rows, same) => rows.reduce((all, row) => (all.length && same(all.at(-1)[0], row) ? all.at(-1).push(row) : all.push([row]), all), []);
const together = (a, b) => a.at === b.at && a.host === b.host && a.port === b.port;

export function historyView(s, { openIssue, refresh }) {
  const target = s.target.name, was = document.activeElement?.closest("[data-key]")?.dataset.key;
  arrived(target);
  const filters = () => ({ ...keep.filters, gone: keep.filters.gone?.length ? keep.filters.gone : ALL_SERVICES }), asked = () => query({ q: keep.q, filters: filters() }).toString();
  const title = h("h1", { class: "grow", "aria-live": "polite" }), days = h("div", { class: "stack" }), empty = h("div", { class: "empty" });
  const further = keyed("further", "", () => read(keep.history.rows.length + PAGE));
  const all = keyed("all", "Show all changes", () => {
    Object.assign(keep, { q: "", filters: {}, history: null }); // those that fitted are not all of them
    paint();
    keyedAt("tab History")?.focus({ preventScroll: true }); // this button is gone
    read();
  }, "link");
  const some = h("div", { class: "tools" }, h("span", { class: "soft" }, "Only those of services that fit the search and filters of the inventory."), all);

  // What one scan showed on one service is one entry.
  const keyOf = (one) => `change ${one.at} ${one.host} ${one.port}`;
  const entry = (changes) => {
    const [one] = changes, key = keyOf(one);
    return h("div", { class: "row" }, h("div", { class: "grow" },
      h("button", { class: "host link", "data-key": key, onclick: () => serviceSheet(s, one.host, one.port, { openIssue, refresh, onclose: back(key) }) }, named(one)),
      changes.map((change) => h("div", null, changeLine(change, `${key} ${change.what} ${change.before} ${change.after}`)))));
  };
  const paint = () => {
    const { rows, total } = keep.history || {};
    title.textContent = rows ? plural(total, "change") : "History";
    some.hidden = !filtered();
    fill(days, runs(rows || [], (a, b) => day(a.at) === day(b.at)).map((those) => h("section", { class: "stack" }, h("h2", null, day(those[0].at)), h("div", { class: "rows" }, runs(those, together).map(entry)))));
    further.hidden = !rows || rows.length >= total;
    further.textContent = rows ? `Show ${Math.min(PAGE, total - rows.length)} more` : "";
    empty.hidden = !!rows?.length;
    fill(empty, rows ? (filtered() ? "No change fits." : "No scan has seen a change yet.") : h("span", { class: "late" }, h("span", { class: "pulse" }), " Reading the changes"));
  };
  const read = async (most = Math.max(PAGE, keep.history?.rows.length || 0)) => {
    const now = asked();
    try {
      const { rows, total } = await load(target, { most, filters: filters(), changes: true });
      const focus = days.contains(document.activeElement) && document.activeElement.dataset.key, from = document.activeElement === further && keep.history.rows.length;
      const again = empty.contains(document.activeElement);
      keep.history = { asked: now, rows, total };
      paint();
      if (focus) keyedAt(focus)?.focus({ preventScroll: true });
      if (from && rows.length) keyedAt(keyOf(rows[from] || rows.at(-1)))?.focus({ preventScroll: true }); // the entry of the first new one
      if (again) (days.querySelector("[data-key]") || keyedAt("tab History"))?.focus({ preventScroll: true });
    } catch (e) {
      if (keep.history) return toast(e.message, "bad");
      const again = keyed("again", "Try again", () => read()), focused = empty.contains(document.activeElement);
      fill(empty, h("p", null, e.message), again);
      if (focused) again.focus({ preventScroll: true });
    }
  };
  if (keep.history?.asked !== asked()) keep.history = null;
  paint();
  read();
  if (was) queueMicrotask(() => keyedAt(was)?.focus({ preventScroll: true }));
  return h("div", { class: "wrap services" }, h("div", { class: "stack" }, h("div", { class: "tools" }, title, tabs(target, "History")),
    h("p", { class: "soft" }, "Each scan is compared with earlier ones of the same profile. The last 20 changes of each service are kept here. For services that are new, choose Any time, First seen in the inventory."),
    some, days, empty, h("div", null, further)));
}
