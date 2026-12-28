// The other parts of the Assets page: its tabs, the pictures, and below the list the hosts that have no row in it, or
// that need a look as a whole. A host never disappears because nobody saw a port on it.

import { refuse } from "./motion.js";
import { can, link } from "./place.js";
import { PAGE, arrived, filtered, id, keep, load, matches, named, query, status } from "./search.js";
import { serviceSheet } from "./service.js";
import { fill, h, keyed, keyedAt, plural, scoreMark, toast } from "./ui.js";
import { RETIRE, assetSheet, mark, needsReview, shot } from "./views.js";

export const tabs = (target, on) => h("nav", { class: "parts", "aria-label": "Assets" },
  [["Inventory", "assets"], ["Screenshots", "assets", "screenshots"], ["History", "assets", "history"], ["Companies", "companies"], ["Coverage", "coverage"]].map(([label, ...where]) =>
    h("a", { href: link(target, ...where), "data-key": `tab ${label}`, "aria-current": label === on ? "page" : null }, label)));

// Closing a drawer gives the focus back by itself, unless a refresh has replaced what was pressed.
export const back = (key) => () => {
  if (document.activeElement === document.body) (keyedAt(key) || keyedAt("search"))?.focus({ preventScroll: true });
};

// ---- the pictures of the services that the search and the filters of the inventory leave ----

export function screenshotsView(s, { openIssue, refresh }) {
  const target = s.target.name, was = document.activeElement?.closest("[data-key]")?.dataset.key;
  arrived(target);
  const filters = () => ({ ...keep.filters, picture: ["yes"] }), asked = () => query({ ...keep, filters: filters() }).toString();
  const title = h("h1", { class: "grow", "aria-live": "polite" }), grid = h("div", { class: "grid" }), empty = h("div", { class: "empty" });
  const further = keyed("further", `Show ${PAGE} more`, () => read(keep.pictures.rows.length + PAGE));
  const all = keyed("all", "Show all pictures", () => {
    Object.assign(keep, { q: "", filters: {}, pictures: null }); // those that fitted are not all of them
    paint();
    keyedAt("tab Screenshots")?.focus({ preventScroll: true }); // this button is gone
    read();
  }, "link");
  const some = h("div", { class: "tools" }, h("span", { class: "soft" }, "Only those that fit the search and filters of the inventory."), all);
  const card = (row) => h("button", { class: "asset", "data-key": `shot ${id(row)}`, onclick: () => serviceSheet(s, row.host, row.port, { openIssue, refresh, onclose: back(`shot ${id(row)}`) }) },
    h("div", { class: "shot" }, shot(row.src), row.score ? scoreMark(row.score) : null), h("div", { class: "host cut" }, named(row)), h("div", { class: "soft cut" }, row.title || status(row)));
  const paint = () => {
    const { rows, total } = keep.pictures || {};
    title.textContent = rows ? plural(total, "screenshot") : "Screenshots";
    some.hidden = !filtered();
    fill(grid, rows?.map(card));
    further.hidden = !rows || rows.length >= total;
    empty.hidden = !!rows?.length;
    fill(empty, rows ? (filtered() ? "No picture fits." : "No scan has taken a picture yet.") : h("span", { class: "late" }, h("span", { class: "pulse" }), " Reading the pictures"));
  };
  const read = async (most = Math.max(PAGE, keep.pictures?.rows.length || 0)) => {
    const now = asked();
    try {
      const { rows, total } = await load(target, { most, filters: filters() });
      const focus = grid.contains(document.activeElement) && document.activeElement.dataset.key, first = document.activeElement === further && keep.pictures.rows.length;
      const again = empty.contains(document.activeElement);
      keep.pictures = { asked: now, rows, total };
      paint();
      if (focus) keyedAt(focus)?.focus({ preventScroll: true });
      if (first && further.hidden) grid.children[first]?.focus();
      if (again) (grid.children[0] || keyedAt("tab Screenshots"))?.focus({ preventScroll: true });
    } catch (e) {
      if (keep.pictures) return toast(e.message, "bad");
      const again = keyed("again", "Try again", () => read()), focused = empty.contains(document.activeElement);
      fill(empty, h("p", null, e.message), again);
      if (focused) again.focus({ preventScroll: true });
    }
  };
  if (keep.pictures?.asked !== asked()) keep.pictures = null;
  paint();
  read();
  if (was) queueMicrotask(() => keyedAt(was)?.focus({ preventScroll: true }));
  return h("div", { class: "wrap services" }, h("div", { class: "stack" }, h("div", { class: "tools" }, title, tabs(target, "Screenshots")), some, grid, empty, h("div", null, further)));
}

// ---- below the list ----

// What there is to say about a host in a few words
function notes(s, a) {
  const m = a.mine, theirs = m.state === "rejected", old = s.retire.find((r) => r.host === a.host);
  return [
    m.review && `Ownership ${m.score}/100`, ...m.tags, m.state === "vendor" && "Vendor's server", !theirs && m.left_out && "Left out of scans", !theirs && m.scope === "outside" && "Needs permission",
    a.new && "New", old && (RETIRE[old.kind] || "Unused"), a.cloud?.verdict === "missing" && "Not in your cloud", a.cloud?.verdict === "dangling" && "Check DNS",
    ...a.tech.slice(0, 2).map((t) => t.name), !a.last_seen && "Not scanned yet",
  ].filter(Boolean).join(", ");
}

export function hostSections(s, { openIssue, refresh }) {
  const may = can("analyst"), hosts = new Map(s.assets.map((a) => [a.host, a]));
  const ours = s.assets.filter((a) => a.mine.state !== "rejected");
  const textOf = (a) => [a.host, ...a.ips, ...a.mine.tags, ...a.tech.map((t) => t.name), ...a.sites.map((site) => site.title)].join(" ");
  const change = async (button, section, list, mine, said) => {
    button.disabled = true;
    try {
      await mark(s, list, { mine });
      toast(said, "good");
      keyedAt(`section ${section}`)?.focus({ preventScroll: true }); // the button goes away
      refresh();
    } catch (e) {
      refuse(button);
      toast(e.message, "bad");
    }
    button.disabled = false;
  };
  const open = (key, a) => () => assetSheet(s, a.host, { openIssue, refresh, onclose: back(key) });
  const hostRow = (section) => (a) => {
    const key = `${section} ${a.host}`;
    return h("button", { class: "row", "data-key": key, onclick: open(key, a) }, a.top_score ? scoreMark(a.top_score) : h("span", { class: "nothing", role: "img", "aria-label": "Nothing open" }),
      h("span", { class: "grow" }, h("div", { class: "host" }, a.host), h("div", { class: "soft" }, notes(s, a))));
  };

  // Name, title, what it means, the entries, the text to search in, one row, and what one can do with all of them
  const list = [
    ["review", "Hosts to confirm", "The scans can't show that both the name and the server are yours. Open a host to see the evidence.", ours.filter(needsReview), textOf, hostRow("review"),
      (all) => (may && all.length > 1 && all.every((a) => a.mine.state === "unsure" && a.mine.scope !== "excluded") ? keyed("confirm all", `Confirm all ${all.length}`, (e) =>
        change(e.target, "review", all.map((a) => a.host), "yes", `${plural(all.length, "host")} confirmed as yours`), "btn small") : null)],
    ["portless", "Names without a port", "No scan has seen an open port or a website on them, so they have no row above. Not every scan looks for ports.",
      ours.filter((a) => !a.listed), textOf, hostRow("portless")],
    ["rejected", "Not yours", "Left out of reports and future scans. Undo lets the evidence decide again.", s.assets.filter((a) => a.mine.state === "rejected"), textOf, (a) => h("div", { class: "row" },
      h("button", { class: "grow host", "data-key": `rejected ${a.host}`, onclick: open(`rejected ${a.host}`, a) }, a.host),
      may ? keyed(`undo ${a.host}`, "Undo", (e) => change(e.target, "rejected", [a.host], "", `${a.host} is no longer marked as not yours`), "btn small") : null)],
    ["unseen", "Only in your cloud", "Your cloud accounts list them, and no scan has seen them.", s.cloud?.unseen || [], (u) => `${u.name} ${u.kind} ${u.where}`, (u) => h("div", { class: "row" },
      h("span", { class: "grow" }, h("div", { class: "host" }, u.name), h("div", { class: "soft" }, u.where)),
      u.in_scope ? null : h("span", { class: "soft", tabindex: 0, tip: "Your permission doesn't cover it, so scans never look at it" }, "Out of scope"),
      h("span", { class: "soft" }, u.kind === "address" ? "Address" : u.kind))],
    ["retire", "Could be shut down", "They look unused. Somebody who knows them should say so first.", s.retire.filter((r) => hosts.get(r.host)?.mine.state !== "rejected"),
      (r) => `${hosts.has(r.host) ? textOf(hosts.get(r.host)) : r.host} ${r.reason}`, (r) => h("button", { class: "row", "data-key": `retire ${r.host}`, disabled: !hosts.has(r.host), onclick: open(`retire ${r.host}`, r) },
        h("div", { class: "shot thumb" }, r.src ? shot(r.src) : null), h("span", { class: "grow" }, h("div", { class: "host" }, r.host), h("div", { class: "soft" }, r.reason)))],
  ].map(([name, title, about, all, text, row, act]) => {
    const count = h("span", { class: "num soft" }), inside = h("div", { class: "stack" });
    const summary = h("summary", { "data-key": `section ${name}` }, h("b", null, title), count);
    const paint = () => {
      const fit = all.filter((one) => matches(text(one), keep.q)), most = keep.opened.get(name);
      el.hidden = !fit.length;
      el.open = !!most;
      count.textContent = fit.length;
      fill(inside, most ? [h("p", { class: "soft" }, about), act ? h("div", null, act(fit)) : null, h("div", { class: "rows" }, fit.slice(0, most).map(row)),
        fit.length > most ? h("div", null, keyed(`more ${name}`, `Show ${Math.min(PAGE, fit.length - most)} more`, () => {
          keep.opened.set(name, most + PAGE);
          paint();
          inside.querySelector(".rows").children[most]?.querySelector("button")?.focus();
        })) : null] : null);
    };
    const el = h("details", { ontoggle: () => {
      if (el.open === keep.opened.has(name)) return;
      el.open ? keep.opened.set(name, PAGE) : keep.opened.delete(name);
      paint();
    } }, summary, inside);
    return { name, el, summary, paint };
  });

  const paint = () => list.forEach((one) => one.paint());
  // A link led to one of them. It waits for the list above, which would push it away.
  const arrive = () => {
    const { el, summary } = list.find((one) => one.name === keep.goal) || {};
    keep.goal = "";
    if (!el || el.hidden) return;
    el.scrollIntoView({ block: "start" });
    summary.focus({ preventScroll: true });
  };
  paint();
  return { box: h("div", { class: "below" }, list.map((one) => one.el)), paint, arrive };
}
