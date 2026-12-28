// Assets: one row per service, which is a host and a port. The service filters, sorts and counts, and hands out one
// page at a time, because a target can have thousands of them.

import { get } from "./api.js";
import { cloudSheet } from "./cloud.js";
import { X, can, link, onLeave } from "./place.js";
import { fill, h, icon, menu, plural, scoreMark, tip, toast } from "./ui.js";
import { STRAY, assetForm, assetSheet, shot } from "./views.js";

const PAGE = 50; // rows at first, and with each "Show more"
const MOST = 200; // rows the service gives at once
const GROUPS = 500; // groups the service names at most, so from here on their number says nothing
const DAY = 864e5;

// ---- what was asked for, and the last answer. Both outlive a refresh of the page, but not the target ----

const START = { target: null, q: "", filters: {}, sort: "priority", way: "down", answer: null, counts: {} };
export const keep = { ...START };
let turn = 0, counting = 0; // the newest request of each kind; what older ones bring is dropped
const reset = (more) => {
  turn++;
  counting++;
  Object.assign(keep, START, more);
};
onLeave(() => reset());

// For links that lead here: {name: [values]}. No target yet, because the link may lead to another one.
export const showOnly = (filters) => reset({ filters });

// The app opens this target. What was asked about another one is over.
export function arrived(target) {
  if (keep.target && keep.target !== target) reset();
  keep.target = target;
}

export const change = (what) => Object.assign(keep, what);

// A filter without values was not chosen. An empty value was, and means "has none".
export function query({ q, filters = {}, sort, way, offset, limit }) {
  const asked = new URLSearchParams();
  if (q?.trim()) asked.set("q", q.trim());
  for (const [name, values] of Object.entries(filters)) for (const value of values || []) asked.append(name, value);
  for (const [name, value] of Object.entries({ sort, way, offset, limit })) if (value) asked.set(name, value);
  return asked;
}

// The rows from `from` on, or null if something newer was asked meanwhile.
export async function load(target, { from = 0, most = PAGE } = {}) {
  const mine = ++turn, rows = [];
  let page;
  try {
    do {
      const asked = query({ ...keep, offset: from + rows.length, limit: Math.min(MOST, most - rows.length) });
      page = await get(`${X(target)}/services?${asked}`);
      if (mine !== turn) return null;
      rows.push(...page.rows);
    } while (page.rows.length && rows.length < most && from + rows.length < page.total);
  } catch (e) {
    if (mine !== turn) return null;
    throw e;
  }
  if (from && from >= page.total) return load(target); // the list became shorter
  return { from, rows, total: page.total, scanned: page.scanned };
}

// ---- words ----

const QUICK = [
  ["Exposed", "priority", ["critical", "high", "medium", "low"]],
  ["New", "new", ["yes"]],
  ["To confirm", "mine", ["unsure"]],
  ["Not in your cloud", "cloud", STRAY],
  ["Not a website", "web", ["no"]],
];
const WAYS = { number: ["Lowest first", "Highest first"], text: ["A to Z", "Z to A"], time: ["Oldest first", "Newest first"] };
// Name, kind, and the way that is chosen first. The ways of a kind are in the order up, down.
const SORTS = {
  priority: ["Priority", "number", "down"], name: ["Name and port", "text", "up"], host: ["Host", "text", "up"],
  domain: ["Domain", "text", "up"], ip: ["IP address", "number", "up"], port: ["Port", "number", "up"],
  title: ["Page title", "text", "up"], status: ["Status", "number", "up"], first: ["First seen", "time", "down"],
  last: ["Last seen", "time", "down"],
};
const COLUMNS = [["Priority", "c-score", "priority"], ["Picture", "c-shot"], ["Service", "c-name", "name"], ["Runs on", "c-net", "ip"], ["Technologies", "c-tech"], ["Seen", "c-seen", "last"]];
const NETWORKS = { aws: "AWS", google: "Google Cloud", azure: "Azure", cloudflare: "Cloudflare" };
const ANSWERS = { 200: "OK", 201: "Created", 204: "No content", 301: "Moved", 302: "Found", 303: "See other", 307: "Moved for now", 308: "Moved", 400: "Bad request", 401: "Sign-in needed", 403: "Forbidden", 404: "Not found", 405: "Method not allowed", 410: "Gone", 429: "Too many requests", 500: "Server error", 501: "Not supported", 502: "Bad gateway", 503: "Unavailable", 504: "Gateway timeout" };
const CLASSES = { 2: "OK", 3: "Moved", 4: "Refused", 5: "Server error" };

const status = ({ url, status: code }) => (code ? `${code} ${ANSWERS[code] || CLASSES[String(code)[0]] || ""}`.trim() : url ? "Status not known" : "No website");
const same = (a, b) => a?.length === b.length && b.every((x) => a.includes(x));
const filtered = () => !!keep.q.trim() || Object.values(keep.filters).some((values) => values?.length);
const other = (way) => (way === "up" ? "down" : "up");
const arrow = () => (keep.way === "up" ? " ↑" : " ↓");
const id = (row) => `${row.host} ${row.port}`;

const midnight = (at) => new Date(at.getFullYear(), at.getMonth(), at.getDate());
const daysTo = (at, now) => Math.round((midnight(at) - midnight(now)) / DAY); // by the calendar, also when the clocks change

function date(iso) {
  const at = new Date(iso), now = new Date();
  if (daysTo(at, now) === 0) return "Today";
  return at.toLocaleDateString(undefined, { day: "numeric", month: "short", ...(at.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }) });
}

// The end of a service's certificate. "Not read" is not the same as having none.
export function ends(row, now) {
  if (row.tls_state === "none") return { text: "Not encrypted", tone: "soft" };
  if (row.tls_state !== "read") return { text: "Not read", tone: "soft" };
  if (!row.tls_not_after) return { text: "End not known", tone: "soft" };
  const end = new Date(row.tls_not_after), days = daysTo(end, now);
  if (end < now) return { text: days === 0 ? "Ended today" : days === -1 ? "Ended yesterday" : `Ended ${-days} days ago`, tone: "hot" };
  return { text: days === 0 ? "Ends today" : `${plural(days, "day")} left`, tone: end - now <= 30 * DAY ? "warn" : "" };
}

// ---- one row ----

function rest(items) {
  if (!items.length) return null;
  const more = h("span", { class: "soft" }, `+${items.length}`);
  tip(more, items.join(", "));
  return more;
}

function line(row, scanned, open) {
  const at = row.host.includes(":") ? `[${row.host}]` : row.host;
  const below = row.domain && row.host.endsWith(`.${row.domain}`) ? row.host.slice(0, -row.domain.length) : "";
  const tech = row.tech.map((t) => `${t.name} ${t.version || ""}`.trim());
  const late = scanned && new Date(scanned) - new Date(row.last_seen) > 2 * DAY;
  return h("tr", { onclick: () => open(row) },
    h("td", { class: "c-score" }, row.score ? scoreMark(row.score) : h("span", { class: "nothing", role: "img", "aria-label": "Nothing open" })),
    h("td", { class: "c-shot" }, row.src ? h("div", { class: "shot" }, shot(row.src)) : row.url ? h("span", { class: "soft" }, "No picture") : null),
    h("td", { class: "c-name" },
      h("button", { class: "host", "data-row": id(row) }, below, h("span", { class: below ? "soft" : "" }, below ? row.domain : at), `:${row.port}`),
      h("div", { class: "sub" }, row.new ? h("b", { class: "mark" }, "New") : null, h("span", { class: row.status >= 500 ? "warn" : row.status ? "" : "soft" }, status(row)), row.title && row.title.toLowerCase() !== status(row).toLowerCase() ? h("span", { class: "soft cut" }, row.title) : null)),
    h("td", { class: "c-net", "data-label": "Runs on" }, h("div", null, h("div", null, row.ips[0] || "No address", " ", rest(row.ips.slice(1))), h("div", { class: "soft" }, NETWORKS[row.network] || row.network || "Network unknown"))),
    h("td", { class: "c-tech", "data-label": "Technologies" }, h("div", null, tech.length ? [h("div", null, tech[0]), tech.length > 1 ? h("div", null, tech[1], " ", rest(tech.slice(2))) : null] : h("span", { class: "soft" }, row.url ? "None recognised" : "Not known"))),
    h("td", { class: "c-seen", "data-label": "Seen" }, h("div", null, h("div", { class: late ? "warn" : "" }, date(row.last_seen)), h("div", { class: "soft" }, `Since ${date(row.first_seen)}`))));
}

// ---- the page ----

const buttons = () => [...document.querySelectorAll(".services [data-row]")];

// The page and its rows are drawn again after a refresh. Whoever is typing or walking through the rows goes on where they were.
function stay() {
  const was = document.activeElement, search = was?.matches(".services .search input"), key = was?.dataset?.row;
  if (!search && !key) return;
  const at = search && [was.selectionStart, was.selectionEnd];
  queueMicrotask(() => {
    const now = search ? document.querySelector(".services .search input") : buttons().find((b) => b.dataset.row === key);
    now?.focus({ preventScroll: true });
    if (search) now?.setSelectionRange(...at);
  });
}

export function servicesView(s, { openIssue, refresh, scan }) {
  const target = s.target.name, may = can("analyst"), supplier = s.target.kind === "supplier";
  arrived(target);
  stay();

  const title = h("h1", { class: "grow", "aria-live": "polite" });
  const input = h("input", { type: "search", placeholder: "Search name, title, address, technology, issue", "aria-label": "Search services", autocomplete: "off", spellcheck: "false", value: keep.q });
  // Whether something of a supplier is yours isn't a question.
  const quick = QUICK.filter(([, name]) => !(supplier && name === "mine")).map(([label, name, values]) => {
    const count = h("span", { class: "num" });
    const press = () => ask({ filters: { ...keep.filters, [name]: same(keep.filters[name], values) ? [] : values } });
    return { label, name, values, count, button: h("button", { onclick: press }, label, count) };
  });
  const clear = h("button", { class: "link", onclick: () => { clearAll(); input.focus(); } }, "Clear all");
  const sorted = h("span"), sorter = h("button", { class: "btn small", "aria-haspopup": "true" }, h("span", { class: "soft" }, "Sort"), sorted, icon("chevron"));
  const heads = COLUMNS.map(([label, cls, sort]) => ({ label, sort, cell: h("th", { class: cls, scope: "col" }, sort ? h("button", { onclick: () => order(sort) }, label) : label) }));
  const body = h("tbody"), table = h("table", null, h("thead", null, h("tr", null, heads.map((head) => head.cell))), body);
  const more = h("button", { class: "btn", onclick: () => {
    // Not while the list is about to change: these would be the next rows of another one.
    if (!list.hasAttribute("aria-busy")) read({ from: keep.answer.rows.length });
  } });
  const empty = h("div", { class: "empty" }), list = h("div", { class: "stack" }, table, empty, h("div", null, more));
  const tools = h("div", { class: "tools" }, h("div", { class: "filters" }, quick.map((q) => q.button)), clear, h("span", { class: "grow" }),
    menu(sorter, () => [
      ["down", "up"].map((way) => choose(WAYS[SORTS[keep.sort][1]][way === "up" ? 0 : 1], keep.way === way, () => ask({ way }))),
      Object.entries(SORTS).map(([sort, [label]]) => choose(label, keep.sort === sort, () => ask({ sort, way: SORTS[sort][2] }))),
    ], true));
  const choose = (label, on, run) => h("button", { "aria-current": on ? "true" : null, onclick: () => { run(); sorter.focus(); } }, label);

  const order = (sort) => ask({ sort, way: keep.sort === sort ? other(keep.way) : SORTS[sort][2] });
  const clearAll = () => { input.value = ""; ask({ q: "", filters: {} }); };
  const open = (row) => {
    if (!s.assets.some((a) => a.host === row.host)) return toast(`Nothing more is known about ${row.host}`);
    assetSheet(s, row.host, { openIssue, refresh, onclose: () => {
      if (document.activeElement === document.body) buttons().find((b) => b.dataset.row === id(row))?.focus({ preventScroll: true });
    } });
  };

  const paintTools = () => {
    const { answer, counts } = keep, all = answer?.total;
    // About the rows that are shown, which may still be those from before a filter changed
    title.textContent = !answer ? "Services" : answer.some ? (counts.all === undefined ? plural(all, "service") : `${all} of ${plural(counts.all, "service")}`)
      : !all ? "No services" : counts.hosts < GROUPS ? `${plural(all, "service")} on ${plural(counts.hosts, "host")}` : plural(all, "service");
    for (const { label, name, values, count, button } of quick) {
      button.setAttribute("aria-pressed", String(same(keep.filters[name], values)));
      count.textContent = counts[label] ?? "";
      // Nothing was compared, so a 0 would say more than anybody knows.
      button.hidden = name === "cloud" && !s.cloud?.sources?.length && !counts[label] && !keep.filters[name]?.length;
    }
    clear.hidden = !filtered();
    sorted.textContent = SORTS[keep.sort][0] + arrow();
    for (const { label, sort, cell } of heads) {
      if (!sort) continue;
      const on = keep.sort === sort;
      cell.firstChild.textContent = label + (on ? arrow() : "");
      on ? cell.setAttribute("aria-sort", keep.way === "up" ? "ascending" : "descending") : cell.removeAttribute("aria-sort");
    }
  };
  // The first `from` rows stay as they are.
  const paintRows = (from = 0) => {
    const { rows, total, scanned } = keep.answer, focused = document.activeElement === more;
    if (!from) {
      stay();
      fill(body);
    }
    body.append(...rows.slice(from).map((row) => line(row, scanned, open)));
    table.hidden = !rows.length;
    tools.hidden = !rows.length && !scanned;
    empty.hidden = !!rows.length;
    fill(empty, rows.length ? null : nothing(scanned));
    more.hidden = rows.length >= total;
    more.textContent = `Show ${Math.min(PAGE, total - rows.length)} more`;
    if (from && focused && more.hidden) buttons()[from]?.focus();
  };
  const nothing = (scanned) => {
    const say = (what, ...about) => [h("h2", null, what), ...about];
    if (!scanned && !s.target.targets.length) return say("Nobody has given permission yet", h("p", null, "Without it, nothing is scanned."),
      can("admin") ? h("a", { class: "btn main", href: link("~settings", "targets", target) }, "Give permission") : null);
    if (!scanned) return say("No scan yet", h("p", null, can("admin") ? "Run a first scan to see your services." : "An admin can start one."),
      can("admin") ? h("button", { class: "btn main", onclick: () => scan() }, "Scan") : null);
    if (filtered()) return say("No match", h("p", null, "No service fits all of this."), h("button", { class: "btn", onclick: () => { clearAll(); input.focus(); } }, "Clear filters"));
    return say("No service seen yet", h("p", null, "The scans so far saw no open port and no website."));
  };

  const read = async ({ from = 0, most } = {}) => {
    const some = filtered();
    list.setAttribute("aria-busy", "true");
    try {
      const found = await load(target, { from, most });
      if (!found) return;
      const before = found.from ? keep.answer.rows : [], known = new Set(before.map(id));
      // A scan that ended meanwhile can move a row to the next page.
      keep.answer = { ...found, some, rows: [...before, ...found.rows.filter((row) => !known.has(id(row)))] };
      paintTools();
      paintRows(before.length);
    } catch (e) {
      if (from) toast(e.message, "bad"); // what is there still fits
      else {
        keep.answer = null;
        paintTools();
        fill(body);
        table.hidden = more.hidden = true;
        empty.hidden = false;
        fill(empty, h("p", null, e.message), h("button", { class: "btn", onclick: () => read() }, "Try again"));
      }
    }
    list.removeAttribute("aria-busy");
  };
  // Each count says what pressing that button would leave, so all other filters apply. One that fails stays blank.
  const count = async () => {
    const mine = ++counting, counts = {}, some = filtered();
    const total = async (what) => {
      const asked = query({ ...what, limit: 1 });
      return (await get(`${X(target)}/services?${asked}`)).total;
    };
    const note = (key, number) => number.then((n) => (counts[key] = n)).catch(() => {});
    await Promise.all([
      note("all", total({})),
      some ? null : note("hosts", get(`${X(target)}/services/groups?by=host`).then((found) => found.groups.length)),
      ...quick.map(({ label, name, values }) => note(label, total({ q: keep.q, filters: { ...keep.filters, [name]: values } }))),
    ]);
    if (mine !== counting) return;
    keep.counts = counts;
    paintTools();
  };
  const ask = (what) => {
    change(what);
    paintTools();
    read();
    if (what.q !== undefined || what.filters) count();
  };

  let typing = 0;
  const typed = () => {
    clearTimeout(typing);
    typing = 0;
    if (input.isConnected) ask({ q: input.value }); // or a refresh took the text over, and has asked already
  };
  input.addEventListener("input", () => {
    change({ q: input.value });
    clearTimeout(typing);
    typing = setTimeout(typed, 200);
  });
  const walk = (e) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key], all = buttons(), at = all.indexOf(document.activeElement);
    if (e.target === input && e.key === "Enter" && typing) return typed();
    if (!step || !all.length || e.altKey || e.ctrlKey || e.metaKey || (e.target === input ? step < 0 : at < 0)) return;
    e.preventDefault();
    const next = at + step < 0 ? input : all[Math.min(all.length - 1, at + step)];
    next.focus({ preventScroll: true });
    (next.closest("tr") || next).scrollIntoView({ block: "nearest" });
  };

  if (keep.answer) paintRows();
  else {
    table.hidden = more.hidden = tools.hidden = true;
    fill(empty, h("span", { class: "late" }, h("span", { class: "pulse" }), " Reading the services"));
  }
  paintTools();
  read({ most: Math.max(PAGE, keep.answer?.rows.length || 0) });
  count();

  return h("div", { class: "wrap services", onkeydown: walk },
    h("div", { class: "stack" },
      h("div", { class: "tools" }, title, h("nav", { class: "parts", "aria-label": "Assets" },
        h("a", { href: link(target, "assets"), "aria-current": "page" }, "Inventory"), h("a", { href: link(target, "companies") }, "Companies"), h("a", { href: link(target, "coverage") }, "Coverage"))),
      h("div", { class: "search" }, h("label", null, icon("search"), input),
        may && !supplier ? h("button", { class: "btn", tip: "Compare with what your cloud accounts say you own", onclick: () => cloudSheet(s, refresh) }, "Cloud match") : null,
        may ? h("button", { class: "btn", onclick: () => assetForm(s, refresh) }, "Add asset") : null),
      tools, list));
}
