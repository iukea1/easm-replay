// Assets: one row per service, which is a host and a port. The service filters, sorts, counts and groups, and hands out
// one page at a time, because a target can have thousands of them.

import { get, post } from "./api.js";
import { cloudSheet } from "./cloud.js";
import { X, can, link, onLeave } from "./place.js";
import { choice, dialog, field, fill, form, h, icon, menu, plural, scoreMark, sure, tip, toast } from "./ui.js";
import { STRAY, assetForm, assetSheet, shot } from "./views.js";

const PAGE = 50; // rows at first, and with each "Show more"
const MOST = 200; // rows the service gives at once
const GROUPS = 500; // values and groups the service names at most
const HOSTS = 100; // in one address, which must not get too long
const DAY = 864e5;

// ---- what was asked for, and the last answer. Both outlive a refresh of the page, but not the target ----

// want: how many rows people want to see of an open group, or of the plain list, whose key is ALL.
// answer: { asked, fits, some, total, hosts, scanned, by, groups, parts: {key: { rows, total }} }
const ALL = undefined;
const start = () => ({ target: null, q: "", filters: {}, sort: "priority", way: "down", by: "", answer: null, failure: "", counts: {}, known: null, want: new Map(), picked: new Map() });
export const keep = start();

// The newest request of each kind. It drops the one before.
const running = {};
function latest(kind) {
  running[kind]?.abort();
  return (running[kind] = new AbortController()).signal;
}
const reset = (more) => {
  for (const one of Object.values(running)) one.abort();
  Object.assign(keep, start(), more);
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

// "7" is a week back from today, so that a saved view stays true
const sent = (name, value) => (name === "first_since" && /^\d+$/.test(value) ? new Date(Date.now() - value * DAY).toISOString().slice(0, 10) : value);

// A filter without values was not chosen. An empty value was, and means "has none".
export function query({ q, filters = {}, sort, way, offset, limit }) {
  const asked = new URLSearchParams();
  if (q?.trim()) asked.set("q", q.trim());
  for (const [name, values] of Object.entries(filters)) for (const value of values || []) asked.append(name, sent(name, value));
  for (const [name, value] of Object.entries({ sort, way, offset, limit })) if (value) asked.set(name, value);
  return asked;
}

// The rows from `from` on. Never comes back if something newer was asked meanwhile.
export async function load(target, { from = 0, most = PAGE, filters = keep.filters, stop = latest("list") } = {}) {
  const what = { ...keep, filters }, rows = [];
  let page;
  do {
    const asked = query({ ...what, offset: from + rows.length, limit: Math.min(MOST, most - rows.length) });
    page = await get(`${X(target)}/services?${asked}`, stop);
    rows.push(...page.rows);
  } while (page.rows.length && rows.length < most && from + rows.length < page.total);
  if (from && from >= page.total) return load(target, { most, filters, stop }); // the list became shorter
  return { from, rows, total: page.total, hosts: page.hosts, scanned: page.scanned };
}

// The hosts of some services, because tags and answers are for hosts
export function hostsOf(rows) {
  const hosts = [...new Set(rows.map((row) => row.host))];
  return { hosts, text: `${plural(rows.length, "service")} on ${plural(hosts.length, "host")}` };
}

// Saved views of services hold lists, those of exposures single texts.
export const ofServices = (view) => Object.values(view).some(Array.isArray);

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

// What one can filter by, in the order of the menu. `values` are those with words of their own, in their order.
const FIELDS = {
  priority: { name: "Priority", none: "Nothing open", values: { critical: "Critical, 80 and up", high: "High, 60 to 79", medium: "Medium, 35 to 59", low: "Low, below 35" } },
  status: { name: "Status", many: "kinds of answer", none: "No status", values: { "2xx": "2xx, works", "3xx": "3xx, sends you on", "4xx": "4xx, refused or not found", "5xx": "5xx, server error" } },
  label: { name: "Label", many: "labels", none: "No label", each: true },
  tag: { name: "Tag", none: "No tag", each: true },
  tech: { name: "Technology", many: "technologies", none: "No technology seen", each: true },
  category: { name: "Technology type", none: "No type known", each: true },
  port: { name: "Port", many: "ports" },
  domain: { name: "Domain", many: "domains", none: "No domain" },
  host: { name: "Host", many: "hosts" },
  ip: { name: "IP address", many: "addresses", none: "No address", each: true },
  network: { name: "Network", many: "networks", none: "Network unknown", values: NETWORKS },
  cname: { name: "CNAME target", many: "CNAME targets", none: "No CNAME", each: true },
  issuer: { name: "Certificate issuer", many: "issuers", none: "No certificate" },
  cloud: { name: "In your cloud", none: "Not compared", values: { yours: "In your cloud", missing: "Not in your cloud", dangling: "DNS record to check", shared: "Behind shared addresses", unknown: "Can't tell" } },
  mine: { name: "Yours or to confirm", none: "Not known", values: { verified: "Yours, verified", confirmed: "Yours, a person said so", unsure: "To confirm", vendor: "Run by a vendor" } },
  web: { name: "Website or not", values: { yes: "Website", no: "Not a website" } },
  title: { name: "Page title", many: "page titles", none: "No page title" },
};
const BY = ["tech", "label", "domain", "host"], MORE = ["ip", "network", "port", "status", "issuer", "cname", "title"];
const TIMES = { 7: "First seen in 7 days", 30: "First seen in 30 days", 90: "First seen in 90 days" };

const words = (name, value) => (value ? FIELDS[name]?.values?.[value] || (name === "first_since" && TIMES[value]) || value : FIELDS[name]?.none || "None");
const nameOf = (name) => FIELDS[name]?.name || name;
function say(name, values) {
  if (name === "first_since") return words(name, values[0]);
  return `${nameOf(name)}: ${values.slice(0, 2).map((v) => words(name, v)).join(" or ")}${values.length > 2 ? ` or ${values.length - 2} more` : ""}`;
}

const status = ({ url, status: code }) => (code ? `${code} ${ANSWERS[code] || CLASSES[String(code)[0]] || ""}`.trim() : url ? "Status not known" : "No website");
const same = (a, b) => a?.length === b.length && b.every((x) => a.includes(x));
const filtered = () => !!keep.q.trim() || Object.values(keep.filters).some((values) => values?.length);
const fits = () => query({ q: keep.q, filters: keep.filters }).toString();
const asked = () => `${keep.by} ${query(keep)}`;
const like = (a, b) => (a || "").toLowerCase() === (b || "").toLowerCase(); // as the service compares values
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

// `group` is the one the row is shown in: a service can be in several.
function line(row, scanned, { open, pick, group = "" }) {
  const at = row.host.includes(":") ? `[${row.host}]` : row.host;
  const below = row.domain && row.host.endsWith(`.${row.domain}`) ? row.host.slice(0, -row.domain.length) : "";
  const tech = row.tech.map((t) => `${t.name} ${t.version || ""}`.trim());
  const late = scanned && new Date(scanned) - new Date(row.last_seen) > 2 * DAY;
  return h("tr", { onclick: () => open(row, group) },
    pick ? h("td", { class: "c-tick", onclick: (e) => e.stopPropagation() }, h("label", { class: "tick" }, h("input", { type: "checkbox", "data-pick": id(row), "data-key": `tick ${group} ${id(row)}`, "aria-label": `Select ${at}:${row.port}`, onchange: (e) => pick([row], e.target.checked) }))) : null,
    h("td", { class: "c-score" }, row.score ? scoreMark(row.score) : h("span", { class: "nothing", role: "img", "aria-label": "Nothing open" })),
    h("td", { class: "c-shot" }, row.src ? h("div", { class: "shot" }, shot(row.src)) : row.url ? h("span", { class: "soft" }, "No picture") : null),
    h("td", { class: "c-name" },
      h("button", { class: "host", "data-row": "", "data-key": `row ${group} ${id(row)}` }, below, h("span", { class: below ? "soft" : "" }, below ? row.domain : at), `:${row.port}`),
      h("div", { class: "sub" }, row.new ? h("b", { class: "mark" }, "New") : null, h("span", { class: row.status >= 500 ? "warn" : row.status ? "" : "soft" }, status(row)), row.title && row.title.toLowerCase() !== status(row).toLowerCase() ? h("span", { class: "soft cut" }, row.title) : null)),
    h("td", { class: "c-net", "data-label": "Runs on" }, h("div", null, h("div", null, row.ips[0] || "No address", " ", rest(row.ips.slice(1))), h("div", { class: "soft" }, NETWORKS[row.network] || row.network || "Network unknown"))),
    h("td", { class: "c-tech", "data-label": "Technologies" }, h("div", null, tech.length ? [h("div", null, tech[0]), tech.length > 1 ? h("div", null, tech[1], " ", rest(tech.slice(2))) : null] : h("span", { class: "soft" }, row.url ? "None recognised" : "Not known"))),
    h("td", { class: "c-seen", "data-label": "Seen" }, h("div", null, h("div", { class: late ? "warn" : "" }, date(row.last_seen)), h("div", { class: "soft" }, `Since ${date(row.first_seen)}`))));
}

// ---- the page ----

const buttons = () => [...document.querySelectorAll(".services [data-row]")];

// The page and its rows are drawn again after a refresh. Whoever is typing, or on one of the controls or rows, goes on
// where they were. If their row is gone, they go on with the one that took its place. What stood in for the rows gives
// way to the first of them, or to the search if there are none.
function stay() {
  const active = document.activeElement, was = active?.closest("[data-key]") || active?.closest(".menu")?.querySelector("[data-key]");
  if (!was?.closest(".services")) return;
  const { key } = was.dataset, at = key === "search" && [was.selectionStart, was.selectionEnd], inside = !!was.closest("tbody, .empty");
  const all = [...document.querySelectorAll(".services tbody [data-key]")], above = all.slice(0, Math.max(0, all.indexOf(was))).filter((el) => el.matches("[data-row]")).length;
  queueMicrotask(() => {
    const find = (wanted) => [...document.querySelectorAll(".services [data-key]")].find((el) => el.dataset.key === wanted);
    const now = find(key) || (inside && (buttons()[above] || buttons().at(-1) || find("search")));
    now?.focus({ preventScroll: true });
    if (at) now?.setSelectionRange(...at);
  });
}

export function servicesView(s, { openIssue, refresh, scan }) {
  const target = s.target.name, may = can("analyst"), supplier = s.target.kind === "supplier";
  arrived(target);
  stay();
  const offered = (name) => !!keep.known?.groups.includes(name) && !(supplier && name === "mine"); // whether something of a supplier is yours isn't a question
  const own = (name) => keep.filters[name] || [];
  const only = (name, values) => ask({ filters: { ...keep.filters, [name]: values } });
  const button = (key, label, onclick, cls = "btn") => h("button", { class: cls, "data-key": key, onclick }, label);
  const choose = (label, on, run, back) => h("button", { "aria-current": on ? "true" : null, onclick: () => { run(); back.focus(); } }, label);

  // ---- the controls ----

  const title = h("h1", { class: "grow", "aria-live": "polite" });
  const input = h("input", { type: "search", "data-key": "search", placeholder: "Search name, title, address, technology, issue", "aria-label": "Search services", autocomplete: "off", spellcheck: "false", value: keep.q });
  const quick = QUICK.filter(([, name]) => !(supplier && name === "mine")).map(([label, name, values]) => {
    const count = h("span", { class: "num" });
    return { label, name, values, count, button: h("button", { "data-key": `quick ${label}`, onclick: () => only(name, same(own(name), values) ? [] : values) }, label, count) };
  });
  const chips = h("div", { class: "chips" }), clear = button("clear", "Clear all", () => { clearAll(); input.focus(); }, "link");
  const pop = (key, cls, ...label) => h("button", { class: cls, "data-key": key, "aria-haspopup": "true" }, ...label);
  const sorted = h("span"), sorter = pop("sort", "btn small", h("span", { class: "soft" }, "Sort"), sorted, icon("chevron"));
  const time = h("span"), timer = pop("time", "btn small", time, icon("chevron"));
  const moreBy = h("span"), more = pop("more", "", moreBy, icon("chevron"));
  const by = ["", ...BY].map((name) => ({ name, button: h("button", { "data-key": `by ${name}`, onclick: () => ask({ by: name }) }, name ? nameOf(name) : "Services") }));
  const about = h("span", { class: "soft" }), save = h("a", { class: "btn", "data-key": "export", download: "", tip: "Save this list as a CSV file" }, "Export");
  const adder = pop("filter", "btn", "Add filter"), viewer = pop("views", "btn", "Views");
  const tools = h("div", { class: "stack" },
    h("div", { class: "tools" }, h("div", { class: "filters" }, quick.map((q) => q.button)), chips, clear),
    h("div", { class: "tools" },
      h("div", { class: "filters by", role: "group", "aria-label": "Group by" }, by.map((one) => one.button),
        menu(more, () => MORE.filter(offered).map((name) => choose(nameOf(name), keep.by === name, () => ask({ by: name }), more)))),
      about, h("span", { class: "grow" }),
      menu(timer, () => ["", ...Object.keys(TIMES)].map((days) => choose(TIMES[days] || "Any time", (own("first_since")[0] || "") === days, () => only("first_since", days ? [days] : []), timer)), true),
      menu(sorter, () => [
        ["down", "up"].map((way) => choose(WAYS[SORTS[keep.sort][1]][way === "up" ? 0 : 1], keep.way === way, () => ask({ way }), sorter)),
        Object.entries(SORTS).map(([sort, [label]]) => choose(label, keep.sort === sort, () => ask({ sort, way: SORTS[sort][2] }), sorter)),
      ], true)));

  const every = h("input", { type: "checkbox", "data-key": "every", "aria-label": "Select all shown", onchange: () => pick(shown(), every.checked) });
  const heads = COLUMNS.map(([label, cls, sort]) => ({ label, sort, cell: h("th", { class: cls, scope: "col" }, sort ? h("button", { "data-key": `head ${sort}`, onclick: () => order(sort) }, label) : label) }));
  const body = h("tbody"), table = h("table", null, h("thead", null, h("tr", null, may ? h("th", { class: "c-tick" }, h("label", { class: "tick" }, every)) : null, heads.map((head) => head.cell))), body);
  const further = button("further", "", () => showMore(ALL));
  const empty = h("div", { class: "empty" }), list = h("div", { class: "stack" }, table, empty, h("div", null, further));

  const order = (sort) => ask({ sort, way: keep.sort === sort ? other(keep.way) : SORTS[sort][2] });
  const clearAll = () => { input.value = ""; ask({ q: "", filters: {} }); };
  const open = (row, group) => {
    if (!s.assets.some((a) => a.host === row.host)) return toast(`Nothing more is known about ${row.host}`);
    assetSheet(s, row.host, { openIssue, refresh, onclose: () => {
      if (document.activeElement === document.body) buttons().find((b) => b.dataset.key === `row ${group} ${id(row)}`)?.focus({ preventScroll: true });
    } });
  };

  // ---- the filter menu: first the filters, then the values of one, with how many services each would leave ----

  const pane = h("div", { class: "choose", onclick: (e) => e.target.closest("[data-done]") || e.stopPropagation() }), left = h("span", { class: "soft grow num" });
  let chosen = null; // the filter to begin with
  const editFilter = (name) => {
    chosen = name;
    adder.click();
  };
  const first = () => queueMicrotask(() => pane.querySelector("button, input")?.focus({ preventScroll: true }));
  const allFields = () => {
    latest("values");
    const names = Object.keys(FIELDS).filter((name) => offered(name) || own(name).length);
    fill(pane, names.length ? h("div", { class: "fields" }, names.map((name) => h("button", { onclick: () => valuesOf(name) }, h("span", { class: "grow" }, nameOf(name)), own(name).length ? h("span", { class: "mark num" }, own(name).length) : null)))
      : h("p", { class: "soft" }, "There is nothing to filter by yet."));
    first();
  };
  const valuesOf = async (name) => {
    const stop = latest("values"), values = h("div", { class: "values" }, h("p", { class: "soft" }, "Reading the values")), finder = h("div");
    fill(pane, h("div", { class: "back" }, h("button", { onclick: allFields }, icon("chevron"), "All filters"), h("b", null, nameOf(name))), finder, values,
      h("div", { class: "foot" }, left, h("button", { class: "link", onclick: () => own(name).length && (only(name, []), valuesOf(name)) }, "Clear"), h("button", { class: "btn small main", "data-done": "" }, "Done")));
    first();
    let groups;
    try {
      const asked = query({ q: keep.q, filters: { ...keep.filters, [name]: [] } });
      ({ groups } = await get(`${X(target)}/services/groups?by=${name}&${asked}`, stop));
    } catch (e) {
      return fill(values, h("p", { class: "soft" }, e.message));
    }
    const found = groups.map(({ value, count }) => [value || "", count]), fixed = Object.keys(FIELDS[name].values || {}), at = ([value]) => (value ? (fixed.indexOf(value) + 1 || fixed.length + 1) : Infinity);
    for (const value of own(name)) if (!found.some(([v]) => like(v, value))) found.push([value, 0]);
    found.sort((a, b) => (at(a) === at(b) ? 0 : at(a) - at(b)));
    const paint = (text = "") => {
      const fit = found.filter(([value]) => words(name, value).toLowerCase().includes(text.trim().toLowerCase()));
      fill(values, fit.map(([value, count]) => h("label", { class: "tick" },
        h("input", { type: "checkbox", checked: own(name).some((v) => like(v, value)), onchange: (e) => only(name, [...own(name).filter((v) => !like(v, value)), ...(e.target.checked ? [value] : [])]) }),
        h("span", { class: "grow" }, words(name, value)), h("span", { class: "soft num" }, count))),
      fit.length ? null : h("p", { class: "soft" }, text ? "No match" : "Nothing to choose here."),
      groups.length < GROUPS ? null : h("p", { class: "soft" }, `These are the ${GROUPS} most frequent. The search finds the others too.`));
    };
    if (found.length > 8) {
      const label = `Find in ${nameOf(name).toLowerCase()}`;
      fill(finder, h("input", { type: "search", placeholder: label, "aria-label": label, autocomplete: "off", oninput: (e) => paint(e.target.value) }));
    }
    paint();
  };

  // ---- saved views, which are this person's own ----

  const saveView = async (view) => (s.preferences = await post(`${X(target)}/preferences`, view));
  const viewSheet = () => {
    const box = dialog("ask", form("sheet entry", async ({ name }) => {
      const chosen = Object.fromEntries(Object.entries(keep.filters).filter(([, values]) => values?.length));
      await saveView({ name, filters: keep.q.trim() ? { ...chosen, q: [keep.q.trim()] } : chosen });
      box.dismiss();
      toast("View saved for this target", "good");
    }, h("h2", null, "Save this view"), h("p", null, "It keeps the search and the filters. Only you see it."),
    field("Name", "name", { maxlength: 64, required: true, placeholder: "e.g. Weekly review" }, "Using an existing name updates that view."),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Save"), h("button", { type: "button", class: "btn", onclick: () => box.dismiss() }, "Cancel"))));
    box.querySelector("input").focus();
  };
  const viewItems = () => {
    const views = Object.entries(s.preferences?.views || {}).filter(([, view]) => ofServices(view));
    return [
      filtered() ? h("button", { onclick: viewSheet }, "Save this view") : views.length ? null : h("p", { class: "soft" }, "Search or filter first. Then you can save it here."),
      views.map(([name, { q, ...filters }]) => h("div", { class: "view" },
        h("button", { class: "cut", onclick: () => { input.value = q?.[0] || ""; ask({ q: input.value, filters }); viewer.focus(); } }, name),
        h("button", { "aria-label": `Remove view ${name}`, onclick: async () => {
          viewer.focus();
          try {
            await saveView({ name });
            toast(`View “${name}” removed`);
          } catch (e) {
            toast(e.message, "bad");
          }
        } }, icon("close")))),
    ];
  };

  // ---- what is selected. It is services, but tags and answers are for their hosts ----

  const chosenRows = () => [...keep.picked.values()];
  const shown = () => [...(keep.answer?.parts.values() || [])].flatMap((part) => part.rows);
  const pick = (rows, on) => {
    for (const row of rows) on ? keep.picked.set(id(row), row) : keep.picked.delete(id(row));
    paintPicks();
  };
  // `hosts` are those from when the button was pressed: the selection can change before this is sent.
  const mark = (hosts, what) => post(`${X(target)}/assets`, { hosts, ...what });
  const marked = (said) => {
    toast(said, "good");
    keep.picked.clear();
    paintPicks();
    (buttons()[0] || input).focus({ preventScroll: true }); // the bar is gone, and the focus with it
    refresh();
  };
  const tagSheet = (add) => {
    const rows = chosenRows(), { hosts, text } = hostsOf(rows), on = plural(hosts.length, "host"), tags = (list) => [...new Set(list.flat())].sort();
    const box = dialog("ask", form("sheet entry", async ({ tag }) => {
      if (!tag.trim()) throw new Error("Enter a tag.");
      await mark(hosts, add ? { add: [tag] } : { drop: [tag] });
      await box.dismiss();
      marked(`“${tag.trim()}” ${add ? "added to" : "removed from"} ${on}`);
    }, h("h2", null, add ? "Add tag" : "Remove tag"), h("p", null, `${text} selected. A tag is for all ports of the host.`),
    add ? [field("Tag", "tag", { maxlength: 40, required: true, list: "known-tags" }), h("datalist", { id: "known-tags" }, tags(s.assets.map((a) => a.mine.tags)).map((tag) => h("option", { value: tag })))]
      : choice("Tag", "tag", tags(rows.map((row) => row.tags)).map((tag) => [tag, tag])),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, add ? "Add tag" : "Remove tag"), h("button", { type: "button", class: "btn", onclick: () => box.dismiss() }, "Cancel"))));
    box.querySelector("input, select").focus();
  };
  let asking = false; // one answer at a time
  const answering = (run) => async () => {
    if (asking) return;
    asking = true;
    try {
      await run();
    } catch (e) {
      toast(e.message, "bad");
    }
    asking = false;
  };
  const confirmHosts = answering(async () => {
    const { hosts } = hostsOf(chosenRows()), on = plural(hosts.length, "host");
    await mark(hosts, { mine: "yes" });
    marked(`${on} confirmed as yours`);
  });
  const rejectHosts = answering(async () => {
    const rows = chosenRows(), { hosts, text } = hostsOf(rows), on = plural(hosts.length, "host");
    let all = 0;
    for (let n = 0; n < hosts.length; n += HOSTS) {
      const asked = query({ filters: { host: hosts.slice(n, n + HOSTS) }, limit: 1 });
      all += (await get(`${X(target)}/services?${asked}`)).total;
    }
    const others = Math.max(0, all - rows.length);
    sure({ title: `Mark ${on} as not yours?`, button: "Not ours", text: [
      `You selected ${text}. The answer is for whole hosts, so it covers ${others ? plural(others, "more service", "more services") : "no further services"} there. `,
      "Names below them go too, unless your permission lists them or somebody confirmed them. All of them leave this list, the reports and future scans. Undo brings them back."] },
    () => mark(hosts, { mine: "no" }), () => marked(`${on} marked as not yours`));
  });
  const picks = h("span", { class: "strong grow", "aria-live": "polite" }), dropper = button("drop", "Remove tag", () => tagSheet(false));
  const bar = h("div", { class: "picks", role: "group", "aria-label": "Selected services" }, picks, button("tag", "Add tag", () => tagSheet(true)), dropper,
    supplier ? null : [button("ours", "Yes, ours", confirmHosts), button("theirs", "Not ours", rejectHosts)], button("unpick", "Clear", () => { keep.picked.clear(); paintPicks(); (buttons()[0] || input).focus({ preventScroll: true }); }, "link"));

  // ---- drawing ----

  const paintPicks = () => {
    const rows = chosenRows(), here = new Set(shown().map(id)), away = rows.filter((row) => !here.has(id(row))).length;
    for (const box of body.querySelectorAll("[data-pick]")) {
      box.checked = keep.picked.has(box.dataset.pick);
      box.closest("tr").classList.toggle("picked", box.checked);
    }
    every.checked = !!here.size && [...here].every((key) => keep.picked.has(key));
    every.indeterminate = !every.checked && rows.length > away;
    bar.hidden = !rows.length || !may;
    picks.textContent = `${hostsOf(rows).text}${away ? `, ${away} not shown` : ""}`;
    dropper.disabled = !rows.some((row) => row.tags.length);
  };
  let chipped = "";
  const paintTools = () => {
    const { answer, counts, known } = keep;
    // About the rows that are shown, which may still be those from before a filter changed
    title.textContent = !answer ? "Services" : answer.some ? (known?.total === undefined ? plural(answer.total, "service") : `${answer.total} of ${plural(known.total, "service")}`)
      : answer.total ? `${plural(answer.total, "service")} on ${plural(answer.hosts, "host")}` : "No services";
    left.textContent = answer ? plural(answer.total, "service") : "";
    for (const { label, name, values, count, button } of quick) {
      button.setAttribute("aria-pressed", String(same(own(name), values)));
      count.textContent = counts[label] ?? "";
      // Nothing was compared, so a 0 would say more than anybody knows.
      button.hidden = name === "cloud" && !s.cloud?.sources?.length && !counts[label] && !own(name).length;
    }
    const on = Object.entries(keep.filters).filter(([name, values]) => values?.length && !quick.some((q) => q.name === name && same(values, q.values)));
    if (chipped !== JSON.stringify(on)) { // not each time, or the focus would be lost
      chipped = JSON.stringify(on);
      fill(chips, on.map(([name, values]) => h("span", { class: "chip" },
        h("button", { "data-key": `chip ${name}`, disabled: !FIELDS[name] && name !== "first_since", onclick: () => (name === "first_since" ? timer.click() : editFilter(name)) }, say(name, values)),
        h("button", { "data-key": `unchip ${name}`, "aria-label": `Remove filter ${say(name, values)}`, onclick: () => { only(name, []); adder.focus(); } }, icon("close")))));
    }
    clear.hidden = !filtered();
    save.setAttribute("href", `${X(target)}/services.csv?${query(keep)}`);
    for (const { name, button } of by) {
      button.setAttribute("aria-pressed", String(keep.by === name));
      button.hidden = !!name && !offered(name) && keep.by !== name;
    }
    const rare = MORE.includes(keep.by);
    moreBy.textContent = rare ? nameOf(keep.by) : "More";
    more.setAttribute("aria-pressed", String(rare));
    more.hidden = !rare && !MORE.some(offered);
    const n = answer?.groups?.filter((group) => group.value !== null).length;
    about.textContent = !n ? "" : `${n === 1 ? `1 ${nameOf(answer.by).toLowerCase()}` : `${n} ${FIELDS[answer.by].many}`}.${answer.cut ? " Those with the most services." : ""}${FIELDS[answer.by].each ? " A service can be in several." : ""}`;
    time.textContent = own("first_since").length ? say("first_since", own("first_since")) : "Any time";
    sorted.textContent = SORTS[keep.sort][0] + arrow();
    for (const { label, sort, cell } of heads) {
      if (!sort) continue;
      const on = keep.sort === sort;
      cell.firstChild.textContent = label + (on ? arrow() : "");
      on ? cell.setAttribute("aria-sort", keep.way === "up" ? "ascending" : "descending") : cell.removeAttribute("aria-sort");
    }
  };

  const wide = (...inside) => h("td", { colspan: COLUMNS.length + (may ? 1 : 0) }, ...inside);
  const groupLines = ({ value, count, score }) => {
    const { by, parts, scanned } = keep.answer, on = keep.want.has(value), part = parts.get(value), group = value ?? "", rest = part ? part.total - part.rows.length : 0;
    return [
      h("tr", { class: "group" }, wide(h("button", { "data-row": "", "data-key": `group ${group}`, "aria-expanded": String(on), onclick: () => toggle(value) },
        icon("chevron"), score ? scoreMark(score) : h("span", { class: "nothing", role: "img", "aria-label": "Nothing open" }), h("span", { class: `grow name${["host", "domain", "ip", "cname"].includes(by) ? " host" : ""}` }, words(by, value)), h("span", { class: "num" }, plural(count, "service"))))),
      on && part ? part.rows.map((row) => line(row, scanned, { open, pick: may && pick, group })) : null,
      on && !part ? h("tr", { class: "group" }, wide(h("p", { class: "soft late" }, "Reading the services"))) : null,
      on && rest > 0 ? h("tr", { class: "group" }, wide(button(`more ${group}`, `Show ${Math.min(PAGE, rest)} more`, () => showMore(value)))) : null,
    ].flat().filter(Boolean);
  };
  const stayInList = () => (body.contains(document.activeElement) || empty.contains(document.activeElement)) && stay();
  // The first `kept` rows of the plain list stay as they are.
  const paintRows = (kept = 0) => {
    const { groups, parts, total, scanned } = keep.answer, plain = parts.get(ALL), focused = document.activeElement === further;
    if (!kept) {
      stayInList();
      fill(body);
    }
    for (const row of shown()) if (keep.picked.has(id(row))) keep.picked.set(id(row), row); // with the tags it has now
    body.append(...(groups ? groups.flatMap(groupLines) : plain.rows.slice(kept).map((row) => line(row, scanned, { open, pick: may && pick }))));
    table.classList.toggle("grouped", !!groups);
    table.hidden = !total;
    tools.hidden = !total && !scanned;
    empty.hidden = !!total;
    fill(empty, total ? null : nothing(scanned));
    const rest = groups ? 0 : plain.total - plain.rows.length;
    further.hidden = rest <= 0;
    further.textContent = `Show ${Math.min(PAGE, rest)} more`;
    if (kept && focused && further.hidden) buttons()[kept]?.focus();
    paintPicks();
  };
  const nothing = (scanned) => {
    const say = (what, ...about) => [h("h2", null, what), ...about];
    if (!scanned && !s.target.targets.length) return say("Nobody has given permission yet", h("p", null, "Without it, nothing is scanned."),
      can("admin") ? h("a", { class: "btn main", "data-key": "permit", href: link("~settings", "targets", target) }, "Give permission") : null);
    if (!scanned) return say("No scan yet", h("p", null, can("admin") ? "Run a first scan to see your services." : "An admin can start one."),
      can("admin") ? button("scan", "Scan", () => scan(), "btn main") : null);
    if (filtered()) return say("No match", h("p", null, "No service fits all of this."), button("unfilter", "Clear filters", () => { clearAll(); input.focus(); }));
    return say("No service seen yet", h("p", null, "The scans so far saw no open port and no website."));
  };


  // ---- asking ----

  const inside = (by, value) => (by ? { ...keep.filters, [by]: [value ?? ""] } : keep.filters);
  const groupsOf = async (by, stop) => {
    const { groups } = await get(`${X(target)}/services/groups?by=${by}&${query({ q: keep.q, filters: keep.filters })}`, stop);
    // A service with nginx and PHP is in both groups, but only nginx was asked for.
    const some = groups.filter(({ value }) => !FIELDS[by].each || !own(by).length || own(by).some((v) => like(v, value)));
    const worst = keep.sort === "priority" ? (keep.way === "up" ? 1 : -1) : 0; // otherwise the largest first, as they come
    return { by, cut: groups.length >= GROUPS, groups: some.sort((a, b) => (a.value === null) - (b.value === null) || worst * (a.score - b.score)) };
  };
  // A list, or an open group, that has fewer rows than people want to see: [key, wanted]
  const lacking = ({ groups, parts }) => (groups ? [...keep.want].filter(([value]) => groups.some((g) => g.value === value)) : [[ALL, keep.want.get(ALL) || PAGE]])
    .find(([key, most]) => !parts.has(key) || parts.get(key).rows.length < Math.min(most, parts.get(key).total));

  let busy = false, recount = true;
  // Everything again, or only the rows that are lacking. While one runs, it ends with whatever is lacking by then.
  const read = async (fresh = true) => {
    if (busy && !fresh) return;
    busy = true;
    list.setAttribute("aria-busy", "true");
    const stop = latest("list");
    let answer = keep.answer, kept = fresh || answer.groups ? 0 : answer.parts.get(ALL).rows.length;
    try {
      if (fresh) {
        answer = { asked: asked(), fits: fits(), some: filtered(), parts: new Map() };
        if (keep.by) {
          const [{ total, hosts, scanned }, groups] = await Promise.all([load(target, { most: 1, stop }), groupsOf(keep.by, stop)]);
          Object.assign(answer, { total, hosts, scanned }, groups);
        }
      }
      for (let next; (next = lacking(answer));) {
        const [key, most] = next, part = answer.parts.get(key), from = part?.rows.length || 0;
        const { rows: found, total, hosts, scanned, from: at } = await load(target, { from, most: most - from, filters: inside(answer.by, key), stop });
        // A scan that ended meanwhile can move a row to the next page.
        const before = at ? part.rows : [], known = new Set(before.map(id)), rows = [...before, ...found.filter((row) => !known.has(id(row)))];
        answer.parts.set(key, { rows, total: rows.length > before.length ? total : rows.length });
        kept = Math.min(kept, at);
        if (!answer.groups) Object.assign(answer, { total, hosts, scanned });
      }
      if (keep.answer?.fits !== answer.fits) keep.picked.clear(); // also what was ticked while the old rows were still there
      Object.assign(keep, { answer, failure: "" });
    } catch (e) {
      if (fresh && keep.answer?.asked !== asked()) return failed(e);
      toast(e.message, "bad"); // what is there still fits
      for (const [key, most] of keep.want) {
        const rows = keep.answer.parts.get(key)?.rows.length;
        rows === undefined ? keep.want.delete(key) : keep.want.set(key, Math.max(PAGE, Math.min(most, rows)));
      }
      if (fresh) kept = keep.answer.groups ? 0 : keep.answer.parts.get(ALL).rows.length;
    }
    paintTools();
    paintRows(kept);
    idle();
  };
  const idle = () => {
    busy = false;
    list.removeAttribute("aria-busy");
    if (recount) count();
  };
  const paintFailure = () => {
    stayInList();
    fill(body);
    table.hidden = further.hidden = true;
    empty.hidden = false;
    fill(empty, h("p", null, keep.failure), button("again", "Try again", () => read()));
    paintPicks();
  };
  const failed = (e) => {
    Object.assign(keep, { answer: null, failure: e.message });
    keep.picked.clear();
    paintTools();
    paintFailure();
    busy = false;
    list.removeAttribute("aria-busy");
  };
  // Each count says what pressing that button would leave, so all other filters apply. One that fails stays blank.
  // They wait for the list, because the service works on few requests of one person at once.
  const count = async () => {
    recount = false;
    const stop = latest("counts"), counts = {};
    await Promise.all(quick.map(async ({ label, name, values }) => {
      const asked = query({ q: keep.q, filters: { ...keep.filters, [name]: values }, limit: 1 });
      try {
        counts[label] = (await get(`${X(target)}/services?${asked}`, stop)).total;
      } catch { /* blank */ }
    }));
    keep.counts = counts;
    paintTools();
  };
  // What there is to filter and group by, and how much in all. The filters don't change it.
  const learn = async () => {
    try {
      keep.known = await get(`${X(target)}/services/known`, latest("known"));
    } catch {
      keep.known ||= { groups: Object.keys(FIELDS) }; // better too many than none
    }
    paintTools();
  };
  const ask = (what) => {
    const anew = what.q !== undefined || !!what.filters;
    if (anew) {
      latest("counts");
      recount = true;
      keep.picked.clear();
    }
    if (anew || what.by !== undefined) keep.want.clear();
    else keep.want.delete(ALL);
    change(what);
    paintTools();
    paintPicks();
    read();
  };
  const showMore = (key) => {
    if (typing) typed(); // or these would be the next rows of the old search
    keep.want.set(key, (keep.want.get(key) || PAGE) + PAGE);
    read(false);
  };
  const toggle = (value) => {
    keep.want.has(value) ? keep.want.delete(value) : keep.want.set(value, PAGE);
    paintRows();
    read(false);
  };

  let typing = 0;
  const typed = () => {
    clearTimeout(typing);
    typing = 0;
    if (input.isConnected) ask({ q: input.value }); // or a refresh took the text over, and has asked already
  };
  input.addEventListener("input", () => {
    change({ q: input.value });
    latest("list"); // rows still on their way belong to the old search
    busy = true;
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
  else if (keep.failure) paintFailure(); // until the next answer, so that "Try again" stays under the finger
  else {
    table.hidden = further.hidden = tools.hidden = bar.hidden = true;
    fill(empty, h("span", { class: "late" }, h("span", { class: "pulse" }), " Reading the services"));
  }
  paintTools();
  read();
  learn();

  return h("div", { class: "wrap services", onkeydown: walk },
    h("div", { class: "stack" },
      h("div", { class: "tools" }, title, h("nav", { class: "parts", "aria-label": "Assets" },
        h("a", { href: link(target, "assets"), "data-key": "tab assets", "aria-current": "page" }, "Inventory"), h("a", { href: link(target, "companies"), "data-key": "tab companies" }, "Companies"), h("a", { href: link(target, "coverage"), "data-key": "tab coverage" }, "Coverage"))),
      h("div", { class: "search" }, h("label", null, icon("search"), input),
        menu(adder, () => {
          chosen ? valuesOf(chosen) : allFields();
          chosen = null;
          return pane;
        }), menu(viewer, viewItems), save,
        may && !supplier ? h("button", { class: "btn", "data-key": "cloud", tip: "Compare with what your cloud accounts say you own", onclick: () => cloudSheet(s, refresh) }, "Cloud match") : null,
        may ? button("add", "Add asset", () => assetForm(s, refresh)) : null),
      tools, list, bar));
}
