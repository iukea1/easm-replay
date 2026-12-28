// Assets: one row per service, which is a host and a port. The service filters, sorts, counts and groups, and hands out
// one page at a time, because a target can have thousands of them.

import { get, post } from "./api.js";
import { back, hostSections, tabs } from "./assets.js";
import { standing } from "./changes.js";
import { cloudSheet } from "./cloud.js";
import { filterMenu } from "./filters.js";
import { labelCell, labelName, labelSheet } from "./labels.js";
import { X, can, link } from "./place.js";
import { ALL, DAY, FIELDS, GROUPS, PAGE, SPANS, TIMES, arrived, asked, change, date, ends, filtered, fits, groupsBy, id, keep, latest, like, load, nameOf, named, ofServices, query, runsAt, say, status, words } from "./search.js";
import { selection, shown } from "./selection.js";
import { serviceSheet } from "./service.js";
import { techName } from "./tech.js";
import { dialog, field, fill, form, h, icon, keyed, keyedAt, menu, plural, rest, scoreMark, toast } from "./ui.js";
import { STRAY, assetForm, shot } from "./views.js";

// ---- words ----

const QUICK = [
  ["Exposed", "priority", ["critical", "high", "medium", "low"]],
  ["New", "new", ["yes"]],
  ["To confirm", "mine", ["unsure", "vendor"]],
  ["Not in your cloud", "cloud", STRAY],
  ["Not a website", "web", ["no"]],
  ["Certificate ends soon", "cert", ["soon"]],
  ["Login pages", "label", [labelName("sign-in")]],
];
const WAYS = { number: ["Lowest first", "Highest first"], text: ["A to Z", "Z to A"], time: ["Oldest first", "Newest first"], end: ["Soonest first", "Latest first"] };
// Name, kind, and the way that is chosen first. The ways of a kind are in the order up, down.
const SORTS = {
  priority: ["Priority", "number", "down"], name: ["Name and port", "text", "up"], host: ["Host", "text", "up"],
  domain: ["Domain", "text", "up"], ip: ["IP address", "number", "up"], port: ["Port", "number", "up"],
  title: ["Page title", "text", "up"], status: ["Status", "number", "up"], cert: ["Certificate end", "end", "up"], first: ["First seen", "time", "down"],
  last: ["Last seen", "time", "down"],
};
const COLUMNS = [["Priority", "c-score", "priority"], ["Picture", "c-shot"], ["Service", "c-name", "name"], ["Labels", "c-labels"], ["Runs on", "c-net", "ip"], ["Certificate", "c-cert", "cert"], ["Technologies", "c-tech"], ["Seen", "c-seen", "last"]];
const BY = ["tech", "label", "domain", "host"], MORE = ["category", "ip", "network", "port", "status", "cert", "issuer", "cname", "title"];

const same = (a, b) => a?.length === b.length && b.every((x) => a.includes(x));
const other = (way) => (way === "up" ? "down" : "up");
const arrow = () => (keep.way === "up" ? " ↑" : " ↓");

// ---- one row ----

// `group` is the one the row is shown in: a service can be in several.
function line(row, scanned, { open, explain, pick, group = "" }) {
  const at = row.host.includes(":") ? `[${row.host}]` : row.host;
  const below = row.domain && row.host.endsWith(`.${row.domain}`) ? row.host.slice(0, -row.domain.length) : "";
  const more = row.tech.slice(2).map((t) => `${t.name} ${t.version || ""}`.trim());
  const cert = ends(row);
  const late = scanned && new Date(scanned) - new Date(row.last_seen) > 2 * DAY;
  return h("tr", { onclick: () => open(row, group) },
    pick ? h("td", { class: "c-tick", onclick: (e) => e.stopPropagation() }, h("label", { class: "tick" }, h("input", { type: "checkbox", "data-pick": id(row), "data-key": `tick ${group} ${id(row)}`, "aria-label": `Select ${named(row)}`, onchange: (e) => pick([row], e.target.checked) }))) : null,
    h("td", { class: "c-score" }, row.score ? scoreMark(row.score) : h("span", { class: "nothing", role: "img", "aria-label": "Nothing open" })),
    h("td", { class: "c-shot" }, row.src ? h("div", { class: "shot" }, shot(row.src)) : row.url ? h("span", { class: "soft" }, "No picture") : null),
    h("td", { class: "c-name" },
      h("button", { class: "host", "data-row": "", "data-key": `row ${group} ${id(row)}` }, below, h("span", { class: below ? "soft" : "" }, below ? row.domain : at), `:${row.port}`),
      h("div", { class: "sub" }, row.new ? h("b", { class: "mark" }, "New") : null, h("span", { class: row.status >= 500 ? "warn" : row.status ? "" : "soft" }, status(row)), row.title && row.title.toLowerCase() !== status(row).toLowerCase() ? h("span", { class: "soft cut" }, row.title) : null), standing(row)),
    h("td", { class: "c-labels", "data-label": "Labels" }, labelCell(row, group, (what, key) => explain(row, group, what, key))),
    h("td", { class: "c-net", "data-label": "Runs on" }, h("div", null, h("div", null, row.ips[0] || "Address not known", " ", rest(row.ips.slice(1))), h("div", { class: "soft" }, runsAt(row)))),
    h("td", { class: "c-cert", "data-label": "Certificate" }, h("div", null, h("div", { class: cert.tone }, cert.text), cert.about ? h("div", { class: "soft" }, cert.about) : null)),
    h("td", { class: "c-tech", "data-label": "Technologies" }, h("div", null, row.tech.length ? row.tech.slice(0, 2).map((t, n) => techName(t, n ? [" ", rest(more)] : null)) : h("span", { class: "soft" }, row.url ? "None recognised" : "Not known"))),
    h("td", { class: "c-seen", "data-label": "Seen" }, h("div", null, h("div", { class: late ? "warn" : "" }, date(row.last_seen)), h("div", { class: "soft" }, `Since ${date(row.first_seen)}`))));
}

// ---- the page ----

const buttons = () => [...document.querySelectorAll(".services [data-row]")];

// The page and its rows are drawn again after a refresh. Whoever is typing, or on one of the controls or rows, goes on
// where they were. If a label is gone, they go on with its row, and if that is gone, with the one that took its place.
// What stood in for the rows gives way to the first of them, or to the search if there are none.
function stay() {
  const active = document.activeElement, was = active?.closest("[data-key]") || active?.closest(".menu")?.querySelector("[data-key]");
  if (!was?.closest(".services")) return;
  const { key } = was.dataset, at = key === "search" && [was.selectionStart, was.selectionEnd], inside = !!was.closest("tbody, .empty"), home = was.closest("tr")?.querySelector("[data-row]")?.dataset.key;
  const all = [...document.querySelectorAll(".services tbody [data-key]")], above = all.slice(0, Math.max(0, all.indexOf(was))).filter((el) => el.matches("[data-row]")).length;
  queueMicrotask(() => {
    const now = keyedAt(key) || keyedAt(home) || (inside && (buttons()[above] || buttons().at(-1))) || keyedAt("search");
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
  const timed = () => Object.keys(TIMES).filter((name) => own(name).length);
  const during = (name, days) => ask({ filters: { ...Object.fromEntries(Object.entries(keep.filters).filter(([other]) => !TIMES[other])), ...(name ? { [name]: [days] } : {}) } });
  const choose = (label, on, run, back) => h("button", { "aria-current": on ? "true" : null, onclick: () => { run(); back.focus(); } }, label);

  // ---- the controls ----

  const title = h("h1", { class: "grow", "aria-live": "polite" });
  const input = h("input", { type: "search", "data-key": "search", placeholder: "Search name, title, address, technology, issue", "aria-label": "Search services", autocomplete: "off", spellcheck: "false", value: keep.q });
  const quick = QUICK.filter(([, name]) => !(supplier && name === "mine")).map(([label, name, values]) => {
    const count = h("span", { class: "num" });
    return { label, name, values, count, button: h("button", { "data-key": `quick ${label}`, onclick: () => only(name, same(own(name), values) ? [] : values) }, label, count) };
  });
  const chips = h("div", { class: "chips" }), clear = keyed("clear", "Clear all", () => { clearAll(); input.focus(); }, "link");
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
      menu(timer, () => [choose("Any time", !timed().length, () => during(), timer),
        Object.keys(TIMES).map((name) => SPANS.map((days) => choose(words(name, days), own(name)[0] === days, () => during(name, days), timer)))], true),
      menu(sorter, () => [
        ["down", "up"].map((way) => choose(WAYS[SORTS[keep.sort][1]][way === "up" ? 0 : 1], keep.way === way, () => ask({ way }), sorter)),
        Object.entries(SORTS).map(([sort, [label]]) => choose(label, keep.sort === sort, () => ask({ sort, way: SORTS[sort][2] }), sorter)),
      ], true)));

  const heads = COLUMNS.map(([label, cls, sort]) => ({ label, sort, cell: h("th", { class: cls, scope: "col" }, sort ? h("button", { "data-key": `head ${sort}`, onclick: () => order(sort) }, label) : label) }));
  const body = h("tbody"), picks = selection(s, body, { refresh, back: () => (buttons()[0] || input).focus({ preventScroll: true }) }), { bar, pick } = picks;
  const table = h("table", null, h("thead", null, h("tr", null, may ? h("th", { class: "c-tick" }, h("label", { class: "tick" }, picks.every)) : null, heads.map((head) => head.cell))), body);
  const further = keyed("further", "", () => showMore(ALL));
  // Those that are gone are not in the list. Nobody should miss that, least of all if they have open issues.
  const missing = h("span"), left = h("p", { class: "gone" }, missing, " ", keyed("gone", "Show them", () => { only("gone", ["yes"]); adder.focus(); }, "link"));
  const empty = h("div", { class: "empty" }), list = h("div", { class: "stack" }, left, picks.all, table, empty, h("div", null, further));

  const order = (sort) => ask({ sort, way: keep.sort === sort ? other(keep.way) : SORTS[sort][2] });
  const clearAll = () => { input.value = ""; ask({ q: "", filters: {} }); };
  const open = (row, group) => serviceSheet(s, row.host, row.port, { openIssue, refresh, onclose: back(`row ${group} ${id(row)}`) });
  const explain = (row, group, what, key) => labelSheet(s, row, what, { refresh, onclose: () => back(keyedAt(key) ? key : `row ${group} ${id(row)}`)() });
  const below = hostSections(s, { openIssue, refresh });

  const filter = filterMenu(target, adder, { own, only, offered });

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

  // ---- drawing ----

  let chipped = "";
  const paintTools = () => {
    const { answer, counts, known } = keep;
    // About the rows that are shown, which may still be those from before a filter changed
    const gone = own("gone").includes("yes");
    title.textContent = !answer ? "Services" : answer.some && !gone ? (known?.total === undefined ? plural(answer.total, "service") : `${answer.total} of ${plural(known.total, "service")}`)
      : answer.total ? `${plural(answer.total, own("gone").join() === "yes" ? "gone service" : "service")} on ${plural(answer.hosts, "host")}` : "No services";
    const counted = answer && keep.gone?.fits === answer.fits ? keep.gone : null; // or it is about other rows
    const { total: away, hosts, open } = counted || {};
    left.hidden = !counted || away === 0 || own("gone").length > 0;
    missing.textContent = left.hidden ? "" : away === undefined ? "How many gone services are left out couldn't be read." : `${plural(away, "gone service")} on ${plural(hosts, "host")} ${away === 1 ? "isn't" : "aren't"} in this list${!open ? "" : away === 1 ? " and has open issues" : `, ${open} of them with open issues`}.`;
    filter.count(answer?.total);
    for (const { label, name, values, count, button } of quick) {
      button.setAttribute("aria-pressed", String(same(own(name), values)));
      count.textContent = counts[label] ?? "";
      // Nothing was compared, or no certificate read, so a 0 would say more than anybody knows.
      const compared = name === "cloud" ? s.cloud?.sources?.length : name === "cert" ? offered("issuer") : true;
      button.hidden = !compared && !counts[label] && !own(name).length;
    }
    const on = Object.entries(keep.filters).filter(([name, values]) => values?.length && !quick.some((q) => q.name === name && same(values, q.values)));
    if (chipped !== JSON.stringify(on)) { // not each time, or the focus would be lost
      chipped = JSON.stringify(on);
      fill(chips, on.map(([name, values]) => h("span", { class: "chip" },
        h("button", { "data-key": `chip ${name}`, disabled: !FIELDS[name] && !TIMES[name], onclick: () => (TIMES[name] ? timer.click() : filter.edit(name)) }, say(name, values)),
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
    about.textContent = !n ? "" : `${n === 1 ? `1 ${FIELDS[answer.by].single || nameOf(answer.by).toLowerCase()}` : `${n} ${FIELDS[answer.by].many}`}.${answer.cut ? " Those with the most services." : ""}${FIELDS[answer.by].each ? " A service can be in several." : ""}`;
    time.textContent = timed().map((name) => say(name, own(name))).join(", ") || "Any time";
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
      on && part ? part.rows.map((row) => line(row, scanned, { open, explain, pick: may && pick, group })) : null,
      on && !part ? h("tr", { class: "group" }, wide(h("p", { class: "soft late" }, "Reading the services"))) : null,
      on && rest > 0 ? h("tr", { class: "group" }, wide(keyed(`more ${group}`, `Show ${Math.min(PAGE, rest)} more`, () => showMore(value)))) : null,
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
    body.append(...(groups ? groups.flatMap(groupLines) : plain.rows.slice(kept).map((row) => line(row, scanned, { open, explain, pick: may && pick }))));
    table.classList.toggle("grouped", !!groups);
    table.hidden = !total;
    tools.hidden = !total && !scanned;
    empty.hidden = !!total;
    fill(empty, total ? null : nothing(scanned));
    const rest = groups ? 0 : plain.total - plain.rows.length;
    further.hidden = rest <= 0;
    further.textContent = `Show ${Math.min(PAGE, rest)} more`;
    if (kept && focused && further.hidden) buttons()[kept]?.focus();
    picks.paint();
  };
  const nothing = (scanned) => {
    const say = (what, ...about) => [h("h2", null, what), ...about];
    if (!scanned && !s.target.targets.length) return say("Nobody has given permission yet", h("p", null, "Without it, nothing is scanned."),
      can("admin") ? h("a", { class: "btn main", "data-key": "permit", href: link("~settings", "targets", target) }, "Give permission") : null);
    if (!scanned) return say("No scan yet", h("p", null, can("admin") ? "Run a first scan to see your services." : "An admin can start one."),
      can("admin") ? keyed("scan", "Scan", () => scan(), "btn main") : null);
    if (filtered()) return say("No match", h("p", null, "No service fits all of this."), keyed("unfilter", "Clear filters", () => { clearAll(); input.focus(); }));
    const { total: away } = keep.gone?.fits === fits() ? keep.gone : {};
    if (away) return say("Nothing is there any more", h("p", null, "Later scans looked for the services seen before, and found none."));
    if (away === undefined) return say("No service in this list"); // some may be gone, which nobody knows yet
    return say("No service seen yet", h("p", null, "The scans so far saw no open port and no website."));
  };

  // ---- asking ----

  const inside = (by, value) => (by ? { ...keep.filters, [by]: [value ?? ""] } : keep.filters);
  const groupsOf = async (by, stop) => {
    const { groups, chosen } = await groupsBy(target, by, keep.filters, stop);
    // A service with nginx and PHP is in both groups, but only nginx was asked for. Of addresses the service leaves out
    // the others itself, because a filter can be a network.
    const some = groups.filter(({ value }) => by === "ip" || !FIELDS[by].each || !chosen.length || chosen.some((v) => like(v, value)));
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
    // A copy, so that nothing counts as shown before it is drawn
    let answer = keep.answer && { ...keep.answer, parts: new Map(keep.answer.parts) }, kept = fresh || answer.groups ? 0 : answer.parts.get(ALL).rows.length;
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
      kept = keep.answer.groups ? 0 : keep.answer.parts.get(ALL).rows.length;
    }
    paintTools();
    paintRows(kept);
    if (keep.goal) below.arrive();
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
    tools.hidden = false; // perhaps it was the filters
    empty.hidden = false;
    fill(empty, h("p", null, keep.failure), keyed("again", "Try again", () => read()));
    picks.paint();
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
    const stop = latest("counts"), counts = {}, gone = { fits: fits() };
    await Promise.all([...quick.map(async ({ label, name, values }) => {
      const asked = query({ q: keep.q, filters: { ...keep.filters, [name]: values }, limit: 1 });
      try {
        counts[label] = (await get(`${X(target)}/services?${asked}`, stop)).total;
      } catch { /* blank */ }
    }), countGone(stop).then((found) => Object.assign(gone, found), () => {})]); // without a number, the page says so
    Object.assign(keep, { counts, gone });
    paintTools();
    if (keep.answer?.scanned && !keep.answer.total && !filtered()) fill(empty, nothing(keep.answer.scanned));
  };
  // Those that fit and are gone, and how many of them have open issues
  const countGone = async (stop) => {
    if (own("gone").length) return { total: 0 }; // they are in the list
    const asked = { q: keep.q, filters: { ...keep.filters, gone: ["yes"] } };
    const { total, hosts } = await get(`${X(target)}/services?${query({ ...asked, limit: 1 })}`, stop);
    if (!total) return { total };
    const { groups } = await get(`${X(target)}/services/groups?by=priority&${query(asked)}`, stop);
    return { total, hosts, open: groups.reduce((sum, group) => sum + (group.value ? group.count : 0), 0) };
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
    below.paint();
    paintTools();
    picks.paint();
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
      h("div", { class: "tools" }, title, tabs(target, "Inventory")),
      h("div", { class: "search" }, h("label", null, icon("search"), input),
        filter.box, menu(viewer, viewItems), save,
        may && !supplier ? h("button", { class: "btn", "data-key": "cloud", tip: "Compare with what your cloud accounts say you own", onclick: () => cloudSheet(s, refresh) }, "Cloud match") : null,
        may ? keyed("add", "Add asset", () => assetForm(s, refresh)) : null),
      tools, list, bar), below.box);
}
