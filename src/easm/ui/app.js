import { timelineView, durabilityView } from "./history.js";
import { campaignSheet, campaignsView, coverageView, inboxCount, inboxView } from "./operations.js";
import { FILTERS, PAGE, defaults, pageOf, queue, remedy, timing, unresolved } from "./queue.js";
import { bulkSheet, filtersSheet } from "./triage.js";
import { get, onSignedOut, post } from "./api.js";
import { invited, nobody, passwordSheet, signIn } from "./account.js";
import { askSheet } from "./ask.js";
import { companiesView } from "./companies.js";
import { executiveView } from "./executive.js";
import { issueCard } from "./issue.js";
import { PEAKS, chart, experimental, replay, symbol } from "./experiment.js";
import { Relief } from "./relief.js";
import { ExposureMap } from "./map.js";
import { calm, land, refuse, underline } from "./motion.js";
import { T, X, can, enter, link, onLeave, setRole } from "./place.js";
import { active, liveSheet, scanDialog, stopSheet } from "./scan.js";
import { screenshotsView } from "./assets.js";
import { historyView } from "./service_history.js";
import { arrived } from "./search.js";
import { servicesView } from "./services.js";
import { ROLES, SECTIONS, settingsView } from "./settings.js";
import { targetSheet } from "./targets.js";
import { assetSheet, changesView, exportLinks, reportView } from "./views.js";
import { ago, counter, day, dialog, fill, h, hideTip, icon, menu, plural, sheetHead, strip, toast } from "./ui.js";

const VIEWS = [["map", "Exposure"], ["assets", "Assets"], ["companies", "Companies"], ["changes", "Changes"], ["timeline", "Time Machine"], ["coverage", "Coverage"], ["campaigns", "Campaigns"], ["durability", "Fix durability"], ["inbox", "Inbox"], ["report", "Report"]];
const ALL = "~executive"; // the view over all targets, which lies left of the others
const main = document.getElementById("main"), bar = document.getElementById("bar");

// ---- what we know. All of it but the person belongs to one customer, and is dropped when we leave it ----

const S = { user: null, tenants: [] };
let timeline = null, map = null, live = null, back = null, watching = 0, turns = 0;
const nothing = () => ({ discovery: null, flat: false, tenant: null, ready: null, targets: null, profiles: [], job: null, name: null, state: null, read: 0, view: "map", options: defaults(), page: 0, selecting: false, open: null, proven: null, section: null, detail: null, whole: null });
function clearMap() {
  timeline?.pause();
  timeline = S.discovery = null;
  map?.destroy();
  map = null;
}
onLeave(() => {
  document.body.classList.remove("experimental");
  clearTimeout(watching);
  clearMap();
  live = back = null;
  Object.assign(S, nothing());
  main.replaceChildren();
  bar.replaceChildren();
  document.title = "easm-replay";
});
Object.assign(S, nothing());

// ---- where we are lives in the address: #/customer/target/view/issue, #/customer/~executive or
// #/customer/~settings/section/target ----

export const go = (name, view = S.view, issue = null) => {
  location.hash = link(name, view, issue);
};

function address() {
  try {
    return location.hash.slice(2).split("/").map(decodeURIComponent);
  } catch {
    return [""];
  }
}

// It works like a password, so it must not stay in the address or the history.
let invite = null;
function takeInvite() {
  const [id, token] = address();
  if (id !== "invite" || !token) return;
  invite = token;
  history.replaceState(null, "", "/");
}

async function route() {
  const turn = ++turns;
  takeInvite();
  if (invite) return invitation(invite);
  const [id, name, view, issue] = address();
  if (!S.user) return signIn({ bar, main, done: signedIn });
  const tenant = S.tenants.find((t) => t.id === id) || (S.tenants.length === 1 ? S.tenants[0] : null);
  if (!tenant) return customers();
  if (S.tenant?.id !== tenant.id) {
    enter(tenant.id, tenant.role, S.user.id);
    S.tenant = tenant;
    waiting();
    S.ready = readTargets();
  }
  try {
    await S.ready;
  } catch (e) {
    return turn === turns && lost(e);
  }
  if (turn !== turns) return;
  if (tenant.id !== id) return location.replace(link());
  if (name === "~settings") return settings(view, issue);
  if (name === ALL && S.targets.length) return executive();
  const known = S.targets.find((t) => t.name === name);
  if (!known) return S.targets.length ? location.replace(link(S.targets[0].name, "map")) : welcome();

  const changed = S.name !== name || S.view !== (view || "map") || S.section
    || (view === "assets" && S.open !== (issue || null)); // the pictures have an address of their own
  const before = S.section === ALL ? -1 : VIEWS.findIndex(([v]) => v === S.view);
  S.section = null;
  S.view = VIEWS.some(([v]) => v === view) ? view : "map";
  // Views lie side by side in the order of the tabs.
  document.documentElement.style.setProperty("--way", Math.sign(VIEWS.findIndex(([v]) => v === S.view) - before));
  if (changed || S.open !== (issue || null)) closeSheets();
  S.open = issue || null;
  document.title = `${name} – ${S.tenant.name}`;
  if (S.name !== name) {
    arrived(name);
    Object.assign(S, { name, state: null, options: defaults(), page: 0, selecting: false, job: null });
    back = null;
    waiting();
    poll();
    await load();
  } else if (changed && ["inbox", "campaigns"].includes(S.view) && Date.now() - S.read > 60000) {
    swap(render);
    await load(true);
  } else if (changed) S.state ? swap(render) : (waiting(), load());
  else if (S.view === "map") focusIssue();
}

// The browser's Back button leaves dialogs open otherwise.
const closeSheets = () => document.querySelectorAll("#layer dialog").forEach((box) => box.dismiss());

function waiting() {
  clearMap();
  header();
  fill(main, h("div", { class: "empty late" }, h("span", null, h("span", { class: "pulse" }), " Reading the results")));
}

async function load(quiet = false) {
  const name = S.name;
  if (!name) return;
  try {
    const state = await get(`${X(name)}/state`);
    if (name !== S.name) return;
    S.state = state;
    S.read = Date.now();
    if (S.section) return;
    if (quiet && S.view === "map" && map) updateHome();
    else quiet ? render(true) : swap(render);
  } catch (e) {
    if (name !== S.name) return;
    if (S.state) return toast(e.message, "bad");
    fill(main, h("div", { class: "empty" }, h("p", null, e.message), h("button", { class: "btn", onclick: () => (waiting(), load()) }, "Try again")));
  }
}

const swap = (fn) => (document.startViewTransition && !calm() ? document.startViewTransition(fn) : fn());

function render(quiet) {
  header();
  if (!S.state) return;
  if (S.view !== "map") clearMap();
  if (S.view === "map") home();
  else {
    const view = { timeline: timelineView, durability: durabilityView, assets: S.open === "screenshots" ? screenshotsView : S.open === "history" ? historyView : servicesView, companies: companiesView, changes: changesView, campaigns: campaignsView, coverage: coverageView, inbox: inboxView, report: reportView }[S.view];
    const at = quiet === true ? main.firstChild?.scrollTop : 0;
    fill(main, h("div", { class: `page${quiet === true ? " still" : ""}` }, view(S.state, { openIssue, scan, refresh })));
    main.firstChild.scrollTop = at || 0;
  }
}

const refresh = () => load(true);

// ---- the person ----

const known = ({ user, tenants }) => Object.assign(S, { user, tenants, experimental: experimental(user?.id) });

function signedIn(me) {
  known(me);
  tellOthers();
  route();
}

function invitation(token) {
  invite = null;
  enter(null);
  invited({ bar, main, token, user: S.user && { ...S.user, tenants: S.tenants }, signOut: leaveAccount, done: (me, joined) => {
    known(me);
    tellOthers();
    if (joined) location.hash = `#/${encodeURIComponent(joined.id)}`;
    else route();
  } });
}

// Tabs of the same browser share the session, so none may go on showing what the last person saw.
const others = new BroadcastChannel("session");
others.onmessage = () => location.reload();
const tellOthers = () => others.postMessage("");

async function leaveAccount() {
  await post("/api/auth/logout");
  enter(null);
  known({ user: null, tenants: [] });
  tellOthers();
}

async function signOut() {
  try {
    await leaveAccount();
  } catch (e) {
    return toast(e.message, "bad");
  }
  history.replaceState(null, "", "/");
  location.reload(); // nothing that is still in memory outlives the session
}

onSignedOut(() => {
  if (!S.user) return;
  enter(null);
  known({ user: null, tenants: [] });
  signIn({ bar, main, done: signedIn, note: "You were signed out. Sign in to go on." });
});

function customers() {
  enter(null);
  if (!S.tenants.length) nobody({ main, user: S.user });
  else fill(main, h("div", { class: "page" }, h("div", { class: "wrap narrow" }, h("h1", null, "Which customer?"),
    h("nav", { class: "rows", "aria-label": "Customers" }, S.tenants.map((t) => h("a", { class: "row big-row", href: `#/${encodeURIComponent(t.id)}` }, h("span", { class: "grow cut" }, t.name), h("span", { class: "soft" }, ROLES[t.role][0])))))));
  header();
}

// The customer is gone, or we are no longer a member.
async function lost(error) {
  if (error.status !== 404) return fill(main, h("div", { class: "empty" }, h("p", null, error.message), h("button", { class: "btn", onclick: () => (enter(null), route()) }, "Try again")));
  const name = S.tenant?.name;
  try {
    known(await get("/api/auth/me"));
  } catch {
    known({ user: null, tenants: [] });
  }
  enter(null);
  history.replaceState(null, "", "/");
  await route();
  if (name) toast(`You no longer have access to ${name}`, "bad");
}

// ---- top bar ----

function header() {
  document.body.classList.toggle("experimental", !!(S.experimental && S.tenant && S.targets?.length));
  const t = S.targets?.find((x) => x.name === S.name) || S.state?.target;
  const brand = h("a", { class: "home-link", href: S.section && S.name ? link(S.name, S.view) : "#/", "aria-label": "Start" }, h("img", { class: "brand", src: "/icon.svg", alt: "" }));
  if (!S.tenant) return fill(bar, brand, h("strong", { class: "grow" }, "easm-replay"), S.user && accountMenu());
  const pending = inboxCount(S.state);
  const changes = S.state ? S.state.changes : null;
  const fresh = changes ? Object.values(changes.new || {}).reduce((n, l) => n + l.length, 0) : 0;
  const settled = S.section && S.section !== ALL, at = S.name || S.targets?.[0]?.name;
  const tabs = settled ? SECTIONS.filter((s) => can(s.role)).map((s) => [s.id, s.label, link("~settings", s.id), S.section === s.id])
    : at ? [[ALL, "Executive", link(ALL), S.section === ALL], ...VIEWS.map(([v, label]) => [v, label, link(at, v), !S.section && S.view === v])] : [];
  fill(bar,
    brand,
    placeMenu(t),
    h("nav", { class: "tabs", "aria-label": settled ? "Settings" : "Views" }, tabs.map(([v, label, href, on]) =>
      h("a", { href, "aria-current": on ? "page" : null }, S.experimental && symbol(v), label, v === "changes" && fresh && !S.section ? h("sup", null, fresh) : v === "inbox" && pending ? h("sup", null, pending) : null))),
    S.section === ALL ? null : S.section ? h("a", { class: "btn main", href: S.targets?.length ? link(S.name || S.targets[0].name, S.view) : link() }, S.targets?.length ? "Back to results" : "Done") : t ? [
      h("button", { class: "find", onclick: palette, "aria-label": "Search or check a CVE" }, icon("search"), h("span", null, "Find a host or CVE"), h("kbd", null, "/")),
      canAsk() ? h("button", { class: "link", onclick: () => askSheet(S.state, null, openIssue) }, "Ask") : null,
      jobPill() || (can("admin") ? h("button", { class: "btn main", onclick: () => scan() }, "Scan") : null)] : null,
    accountMenu());
  if (!S.experimental) underline("tabs", bar.querySelector(".tabs [aria-current]"));
  strip(bar.querySelector(".tabs"), bar.querySelector(".tabs [aria-current]"));
}

const canAsk = () => can("analyst") && S.state?.target.analyst;

// The customer in small letters above the target, so that one look tells whose results these are.
function placeMenu(t) {
  const elsewhere = S.tenants.filter((x) => x.id !== S.tenant.id);
  return menu(h("button", { class: "switcher", "aria-haspopup": "true" },
    h("span", { class: "place" }, h("small", { class: "cut" }, S.tenant.name), h("span", { class: "cut" }, S.section === ALL ? "All targets" : S.section ? "Settings" : t ? t.name : "No targets")), icon("chevron")),
    () => [
      S.targets?.length ? h("a", { href: link(ALL), "aria-current": S.section === ALL ? "true" : null }, "All targets") : null,
      (S.targets || []).map((x) => h("button", { "aria-current": x.name === S.name && !S.section ? "true" : null, onclick: () => go(x.name) },
        h("span", { class: "grow" }, x.name, h("div", { class: "soft" }, x.kind === "supplier" ? "Supplier, watched passively" : plural(x.open, "open exposure"))),
        x.new ? h("span", { class: "mark" }, `${x.new} new`) : null)),
      can("admin") ? h("button", { onclick: addTarget }, "Add target") : null,
      h("a", { href: link("~settings", "targets") }, "Settings"),
      elsewhere.length ? h("h4", null, "Other customers") : null,
      elsewhere.map((x) => h("a", { href: `#/${encodeURIComponent(x.id)}` }, h("span", { class: "grow cut" }, x.name))),
    ]);
}

const accountMenu = () => menu(h("button", { class: "btn square quiet", "aria-haspopup": "true", "aria-label": `Your account: ${S.user.email}` }, icon("person")), () => [
  h("div", { class: "whoami" }, h("div", { class: "cut" }, S.user.name || S.user.email), h("div", { class: "soft cut" }, S.user.email), S.tenant ? h("div", { class: "soft" }, `${ROLES[S.tenant.role][0]} at ${S.tenant.name}`) : null),
  h("button", { onclick: () => {
    S.experimental = !S.experimental;
    if (experimental(S.user.id, S.experimental) !== S.experimental) toast("This browser couldn’t save the interface choice.", "bad");
    S.flat = false;
    header();
    if (map) home();
    bar.querySelector(".menu:last-child > button")?.focus();
  } }, S.experimental ? "Return to classic interface" : "Try experimental interface"),
  h("button", { onclick: flip }, isDark() ? "Light colors" : "Dark colors"),
  h("button", { onclick: passwordSheet }, "Change password"),
  h("button", { onclick: signOut }, "Sign out"),
], true);

const addTarget = () => targetSheet(async (made) => {
  await refreshTargets();
  location.hash = link("~settings", "targets", made);
});

const total = (job) => Object.values(job.found || {}).reduce((a, b) => a + b, 0);

function jobPill() {
  const j = S.job;
  if (!active(j)) return null;
  return h("div", { class: "job" }, h("span", { class: "pulse" }),
    h("button", { class: "link", onclick: openLive }, j.error ? "Stopping" : j.status === "queued" ? "Waiting to start" : j.kind === "verify" ? "Checking the fix" : ["Scanning", h("span", { class: "wide" }, " ", h("span", { id: "found" }, counter("job", total(j))), " found")]),
    can("analyst") && !j.error ? h("button", { class: "btn small bad", onclick: () => stopSheet(S.name, stop) }, "Stop") : null);
}

// ---- home: the map, and what to fix first ----

function results() {
  if (!S.discovery) return queue(S.state, S.options);
  return { list: S.state.issues.filter(i => i.first_scan === S.discovery.name), chips: [], groups: new Map() };
}
const matching = () => results().list;

function home() {
  clearMap();
  const stage = h("div", { class: "stage", role: "img" });
  const mode = h("button", { class: "mode", onclick: () => {
    S.flat = !S.flat;
    mount();
  } });
  const keys = h("div", { class: "mapkeys" }, S.experimental && mode,
    h("button", { "aria-label": "Zoom in", onclick: e => map.zoom(1.4) || refuse(e.currentTarget) }, icon("plus")),
    h("button", { "aria-label": "Zoom out", onclick: e => map.zoom(0.7) || refuse(e.currentTarget) }, icon("minus")),
    h("button", { "aria-label": "Show everything", tip: "Show everything", onclick: () => { map.highlight(null); map.fit(); } }, icon("fit")));
  fill(main, h("div", { class: "home" },
    h("div", { class: "sea" }, stage, h("div", { class: "headline", id: "headline" }), keys),
    h("aside", { class: "fix", id: "fix", "aria-label": "What to fix first" })));
  const actions = {
    onissue: openIssue,
    onhost: (host) => {
      const first = matching().find((i) => i.host === host);
      first ? openIssue(first.id) : assetSheet(S.state, host, { openIssue, refresh, onclose: () => map?.thud(host) });
    },
    onclear: () => { map.highlight(null); if (S.open) go(S.name, "map"); },
  };
  function fallback() {
    S.flat = true;
    mount();
    toast("3D unavailable. Showing the flat map.");
  }
  function mount() {
    map?.destroy();
    map = null;
    stage.replaceChildren();
    if (S.experimental && !S.flat) {
      try { map = new Relief(stage, actions, fallback); }
      catch { return fallback(); }
    } else {
      const canvas = h("canvas");
      stage.append(canvas);
      map = new ExposureMap(canvas, actions);
    }
    mode.textContent = S.flat ? "3D relief" : "Flat map";
    mode.setAttribute("aria-label", "Switch to " + mode.textContent);
    const relief = map instanceof Relief;
    stage.setAttribute("aria-label", (relief ? "Exposure relief. Height shows priority." : "Exposure map.") + " Select an exposure from the list.");
    if (document.getElementById("fix").firstChild) focusIssue(false);
    map.setScanning(active(S.job) && S.job.kind === "scan");
  }
  mount();
  updateHome();
}

function drawChart() {
  const list = matching();
  const graph = chart(S.state, list, S.open);
  const count = list.length > PEAKS ? `Showing ${PEAKS} of ${list.length} · ` : "";
  main.querySelector(".legend").textContent = count + (S.flat ? "Drag to pan" : "Height = priority · Drag to rotate");
  map.set(graph, S.state.target.targets);
  return graph.nodes.find(n => S.open && n.issue_id === S.open);
}

function chooseScan(scan) {
  S.discovery = scan;
  discoveryHeading(scan);
  S.page = 0;
  S.selecting = false;
  S.open = null;
  history.replaceState(null, "", link(S.name, "map"));
  fixList(true);
  focusIssue(false);
}

function discoveryHeading(scan) {
  main.querySelector(".big").hidden = !!scan;
  main.querySelector(".facts").hidden = !!scan;
  const caption = main.querySelector(".discoveries");
  caption.hidden = !scan;
  if (scan) caption.textContent = plural(matching().length, "first discovery", "first discoveries");
}

function updateHome() {
  header();
  const s = S.state, health = s.health || { ok: true };
  S.discovery = null;
  if (S.open) {
    const it = s.issues.find((i) => i.id === S.open), f = it && FILTERS.find(([, , t]) => t(it));
    if (it && !matching().includes(it) && f) show(f[0]);
  }
  fill(document.getElementById("headline"),
    h("div", { class: "big" }, h("b", null, counter("open", s.issues.filter(FILTERS[0][2]).length)), s.issues.filter(FILTERS[0][2]).length === 1 ? "open exposure" : "open exposures"),
    h("div", { class: "facts" },
      s.scans[0] ? h("span", { tabindex: 0, tip: `${s.scans[0].profile} scan, ${day(s.scans[0].at)}` }, `Scanned ${ago(s.scans[0].at)}`) : null,
      health.ok ? null : h("span", { class: "warn", tabindex: 0, tip: () => h("div", null, (health.blind || []).map((b) => h("div", null, b))) }, plural(Object.keys(health.failed || {}).length || 1, "blind spot")),
      s.target.kind === "supplier" ? h("span", { tabindex: 0, tip: "Suppliers are only watched through public sources" }, "Supplier") : null,
      s.demo ? h("span", { tabindex: 0, tip: "A made-up company. Nothing here is real." }, "Demo data") : null,
      !s.target.stopped ? null : can("admin") ? h("button", { class: "link hot", onclick: resume }, "Scans are stopped. Resume") : h("span", { class: "hot" }, "Scans are stopped")));
  if (S.experimental) {
    timeline?.pause();
    const sea = main.querySelector(".sea");
    sea.querySelector(".scan-strip")?.remove();
    timeline = s.scans.length ? replay(s.scans, chooseScan) : null;
    if (timeline) sea.append(timeline.el);
    document.getElementById("headline").append(h("h2", { class: "discoveries", hidden: true }), h("div", { class: "legend soft" }));
  } else map.set(s.map, s.target.targets);
  fixList();
  focusIssue(!!S.open);
}

function changeQueue(options, page = 0, selecting = false) {
  back = null;
  Object.assign(S, { options, page, selecting, open: null });
  history.replaceState(null, "", link(S.name, "map"));
  map.select(null);
  fixList(true);
  if (S.experimental) focusIssue(false);
}

function fixList(fresh = false) {
  hideTip();
  const s = S.state, options = S.discovery ? defaults() : S.options, { filter, layout, group } = options;
  const { list, groups, chips } = results();
  const { index, rows } = pageOf(list, S.page, S.open);
  S.page = index;
  const box = document.getElementById("fix"), at = box.querySelector(".list")?.scrollTop || 0;
  const verifying = active(S.job) && S.job.kind === "verify" ? S.job.issue_id : null;
  const button = (text, onclick, disabled = false) => h("button", { class: "link", onclick, disabled }, text);
  const advanced = ["owner", "severity", "tag", "query", "age", "due", "group"].filter((k) => options[k]).length;
  const select = S.selecting && can("analyst"), eligible = rows.filter(unresolved);
  const bulk = h("div", { class: "queue-tools" });
  const chosen = new Set();
  const controls = () => {
    const all = chosen.size === eligible.length;
    const act = (action) => bulkSheet(S.name, rows.filter((i) => chosen.has(i.id)), action, () => {
      S.selecting = false;
      refresh();
    });
    fill(bulk, button(all ? "Clear" : "Select page", () => {
      for (const input of box.querySelectorAll(".select-row input")) {
        input.checked = !all;
        if (all) chosen.delete(input.value);
        else chosen.add(input.value);
      }
      controls();
    }, !eligible.length), h("span", { class: "soft", "aria-live": "polite" }, chosen.size),
    button("Assign", () => act("assign"), !chosen.size), button("Accept risk", () => act("accept"), !chosen.size),
    button("Campaign", () => campaignSheet(s, refresh, null, [...chosen]), !chosen.size));
  };
  if (select) controls();
  const draw = (i, n) => {
    const card = issueCard(i, { target: S.name, domains: s.target.targets, open: i.id === S.open, busy: verifying === i.id, supplier: s.target.kind === "supplier", state: s, openIssue, onjob: started, ontoggle: (id) => (S.open === id ? go(S.name, "map") : openIssue(id)), refresh });
    if (layout === "table") {
      const t = timing(i, Date.parse(s.generated), s.deadlines);
      card.firstChild.append(h("span", { class: "cut soft" }, i.owner || "—"), h("span", { class: "num", tip: "Age in days" }, `${t.age}d`));
    }
    if (select && unresolved(i)) card.prepend(h("label", { class: "select-row tick" },
      h("input", { type: "checkbox", value: i.id, "aria-label": `Select ${i.name} on ${i.host}`, onchange: (e) => {
        e.target.checked ? chosen.add(i.id) : chosen.delete(i.id);
        controls();
      } })));
    if (!group || n && remedy(rows[n - 1]) === remedy(i)) return card;
    return [h("h3", { class: "fix-group" }, i.playbook.title, h("span", { class: "soft" }, ` · ${groups.get(remedy(i)).length}`)), card];
  };
  const tabs = chips.filter(([f, , count]) => count || f === "open" || f === filter);
  const page = (delta) => {
    if (!S.discovery) return changeQueue(options, index + delta, select);
    timeline.pause();
    S.page = index + delta;
    history.replaceState(null, "", link(S.name, "map"));
    S.open = null;
    fixList(true);
    focusIssue(false);
  };
  fill(box,
    h("header", null,
      S.discovery ? h("div", null, h("h2", null, "First discovered"), h("span", { class: "soft" }, "Current scores and status")) :
      h("div", null, h("h2", null, filter === "fixed" ? "Fixed" : filter === "accepted" ? "Accepted for now" : "Fix first"),
        h("div", { class: "queue-tools" },
          button(advanced ? `Filters (${advanced})` : "Filters", () => filtersSheet(s, options, changeQueue)),
          can("analyst") && (eligible.length || select) ? button(select ? "Done" : "Select", () => changeQueue(options, index, !select)) : null,
          menu(h("button", { class: "link soft" }, "Export"), () => exportLinks(S.name), true))),
      !S.discovery && h("div", { class: "filters" }, tabs.map(([f, label, count]) => h("button", { "aria-pressed": String(filter === f), onclick: () => changeQueue({ ...options, filter: f }) }, label, h("span", { class: "num" }, count)))),
      select ? bulk : null,
      list.length > PAGE ? h("div", { class: "queue-tools paging" }, button("Previous", () => page(-1), !index),
        h("span", { class: "num" }, `${index * PAGE + 1}–${index * PAGE + rows.length} of ${list.length}`),
        button("Next", () => page(1), (index + 1) * PAGE >= list.length)) : null),
    h("div", { class: `list${fresh ? " fresh" : ""}${layout === "table" ? " compact" : ""}` }, list.length
      ? [layout === "table" ? h("div", { class: "columns soft" }, ["Score", "Exposure / host", "Owner", "Age"].map((name) => h("span", null, name))) : null, rows.map(draw)]
      : h("div", { class: "empty" }, S.discovery ? "No first discoveries in this scan." : advanced ? ["No matches. ", button("Reset filters", () => changeQueue(defaults()))] :
        s.scans.length ? (filter === "open" ? "Nothing open. Nice work." : "Nothing here.") : active(S.job) ? "The first scan is on its way. What it finds appears here." : can("admin") ? "Run a first scan to see your exposure." : "No scan yet. An admin can start one.",
        s.scans.length || active(S.job) || !can("admin") ? null : h("button", { class: "btn main", onclick: () => scan() }, "Scan"))));
  box.querySelector(".list").scrollTop = fresh ? 0 : at;
  if (S.proven) box.querySelector(`.card[data-id="${CSS.escape(S.proven)}"]`)?.classList.add("done");
  if (S.discovery) return;
  strip(box.querySelector(".filters"), box.querySelector('.filters [aria-pressed="true"]'));
  underline("filters", box.querySelector('.filters [aria-pressed="true"]'));
}

// A deep link can point outside the current view. Restore the previous filters when it closes.
function show(filter) {
  back ||= { options: S.options, page: S.page };
  S.options = { ...defaults(), filter, layout: S.options.layout };
  S.selecting = false;
}

function openIssue(id) {
  go(S.name, "map", id);
}

function focusIssue(scroll = true) {
  if (!map || !S.state) return;
  if (S.open) timeline?.pause();
  if (S.discovery && S.open && !matching().some(i => i.id === S.open)) {
    S.discovery = null;
    timeline.reset();
    discoveryHeading(null);
    fixList();
  }
  const box = document.getElementById("fix");
  if (S.open && !box.querySelector(`[data-id="${CSS.escape(S.open)}"]`)) {
    const it = S.state.issues.find((i) => i.id === S.open), f = it && FILTERS.find(([, , t]) => t(it));
    if (f) { if (!matching().includes(it)) show(f[0]); fixList(); }
  } else if (!S.discovery && !S.open && back) {
    Object.assign(S, back);
    back = null;
    fixList();
  }
  for (const card of box.querySelectorAll(".card")) {
    const on = card.dataset.id === S.open, was = card.classList.contains("open");
    if (on && !was) { card.fill(); void card.offsetHeight; }
    card.classList.toggle("fresh", on && !was);
    if (was && !S.open) setTimeout(() => land(card.querySelector(".score"), 4), calm() ? 0 : 200); // the lid drops shut
    card.classList.toggle("open", on);
    card.querySelector("button").setAttribute("aria-expanded", String(on));
    if (on && scroll) setTimeout(() => card.scrollIntoView({ block: "nearest", behavior: calm() ? "auto" : "smooth" }), 380);
  }
  const node = S.experimental ? drawChart() : S.open && S.state.map.nodes.find((n) => n.issue_id === S.open);
  map.select(node ? node.id : null);
  if (!node && !map.lit) map.fit();
}

// ---- search, commands, and "are we affected?" ----

function palette() {
  if (document.querySelector("dialog")) return;
  let picked = 0, rows = [];
  const input = h("input", { type: "search", placeholder: "Find a host, an exposure, or type a CVE or product", "aria-label": "Search", autocomplete: "off", spellcheck: "false" });
  const list = h("ul");
  const box = dialog("palette", h("div", null, input, list));
  const run = (r) => box.dismiss().then(() => r.go());
  const mark = (n) => {
    list.children[picked]?.firstChild.setAttribute("aria-selected", "false");
    picked = n;
    list.children[picked]?.firstChild.setAttribute("aria-selected", "true");
  };
  const paint = () => fill(list, ...rows.map((r, n) => h("li", null, h("button", { "aria-selected": String(n === picked), onclick: () => run(r), onpointermove: () => mark(n) }, h("span", { class: "grow cut" }, r.text), r.hint ? h("span", { class: "soft cut" }, r.hint) : null))));
  const update = () => {
    const q = input.value.trim(), low = q.toLowerCase(), s = S.state;
    picked = 0;
    const commands = [
      ...(can("admin") ? [{ text: "Start a scan", go: () => scan() }] : []),
      ...(canAsk() ? [{ text: "Ask about the results", go: () => askSheet(S.state, null, openIssue) }] : []),
      { text: "Go to the executive view", go: () => (location.hash = link(ALL)) },
      ...VIEWS.map(([v, label]) => ({ text: `Go to ${label.toLowerCase()}`, go: () => go(S.name, v) })),
      ...S.targets.filter((t) => t.name !== S.name).map((t) => ({ text: `Switch to ${t.name}`, go: () => go(t.name) })),
      ...S.tenants.filter((t) => t.id !== S.tenant.id).map((t) => ({ text: `Switch to ${t.name}`, hint: "customer", go: () => (location.hash = `#/${encodeURIComponent(t.id)}`) })),
      { text: "Open settings", go: () => (location.hash = link("~settings", "targets")) },
      { text: "Switch light or dark", go: flip },
    ];
    rows = q
      ? [
          ...(q.length > 1 ? [{ text: `Are we affected by “${q}”?`, hint: "saved scans", go: () => affected(q) }] : []),
          ...s.issues.filter((i) => `${i.playbook?.title} ${i.name} ${i.host} ${i.cves}`.toLowerCase().includes(low)).slice(0, 5).map((i) => ({ text: i.playbook?.title || i.name, hint: i.host, go: () => openIssue(i.id) })),
          ...s.assets.filter((a) => a.mine.state !== "rejected" && a.host.includes(low)).slice(0, 6).map((a) => ({ text: a.host, hint: a.open_issues ? plural(a.open_issues, "exposure") : "", go: () => assetSheet(s, a.host, { openIssue, refresh }) })),
          ...commands.filter((c) => c.text.toLowerCase().includes(low)).slice(0, 5),
        ]
      : commands.slice(0, 20);
    paint();
  };
  input.addEventListener("input", update);
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!rows.length) return;
      mark((picked + (e.key === "ArrowDown" ? 1 : rows.length - 1)) % rows.length);
      list.children[picked]?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && rows[picked]) {
      e.preventDefault();
      run(rows[picked]);
    }
  });
  update();
  input.focus();
}

async function affected(q) {
  const name = S.name;
  try {
    const r = await get(`${X(name)}/affected?q=${encodeURIComponent(q)}`);
    if (name !== S.name) return;
    const hosts = [...new Set(r.matches.map((m) => m.host))], sure = r.matches.filter((m) => m.certainty === "likely").length, maybe = r.matches.length - sure;
    const show = () => { if (S.view !== "map") go(S.name, "map"); setTimeout(() => map?.highlight(hosts), S.view === "map" ? 0 : 500); };
    const box = dialog("side", h("div", { class: "sheet" },
      sheetHead(q, () => box.dismiss()),
      h("div", { class: "stats" }, sure ? h("div", { class: "stat" }, h("b", { class: "hot" }, sure), h("span", null, "likely affected")) : null, maybe || !sure ? h("div", { class: "stat" }, h("b", null, maybe), h("span", null, maybe ? "worth checking" : "matches in saved scans")) : null),
      r.note ? h("p", { class: "soft" }, r.note) : null,
      r.matches.length ? h("div", null, h("button", { class: "btn main", onclick: () => box.dismiss().then(show) }, "Show on the map")) : null,
      h("div", { class: "rows" }, r.matches.slice(0, 100).map((m) => h("div", { class: "row", tabindex: 0, tip: m.why }, h("span", { class: "grow" }, h("div", { class: "host cut" }, m.host), h("div", { class: "soft cut" }, `${m.name} ${m.version || ""}`)), h("span", { class: m.certainty === "likely" ? "hot" : "soft" }, m.certainty === "likely" ? "Likely" : "Check"))))));
  } catch (e) {
    toast(e.message, "bad");
  }
}

// ---- scanning ----

function scan(profile) {
  if (active(S.job)) return openLive();
  if (!S.state) return;
  scanDialog(S.state, S.profiles, typeof profile === "string" ? profile : null, async (choice, confirm) => {
    started(await post(`${X(S.name)}/scan`, { profile: choice, confirm }));
    if (S.view !== "map") go(S.name, "map");
  });
}

const openLive = () => (live = liveSheet(S.job, { stop: () => stopSheet(S.name, stop), onclose: () => (live = null) }));

// Our own job counts at once, without waiting for the next look.
function started(job) {
  if (job.target === S.name) onJob(job);
  watch();
}

async function stop() {
  await post(`${T()}/stop`, { target: S.name });
  toast("Stopping. New scans are blocked until an admin resumes.", "good");
  poll();
  await refreshTargets();
  load(true);
}

async function resume() {
  try {
    const { stopped } = await post(`${T()}/resume`, { target: S.name });
    if (stopped) toast("Everything of this customer is stopped. Resume it in the settings.", "bad");
    else toast("Scans are allowed again", "good");
    await refreshTargets();
    load(true);
  } catch (e) {
    toast(e.message, "bad");
  }
}

function onJob(job) {
  const was = S.job, first = was === null, same = was?.id === job?.id && was?.status === job?.status && was?.error === job?.error;
  S.job = job || false; // false: we looked, and there is none
  if (!job) return;
  live?.update(job);
  // Only the number changes while a scan runs, so that Stop stays under the pointer.
  const found = document.getElementById("found");
  if (S.section) { /* the bar shows something else */ }
  else if (!same) header();
  else if (found && found.textContent !== String(total(job))) found.replaceChildren(counter("job", total(job)));
  if (map && was?.id === job.id) {
    const before = new Set((was.recent || []).map((f) => f.value));
    (job.recent || []).filter((f) => !before.has(f.value)).slice(-12).forEach((f, n) => setTimeout(() => map?.ping(f.value), n * 150));
  }
  map?.setScanning(active(job) && job.kind === "scan");
  if (same) return;
  if (S.view === "map" && S.state && map && !S.section) fixList(), focusIssue(false);
  if (!active(job) && !first && (was.id !== job.id || active(was))) finished(job);
}

async function finished(job) {
  await refreshTargets();
  if (job.target !== S.name) return;
  if (S.section === ALL && S.whole && !S.whole.busy()) readWhole(true);
  await load(true);
  if (job.status === "failed") return toast(job.error || "The scan failed", "bad");
  if (job.status === "stopped") return;
  if (job.kind !== "verify") return toast("Scan finished", "good");
  const it = S.state?.issues.find((i) => i.id === job.issue_id), result = it?.last_check?.result;
  const said = { gone: ["Proven fixed", "good"], "still-there": ["Still there", "bad"], unreachable: ["Nothing answered, so this isn't proof yet", ""], inconclusive: ["No clear answer. Try again.", ""] }[result] || ["Check finished", ""];
  toast(...said);
  const card = document.querySelector(`.card[data-id="${CSS.escape(job.issue_id || "")}"]`);
  if (result !== "gone") return refuse(card?.querySelector(".acts"));
  card?.classList.add("done");
  S.proven = job.issue_id; // the list may be drawn again right away
  setTimeout(() => (S.proven = null), 700);
}

async function readTargets() {
  const { targets, profiles, role } = await get(`${T()}/targets`);
  Object.assign(S, { targets, profiles });
  S.tenant.role = role;
  setRole(role);
}

async function refreshTargets() {
  try {
    await readTargets();
  } catch {
    return; // the old list still helps; the next look will tell more
  }
  header();
}

// Somebody archived the target, or took us off this customer. Then nothing of it may stay on the screen.
async function missing(name) {
  try {
    await readTargets();
  } catch (e) {
    return e.status === 404 ? lost(e) : watch();
  }
  if (S.targets.some((t) => t.name === name)) return watch();
  if (S.section) return void (S.name = null);
  toast(`${name} is archived`);
  route();
}

// Looks for news often while something runs, seldom otherwise, and never in a hidden tab.
function watch() {
  clearTimeout(watching);
  if (!document.hidden && S.name) watching = setTimeout(poll, active(S.job) ? 2000 : 15000);
}

async function poll() {
  const name = S.name;
  if (!name) return;
  try {
    const { job } = await get(`${T()}/jobs?target=${encodeURIComponent(name)}`);
    if (name === S.name) onJob(job);
  } catch (e) {
    if (e.status === 404 && name === S.name) return missing(name);
  } // otherwise the next look may work
  watch();
}

// ---- the executive view ----

function executive() {
  if (S.section === ALL) return;
  closeSheets();
  document.documentElement.style.setProperty("--way", S.section ? 1 : -1);
  Object.assign(S, { section: ALL, whole: null });
  document.title = `Executive view – ${S.tenant.name}`;
  waiting();
  if (S.name) poll();
  readWhole();
}

// The service works out a few targets at a time, so it is asked again until all are there. Half of them would give a
// wrong verdict, so nothing is shown before that.
async function readWhole(quiet = false) {
  const here = () => S.section === ALL;
  try {
    const visit = quiet ? null : post(`${T()}/executive/visit`).catch(() => ({ since: null })); // it works without, too
    let answer, left = Infinity;
    for (;;) {
      answer = await get(`${T()}/executive`);
      const now = answer.targets.filter((t) => t.waiting).length;
      if (!here()) return;
      if (!now || now >= left) break; // done, or it gets no further: those left are named as not readable
      left = now;
      main.querySelector(".empty span")?.append(h("div", null, `${answer.targets.length - now} of ${answer.targets.length} targets are ready`));
    }
    for (const t of answer.targets) if (t.waiting) t.error = "It could not be worked out in time";
    if (visit) S.since = (await visit).since;
    if (!here() || (quiet && S.whole?.busy())) return;
    const show = () => {
      header();
      S.whole = executiveView(answer, S.since, S.tenant.name);
      const at = quiet ? main.firstChild.scrollTop : 0;
      fill(main, h("div", { class: `page${quiet ? " still" : ""}` }, S.whole));
      main.firstChild.scrollTop = at;
      S.read = Date.now();
    };
    quiet ? show() : swap(show);
  } catch (e) {
    if (!here() || S.whole) return;
    fill(main, h("div", { class: "empty" }, h("p", null, e.message), h("button", { class: "btn", onclick: () => (waiting(), readWhole()) }, "Try again")));
  }
}

// ---- settings, and the first visit ----

function settings(section, detail) {
  const known = SECTIONS.find((s) => s.id === section && can(s.role));
  if (!known) return location.replace(link("~settings", "targets"));
  closeSheets();
  const order = (id) => SECTIONS.findIndex((s) => s.id === id);
  document.documentElement.style.setProperty("--way", S.section ? Math.sign(order(section) - order(S.section)) : 1);
  Object.assign(S, { section, detail });
  document.title = `Settings – ${S.tenant.name}`;
  clearMap();
  swap(() => {
    header();
    fill(main, h("div", { class: "page" }, settingsView(section, detail, { user: S.user, tenant: S.tenant, targets: S.targets, profiles: S.profiles, addTarget, reload: async () => {
      await refreshTargets();
      if (S.name && !S.targets.some((t) => t.name === S.name)) S.name = null; // archived
      else load(true);
      return S.targets;
    }, leave: () => lost({ status: 404 }) })));
  });
}

function welcome() {
  Object.assign(S, { name: null, state: null, section: null });
  document.title = S.tenant.name;
  header();
  fill(main, h("div", { class: "page" }, h("div", { class: "wrap narrow" }, can("admin") ? [
    h("h1", null, "Say what may be scanned"),
    h("ol", { class: "todo" }, [
      ["Name your domains. ", "And who gave permission, until when, and what is off limits."],
      ["Prove they are yours. ", "With one DNS record per domain."],
      ["Start a first scan. ", "Quiet ones only read public sources."],
    ].map(([what, more]) => h("li", null, h("div", null, h("b", null, what), h("span", { class: "soft" }, more))))),
    h("div", null, h("button", { class: "btn main", onclick: addTarget }, "Add target"))]
    : [h("h1", null, "Nothing to see yet"), h("p", { class: "soft" }, `An admin of ${S.tenant.name} has to add a target first. Until then there is nothing to scan.`), h("div", null, h("a", { class: "btn", href: link("~settings", "members") }, "Show who that is"))])));
}

const isDark = () => (document.documentElement.dataset.theme ? document.documentElement.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches);

function flip() {
  const root = document.documentElement, dark = isDark();
  root.style.setProperty("--way", 0);
  swap(() => {
    root.dataset.theme = dark ? "light" : "dark";
    localStorage.setItem("theme", root.dataset.theme);
    map?.theme();
  });
}

addEventListener("keydown", (e) => {
  const typing = e.target.closest?.("input, textarea, select, dialog");
  if (!S.state || S.section) return;
  if ((e.key === "k" && (e.metaKey || e.ctrlKey)) || (e.key === "/" && !typing)) { e.preventDefault(); palette(); }
  if (typing || S.view !== "map" || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "Escape" && S.open && !e.target.closest?.(".menu")) go(S.name, "map");
  if (e.key === "j" || e.key === "k") {
    const list = matching(), at = list.findIndex((i) => i.id === S.open), next = list[Math.max(0, Math.min(list.length - 1, at + (e.key === "j" ? 1 : -1)))];
    if (next) openIssue(next.id);
  }
});
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => map?.theme());
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return clearTimeout(watching);
  map?.wake();
  poll();
  if (S.section === ALL && S.whole && !S.whole.busy() && Date.now() - S.read > 60000) readWhole(true);
  else if (S.state && Date.now() - S.read > 60000 && !document.querySelector("dialog, .mini")) load(true); // others work here too
});
addEventListener("hashchange", route);

if (localStorage.getItem("theme")) document.documentElement.dataset.theme = localStorage.getItem("theme");
takeInvite();
try {
  known(await get("/api/auth/me"));
  await route();
} catch (e) {
  if (e.status === 401) {
    enter(null); // also forgets what an earlier session left in this tab
    route();
  } else fill(main, h("div", { class: "empty" }, h("p", null, e.message), h("button", { class: "btn", onclick: () => location.reload() }, "Try again")));
}
