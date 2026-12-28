// Draws the list of services in a fake document, over a made-up service, and uses it as a person would.
// Run by test_ui.py: node services_page.js <folder of the pages>

import assert from "node:assert/strict";
import { document } from "./fake_dom.js";

const ui = process.argv[2];
const { enter } = await import(`${ui}/place.js`);
const { keep } = await import(`${ui}/search.js`);
const { servicesView } = await import(`${ui}/services.js`);

// ---- a service with 240 services on 120 hosts. Every second one is a website ----

const LOGIN = { id: "sign-in", name: "Sign-in", why: "The name contains “login”" };
const ALL = Array.from({ length: 240 }, (_, n) => ({
  host: `h${n >> 1}.corp.test`, port: n % 2 ? 443 : 22, domain: "corp.test", ips: ["192.0.2.1"], network: { provider: "aws", region: "eu-1", shared: false }, url: n % 2 ? "https://x.test/" : "", title: "", status: n % 2 ? 200 : null,
  src: "", tech: n % 4 === 1 ? [{ name: "nginx", version: "" }] : [], tags: n < 2 ? ["Berlin"] : [], score: 0, new: false, labels: n < 2 ? [LOGIN] : [], hidden_labels: [], tls: { state: "unknown", why: "no_website", at: null }, first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z",
}));
const GONE = [0, 1, 2].map((n) => ({ ...ALL[2 * n + 1], host: `old${n >> 1}.corp.test`, port: 8000 + n, title: "Old shop", score: n ? 0 : 70, seen: "gone", seen_why: "The standard scan looked there and didn't find it", changes: [{ at: "2026-01-02T00:00:00Z", what: "service", before: "here", after: "gone", sure: true }] }));
let left = []; // of the gone ones, those that this target has
const sent = [];
const APACHE = "Apache HTTP Server", proper = (v) => (v === "httpd" ? APACHE : v);
let waiting = null, broken = false, never = false, extra = [];
const fits = (p) => [...(!p.has("gone") || p.getAll("gone").includes("no") ? ALL : []), ...(p.getAll("gone").includes("yes") ? left : [])].filter((r) => (!p.has("web") || p.getAll("web").includes(r.url ? "yes" : "no")) && (!p.has("tech") || p.getAll("tech").some((v) => (v ? r.tech.some((t) => t.name === proper(v)) : !r.tech.length)))
  && !p.has("cert") && (!p.has("category") || (p.get("category") === "server") === !!r.tech.length) && (!p.has("label") || r.labels.some((l) => p.getAll("label").includes(l.name))) && (!p.has("q") || r.host.includes(p.get("q"))) && (!p.has("host") || p.getAll("host").includes(r.host)));
function reply(path, p) {
  const rows = fits(p), from = Number(p.get("offset") || 0);
  if (never) return { rows: [], total: 0, hosts: 0, groups: [], scanned: null };
  if (path.endsWith("/known")) return { total: ALL.length, groups: ["tech", "category", "label", "host", "web", "port", "tag", ...extra] };
  if (path.endsWith("/groups") && p.get("by") === "ip") return { groups: [{ value: "192.0.2.1", count: rows.length, score: 0 }], chosen: p.getAll("chosen") };
  if (path.endsWith("/groups") && p.get("by") === "label") return { groups: [{ value: null, count: 238, score: 0 }, { value: "Sign-in", count: 2, score: 0 }], chosen: p.getAll("chosen") };
  if (path.endsWith("/groups") && p.get("by") === "priority") {
    const high = rows.filter((r) => r.score).length;
    return { groups: [{ value: "high", count: high, score: 70 }, { value: null, count: rows.length - high, score: 0 }].filter((g) => g.count) };
  }
  if (path.endsWith("/groups")) {
    const count = (value) => rows.filter((r) => (value ? r.tech.some((t) => t.name === value) : !r.tech.length)).length;
    const groups = [null, "nginx", APACHE].map((value) => ({ value, count: count(value), score: 0 })).filter((g) => g.count || g.value === null);
    if (p.get("by") === "category") return { groups: groups.map((g) => ({ ...g, value: g.value && "server" })), chosen: p.getAll("chosen") };
    return { groups, chosen: p.getAll("chosen").map(proper) };
  }
  return { rows: rows.slice(from, from + Number(p.get("limit"))), total: rows.length, hosts: new Set(rows.map((r) => r.host)).size, scanned: "2026-01-02T00:00:00Z" };
}
globalThis.fetch = async (address, { method, signal, body } = {}) => {
  const url = new URL(address, "http://x"), path = url.pathname.split("/corp")[1], p = url.searchParams;
  const it = { method, path, p, signal, body: body && JSON.parse(body) };
  sent.push(it);
  if (waiting) await new Promise((go) => waiting.push(go));
  if (signal?.aborted) throw new Error("aborted");
  if (typeof broken === "function" ? broken(it) : broken) return { ok: false, status: 503, json: async () => ({ message: "The service is busy." }) };
  if (path === "/assets") for (const r of ALL.filter((r) => it.body.hosts.includes(r.host))) {
    if (it.body.hide) [r.labels, r.hidden_labels] = [[], [LOGIN]];
    if (it.body.show) [r.labels, r.hidden_labels] = [[LOGIN], []];
  }
  return { ok: true, json: async () => (method === "GET" ? reply(path, p) : { views: { [it.body.name]: it.body.filters } }) };
};
const settle = async () => { for (let n = 0; n < 60; n++) await new Promise(setImmediate); };
const go = async () => {
  const all = waiting;
  waiting = null;
  all.forEach((run) => run());
  await settle();
};

// ---- what a person sees and does ----

const main = document.getElementById("main"), state = { target: { name: "corp", kind: "owned", targets: ["corp.test"] }, assets: [], issues: [], retire: [], cloud: null, preferences: {} };
let refreshed = 0;
const draw = async () => {
  main.replaceChildren(servicesView(state, { openIssue() {}, scan() {}, refresh: () => refreshed++ }));
  await settle();
};
const find = (selector, text) => main.querySelectorAll(selector).find((el) => el.textContent.startsWith(text));
const press = async (text, selector = "button") => {
  const button = find(selector, text);
  assert.ok(button, `no button "${text}"`);
  assert.ok(!button.hidden, `"${text}" is hidden`);
  button.click();
  await settle();
};
const rows = () => main.querySelectorAll("[data-row]").map((b) => b.textContent);
const lists = () => sent.filter((it) => it.path === "/services" && Number(it.p.get("limit")) > 1);
const title = () => main.querySelector("h1").textContent;
const ticks = () => main.querySelectorAll("[data-pick]");
const bar = () => main.querySelector(".picks");
const toasts = () => document.getElementById("toasts").textContent;
const type = (text) => {
  const input = main.querySelector('[data-key="search"]');
  input.value = text;
  input.fire("input");
};

enter("acme", "analyst");
await draw();
assert.equal(title(), "240 services on 120 hosts");
assert.equal(rows().length, 50);
assert.ok(main.querySelector("tbody .c-net").textContent.includes("AWS"));
await press("Show 50 more");
assert.equal(rows().length, 100);
assert.equal(lists().at(-1).p.get("offset"), "50");

// Certificates: each state in its words. Nobody read any, so the quick filter would say 0 of what nobody knows.
const kept = ALL.map((r) => r.tls), states = [["none", ""], ["silent", "no_certificate"], ["read", "", new Date(Date.now() - 36e5).toISOString()]];
states.forEach(([state, why, not_after], n) => (ALL[n].tls = { state, why, at: new Date().toISOString(), not_after }));
await draw();
assert.deepEqual(main.querySelectorAll("tbody .c-cert").slice(0, 4).map((td) => td.textContent.replace(/today|yesterday/, "x")), ["Not encrypted", "Not read", "Ended x", "Not readNo website seen"]);
assert.ok(find("button", "Certificate ends soon").hidden);
extra = ["issuer", "cert"];
await draw();
await press("Certificate ends soon");
assert.deepEqual(lists().at(-1).p.getAll("cert"), ["soon"]);
await press("Clear all");
await press("Certificate", "th button");
assert.deepEqual([lists().at(-1).p.get("sort"), lists().at(-1).p.get("way")], ["cert", "up"]);
await press("Priority", "th button");
extra = [];
ALL.forEach((r, n) => (r.tls = kept[n]));
await draw();
await press("Show 50 more");

// Selecting. A new filter starts again at page 1, and nothing is selected any more.
ticks()[0].click();
ticks()[1].click();
ticks()[2].click();
assert.ok(bar().textContent.startsWith("3 services on 2 hosts"));
sent.length = 0;
await press("Not a website");
assert.deepEqual([lists().length, lists()[0].p.has("offset"), lists()[0].p.get("limit"), lists()[0].p.get("web")], [1, false, "50", "no"]);
assert.deepEqual([rows().length, title(), bar().hidden, keep.picked.size], [50, "120 of 240 services", true, 0]);
assert.ok(rows().every((name) => name.endsWith(":22")));
// The list, one count for each quick filter, and one of those that are gone. What doesn't depend on the filters isn't
// asked for again.
assert.ok(sent.length <= 9 && !sent.some((it) => it.path.endsWith("/known")), sent.map((it) => it.path).join());
await press("Clear all");

// "Show 50 more" while the list is busy counts, and it is the new list that gets longer
waiting = [];
find("button", "Not a website").click();
find("button", "Show 50 more").click();
await go();
assert.equal(rows().length, 100);
assert.ok(rows().every((name) => name.endsWith(":22")));
await press("Clear all");

// The same within the 200 ms after typing
sent.length = 0;
type("h1");
find("button", "Show 50 more").click();
await settle();
assert.ok(lists().length && lists().every((it) => it.p.get("q") === "h1"));
assert.equal(rows().length, fits(new URLSearchParams("q=h1")).length);
assert.equal(new Set(rows()).size, rows().length);
await press("Clear all");

// Whoever types on doesn't get the next rows of the new search below those of the old one
waiting = [];
find("button", "Show 50 more").click();
type("h2");
await go();
assert.equal(rows().length, 50);
await new Promise((run) => setTimeout(run, 220));
await settle();
assert.ok(rows().every((name) => name.startsWith("h2")));
await press("Clear all");

// Overtaken requests are dropped
sent.length = 0;
waiting = [];
find("button", "Not a website").click();
find("button", "New").click();
assert.deepEqual(lists().map((it) => it.signal.aborted), [true, false]);
await go();
await press("Clear all");

// A refresh keeps the focus, whichever control has it. `there` says what must be among them.
const seen = (el) => !el || (!el.hidden && seen(el.parentNode));
const controls = () => main.querySelectorAll("button, a, input").filter((el) => seen(el) && !el.disabled);
const keepsFocus = async (...there) => {
  const names = controls().map((el) => el.textContent || el.getAttribute("aria-label"));
  for (const text of there) assert.ok(names.some((name) => name.startsWith(text)), `"${text}" is not among ${names}`);
  for (const [n, name] of names.entries()) {
    const was = controls()[n];
    was.focus();
    await draw();
    assert.ok(document.activeElement !== was && document.activeElement === controls()[n], `a refresh takes the focus from "${name}"`);
  }
};
await press("Technology");
await press("nginx");
await keepsFocus("Inventory", "Companies", "Coverage", "Search services", "Services", "nginx", "Show 10 more");
await press("Services");
type("h1");
await new Promise((run) => setTimeout(run, 220));
await settle();
keep.filters = { tech: ["nginx"], first_since: ["7"] };
await draw();
ticks()[0].click();
await keepsFocus("Export", "First seen in 7 days", "Technology: nginx", "Remove filter Technology", "Clear all", "Sort", "Select all shown", "Seen", "Select h", "Add tag", "Yes, ours", "Not ours", "Clear");
await press("Clear all");
type("nowhere");
await new Promise((run) => setTimeout(run, 220));
await settle();
await keepsFocus("Clear filters");
await press("Clear filters");
await keepsFocus("Show 50 more");
never = true;
enter("acme", "admin"); // only they are offered a scan or a permission
await draw();
await keepsFocus("Scan");
state.target.targets = [];
await draw();
await keepsFocus("Give permission");
state.target.targets = ["corp.test"];
never = false;
enter("acme", "analyst");
await draw();

// A refresh that fails keeps the rows and says so. After another filter they would be the wrong ones.
broken = true;
await draw();
assert.equal(rows().length, 50);
assert.ok(toasts().includes("The service is busy."));
await press("Not a website");
assert.equal(rows().length, 0);
assert.ok(main.querySelector(".empty").textContent.includes("Try again"));
await keepsFocus("Try again");
find("button", "Try again").focus();
await press("Try again");
assert.equal(document.activeElement.textContent, "Try again");
broken = false;
await press("Try again");
assert.equal(rows().length, 50);
assert.ok(document.activeElement === main.querySelector("[data-row]"));
await press("Clear all");

// Rows that came but were never shown don't count, or "Show 50 more" would go on behind them
await draw();
waiting = [];
find("button", "Show 50 more").click();
find("button", "Show 50 more").click();
waiting.shift()();
await settle();
assert.equal(waiting.length, 1); // the next 50
type("");
await new Promise((run) => setTimeout(run, 220));
broken = true;
await go();
broken = false;
assert.equal(rows().length, 50);
await press("Show 50 more");
assert.deepEqual(rows(), ALL.slice(0, 100).map((r) => `${r.host}:${r.port}`));

// After a failed first load one can still change the filters, before a refresh and after it
enter("acme", "analyst");
broken = true;
for (const time of ["first load", "refresh"]) {
  await draw();
  assert.ok(find("button", "Try again") && seen(find("button", "Exposed")), time);
}
broken = false;
await press("Try again");
assert.equal(rows().length, 50);
await draw(); // which asks again what there is to group by

// Groups: only those that hold something, and the services of one when it is opened. A refresh keeps it open.
assert.deepEqual(["Technology", "Label", "Domain", "Host"].map((text) => !find('.by button', text)?.hidden), [true, true, false, true]);
await press("Label");
assert.deepEqual([rows(), main.textContent.includes("1 label. A service can be in several.")], [["Sign-in2 services", "No label238 services"], true]);
await press("Technology");
assert.deepEqual(rows(), ["nginx60 services", "No technology seen180 services"]);
await press("nginx");
assert.equal(rows().length, 52);
assert.equal(lists().at(-1).p.get("tech"), "nginx");
await press("Show 10 more");
assert.equal(rows().length, 62);
await draw();
assert.equal(rows().length, 62);
await press("No technology seen");
assert.equal(lists().at(-1).p.get("tech"), "");
// A service with two technologies is in both groups. Only what was chosen is shown, in whatever spelling a saved view
// has it, or a group would say how many of the chosen have it too, and open all that have it.
const two = ALL.filter((r) => r.tech.length).slice(0, 10);
for (const r of two) r.tech.push({ name: APACHE, version: "" });
keep.want.clear();
for (const [tech, shown] of [[["nginx"], "nginx60 services"], [["nginx", "jquery"], "nginx60 services"],
  [[APACHE], `${APACHE}10 services`], [["httpd"], `${APACHE}10 services`], [["httpd", "jquery"], `${APACHE}10 services`]]) {
  keep.filters = { tech };
  await draw();
  assert.deepEqual(rows(), [shown], tech);
}
// The menu knows the other spelling too, and takes it away with the proper one
keep.filters = { tech: ["httpd"] };
await draw();
await press("Add filter");
await press("Technology", ".fields button");
assert.deepEqual(main.querySelectorAll(".values label").map((b) => b.textContent), ["nginx60", `${APACHE}10`, "No technology seen180"]);
assert.deepEqual(main.querySelectorAll(".values input").map((box) => !!box.checked), [false, true, false]);
main.querySelectorAll(".values input")[1].click();
await settle();
assert.deepEqual(keep.filters.tech || [], []);
await press("Done");
for (const r of two) r.tech.pop();
// A network is the filter of a saved view, and its addresses are the groups
keep.by = "ip";
keep.filters = { ip: ["192.0.2.0/28"] };
await draw();
assert.deepEqual(rows(), ["192.0.2.1240 services"]);
keep.by = "tech";
keep.filters = {};
keep.want.clear();
await draw();
await press("nginx");
await press("Show 10 more");
await press("No technology seen");
// Groups have no head with a box in it, and neither has a phone
const all = main.querySelector(".every input");
all.click();
assert.equal(keep.picked.size, 110);
assert.ok(all.checked && ticks().every((box) => box.checked));
all.click();
assert.equal(keep.picked.size, 0);
await press("Services");
assert.equal(rows().length, 50);

// Gone ones are not in the list. It says how many there are, on how many hosts, and that some have open issues.
const missing = () => main.querySelector(".gone");
assert.ok(missing().hidden);
left = GONE;
await draw();
assert.equal(title(), "240 services on 120 hosts");
assert.ok(missing().textContent.startsWith("3 gone services on 2 hosts aren't in this list, 1 of them with open issues."), missing().textContent);
assert.ok(!rows().some((name) => name.startsWith("old")));
await keepsFocus("Show them");
sent.length = 0;
find("button", "Show them").focus();
await press("Show them");
assert.deepEqual([keep.filters, lists()[0].p.getAll("gone"), title(), missing().hidden], [{ gone: ["yes"] }, ["yes"], "3 gone services on 2 hosts", true]);
assert.deepEqual(rows(), ["old0.corp.test:8000", "old0.corp.test:8001", "old1.corp.test:8002"]);
assert.ok(document.activeElement !== document.body); // that button is gone
assert.ok(/Gone noticed /.test(main.querySelector("tbody .c-name").textContent)); // in words, not by a colour
assert.ok(!main.querySelector("tbody .c-name").textContent.includes("looked there")); // how it was noticed is in the drawer
assert.ok(!sent.some((it) => it.path.endsWith("/groups"))); // they are all there, so nothing is missing
assert.ok(find(".chip", "Only gone services"));
main.querySelectorAll("[data-pick]")[0].click();
sent.length = 0;
await press("Not ours");
assert.ok(document.querySelector("dialog").textContent.includes("1 more service there"), document.querySelector("dialog").textContent); // the answer covers gone ones too
document.querySelector("dialog").dismiss();
await settle();
find("button", "Clear all").click();
await settle();
assert.equal(title(), "240 services on 120 hosts");

// The number is of those that fit, and the only one there is
type("old1");
await new Promise((run) => setTimeout(run, 220));
await settle();
assert.ok(missing().textContent.startsWith("1 gone service on 1 host isn't in this list. "), missing().textContent);
assert.ok(main.querySelector(".empty").textContent.includes("No match"));
await press("Clear all");
const here = ALL.splice(0);
await draw();
assert.ok(main.querySelector(".empty").textContent.includes("Nothing is there any more"), main.querySelector(".empty").textContent);
ALL.push(...here);
// The number is only ever that of the rows on the page
const ofGone = (it) => it.p?.getAll("gone").includes("yes"), typed = async (text) => {
  type(text);
  await new Promise((run) => setTimeout(run, 220));
  await settle();
};
await draw();
assert.ok(missing().textContent.startsWith("3 gone services"));
broken = true;
await typed("old1"); // the new question fails, so there is no list that something could be missing from
assert.ok(main.querySelector(".empty").textContent.includes("The service is busy.") && missing().hidden, missing().textContent);
broken = false;
await press("Clear all");
assert.ok(missing().textContent.startsWith("3 gone services"));
const slow = globalThis.fetch;
let late = [];
globalThis.fetch = async (address, more) => { // the rows are there, and the count is still on its way
  if (new URL(address, "http://x").searchParams.getAll("gone").includes("yes")) await new Promise((run) => late.push(run));
  return slow(address, more);
};
await typed("h1");
assert.ok(rows().every((name) => name.startsWith("h1")) && missing().hidden, missing().textContent);
const arrive = async () => { for (; late.length; await settle()) late.splice(0).forEach((run) => run()); };
await arrive();
assert.ok(missing().hidden); // none of the gone ones fits
await typed("old1");
await arrive();
assert.ok(missing().textContent.startsWith("1 gone service on 1 host"));
await press("Clear all");
await arrive();
const there = ALL.splice(0);
enter("acme", "analyst"); // a first load, with nothing but gone ones
await draw();
assert.ok(!/No service seen yet|saw no open port/.test(main.textContent), main.querySelector(".empty").textContent);
await arrive();
assert.ok(main.querySelector(".empty").textContent.includes("Nothing is there any more"));
globalThis.fetch = slow;
broken = ofGone; // only the count fails
enter("acme", "analyst");
await draw();
assert.ok(!/No service seen yet|saw no open port/.test(main.textContent), main.querySelector(".empty").textContent);
assert.ok(missing().textContent.startsWith("How many gone services are left out couldn't be read."), missing().textContent);
ALL.push(...there);
await draw();
assert.equal(rows().length, 50);
assert.ok(!missing().hidden && missing().textContent.startsWith("How many gone services are left out couldn't be read."));
broken = false;
await press("Show them");
assert.equal(rows().length, 3);
await press("Clear all");
assert.ok(missing().textContent.startsWith("3 gone services"));
left = [];
await draw();
assert.ok(missing().hidden);
const none = ALL.splice(0);
await draw();
assert.ok(main.querySelector(".empty").textContent.includes("No service seen yet")); // now it is known
ALL.push(...none);
await draw();

// One that a scan could not see stays in the list, and says why
ALL[1].seen = "unseen";
ALL[1].seen_why = "http failed";
await draw();
assert.equal(rows().length, 50);
assert.ok(main.querySelectorAll("tbody .c-name")[1].textContent.includes("Not seen http failed"), main.querySelectorAll("tbody .c-name")[1].textContent);
assert.ok(!/Gone|Not seen/.test(main.querySelectorAll("tbody .c-name")[0].textContent));

// When: one date at a time, each 7, 30 or 90 days back
await press("Any time");
assert.deepEqual(main.querySelectorAll(".pop button").map((b) => b.textContent), ["Any time", ...["First seen", "Changed", "Last seen"].flatMap((what) => [7, 30, 90].map((n) => `${what} in ${n} days`))]);
await press("Changed in 30 days", ".pop button");
assert.deepEqual(keep.filters, { changed_since: ["30"] });
await press("Changed in 30 days", '[data-key="time"]');
assert.equal(main.querySelectorAll(".pop button").filter((b) => b.getAttribute("aria-current")).length, 1);
await press("Last seen in 7 days", ".pop button");
assert.deepEqual(keep.filters, { seen_since: ["7"] });
assert.equal(lists().at(-1).p.get("seen_since"), new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 10));
await press("Last seen in 7 days", ".chip button"); // opens the menu it came from
await press("Any time", ".pop button");
assert.deepEqual(keep.filters, {});

// The menu: values with counts from /groups, without the filter's own values
await press("Add filter");
assert.deepEqual(main.querySelectorAll(".fields button").map((b) => b.textContent), ["Label", "Tag", "Technology", "Technology type", "Port", "Host", "Website or not"]);
await press("Technology", ".fields button");
await press("Done");
assert.ok(document.activeElement === find("button", "Add filter"));
await press("Add filter");
await press("Technology", ".fields button");
assert.deepEqual(main.querySelectorAll(".values label").map((b) => b.textContent), ["nginx60", "No technology seen180"]);
main.querySelectorAll(".values input")[1].click();
await settle();
assert.deepEqual(keep.filters.tech, [""]);
assert.equal(lists().at(-1).p.get("tech"), "");
main.querySelectorAll(".values input")[0].click();
await settle();
assert.ok(find(".chip", "Technology: No technology seen or nginx"));
assert.equal(new URL(find("a", "Export").getAttribute("href"), "http://x").search, "?tech=&tech=nginx&sort=priority&way=down");
sent.length = 0;
await press("Clear all");

// The type of a technology is one more thing to filter by
await press("Done");
await press("Add filter");
await press("Technology type", ".fields button");
assert.deepEqual(main.querySelectorAll(".values label").map((b) => b.textContent), ["Web server60", "No technology seen180"]);
main.querySelectorAll(".values input")[0].click();
await settle();
assert.ok(find(".chip", "Technology type: Web server"));
assert.equal(lists().at(-1).p.get("category"), "server");
sent.length = 0;
await press("Clear all");

// And to group by, under "More", in words for people
await press("More");
await press("Technology type", ".pop button");
assert.deepEqual([keep.by, rows()], ["category", ["Web server60 services", "No technology seen180 services"]]);
await press("Services");

// A saved view brings back several values and the search
state.preferences = { views: { Mine: { q: ["h1"], tech: ["", "nginx"], web: ["no"] }, Triage: { owner: "+Web", filter: "open" } } };
await press("Views");
assert.ok(!find(".pop button", "Triage"));
await press("Mine", ".pop button");
assert.deepEqual([keep.q, keep.filters], ["h1", { tech: ["", "nginx"], web: ["no"] }]);
assert.equal(main.querySelector('[data-key="search"]').value, "h1");
await press("Clear all");

// Not ours: says what it covers before it is sent, and sends hosts
ticks()[0].click();
sent.length = 0;
await press("Not ours");
const box = document.querySelector("dialog");
assert.ok(/1 host\b/.test(box.textContent) && box.textContent.includes("1 more service") && box.textContent.includes("Undo"), box.textContent);
assert.ok(!sent.some((it) => it.method === "POST"));
box.querySelector("form").fire("submit");
await settle();
assert.deepEqual(sent.find((it) => it.method === "POST").body, { hosts: ["h0.corp.test"], mine: "no" });
assert.deepEqual([keep.picked.size, refreshed], [0, 1]);

// Question, request and message are about the hosts that were selected when the button was pressed
const dialog = () => document.querySelector("dialog");
const submit = async () => {
  dialog().querySelector("form").fire("submit");
  await settle();
};
const posted = () => sent.filter((it) => it.method === "POST" && it.path === "/assets").map((it) => it.body);
const afresh = () => {
  sent.length = refreshed = 0;
  document.getElementById("toasts").replaceChildren();
};
afresh();
ticks()[0].click();
waiting = [];
find(".picks button", "Not ours").click();
ticks()[2].click();
await go();
assert.ok(dialog().textContent.includes("Mark 1 host as not yours?"));
await submit();
assert.deepEqual([posted(), toasts()], [[{ hosts: ["h0.corp.test"], mine: "no" }], "1 host marked as not yours"]);

// The new list arrives while the dialog is open, and nothing is selected any more
afresh();
waiting = [];
find("button", "Not a website").click();
ticks()[0].click();
ticks()[2].click();
find(".picks button", "Add tag").click();
await go();
assert.equal(keep.picked.size, 0);
assert.ok(dialog().textContent.includes("2 services on 2 hosts"));
dialog().querySelector("input").value = " PCI ";
await submit();
assert.deepEqual([posted(), toasts(), refreshed], [[{ hosts: ["h0.corp.test", "h1.corp.test"], add: [" PCI "] }], "“PCI” added to 2 hosts", 1]);
await press("Clear all");

afresh();
ticks()[0].click();
await press("Remove tag");
assert.deepEqual(dialog().querySelectorAll("option").map((el) => el.textContent), ["Berlin"]);
dialog().querySelector("select").value = "Berlin";
await submit();
assert.deepEqual([posted(), toasts(), refreshed, dialog()], [[{ hosts: ["h0.corp.test"], drop: ["Berlin"] }], "“Berlin” removed from 1 host", 1, null]);

afresh();
ticks()[0].click();
ticks()[1].click();
await press("Yes, ours");
assert.deepEqual([posted(), toasts(), refreshed, keep.picked.size], [[{ hosts: ["h0.corp.test"], mine: "yes" }], "1 host confirmed as yours", 1, 0]);

// A marking that fails says so, and what was selected stays selected
afresh();
ticks()[0].click();
broken = true;
await press("Yes, ours");
assert.deepEqual([toasts(), refreshed, keep.picked.size], ["The service is busy.", 0, 1]);
await press("Not ours"); // it can't even count, so it doesn't ask
assert.deepEqual([posted().length, dialog()], [1, null]);
await press("Add tag");
dialog().querySelector("input").value = "PCI";
await submit();
assert.ok(dialog().textContent.includes("The service is busy."));
assert.deepEqual([refreshed, keep.picked.size], [0, 1]);
broken = false;
await submit();
assert.deepEqual([dialog(), refreshed, keep.picked.size], [null, 1, 0]);

// ---- labels: those of the rules with their reason, and people's own ----

keep.picked.clear();
await draw();
const cells = () => main.querySelectorAll("tbody .c-labels");
const label = () => cells()[0].querySelector(".label");
assert.deepEqual([cells()[0].querySelector(".tag").textContent, label().textContent, cells()[2].textContent], ["Berlin", "Sign-in", ""]);
afresh();
await press("Login pages");
assert.deepEqual([rows(), keep.filters], [["h0.corp.test:22", "h0.corp.test:443"], { label: ["Sign-in"] }]);
await press("Clear all");
afresh();
label().focus();
label().click(); // not the drawer of the service
await settle();
assert.ok(!sent.length && dialog().textContent.includes(LOGIN.why) && dialog().textContent.includes("for all ports of the host"), dialog().textContent);
const inDialog = async (text) => {
  const button = dialog().querySelectorAll("button").find((b) => b.textContent === text);
  button.focus();
  button.click();
  await settle();
};
broken = true;
await inDialog("Not right");
assert.ok(toasts().includes("The service is busy.") && refreshed === 0 && document.activeElement.textContent === "Not right");
broken = false;
afresh();
waiting = [];
await inDialog("Not right");
await inDialog("Not right"); // twice is once
await go();
assert.deepEqual([posted(), refreshed, document.activeElement.textContent], [[{ hosts: ["h0.corp.test"], hide: ["sign-in"] }], 1, "Undo"]);
assert.ok(dialog().textContent.includes("hidden for all ports of the host") && dialog().textContent.includes(LOGIN.why));
await draw();
assert.deepEqual(cells().slice(0, 2).map((el) => el.textContent), ["Berlin", "Berlin"]); // both ports
afresh();
await inDialog("Undo");
assert.deepEqual([posted(), refreshed, document.activeElement.textContent], [[{ hosts: ["h0.corp.test"], show: ["sign-in"] }], 1, "Not right"]);
await draw();
document.activeElement = document.body;
dialog().dismiss();
await settle();
assert.ok(document.activeElement === label());
// If the label is gone, the focus goes to its service
label().click();
await inDialog("Not right");
await draw();
document.activeElement = document.body;
dialog().dismiss();
await settle();
assert.equal(document.activeElement.textContent, "h0.corp.test:22");
await draw();
Object.assign(ALL[0], { labels: [LOGIN], hidden_labels: [], tags: ["Berlin", "sign-in"] });
await draw();
assert.equal(cells()[0].textContent, "Berlinsign-in"); // a person said the same
// Tags don't push the labels out of the row. What has no room is named by its kind, for the mouse, the keyboard and a finger.
const cell = async (...what) => {
  const labels = what[1].map((name) => ({ id: name.toLowerCase(), name, why: `Because of ${name}` }));
  Object.assign(ALL[0], { tags: what[0], labels });
  await draw();
  return cells()[0].textContent;
};
const more = () => cells()[0].querySelector(".beyond");
assert.equal(await cell(["Berlin"], ["Mail"]), "BerlinMail");
assert.equal(await cell(["Berlin", "PCI"], []), "BerlinPCI");
assert.equal(await cell([], ["Mail", "Files", "API"]), "MailFiles +1");
assert.equal(more().getAttribute("aria-label"), "1 more. Labels: API");
assert.equal(await cell(["Berlin", "PCI", "Paris"], []), "BerlinPCI +1");
assert.equal(more().getAttribute("aria-label"), "1 more. Tags: Paris");
assert.equal(await cell(["Berlin", "PCI", "Paris"], ["Sign-in", "Mail"]), "BerlinSign-in +3");
const tipOf = async (el) => {
  document.fire("pointerover", { type: "pointerover", pointerType: "mouse", target: el });
  await new Promise((run) => setTimeout(run, 200));
  return document.getElementById("tip").textContent;
};
assert.equal(await tipOf(more()), "Tags: PCI, Paris. Labels: Mail");
assert.equal(await tipOf(cells()[0].querySelector(".tag")), "Added by a person");
afresh();
more().focus();
more().click();
await settle();
for (const part of ["Berlin", "PCI", "Paris", "added by a person", "Because of Sign-in", "Because of Mail"]) assert.ok(dialog().textContent.includes(part), part);
assert.ok(!sent.length && dialog().querySelectorAll("button").filter((b) => b.textContent === "Not right").length === 2);
dialog().dismiss();
await settle();
cells()[0].querySelector(".tag").click();
assert.ok(dialog().textContent.includes("Berlin") && dialog().textContent.includes("added by a person") && !dialog().textContent.includes("PCI"));
dialog().dismiss();
await settle();
ALL[0].labels = [LOGIN];
Object.assign(ALL[0], { tags: ["Berlin"] });
// A refresh that takes the label away from under the focus
await draw();
label().focus();
ALL[0].labels = [];
await draw();
assert.equal(document.activeElement.textContent, "h0.corp.test:22");
ALL[0].labels = [LOGIN];

// A viewer can't mark anything, and a supplier's hosts are never ours
enter("acme", "viewer");
await draw();
assert.deepEqual([ticks().length, bar().hidden], [0, true]);
label().click();
assert.ok(dialog().textContent.includes(LOGIN.why) && !/Not right|Undo/.test(dialog().textContent));
dialog().dismiss();
await settle();
enter("acme", "analyst");
state.target = { ...state.target, kind: "supplier" };
await draw();
ticks()[0].click();
assert.deepEqual(["Add tag", "Yes, ours", "Not ours"].map((text) => !!find(".picks button", text)), [true, false, false]);

process.exit(); // without waiting until the last toast is gone
