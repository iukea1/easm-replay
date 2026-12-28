// Draws the drawer of a service, the pictures and the hosts below the list in a fake document, over a made-up service.
// Run by test_ui.py: node assets_page.js <folder of the pages>

import assert from "node:assert/strict";
import { document } from "./fake_dom.js";

const ui = process.argv[2];
const { enter } = await import(`${ui}/place.js`);
const { change, keep, matches, showSection } = await import(`${ui}/search.js`);
const { servicesView } = await import(`${ui}/services.js`);
const { screenshotsView } = await import(`${ui}/assets.js`);
const { inboxCount, inboxView } = await import(`${ui}/operations.js`);

// ---- one target with a host of each kind ----

const WWW = "www.corp.test", SIX = "2001:db8::7", DAYS = { first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z" };
const mine = (state, more) => ({ state, score: 40, review: false, why: [], tags: [], tracked: false, scope: "inside", left_out: "", seed: false, ...more });
const asset = (host, about, more) => ({ host, ips: [], ports: [], sites: [], tech: [], open_issues: 0, top_score: 0, new: false, listed: false, path: [], cloud: null, ...DAYS, mine: about, ...more });
const site = (url, title, code, src = "", redirect = "", server = "") => ({ url, title, status: code, src, redirect, server });
const SITES = [site("https://www.corp.test/", "Shop", 200, "/shop.jpeg", "/login", "nginx/1.24"), site("http://www.corp.test:443/", "Bad request", 400)];
const service = (host, port, more) => ({ host, port, domain: "", ips: [], network: null, url: "", title: "", status: null, src: "", sites: [], tech: [], host_tech: [], issues: [], score: 0, mine: "verified", tags: [], tracked: false, cloud: null, new: false, labels: [], hidden_labels: [], cname: [], redirect: "", server: "", protocols: null, tls: { state: "unknown", why: "no_website", at: null }, ...DAYS, ...more });
const inDays = (days) => new Date(Date.now() + days * 864e5).toISOString();
const noon = (days) => { const at = new Date(); return new Date(at.getFullYear(), at.getMonth(), at.getDate() + days, 12).toISOString(); };
const tls = (more) => ({ state: "read", why: "", at: inDays(-9), host: WWW, port: 443, issuer: "Example CA", subject: WWW, names: Array.from({ length: 12 }, (_, n) => `n${n}.corp.test`), more_names: 20, not_before: "2025-12-01T12:00:00Z", not_after: noon(20), self_signed: false, sha256: "a".repeat(64), ...more });
const ROWS = [
  service(WWW, 443, { ...SITES[0], sites: SITES, domain: "corp.test", ips: ["192.0.2.1"], network: { provider: "aws", region: "eu-1", shared: false }, labels: [{ id: "payments", name: "Payments", why: "The name contains “shop”" }], hidden_labels: [{ id: "public-site", name: "Public site", why: "The name contains “www”" }],
    tech: [{ name: "nginx", category: "server", text: "Serves websites.", version: "1.24" }, { name: "Shelfware", category: "other", text: "", version: "" }], host_tech: [{ name: "openssh", category: "operations", text: "", version: "" }], issues: [{ id: "i1", title: "Exposed .git", severity: "HIGH", score: 70 }], score: 70, tls: tls(), cname: ["shop.cdn.test", "edge.cdn.test"], protocols: { version: "tls13", versions: ["tls10", "tls13"] } }),
  service(WWW, 8443), service("plain.corp.test", 80, { tls: { state: "none", why: "", at: inDays(-1) } }),
  service("silent.corp.test", 443, { tls: { state: "silent", why: "no_certificate", at: inDays(-1), before: { at: "2025-12-01T12:00:00Z", not_after: "2025-12-24T12:00:00Z" } } }),
  service("quiet.corp.test", 443, { tls: { state: "silent", why: "no_certificate", at: inDays(-1), before: { at: inDays(-9), not_after: noon(20) } } }), service(SIX, 8080, { cname: null, tls: tls({ self_signed: true, names: [], more_names: undefined, not_after: "2025-12-24T12:00:00Z", at: inDays(-1) }) }), service("gone.corp.test", 22),
];
const issue = (id, host, port, title, status = "open") => ({ id, host, port, status, score: { value: 50 }, playbook: { title }, name: title });
const fresh = () => ({
  target: { name: "corp", kind: "owned", targets: ["corp.test"] }, preferences: {}, scans: [], generated: "2026-01-02T00:00:00Z",
  watches: { rules: [], inbox: [] }, excluded: [],
  issues: [issue("i1", WWW, 443, "Exposed .git"), issue("i2", WWW, null, "No DMARC"), issue("i3", WWW, 8443, "Old TLS", "unseen"), issue("i4", WWW, null, "Zone transfer", "fixed")],
  assets: [
    asset(WWW, mine("verified", { tags: ["Berlin"] }), { path: [{ type: "DNS_NAME", value: "corp.test", text: "", module: "SEED" }], listed: true, ports: [443, 8443], sites: [{ url: "https://www.corp.test:8443/", title: "Admin", status: 200 }], cloud: { verdict: "dangling", text: "Points at an address nobody holds" } }),
    asset(SIX, mine("verified"), { listed: true }), // only its software told of a port
    asset("mail.corp.test", mine("unsure", { review: true })),
    asset("cdn.corp.test", mine("vendor", { review: true, left_out: "It points at x, which is not yours" }), { ips: ["192.0.2.9"] }),
    asset("new.example", mine("confirmed", { tracked: true, scope: "outside" }), { first_seen: null, last_seen: null }),
    asset("old.corp.test", mine("rejected", { tracked: true, left_out: "It is not yours" })),
  ],
  retire: [{ host: WWW, kind: "parked", reason: "Only shows a parking page.", src: "/park.jpeg" }, { host: "old.corp.test", kind: "stale", reason: "Unused", src: "" }],
  cloud: { sources: [{}], unseen: [{ name: "vpn.corp.test", kind: "DNS record", where: "DNS at AWS", in_scope: true }] },
});

const sent = [];
let broken = false, hold = null;
globalThis.fetch = async (address, { method, body } = {}) => {
  const url = new URL(address, "http://x"), path = url.pathname.split("/corp")[1], p = url.searchParams;
  sent.push({ method, path, p, body: body && JSON.parse(body) });
  if (hold) await new Promise((go) => hold.push(go));
  if (broken) return { ok: false, status: 503, json: async () => ({ message: "The service is busy." }) };
  const one = /^\/services\/([^/]+)\/(\d+)$/.exec(path);
  if (one) {
    const row = ROWS.find((r) => r.host === decodeURIComponent(one[1]) && r.port === Number(one[2]) && r.host !== "gone.corp.test");
    return row ? { ok: true, json: async () => row } : { ok: false, status: 404, json: async () => ({ error: "not_found", message: "There is no such service." }) };
  }
  if (path === "/services/known") return { ok: true, json: async () => ({ total: ROWS.length, groups: ["host"] }) };
  if (method === "POST") return { ok: true, json: async () => ({}) };
  const rows = ROWS.filter((r) => (!p.has("picture") || r.src) && (!p.has("sha256") || r.tls.sha256 === p.get("sha256")) && (!p.has("q") || r.host.includes(p.get("q"))));
  return { ok: true, json: async () => ({ rows: rows.slice(Number(p.get("offset") || 0)).slice(0, Number(p.get("limit"))), total: rows.length, hosts: rows.length, scanned: DAYS.last_seen }) };
};

const settle = async () => { for (let n = 0; n < 60; n++) await new Promise(setImmediate); };
const main = document.getElementById("main"), opened = [];
let state, refreshed = 0;
const acts = { openIssue: (id) => opened.push(id), scan() {}, refresh: () => refreshed++ };
const draw = async (view = servicesView) => {
  main.replaceChildren(view(state, acts));
  await settle();
};
const start = async (role = "analyst", change = () => {}) => {
  enter("acme", role);
  state = fresh();
  change(state);
  sent.length = refreshed = opened.length = 0;
  await draw();
};
const find = (selector, text, within = main) => within.querySelectorAll(selector).find((el) => el.textContent.startsWith(text));
const press = async (selector, text, within = main) => {
  const button = find(selector, text, within);
  assert.ok(button, `no "${text}"`);
  button.focus();
  button.click();
  await settle();
};
const sections = () => main.querySelectorAll(".below details").filter((el) => !el.hidden);
const heads = () => sections().map((el) => el.querySelector("summary").textContent);
const unfold = async (title) => {
  const el = sections().find((x) => x.textContent.startsWith(title));
  assert.ok(el, `no section "${title}"`);
  el.open = true;
  el.fire("toggle");
  await settle();
  return el;
};
const sheet = () => document.querySelector("dialog");
const close = async () => { sheet().dismiss(); await settle(); };

// ---- below the list: every host that has no row there, whatever it lacks ----

await start();
assert.deepEqual(heads(), ["Hosts to confirm2", "Names without a port3", "Not yours1", "Only in your cloud1", "Could be shut down1"]);
let names = await unfold("Names without a port");
const says = (host) => find(".row", host, names).textContent;
assert.ok(says("new.example").includes("Needs permission") && says("new.example").includes("Not scanned yet"));
assert.ok(says("cdn.corp.test").includes("Vendor's server") && says("cdn.corp.test").includes("Left out of scans"));
assert.ok(!says("mail.corp.test").includes("Not scanned yet"));
state.retire.push({ host: "older.corp.test", kind: "stale", reason: "Unused", src: "" }); // of a scan that is no longer at hand
await draw();
assert.ok((await unfold("Could be shut down")).textContent.includes("older.corp.test"));
names = sections()[1];
assert.ok((await unfold("Could be shut down")).textContent.includes("Only shows a parking page."));
assert.ok((await unfold("Only in your cloud")).textContent.includes("vpn.corp.test"));

// A refresh leaves them open, and the focus where it was
names = sections()[1];
assert.ok(!find(".row", SIX, names)); // it has a row above, though the State knows no port of it
const row = find(".row", "mail.corp.test", names);
row.focus();
await draw();
names = sections()[1];
assert.ok(names.open && document.activeElement !== row && document.activeElement === find(".row", "mail.corp.test", names));

// The search is for them, too. They are what is left when no service fits.
const input = main.querySelector('[data-key="search"]');
input.value = "cdn";
input.fire("input");
await new Promise((run) => setTimeout(run, 220));
await settle();
assert.deepEqual(heads(), ["Hosts to confirm1", "Names without a port1"]);
await press("button", "Clear all");
assert.equal(heads().length, 5);
assert.deepEqual(["", "MAIL", 'mail "corp.test"', "-mail", "mail nothing", "tag:pci", "-tag:pci", "port:443", "-port:443", "mail:x", "2001:db8"].map((q) => matches("mail.corp.test pci", q)),
  [true, true, true, false, false, true, false, false, true, false, false]);

// Nothing there, nothing said
await start("analyst", (s) => Object.assign(s, { assets: s.assets.slice(0, 2), retire: [], cloud: null }));
assert.deepEqual(heads(), []);

// Not yours: Undo takes the answer back
await start();
let theirs = await unfold("Not yours");
assert.ok(theirs.textContent.includes("old.corp.test"));
await press("button", "Undo", theirs);
assert.deepEqual([sent.find((it) => it.method === "POST").body, refreshed], [{ hosts: ["old.corp.test"], mine: "" }, 1]);
state.assets.at(-1).mine.state = "unsure"; // it was the only one, so the section goes away, and the focus with it
await draw();
assert.ok(document.activeElement === main.querySelector('[data-key="search"]'));
await start();
theirs = await unfold("Not yours");
broken = true;
await press("button", "Undo", theirs);
assert.ok(document.getElementById("toasts").textContent.includes("The service is busy."));
assert.equal(refreshed, 0);
broken = false;
await start("viewer");
theirs = await unfold("Not yours");
assert.ok(!find("button", "Undo", theirs) && find("button", "old.corp.test", theirs));

// Confirm all: only where one answer fits all of them
await start();
assert.ok(!find("button", "Confirm all", await unfold("Hosts to confirm")));
await start("analyst", (s) => (s.assets[3].mine.state = "unsure"));
await press("button", "Confirm all 2", await unfold("Hosts to confirm"));
assert.deepEqual([sent.find((it) => it.method === "POST").body, refreshed], [{ hosts: ["mail.corp.test", "cdn.corp.test"], mine: "yes" }, 1]);

// The Inbox leads to exactly the hosts that it counts
await start();
main.replaceChildren(inboxView(state, acts));
assert.equal(inboxCount(state), 2);
await press("a", "Review in Assets");
await draw();
const reviewed = sections().find((el) => el.open);
assert.equal(reviewed.querySelector("summary").textContent, `Hosts to confirm${inboxCount(state)}`);
assert.equal(reviewed.querySelectorAll(".row").length, inboxCount(state));
assert.ok(document.activeElement === reviewed.querySelector("summary"));
document.activeElement = document.body;
await draw(); // only once
assert.ok(document.activeElement === document.body);
showSection("unseen");
await draw();
assert.ok(sections().find((el) => el.open).textContent.startsWith("Only in your cloud"));

// ---- one service ----

await start();
await press("[data-row]", "www.corp.test:443");
assert.equal(sent.at(-2).path, "/services/www.corp.test/443");
assert.deepEqual([sent.at(-1).path, sent.at(-1).p.get("sha256")], ["/services", "a".repeat(64)]);
let text = sheet().textContent;
for (const part of ["www.corp.test:443", "Shop", "https://www.corp.test/", "200 OK", "http://www.corp.test:443/", "400 Bad request", "192.0.2.1", "AWS, eu-1", "nginx 1.24", "Web server", "Serves websites.", "Shelfware", "Payments", "The name contains “shop”", "Public site",
  "On this address", "openssh", "1 open issue", "Exposed .git", "No DMARC", "Verified as yours", "Berlin", "Points at an address nobody holds", "Only shows a parking page.", ":8443", "Admin", "Found through", "First seen",
  "20 days left", "Read 9 days ago", "IssuerExample CA", "n9.corp.test2 more", "20 more names weren't kept", "AcceptsTLS 1.0, TLS 1.3", "Alias ofshop.cdn.test→ edge.cdn.test", "Sends you on to /login", "nginx/1.24", "The same certificate on[2001:db8::7]:8080"])
  assert.ok(text.includes(part), `"${part}" is not in ${text}`);
assert.ok(!text.includes("Zone transfer") && !/[Hh]istory|signed by itself|Other(?! ports)/.test(text), text);
assert.equal(sheet().querySelector("img").getAttribute("src"), "/shop.jpeg");
assert.ok(!sheet().querySelectorAll("a").some((a) => a.textContent.includes("login"))); // a server's text, not a link
await press("dialog .row", "[2001:db8::7]:8080", document.body); // the certificate they share
assert.ok(sheet().querySelector("h2").textContent === "[2001:db8::7]:8080");
await close();
await press("[data-row]", "www.corp.test:443");
await press("dialog button", "50No DMARC", document.body);
assert.deepEqual([opened, sheet()], [["i2"], null]);

// The other port of the host. Nobody saw a website there, which is not the same as none.
await press("[data-row]", "www.corp.test:443");
await press("dialog .row", "50:8443", document.body);
assert.equal(sent.at(-1).path, "/services/www.corp.test/8443");
text = sheet().textContent;
assert.ok(text.includes("No website seen") && text.includes("Not known") && !text.includes("None recognised"), text);
assert.ok(text.includes("CertificateNot readCertificates are read on") && !text.includes("Alias") && !text.includes("Sends you on"), text);
assert.ok(!text.includes("On this address") && text.includes("No label fits."));
sheet().querySelector("button").focus();
await draw(); // a refresh replaces the row that was pressed
await close();
assert.ok(document.activeElement === find("[data-row]", "www.corp.test:443")); // back where one came from

// What the last look saw, and an older reading only as such
const reads = async (name) => {
  await press("[data-row]", name);
  const found = sheet().textContent;
  await close();
  return found;
};
assert.ok((await reads("plain.corp.test")).includes("Not encryptedThe last scan that looked here saw only plain http."));
assert.ok(/Not readThe last scan that looked here got no certificate\.Older reading, from [^:]*2025: that certificate ended on [^.]*2025\./.test(await reads("silent.corp.test")));
assert.ok(/Older reading, from [^:]*: that certificate ends on /.test(await reads("quiet.corp.test")));

// IPv6, a service that is gone by now, one whose host no scan at hand has, and an answer that fails
await press("[data-row]", "[2001:db8::7]:8080");
assert.equal(sent.at(-2).path, "/services/2001%3Adb8%3A%3A7/8080");
assert.ok(/CertificateEnded \d+ days agoEnded/.test(sheet().textContent) && sheet().textContent.includes("Signed by itself") && sheet().textContent.includes("Their order isn't known"), sheet().textContent);
assert.ok(sheet().querySelector("h2").textContent === "[2001:db8::7]:8080" && sheet().textContent.includes("NetworkNot known") && !sheet().textContent.includes("Found through"));
await close();
await press("[data-row]", "gone.corp.test:22");
assert.ok(sheet().textContent.includes("no longer in the list") && sheet().textContent.includes("nothing more is known"), sheet().textContent);
await close();
broken = true;
await press("[data-row]", "www.corp.test:443");
assert.ok(sheet().textContent.includes("The service is busy.") && sheet().textContent.includes("Verified as yours"));
broken = false;
await press("dialog button", "Try again", document.body);
assert.ok(sheet().textContent.includes("Shop"));

// "Not right" and Undo, for all ports of the host. The label keeps its place, and the focus stays.
const listed = () => sheet().querySelectorAll(".labels li").map((li) => [li.textContent.includes("hidden for all ports of the host"), li.querySelector("button")?.textContent]);
assert.deepEqual(listed(), [[false, "Not right"], [true, "Undo"]]);
await press(".labels button", "Undo", sheet());
assert.deepEqual([sent.at(-1).body, refreshed, listed()], [{ hosts: [WWW], show: ["public-site"] }, 1, [[false, "Not right"], [false, "Not right"]]]);
assert.ok(document.activeElement === sheet().querySelectorAll(".labels button")[1]);
await press(".labels button", "Not right", sheet());
assert.deepEqual([sent.at(-1).body, refreshed, listed()], [{ hosts: [WWW], hide: ["payments"] }, 2, [[true, "Undo"], [false, "Not right"]]]);
refreshed = 0;

// A tag is saved at once, and the list hears of it
sheet().querySelector(".tags input").value = "PCI";
sheet().querySelector(".tags").fire("submit");
await settle();
assert.deepEqual([sent.at(-1).body, refreshed], [{ hosts: [WWW], tags: ["Berlin", "PCI"] }, 1]);
await close();
await start("viewer");
await press("[data-row]", "www.corp.test:443");
assert.ok(sheet().textContent.includes("Berlin") && !sheet().querySelector("form") && !find("button", "Not ours", sheet()));
assert.deepEqual(listed(), [[false, undefined], [true, undefined]]);
await close();

// ---- the pictures ----

await start();
await draw(screenshotsView);
assert.equal(sent.at(-1).p.get("picture"), "yes");
assert.equal(main.querySelector("h1").textContent, "1 screenshot");
assert.deepEqual(main.querySelectorAll(".parts a").map((a) => [a.textContent, a.getAttribute("aria-current")]), [["Inventory", null], ["Screenshots", "page"], ["Companies", null], ["Coverage", null]]);
await press(".grid button", "70www.corp.test:443");
assert.ok(sheet().textContent.includes("Exposed .git"));
await close();
change({ q: "2001" });
await draw(screenshotsView);
assert.ok(main.textContent.includes("No picture fits"));
// What was filtered is no answer about all of them: not while they are read, and not after an error
const claims = () => [/\d+ screenshot|No scan has taken/.test(main.textContent), main.querySelectorAll(".grid button").length];
for (const q of ["2001", "www"]) {
  change({ q });
  await draw(screenshotsView);
  hold = [];
  await press("button", "Show all pictures");
  assert.deepEqual([keep.q, claims(), main.textContent.includes("Reading the pictures")], ["", [false, 0], true]);
  assert.ok(document.activeElement === main.querySelector('[aria-current="page"]')); // the button is gone
  broken = true;
  hold.forEach((go) => go());
  hold = null;
  await settle();
  assert.deepEqual([claims(), main.textContent.includes("The service is busy.")], [[false, 0], true]);
  await press("button", "Try again");
  assert.ok(document.activeElement === find("button", "Try again"));
  broken = false;
  await press("button", "Try again");
  assert.deepEqual([claims(), main.querySelector("h1").textContent], [[true, 1], "1 screenshot"]);
  assert.ok(document.activeElement === main.querySelector(".grid button"));
}
broken = true;
enter("acme", "analyst");
await draw(screenshotsView);
assert.ok(main.textContent.includes("The service is busy."));
broken = false;
await press("button", "Try again");
assert.equal(main.querySelectorAll(".grid button").length, 1);

process.exit(); // without waiting until the last toast is gone
