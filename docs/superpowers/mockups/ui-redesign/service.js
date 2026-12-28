// One service in the drawer, the wall of screenshots, and what changed from scan to scan.
// What you mark or label here lives until you reload, like everything else in this prototype.
{
const boxEl = document.getElementById("box"), G = { size: "m", only: "all" }, H = { only: "all" };
const D = DATA, LAST = D.scans.length - 1, NOW = new Date(D.now), DAY = 864e5;
const wrong = new Map(); // service id -> automatic labels a person rejected
let at = null, opener = null, trail = [], source = false, dirty = false;

const e = (s) => APP.e(s), n = (...a) => APP.n(...a), day = (k) => APP.day(D.scans[k].at), get = (id) => SERVICES.find((s) => s.id === id);
const wbr = (s) => e(s).replace(/[./]|:(?=\d)|@/g, (c) => `${c}<wbr>`);
const name = (s) => `${wbr(s.host)}<span class="soft">:${s.port}</span>`;
const web = (s) => s.scheme === "http" || s.scheme === "https";
const partial = (k) => Object.keys(D.scans[k].failed || {}).length > 0; // a source failed, so a missing service may just be unseen
const visual = (s) => s.shot && D.visual.find((v) => v.host === s.host && v.after === s.shot);
const SPEAKS = { ssh: "Remote login (SSH)", smtp: "Mail (SMTP)", dns: "Name server (DNS)", mqtt: "Device messages (MQTT)", tcp: "Open, but we don’t know what it speaks" };
const STATUS = { 200: "The page loads", 204: "Works, but sends no page", 301: "Moved for good", 302: "Sends you elsewhere", 303: "Sends you elsewhere", 307: "Sends you elsewhere", 308: "Moved for good", 400: "Rejects our request", 401: "Asks who you are", 403: "Refuses visitors", 404: "Nothing at this address", 429: "Too many requests", 500: "Broken inside", 502: "Server behind it doesn’t answer", 503: "Out of service", 504: "Server behind it is too slow" };
const says = (c) => STATUS[c] || (c >= 500 ? "Broken inside" : c >= 400 ? "Refused" : c >= 300 ? "Sends you elsewhere" : "Works");
const country = (c) => { try { return new Intl.DisplayNames(["en"], { type: "region" }).of(c); } catch { return c; } };
const mono = (t) => (TECH[t]?.icon ? `<span class="svc-ic" aria-hidden="true">${TECH[t].icon}</span>` : `<span class="svc-ic svc-mono" aria-hidden="true">${e(t[0]?.toUpperCase())}</span>`);
const swap = (v, cls = "") => `<div class="slide ${cls}" style="--at:50%"><img src="shots/${v.after}" alt="After"><img class="past" src="shots/${v.before}" alt="Before"><span style="left:8px">Before</span><span style="right:8px">After</span><input type="range" min="0" max="100" value="50" aria-label="Compare before and after"></div>`;
const flag = (v) => ({ "defaced?": '<b class="hot">Possibly defaced</b>', "new-login": '<b class="pink">New login page</b>' }[v.kind] || '<b class="pink">Looks different</b>');

// ---- where a fact comes from ----
const FROM = { stored: "Stored today", seen: "The scan sees it, we drop or merge it", new: "Needs new work" };
const origin = (key, made, s) => { if (!source) return ""; const r = READY[key] || { state: "new", note: "Nobody has checked this one yet" }; return `<span class="svc-src ${r.state}"><i></i><span><b>${FROM[r.state] || e(r.state)}</b>${r.note ? ` ${e(r.note)}` : ""}${made && s.made.includes(made) ? '<em>This value is invented for the mockup.</em>' : ""}</span></span>`; };
const fact = (s, label, html, key, made) => `<div><dt>${label}</dt><dd>${html}${key ? origin(key, made, s) : ""}</dd></div>`;
const none = (t) => `<span class="soft">${t}</span>`;
const go = (field, value, html, hint = "Show every service with this") => `<button class="link" data-svc="filter:${field}:${e(value)}" title="${hint}">${html}</button>`;

// ---- scans as a row of cells ----
const covers = (v) => (/^Covers /.test(v || "") ? v.slice(7).split(", ") : null);
const edits = (s) => {
  const v = visual(s), list = s.changes.map((c) => {
    if (c.field === "shot") return { ...c, text: v && c.scan === LAST ? v.text : "The page looks different", visual: { kind: "changed", ...(c.scan === LAST && v), before: c.from, after: c.to } };
    if (c.field === "favicon") return { ...c, text: /^none$/i.test(c.to) ? "is gone" : /^none$/i.test(c.from) ? "is new" : "is a different one now" };
    if (c.field !== "tls") return c;
    const a = covers(c.from), b = covers(c.to); if (!a || !b) { const until = /^Expires (.+)/.exec(c.to)?.[1]; return until && /^Expires/.test(c.from) ? { ...c, routine: true, text: `renewed, now runs until ${APP.day(until + "T12:00", 1)}` } : c; }
    const more = b.filter((x) => !a.includes(x)), less = a.filter((x) => !b.includes(x));
    return { ...c, text: [more.length && `now also covers ${more.join(", ")}`, less.length && `no longer covers ${less.join(", ")}`].filter(Boolean).join(", and ") };
  });
  if (v && !list.some((c) => c.scan === LAST && c.visual)) list.push({ scan: LAST, field: "shot", text: v.text, visual: v });
  return list;
};
const news = (s) => edits(s).filter((c) => !c.routine);
const cells = (s) => D.scans.map((_, k) => { const on = s.seen.includes(k), first = on && k === s.seen[0] && k > 0, edit = news(s).filter((c) => c.scan === k).length, known = k > s.seen[0];
  return `<i class="${on ? "on" : known && partial(k) ? "blind" : "off"} ${first ? "first" : ""} ${edit ? "edit" : ""}" title="${day(k)}: ${on ? (first ? "first seen" : "answered") : known ? (partial(k) ? "not seen, but this scan had a blind spot" : "no answer") : "not there yet"}${edit ? `, ${n(edit, "change")}` : ""}"></i>`; }).join("");
const spoken = (s) => `Answered in ${s.seen.length} of ${D.scans.length} scans`;

const FIELD = { title: "Title", status: "Status", server: "Server", tech: "Software", version: "Version", tls: "Certificate", tlsExpires: "Certificate", certificate: "Certificate", shot: "Picture", picture: "Picture", screenshot: "Picture", ip: "Address", asn: "Network", cname: "Alias", favicon: "Favicon", redirects: "Redirect" };
const plain = (v) => (v === null || v === undefined || v === "" ? "nothing" : typeof v === "object" ? JSON.stringify(v) : /^\d{4}-\d\d-\d\dT/.test(v) ? APP.day(v, 1) : String(v).replace(/\d{4}-\d\d-\d\d/, (d) => APP.day(d + "T12:00", 1)));
const change = (c) => `<b>${FIELD[c.field] || e(c.field)}</b> ${c.text ? wbr(c.text) : c.from === undefined && c.to === undefined ? "changed" : `<span class="soft">${wbr(plain(c.from))}</span> <span aria-label="became">→</span> ${wbr(plain(c.to))}`}`;
// what happened to one service, scan by scan
const story = (s) => D.scans.flatMap((_, k) => {
  const was = k && s.seen.includes(k - 1), is = s.seen.includes(k), out = [];
  if (is && !was && k) out.push({ k, s, kind: "came", back: s.seen[0] < k, html: s.seen[0] < k ? "Answers again" : "New" });
  if (was && !is) out.push({ k, s, kind: "went", html: "No longer answers" });
  // everything that changed at once is one event, unless only a certificate was renewed
  const all = edits(s).filter((c) => c.scan === k);
  return all.length ? [...out, { k, s, kind: "changed", html: all.map((c) => `<span class="svc-line">${change(c)}</span>`).join(""), visual: all.find((c) => c.visual)?.visual, routine: all.every((c) => c.routine) }] : out;
});

// ---- the drawer ----
const twin = (s) => (s.tls ? [s.tls.issuer, s.tls.expires, s.tls.names.join()].join("|") : null);
const kin = (s, why) => `<button class="svc-row" data-svc="jump:${e(s.id)}">${s.score ? APP.score(s.score) : '<span class="svc-nil" title="Nothing open">0</span>'}<span class="grow"><span class="host">${name(s)}</span><span class="soft">${e(s.title || SPEAKS[s.scheme] || "No title")}</span><span class="svc-why">${why}</span></span>${APP.icon("next")}</button>`;
const fold = (l) => l.slice(0, 5).join("") + (l.length > 5 ? `<details><summary class="link">${l.length - 5} more</summary>${l.slice(5).join("")}</details>` : "");
const range = () => { let l = []; if (APP.S.tab.assets === "pictures") l = shown().flatMap(([, , g]) => g); else if (INV.list) l = INV.list() || []; return l.some((s) => s.id === at) ? l : SERVICES; };

function picture(s) {
  const v = visual(s);
  if (v) return `<div class="svc-pic">${swap(v)}<p class="row">${flag(v)}<span class="grow">${e(v.text)}</span><button class="link" data-svc="full:${e(s.id)}">Larger</button></p>${origin("screenshot", "shot", s)}</div>`;
  if (s.shot) return `<div class="svc-pic"><button data-svc="full:${e(s.id)}" aria-label="Show the screenshot in full size"><img class="shot" src="shots/${e(s.shot)}" alt="Screenshot: ${e(s.title || "page without a title")}"><span>Full size</span></button>${origin("screenshot", "shot", s)}</div>`;
  return `<p class="svc-nopic">${web(s) ? why(s) : "Not a website, so there is no picture."}${web(s) ? origin("screenshot", "shot", s) : origin("scheme", "scheme", s)}</p>`;
}
const why = (s) => (s.status >= 400 ? `Answered with ${s.status}, so no picture was taken.` : s.status ? "The page answered, but no picture was saved." : "The port is open, but no page came back.");

function cert(s) {
  if (!s.tls) return `<p class="soft">${s.scheme === "http" ? "None. Visits to this port aren’t encrypted." : "None on record for this port."}</p>${origin("tlsExpires", "tls", s)}`;
  const t = s.tls, left = Math.floor((new Date(t.expires) - NOW) / DAY), start = t.issued || t.from || t.starts, tone = left < 0 ? "hot" : left < 30 ? "warn" : "";
  const share = start ? (NOW - new Date(start)) / (new Date(t.expires) - new Date(start)) : 1 - left / 90, bar = Math.max(0, Math.min(1, share)) * 100;
  const names = t.names.map((x) => { const hit = SERVICES.find((o) => o.host === x && o.id !== s.id && o.port === s.port) || SERVICES.find((o) => o.host === x && o.id !== s.id), kids = x.startsWith("*.") && new Set(SERVICES.filter((o) => o.host.endsWith(x.slice(1))).map((o) => o.host)).size; return `<li class="host">${hit && x !== s.host ? `<button class="link" data-svc="jump:${e(hit.id)}">${wbr(x)}</button>` : wbr(x)}${x === s.host ? ' <span class="soft">this host</span>' : kids ? ` <span class="soft">covers ${n(kids, "host")} here</span>` : ""}</li>`; });
  return "<dl>" + fact(s, "Runs out", `<b class="${tone}">${left < 0 ? `Ran out ${n(-left, "day")} ago` : left === 0 ? "Today" : `In ${n(left, "day")}`}</b> <span class="soft">on ${APP.day(t.expires, 1)}</span>${start || left <= 90 ? `<div class="svc-bar ${tone}"><i style="width:${bar}%"></i></div><span class="svc-ends"><span>${start ? `Issued ${APP.day(start, 1)}` : "90 days before"}</span><span>End</span></span>` : ""}`, "tlsExpires", "tls") +
    fact(s, "Issued by", t.issuer ? `${go("issuer", t.issuer, e(t.issuer))}${t.selfSigned ? ' <span class="warn">Signed by itself, so browsers warn</span>' : ""}` : none("Not known"), "tlsIssuer", "tls") +
    fact(s, "Valid for", names.length ? `<ul>${names.slice(0, 6).join("")}</ul>${names.length > 6 ? `<details><summary class="link">${names.length - 6} more names</summary><ul>${names.slice(6).join("")}</ul></details>` : ""}${t.names.some((x) => x === s.host || (x.startsWith("*.") && s.host.endsWith(x.slice(1)) && s.host.split(".").length === x.split(".").length)) ? "" : '<p class="warn">Not for this host, so browsers warn</p>'}` : none("No names in it"), "tlsNames", "tls") + "</dl>";
}

function draw(keep) {
  const s = get(at), list = range(), k = list.findIndex((x) => x.id === at), host = APP.byHost[s.host] || {}, F = (...a) => fact(s, ...a), no = wrong.get(s.id) || [];
  const its = s.issues.map((id) => APP.byId[id]).filter(Boolean).sort((a, b) => b.score - a.score), other = SERVICES.filter((x) => x.id !== s.id), same = other.filter((x) => x.host === s.host), away = other.filter((x) => x.host !== s.host);
  const face = s.favicon ? away.filter((x) => x.favicon?.hash === s.favicon.hash) : [], cer = s.tls ? away.filter((x) => twin(x) === twin(s)) : [], named = s.tls ? away.filter((x) => !cer.includes(x) && web(x) && (s.tls.names.includes(x.host) || x.tls?.names.includes(s.host))) : [], addr = away.filter((x) => x.ip.some((i) => s.ip.includes(i)));
  const and = new Intl.ListFormat("en"), ties = other.map((x) => { const w = [cer.includes(x) && "certificate", face.includes(x) && "favicon", addr.includes(x) && "address"].filter(Boolean); return [x, same.includes(x) ? "Same host, other port" : [w.length && `Same ${and.format(w)}`, named.includes(x) && "Named together in a certificate"].filter(Boolean).join(". "), same.includes(x) ? 9 : w.length * 2 + named.includes(x)]; }).filter((x) => x[1]).sort((a, b) => b[2] - a[2] || b[0].score - a[0].score);
  const last = Math.max(...s.seen), lost = last < LAST, events = story(s).reverse(), back = trail.length && get(trail.at(-1));
  const label = (l) => `<li>${go("label", l.name, e(l.name), "Show every service with this label")}<span class="soft grow">${e(l.why)}</span><button class="svc-x" data-svc="wrong:${e(l.name)}">Not right</button></li>`;
  const age = source && (() => { const f = [...new Set(["screenshot", "title", "priority", "labels", "personLabels", "ip", "asn", "country", "cname", "domain", "cloud", "mine", "favicon", "firstSeen", "lastSeen", "history", ...(web(s) ? ["url", "status", "redirects", "server"] : ["scheme"]), "tlsExpires", "tlsIssuer", "tlsNames", "tech", "techCategory"])].map((x) => READY[x]?.state || "new"), c = (x) => f.filter((y) => y === x).length; return `<div class="svc-sum"><span class="svc-src stored"><i></i><b>${c("stored")}</b> stored today</span><span class="svc-src seen"><i></i><b>${c("seen")}</b> seen by BBOT, but dropped</span><span class="svc-src new"><i></i><b>${c("new")}</b> need new work</span>${s.made.length ? `<em>${n(s.made.length, "kind")} of value here ${s.made.length === 1 ? "is" : "are"} invented for this mockup. Each one is marked.</em>` : ""}</div>`; })();
  const html = `<nav class="svc-nav"><button data-svc="step:-1" aria-label="Previous service (k)">${APP.icon("back")}</button><button data-svc="step:1" aria-label="Next service (j)">${APP.icon("next")}</button><span class="soft num opt">${k + 1} of ${list.length}</span><span class="grow"></span><button class="svc-switch" role="switch" aria-checked="${source}" data-svc="source"><i></i>Where this comes from</button><button data-svc="close" aria-label="Close">${APP.icon("close")}</button></nav>
  <div class="svc-body">${back ? `<button class="link svc-back" data-svc="return">Back to ${wbr(back.host)}:${back.port}</button>` : ""}
  <header>${s.favicon?.icon ? `<span class="svc-fav" aria-hidden="true">${s.favicon.icon}</span>` : ""}<div><h2 class="host" id="svc-name" tabindex="-1">${name(s)}</h2><p class="soft">${e(s.title) || (web(s) ? "This page has no title" : SPEAKS[s.scheme] || "")}${s.isNew ? ' <b class="pink">New</b>' : ""}</p>${origin("title", "title", s)}</div></header>
  ${lost ? `<p class="svc-lost">Last seen on ${day(last)}. ${partial(last + 1) ? `The scan of ${day(last + 1)} had a blind spot, so it may still be there.` : "It didn’t answer after that."}</p>` : ""}${age || ""}
  ${picture(s)}
  <section><h3>${its.length ? n(its.length, "open issue") : "Nothing open here"}</h3>${its.map((i) => `<button class="svc-row" data-open="${i.id}">${APP.score(i.score)}<span class="grow"><b>${e(i.title)}</b><span class="soft host">${wbr(i.place || i.host)}</span></span><span class="svc-due">${APP.due(i)}</span></button>`).join("")}${its.length ? origin("priority") : ""}${APP.shut[s.host] ? `<p class="warn svc-shut">Could be shut down. ${e(APP.shut[s.host])}</p>` : ""}</section>
  ${web(s) ? `<section><h3>Web</h3><dl>${F("Address", s.url ? `<span class="host svc-url">${wbr(s.url)}</span>` : none("Not on record"), "url", "url") + F("Answer", s.status ? `${go("status", s.status, s.status)} <b>${says(s.status)}</b>` : none("No page came back"), "status", "status") + F("Redirects", s.redirects.length ? `<ol class="svc-chain">${s.redirects.map((r) => `<li><span class="num soft">${r.status}</span> to <span class="host">${wbr(r.to)}</span></li>`).join("")}${s.status ? `<li><span class="num soft">${s.status}</span> ${says(s.status).toLowerCase()}</li>` : ""}</ol>` : none("None, it answers right here"), "redirects", "redirects") + F("Server", s.server ? e(s.server) : none("Doesn’t say"), "server", "server") + F("Favicon", s.favicon ? `<span class="row" style="gap:8px">${s.favicon.icon ? `<span class="svc-ic">${s.favicon.icon}</span>` : ""}${face.length ? go("favicon", s.favicon.hash, `Shared with ${n(face.length, "other service")}`) : "Only used here"}<span class="soft num">${e(s.favicon.hash)}</span></span>` : none("None on record"), "favicon", "favicon")}</dl></section>` : ""}
  <section><h3>Network</h3><dl>${F("IP address", s.ip.length ? s.ip.map((i) => go("ip", i, e(i))).join(", ") : none("No address"), "ip", "ip") + F("Network", s.asn ? go("asn", s.asn.n, `${e(s.asn.name)}`) + ` <span class="soft num">${e(s.asn.n)}</span>` : none("Not known"), "asn", "asn") + F("Country", s.country ? go("country", s.country, e(country(s.country))) : none("Not known"), "country", "country") + F("Alias", s.cname.length ? `<ol class="svc-chain">${s.cname.map((c) => `<li class="host">${wbr(c)}</li>`).join("")}${s.ip[0] ? `<li class="host">${e(s.ip[0])}</li>` : ""}</ol>` : none("None, the name points straight at the address"), "cname", "cname") + F("Domain", go("domain", s.domain, wbr(s.domain)), "domain") + F("Cloud", s.cloud ? `<span class="${s.cloud[0] === "missing" ? "warn" : ""}">${e(s.cloud[1])}</span>` : none("Not compared"), "cloud", "cloud") + F("Is it yours?", `<b>${{ verified: "Yes, proven", confirmed: "Yes, somebody confirmed it", unsure: "Not sure yet", vendor: "Run by a supplier" }[s.mine] || e(s.mine || "Not checked")}</b>${host.why?.length ? ` <span class="soft">${host.why.map(e).join(". ")}</span>` : ""}`, "mine", "mine")}</dl></section>
  <section><h3>Certificate</h3>${cert(s)}</section>
  <section><h3>Technologies</h3>${s.tech.length ? `<ul class="svc-tech">${s.tech.map((t) => { const T = TECH[t.name] || {}, end = T.ends?.[t.version]; return `<li>${mono(t.name)}<span class="grow">${go("tech", t.name, e(T.name || t.name))} <span class="num">${e(t.version)}</span>${T.category ? `<span class="soft">${e(T.category)}</span>` : ""}${end ? `<span class="warn">Out of support since ${new Date(`${end}-15`).toLocaleDateString("en", { month: "long", year: "numeric" })}</span>` : ""}</span></li>`; }).join("")}</ul>` : `<p class="soft">None recognised</p>`}${origin("tech", "tech", s)}</section>
  <section><h3>Labels</h3><ul class="svc-labels">${s.labels.map(label).join("")}${no.map((l) => `<li class="off"><s>${e(l.name)}</s><span class="soft grow">You said this is wrong. It stays off until you reload.</span><button class="svc-x" data-svc="right:${e(l.name)}">Undo</button></li>`).join("")}${!s.labels.length && !no.length ? `<li class="soft">No automatic label fits.</li>` : ""}</ul>${origin("labels", "labels", s)}
   <div class="svc-tags"><h4>Your own labels</h4>${s.tags.map((t) => `<span class="svc-tag">${go("tag", t, e(t))}<button data-svc="untag:${e(t)}" aria-label="Remove label ${e(t)}">${APP.icon("close")}</button></span>`).join("")}<form data-svc-form="tag"><input class="text" name="tag" placeholder="New label" aria-label="New label" maxlength="40" autocomplete="off" list="svc-known"><datalist id="svc-known">${[...new Set(SERVICES.flatMap((x) => x.tags))].map((t) => `<option value="${e(t)}">`).join("")}</datalist><button class="btn">Add</button></form></div>${origin("personLabels", "tags", s)}</section>
  <section><h3>Connected services</h3>${ties.length ? `<div class="svc-kin">${fold(ties.map(([x, w]) => kin(x, w)))}</div>` : `<p class="soft">Nothing else shares its host, address, certificate or favicon.</p>`}</section>
  <section><h3>Timeline</h3><div class="svc-time" role="img" aria-label="${spoken(s)}">${cells(s)}${D.scans.map((_, x) => `<span class="${x === LAST ? "now" : ""}">${day(x)}</span>`).join("")}</div><ul class="svc-log">${events.map((x) => `<li><time>${day(x.k)}</time><span>${x.html}${x.kind === "went" && partial(x.k) ? '<span class="soft"> This scan had a blind spot, so it may still be there.</span>' : ""}</span></li>`).join("")}<li><time>${day(s.seen[0])}</time><span>${s.seen[0] ? "First seen" : "Already there in the first scan"}${events.length ? "" : `<span class="soft">, and nothing changed since</span>`}</span></li></ul>${origin("history", "changes", s)}</section>
  <section><h3>How it was found</h3>${host.route?.length ? `<ol class="way">${host.route.map(([l, v, m]) => `<li>${e(l)}<span class="host">${wbr(v)}${m && m !== "SEED" ? `, by ${e(m)}` : ""}</span></li>`).join("")}</ol>` : none("The way to this host isn’t on record")}</section></div>`;
  const fresh = !boxEl.open || !boxEl.classList.contains("svc");
  if (fresh) APP.box("drawer svc", html);
  else { const top = boxEl.scrollTop, had = document.activeElement?.dataset?.svc; boxEl.innerHTML = html; boxEl.scrollTop = keep ? top : 0; if (had) [...boxEl.querySelectorAll("[data-svc]")].find((x) => x.dataset.svc === had)?.focus({ preventScroll: true }); }
  boxEl.setAttribute("aria-labelledby", "svc-name");
  if (fresh || !boxEl.contains(document.activeElement) || document.activeElement === boxEl || !document.activeElement?.dataset?.svc || !keep && !/^step/.test(document.activeElement.dataset.svc)) boxEl.querySelector("#svc-name").focus({ preventScroll: true });
}
const step = (d) => { const l = range(), k = l.findIndex((s) => s.id === at); at = l[(k + d + l.length) % l.length].id; trail = []; draw(); };

function open(id) {
  if (!get(id)) return APP.toast(`${id} is no longer in the inventory`);
  if (!boxEl.open || !boxEl.classList.contains("svc")) { opener = { id, el: boxEl.contains(document.activeElement) ? null : document.activeElement, top: document.getElementById("page").scrollTop }; trail = []; }
  at = id; draw();
}
boxEl.addEventListener("close", () => {
  if (boxEl.open || !opener) return; // box() closes and opens again in one go
  boxEl.removeAttribute("aria-labelledby");
  const from = opener; opener = null; if (dirty) { dirty = false; APP.render(); }
  if (document.activeElement && document.activeElement !== document.body && document.activeElement.isConnected && document.activeElement.id !== "main") return;
  const el = from.el?.isConnected && from.el !== document.body ? from.el : [...document.querySelectorAll("#page [data-svc]")].find((x) => x.dataset.svc === `open:${from.id}`);
  if (el) { if (el.tabIndex < 0) el.tabIndex = -1; el.focus({ preventScroll: true }); }
  if (!el || document.activeElement !== el) document.getElementById("main").focus({ preventScroll: true });
});
// The frame leaves keys alone while a dialog is open, so the drawer listens for its own.
document.addEventListener("keydown", (ev) => {
  if (!boxEl.open || !boxEl.classList.contains("svc") || big.open || ev.metaKey || ev.ctrlKey || ev.altKey || /INPUT|SELECT|TEXTAREA/.test(ev.target.tagName)) return;
  const d = { j: 1, k: -1, ArrowRight: 1, ArrowLeft: -1 }[ev.key]; if (d) { ev.preventDefault(); step(d); }
});
document.addEventListener("submit", (ev) => {
  if (ev.target.dataset.svcForm !== "tag") return; ev.preventDefault();
  const s = get(at), t = ev.target.elements.tag.value.trim(); if (t && !s.tags.includes(t)) { s.tags.push(t); dirty = true; }
  draw(true); boxEl.querySelector("[name=tag]").focus({ preventScroll: true });
});

// ---- one picture, large, above everything ----
const big = document.createElement("dialog"); big.className = "svc-big"; document.body.append(big);
big.addEventListener("click", (ev) => { if (ev.target === big || ev.target.closest("[data-svc=small]")) { ev.stopPropagation(); big.close(); } });
function full(id) { const s = get(id), v = visual(s); big.innerHTML = `<div class="row"><b class="host grow">${name(s)}</b>${v ? flag(v) : ""}<button data-svc="small" aria-label="Close the picture">${APP.icon("close")}</button></div>${v ? swap(v) + `<p class="soft">${e(v.text)}</p>` : `<img src="shots/${e(s.shot)}" alt="Screenshot: ${e(s.title)}"><p class="soft">${e(s.title || "This page has no title")}</p>`}`; big.showModal(); }

// ---- screenshots ----
const LOGIN = /\b(sign[- ]?in|log[- ]?in|login|webmail|remote access|password)\b/i, STOCK = /welcome to nginx|apache2? .*default|test page|iis windows|is parked|parked|default (web )?page|coming soon/i;
const has = (s, re) => s.labels.some((l) => re.test(l.name));
const kindOf = (s) => (visual(s) ? "changed" : STOCK.test(s.title) || has(s, /empty page|default|parked/i) ? "stock" : s.status >= 400 || has(s, /error/i) ? "error" : LOGIN.test(s.title) || has(s, /^(sign-in|remote access)$/i) ? "login" : has(s, /^(internal tool|database)$/i) ? "tool" : has(s, /^test or old$/i) ? "test" : "rest");
const KIND = { changed: [`Look different since ${APP_day(LAST - 1)}`, "Drag across a picture to compare it with the scan before."], error: ["Error pages", "Broken or refused, but still open to everybody."], stock: ["Empty pages", "Default or parked. Nobody set these up, so they can often be shut down."], login: ["Login pages", "Every one of these is a door that somebody can try."], tool: ["Internal tools", "Made for staff, but anybody can reach them."], test: ["Test and old systems", "Easy to forget, and rarely kept up to date."], rest: ["Everything else", ""] };
function APP_day(k) { return new Date(D.scans[k].at).toLocaleDateString("en", { month: "short", day: "numeric" }); }
const groups = () => Object.keys(KIND).map((k) => [k, KIND[k], SERVICES.filter((s) => s.shot && kindOf(s) === k).sort((a, b) => b.score - a.score || a.host.localeCompare(b.host))]).filter(([, , l]) => l.length);
const shown = () => groups().filter(([k]) => G.only === "all" || G.only === k);
const code = (s) => (!s.status ? "No status" : s.status === 200 ? "200, loads" : `${s.status}, ${says(s.status).toLowerCase()}`);
const tile = (s) => `<button class="svc-tile" data-svc="open:${e(s.id)}"><span class="svc-frame"><img class="shot" loading="lazy" src="shots/${e(s.shot)}" alt="">${s.score ? APP.score(s.score) : ""}</span><b>${e(s.title) || '<span class="soft">No title</span>'}</b><span class="host soft">${name(s)}</span><span class="${s.status >= 400 ? "warn" : "soft"}">${code(s)}${s.isNew ? ' <span class="pink">New</span>' : ""}${s.seen.includes(LAST) ? "" : ' <span class="warn">Gone, last picture</span>'}</span></button>`;
const pair = (s) => { const v = visual(s); return `<div class="svc-pair">${swap(v)}<button data-svc="open:${e(s.id)}">${s.score ? APP.score(s.score) : ""}<span class="grow">${flag(v)}<b>${e(s.title) || "No title"}</b><span class="host soft">${name(s)}</span><span class="soft">${code(s)}</span></span></button></div>`; };
function gallery() {
  const all = groups(), pics = SERVICES.filter((s) => s.shot), bare = SERVICES.filter((s) => web(s) && !s.shot), rest = SERVICES.length - pics.length - bare.length;
  if (G.only !== "all" && !all.some(([k]) => k === G.only)) G.only = "all";
  const chip = (k, t, c) => `<button class="chip" data-svc="only:${k}" aria-pressed="${G.only === k}"><b class="num">${c}</b>${t}</button>`;
  return `<div class="tools"><div class="chips">${chip("all", "All", pics.length)}${all.map(([k, [t], l]) => chip(k, k === "changed" ? "Look different" : t, l.length)).join("")}</div><span class="grow"></span><div class="seg" role="group" aria-label="Size of the pictures">${[["s", "Small"], ["m", "Medium"], ["l", "Large"]].map(([v, t]) => `<button data-svc="size:${v}" aria-pressed="${G.size === v}">${t}</button>`).join("")}</div></div>` +
    shown().map(([k, [t, hint], l]) => `<section class="svc-group"><h2>${t} <span class="soft num">${l.length}</span></h2>${hint ? `<p class="soft">${hint}</p>` : ""}<div class="svc-wall ${k === "changed" ? "pairs" : G.size}">${l.map(k === "changed" ? pair : tile).join("")}</div></section>`).join("") +
    (G.only === "all" && bare.length ? `<section class="svc-group"><h2>Websites without a picture <span class="soft num">${bare.length}</span></h2><ul class="svc-bare">${bare.map((s) => `<li><button class="svc-row" data-svc="open:${e(s.id)}">${s.score ? APP.score(s.score) : '<span class="svc-nil" title="Nothing open">0</span>'}<span class="grow"><span class="host">${name(s)}</span><span class="soft">${why(s)}</span></span>${APP.icon("next")}</button></li>`).join("")}</ul>${rest ? `<p class="soft">${n(rest, "more service")} ${rest === 1 ? "isn’t a website" : "aren’t websites"}, such as mail and name servers.</p>` : ""}</section>` : "");
}

// ---- history ----
const TYPES = { all: "Everything", came: "Came", went: "Went", changed: "Changed" };
function history() {
  const every = SERVICES.flatMap(story), all = every.filter((x) => !x.routine), of = (k) => (k === "all" ? all : all.filter((x) => x.kind === k)), show = of(H.only), moved = [...new Set(show.map((x) => x.s))], steady = SERVICES.filter((s) => !all.some((x) => x.s === s)), always = steady.filter((s) => s.seen.length === D.scans.length);
  const lastOf = (s) => Math.max(...s.seen), place = (s) => (lastOf(s) < LAST ? [0, -lastOf(s)] : s.seen[0] ? [1, -s.seen[0]] : s.seen.length < D.scans.length ? [2, 0] : [3, -Math.max(...story(s).filter((x) => !x.routine).map((x) => x.k))]);
  moved.sort((a, b) => { const x = place(a), y = place(b); return x[0] - y[0] || x[1] - y[1] || b.score - a.score; });
  const word = (s) => { const c = story(s).filter((x) => x.kind === "changed" && !x.routine).length; return lastOf(s) < LAST ? `<b>${partial(lastOf(s) + 1) ? "Not seen" : "Gone"} ${lastOf(s) + 1 === LAST ? "on" : "since"} ${day(lastOf(s) + 1)}</b>` : s.seen[0] ? `<b class="pink">New on ${day(s.seen[0])}</b>` : s.seen.length < D.scans.length ? "<b>Came back</b>" : `<span class="soft">${c > 1 ? `Changed ${c} times` : "Changed once"}</span>`; };
  const line = (s, w) => `<li><button class="host" data-svc="open:${e(s.id)}">${name(s)}</button><span class="svc-cells" role="img" aria-label="${spoken(s)}">${cells(s)}</span><span class="svc-word">${w}</span></li>`;
  const chip = (k) => `<button class="chip" data-svc="kind:${k}" aria-pressed="${H.only === k}"><b class="num">${of(k).length}</b>${TYPES[k]}</button>`;
  const heads = `<li class="svc-heads"><span></span><span class="svc-cells">${D.scans.map((_, k) => `<button data-svc="scan:${k}" title="Go to this scan">${day(k)}${partial(k) ? '<span class="warn" title="Blind spot">!</span>' : ""}</button>`).join("")}</span><span></span></li>`;
  const item = (x) => `<li><span class="svc-kind ${x.kind}">${x.kind === "came" ? (x.back ? "Back" : "New") : x.kind === "went" ? "Went" : "Changed"}</span><span class="grow"><button class="host link" data-svc="open:${e(x.s.id)}">${name(x.s)}</button><span>${x.kind === "changed" ? x.html : `<span class="soft">${e(x.s.title || SPEAKS[x.s.scheme] || "No title")}</span>`}</span></span>${x.visual ? `<button class="svc-thumbs" data-svc="full:${e(x.s.id)}" aria-label="Compare before and after"><img src="shots/${e(x.visual.before)}" alt="Before"><img src="shots/${e(x.visual.after)}" alt="After"></button>` : x.kind === "came" && x.s.score ? APP.score(x.s.score) : ""}</li>`;
  const order = { came: 0, went: 1, changed: 2 };
  const scan = (k) => { const calm = /all|changed/.test(H.only) ? every.filter((x) => x.routine && x.k === k) : [], l = show.filter((x) => x.k === k).sort((a, b) => order[a.kind] - order[b.kind] || b.s.score - a.s.score), c = (t) => l.filter((x) => x.kind === t).length, failed = Object.keys(D.scans[k].failed || {});
    const sum = k ? ["came", "went", "changed"].filter(c).map((t) => `${c(t)} ${t}`).join(", ") || (H.only === "all" ? "Nothing came or went, and no page changed" : "None") : `The first scan. ${SERVICES.filter((s) => s.seen.includes(0)).length} of these services answered`;
    return `<section class="svc-scan" id="svc-scan-${k}" tabindex="-1"><header><h2>${day(k)}</h2><p class="soft">${sum}</p></header><div>${failed.length ? `<p class="svc-blind"><b>This scan had a blind spot.</b> ${failed.map(e).join(" and ")} gave no answer${c("went") ? ", so what went may only be unseen" : ", so it may have missed hosts"}.</p>` : ""}${l.length ? `<ul>${l.map(item).join("")}</ul>` : ""}${calm.length ? `<details><summary class="soft">${n(calm.length, "certificate")} renewed, nothing else about ${calm.length === 1 ? "it" : "them"} changed</summary><ul>${calm.map(item).join("")}</ul></details>` : ""}</div></section>`; };
  return `<div class="tools"><div class="chips">${Object.keys(TYPES).map(chip).join("")}</div></div>
  <div class="svc-grid"><ul>${heads}${moved.map((s) => line(s, word(s))).join("") || `<li class="soft">Nothing of this kind in ${D.scans.length} scans.</li>`}</ul>
  ${steady.length && H.only === "all" ? `<details><summary><b>${always.length} were there in every scan</b> <span class="soft">${every.some((x) => x.routine) ? "with nothing new but renewed certificates" : "and nothing about them changed"}</span></summary><ul>${steady.map((s) => line(s, "")).join("")}</ul></details>` : ""}</div>
  <p class="svc-key soft"><span><i class="on"></i>Answered</span><span><i class="on first"></i>First seen</span><span><i class="on edit"></i>Something changed</span><span><i class="off"></i>No answer</span><span><i class="blind"></i>Not seen, in a scan with a blind spot</span></p>
  ${D.scans.map((_, k) => LAST - k).filter((k) => H.only === "all" || show.some((x) => x.k === k) || (H.only === "changed" && every.some((x) => x.routine && x.k === k))).map(scan).join("")}<p class="soft svc-foot">No scan asked the sources that need an API key, so hosts known only there are missing from all of them.</p>`;
}

// ---- events ----
const repaint = (v) => { APP.render(); [...document.querySelectorAll("#page [data-svc]")].find((x) => x.dataset.svc === v)?.focus({ preventScroll: true }); };
const ACT = {
  open, full, step: (d) => step(+d), close: () => boxEl.close(), source() { source = !source; draw(true); },
  jump(id) { trail.push(at); at = id; draw(); }, return() { at = trail.pop(); draw(); },
  filter(v) { const k = v.indexOf(":"), field = v.slice(0, k), value = v.slice(k + 1); opener = null; dirty = false; boxEl.close(); if (!INV.filterBy) return APP.toast("The list can’t filter yet"); APP.S.tab.assets = "list"; if (APP.S.view !== "assets") location.hash = "assets"; INV.filterBy(field, value); if (!document.activeElement || document.activeElement === document.body) document.getElementById("main").focus({ preventScroll: true }); },
  wrong(name) { const s = get(at), l = s.labels.find((x) => x.name === name); s.labels = s.labels.filter((x) => x !== l); wrong.set(at, [...(wrong.get(at) || []), l]); dirty = true; draw(true); [...boxEl.querySelectorAll("[data-svc]")].find((x) => x.dataset.svc === `right:${name}`)?.focus({ preventScroll: true }); },
  right(name) { const s = get(at), l = wrong.get(at).find((x) => x.name === name); wrong.set(at, wrong.get(at).filter((x) => x !== l)); s.labels = [...s.labels, l]; dirty = true; draw(true); [...boxEl.querySelectorAll("[data-svc]")].find((x) => x.dataset.svc === `wrong:${name}`)?.focus({ preventScroll: true }); },
  untag(t) { const s = get(at); s.tags = s.tags.filter((x) => x !== t); dirty = true; draw(true); boxEl.querySelector("[name=tag]").focus({ preventScroll: true }); },
  size(v) { G.size = v; repaint(`size:${v}`); }, only(v) { G.only = v; repaint(`only:${v}`); }, kind(v) { H.only = v; repaint(`kind:${v}`); },
  scan(k) { const el = document.getElementById(`svc-scan-${k}`); if (!el) return APP.toast(`Nothing of this kind on ${day(+k)}`); el.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" }); el.focus({ preventScroll: true }); },
};
window.SVC = {
  open, gallery, history,
  galleryTitle: () => `${SERVICES.filter((s) => s.shot).length} pages, ${SERVICES.filter(visual).length} look different`,
  historyTitle: () => { const all = SERVICES.flatMap(story).filter((x) => !x.routine), c = (k) => all.filter((x) => x.kind === k).length; return `${c("came")} came and ${c("went")} went since ${day(0)}`; },
  click(ev) { const t = ev.target.closest("[data-svc],[data-open],[data-do],[data-host],[data-inv],summary,input,a"), v = t?.dataset.svc; if (!v) return false; const k = v.indexOf(":"), act = ACT[k < 0 ? v : v.slice(0, k)]; if (!act) return false; act(k < 0 ? undefined : v.slice(k + 1)); return true; },
  input: () => false, key: () => false,
};
}
