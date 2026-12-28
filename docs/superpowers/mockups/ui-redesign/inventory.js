// Assets > Inventory: one row per service. Filters, groups, sorting, choosing and export all happen
// here in the browser, on SERVICES (services.js). Everything lives until you reload.
window.INV = (() => {
const DAY = 864e5, NONE = "", A = () => window.APP, e = (s) => A().e(s), one = (s) => document.querySelector(s);
const st = { q: "", on: new Map(), time: "any", group: "none", sort: "priority", way: -1, page: 0, size: 25, open: new Set(), picked: new Set(), menu: null, last: null };

// ---- words ----
const LOGIN = /log.?in|sign.?in|^auth/i;
const HTTP = { 200: "OK", 201: "Created", 204: "No content", 301: "Moved", 302: "Found", 303: "See other", 304: "Not changed", 307: "Moved for now", 308: "Moved", 400: "Bad request", 401: "Sign-in needed", 403: "Forbidden", 404: "Not found", 405: "Method not allowed", 410: "Gone", 418: "Teapot", 429: "Too many requests", 500: "Server error", 501: "Not supported", 502: "Bad gateway", 503: "Unavailable", 504: "Gateway timeout" };
const KIND = { ssh: "SSH", smtp: "Mail", dns: "DNS", mqtt: "MQTT", tcp: "Open port", ftp: "FTP", http: "HTTP", https: "HTTPS" };
const statusText = (k) => (k ? `${k} ${HTTP[k] || { 2: "OK", 3: "Moved", 4: "Refused", 5: "Server error" }[String(k)[0]] || ""}`.trim() : "No website");
const place = (c) => { try { return new Intl.DisplayNames(["en"], { type: "region" }).of(c); } catch { return c; } };
const left = (s) => (s.tls?.expires ? Math.floor((new Date(s.tls.expires) - new Date(A().D.now)) / DAY) : null);
const cert = (s) => { const d = left(s); return d === null ? NONE : d < 0 ? "ended" : d <= 30 ? "soon" : "later"; };
const web = (s) => /^https?$/.test(s.scheme);
const cap = (t) => (t ? t[0].toUpperCase() + t.slice(1) : t);
const uniq = (a) => [...new Set(a)];
const ipKey = (ip) => (ip ? (ip.includes(":") ? "z" + ip : ip.split(".").map((x) => x.padStart(3, "0")).join(".")) : NONE);
const byAsn = (v) => SERVICES.find((s) => s.asn?.n === v)?.asn.name;
const issueNames = (s) => s.issues.map((i) => A().byId[i]?.title).filter(Boolean);

// ---- the facts one can filter and group by ----
// get: values of a service. also: more values that a link may ask for. text: the value in words. order: fixed order of values.
const F = {
  priority: { name: "Priority", get: (s) => [s.score ? A().level(s.score) : NONE], text: (v) => ({ critical: "Critical, 80 and up", high: "High, 60 to 79", medium: "Medium, 35 to 59", low: "Low, below 35" }[v]), none: "Nothing open", order: ["critical", "high", "medium", "low", NONE] },
  issue: { name: "Open issue", get: issueNames, none: "Nothing open" },
  status: { name: "Status", get: (s) => [s.status ? `${String(s.status)[0]}xx` : NONE], also: (s) => [String(s.status)], text: (v) => ({ "2xx": "2xx, works", "3xx": "3xx, sends you on", "4xx": "4xx, refused or not found", "5xx": "5xx, server error" }[v] || statusText(v)), none: "No website", order: ["2xx", "3xx", "4xx", "5xx", NONE] },
  label: { name: "Label", get: (s) => s.labels.map((l) => l.name), none: "No label" },
  tag: { name: "Your own label", get: (s) => s.tags, none: "No label of your own" },
  tech: { name: "Technology", get: (s) => uniq(s.tech.map((t) => t.name)), also: (s) => s.tech.map((t) => `${t.name} ${t.version}`), none: "No technology seen" },
  category: { name: "Technology type", get: (s) => uniq(s.tech.map((t) => TECH[t.name]?.category).filter(Boolean)), none: "No type known" },
  port: { name: "Port", get: (s) => [String(s.port)] },
  domain: { name: "Domain", get: (s) => [s.domain] },
  host: { name: "Host", get: (s) => [s.host] },
  ip: { name: "IP address", get: (s) => s.ip, none: "No address" },
  network: { name: "Network", get: (s) => (s.asn ? [s.asn.n] : []), also: (s) => [s.asn?.name], text: (v) => `${byAsn(v) || "Network"}, ${v}`, none: "Network unknown" },
  country: { name: "Country", get: (s) => (s.country ? [s.country] : []), text: place, none: "Country unknown" },
  cname: { name: "CNAME target", get: (s) => s.cname.slice(-1), also: (s) => s.cname, none: "No CNAME" },
  cert: { name: "Certificate", get: (s) => [cert(s), ...(s.tls?.selfSigned ? ["self"] : [])], text: (v) => ({ ended: "Has ended", soon: "Ends in 30 days", later: "Good for longer", self: "Self-signed" }[v]), none: "No certificate", order: ["ended", "soon", "later", "self", NONE] },
  issuer: { name: "Certificate issuer", get: (s) => (s.tls?.issuer ? [s.tls.issuer] : []), none: "No certificate" },
  favicon: { name: "Favicon", get: (s) => (s.favicon ? [String(s.favicon.hash)] : []), text: (v) => `Icon ${v}`, none: "No favicon" },
  cloud: { name: "In your cloud", get: (s) => [s.cloud?.[0] || NONE], text: (v) => ({ yours: "In your cloud", missing: "Not in your cloud", shared: "Behind shared addresses", unknown: "No cloud list to compare" }[v] || cap(v)), none: "Not compared" },
  mine: { name: "Yours or to confirm", get: (s) => [s.mine || NONE], text: (v) => ({ verified: "Yours, proven", confirmed: "Yours, a person said so", unsure: "To confirm", vendor: "Run by a vendor" }[v] || cap(v)), none: "Not known" },
  web: { name: "Website or not", get: (s) => [web(s) ? "yes" : "no"], text: (v) => ({ yes: "Website", no: "Not a website" }[v]) },
  title: { name: "Page title", get: (s) => (s.title ? [s.title] : []), none: "No page title" },
};
const ALIAS = { technology: "tech", technologies: "tech", techCategory: "category", labels: "label", tags: "tag", personLabels: "tag", asn: "network", net: "network", certificate: "cert", tls: "cert", tlsExpires: "cert", tlsIssuer: "issuer", ips: "ip", issues: "issue", score: "priority" };
const field = (k) => (F[k] ? k : ALIAS[k]);
const text = (k, v) => (v === NONE ? F[k].none || "None" : F[k].text?.(v) || v);
const values = (k, s) => { const v = F[k].get(s); return v.length ? v : [NONE]; };

const TIMES = { any: ["Any time", () => true], new: ["New since last scan", (s) => s.isNew], 7: ["First seen in 7 days"], 30: ["First seen in 30 days"], 90: ["First seen in 90 days"] };
const inTime = (k, s) => (TIMES[k][1] ? TIMES[k][1](s) : new Date(A().D.now) - new Date(s.first) <= k * DAY);
const QUICK = [["Exposed", "priority", ["critical", "high", "medium", "low"]], ["New", "time", ["new"]], ["Login pages", "label", null], ["Certificate ends soon", "cert", ["ended", "soon"]], ["Not in your cloud", "cloud", ["missing"]], ["Not a website", "web", ["no"]]];
const quickValues = ([, k, v]) => v || uniq(SERVICES.flatMap((s) => values(k, s)).filter((x) => LOGIN.test(x)));
const isQuick = (q) => (q[1] === "time" ? st.time === q[2][0] : sameSet(st.on.get(q[1]), quickValues(q)));
const sameSet = (a, b) => !!a && b.length > 0 && a.size === b.length && b.every((x) => a.has(x));

// ---- search: plain words, and forms such as port:443 ----
const cidr = (ip, net) => { const [base, bits] = net.split("/"), num = (x) => x.split(".").reduce((t, p) => t * 256 + +p, 0); if (!/^\d+(\.\d+){3}$/.test(base) || !/^\d+(\.\d+){3}$/.test(ip) || !(bits >= 0 && bits <= 32)) return false; const size = 2 ** (32 - bits); return Math.floor(num(ip) / size) === Math.floor(num(base) / size); };
const has = (list, v) => list.some((x) => String(x ?? "").toLowerCase().includes(v));
const FORMS = {
  port: (s, v) => String(s.port) === v, tech: (s, v) => has(s.tech.map((t) => `${t.name} ${t.version}`), v), status: (s, v) => (/^\dxx$/.test(v) ? String(s.status)[0] === v[0] && !!s.status : v === "none" ? !s.status : String(s.status ?? "") === v),
  label: (s, v) => has([...s.labels.map((l) => l.name), ...s.tags], v) || (LOGIN.test(v) && s.labels.some((l) => LOGIN.test(l.name))), ip: (s, v) => s.ip.some((x) => (v.includes("/") ? cidr(x, v) : x.startsWith(v))), network: (s, v) => has([s.asn?.n, s.asn?.name], v), country: (s, v) => !!s.country && (s.country.toLowerCase() === v || (v.length > 2 && has([place(s.country)], v))),
  cname: (s, v) => has(s.cname, v), issuer: (s, v) => has([s.tls?.issuer], v), host: (s, v) => has([s.host], v), title: (s, v) => has([s.title], v), domain: (s, v) => has([s.domain], v),
  cert: (s, v) => (v === "none" ? !s.tls : values("cert", s).includes(v)), cloud: (s, v) => values("cloud", s).includes(v),
};
const FORM_ALIAS = { technology: "tech", net: "network", asn: "network", certificate: "cert", tag: "label" };
const EXAMPLES = [["port:443", "One port"], ["tech:nginx", "A technology, a version works too"], ["status:4xx", "A kind of answer, or one like status:404"], ["label:login", "Automatic labels and your own"], ["ip:192.0.2.0/24", "A range of addresses"], ["cert:ended", "Also cert:soon and cert:self"], ["-tech:nginx", "A minus in front means: without"]];
const words = (q) => [...q.matchAll(/(-?)(?:([a-z]+):)?("[^"]*"?|\S+)/gi)].map(([all, no, key, v]) => { let k = key?.toLowerCase(); k = FORM_ALIAS[k] || k; const known = k && FORMS[k]; return { no: !!no && all.length > 1, key: known ? k : null, v: (known || !key ? v : `${key}:${v}`).replaceAll('"', "").toLowerCase() }; }).filter((w) => w.v && (w.key || !/^[a-z]+:$/.test(w.v) || !(FORMS[w.v.slice(0, -1)] || FORM_ALIAS[w.v.slice(0, -1)])));
let hay = new Map(), qs = ["", []];
const pile = (s) => { if (!hay.has(s.id)) hay.set(s.id, [s.id, s.url, s.title, s.server, KIND[s.scheme], statusText(s.status), ...s.redirects.map((r) => r.to), ...s.tech.map((t) => `${t.name} ${t.version} ${TECH[t.name]?.category || ""}`), ...s.labels.map((l) => l.name), ...s.tags, ...s.ip, ...s.cname, s.asn?.n, s.asn?.name, s.country && place(s.country), s.tls?.issuer, s.tls?.subject, ...(s.tls?.names || []), s.favicon?.hash, ...issueNames(s), ...s.issues.flatMap((i) => [A().byId[i]?.owner, ...(A().byId[i]?.cves || [])])].filter(Boolean).join(" \n").toLowerCase()); return hay.get(s.id); };
const found = (s) => { if (qs[0] !== st.q) qs = [st.q, words(st.q)]; return qs[1].every((w) => (w.key ? FORMS[w.key](s, w.v) : pile(s).includes(w.v)) !== w.no); };

const fits = (s, k, set) => values(k, s).some((v) => set.has(v)) || (F[k].also?.(s) || []).some((v) => set.has(v));
const passes = (s, skip) => (skip === "time" || inTime(st.time, s)) && (skip === "q" || found(s)) && [...st.on].every(([k, set]) => k === skip || fits(s, k, set));
const pool = (skip) => SERVICES.filter((s) => passes(s, skip));
function counts(k) { const m = new Map(); pool(k).forEach((s) => values(k, s).forEach((v) => m.set(v, (m.get(v) || 0) + 1))); st.on.get(k)?.forEach((v) => m.has(v) || m.set(v, pool(k).filter((s) => fits(s, k, new Set([v]))).length)); const o = F[k].order; return [...m].sort(([a, x], [b, y]) => (o ? o.indexOf(a) - o.indexOf(b) : (a === NONE) - (b === NONE) || y - x || a.localeCompare(b, "en", { numeric: true }))); }

// ---- order ----
const SORT = {
  priority: ["Priority", (s) => s.score, -1, "Highest first", "Lowest first"], name: ["Name and port", (s) => `${s.host} ${String(s.port).padStart(5, "0")}`], host: ["Host", (s) => s.host], domain: ["Domain", (s) => s.domain], ip: ["IP address", (s) => ipKey(s.ip[0])], port: ["Port", (s) => s.port, 1, "Lowest first", "Highest first"],
  title: ["Page title", (s) => s.title?.toLowerCase()], label: ["Label", (s) => (s.labels[0]?.name || s.tags[0])?.toLowerCase()], status: ["Status", (s) => s.status, 1, "Lowest first", "Highest first"], cname: ["CNAME target", (s) => s.cname.at(-1)], favicon: ["Favicon", (s) => s.favicon && String(s.favicon.hash)],
  cert: ["Certificate end", (s) => s.tls?.expires && +new Date(s.tls.expires), 1, "Soonest first", "Latest first"], first: ["First seen", (s) => s.first, -1, "Newest first", "Oldest first"], last: ["Last seen", (s) => s.last, -1, "Newest first", "Oldest first"],
};
const empty = (v) => v === null || v === undefined || v === "";
function list() { const get = SORT[st.sort][1]; return pool().sort((a, b) => { const x = get(a), y = get(b); if (empty(x) !== empty(y)) return empty(x) ? 1 : -1; return x < y ? -st.way : x > y ? st.way : b.score - a.score || (a.id < b.id ? -1 : 1); }); }
const wayText = (k, w) => { const [, , d = 1, a = "A to Z", b = "Z to A"] = SORT[k]; return w === d ? a : b; };

// ---- groups ----
const GROUPS = [["none", "Services"], ["tech", "Technology"], ["label", "Label"], ["domain", "Domain"], ["host", "Host"]], MORE = ["ip", "network", "port", "status", "issuer", "cname", "favicon", "title"];
const MANY = { tech: "technologies", label: "labels", domain: "domains", host: "hosts", ip: "addresses", network: "networks", port: "ports", status: "kinds of answer", issuer: "issuers", cname: "CNAME targets", favicon: "favicons", title: "page titles" };
const PORTS = { 22: "Remote login over SSH", 25: "Mail between servers", 53: "Name lookups, DNS", 80: "Websites without encryption", 443: "Websites with encryption", 587: "Mail sent by people and apps", 8883: "Messages from devices, MQTT with encryption", 9090: "Often a monitoring page", 3306: "MySQL database", 5432: "PostgreSQL database", 8080: "Often a second website or a test", 8443: "Often an admin page" };
function groups(all) {
  const m = new Map(); all.forEach((s) => { const own = st.on.get(st.group); values(st.group, s).forEach((v) => { if (own && ["tech", "label", "ip"].includes(st.group) && !own.has(v)) return; m.has(v) ? m.get(v).push(s) : m.set(v, [s]); }); });
  const top = (l) => Math.max(...l.map((s) => s.score));
  return [...m].map(([v, l], at) => ({ v, l, at, top: top(l) })).sort((a, b) => (a.v === NONE) - (b.v === NONE) || (st.sort === "priority" ? -st.way * (b.top - a.top) || b.l.length - a.l.length || a.v.localeCompare(b.v) : a.at - b.at));
}
function about(k, v, l) {
  if (k === "tech" && TECH[v]?.about) return TECH[v].about;
  if (k === "port" && PORTS[v]) return PORTS[v];
  if (k === "host") return uniq(l.map((s) => s.title).filter(Boolean)).join(", ") || "No website";
  const hosts = uniq(l.map((s) => s.host)), fresh = l.filter((s) => s.isNew).length;
  if (k === "domain") return `${A().n(hosts.length, "host")} on ${A().n(uniq(l.flatMap((s) => s.ip)).length, "address", "addresses")}${fresh ? `, ${fresh} new` : ""}`;
  const short = hosts.map((h) => { const s = l.find((x) => x.host === h); return h.length > s.domain.length + 1 ? h.slice(0, -s.domain.length - 1) : h; });
  return `On ${short.slice(0, 4).join(", ")}${hosts.length > 4 ? ` and ${hosts.length - 4} more` : ""}`;
}

// ---- drawing ----
const PIC = {
  filter: '<path d="M4 6h16M7 12h10M10 18h4"/>', down: '<path d="m6 9 6 6 6-6"/>', out: '<path d="M12 4v11M7 11l5 5 5-5M4 20h16"/>', tag: '<path d="M4 4h8l8 8-8 8-8-8zM8.500 8.500h.01"/>', check: '<path d="m5 12 5 5 9-10"/>',
  tech: '<path d="m12 3 8 4.500v9L12 21l-8-4.500v-9zM4 7.500l8 4.500 8-4.500M12 12v9"/>', label: '<path d="M4 4h8l8 8-8 8-8-8zM8.500 8.500h.01"/>', domain: '<circle cx="12" cy="12" r="8.500"/><path d="M3.500 12h17M12 3.500c5 5 5 12 0 17M12 3.500c-5 5-5 12 0 17"/>', host: '<rect x="3" y="4" width="18" height="6"/><rect x="3" y="14" width="18" height="6"/><path d="M7 7h.01M7 17h.01"/>', ip: '<path d="M12 21c5-6 7-8.500 7-11.500a7 7 0 0 0-14 0C5 12.500 7 15 12 21z"/><circle cx="12" cy="9.500" r="2.500"/>', network: '<circle cx="12" cy="5" r="2.500"/><circle cx="5" cy="19" r="2.500"/><circle cx="19" cy="19" r="2.500"/><path d="M12 7.500V12M12 12l-6 5M12 12l6 5"/>', port: '<path d="M8 3v5M16 3v5M5 8h14v4a7 7 0 0 1-14 0zM12 19v3"/>', status: '<path d="M3 12h4l3-7 4 14 3-7h4"/>', issuer: '<path d="M12 3 5 6v5c0 5 3 8 7 10 4-2 7-5 7-10V6z"/>', cname: '<path d="M4 12h15M13 6l6 6-6 6"/>', favicon: '<rect x="4" y="4" width="16" height="16" rx="3"/><path d="M4 9h16"/>', title: '<path d="M5 5h14M12 5v14"/>',
};
const pic = (k) => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${PIC[k]}</svg>`;
const mark = (k, v) => { const own = k === "tech" ? TECH[v]?.icon : k === "favicon" ? SERVICES.find((s) => String(s.favicon?.hash) === v)?.favicon.icon : null; return `<span class="inv-ic" aria-hidden="true">${own || pic(PIC[k] ? k : "tag")}</span>`; };
const btn = (act, label, more = "") => `<button data-inv="${e(act)}" ${more}>${label}</button>`;
const menuBtn = (kind, label, cls = "btn", more = "") => `<span class="inv-pop ${kind === "sort" || kind === "time" ? "end" : ""}">${btn(`menu:${kind}`, `${label}`, `class="${cls}" aria-expanded="${st.menu?.kind === kind}" ${more}`)}${st.menu?.kind === kind ? menu() : ""}</span>`;

function menu() {
  const m = st.menu, opt = (act, label, on, count) => btn(act, `<span class="inv-ok">${on ? pic("check") : ""}</span><span class="grow">${label}</span>${count === undefined ? "" : `<span class="num soft">${count}</span>`}`, `aria-pressed="${on}"`);
  const wrap = (name, body, cls = "") => `<div class="inv-menu ${cls}" role="group" aria-label="${name}">${body}</div>`;
  if (m.kind === "time") return wrap("First seen", Object.keys(TIMES).map((k) => opt(`time:${k}`, TIMES[k][0], st.time === k, pool("time").filter((s) => inTime(k, s)).length)).join(""));
  if (m.kind === "sort") return wrap("Sort by", `<div class="seg inv-way">${[SORT[st.sort][2] || 1, -(SORT[st.sort][2] || 1)].map((w) => btn(`way:${w}`, wayText(st.sort, w), `aria-pressed="${st.way === w}"`)).join("")}</div>` + Object.keys(SORT).map((k) => opt(`sort:${k}`, SORT[k][0], st.sort === k)).join(""));
  if (m.kind === "group") return wrap("Group by", MORE.map((k) => opt(`group:${k}`, F[k].name, st.group === k)).join(""));
  const q = m.q.toLowerCase(), box = (hint) => `<input class="text" data-inv="menuq" placeholder="${hint}" value="${e(m.q)}" aria-label="${hint}" autocomplete="off">`;
  const value = (k, [v, c], pre = "") => `<label class="inv-val ${c ? "" : "zero"}"><input class="tick" type="checkbox" data-inv="${e(`value:${k}:${v}`)}" ${st.on.get(k)?.has(v) ? "checked" : ""}>${["tech", "favicon"].includes(k) && v ? mark(k, v) : ""}<span class="grow">${pre}${e(text(k, v))}</span><span class="num soft">${c}</span></label>`;
  if (!m.field) {
    const names = Object.keys(F).filter((k) => F[k].name.toLowerCase().includes(q));
    const vals = q.length > 1 ? Object.keys(F).flatMap((k) => counts(k).filter(([v]) => text(k, v).toLowerCase().includes(q)).slice(0, 5).map((c) => value(k, c, `<span class="soft">${F[k].name}: </span>`))).slice(0, 14) : [];
    return wrap("Add a filter", box("Find a filter or a value") + `<div class="inv-scroll"><div class="inv-fields">${names.map((k) => btn(`field:${k}`, `<span class="grow">${F[k].name}</span>${st.on.has(k) ? `<span class="pink num">${st.on.get(k).size}</span>` : ""}${A().icon("next")}`)).join("")}</div>${vals.join("") || (names.length ? "" : `<p class="soft inv-no">Nothing is called “${e(m.q)}”.</p>`)}</div>`, "wide2");
  }
  const all = counts(m.field), shown = all.filter(([v]) => text(m.field, v).toLowerCase().includes(q));
  return wrap(F[m.field].name, `<div class="inv-back">${btn("field:", `${A().icon("back")}All filters`)}<b>${F[m.field].name}</b></div>${all.length > 8 || m.q ? box(`Find in ${F[m.field].name.toLowerCase()}`) : ""}<div class="inv-scroll">${shown.map((c) => value(m.field, c)).join("") || `<p class="soft inv-no">Nothing to choose here.</p>`}</div><div class="inv-foot"><span class="soft grow num">${A().n(pool().length, "service")}</span>${st.on.has(m.field) ? btn(`off:${m.field}`, "Clear", 'class="link"') : ""}${btn("shut", "Done", 'class="btn main"')}</div>`, "wide2");
}

const techText = (t) => `${t.name}${t.version ? ` ${t.version}` : ""}`;
function tech(s) {
  if (!s.tech.length) return `<span class="soft">${web(s) ? "None recognised" : "Not known"}</span>`;
  const [show, rest] = fit(s.tech, 30, (t) => techText(t).length + 5), item = (t, cls = "") => `<span class="inv-t ${cls}">${mark("tech", t.name)}<span>${e(t.name)}${t.version ? ` <span class="soft num">${e(t.version)}</span>` : ""}</span></span>`;
  return `<div class="inv-tech">${show.map((t) => item(t)).join("")}${rest.map((t) => item(t, "phone")).join("")}${rest.length ? `<span class="soft inv-rest" title="${e(rest.map(techText).join(", "))}">+${rest.length}</span>` : ""}</div>`;
}
function certificate(s) {
  const d = left(s); if (d === null) return `<span class="soft">${s.scheme === "http" ? "Not encrypted" : "No certificate"}</span>`;
  const c = cert(s), line = d < 0 ? (d === -1 ? "Ended yesterday" : `Ended ${-d} days ago`) : d === 0 ? "Ends today" : `${A().n(d, "day")} left`;
  return `<b class="${{ ended: "hot", soon: "warn" }[c] || ""} num">${line}</b><div class="soft cut" title="${e(s.tls.issuer)}">${s.tls.selfSigned ? "Self-signed" : e(s.tls.issuer)}</div>`;
}
function network(s) {
  const who = [s.asn && `${s.asn.name}`, s.country && place(s.country)].filter(Boolean).join(", "), all = [s.ip.join(", "), s.asn && `${s.asn.n} ${s.asn.name}`, s.country && place(s.country), s.cname.length && `CNAME ${s.cname.join(", then ")}`].filter(Boolean).join("\n");
  return `<div title="${e(all)}"><div class="inv-net"><span class="num">${e(s.ip[0] || "No address")}</span>${s.ip.length > 1 ? `<span class="soft">+${s.ip.length - 1}</span>` : ""}</div><div class="soft cut">${e(who) || "Network unknown"}</div>${s.cname.length ? `<div class="soft cut inv-cname">CNAME ${e(s.cname.at(-1))}</div>` : ""}</div>`;
}
// packs what fits in two lines, whole words only. The rest is counted here, and shown in full on a phone and in the drawer.
function fit(items, width, size) { let line = 1, room = width; const show = []; for (const x of items) { const w = size(x); if (w > room && show.length) { line++; room = width; } if (line > 2) break; show.push(x); room -= w; } return [show, items.slice(show.length)]; }
const labels = (s) => {
  const all = [...s.tags.map((t) => ({ t, own: 1 })), ...s.labels.filter((l) => !s.tags.includes(l.name)).map((l) => ({ t: l.name, why: l.why }))], [show, rest] = fit(all, 19, (x) => x.t.length + (x.own ? 5 : 2));
  const one = (x, c = "") => `<span class="${x.own ? "inv-tag" : ""} ${c}" title="${e(x.own ? "Added by a person" : `Automatic: ${x.why}`)}">${e(x.t)}</span>`;
  return all.length ? `<div class="inv-labels">${show.map((x) => one(x)).join("")}${rest.map((x) => one(x, "phone")).join("")}${rest.length ? `<span class="inv-rest" title="${e(rest.map((x) => x.t).join(", "))}">+${rest.length}</span>` : ""}</div>`  : `<span class="soft inv-gone">None</span>`;
};
function row(s, g = "") {
  const D = A().D, day = A().day, old = A().days(s.last, D.now), on = st.picked.has(s.id), sub = s.host.endsWith(`.${s.domain}`) ? s.host.slice(0, -s.domain.length) : "";
  return `<tr class="item inv-row ${on ? "sel" : ""}" data-svc="open:${e(s.id)}" data-id="${e(s.id)}"><td class="c-tick"><input class="tick" type="checkbox" data-inv="tick:${e(s.id)}" data-k="${e(`t ${g} ${s.id}`)}" aria-label="Select ${e(s.id)}" ${on ? "checked" : ""}></td>
  <td class="c-score">${s.score ? `<span title="Highest open score of ${A().n(s.issues.length, "issue")}">${A().score(s.score)}</span>` : `<span class="inv-zero" title="Nothing open"><span class="phone soft">Nothing open</span></span>`}</td>
  <td class="c-shot">${s.shot ? `<img class="shot" src="shots/${e(s.shot)}" alt="">` : `<span class="soft">${web(s) ? "No picture" : e(KIND[s.scheme] || s.scheme.toUpperCase())}</span>`}</td>
  <td class="c-name"><button class="inv-host host" data-row data-svc="open:${e(s.id)}" data-k="${e(`r ${g} ${s.id}`)}">${e(sub)}<wbr><span>${e(sub ? s.domain : s.host)}</span><span class="inv-port">:${s.port}</span></button>
    <div class="inv-sub">${s.isNew ? '<b class="pink">New</b>' : ""}<span class="${s.status >= 500 ? "warn" : ""} ${s.status ? "" : "soft"} num">${e(statusText(s.status))}</span>${s.redirects.length ? `<span class="soft" title="${e(s.redirects.map((r) => `${r.status} to ${r.to}`).join("\n"))}">via ${s.redirects.map((r) => r.status).join(", ")}</span>` : ""}${s.favicon ? `<span class="inv-ic">${s.favicon.icon}</span>` : ""}${s.title && s.title.toLowerCase() !== statusText(s.status).toLowerCase() ? `<span class="soft cut" title="${e(s.title)}">${e(s.title)}</span>` : ""}</div></td>
  <td class="c-label" data-t="Labels">${labels(s)}</td><td class="c-net" data-t="Runs on">${network(s)}</td><td class="c-tech" data-t="Technologies"><div>${tech(s)}</div></td><td class="c-cert" data-t="Certificate"><div>${certificate(s)}</div></td>
  <td class="c-seen" data-t="Seen"><div><div class="${old > 2 ? "warn" : ""}">${old ? day(s.last) : "Today"}</div><div class="soft">Since ${day(s.first)}</div></div></td></tr>`;
}
function groupRow({ v, l, top }) {
  const k = st.group, key = `${k}:${v}`, on = st.open.has(key), kind = k === "tech" ? TECH[v]?.category : k === "network" && v ? v : "", name = k === "network" && v ? byAsn(v) : text(k, v);
  return `<tr class="inv-group ${on ? "open" : ""}"><td colspan="9"><button data-row data-inv="${e(`toggle:${key}`)}" aria-expanded="${on}"><span class="inv-turn">${A().icon("next")}</span>${top ? A().score(top) : '<span class="inv-zero" title="Nothing open"></span>'}${mark(k, v)}<span class="inv-gname"><b class="${["host", "domain", "ip", "cname"].includes(k) ? "host" : ""}">${e(name)}</b>${kind ? `<span class="soft">${e(kind)}</span>` : ""}</span><span class="soft inv-about">${e(about(k, v, l))}</span><span class="num inv-n">${A().n(l.length, "service")}</span></button></td></tr>` + (on ? l.map((s) => row(s, v)).join("") : "");
}

// Names without an open port are no services, but they still matter: a takeover needs no port. So they get a place of their own.
function silent() {
  if (!["none", "host"].includes(st.group) || st.on.size || st.time !== "any") return "";
  const has = new Set(SERVICES.map((s) => s.host)), q = st.q.toLowerCase(), l = A().D.assets.filter((a) => !has.has(a.host) && (!q || `${a.host} ${a.ips} ${a.tags}`.toLowerCase().includes(q))).sort((a, b) => b.score - a.score || (a.host < b.host ? -1 : 1));
  return l.length ? `<section class="inv-silent"><h2>${A().n(l.length, "name")} without an open port</h2><p class="soft">Found, but nothing answered. One that still points somewhere can be taken over.</p><ul>${l.map((a) => `<li><button data-host="${e(a.host)}">${a.score ? A().score(a.score) : '<span class="inv-zero" title="Nothing open"></span>'}<span><b class="host">${e(a.host)}</b><span class="soft host">${e(a.ips.join(", ") || "No address")}</span></span></button></li>`).join("")}</ul></section>` : "";
}
const HEAD = [["priority", "Priority", "c-score"], [null, "Picture", "c-shot"], ["name", "Service", "c-name"], ["label", "Labels", "c-label"], ["ip", "Runs on", "c-net"], [null, "Technologies", "c-tech"], ["cert", "Certificate", "c-cert"], ["last", "Seen", "c-seen"]];
let shown = [];
function table() {
  const all = list(), by = st.group !== "none", what = by ? groups(all) : all, pages = Math.max(1, Math.ceil(what.length / st.size)); st.page = Math.min(st.page, pages - 1);
  const from = st.page * st.size, part = what.slice(from, from + st.size);
  shown = by ? uniq(part.filter((g) => st.open.has(`${st.group}:${g.v}`)).flatMap((g) => g.l)) : part;
  if (!all.length) {
    const tips = [...(st.q ? [["search", `Without “${e(st.q)}”`, "q"]] : []), ...(st.time !== "any" ? [["time:any", `Without “${TIMES[st.time][0]}”`, "time"]] : []), ...[...st.on.keys()].map((k) => [`off:${k}`, `Without “${e(nameOf(k))}”`, k])].map(([a, t, k]) => [pool(k).length, a, t]).filter(([c]) => c).map(([c, a, t]) => btn(a, `<b class="num">${c}</b>${t}`, 'class="chip"'));
    const quiet = silent(); if (quiet) return quiet;
    return `<div class="inv-none"><h2>No service fits all of this</h2><p class="soft">${tips.length ? "This is what you get when you leave one out:" : "Leaving one out isn’t enough either."}</p><div class="chips">${tips.join("") || btn("clear", "Clear all", 'class="btn"')}</div></div>`;
  }
  const full = shown.length && shown.every((s) => st.picked.has(s.id));
  const th = HEAD.map(([k, t, c]) => `<th class="${c}" ${k && st.sort === k ? `aria-sort="${st.way < 0 ? "descending" : "ascending"}"` : ""}>${k ? btn(`head:${k}`, `${t}${st.sort === k ? (st.way < 0 ? " ↓" : " ↑") : ""}`) : t}</th>`).join("");
  return `<table class="inv-table"><thead class="${by ? "none-open" : ""}"><tr><th class="c-tick"><input class="tick" type="checkbox" data-inv="all" aria-label="Select all shown" ${full ? "checked" : ""} ${shown.length ? "" : "disabled"}></th>${th}</tr></thead><tbody>${part.map((x) => (by ? groupRow(x) : row(x))).join("")}</tbody></table>
  <div class="inv-pages"><span class="num">${from + 1}-${from + part.length} of ${what.length}${by ? ` ${MANY[st.group]}` : ""}</span><span class="grow"></span><label class="soft">Per page <select data-inv="size">${[25, 50, 100].map((k) => `<option ${k === st.size ? "selected" : ""}>${k}</option>`).join("")}</select></label>${btn("page:-1", `${A().icon("back")}<span>Previous</span>`, `class="btn" ${st.page ? "" : "disabled"}`)}${btn("page:1", `<span>Next</span>${A().icon("next")}`, `class="btn" ${st.page < pages - 1 ? "" : "disabled"}`)}</div>${silent()}`;
}
const say = (k) => { const v = [...st.on.get(k)].map((x) => text(k, x)); return `${F[k].name}: ${v.slice(0, 2).join(" or ")}${v.length > 2 ? ` or ${v.length - 2} more` : ""}`; };
const nameOf = (k) => QUICK.find((q) => q[1] === k && isQuick(q))?.[0] || say(k);
function chips() {
  const quick = QUICK.map((q, k) => { const on = isQuick(q), v = new Set(quickValues(q)), c = q[1] === "time" ? pool("time").filter((s) => inTime("new", s)).length : pool(q[1]).filter((s) => fits(s, q[1], v)).length; return btn(`quick:${k}`, `<b class="num">${c}</b>${q[0]}`, `class="chip ${c || on ? "" : "soft"}" aria-pressed="${on}"`); }).join("");
  const mine = [...st.on].filter(([k]) => !QUICK.some((q) => q[1] === k && isQuick(q))).map(([k, set]) => `<span class="inv-on">${btn(`edit:${k}`, e(say(k)), `title="${e([...set].map((v) => text(k, v)).join(", "))}"`)}${btn(`off:${k}`, A().icon("close"), `aria-label="Remove filter ${e(say(k))}"`)}</span>`).join("");
  const time = st.time !== "any" && st.time !== "new" ? `<span class="inv-on">${btn("menu:time", TIMES[st.time][0])}${btn("time:any", A().icon("close"), `aria-label="Remove filter ${TIMES[st.time][0]}"`)}</span>` : "";
  return quick + mine + time + (st.on.size || st.q || st.time !== "any" ? btn("clear", "Clear all", 'class="link inv-clear"') : "");
}
function bar() {
  const more = MORE.includes(st.group), g = st.group !== "none" ? groups(list()).filter((x) => x.v !== NONE).length : 0, twice = ["tech", "label", "ip"].includes(st.group);
  return `<div class="inv-by"><div class="seg" role="group" aria-label="Group by">${GROUPS.map(([k, t]) => btn(`group:${k}`, t, `aria-pressed="${st.group === k}"`)).join("")}</div>${menuBtn("group", `${more ? F[st.group].name : "More"}${pic("down")}`, `btn inv-quiet ${more ? "on" : ""}`, 'aria-label="More ways to group"')}</div><span class="soft inv-say">${g ? `${g === 1 ? `1 ${F[st.group].name.toLowerCase()}` : `${g} ${MANY[st.group]}`}.${twice ? " A service can be in several." : ""}` : ""}</span>${menuBtn("time", `${TIMES[st.time][0]}${pic("down")}`, `btn inv-quiet ${st.time !== "any" ? "on" : ""}`)}${menuBtn("sort", `<span class="soft">Sort</span> ${SORT[st.sort][0]}${st.way < 0 ? " ↓" : " ↑"}${pic("down")}`, "btn inv-quiet")}`;
}
const tools = () => menuBtn("filter", `${pic("filter")}Add filter`) + btn("export", `${pic("out")}Export`, 'class="btn" title="Save this list as a CSV file"') + btn("real", "What is real?", 'class="btn"');
function bulk() {
  const k = st.picked.size; if (!k) return ""; const now = new Set(pool().map((s) => s.id)), away = [...st.picked].filter((id) => !now.has(id)).length, rest = now.size > k - away;
  return `<div class="bulk"><b class="grow">${A().n(k, "service")} selected${away ? `, ${away} not in this list` : ""}</b>${rest ? btn("everything", `Select all ${now.size}`, 'class="link"') : ""}${btn("label", "Add label", 'class="btn"')}${btn("skip", "Leave hosts out", 'class="btn"')}${btn("rescan", "Scan again", 'class="btn"')}${btn("export:picked", "Export", 'class="btn"')}${btn("none", "Clear", 'class="btn"')}</div>`;
}
const title = () => { const now = pool().length, all = SERVICES.length; return now === all ? `${A().n(all, "service")} on ${A().n(new Set(SERVICES.map((s) => s.host)).size, "host")}` : `${now} of ${A().n(all, "service")}`; };
const PARTS = { "inv-tools": tools, "inv-chips": chips, "inv-bar": bar, "inv-list": table, "inv-bulk": bulk };
function view() {
  hay.clear(); st.menu = null;
  return `<div id="inv"><div class="inv-top"><div class="inv-find">${A().icon("find")}<input id="inv-q" class="text" data-inv="q" value="${e(st.q)}" placeholder="Search name, title, address, technology, issue" aria-label="Search services" autocomplete="off" spellcheck="false">${btn("search", A().icon("close"), `class="inv-x" aria-label="Clear the search" ${st.q ? "" : "hidden"}`)}<div id="inv-help" hidden></div></div><div id="inv-tools">${tools()}</div></div>${Object.entries(PARTS).slice(1).map(([id, f]) => `<div id="${id}" ${id === "inv-chips" ? 'class="chips"' : ""}>${f()}</div>`).join("")}</div>`;
}
// Draws only what depends on the list again: the search field is never replaced, focus and scroll stay.
function refresh(which = Object.keys(PARTS)) {
  const root = one("#inv"); if (!root) return;
  const was = document.activeElement, mine = root.contains(was) && was.id !== "inv-q", key = mine && (was.dataset.k ? ["data-k", was.dataset.k] : was.dataset.inv !== undefined ? ["data-inv", was.dataset.inv] : null), sel = mine && was.matches("input.text") ? was.selectionStart : null, page = one("#page"), y = page.scrollTop, inner = root.querySelector(".inv-scroll")?.scrollTop, x = one("#inv-chips").scrollLeft;
  which.forEach((id) => (one(`#${id}`).innerHTML = PARTS[id]()));
  one("#page .head h1").textContent = title(); one(".inv-x").hidden = !st.q;
  page.scrollTop = y; one("#inv-chips").scrollLeft = x; const box = root.querySelector(".inv-scroll"); if (box && inner) box.scrollTop = inner;
  if (key && !root.contains(was)) { const next = root.querySelector(`[${key[0]}="${CSS.escape(key[1])}"]`) || root.querySelector('[data-inv="menu:filter"]'); next.focus({ preventScroll: true }); if (sel !== null && next.matches("input.text")) next.setSelectionRange(sel, sel); }
}
const changed = () => { st.page = 0; refresh(); };

// ---- help under the search field ----
function help(show) {
  const box = one("#inv-help"); if (!box) return; const last = st.q.match(/(-?)([a-z]+):("[^"]*"?|\S*)$/i), key = last && (FORM_ALIAS[last[2].toLowerCase()] || last[2].toLowerCase()); let html = "";
  if (show && !st.q.trim()) html = `<p class="soft">Type any word. To look in one place only:</p>${EXAMPLES.map(([t, w]) => btn(`try:${t}`, `<b>${t}</b><span class="soft">${w}</span>`)).join("")}`;
  else if (show && last && FORMS[key] && F[key]) {
    const v = last[3].replaceAll('"', "").toLowerCase(), base = st.q.slice(0, last.index), keep = st.q; st.q = base; const opts = counts(key).filter(([x]) => x && x.toLowerCase().includes(v)); st.q = keep;
    if (opts.length && !opts.some(([x]) => x.toLowerCase() === v)) html = opts.slice(0, 8).map(([x, c]) => btn(`try:${base}${last[1]}${last[2]}:${/\s/.test(x) ? `"${x}"` : x} `, `<b>${e(text(key, x))}</b><span class="soft num">${c}</span>`)).join("");
  }
  box.innerHTML = html; box.hidden = !html;
}

// ---- export ----
// A cell that starts like a formula gets a ' in front, so that a spreadsheet shows it and doesn't run it.
const cell = (v) => { let t = String(v ?? "").replace(/\0/g, ""); if (/^\s*[=+\-@\t\r＝＋－＠]/.test(t)) t = `'${t}`; return `"${t.replaceAll('"', '""')}"`; };
const COLS = [["Host", (s) => s.host], ["Port", (s) => s.port], ["Protocol", (s) => s.scheme], ["URL", (s) => s.url], ["Status", (s) => s.status], ["Page title", (s) => s.title], ["Highest open score", (s) => s.score || ""], ["Open issues", (s) => issueNames(s).join("; ")], ["Automatic labels", (s) => s.labels.map((l) => l.name).join("; ")], ["Own labels", (s) => s.tags.join("; ")], ["Technologies", (s) => s.tech.map(techText).join("; ")], ["Domain", (s) => s.domain], ["IP addresses", (s) => s.ip.join("; ")], ["CNAME", (s) => s.cname.join("; ")], ["Network number", (s) => s.asn?.n], ["Network", (s) => s.asn?.name], ["Country", (s) => s.country], ["Certificate ends", (s) => s.tls?.expires?.slice(0, 10)], ["Certificate issuer", (s) => s.tls?.issuer], ["Certificate names", (s) => (s.tls?.names || []).join("; ")], ["Favicon", (s) => s.favicon?.hash], ["Cloud", (s) => s.cloud?.[1]], ["Yours?", (s) => text("mine", s.mine || NONE)], ["First seen", (s) => s.first], ["Last seen", (s) => s.last]];
const csv = (rows) => [COLS.map(([t]) => cell(t)), ...rows.map((s) => COLS.map(([, f]) => cell(f(s))))].map((r) => r.join(",")).join("\r\n") + "\r\n";
function save(rows) { const a = document.createElement("a"), url = URL.createObjectURL(new Blob(["\ufeff" + csv(rows)], { type: "text/csv;charset=utf-8" })); a.href = url; a.download = `services-${A().D.now.slice(0, 10)}.csv`; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1e4); A().toast(`${A().n(rows.length, "service")} saved as a CSV file`); }

const NAMES = { host: "Host and domain", port: "Port", ip: "IP address", status: "Status", title: "Page title", screenshot: "Screenshot", tech: "Technology and version", personLabels: "Your own labels", priority: "Priority and issues", cloud: "In your cloud", cname: "CNAME", asn: "Network", country: "Country", redirects: "Redirects", tlsExpires: "Certificate end", tlsIssuer: "Certificate issuer", tlsNames: "Certificate names", firstSeen: "First seen", lastSeen: "Last seen", history: "What changed", labels: "Automatic labels", techCategory: "Technology category", techAbout: "Technology description", favicon: "Favicon", server: "Server header" };

// ---- what one can do ----
const reset = () => { st.q = ""; st.on.clear(); st.time = "any"; const q = one("#inv-q"); if (q) q.value = ""; };
function openMenu(m) { st.menu = m; refresh(["inv-tools", "inv-bar"]); const box = one(".inv-menu"); if (!box) return; const go = (innerWidth > 860 && box.querySelector("input.text")) || box.querySelector(".inv-fields button") || box.querySelector("[aria-pressed=true]:not(.inv-way *)") || box.querySelector(".inv-val input") || box.querySelector("button, input"); go?.focus({ preventScroll: true }); }
function shutMenu(back) { if (!st.menu) return; const k = st.menu.kind; st.menu = null; document.querySelectorAll(".inv-menu").forEach((x) => x.remove()); document.querySelectorAll('.inv-pop [aria-expanded="true"]').forEach((x) => x.setAttribute("aria-expanded", "false")); if (back) one(`[data-inv="menu:${k}"]`)?.focus({ preventScroll: true }); }
function pick(ids, on) { ids.forEach((id) => (on ? st.picked.add(id) : st.picked.delete(id))); document.querySelectorAll(".inv-row").forEach((r) => { const is = st.picked.has(r.dataset.id); r.classList.toggle("sel", is); r.querySelector(".tick").checked = is; }); const all = one('[data-inv="all"]'); if (all) all.checked = shown.length > 0 && shown.every((s) => st.picked.has(s.id)); refresh(["inv-bulk"]); }
const put = (k, v, on) => { const set = st.on.get(k) || new Set(); on ? set.add(v) : set.delete(v); set.size ? st.on.set(k, set) : st.on.delete(k); };
const chosen = () => { const l = list().filter((s) => st.picked.has(s.id)), in_ = new Set(l); return [...l, ...SERVICES.filter((s) => st.picked.has(s.id) && !in_.has(s))]; };
const DO = {
  menu(k) { if (st.menu?.kind === k) return shutMenu(true); openMenu({ kind: k, q: "", field: null }); },
  field(k) { openMenu({ kind: "filter", q: "", field: k || null }); }, edit(k) { openMenu({ kind: "filter", q: "", field: k }); one("#page").scrollTop = 0; }, shut: () => shutMenu(true),
  off(k) { st.on.delete(k); changed(); }, clear() { reset(); st.menu = null; changed(); }, search() { st.q = ""; one("#inv-q").value = ""; changed(); one("#inv-q").focus(); },
  quick(i) { const q = QUICK[i], on = isQuick(q); if (q[1] === "time") st.time = on ? "any" : "new"; else if (on) st.on.delete(q[1]); else { const v = quickValues(q); st.on.set(q[1], new Set(v.length ? v : ["Login page"])); } changed(); },
  time(k) { st.time = k; shutMenu(true); changed(); }, sort(k) { st.sort = k; st.way = SORT[k][2] || 1; shutMenu(true); changed(); }, way(w) { st.way = +w; changed(); },
  head(k) { st.way = st.sort === k ? -st.way : SORT[k][2] || 1; st.sort = k; changed(); }, group(k) { st.group = k; st.open.clear(); shutMenu(true); changed(); },
  toggle(k) { st.open.has(k) ? st.open.delete(k) : st.open.add(k); refresh(["inv-list"]); },
  page(d) { st.page += +d; refresh(["inv-list"]); one("#inv-bar").scrollIntoView({ block: "start" }); const f = document.activeElement; if (!one("#inv-list").contains(f) || f.disabled) one("#inv-list [data-row]")?.focus({ preventScroll: true }); },
  try(t) { st.q = t; const q = one("#inv-q"); q.value = t; changed(); q.focus(); help(false); },
  everything() { pick(pool().map((s) => s.id), true); }, none() { pick([...st.picked], false); },
  real() {
    const part = [["stored", "Stored today", "The page only has to show it."], ["seen", "In the scan, but dropped or merged", "We have to keep it, or stop merging it per host."], ["new", "Needs new work", "A new check, a catalogue or new rules."]], named = Object.entries(NAMES);
    A().box("drawer", `<div class="pad inv-real"><div class="row"><h2 class="grow">What is real on this page</h2><button data-do="close" aria-label="Close">${A().icon("close")}</button></div><p class="soft">Checked against today’s product and BBOT 3.1.1. The list shows made-up data.</p>${part.map(([k, t, w]) => { const l = named.filter(([f]) => READY[f].state === k); return `<section><h3><i class="${k}"></i>${t}<span class="soft num">${l.length}</span></h3><p class="soft">${w}</p><dl>${l.map(([f, name]) => `<div><dt>${name}</dt><dd class="soft">${e(READY[f].note)}</dd></div>`).join("")}</dl></section>`; }).join("")}</div>`);
  },
  export(what) { save(what ? chosen() : list()); }, skip: () => A().toast(`Prototype: ${A().n(st.picked.size, "service")} on ${A().n(new Set(chosen().map((s) => s.host)).size, "host")} would be left out. This works for whole hosts, not single ports`), rescan: () => A().toast(`Prototype: ${A().n(st.picked.size, "service")} would be scanned again. The product can only scan a whole target today, so this needs new work`),
  label() {
    const who = chosen(), known = uniq(SERVICES.flatMap((s) => s.tags)).sort();
    A().form(`Label ${A().n(who.length, "service")}`, `<label>Label <input class="text" name="tag" list="inv-known" maxlength="40" pattern=".*\\S.*" title="Type a word" required autocomplete="off" autofocus></label><datalist id="inv-known">${known.map((t) => `<option value="${e(t)}">`).join("")}</datalist><p class="soft" style="margin-top:10px">Pick one you already use, or type a new one. It stays until you reload.</p>`, "Add label", ({ tag }) => {
      tag = tag.trim(); tag = known.find((t) => t.toLowerCase() === tag.toLowerCase()) || tag; const add = who.filter((s) => !s.tags.includes(tag)); add.forEach((s) => (s.tags = [...s.tags, tag])); st.picked.clear();
      A().toast(add.length ? `“${tag}” added to ${A().n(add.length, "service")}` : `They already have “${tag}”`, add.length ? () => add.forEach((s) => (s.tags = s.tags.filter((t) => t !== tag))) : undefined);
    });
  },
};
const here = () => !!one("#inv") && !one("#page").hidden;
function click(ev) {
  if (!here()) return false;
  const t = ev.target.closest("[data-inv]");
  if (st.menu && !ev.target.closest(".inv-pop") && !A().dlg.open) { shutMenu(); if (ev.target.closest("#inv-list")) return true; }
  if (!t) return !!ev.target.closest(".inv-menu") || !!ev.target.closest(".c-tick");
  const act = t.dataset.inv, cut = act.indexOf(":"), name = cut < 0 ? act : act.slice(0, cut), arg = cut < 0 ? "" : act.slice(cut + 1);
  if (name === "tick") { const ids = shown.map((s) => s.id), a = ids.indexOf(st.last), b = ids.indexOf(arg); pick(ev.shiftKey && a >= 0 && b >= 0 ? ids.slice(Math.min(a, b), Math.max(a, b) + 1) : [arg], t.checked); st.last = arg; }
  else if (name === "all") pick(shown.map((s) => s.id), t.checked);
  else if (name === "value") { const k = arg.slice(0, arg.indexOf(":")); put(k, arg.slice(k.length + 1), t.checked); changed(); }
  else if (DO[name]) DO[name](arg);
  return true;
}
function input(ev) {
  const act = ev.target.dataset?.inv; if (act === undefined) return false;
  if (act === "q") { st.q = ev.target.value; changed(); help(true); }
  else if (act === "menuq") { st.menu.q = ev.target.value; refresh([st.menu.kind === "filter" ? "inv-tools" : "inv-bar"]); }
  else if (act === "size") { st.size = +ev.target.value; st.page = 0; refresh(["inv-list"]); }
  return true;
}
function walk(d) { const all = [...document.querySelectorAll("#inv-list [data-row]")], tr = document.activeElement?.closest?.("tr"), at = all.findIndex((x) => x.closest("tr") === tr), next = all[at < 0 ? (d > 0 ? 0 : all.length - 1) : Math.max(0, Math.min(all.length - 1, at + d))]; next?.focus({ preventScroll: true }); next?.closest("tr").scrollIntoView({ block: "nearest" }); }
function key(ev) {
  if (!here()) return false;
  if (ev.key === "Escape" && st.menu) { shutMenu(true); return true; }
  const d = { j: 1, ArrowDown: 1, k: -1, ArrowUp: -1 }[ev.key], menu = document.activeElement?.closest?.(".inv-menu");
  if (d && menu) { const all = [...menu.querySelectorAll("button, input")]; all[(all.indexOf(document.activeElement) + d + all.length) % all.length].focus(); ev.preventDefault(); return true; }
  if (menu) return false;
  if (d) { ev.preventDefault(); walk(d); return true; }
  if (ev.key === "x") { const id = document.activeElement?.closest?.(".inv-row")?.dataset.id; if (id) { pick([id], !st.picked.has(id)); st.last = id; ev.preventDefault(); return true; } }
  return false;
}
// The frame keeps keys away from fields. These are the few that must work in ours.
addEventListener("keydown", (ev) => {
  const t = ev.target; if (!here() || A().dlg.open || !t.closest?.("#inv") || t.tagName !== "INPUT" || ev.metaKey || ev.ctrlKey || ev.altKey) return;
  const box = one("#inv-help"), move = { ArrowDown: 1, ArrowUp: -1 }[ev.key];
  if (t.id === "inv-q") {
    if (ev.key === "Escape") { if (!box.hidden) help(false); else t.blur(); ev.preventDefault(); }
    if (ev.key === "Enter") help(false);
    if (ev.key === "ArrowDown") { ev.preventDefault(); if (box.hidden) walk(1); else box.querySelector("button").focus(); }
  } else if (ev.key === "Escape" || move || t.type === "checkbox") key(ev);
}, true);
addEventListener("keydown", (ev) => { const box = one("#inv-help"); if (!box || box.hidden || !box.contains(ev.target)) return; const all = [...box.querySelectorAll("button")], d = { ArrowDown: 1, ArrowUp: -1 }[ev.key], at = all.indexOf(ev.target) + (d || 0); if (ev.key === "Escape" || (d && at < 0)) { one("#inv-q").focus(); if (ev.key === "Escape") help(false); } else if (d) all[Math.min(all.length - 1, at)].focus(); else return; ev.preventDefault(); ev.stopPropagation(); }, true);
addEventListener("focusin", (ev) => { if (!here()) return; if (ev.target.id === "inv-q") { shutMenu(); help(true); } else if (!ev.target.closest?.("#inv-help")) help(false); });
addEventListener("pointerdown", (ev) => { if (here() && !ev.target.closest?.(".inv-find")) help(false); });

function filterBy(k, v) {
  const f = field(k); reset(); st.group = "none"; st.page = 0; st.menu = null; st.sort = "priority"; st.way = -1; st.open.clear();
  if (f) st.on.set(f, new Set([v === null || v === undefined ? NONE : String(v?.name ?? v?.n ?? v?.hash ?? v)])); else st.q = String(v ?? "");
  const { S, dlg, render } = A(); if (dlg.open) dlg.close(); S.tab.assets = "list"; if (S.view !== "assets") location.hash = "assets"; else render(); one("#page").scrollTop = 0;
}
return { title, view, click, input, key, filterBy, list, csv };
})();
