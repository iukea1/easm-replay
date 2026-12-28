// Throwaway prototype of the redesign. It reads data.js and changes nothing anywhere: what you
// assign, accept or tick lives until you reload.
{
const D = DATA, LAST = D.scans.length - 1, DAY = 864e5, $ = (s, at = document) => at.querySelector(s);
const e = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt()};`);
const day = (t, year) => new Date(t).toLocaleDateString("en", { month: "short", day: "numeric", ...(year && { year: "numeric" }) });
const days = (a, b) => Math.max(0, Math.floor((new Date(b) - new Date(a)) / DAY));
const n = (k, one, many = one + "s") => `${k} ${k === 1 ? one : many}`;
const level = (s) => (s >= 80 ? "critical" : s >= 60 ? "high" : s >= 35 ? "medium" : "low");
const score = (s) => `<span class="score ${level(s)}">${s}</span>`;
const byId = Object.fromEntries(D.issues.map((i) => [i.id, i])), byHost = Object.fromEntries(D.assets.map((a) => [a.host, a]));
const S = { view: "surface", at: LAST, only: "all", sel: null, without: null, lens: null, tick: {}, campaigns: [], tab: {}, picked: new Set(), sort: ["score", -1], group: "none", assets: "all", look: "table", q: "", from: LAST - 1, to: LAST };

const ICON = {
  surface: '<path d="M2 17 8 6l4 7 3-5 7 9M2 21h20"/>', triage: '<path d="M4 5h16M4 12h11M4 19h6"/>', assets: '<rect x="3" y="4" width="18" height="6"/><rect x="3" y="14" width="18" height="6"/><path d="M7 7h.01M7 17h.01"/>', replay: '<path d="M4 12a8 8 0 1 0 2.6-5.9M4 3v5h5M12 8v5l3 2"/>', briefing: '<path d="M5 3h14v18H5zM9 8h6M9 12h6M9 16h3"/>',
  find: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/>', bell: '<path d="M6 17V11a6 6 0 0 1 12 0v6l2 2H4zM10 22h4"/>', sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>', gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4M5 5l3 3M16 16l3 3M19 5l-3 3M8 16l-3 3"/>', back: '<path d="m14 5-7 7 7 7"/>', next: '<path d="m10 5 7 7-7 7"/>', play: '<path d="M7 4v16l13-8z"/>', stop: '<path d="M6 5h4v14H6zM14 5h4v14h-4z"/>', close: '<path d="m5 5 14 14M19 5 5 19"/>',
};
const icon = (k) => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${ICON[k]}</svg>`;
const VIEWS = [["surface", "Surface"], ["triage", "Triage"], ["assets", "Assets"], ["replay", "Replay"], ["briefing", "Briefing"]];

// inventory.js and service.js are separate files, so they get the helpers from here
window.APP = { D, S, LAST, $, e, day, days, n, level, score, icon, ICON, byId, byHost };

// ---- what stood open on a day ----
const when = (k) => D.scans[k].at;
const stands = (i, t) => i.spans.some(([a, b]) => a <= t && (!b || b > t));
const now = () => (S.at === LAST ? D.now : when(S.at));
const openAt = (k) => D.issues.filter((i) => stands(i, when(k)) && !i.acceptedNow).sort((a, b) => b.score - a.score);
const between = (t, k) => t <= when(k) && (!k || t > when(k - 1));
const age = (i) => days(i.spans.filter(([a]) => a <= now()).at(-1)?.[0] ?? i.first, now());
const limit = (i) => (i.score >= 80 ? D.deadlines.critical : i.score >= 60 ? D.deadlines.high : null);
const late = (i) => limit(i) !== null && age(i) > limit(i);
const isNew = (i) => S.at > 0 && i.spans.some(([a]) => a === i.first && between(a, S.at));
const linked = new Set(D.paths.flatMap((p) => [p.start, ...p.others]));
const FILTERS = { all: ["Open", () => true], exploited: ["Attacked in the wild", (i) => i.exploited], late: ["Past target", late], nobody: ["No owner", (i) => !i.owner], fresh: ["New", isNew], linked: ["Worse together", (i) => linked.has(i.id)] };
const queue = () => openAt(S.at).filter((i) => (S.lens ? S.lens.ids.has(i.id) : FILTERS[S.only][1](i)));
const due = (i) => { const l = limit(i); if (l === null) return `<span class="soft">${age(i) ? `Open ${n(age(i), "day")}` : "Found today"}</span>`; const left = l - age(i); return left < 0 ? `<span class="hot">${n(-left, "day")} late</span>` : `<span>Due in ${n(left, "day")}</span>`; };
const marks = (i) => [i.exploited && '<span class="hot">Attacked in the wild</span>', isNew(i) && '<span class="pink">New</span>', i.returned && '<span class="warn">Came back</span>', S.at === LAST && i.status === "unseen" && '<span class="warn">Not seen, unproven</span>'].filter(Boolean);

// ---- the frame ----
$("#rail").innerHTML = `<div class="brand"><svg viewBox="0 0 40 40" fill="none" stroke-width="2.4"><path d="M3 31 13 12l6 11 6-9 12 17" stroke="var(--ink)"/><path d="M8.5 31 13 22l3.5 9M22 31l3.500-7 5 7" stroke="var(--low)"/><circle cx="13" cy="8" r="3" fill="var(--route)"/></svg></div>` +
  VIEWS.map(([v, name]) => `<a href="#${v}" data-v="${v}">${icon(v)}${name}</a>`).join("") + `<div class="grow"></div><button data-do="theme">${icon("sun")}Theme</button><button data-do="settings">${icon("gear")}Settings</button>`;
$("#bar").innerHTML = `<div class="who"><b class="cut">${e(D.target.name)}</b><span class="soft">Demo data, a made-up company</span></div><button id="find" data-do="find" aria-label="Search">${icon("find")}<span class="cut">Search a host, a CVE or a command</span><kbd style="margin-left:auto">/</kbd></button><button class="bell" data-do="inbox" aria-label="Inbox">${icon("bell")}<b>4</b></button><button class="btn main scanb" data-do="scan">Scan</button>`;

const land = new Surface($("#relief"), { hosts: D.hosts, issues: D.issues, onissue: (id) => open(id), onhost: (h) => asset(h) });

function paint() {
  const up = new Set(openAt(S.at).map((i) => i.id).filter((id) => id !== S.without)), q = queue();
  const healed = new Set(D.issues.filter((i) => S.at && i.spans.some(([, b]) => b && b > when(S.at - 1) && b <= when(S.at)) && !stands(i, when(S.at)) && i.status !== "accepted").map((i) => i.id));
  if (S.without) healed.clear();
  const known = new Set(D.hosts.filter((h) => !byHost[h.host] || byHost[h.host].first <= when(S.at)).map((h) => h.host)); known.past = S.at < LAST;
  land.show({ up, lens: S.only === "all" && !S.lens ? null : new Set(q.map((i) => i.id)), healed, hosts: known });
  land.select(S.sel);
}

function verdict() {
  const all = openAt(S.at), hot = all.filter((i) => i.score >= 80), top = all[0], scan = D.scans[S.at];
  const count = (k) => all.filter(FILTERS[k][1]).length;
  const gone = S.without && byId[S.without], left = all.filter((i) => i !== gone);
  const title = gone ? `With this fixed, ${left.length} stay open` : S.lens ? S.lens.title : hot.length ? `${hot.length === 1 ? "One problem needs" : `${hot.length} problems need`} attention now` : "Nothing critical is open";
  const text = gone ? `Only a preview. The next one would be ${e(left[0].title.toLowerCase())} on <b class="host">${e(left[0].host)}</b>, at ${left[0].score}.` : S.lens ? S.lens.text : `${e(top.title)} on <b class="host">${e(top.host)}</b>. Open ${n(age(top), "day")}${limit(top) !== null ? ` against a target of ${limit(top)}` : ""}${top.exploited ? ", and attackers use this bug today" : ""}.`;
  $("#verdict").innerHTML = (S.at < LAST ? `<button class="day" data-do="today">As scanned on ${day(when(S.at))} <u>Back to now</u></button>` : "") + `<h1>${title}</h1><p>${text}</p><div class="chips">` +
    (S.lens ? `<button class="chip" data-do="unlens">Show everything</button>` : Object.keys(FILTERS).map((k) => (count(k) || k === "all") && `<button class="chip" data-only="${k}" aria-pressed="${S.only === k}"><b class="num">${count(k)}</b>${FILTERS[k][0]}</button>`).filter(Boolean).join("") + (Object.keys(scan.failed).length ? `<button class="chip warn" data-do="health"><b>${Object.keys(scan.failed).length}</b>Source failed</button>` : "")) + "</div>";
  $("#eye").innerHTML = `<button data-do="relief" aria-pressed="${!land.flat}">Relief</button><button data-do="chart" aria-pressed="${land.flat}">Chart</button><button data-do="closer" class="far" aria-label="Closer">+</button><button data-do="away" class="far" aria-label="Further away">−</button><button data-do="reset" class="far">Reset</button>`;
  const r = $("#relief").getBoundingClientRect(), v = $("#verdict").getBoundingClientRect(); land.keep = [v.left - r.left, v.top - r.top, v.right - r.left, v.bottom - r.top + 4];
}

const T0 = +new Date(when(0)), T1 = +new Date(when(LAST)), place = (k) => (innerWidth < 1400 ? k / LAST : (new Date(when(k)) - T0) / (T1 - T0)) * 100;
let playing = 0;
function strip() {
  $("#replay").innerHTML = `<button class="play" data-do="play" aria-label="${playing ? "Pause" : "Replay every scan"}">${icon(playing ? "stop" : "play")}</button><div class="track" role="slider" tabindex="0" aria-label="Scan" aria-valuemin="0" aria-valuemax="${LAST}" aria-valuenow="${S.at}" aria-valuetext="${day(when(S.at))}, ${openAt(S.at).length} open">` +
    D.scans.map((s, k) => { const open = openAt(k).length; return `<div class="stop ${k === S.at ? "on" : ""} ${k > S.at ? "later" : ""} ${k % 2 && k !== S.at ? "thin" : ""}" style="left:${place(k)}%"><b class="num">${open}</b><i style="height:${open * 1.45}px"><u style="height:${(s.new / open) * 100}%"></u></i><span>${day(s.at)}</span></div>`; }).join("") + "</div>";
}
function goto(k) { S.at = Math.max(0, Math.min(LAST, k)); S.lens = null; if (S.sel && !stands(byId[S.sel], when(S.at))) S.sel = null; S.without = null; home(); }
function play() {
  if (playing) { clearInterval(playing); playing = 0; return strip(); }
  S.only = "all"; S.sel = null; playing = 1; goto(S.at === LAST ? 0 : S.at);
  playing = setInterval(() => { if (S.at >= LAST) { clearInterval(playing); playing = 0; return strip(); } goto(S.at + 1); }, 1500); strip();
}
{ const el = $("#replay"); let drag = false;
  const to = (x) => { const b = $(".track").getBoundingClientRect(), p = ((x - b.left) / b.width) * 100, k = D.scans.reduce((best, _, k) => (Math.abs(place(k) - p) < Math.abs(place(best) - p) ? k : best), 0); if (k !== S.at) goto(k); };
  el.addEventListener("pointerdown", (ev) => { if (!ev.target.closest(".track")) return; if (playing) play(); drag = true; el.setPointerCapture(ev.pointerId); to(ev.clientX); });
  el.addEventListener("pointermove", (ev) => drag && to(ev.clientX)); el.addEventListener("pointerup", () => (drag = false));
  el.addEventListener("keydown", (ev) => { const d = { ArrowLeft: -1, ArrowRight: 1 }[ev.key]; if (d && ev.target.closest(".track")) { ev.preventDefault(); goto(S.at + d); $(".track").focus(); } }); }

function side() {
  if (S.sel) return dossier();
  const q = queue();
  $("#side").innerHTML = `<header><div class="row"><h2 class="grow">Fix first</h2><a class="link" href="#triage">Open in Triage</a></div><p class="soft">${S.lens ? n(q.length, "match", "matches") : S.only === "all" ? `${n(q.length, "open exposure")}, most urgent first` : `${q.length} of ${openAt(S.at).length} open. The rest of the surface is lowered.`}</p></header><div class="list">` +
    (q.map((i) => `<button class="card" data-open="${i.id}">${score(i.score)}<b class="cut">${e(i.title)}</b><span class="host soft cut">${e(i.host)}</span><span></span><span class="meta">${[due(i), e(i.owner) || "Nobody responsible", ...marks(i)].slice(0, 3).join("")}</span></button>`).join("") || `<p class="empty">Nothing matches on this day.</p>`) + "</div>";
}

const EVENT = { found: "Found", assigned: "Assigned to", note: "Note", checked: "Checked", fixed: "Proven fixed", returned: "Came back", accepted: "Risk accepted", ticket: "Ticket" };
function dossier() {
  const i = byId[S.sel], q = queue(), k = q.findIndex((x) => x.id === i.id), done = (S.tick[i.id] ||= new Set()), routes = D.paths.filter((p) => p.start === i.id || p.others.includes(i.id)), here = $(".dossier .scroll")?.dataset.id === i.id ? $(".dossier .scroll").scrollTop : 0;
  const tints = ["critical", "high", "medium", "low"];
  const shade = { critical: 0, high: 1, medium: 2, low: 3 }[level(i.score)];
  $("#side").innerHTML = `<div class="dossier"><nav><button data-do="shut">${icon("back")}Fix first</button><span class="grow"></span><span class="soft num">${k < 0 ? "" : `${k + 1} of ${q.length}`}</span><button data-do="prev" aria-label="Previous issue (k)">${icon("back")}</button><button data-do="next" aria-label="Next issue (j)">${icon("next")}</button></nav><div class="scroll" data-id="${i.id}">
  <h1>${e(i.title)}</h1><button class="host link" data-host="${e(i.host)}">${e(i.host)}</button><p style="margin-top:12px;font-size:16px">${e(i.risk)}</p>
  <div class="status"><div><span>Deadline</span>${due(i)}</div><div class="cut"><span>Responsible</span>${e(i.owner) || '<span class="warn" style="font-size:15px;font-weight:640">Nobody yet</span>'}</div><div><span>Effort</span>${e(i.effort)[0]?.toUpperCase() + e(i.effort).slice(1)}</div></div>
  <section><h3>Priority ${i.score}, and why</h3><div class="points">${i.why.filter(([, p]) => p > 0).map(([, p], x) => `<i style="flex:${p};--c:var(--${tints[Math.min(3, shade + x)]})">${p}</i>`).join("")}<i style="flex:${100 - i.score};background:none"></i></div><div class="why">${i.why.map(([l, p]) => `<span><b>${p > 0 ? "+" : ""}${p}</b> ${e(l)}</span>`).join("")}${i.epss ? `<span><b>${i.epss > 0.99 ? "99" : Math.round(i.epss * 100)}%</b> chance of attack (EPSS)</span>` : ""}</div></section>
  <section><h3>How to fix it</h3><div class="steps">${i.steps.map((s, x) => `<label><input type="checkbox" data-step="${x}" ${done.has(x) ? "checked" : ""}><span>${e(s)}</span></label>`).join("")}</div></section>
  <section><div class="what"><p>${routes.length ? `Part of ${n(routes.length, "attack path")}: ${routes.map((p) => `<b style="color:var(--ink)">${e(p.title.toLowerCase())}</b>`).filter((x, y, all) => all.indexOf(x) === y).join(", ")}. ${e(routes[0].why)}` : "Not part of an attack path. See what stays when this is gone."}</p><button class="btn" data-do="without" aria-pressed="${S.without === i.id}">${S.without === i.id ? "Put it back" : "Preview the fix"}</button></div></section>
  <section><h3>How an attacker gets there</h3><ol class="way">${i.route.map(([l, v, m]) => `<li>${e(l)}<span class="host">${e(v)}${m && m !== "SEED" ? `, by ${e(m)}` : ""}</span></li>`).join("")}</ol></section>
  <section><h3>Evidence</h3><p class="soft" style="overflow-wrap:anywhere">${e(i.raw)}<br><span class="host">${e(i.place)}</span></p><div class="row" style="margin-top:8px">${i.cves.map((c) => `<button class="link" data-cve="${e(c)}">${e(c)}</button>`).join("")}${i.ticket ? `<span class="soft">Ticket ${e(i.ticket)}</span>` : ""}</div></section>
  <section><h3>History</h3><ol class="log">${i.history.slice().reverse().map(([t, ev, who, text]) => `<li><time>${day(t)}</time><span>${EVENT[ev] || e(ev)} ${ev === "assigned" ? e(text) : `<span class="soft">${e(text)}</span>`}${who ? `<span class="soft">, ${e(who)}</span>` : ""}</span></li>`).join("")}</ol></section></div>
  <footer><button class="btn main" data-do="check">Check if fixed</button><button class="btn" data-do="assign">Assign</button><button class="btn" data-do="accept">Accept risk</button></footer></div>`;
  $(".dossier .scroll").scrollTop = here;
}
function open(id) {
  if (id && !queue().some((i) => i.id === id)) { S.only = "all"; S.lens = null; }
  if (id && !stands(byId[id], when(S.at))) S.at = LAST;
  S.sel = id; S.without = null;
  if (S.view !== "surface") location.hash = "surface"; else home();
}
const step = (d) => { const q = queue(); if (q.length) open(q[(Math.max(-1, q.findIndex((i) => i.id === S.sel)) + d + q.length) % q.length].id); };
function home() { verdict(); strip(); side(); paint(); }

// ---- triage ----
const COLS = [["score", "Priority", (i) => i.score], ["title", "What to do", (i) => i.title], ["host", "Where", (i) => i.host], ["owner", "Responsible", (i) => i.owner || "~"], ["due", "Deadline", (i) => (limit(i) === null ? 999 - age(i) : limit(i) - age(i))], ["effort", "Effort", (i) => ["minutes", "hours", "days", "weeks"].indexOf(i.effort)]];
function triage() {
  const tab = S.tab.triage || "queue", [by, way] = S.sort, get = COLS.find((c) => c[0] === by)[2];
  const list = queue().filter((i) => !S.q || `${i.title} ${i.host} ${i.owner} ${i.cves}`.toLowerCase().includes(S.q.toLowerCase())).sort((a, b) => (get(a) > get(b) ? way : get(a) < get(b) ? -way : b.score - a.score));
  const key = { none: () => "", owner: (i) => i.owner || "Nobody responsible", fix: (i) => i.title, host: (i) => i.host }[S.group], groups = new Map();
  list.forEach((i) => groups.set(key(i), [...(groups.get(key(i)) || []), i]));
  const row = (i) => `<tr class="item ${S.picked.has(i.id) ? "sel" : ""}" data-open="${i.id}"><td><input class="tick" type="checkbox" data-pick="${i.id}" aria-label="Select" ${S.picked.has(i.id) ? "checked" : ""}></td><td>${score(i.score)}</td><td><b style="font-weight:630">${e(i.title)}</b><div class="meta soft" style="display:flex;gap:12px;font-size:13.5px">${marks(i).join("")}</div></td><td class="host soft">${e(i.host)}</td><td>${e(i.owner) || '<span class="warn">Nobody</span>'}</td><td style="white-space:nowrap">${due(i)}</td><td class="soft">${e(i.effort)}</td></tr>`;
  return `<div class="head"><h1>${tab === "queue" ? `${n(openAt(S.at).length, "open exposure")}, ${openAt(S.at).filter((i) => !i.owner).length} without anybody responsible` : "Campaigns"}</h1>${seg("triage", [["queue", "Queue"], ["campaigns", `Campaigns ${S.campaigns.length || ""}`]], tab)}</div>` +
    (tab === "campaigns" ? (S.campaigns.length ? `<ul class="rows">${S.campaigns.map((c) => `<li><b class="grow">${e(c.name)}</b><span>${e(c.owner)}</span><span class="soft">Due ${e(c.due)}</span><span class="num">0 of ${c.ids.length} proven fixed</span></li>`).join("")}</ul>` : `<div class="empty"><h2>No campaign yet</h2><p style="margin:8px 0 16px;max-width:52ch">Select issues in the queue that belong to one piece of work, then press Plan as campaign. Only fixes that a scan has proven count as done.</p><button class="btn" data-tab="triage:queue">Go to the queue</button></div>`) :
    `<div class="tools"><input class="text" id="q" placeholder="Host, fix, owner or CVE" value="${e(S.q)}" aria-label="Filter"><div class="chips">${Object.keys(FILTERS).map((k) => `<button class="chip" data-only="${k}" aria-pressed="${S.only === k}"><b class="num">${openAt(S.at).filter(FILTERS[k][1]).length}</b>${FILTERS[k][0]}</button>`).join("")}</div><span class="grow"></span><label class="row soft">Group by <select id="group">${[["none", "Nothing"], ["owner", "Responsible"], ["fix", "Same fix"], ["host", "Host"]].map(([v, t]) => `<option value="${v}" ${S.group === v ? "selected" : ""}>${t}</option>`).join("")}</select></label></div>
    <div class="wide"><table style="min-width:900px"><thead><tr><th><input class="tick" type="checkbox" data-pick="all" aria-label="Select all" ${list.length && list.every((i) => S.picked.has(i.id)) ? "checked" : ""}></th>${COLS.map(([k, t]) => `<th ${by === k ? `aria-sort="${way < 0 ? "descending" : "ascending"}"` : ""}><button data-sort="${k}">${t}${by === k ? (way < 0 ? " ↓" : " ↑") : ""}</button></th>`).join("")}</tr></thead><tbody>${[...groups].map(([g, l]) => (g ? `<tr class="group"><td colspan="7">${e(g)} <span class="soft num">${l.length}</span></td></tr>` : "") + l.map(row).join("")).join("") || `<tr><td colspan="7" class="empty">Nothing matches.</td></tr>`}</tbody></table></div>` +
    (S.picked.size ? `<div class="bulk"><b class="grow">${n(S.picked.size, "issue")} selected</b><button class="btn" data-do="assign">Assign</button><button class="btn" data-do="accept">Accept risk</button><button class="btn" data-do="campaign">Plan as campaign</button><button class="btn" data-do="clear">Clear</button></div>` : ""));
}
const seg = (name, items, on) => `<div class="seg">${items.map(([v, t]) => `<button data-tab="${name}:${v}" aria-pressed="${v === on}">${t}</button>`).join("")}</div>`;

// ---- assets ----
const shut = Object.fromEntries(D.retire.map((r) => [r.host, r.reason]));
const KIND = { all: ["All", () => true], open: ["Exposed", (a) => a.open], fresh: ["New", (a) => a.isNew], shut: ["Could be shut down", (a) => shut[a.host]], unsure: ["To confirm", (a) => a.mine === "unsure"], cloud: ["Not in your cloud", (a) => a.cloud?.[0] === "missing"] };
const pic = (a) => (a.shot ? `<img class="shot" loading="lazy" src="shots/${a.shot}" alt="${e(a.title)}">` : `<span class="shot none">No website</span>`);
function assets() {
  const tab = S.tab.assets || "list", head = (t) => `<div class="head"><h1>${t}</h1>${seg("assets", [["list", "Inventory"], ["pictures", "Screenshots"], ["history", "History"], ["companies", "Companies"], ["coverage", "Coverage"]], tab)}</div>`;
  if (tab === "list") return head(INV.title()) + INV.view();
  if (tab === "pictures") return head(SVC.galleryTitle()) + SVC.gallery();
  if (tab === "history") return head(SVC.historyTitle()) + SVC.history();
  if (tab === "companies") return head(`${D.companies.length} companies in the family`) + `<div class="two" style="margin-top:0"><div><h2>Who belongs together</h2><ul class="rows">${D.companies.map((c) => `<li style="padding-left:${c.depth * 26}px"><b class="grow">${e(c.name)}</b>${c.status !== "owned" ? `<span class="warn">${e(c.status[0].toUpperCase() + c.status.slice(1))}</span>` : ""}<span class="host soft">${c.domains.map((d) => e(d.domain)).join(", ")}</span><span class="${c.domains.some((d) => d.state === "scanned") ? "good" : "soft"}">${c.domains.some((d) => d.state === "scanned") ? "Scanned" : "Not scanned"}</span></li>`).join("")}</ul></div><div><h2>Domains you may have missed</h2><ul class="rows">${D.domains.map((d) => `<li><span class="grow"><b class="host">${e(d.domain)}</b><br><span class="soft">${e(d.why.join(", "))}</span></span><button class="btn" data-do="proto">Is it yours?</button></li>`).join("")}</ul></div></div>`;
  if (tab === "coverage") { const s = D.scans[LAST]; return head("What the last scan could not see") + `<div class="two" style="margin-top:0"><div><h2>Blind spots</h2><ul class="rows">${Object.entries(s.failed).map(([k, v]) => `<li><b class="kind" style="color:var(--critical)">${e(k)}</b><span>${e(v)}</span></li>`).join("")}${s.blind.map((b) => `<li><span class="kind">Effect</span><span>${e(b)}</span></li>`).join("")}</ul><p class="soft" style="margin-top:14px">${s.skipped.length} sources were not asked, because they need an API key: ${s.skipped.map(e).join(", ")}.</p><button class="btn" style="margin-top:14px" data-do="proto">Add keys</button></div><div><h2>In your cloud, but never scanned</h2><ul class="rows">${D.unseen.map((u) => `<li><span class="kind">${e(u.kind)}</span><b class="host grow">${e(u.name)}</b><span class="soft">${e(u.where)}</span></li>`).join("")}</ul><p class="soft" style="margin-top:14px">No list from ${D.noList.map(e).join(", ")} yet.</p></div></div>`; }
}
function asset(host) {
  const a = byHost[host]; if (!a) return toast(`${host} is only known from an earlier scan`);
  const its = openAt(LAST).filter((i) => i.host === host);
  box("drawer", `<div class="pad"><div class="row"><h2 class="grow host" style="overflow-wrap:anywhere">${e(host)}</h2><button data-do="close" aria-label="Close">${icon("close")}</button></div><p class="soft" style="margin:4px 0 14px">${e(a.title || "No website")}</p>${a.shot ? pic(a).replace('class="shot"', 'class="shot" style="aspect-ratio:16/10"') : ""}${shut[host] ? `<p class="warn" style="margin-top:12px">${e(shut[host])}</p>` : ""}
  <ul class="rows" style="margin-top:10px"><li><span class="kind">Address</span>${a.ips.map(e).join(", ") || "None"}</li><li><span class="kind">Ports</span>${a.ports.join(", ") || "None"}</li><li><span class="kind">Software</span>${e(a.tech.join(", ")) || "None seen"}</li><li><span class="kind">Cloud</span>${e(a.cloud?.[1] || "Not compared")}</li><li><span class="kind">Yours?</span>${e(a.why.join(". "))}</li></ul>
  <h3 style="margin:22px 0 4px">${its.length ? "Open here" : "Nothing open here"}</h3>${its.map((i) => `<button class="card" style="padding-inline:0" data-open="${i.id}">${score(i.score)}<b>${e(i.title)}</b><span>${due(i)}</span></button>`).join("")}<h3 style="margin:22px 0 10px">How it was found</h3><ol class="way">${a.route.map(([l, v]) => `<li>${e(l)}<span class="host">${e(v)}</span></li>`).join("")}</ol></div>`);
}

// ---- replay ----
function replay() {
  const tab = S.tab.replay || "compare", head = (t) => `<div class="head"><h1>${t}</h1>${seg("replay", [["compare", "Compare scans"], ["last", "Do fixes last?"]], tab)}<a class="btn" href="#surface" data-do="fromstart">Replay on the surface</a></div>`;
  if (tab === "last") {
    const all = D.issues.filter((i) => i.status !== "accepted").flatMap((i) => i.spans.filter(([, b]) => b).map(([, b]) => { const back = i.spans.find(([a]) => a > b); return { i, b, back: back?.[0], held: days(b, back?.[0] || D.now) }; })).sort((x, y) => (y.back ? 1 : 0) - (x.back ? 1 : 0) || y.held - x.held);
    return head(`${all.filter((x) => !x.back).length} of ${all.length} proven fixes still hold`) + `<p class="soft" style="max-width:64ch;margin-bottom:18px">Each bar runs from the day a scan proved the fix. The marks stand at 30, 60 and 90 days. No fix here is old enough yet to say whether it lasts 60 days.</p>` + all.map((x) => `<div class="held"><div><b>${e(x.i.title)}</b><div class="host soft cut">${e(x.i.host)}</div></div><div class="barx"><i class="${x.back ? "back" : ""}" style="width:${Math.min(100, x.held / 0.9)}%"></i></div><span class="${x.back ? "hot" : ""}">${x.back ? `Back after ${x.held} days` : `${n(x.held, "day")} so far`}</span></div>`).join("");
  }
  const a = when(S.from), b = when(S.to), inside = (t) => t > a && t <= b, last = S.from === LAST - 1 && S.to === LAST;
  const came = [...D.assets.filter((x) => inside(x.first)).map((x) => ["Host", x.host]), ...(last ? D.changes.new.ports.map((p) => ["Port", p]) : []), ...D.issues.filter((i) => inside(i.first) && stands(i, b)).sort((x, y) => y.score - x.score).map((i) => ["Exposure", i.title, i.host, i.id, i.score])];
  const back = D.issues.filter((i) => i.spans.slice(1).some(([s]) => inside(s))), fixed = D.issues.filter((i) => i.status !== "accepted" && i.spans.some(([, x]) => x && inside(x)) && !stands(i, b));
  const gone = last ? [...D.changes.gone.hosts.map((h) => ["Host", h]), ...D.changes.gone.ports.map((h) => ["Port", h]), ...D.changes.gone.findings.map((f) => ["Exposure", f.title, f.host])] : [];
  const li = ([k, t, h, id, s]) => `<li><span class="kind">${k}</span><span class="grow">${id ? `<button class="link" data-open="${id}">${e(t)}</button>` : `<span class="${h ? "" : "host"}">${e(t)}</span>`}${h ? `<br><span class="host soft">${e(h)}</span>` : ""}</span>${s ? score(s) : ""}</li>`;
  const change = openAt(S.to).length - openAt(S.from).length;
  return head(`${change ? `${Math.abs(change)} ${change > 0 ? "more" : "fewer"} open` : "As many open"} than on ${day(a)}`) +
    `<div class="pick"><div class="range" style="left:${place(S.from)}%;width:${place(S.to) - place(S.from)}%"></div>${D.scans.map((s, k) => `<button data-pick-scan="${k}" class="${k === S.from || k === S.to ? "on" : ""}" style="left:${place(k)}%" aria-label="${day(s.at)}, ${openAt(k).length} open"><b class="num">${openAt(k).length}</b><i></i><span>${day(s.at)}</span></button>`).join("")}</div><p class="soft">Press a scan to move the nearer end of the range. ${D.scans[S.to].profile !== D.scans[S.from].profile ? '<span class="warn">These scans used different profiles, so a difference can come from the checks.</span>' : ""} ${Object.keys(D.scans[S.to].failed).length ? '<span class="warn">A source failed in the later scan, so hosts may be missing.</span>' : ""}</p>` +
    (last ? `<h2 style="margin:28px 0 14px">${D.visual.length} pages look different</h2><div class="pics">${D.visual.map((v) => `<div><div class="row"><b class="host grow cut">${e(v.host)}</b><span class="${v.kind === "visual" || v.kind === "looks-different" || v.kind === "changed" ? "soft" : "hot"}">${{ "defaced?": "Possibly defaced", "new-login": "New login page" }[v.kind] || "Looks different"}</span></div><div class="slide" style="--at:50%"><img src="shots/${v.after}" alt="After"><img class="past" src="shots/${v.before}" alt="Before"><span style="left:8px">Before</span><span style="right:8px">After</span><input type="range" min="0" max="100" value="50" aria-label="Compare before and after"></div><p class="soft">${e(v.text)}</p></div>`).join("")}</div>` : "") +
    `<div class="two"><div class="rows"><h2>${came.length} appeared</h2><ul>${came.map(li).join("")}</ul></div><div class="rows"><h2 class="good">${fixed.length} proven fixed</h2><ul>${fixed.map((i) => li(["Exposure", i.title, i.host])).join("") || '<li class="soft">No fix was proven in this time.</li>'}</ul>${back.length ? `<h2 class="warn" style="margin-top:26px">${back.length} came back</h2><ul>${back.map((i) => li(["Exposure", i.title, i.host, i.id])).join("")}</ul>` : ""}${gone.length ? `<h2 style="margin-top:26px">${gone.length} no longer seen</h2><p class="soft">Missing is not fixed. These stay open until a check proves it.</p><ul>${gone.map(li).join("")}</ul>` : ""}</div></div>`;
}

// ---- briefing ----
function briefing() {
  S.at = LAST;
  const all = openAt(LAST), top = all[0], lates = all.filter(late), alone = all.filter((i) => !i.owner), s = D.scans[LAST], fixed = D.issues.filter((i) => i.fixed && days(i.fixed, D.now) <= 30).length;
  const W = 1000, H = 250, x = (k) => 34 + (place(k) / 100) * (W - 80), y = (v) => 214 - v * 7.2, line = D.scans.map((_, k) => `${x(k)},${y(openAt(k).length)}`).join(" ");
  const todo = [[`${lates.length} problems are past their fix target`, `${top.title} has been open ${age(top)} days. The target is ${limit(top)}.`, "Ask for a date"], [`${alone.length} of ${all.length} open problems have nobody responsible`, `The highest is “${alone[0].title}” on ${alone[0].host}.`, "Name an owner"], [`${D.retire.length} systems look unused`, "Shutting them down removes them from the surface for good.", "Review them"], [`${s.skipped.length} sources are not connected, and ${D.noList.join(", ")} sends no list`, "Until then, systems may be missing from every number here.", "Connect sources"]];
  return `<div class="head"><span class="grow soft"><b style="color:var(--ink)">${e(D.target.name)}</b>, external exposure on ${day(D.now, 1)}</span><button class="btn main" data-do="present">Present</button></div>
  <section><p class="ask">Are we exposed right now?</p><h1>${one(all.filter((i) => i.score >= 80).length)} attention now</h1><p class="lead">First, ${e(top.title[0].toLowerCase() + top.title.slice(1))} on <b class="host">${e(top.host)}</b>. Attackers use this bug today. It has been open ${age(top)} days against a target of ${limit(top)}.</p><p class="warn" style="margin-top:12px">Based on one scan of ${day(s.at)}. ${n(Object.keys(s.failed).length, "source")} failed and ${s.skipped.length} were not asked.</p>
  <div class="figs">${[["all", all.length, "Open problems"], ["exploited", all.filter((i) => i.exploited).length, "Attacked in the wild"], ["late", lates.length, "Past target"], ["nobody", alone.length, "Nobody responsible"]].map(([k, v, t]) => `<button data-show="${k}"><b class="num">${v}</b>${t}</button>`).join("")}<button data-tab="replay:last" data-goto="replay"><b class="num good">${fixed}</b>Proven fixed in 30 days</button></div></section>
  <section><p class="ask">What needs a decision from me?</p><h2>${todo.length} things only a manager can settle</h2><ul class="rows">${todo.map(([t, d, b]) => `<li><span class="grow"><b>${e(t)}</b><br><span class="soft">${e(d)}</span></span><button class="btn" data-do="proto">${b}</button></li>`).join("")}</ul></section>
  <section><p class="ask">Are we getting better or worse?</p><h2>Worse: ${all.length} open, up from ${openAt(0).length} in September</h2><svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Open problems per scan: ${D.scans.map((_, k) => openAt(k).length).join(", ")}"><path d="M${x(0)},214 L${line.replaceAll(" ", " L")} L${x(LAST)},214Z" fill="var(--sea)"/><polyline points="${line}" fill="none" stroke="var(--ink)" stroke-width="3"/>${D.scans.map((sc, k) => `<circle cx="${x(k)}" cy="${y(openAt(k).length)}" r="5" fill="var(--ink)"/><text x="${x(k)}" y="${y(openAt(k).length) - 14}" text-anchor="middle" style="fill:var(--ink);font-size:18px;font-weight:700">${openAt(k).length}</text><text x="${x(k)}" y="236" text-anchor="middle">${day(sc.at)}</text>`).join("")}</svg><p class="soft">${D.scans.reduce((t, sc) => t + sc.new, 0)} were found and ${D.scans.reduce((t, sc) => t + sc.fixed, 0)} proven fixed since the first scan. A typical fix took ${Math.round(D.timeToFix)} days.</p></section>
  <section><p class="ask">What could hurt us most?</p><h2>Problems that are worse together</h2><ul class="rows">${D.paths.slice(0, 4).map((p) => `<li>${score(byId[p.start].score)}<span class="grow"><b>${e(p.title)}</b><br><span class="soft">${e(p.why)}</span></span><button class="link" data-open="${p.start}">Show the path</button></li>`).join("")}</ul></section>
  <section style="border:0"><p class="ask">How far can we trust this?</p><h2>It shows what an outsider can see, and not more</h2><p class="lead soft">${s.blind.map(e).join(". ")}. A quiet scan is not proof of safety. A problem counts as fixed only when the same check looks at the same place again and it is gone.</p></section>`;
}
const one = (k) => (k === 1 ? "One problem needs" : k ? `${k} problems need` : "No problem needs");

// ---- search ----
function hits(q) {
  q = q.trim().toLowerCase(); const cve = q.match(/^cve-\d{4}-\d{3,}$/), out = [];
  const go = [["Replay every scan", "playall"], ["Show the surface as a flat chart", "chart"], ["Show the surface as a relief", "relief"], ["Compare the last two scans", "compare"], ["Switch between dark and light", "theme"]].filter(([t]) => t.toLowerCase().includes(q));
  if (cve) { const is = openAt(LAST).filter((i) => i.cves.some((c) => c.toLowerCase() === q)); return is.length ? `<h3>Are we affected?</h3><p><b class="hot">Yes, or likely.</b> ${n(is.length, "open issue")} on ${n(new Set(is.map((i) => i.host)).size, "host")}.</p><button data-cve="${e(q.toUpperCase())}">${icon("surface")}<b>Show it on the surface</b></button>${is.map(hit).join("")}` : `<p><b>Nothing in the last scan matches ${e(q.toUpperCase())}.</b> That isn't proof: the scan may not check for it.</p>`; }
  const is = openAt(LAST).filter((i) => `${i.title} ${i.host} ${i.cves} ${i.owner}`.toLowerCase().includes(q)).slice(0, q ? 6 : 3), as = q ? D.assets.filter((a) => `${a.host} ${a.tech} ${a.ips}`.toLowerCase().includes(q)).slice(0, 6) : [];
  if (is.length) out.push(`<h3>${q ? "Issues" : "Fix first"}</h3>${is.map(hit).join("")}`);
  if (as.length) out.push(`<h3>Hosts</h3>${as.map((a) => `<button data-host="${e(a.host)}">${icon("assets")}<span class="host grow cut">${e(a.host)}</span><span class="soft cut">${e(a.tech[0] || "")}</span></button>`).join("")}`);
  if (!q) out.push(`<h3>Is a CVE in the news? Type it</h3><button data-fill="CVE-2021-41773">${icon("find")}CVE-2021-41773</button>`);
  if (go.length) out.push(`<h3>Commands</h3>${go.map(([t, d]) => `<button data-do="${d}">${icon("next")}${t}</button>`).join("")}`);
  return out.join("") || `<p class="soft">Nothing found for “${e(q)}”.</p>`;
}
const hit = (i) => `<button data-open="${i.id}">${score(i.score)}<span class="grow cut"><b>${e(i.title)}</b> <span class="host soft">${e(i.host)}</span></span></button>`;
function find() {
  box("find", `<input id="ask" placeholder="Search a host, a CVE or a command" autocomplete="off" aria-label="Search"><div class="hits">${hits("")}</div>`);
  const input = $("#ask"), list = $(".hits"); let k = 0;
  const mark = () => { const b = [...list.querySelectorAll("button")]; k = Math.max(0, Math.min(b.length - 1, k)); b.forEach((x, y) => x.classList.toggle("on", y === k)); b[k]?.scrollIntoView({ block: "nearest" }); };
  input.oninput = () => { list.innerHTML = hits(input.value); k = 0; mark(); };
  input.onkeydown = (ev) => { if (ev.key === "ArrowDown") k++; else if (ev.key === "ArrowUp") k--; else if (ev.key === "Enter") return ev.preventDefault(), list.querySelector(".on")?.click(); else return; ev.preventDefault(); mark(); };
  mark(); input.focus();
}

// ---- small things ----
const dlg = $("#box");
function box(kind, html) { if (dlg.open) dlg.close(); dlg.className = kind; dlg.innerHTML = html; dlg.showModal(); }
dlg.onclick = (ev) => { if (ev.target === dlg) dlg.close(); };
let hush = 0;
function toast(text, undo) { const t = $("#toast"); t.textContent = text; if (undo) { const b = document.createElement("button"); b.textContent = "Undo"; b.onclick = () => { undo(); t.classList.remove("on"); render(); }; t.append(b); } t.classList.add("on"); clearTimeout(hush); hush = setTimeout(() => t.classList.remove("on"), undo ? 7000 : 3600); }
const chosen = () => (S.view === "triage" && S.picked.size ? [...S.picked] : [S.sel]).map((id) => byId[id]);
const OWNERS = [...new Set(D.issues.map((i) => i.owner).filter(Boolean))].sort(), pick = `<select name="owner">${OWNERS.map((o) => `<option>${e(o)}</option>`).join("")}</select>`, soon = new Date(+new Date(D.now) + 30 * DAY).toISOString().slice(0, 10);
function form(title, body, yes, done) { box("", `<form class="pad" method="dialog"><h2>${title}</h2>${body}<div class="end"><button type="button" class="btn" data-do="close">Cancel</button><button class="btn main">${yes}</button></div></form>`); $("form", dlg).onsubmit = (ev) => { ev.preventDefault(); dlg.close(); done(Object.fromEntries(new FormData(ev.target))); S.picked.clear(); render(); }; }
const DO = {
  theme() { const r = document.documentElement; r.dataset.theme = r.dataset.theme === "dark" ? "light" : "dark"; land.theme(); },
  settings: () => toast("Settings stay as they are today, so they aren't part of this prototype"), proto: () => toast("Not built in this prototype"),
  find, close: () => dlg.close(), play, playall() { location.hash = "surface"; setTimeout(play, 60); }, fromstart: () => setTimeout(play, 60),
  scan() { location.hash = "surface"; goto(LAST); land.scan(); toast("Prototype: a sweep like this runs while a scan does. Nothing was scanned"); },
  today: () => goto(LAST), unlens() { S.lens = null; S.sel = null; home(); }, shut: () => open(null), next: () => step(1), prev: () => step(-1),
  relief() { location.hash = "surface"; land.tilt(false); verdict(); }, chart() { location.hash = "surface"; land.tilt(true); verdict(); }, closer: () => land.zoom(0.8), away: () => land.zoom(1.25), reset: () => land.reset(),
  without() { S.without = S.without ? null : S.sel; home(); }, clear() { S.picked.clear(); render(); },
  compare() { S.tab.replay = "compare"; S.from = LAST - 1; S.to = LAST; location.hash = "replay"; },
  check: () => toast("Prototype: the app would repeat the check that found it. Nothing was sent"),
  assign() { const is = chosen(); form(`Who takes ${is.length === 1 ? "this" : `these ${is.length}`}?`, `<label>Responsible ${pick}</label>`, "Assign", ({ owner }) => { const old = is.map((i) => i.owner); is.forEach((i) => (i.owner = owner)); toast(`${owner} now has ${n(is.length, "issue")}`, () => is.forEach((i, k) => (i.owner = old[k]))); }); },
  accept() { const is = chosen(); form("Accept the risk", `<p class="soft" style="margin-top:6px">${n(is.length, "issue")} will leave the queue until the end date.</p><label>Reason <textarea name="why" required></textarea></label><label>Until <input class="text" type="date" name="until" value="${soon}" required></label>`, "Accept", () => { is.forEach((i) => (i.acceptedNow = true)); S.sel = null; toast(`${n(is.length, "risk")} accepted`, () => is.forEach((i) => delete i.acceptedNow)); }); },
  campaign() { const ids = [...S.picked]; form("Plan as campaign", `<label>Name <input class="text" name="name" value="${e(byId[ids[0]].title)}" required></label><label>Responsible ${pick}</label><label>Due <input class="text" type="date" name="due" value="${soon}" required></label>`, "Create", (f) => { S.campaigns.push({ ...f, ids }); S.tab.triage = "campaigns"; }); },
  health() { S.tab.assets = "coverage"; location.hash = "assets"; },
  inbox() { const f = openAt(LAST); box("drawer", `<div class="pad"><div class="row"><h2 class="grow">Inbox</h2><button data-do="close" aria-label="Close">${icon("close")}</button></div><h3 style="margin:18px 0 4px">Past target</h3>${f.filter(late).map(note).join("")}<h3 style="margin:22px 0 4px">New since ${day(when(LAST - 1))}</h3>${f.filter((i) => i.isNew).slice(0, 2).map(note).join("")}</div>`); },
  present() { document.body.classList.add("present"); slide(0); },
};
const note = (i) => `<button class="card" style="padding-inline:0" data-open="${i.id}">${score(i.score)}<b>${e(i.title)}</b><span class="host soft">${e(i.host)}</span></button>`;
let slideAt = 0;
function slide(k) { const all = [...document.querySelectorAll(".brief section")]; slideAt = Math.max(0, Math.min(all.length - 1, k)); all.forEach((s, y) => s.classList.toggle("now", y === slideAt)); toast(`${slideAt + 1} of ${all.length}. Arrow keys move, Esc ends`); }

function render() {
  const v = S.view, home_ = v === "surface";
  document.querySelectorAll("#rail a").forEach((a) => (a.dataset.v === v ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
  $("#home").hidden = !home_; $("#page").hidden = home_; if (v !== "briefing") document.body.classList.remove("present");
  if (home_) return home();
  const top = $("#page").dataset.v === v ? $("#page").scrollTop : 0;
  $("#page").innerHTML = `<div class="in ${v === "briefing" ? "brief" : ""}">${{ triage, assets, replay, briefing }[v]()}</div>`; $("#page").dataset.v = v; $("#page").scrollTop = top;
}
function route() { const [v, id] = location.hash.slice(1).split("-"); if (v === "issue" && byId[id]) { S.view = "surface"; S.sel = id; } else { const next = VIEWS.some(([x]) => x === v) ? v : "surface"; if (next !== S.view) S.q = ""; S.view = next; } if (dlg.open) dlg.close(); if (playing && S.view !== "surface") play(); render(); }

document.addEventListener("click", (ev) => {
  if (INV.click(ev) || SVC.click(ev)) return;
  const t = ev.target.closest("[data-do],[data-open],[data-only],[data-host],[data-cve],[data-tab],[data-sort],[data-kind],[data-look],[data-pick],[data-pick-scan],[data-show],[data-fill]"); if (!t) return;
  const d = t.dataset;
  if (d.pick) { const all = d.pick === "all" ? [...document.querySelectorAll("[data-pick]:not([data-pick=all])")].map((x) => x.dataset.pick) : [d.pick]; all.forEach((id) => (t.checked ? S.picked.add(id) : S.picked.delete(id))); return render(); }
  if (d.fill) { $("#ask").value = d.fill; return $("#ask").oninput(); }
  if (dlg.open && !(d.do in { assign: 1 })) dlg.close();
  if (d.do) return DO[d.do]();
  if (d.open) return open(d.open);
  if (d.host) return asset(d.host);
  if (d.cve) { const ids = new Set(openAt(LAST).filter((i) => i.cves.includes(d.cve)).map((i) => i.id)); S.at = LAST; S.sel = null; S.lens = { ids, title: `${d.cve} touches ${n(new Set([...ids].map((i) => byId[i].host)).size, "host")}`, text: "Every other peak is lowered. The answer comes from scans you already have." }; if (S.view === "surface") home(); else location.hash = "surface"; return; }
  if (d.show) { S.only = d.show; S.sel = null; return void (location.hash = "surface"); }
  if (d.only) { S.only = S.only === d.only ? "all" : d.only; S.sel = null; S.without = null; return render(); }
  if (d.tab) { const [v, tab] = d.tab.split(":"); S.tab[v] = tab; S.q = ""; if (S.view !== v) location.hash = v; else render(); return; }
  if (d.sort) { S.sort = [d.sort, S.sort[0] === d.sort ? -S.sort[1] : d.sort === "score" ? -1 : 1]; return render(); }
  if (d.kind) { S.assets = d.kind; return render(); }
  if (d.look) { S.look = d.look; return render(); }
  if (d.pickScan) { const k = +d.pickScan; if (k === S.from || k === S.to) return; if (k < S.from || (k < S.to && k - S.from <= S.to - k)) S.from = k; else S.to = k; return render(); }
});
document.addEventListener("input", (ev) => {
  const t = ev.target;
  if (INV.input(ev) || SVC.input(ev)) return;
  if (t.id === "q") { S.q = t.value; const at = t.selectionStart; render(); $("#q").focus(); $("#q").setSelectionRange(at, at); }
  if (t.closest(".slide")) t.parentNode.style.setProperty("--at", `${t.value}%`);
  if (t.id === "group") { S.group = t.value; render(); }
  if (t.dataset.step) { const s = S.tick[S.sel]; t.checked ? s.add(+t.dataset.step) : s.delete(+t.dataset.step); }
});
document.addEventListener("keydown", (ev) => {
  if ((ev.key === "k" && (ev.metaKey || ev.ctrlKey))) { ev.preventDefault(); return find(); }
  if (dlg.open || /INPUT|SELECT|TEXTAREA/.test(ev.target.tagName) || ev.metaKey || ev.ctrlKey || ev.altKey) return;
  if (document.body.classList.contains("present")) { if (ev.key === "Escape") { document.body.classList.remove("present"); $("#toast").classList.remove("on"); } const d = { ArrowRight: 1, ArrowLeft: -1, " ": 1 }[ev.key]; if (d) { ev.preventDefault(); slide(slideAt + d); } return; }
  if (S.view === "assets" && (INV.key(ev) || SVC.key(ev))) return;
  if (ev.key === "/") { ev.preventDefault(); find(); }
  else if (VIEWS[+ev.key - 1]) location.hash = VIEWS[+ev.key - 1][0];
  else if (S.view === "surface") { if (ev.key === "j") step(1); if (ev.key === "k") step(-1); if (ev.key === "Escape") open(null); if (ev.key === "t") DO[land.flat ? "relief" : "chart"](); if (ev.key === " " && ev.target === document.body) { ev.preventDefault(); play(); } }
});
$("#side").addEventListener("pointerover", (ev) => { const c = ev.target.closest(".card"); const o = c ? { id: c.dataset.open, host: byId[c.dataset.open].host } : null; if (o?.id !== land.over?.id) { land.over = o; land.wake(); } });
$("#side").addEventListener("pointerleave", () => { land.over = null; land.wake(); });
addEventListener("hashchange", route);
Object.assign(APP, { seg, box, dlg, form, toast, render, openAt, due, late, shut, asset, open, DO, OWNERS });
document.fonts.ready.then(() => land.wake());
route();
}
