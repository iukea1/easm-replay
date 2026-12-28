import { get, post } from "./api.js";
import { X } from "./place.js";
import { fill, h, plural, toast } from "./ui.js";

const button = (text, onclick) => h("button", { type: "button", class: "btn small", onclick }, text);
const soft = (...text) => h("p", { class: "soft" }, text);
const stat = (value, label) => h("div", { class: "stat" }, h("b", null, value), label);
const warning = n => n ? soft(n, " unreadable scans omitted from this target’s history. Results may be incomplete.") : null;
const row = (label, detail, ...rest) => h("div", { class: "row" }, h("div", { class: "grow" }, label, soft(detail)),
  rest.map(value => value == null ? null : h("span", null, value)));

function list(items, render) {
  const rows = h("div", { class: "rows" });
  let count = 0;
  function more() {
    const next = items.slice(count, count + 50);
    count += next.length;
    rows.append(...next.map(render));
    if (count < items.length) {
      const show = button("Show more", () => { show.remove(); more(); });
      rows.append(show);
    }
  }
  more();
  return items.length ? rows : soft("No matching records.");
}

export function timelineView(s) {
  const target = s.target.name;
  const controls = h("section", { class: "stack timeline-controls" });
  const body = h("section", { class: "stack" }, "Loading history…");
  const root = h("div", { class: "wrap operations history-view" }, h("h1", null, "Exposure Time Machine"), controls, body);
  let frame, previous, turn = 0, timer, playing = false, mode = 0;
  const cursor = h("output", { class: "soft" });
  const slider = h("input", { type: "range", min: 0, step: 1, "aria-label": "Recorded day",
    oninput: () => { stop(); cursor.textContent = frame.dates[slider.value]; },
    onchange: () => jump(frame.dates[slider.value]) });
  const search = h("input", { type: "search", placeholder: "Find a host, issue or owner", "aria-label": "Search inventory and issues", oninput: draw });
  const play = button("Play", () => {
    if (playing) return stop();
    playing = true;
    play.textContent = "Pause";
    next();
  });
  function stop() {
    clearTimeout(timer);
    playing = false;
    play.textContent = "Play";
  }
  function next() {
    if (!root.isConnected || !playing) return stop();
    load(frame.dates[frame.dates.indexOf(frame.day) + 1] || frame.dates[0]);
  }
  function jump(day) { stop(); load(day); }
  async function load(day = "") {
    const id = ++turn;
    body.setAttribute("aria-busy", "true");
    try {
      const data = await get(`${X(target)}/timeline?day=${encodeURIComponent(day)}`);
      if (id !== turn) return;
      previous = frame;
      frame = data;
      toolbar();
      draw();
      if (frame.day === frame.dates.at(-1)) stop();
      if (playing) timer = setTimeout(next, 2000);
    } catch (error) {
      if (id !== turn) return;
      stop();
      fill(body, soft(error.message), button("Retry", () => jump(day)));
    } finally {
      if (id === turn) body.removeAttribute("aria-busy");
    }
  }
  async function mark(day, name) {
    stop();
    try {
      s.preferences = await post(`${X(target)}/preferences`, { bookmark: day, name });
      toolbar();
    } catch (error) { toast(error.message, "bad"); }
  }
  function toolbar() {
    const focused = document.activeElement;
    const { dates, day } = frame, marks = s.preferences.bookmarks || {};
    cursor.textContent = day;
    slider.max = dates.length - 1;
    slider.value = dates.indexOf(day);
    slider.setAttribute("aria-valuetext", day);
    play.disabled = dates.length < 2;
    const name = h("input", { maxlength: 64, "aria-label": "Bookmark name", onfocus: stop, placeholder: "Name this event", value: marks[day] || "" });
    const modeSelect = h("select", { "aria-label": "Interpretation", onchange: e => { mode = e.target.selectedIndex; draw(); } },
      ["What we knew then", "What we know now"].map((text, i) => h("option", { selected: i === mode }, text)));
    const peak = dates.reduce((max, d) => Math.max(max, frame.activity[d] || 0), 1);
    const chart = h("div", { class: "history-bars", "aria-label": "Recorded activity by day" },
      dates.map(d => {
        const n = frame.activity[d] || 0, label = d + " · " + n + " recorded events";
        return h("button", { type: "button", title: label, "aria-label": label, tabindex: -1,
          "aria-current": d === day ? "date" : null, onclick: () => jump(d),
          vars: { "--height": (5 + 95 * n / peak) + "%" } });
      }));
    fill(controls, h("div", { class: "tools" }, play,
      h("select", { "aria-label": "Date in UTC", onchange: e => jump(e.target.value) },
        dates.map(d => h("option", { selected: d === day, value: d }, d + (marks[d] ? " ★" : "")))),
      modeSelect, search), chart, slider,
      h("div", { class: "tools" }, cursor, soft(plural(frame.activity[day] || 0, "recorded event") + " · UTC")),
      h("div", { class: "tools bookmark-tools" }, name, button(marks[day] ? "Rename" : "Bookmark", () => {
          if (name.value.trim()) mark(day, name.value);
          else { name.focus(); toast("Enter a bookmark name first."); }
        }),
        marks[day] && button("Remove bookmark", () => mark(day, "")),
        dates.some(d => marks[d]) && h("select", { "aria-label": "Jump to bookmark", onchange: e => jump(e.target.value) },
          h("option", { disabled: true, selected: true }, "★ Bookmarks"),
          dates.filter(d => marks[d]).map(d => h("option", { value: d }, marks[d] + " · " + d)))));
    if ([search, slider, play].includes(focused)) focused.focus({ preventScroll: true });
  }
  function draw() {
    const { assets, issues, scans } = frame;
    const match = (...fields) => fields.join(" ").toLowerCase().includes(search.value.toLowerCase().trim());
    const open = issues.filter(i => ["open", "unseen"].includes(i.status));
    let changes;
    if (previous && previous.day !== frame.day) {
      const hosts = new Set(previous.assets.map(a => a.host));
      const added = assets.filter(a => !hosts.has(a.host)).length;
      const before = new Map(previous.issues.map(i => [i.id, i.status]));
      changes = h("div", { class: "notice", "aria-live": "polite" }, "Compared with ", previous.day,
        " · ", added, " assets added · ", hosts.size + added - assets.length, " absent · ",
        issues.filter(i => !before.has(i.id)).length, " new issues · ",
        issues.filter(i => before.has(i.id) && before.get(i.id) !== i.status).length, " status changes");
    }
    fill(body, warning(frame.missing),
      h("div", { class: "stats" }, stat(assets.length, "Assets"), stat(open.length, "Open or unseen"),
        stat(open.filter(i => i.priority[mode] >= 80).length, "Priority 80+"), stat(issues.filter(i => i.status === "fixed").length, "Verified fixes")),
      changes,
      h("details", null, h("summary", null, mode ? "Today’s ownership and intelligence" : "Historical ownership and reconstructed priorities"),
        soft("End of day UTC · Latest inventory per profile · ", scans.join(", ") || "No finished scans"),
        soft("Both views use the active replay and current scoring rules. ", mode ? "Today’s ownership and intelligence apply to the selected day’s evidence." :
          "Recorded decisions and catalog entries dated by this day. Earlier days omit EPSS. Exact past scores aren’t archived.")),
      search.value && soft("Totals above cover the entire target."),
      h("div", { class: "duo" },
        h("section", null, h("h2", null, "Issues by priority"),
          list(issues.filter(i => match(i.name, i.place, i.owner[mode])).sort((a, b) => b.priority[mode] - a.priority[mode]),
            i => row(i.name, i.place + " · " + (i.owner[mode] || "Unassigned"), i.status === "closed" ? "Closed by hand" : i.status,
              h("strong", null, i.priority[mode] + "/100")))),
        h("section", null, h("h2", null, "Asset inventory"),
          list(assets.filter(a => match(a.host, a.owner[mode])), a => row(a.host,
            [a.owner[mode] || "Unassigned", a.ips.join(", "), a.ports.length ? "Ports " + a.ports.join(", ") : ""].filter(Boolean).join(" · "),
            ({ yes: "Confirmed", no: "Rejected" })[a.mine[mode]] || "Undecided")))));
  }
  load();
  return root;
}

export function durabilityView(s, { openIssue }) {
  const body = h("div", { class: "stack" }, "Loading verified fixes…");
  const ids = new Set(s.issues.map(i => i.id));
  async function load() {
    try {
      const data = await get(`${X(s.target.name)}/durability`);
      if (!data.rows.length) {
        fill(body, warning(data.missing), h("h2", null, "No verified fixes yet"),
          soft("A scan or check must confirm a fix before tracking begins. Closing an issue by hand doesn’t count."));
        return;
      }
      fill(body, warning(data.missing), soft("Each verified fix starts a new period. A dash means no fixes have enough follow-up yet."),
        h("div", { class: "stats" }, data.periods.map(p => {
          const total = p.held + p.failed;
          return stat(total ? Math.round(100 * p.held / total) + "%" : "—",
            h("div", null, "Holding at ", p.days, " days", soft(p.held, " held · ", p.failed, " returned"),
              soft(p.unknown, " without follow-up · ", p.pending, " too recent")));
        }), stat(data.average === null ? "—" : data.average, "Average days to observed return")),
        h("details", null, h("summary", null, "How we count a lasting fix"),
          soft("We count fixes old enough to reach each milestone. A return by that day counts against the rate. A clean observation on or after that day counts toward it. We exclude fixes without enough evidence.")),
        h("h2", null, "Patterns across teams and locations"),
        data.patterns.length ? [
          soft("Grouped by issue name and team at verification. Sustained fixes have a clean check at least 90 days later and no observed return since the latest fix."),
          list(data.patterns, p => row(p.name, p.teams.join(", ") || "Unassigned", plural(p.issues, "issue") + " · " + p.sustained + " sustained · " + plural(p.returns, "return")))
        ] : soft("No verified issues share a name across locations or teams yet."),
        h("h2", null, "Verified fixes by recurrence"),
        list(data.rows, r => row(ids.has(r.id) ? h("button", { class: "link", onclick: () => openIssue(r.id) }, r.name) : r.name,
          r.place + " · " + (r.teams.join(", ") || "Unassigned") + " · Verified " + r.verified +
          " · Last clean check " + r.last + (r.returned ? " · Returned " + r.returned : ""),
          r.isolated ? "Single issue" : "Shared pattern", r.sustained ? "Held 90 days" : null,
          h("strong", { class: r.returns ? "off" : "" }, r.fixes + " verified · " + plural(r.returns, "return")))));
    } catch (error) { fill(body, soft(error.message), button("Retry", load)); }
  }
  load();
  return h("div", { class: "wrap operations history-view" }, h("h1", null, "Fix durability"), body);
}
