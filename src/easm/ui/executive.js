// The executive view: eight questions over all targets of a customer, each answered in a sentence. Every number opens
// what is behind it. The time line takes the whole page back to an earlier scan. figures.js does the counting.

import { RECENT, SOON, audits, ending, median, moment, read, routes, seenBy, series, trust, verdict } from "./figures.js";
import { calm, foldAway, unfold } from "./motion.js";
import { X, can, link, onLeave } from "./place.js";
import { copy, counter, fill, h, level, plural, scoreMark, svg, tip } from "./ui.js";
import { showOnly, showSection } from "./search.js";

const SHORT = 8; // rows of a list before "Show all"
const QUESTIONS = { verdict: "Are we exposed right now?", needs: "What needs a decision from me?", course: "Are we getting better or worse?", paths: "What could hurt us most?", work: "What do we fix first, and who does it?", estate: "Do we know everything we own?", audit: "Where do the audit controls stand?", trust: "How far can we trust this?" };
const EFFORT = { minutes: "Minutes", hours: "Hours", days: "Days" };
const DEPTH = { passive: "Public sources only", standard: "Standard scan", full: "Full scan" };

const on = (at, year) => new Date(at).toLocaleDateString(undefined, { day: "numeric", month: "short", ...(year ? { year: "numeric" } : {}) });
const lower = (text) => (/^[A-Z][a-z]/.test(text) ? text[0].toLowerCase() + text.slice(1) : text);
const both = (list) => (list.length < 3 ? list.join(" and ") : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`);
const ownerOf = (i) => i.owner || (i.target.supplier ? `${i.target.title} (supplier)` : "");
const lasted = (i) => (i.age ? plural(i.age, "day") : "less than a day");
const problems = (n) => plural(n, "problem");

let leaving = null; // ends what the last page listens to
onLeave(() => leaving?.abort());

export function executiveView(answer, since, customer) {
  leaving?.abort();
  leaving = new AbortController();
  const model = read(answer), line = series(model), end = model.days.length - 1, visit = since ? new Date(since).getTime() : null;
  let cur = end, versus = visit ? "visit" : null, owner = null, playing = 0, stage = -1, first = true, m, trusted;

  const said = h("span", { role: "status" }), back = h("button", { class: "btn small", hidden: true, onclick: () => seek(end) }, "Back to today");
  const start = h("button", { class: "btn small main", onclick: () => present(0) }, "Present");
  const step = h("span", { class: "num", role: "status" }), dots = h("div", { class: "dots", "aria-hidden": "true" }, Object.keys(QUESTIONS).map(() => h("i")));
  const stagebar = h("div", { class: "stagebar", hidden: true }, dots, step, h("button", { class: "btn small", "aria-label": "Previous question", onclick: () => present(Math.max(stage - 1, 0)) }, "←"), h("button", { class: "btn small", "aria-label": "Next question", onclick: () => present(stage + 1) }, "→"), h("button", { class: "btn small", onclick: () => present(-1) }, "Exit"));
  const boxes = Object.fromEntries(Object.entries(QUESTIONS).map(([id, question], n) => [id, h("section", { id: `q-${id}`, "aria-label": question })]));
  const order = Object.values(boxes);
  const demo = model.targets.length > 0 && model.targets.every((t) => t.demo || t.supplier) && model.targets.some((t) => t.demo);
  const root = h("div", { class: "wrap exec" },
    h("div", { class: "exec-top" }, h("div", { class: "grow" }, h("b", null, customer), h("span", { class: "soft" }, " External exposure, "), said, demo ? h("div", { class: "soft" }, "Demo data of a made-up company") : null), back, start, stagebar), order);

  const today = () => cur === end, scanned = () => trusted.some((t) => t.scan);
  const ask = (id) => h("p", { class: "ask" }, h("b", null, Object.keys(QUESTIONS).indexOf(id) + 1), QUESTIONS[id]);

  // ---- parts that several sections use ----

  // One panel per section. It unfolds under what was pressed, and pressing again folds it away.
  function panel() {
    const box = h("div", { class: "detail", hidden: true });
    let shown = null;
    const press = (button, make, under) => {
      shown?.setAttribute("aria-expanded", "false");
      if (shown === button) return (shown = null), foldAway(box);
      shown = button;
      button.setAttribute("aria-expanded", "true");
      fill(box, h("div", { class: "stack" }, make()));
      under?.append(box);
      return unfold(box);
    };
    return { box, press };
  }

  const issueLink = (i) => link(i.target.name, "map", i.id);
  const more = (list, draw) => {
    const box = h("div", { class: "rows" });
    const paint = (n) => fill(box, list.slice(0, n).map(draw), list.length > n ? h("button", { class: "btn small", onclick: () => paint(list.length) }, `Show all ${list.length}`) : null);
    paint(SHORT);
    return box;
  };
  const issueRows = (list, right) => (list.length ? more(list, (i) => h("a", { class: "row", href: issueLink(i) }, scoreMark(i.score),
    h("span", { class: "grow" }, i.title, h("span", { class: "host soft" }, i.host)), h("span", { class: "soft" }, right(i)))) : h("p", { class: "soft" }, "Nothing here."));
  const plainRows = (list) => more(list, ([left, right, href, onclick]) => h(href ? "a" : "div", { class: "row", href, onclick }, h("span", { class: "grow host" }, left), h("span", { class: "soft" }, right)));
  const targetLinks = (label, list, view, choose) => h("div", { class: "acts" }, list.map((t) => h("a", { class: "link", href: link(t.name, view), onclick: choose }, list.length > 1 ? `${label}: ${t.title}` : label)));
  const message = (label, intro, list) => h("button", { class: "btn small", onclick: (e) => copy([intro, "", ...list.map((i) => `- ${i.title} on ${i.host}: open for ${lasted(i)}${i.limit ? `, target ${i.limit}` : ""}${i.owner ? ` (${i.owner})` : ""}`)].join("\n"), e.currentTarget) }, label);
  const targetsOf = (list) => [...new Set(list.map((i) => i.target))];

  const facts = (i) => [
    h("dl", { class: "about" }, [["Risk", i.risk], ["First step", i.step], ["Owner", ownerOf(i) || `Nobody yet. Suggested: ${i.hint}`], ["Effort", EFFORT[i.effort] || "Unknown"],
      ["Open for", lasted(i) + (i.limit ? `, target ${i.limit}` : "")], ["Found at", i.target.title + (i.target.supplier ? " (supplier)" : "")], ["Ticket", i.ticket]].filter(([, text]) => text).map(([name, text]) => [h("dt", null, name), h("dd", null, text)])),
    h("div", { class: "acts" }, h("a", { class: "link", href: issueLink(i) }, "Open it with its evidence and steps"))];

  // ---- 1. are we exposed right now? ----

  function compared() {
    if (versus === "visit" && visit && visit < model.days[cur].at) return { was: moment(model, (t) => seenBy(t, visit)), text: `at your last visit, ${on(visit)}`, value: "visit" };
    const n = versus !== "visit" && versus !== null && versus < cur ? versus : cur - 1;
    return n < 0 ? null : { was: moment(model, model.days[n].at), text: `on ${on(model.days[n].shown)}`, value: n };
  }

  function caveat() {
    const gaps = trusted.filter((t) => t.gaps.length), ages = trusted.filter((t) => t.scan).map((t) => t.days), oldest = Math.max(...ages), keys = Math.max(0, ...trusted.map((t) => t.scan?.no_key || 0));
    return h("button", { class: `caveat${gaps.length ? " warn" : ""}`, onclick: () => jump("trust") },
      today() ? null : `You are looking at ${on(model.days[cur].shown, true)}, with the status that each problem had that day. Scores and owners are today's. `,
      ages.length ? `Based on scans ${oldest ? `up to ${plural(oldest, "day")} old` : "of the same day"} across ${plural(ages.length, "target")}. ` : "There is no scan to go by. ",
      gaps.slice(0, 2).map((t) => `${t.target.title} ${both(t.gaps)}. `), gaps.length > 2 ? `${plural(gaps.length - 2, "more target has", "more targets have")} a gap. ` : null,
      keys ? `${plural(keys, "source")} that ${keys === 1 ? "needs" : "need"} a key ${keys === 1 ? "was" : "were"} not asked. ` : null, h("u", null, "How far to trust this"));
  }

  function verdictPart(box) {
    const state = verdict(m, trusted), worst = m.urgent[0], n = m.urgent.length, left = m.open.length;
    const label = { act: "Act now", watch: "Keep going", unsure: "Not certain", steady: "Steady" }[state];
    const title = n ? (n === 1 ? "One problem needs attention now" : `${n} problems need attention now`)
      : !scanned() ? "Nothing has been scanned yet" : left ? `Nothing critical was found. ${plural(left, "smaller problem remains", "smaller problems remain")}` : "No open problems were found";
    const late = m.late.length ? `${plural(m.late.length, "of them is", "of them are")} past the fix-time target.` : left ? "None of them is past its fix-time target." : "Keep the scans running so that this stays true.";
    const lead = n ? [`First, ${lower(worst.title)} on `, h("span", { class: "host" }, worst.host), ". ", worst.exploited ? "Attackers use this today. " : null, `${worst.age ? `It has been open ${plural(worst.age, "day")}` : `It was found ${today() ? "today" : "that day"}`}${worst.over ? ` against a target of ${worst.limit}` : ""}.`]
      : [scanned() ? late : null, !scanned() ? "So nobody knows what is exposed. Start a scan to find out." : state === "unsure" ? " The scans have gaps, so there may be more than this." : null];

    const than = compared(), open = panel(), who = (i) => ownerOf(i) || "Nobody yet";
    const figures = [
      ["open", "Open problems", 1, who, "Seen by a scan, and not proven fixed since."],
      ["urgent", "Critical", 1, who, "Critical means a score of 80 or more."],
      ["wild", "Attacked in the wild", 1, who, "They use a weakness from CISA's list of the ones attackers use."],
      ["late", "Past target", 1, (i) => `${plural(i.over, "day")} over`, `The targets are ${model.deadlines.critical} days for critical and ${model.deadlines.high} days for high.`],
      ["recent", `Proven fixed, ${RECENT} days`, -1, (i) => `${ownerOf(i) || "Owner unknown"}, ${on(i.gone)}`, "A later scan looked at the same place, and the problem was gone."],
    ];
    const numbers = h("div", { class: "numbers rise", vars: { "--n": 3 } }, figures.map(([key, text, bad, right, about]) => {
      const list = m[key], was = than?.was[key].length, change = than ? list.length - was : 0;
      const button = h("button", { "aria-expanded": "false", class: bad > 0 && key !== "open" && list.length ? "hot" : null, onclick: () => open.press(button, () => [
        h("h3", null, text), h("p", { class: "soft" }, about), issueRows(list, right),
        key === "recent" && m.closed.length ? h("p", { class: "soft" }, `${plural(m.closed.length, "more was", "more were")} closed by hand. No scan has proven ${m.closed.length === 1 ? "it" : "them"} yet, so ${m.closed.length === 1 ? "it isn't" : "they aren't"} counted.`) : null,
        key === "open" && list.length ? targetLinks("Go to Exposure", targetsOf(list), "map") : null]) },
        h("b", null, counter(`exec-${key}`, list.length, first ? was ?? 0 : undefined)), h("span", null, text),
        than ? h("small", { class: change * bad > 0 ? "hot" : change * bad < 0 ? "good" : "soft" }, change ? `${Math.abs(change)} ${change > 0 ? "more" : "fewer"}` : "No change") : null);
      return button;
    }));
    const pick = cur > 0 || visit ? h("label", { class: "versus" }, "Compared with", h("select", { onchange: (e) => { versus = e.target.value === "visit" ? "visit" : Number(e.target.value); draw(["verdict"]); boxes.verdict.querySelector("select").focus(); } },
      visit && visit < model.days[cur].at ? h("option", { value: "visit", selected: than?.value === "visit" }, `your last visit, ${on(visit, true)}`) : null,
      model.days.slice(0, cur).map((d, n) => h("option", { value: String(n), selected: than?.value === n }, `the scan of ${on(d.shown, true)}`)).reverse())) : null;
    fill(box, ask("verdict"), h("p", { class: `mood ${state} rise` }, h("i"), label), h("h1", { class: "rise", vars: { "--n": 1 } }, title),
      h("p", { class: "say rise", vars: { "--n": 2 } }, lead), caveat(), scanned() ? [numbers, open.box, than ? pick : h("p", { class: "note" }, "This is the first scan, so there is nothing to compare it with.")] : null);
  }

  // ---- 2. what needs a decision? ----

  function decisions() {
    const items = [], own = model.targets.filter((t) => !t.supplier && !t.error);
    if (m.late.length) {
      const i = m.late[0];
      items.push([`${plural(m.late.length, "problem is", "problems are")} past the fix-time target`, `${i.title} has been open ${plural(i.age, "day")}. The target for ${level(i.score)} is ${i.limit}.`, "Ask for a date",
        () => [issueRows(m.late, (x) => `${ownerOf(x) || "Nobody yet"}, ${plural(x.over, "day")} over`), message("Copy a request for dates", "These problems are past their fix-time target. By when will each of them be fixed?", m.late)]]);
    }
    if (m.unowned.length) {
      const i = m.unowned[0];
      items.push([`${m.unowned.length} of ${plural(m.open.length, "open problem has", "open problems have")} nobody responsible`, `The highest is “${i.title}” on ${i.host}. The ${lower(i.hint)} could fix it in ${i.effort}.`, "Name an owner",
        () => [issueRows(m.unowned, (x) => `Suggested: ${x.hint}`), h("p", { class: "soft" }, can("analyst") ? "Open a problem and press Assign. You can name an owner for the whole host there, too." : "An analyst can assign them.")]]);
    }
    for (const t of model.targets.filter((x) => x.supplier)) {
      const theirs = m.open.filter((i) => i.target === t);
      if (theirs.length) items.push([`${t.title}, a supplier, has ${plural(theirs.length, "open problem")}`, `The highest: ${lower(theirs[0].title)} on ${theirs[0].host}. Only they can fix it.`, "Raise it with them",
        () => [issueRows(theirs, () => "Theirs to fix"), message("Copy a message to them", "We looked at your systems from the outside, using public sources only, and found these open problems. When will they be fixed?", theirs)]]);
    }
    if (!today()) return items;
    const { accepted, permissions } = ending(model, m);
    if (permissions.length) items.push([`${plural(permissions.length, "permission")} to scan ${permissions.length === 1 ? "ends" : "end"} soon`, `Without it, the scans of ${both(permissions.slice(0, 3).map((t) => t.title))} stop.`, "Renew or let it end",
      () => plainRows(permissions.map((t) => [t.title, `${t.expired ? "Ended" : "Until"} ${on(`${t.expires}T00:00`, true)}`, link("~settings", "targets", t.name)]))]);
    if (accepted.length) items.push([`${plural(accepted.length, "accepted risk")} ${accepted.length === 1 ? "ends" : "end"} soon`, `${accepted[0].title} on ${accepted[0].host} was accepted until ${on(`${accepted[0].until}T00:00`)}. After that it counts as open again.`, "Accept again or fix",
      () => issueRows(accepted, (i) => `Until ${on(`${i.until}T00:00`, true)}`)]);
    const keys = Math.max(0, ...trusted.map((t) => t.scan?.no_key || 0)), apart = own.filter((t) => t.scans.length && !t.cloud), nameless = [...new Set(own.flatMap((t) => t.cloud?.no_list || []))];
    if (keys || apart.length || nameless.length) items.push(["The scans can't see everything they could", [
      keys ? `${plural(keys, "public source needs", "public sources need")} a key and ${keys === 1 ? "was" : "were"} not asked.` : null, apart.length ? `No cloud account was compared for ${both(apart.slice(0, 3).map((t) => t.title))}.` : null,
      nameless.length ? `The addresses of ${both(nameless)} are not known here, so systems there can't be recognized.` : null].filter(Boolean).join(" "), "Decide what to connect",
      () => [plainRows(trusted.map(({ target: t, scan }) => [t.title, [scan?.no_key ? `${plural(scan.no_key, "source")} without a key` : null, apart.includes(t) ? "no cloud account compared" : null, t.cloud?.no_list.length ? `no address list of ${both(t.cloud.no_list)}` : null].filter(Boolean).join(", "), link(t.name, "assets")]).filter(([, missing]) => missing)),
      can("admin") ? h("div", { class: "acts" }, h("a", { class: "link", href: link("~settings", "integrations") }, "Add keys in Settings")) : h("p", { class: "soft" }, "An admin can add keys in Settings. Cloud accounts are compared in Assets, under Cloud match.")]]);
    const idle = own.flatMap((t) => (t.retire?.some || []).map((r) => ({ ...r, target: t }))), many = own.reduce((n, t) => n + (t.retire?.count || 0), 0);
    if (many) items.push([`${plural(many, "system looks", "systems look")} unused`, `Each one can be attacked and may serve nobody. For example ${idle[0].host}: ${lower(idle[0].reason)}`, "Review and shut down",
      () => [plainRows(idle.map((r) => [r.host, r.reason])), targetLinks("See their pictures in Assets", own.filter((t) => t.retire?.count), "assets", () => showSection("retire"))]]);
    return items;
  }

  function needsPart(box) {
    const items = decisions(), open = panel(), { accepted, permissions } = ending(model, m);
    fill(box, ask("needs"), h("h2", null, items.length ? `${plural(items.length, "thing")} that only a manager can settle` : "Nothing is waiting for you"),
      items.length ? h("ol", { class: "needs" }, items.map(([title, why, act, make], n) => {
        const button = h("button", { class: "rise", vars: { "--n": n }, "aria-expanded": "false", onclick: () => open.press(button, () => [h("h3", null, title), make()], button.parentNode) },
          h("b", null, n + 1), h("span", null, h("h3", null, title), h("span", { class: "soft" }, why)), h("span", { class: "do" }, act));
        return h("li", null, button);
      })) : null,
      h("p", { class: "note" }, today() ? (accepted.length || permissions.length ? null : `No accepted risk and no permission to scan ends in the next ${SOON} days.`) : "Blind spots, unused systems and what ends soon are only shown for today."));
  }

  // ---- 3. are we getting better? The slider stays in the page while the rest is drawn again ----

  const title3 = h("h2"), chartBox = h("div"), three = h("div", { class: "three" });
  const play = h("button", { class: "btn small", onclick: () => (playing ? (stop(), draw()) : replay()) });
  const slider = h("input", { type: "range", min: 0, max: end, value: String(end), "aria-label": "Go to a scan", oninput: () => { stop(); goTo(Number(slider.value)); } });
  const key = (cls, text) => h("span", null, h("i", { class: cls }), text);
  fill(boxes.course, ask("course"), title3, chartBox,
    end > 0 ? h("div", { class: "scrub" }, calm() ? null : play, slider, h("div", { class: "keys" }, key("new", "New"), key("fixed", "Proven fixed"))) : null,
    end > 0 ? h("p", { class: "note" }, "Drag to any scan, and the whole page shows that day. The count can also rise because a scan looked deeper or a target was added, so read it together with the two bars.") : null, three);

  function coursePart() {
    const upto = line.slice(0, cur + 1), added = upto.reduce((n, p) => n + p.added, 0), fixed = upto.reduce((n, p) => n + p.fixed, 0), from = on(line[0].shown);
    title3.textContent = !scanned() ? "Nothing can be said before the first scan" : !cur ? `The first scan found ${problems(line[0].open)}` : added > fixed ? `Problems appear faster than they are closed: ${added} new and ${fixed} fixed since ${from}`
      : added < fixed ? `Problems are closed faster than they appear: ${fixed} fixed and ${added} new since ${from}` : added ? `As many problems were closed as appeared: ${added} since ${from}` : `Nothing appeared and nothing was fixed since ${from}`;
    slider.value = String(cur);
    slider.setAttribute("aria-valuetext", on(line[cur].shown, true));
    play.textContent = playing ? "Stop" : "Replay from the start";
    fill(chartBox, end > 0 ? chart() : h("p", { class: "soft" }, "Two scans are needed to draw a trend."));
    const oldest = m.urgent.length ? Math.max(...m.urgent.map((i) => i.age)) : null, typical = median(m.fixed);
    const cell = (value, text) => h("div", null, h("b", null, value), h("span", { class: "soft" }, text));
    fill(three, scanned() ? [cell(oldest === null ? "None" : plural(oldest, "day"), oldest === null ? "No critical problem is open" : `Oldest critical problem, target ${model.deadlines.critical}`),
      cell(typical === null ? "–" : plural(typical, "day"), typical === null ? "Nothing has been proven fixed yet" : `Typical time to fix, from ${plural(m.fixed.length, "fix", "fixes")}`),
      cell(m.back.length, "Open again after a fix")] : null);
  }

  function chart() {
    const small = innerWidth < 780, W = small ? 400 : 860, H = small ? 250 : 280, L = 30, R = 74, top = 26, base = H - 112, mid = H - 58, bar = 32;
    const span = line[end].at - line[0].at || 1, high = Math.max(1, ...line.map((p) => p.open)), most = Math.max(1, ...line.map((p) => Math.max(p.added, p.fixed)));
    const x = (n) => L + ((W - L - R) * (line[n].at - line[0].at)) / span, y = (v) => base - ((base - top) * v) / high;
    const path = (list) => list.map((p, n) => `${n ? "L" : "M"}${x(n).toFixed(1)} ${y(p.open).toFixed(1)}`).join("");
    const shown = line.slice(0, cur + 1), cx = x(cur), cy = y(line[cur].open), wide = Math.max(3, Math.min(10, (W - L - R) / line.length / 2));
    const pic = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "course", role: "img", "aria-label": `Open problems went from ${line[0].open} on ${on(line[0].shown)} to ${line[cur].open} on ${on(line[cur].shown)}` },
      svg("line", { class: "base", x1: L, x2: W - R, y1: y(high), y2: y(high), "stroke-dasharray": "3 5" }), [base, mid].map((at) => svg("line", { class: "base", x1: L, x2: W - R, y1: at, y2: at })),
      svg("text", { x: L - 8, y: y(high) + 5, "text-anchor": "end" }, high), svg("text", { x: L - 8, y: base + 5, "text-anchor": "end" }, 0),
      svg("path", { class: "area", d: `${path(shown)}L${cx.toFixed(1)} ${base}L${L} ${base}Z` }), svg("path", { class: "ghost", d: path(line) }), svg("path", { class: "stroke", d: path(shown), pathLength: 1 }));
    line.forEach((p, n) => [["new", p.added], ["fixed", p.fixed]].forEach(([cls, v]) => {
      if (!v) return;
      const el = svg("rect", { class: `bar ${cls}${n > cur ? " later" : ""}`, x: x(n) - wide / 2, width: wide, y: cls === "new" ? mid - (bar * v) / most : mid, height: (bar * v) / most });
      el.style.setProperty("--n", Math.min(n, 12));
      pic.append(el);
    }));
    const ends = small ? 70 : 90;
    pic.append(svg("line", { class: "cursor", x1: cx, x2: cx, y1: top - 12, y2: mid + bar + 2 }), svg("circle", { class: "dot", cx, cy, r: 6 }), svg("text", { class: "last", x: cx + 11, y: cy - 9 }, `${line[cur].open} open`));
    const date = (n, anchor) => svg("text", { x: x(n), y: H - 4, "text-anchor": anchor }, on(line[n].shown));
    if (cx - L > ends || !cur) pic.append(date(0, "start"));
    if (cur) pic.append(date(cur, cx - L <= ends ? "start" : "middle"));
    if (x(end) - cx > ends) pic.append(date(end, "middle"));
    line.forEach((p, n) => {
      const left = n ? (x(n) + x(n - 1)) / 2 : 0, right = n < end ? (x(n) + x(n + 1)) / 2 : W;
      const zone = svg("rect", { class: "zone", x: left, y: 0, width: right - left, height: H - 18 });
      zone.addEventListener("click", () => seek(n));
      tip(zone, () => h("div", { class: "why" }, h("strong", null, on(p.shown, true)), [["Open", p.open], ["New", p.added], ["Proven fixed", p.fixed], ...(p.back ? [["Came back", p.back]] : [])].map(([name, v]) => h("div", null, name, h("b", null, v))),
        h("span", null, p.who.length ? `Scanned: ${both(p.who.slice(0, 4))}` : "Checks and decisions since the last scan")));
      pic.append(zone);
    });
    return pic;
  }

  // ---- 4. what could hurt us most? ----

  function pathsPart(box) {
    const list = routes(model, m, today()), open = panel();
    const stopAt = (i) => {
      const button = h("button", { class: "port", "aria-expanded": "false", onclick: () => open.press(button, () => [h("h3", null, i.title), facts(i)], button.closest(".path")) }, scoreMark(i.score), h("span", null, h("b", null, i.title), h("span", { class: "host soft" }, i.host)));
      return button;
    };
    fill(box, ask("paths"), h("h2", null, list.length ? `${plural(list.length, "combination is", "combinations are")} worse than the single problems` : scanned() ? "No open problems add up to a path" : "Nothing can be said before the first scan"),
      list.slice(0, 3).map((p, k) => h("div", { class: "path" }, h("h3", null, p.title), h("p", { class: "soft" }, p.why),
        h("div", { class: "way" }, stopAt(p.from), h("ul", { class: p.doors.length > 1 ? "doors" : "doors one" }, h("i", { class: "rail", "aria-hidden": "true" }), p.doors.map((i, n) => h("li", { vars: { "--n": n + k * 2 } }, stopAt(i))))))),
      list.length ? h("div", { class: "acts" }, calm() ? null : h("button", { class: "link", onclick: () => go(box) }, "Trace the routes again"), list.length > 3 ? h("span", { class: "soft" }, `${list.length - 3} more in Exposure, under Worse together`) : null) : null,
      list.length ? h("p", { class: "note" }, "A path says that the pieces are there. It doesn't say that somebody took it.") : null);
  }

  // ---- 5. what first, and who? ----

  function workPart(box) {
    const teams = Map.groupBy(m.open, ownerOf), ranked = [...teams].sort((a, b) => (b[0] === "") - (a[0] === "") || b[1].length - a[1].length), most = Math.max(1, ...ranked.map(([, l]) => l.length));
    if (owner !== null && !teams.has(owner)) owner = null;
    const all = owner === null ? m.open : teams.get(owner), list = all.slice(0, 5), quick = m.open.filter((i) => i.effort === "minutes").length, open = panel();
    const choose = (name) => {
      owner = owner === name ? null : name;
      draw(["work"]);
      box.querySelector(owner === null ? ".owner" : '.owner[aria-pressed="true"]')?.focus({ preventScroll: true });
    };
    fill(box, ask("work"), h("h2", null, !scanned() ? "Nothing can be said before the first scan" : !m.open.length ? "Nothing is waiting to be fixed" : quick ? `${quick} of ${plural(m.open.length, "open problem")} ${quick === 1 ? "takes" : "take"} only minutes to fix` : `${plural(m.open.length, "problem is", "problems are")} waiting to be fixed`),
      h("div", { class: "split" },
        h("div", { class: "stack" }, h("ol", { class: "first" }, list.map((i, n) => {
          const name = ownerOf(i);
          const button = h("button", { class: "rise", vars: { "--n": n }, "aria-expanded": "false", onclick: () => open.press(button, () => facts(i), button.parentNode) }, scoreMark(i.score),
            h("span", null, h("b", null, i.title), h("span", { class: "host soft" }, i.host), h("span", { class: "soft" }, name || [h("span", { class: "mark" }, "Nobody yet"), `, suggested: ${i.hint}`], i.exploited ? ". Attackers use this today" : null)),
            h("span", { class: "soft age" }, i.over ? h("b", { class: "hot" }, `${plural(i.over, "day")} over`) : null, i.age ? `open ${plural(i.age, "day")}` : today() ? "found today" : "found that day"));
          return h("li", null, button);
        })), m.open.length ? h("p", { class: "note" }, `The top ${list.length} of ${all.length}${owner === null ? "" : ` for ${owner || "nobody"}`}, by score. `, owner === null ? null : h("button", { class: "link", onclick: () => choose(owner) }, "Show everyone")) : null),
        h("div", { class: "stack loose" }, ranked.length ? h("div", { class: "stack" }, h("h3", null, "Open work by owner"), h("div", null, ranked.map(([name, l], n) => h("button", { class: `owner${name ? "" : " nobody"}`, "aria-pressed": String(owner === name), onclick: () => choose(name) },
          h("span", null, name || "Nobody yet"), h("b", { class: "num" }, l.length), h("i", { vars: { "--share": `${(100 * l.length) / most}%`, "--n": n } }))))) : null,
        h("div", { class: "stack" }, h("h3", null, "Proven fixed lately"), m.fixed.length ? h("ul", { class: "credit" }, m.fixed.slice(0, 3).map((i) => h("li", null, h("a", { href: issueLink(i) }, h("b", { class: "good", "aria-hidden": "true" }, "✓ "), i.title), h("div", { class: "soft" }, `${ownerOf(i) || "Owner unknown"}, ${on(i.gone)}`)))) : h("p", { class: "soft" }, "Nothing has been proven fixed yet.")))));
  }

  // ---- 6. do we know what we own? Always as of today: the past of an asset is not kept that exactly ----

  function estatePart(box) {
    const known = model.targets.filter((t) => t.scans.length), sum = (f) => known.reduce((n, t) => n + f(t), 0), total = sum((t) => t.systems), idle = sum((t) => t.retire.count), away = sum((t) => t.rejected), open = panel();
    const having = (name) => known.filter((t) => (name === "unseen" ? t.cloud?.unseen : t[name])?.count);
    const rows = (name, right) => having(name).flatMap((t) => t[name].some.map((x) => [x.host || x, right(t, x)]));
    const tiles = [
      ["Systems found", total, () => [h("h3", null, "By target"), plainRows(known.map((t) => [t.title + (t.supplier ? " (supplier)" : ""), plural(t.systems, "system"), link(t.name, "assets"), () => showOnly({})])), away ? h("p", { class: "soft" }, `${plural(away, "more was", "more were")} said to be not yours, and ${away === 1 ? "isn't" : "aren't"} counted.`) : null]],
      ["New since the scan before", sum((t) => t.fresh.count), () => [h("h3", null, "Appeared lately"), plainRows(rows("fresh", (t) => t.title)), targetLinks("See what changed", having("fresh"), "changes")]],
      ["Still to be confirmed", sum((t) => t.unsure.count), () => [h("h3", null, "Are these yours?"), h("p", { class: "soft" }, "The scans can't show that both the name and the server are yours, so a person has to say it."), plainRows(rows("unsure", (t) => t.title)), targetLinks("Confirm them in Assets", having("unsure"), "assets", () => showSection("review"))]],
      ["On a vendor's server", sum((t) => t.vendor.count), () => [h("h3", null, "Your name, somebody else's server"), h("p", { class: "soft" }, "You answer for what is shown there, but only the vendor can patch the machine."), plainRows(rows("vendor", (t) => t.title)), targetLinks("Go to Assets", having("vendor"), "assets", () => showOnly({ mine: ["vendor"] }))]],
      ["Could be shut down", idle, () => [h("h3", null, "Look unused"), plainRows(rows("retire", (t, x) => x.reason)), targetLinks("See their pictures in Assets", having("retire"), "assets", () => showSection("retire"))]],
      ["In your cloud, never seen", known.some((t) => t.cloud) ? sum((t) => t.cloud?.unseen.count || 0) : null, () => [h("h3", null, "In a cloud account, but not found by a scan"), known.some((t) => t.cloud) ? null : h("p", { class: "soft" }, "No cloud account has been compared yet."),
        plainRows(having("unseen").flatMap((t) => t.cloud.unseen.some.map((x) => [x.name, x.kind]))), targetLinks("See them in Assets", having("unseen"), "assets", () => showSection("unseen"))]],
    ];
    if (!known.length) return fill(box, ask("estate"), h("h2", null, "No scan has looked for your systems yet"));
    fill(box, ask("estate"), h("h2", null, `${plural(total, "system faces", "systems face")} the internet${idle ? `, and ${plural(idle, "of them looks", "of them look")} unused` : ""}`),
      h("div", { class: "numbers small" }, tiles.map(([text, value, make]) => {
        const button = h("button", { "aria-expanded": "false", onclick: () => open.press(button, make) }, h("b", null, value === null ? "–" : first ? counter(`exec-${text}`, value, 0) : value), h("span", null, text));
        return button;
      })), open.box, today() ? null : h("p", { class: "note" }, "These figures are from the latest scans, not from the day you are looking at."));
  }

  // ---- 7. where do the audit controls stand? ----

  function auditPart(box) {
    const frames = audits(model, m), all = [...frames.values()].flat(), bad = all.filter((c) => c.open).length, open = panel();
    let n = 0;
    fill(box, ask("audit"), h("h2", null, all.length ? `The scans say something about ${plural(all.length, "control")}, and ${plural(bad, "has", "have")} open findings` : scanned() ? "No finding touches an audit control" : "Nothing can be said before the first scan"),
      [...frames].map(([name, list]) => h("div", { class: "frame" }, h("h3", null, name), h("div", { class: "cells" }, list.map((c) => {
        const kind = c.open ? "open" : c.fixed ? "fixed" : "other", counts = [`${c.open} open`, `${c.fixed} proven fixed`, `${c.accepted} accepted`, ...(c.closed ? [`${c.closed} closed by hand`] : [])].join(", ");
        const cell = h("button", { class: kind, vars: { "--n": n++ }, "aria-expanded": "false", "aria-label": `${c.control}, ${c.about}: ${counts}`, tip: () => h("div", null, h("strong", null, `${c.control}: ${c.about}`), h("div", null, counts)),
          onclick: () => open.press(cell, () => [h("h3", null, `${name} ${c.control}: ${c.about}`), h("p", null, `${counts}.`), issueRows(m.open.filter((i) => i.controls.includes(c.key)), (i) => ownerOf(i) || "Nobody yet"),
            h("div", { class: "acts" }, [...c.targets].map((t) => h("a", { class: "link", download: "", href: `${X(t.name)}/export/evidence.csv` }, `Audit evidence${c.targets.size > 1 ? ` of ${t.title}` : ""} (CSV)`)))]) });
        return cell;
      })), h("span", { class: "soft" }, `${list.filter((c) => c.open).length} of ${list.length} with open findings`))),
      open.box, all.length ? h("div", { class: "keys" }, key("cell open", "Open findings"), key("cell fixed", "Only proven fixes"), key("cell other", "Only accepted, or closed without a proof")) : null,
      h("p", { class: "note" }, "This is evidence from outside scans. It covers a small part of each framework, and it does not show that you comply."));
  }

  // ---- 8. how far can we trust this? ----

  function trustPart(box) {
    const gaps = trusted.filter((t) => t.scan && t.gaps.length), n = trusted.length, unseen = m.unseen.length, ages = trusted.filter((t) => t.scan).map((t) => t.days), oldest = Math.max(...ages);
    fill(box, ask("trust"), h("h2", null, !n ? "There is nothing to judge yet" : `${ages.length === n ? `Every target was scanned ${oldest ? `in the last ${oldest === 1 ? "day" : `${oldest} days`}` : "on that day"}` : `${n - ages.length} of ${plural(n, "target")} ${n - ages.length === 1 ? "has" : "have"} no scan to go by`}. ${gaps.length ? `${plural(gaps.length, "scan has", "scans have")} a gap` : ages.length ? "No check failed" : ""}`),
      h("ul", { class: "targets" }, trusted.map(({ target: t, scan, days, gaps: why }, k) => h("li", { class: "rise", vars: { "--n": k } },
        h("div", null, h("a", { class: "strong", href: link(t.name, "map") }, t.title), h("div", { class: "soft" }, t.supplier ? "Supplier. " : null, h("span", { class: "host" }, t.domains.join(", ")))),
        h("div", null, !scan ? "Never" : days ? `${plural(days, "day")} ago` : today() ? "Today" : "That day", scan ? h("div", { class: "soft" }, DEPTH[scan.profile] || scan.profile) : null),
        h("div", null, why.length ? h("div", { class: "warn strong" }, `It ${both(why)}`) : h("div", { class: "good strong" }, "Every check ran"), scan?.failed.length ? h("div", { class: "soft" }, `Failed: ${scan.failed.join(", ")}`) : null,
          h("div", { class: "soft" }, [...(scan?.blind || []), scan?.left_out ? `${plural(scan.left_out, "system")} left out as not yours` : null, t.stopped && today() ? "Scans are stopped" : null, t.expires ? `Permission ${t.expired ? "ended on" : "until"} ${on(`${t.expires}T00:00`, true)}` : "No permission to scan yet"].filter(Boolean).map((text) => h("div", null, text))),
          h("div", { class: "acts" }, h("a", { class: "link", href: link(t.name, "changes") }, "All its scans"), t.error ? null : h("a", { class: "link", href: `${X(t.name)}/export/report.html`, target: "_blank", rel: "noopener" }, "Report to print")))))),
      unseen ? h("p", { class: "note" }, `The latest scan could not check ${problems(unseen)} again. ${unseen === 1 ? "It stays" : "They stay"} open until a scan proves ${unseen === 1 ? "it" : "them"} gone.`) : null);
  }

  // ---- putting it on the page ----

  const PARTS = { verdict: verdictPart, needs: needsPart, course: coursePart, paths: pathsPart, work: workPart, estate: estatePart, audit: auditPart, trust: trustPart };

  function draw(which = Object.keys(PARTS)) {
    const day = model.days[cur];
    m = moment(model, day.at);
    trusted = trust(model, day.at, today());
    for (const id of which) {
      boxes[id].classList.remove("go"); // or its motion would start over with every step of the slider
      PARTS[id](boxes[id]);
    }
    fill(said, today() ? on(model.now, true) : h("span", { class: "mark" }, `replaying ${on(day.shown, true)}`));
    back.hidden = today();
    root.classList.toggle("replaying", !today());
  }

  // Everything rests in its final place, so nothing depends on this. It runs a section's motion once.
  function go(box) {
    if (calm()) return;
    box.classList.remove("go");
    void box.offsetWidth;
    box.classList.add("go");
    clearTimeout(box.timer);
    box.timer = setTimeout(() => box.classList.remove("go"), 2600);
  }
  const jump = (id) => {
    boxes[id].scrollIntoView({ behavior: calm() ? "auto" : "smooth", block: "start" });
    go(boxes[id]);
  };

  let waiting = 0;
  function goTo(n) {
    cur = Math.max(0, Math.min(end, n));
    cancelAnimationFrame(waiting);
    waiting = requestAnimationFrame(() => {
      // What is above gets longer or shorter with the day. The slider has to stay under the pointer.
      const was = slider.getBoundingClientRect().top;
      draw();
      if (was > 0 && was < innerHeight) root.parentNode.scrollTop += slider.getBoundingClientRect().top - was;
    });
  }
  function seek(n) {
    stop();
    goTo(n);
  }
  function stop() {
    clearInterval(playing);
    playing = 0;
  }
  function replay() {
    playing = setInterval(() => {
      if (!root.isConnected) return stop();
      if (cur + 1 >= end) stop();
      goTo(cur + 1);
    }, Math.max(150, Math.min(900, 14000 / end)));
    goTo(0);
  }

  // ---- presenting: one question at a time ----

  function present(n) {
    if (n >= order.length || (n < 0 && stage < 0)) return;
    const began = stage < 0 && n >= 0;
    stage = n;
    root.classList.toggle("presenting", n >= 0);
    order.forEach((box, k) => {
      box.classList.toggle("on", k === n);
      box.inert = n >= 0 && k !== n;
    });
    [...dots.children].forEach((dot, k) => dot.classList.toggle("on", k <= n));
    start.hidden = n >= 0;
    stagebar.hidden = n < 0;
    if (began) document.documentElement.requestFullscreen?.().catch(() => {}); // it works without, too
    if (n < 0) {
      if (document.fullscreenElement) document.exitFullscreen();
      return start.focus({ preventScroll: true });
    }
    step.textContent = `${n + 1} of ${order.length}`;
    const id = Object.keys(PARTS)[n];
    first = true;
    draw([id]);
    first = false;
    jump(id);
  }
  const { signal } = leaving;
  addEventListener("keydown", (e) => {
    if (stage < 0 || !root.isConnected || e.target.closest?.("input, select, dialog") || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === "ArrowRight" || e.key === "PageDown") present(stage + 1);
    else if (e.key === "ArrowLeft" || e.key === "PageUp") present(Math.max(stage - 1, 0));
    else if (e.key === "Escape") present(-1);
    else return;
    e.preventDefault();
  }, { signal });
  document.addEventListener("fullscreenchange", () => !document.fullscreenElement && root.isConnected && stage >= 0 && present(-1), { signal });
  addEventListener("hashchange", () => document.fullscreenElement && document.exitFullscreen(), { signal });

  draw();
  first = false;
  const watch = new IntersectionObserver((seen) => seen.forEach((e) => {
    if (!e.isIntersecting) return;
    watch.unobserve(e.target);
    go(e.target);
  }), { rootMargin: "0px 0px -6% 0px" });
  order.forEach((box) => watch.observe(box));
  signal.addEventListener("abort", () => (stop(), watch.disconnect()));
  root.busy = () => stage >= 0 || !today() || playing || !!root.querySelector(".detail:not([hidden])");
  return root;
}
