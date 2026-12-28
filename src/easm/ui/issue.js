// One exposure as a card: a single line until it is opened, then what it means, where it
// came from, how to close it, and a button that proves it is closed.

import { askSheet } from "./ask.js";
import { get, post } from "./api.js";
import { X, can } from "./place.js";
import { beckon, calm, foldAway, land, refuse, unfold } from "./motion.js";
import { ago, copy, day, dialog, download, fill, h, scoreMark, sheetHead, toast } from "./ui.js";

// Several steps often happen on one host (name, port, page), so they share one stop.
export function trail(path, domains = []) {
  const stops = [];
  for (const step of path || []) {
    if (step.type === "FINDING") continue;
    const fallback = step.type.toLowerCase().replaceAll("_", " ");
    const value = step.value || "", host = value.replace(/^\w+:\/\//, "").split(/[/:?#]/)[0] || stops.at(-1)?.host || fallback;
    if (stops.at(-1)?.host !== host) stops.push({ host, steps: [] });
    stops.at(-1).steps.push(step.label || step.text || value || fallback);
  }
  const short = (host) => {
    const domain = domains.find((d) => host.endsWith(`.${d}`));
    return domain ? host.slice(0, -domain.length - 1) : host;
  };
  return h("ol", { class: "trail", "aria-label": "How it was found" }, stops.map((stop) =>
    h("li", null, h("span", { class: "hop cut", tabindex: 0, tip: () => h("div", { class: "hops" }, stop.steps.map((s) => h("div", null, s))) }, short(stop.host)))));
}

const CHECKED = {
  gone: ["good", "Proven fixed"],
  "still-there": ["warn", "Still there"],
  unreachable: ["warn", "Couldn't reach it"],
  inconclusive: ["warn", "No clear answer"],
};

const EVENTS = {
  found: "First detected", seen: "Seen again", unseen: "Not reached", checked: "Fix checked",
  returned: "Exposure returned", reopened: "Reopened", accepted: "Risk accepted", assigned: "Owner changed",
  priority: "Priority recalculated", confidence: "Confidence changed", step: "Checklist updated", note: "Note", fixed: "Proven fixed", ticket_opened: "Ticket opened", ticket_updated: "Ticket updated",
};
function eventTitle(e) {
  if (e.event === "fixed" && e.actor) return "Closed by hand";
  if (e.event === "seen" && e.detail.startsWith("Severity changed")) return "Severity changed";
  return EVENTS[e.event] || e.event;
}

function historySheet(target, i) {
  const body = h("div", { class: "stack", role: "status" }, "Reading history…");
  const box = dialog("side", h("div", { class: "sheet" }, sheetHead("Issue history", () => box.dismiss()),
    h("div", null, h("h3", null, i.playbook.title), h("p", { class: "host" }, i.place)), body));
  get(`${X(target)}/issues/${i.id}/history`).then(({ events, states }) => {
    const [when, status] = states.at(-1);
    const proven = status === "fixed";
    const proof = () => {
      const report = [`Proof of fix · ${target}`, i.playbook.title, i.place, `Issue ${i.id}`, `First seen ${i.first_seen}`,
        `Last seen ${i.last_seen}`, `Proven fixed ${when}`, `Source: ${i.module}`, i.description,
        "", "History (UTC)", ...events.map((e) => [e.at, eventTitle(e), e.actor, e.detail, e.scan].filter(Boolean).join(" · "))];
      download(`${target}-proof-of-fix.txt`, report.join("\n"));
    };
    fill(body, proven ? h("div", { class: "tools" }, h("strong", { class: "good" }, `Proven fixed ${day(when)}`),
      h("button", { class: "link", onclick: proof }, "Download proof of fix")) :
      status === "closed" ? h("p", { class: "warn" }, "Closed by hand. No scan has verified this fix.") : null,
    h("ol", { class: "timeline" }, events.slice().reverse().map((e) => h("li", null,
      h("time", { datetime: e.at, class: "soft" }, new Date(e.at).toLocaleString()),
      h("h3", null, eventTitle(e)), h("p", null, e.detail), e.actor || e.scan ? h("small", { class: "soft" }, e.actor || e.scan) : null))));
  }).catch((e) => fill(body, h("p", { class: "hot" }, e.message)));
}

function checklist(i, target, may) {
  const steps = i.playbook.steps, progress = h("h4", { "aria-live": "polite" });
  const draw = () => {
    const count = steps.filter((text, n) => i.steps_done?.[n] === text).length;
    fill(progress, `Shared checklist · ${count} of ${steps.length}`);
    return count;
  };
  const tick = async (index, box) => {
    const list = box.closest(".steps"), inputs = [...list.querySelectorAll("input")];
    for (const input of inputs) input.disabled = true;
    try {
      const changed = await post(`${X(target)}/issues/${i.id}`, { action: "step", index, done: box.checked, text: steps[index] });
      i.steps_done = changed.steps_done;
      inputs.forEach((input, n) => { input.checked = i.steps_done?.[n] === steps[n]; });
      const check = list.closest(".inside")?.querySelector(".acts .btn.main");
      if (draw() === steps.length && check) beckon(check);
    } catch (e) {
      box.checked = !box.checked;
      toast(e.message, "bad");
    } finally {
      for (const input of inputs) input.disabled = false;
    }
  };
  draw();
  return h("section", null, progress, h("ol", { class: "steps" }, steps.map((text, n) => h("li", null, h("label", null,
    h("input", { type: "checkbox", checked: i.steps_done?.[n] === text, disabled: !may, onchange: (e) => tick(n, e.target) }),
    h("span", null, h("span", { class: "strike" }, text)))))));
}

function ticket(i) {
  const p = i.playbook || {};
  return [`# ${p.title || i.name}`, "", `**Where:** ${i.place}`, `**Priority:** ${i.score.value}/100 (${i.score.reasons.map((r) => r.label).join(", ")})`,
    i.cves.length ? `**CVE:** ${i.cves.join(", ")}` : null, `**First seen:** ${day(i.first_seen)}`, "", p.risk, "", "## How to close it", ...(p.steps || []).map((s, n) => `- [${i.steps_done?.[n] === s ? "x" : " "}] ${s}`), "",
    "## How it was found", ...i.path.filter((s) => s.label).map((s) => `1. ${s.label}${s.value ? ` (${s.value})` : ""}`)].filter((l) => l !== null).join("\n");
}

export function issueCard(i, { target, domains, open, busy, supplier, state, openIssue, ontoggle, onjob, refresh }) {
  const p = i.playbook || {}, closed = i.status === "fixed";
  const fold = h("div", { class: "fold" }, h("div", { id: `in-${i.id}` }));
  const card = h("article", { class: `card${open ? " open" : ""}`, "data-id": i.id },
    h("button", { "aria-expanded": String(!!open), "aria-controls": `in-${i.id}`, onclick: () => ontoggle(i.id) },
      scoreMark(i.score.value, i.score.reasons),
      h("span", { class: "grow" }, h("h3", { class: "cut" }, p.title || i.name), h("span", { class: "host cut" }, i.host || i.place)),
      h("span", { class: "marks" },
        i.exploited ? h("span", { class: "mark hot", tip: "Attackers are using this right now" }, "Exploited") : null,
        i.returned ? h("span", { class: "mark", tip: "It was fixed before and came back" }, "Back") : null,
        i.new ? h("span", { class: "mark", tip: "New since the last scan" }, "New") : null)),
    fold);
  const draw = () => fill(fold.firstChild, inside(i, { target, domains, busy, supplier, state, openIssue, onjob, refresh, closed, p }));
  if (open) draw();
  card.fill = draw;
  return card;
}

// Other exposures that make this one worse.
function together(i, { paths, issues }, openIssue) {
  const mine = paths.filter((x) => i.paths.includes(x.id)), seen = new Set([i.id]);
  if (!mine.length) return null;
  const rows = mine.flatMap((x) => (x.start === i.id ? x.others : [x.start]).filter((id) => !seen.has(id) && seen.add(id)).map((id) => {
    const o = issues.find((y) => y.id === id);
    return h("button", { class: "row", tip: x.why, onclick: () => openIssue(id) }, h("span", { class: "grow" }, h("div", { class: "cut" }, o.playbook?.title || o.name), h("div", { class: "host soft cut" }, o.host)), scoreMark(o.score.value, o.score.reasons));
  }));
  const rest = rows.splice(4), list = h("div", { class: "rows" }, rows);
  if (rest.length) list.append(h("button", { class: "row soft", onclick: (e) => e.currentTarget.replaceWith(...rest) }, `${rest.length} more`));
  return h("section", { class: "stack" }, h("h4", null, "Worse together with"), list);
}

function inside(i, { target, domains, busy, supplier, state, openIssue, onjob, refresh, closed, p }) {
  const may = can("analyst");
  const extra = h("div", { hidden: true });
  const act = async (fields, done) => {
    try {
      await post(`${X(target)}/issues/${i.id}`, fields);
      toast(done, "good");
      await refresh();
      land(document.querySelector(`.card[data-id="${CSS.escape(i.id)}"] .acts`));
    } catch (e) {
      toast(e.message, "bad");
    }
  };
  // Pressing the same button again puts its form away.
  let shown = null;
  const show = async (what, node) => {
    const again = shown === what, had = shown;
    shown = again ? null : what;
    if (again) return foldAway(extra);
    fill(extra, node);
    node.querySelector("input").focus({ preventScroll: true });
    if (!had) await unfold(extra);
    node.scrollIntoView({ block: "nearest", behavior: calm() ? "auto" : "smooth" });
  };
  const assign = () => {
    const name = h("input", { type: "text", placeholder: p.owner_hint || "Team or person", value: i.owner || "", "aria-label": "Owner", maxlength: 80 });
    const parts = i.host.split("."), wider = domains.find((d) => i.host.endsWith(`.${d}`)) && parts.length > 3 ? `*.${parts.slice(1).join(".")}` : null;
    const range = h("select", { "aria-label": "For" }, h("option", { value: "" }, "Only this exposure"), i.host.includes(".") ? h("option", { value: i.host }, `Everything on ${i.host}`) : null, wider ? h("option", { value: wider }, `Everything below ${wider.slice(2)}`) : null);
    const save = async () => {
      if (!range.value) return act({ action: "assign", owner: name.value.trim() }, "Owner saved");
      try {
        await post(`${X(target)}/owners`, { what: range.value, owner: name.value.trim() });
        toast("Owner saved for later finds too", "good");
        await refresh();
      } catch (e) {
        toast(e.message, "bad");
      }
    };
    show("assign", h("form", { class: "mini", onsubmit: (e) => { e.preventDefault(); save(); } }, name, range,
      h("div", null, h("button", { class: "btn small main" }, "Save owner"))));
  };
  const accept = () => {
    const why = h("input", { type: "text", placeholder: "Why is this OK for now?", "aria-label": "Reason", maxlength: 300 });
    const until = (days) => new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);
    const pick = (days) => (why.value.trim() ? act({ action: "accept", until: until(days), reason: why.value.trim() }, `Accepted until ${day(until(days))}`) : (why.focus(), refuse(why), toast("Add a short reason first")));
    show("accept", h("div", { class: "mini" }, why, h("div", null, [[30, "30 days"], [90, "90 days"], [180, "6 months"]].map(([d, t]) => h("button", { class: "btn small", onclick: () => pick(d) }, t)))));
  };
  const note = () => {
    const text = h("input", { type: "text", placeholder: "What should others know?", "aria-label": "Note", maxlength: 1000 });
    show("note", h("form", { class: "mini", onsubmit: (e) => {
      e.preventDefault();
      text.value.trim() ? act({ action: "note", text: text.value.trim() }, "Note saved") : (text.focus(), refuse(text));
    } }, text, h("div", null, h("button", { class: "btn small main" }, "Save note"))));
  };
  const ticketed = async (e) => {
    const button = e.currentTarget;
    button.disabled = true;
    try {
      const made = await post(`${X(target)}/issues/${i.id}/ticket`);
      toast(i.ticket ? `${made.key} is up to date` : `${made.key} opened`, "good");
      await refresh();
    } catch (error) {
      button.disabled = false;
      toast(error.message, "bad");
    }
  };
  const t = i.ticket, system = state.target.tickets;
  const verify = async (confirm) => {
    try {
      onjob(await post(`${X(target)}/issues/${i.id}/verify`, confirm ? { confirm } : {}));
    } catch (e) {
      toast(e.message, "bad");
    }
  };
  // The gate wants a person for some tools, so the target has to be named.
  const askFirst = () => {
    const name = h("input", { type: "text", placeholder: `Type ${target} to confirm`, "aria-label": `Type ${target} to confirm`, autocomplete: "off", spellcheck: "false", oninput: () => {
      const ready = name.value.trim() === target;
      if (ready && go.disabled) beckon(go);
      go.disabled = !ready;
    } });
    const go = h("button", { class: "btn small main", disabled: true }, "Check");
    show("confirm", h("form", { class: "mini", onsubmit: (e) => { e.preventDefault(); if (!go.disabled) verify(target); } }, h("p", null, "This check is as loud as a full scan, so a person has to confirm it."), name, h("div", null, go)));
  };
  const cant = state.demo ? "This company is made up, so there is nothing to check" : i.needs_confirm && !can("owner") ? "Only an owner can start this check, because it is as loud as a full scan" : null;
  const check = i.last_check && CHECKED[i.last_check.result];
  return h("div", { class: "inside" },
    p.risk ? h("p", null, p.risk) : null,
    trail(i.path, domains),
    closed || !p.steps?.length ? null : checklist(i, target, may),
    h("div", { class: "acts" }, h("button", { class: "link", onclick: () => historySheet(target, i) }, "View history"),
      closed ? h("span", { class: i.manual ? "warn" : "good" }, i.manual ? "Closed by hand" : "Proven fixed") : null),
    h("details", { class: "evidence" }, h("summary", null, "Evidence and priority"),
      h("p", null, i.description || i.name), h("p", { class: "soft" }, `${i.module} · ${i.confidence} confidence · Last seen ${day(i.last_seen)}`),
      i.last_check ? h("p", null, i.last_check.detail) : null,
      h("h4", null, `Priority today · ${i.score.value}/100`),
      i.score.reasons.map((r) => h("div", { class: "tools" }, h("span", { class: "grow" }, r.label), h("b", null, r.points)))),
    check && i.last_check.at >= i.judged_at ? h("div", { class: `state ${check[0]}`, tip: i.last_check.detail }, `${check[1]}, ${ago(i.last_check.at)}`) : null,
    i.status === "accepted" ? h("div", { class: "state", tip: i.reason }, `Accepted until ${day(i.accepted_until)}`) : null,
    i.status === "unseen" ? h("div", { class: "state warn", tip: "The last scan didn't reach this place, so it may still be there." }, "Not seen lately, not proven fixed") : null,
    h("div", { class: "acts" },
      !may ? (i.owner ? h("span", { class: "soft" }, `Owner: ${i.owner}`) : null) : closed || i.status === "accepted" ? h("button", { class: "link", onclick: () => act({ action: "reopen" }, "Reopened") }, "Reopen") : [
        supplier ? null : h("button", { class: `btn small main${busy ? " checking" : ""}`, disabled: !!busy || !!cant, onclick: () => (i.needs_confirm ? askFirst() : verify()), tip: cant || "Scans only this spot" }, busy ? "Checking" : "Check if fixed"),
        h("button", { class: "link", onclick: assign, tip: i.owner_rule ? `From the rule for ${i.owner_rule}` : i.owner ? "Change the owner" : null }, i.owner ? `Owner: ${i.owner}` : "Assign"),
        i.last_check?.result === "unreachable" ? h("button", { class: "link", onclick: () => act({ action: "close", reason: "Shut down" }, "Marked as shut down") }, "It was shut down") : null,
        h("button", { class: "link", onclick: accept, tip: "Live with this risk until a date" }, "Accept"),
      ],
      may ? h("button", { class: "link", onclick: note, tip: "For your colleagues" }, "Note") : null,
      t ? (t.url ? h("a", { class: "link", href: t.url, target: "_blank", rel: "noopener noreferrer", tip: `Open in ${t.system}` }, t.key) : h("span", { tabindex: 0, tip: "A made-up ticket" }, t.key)) : null,
      t ? (may && t.behind && system ? h("button", { class: "link", tip: "Tell the ticket what changed", onclick: ticketed }, "Update ticket") : null)
        : may && system && !closed && i.status !== "accepted" ? h("button", { class: "link", tip: system === "Demo" ? "Made up here. Nothing is sent" : `In ${system}`, onclick: ticketed }, "Open ticket") : null,
      may && state.target.analyst ? h("button", { class: "link", tip: "Ask the language model", onclick: () => askSheet(state, i, openIssue) }, "Ask") : null,
      h("button", { class: "link", tip: "Copy as text", "aria-live": "polite", onclick: (e) => copy(ticket(i), e.currentTarget) }, "Copy")),
    extra,
    i.notes?.length ? h("ul", { class: "notes" }, i.notes.map((n) => h("li", null, h("p", null, n.text), h("span", { class: "soft" }, [n.actor, ago(n.at)].filter(Boolean).join(", "))))) : null,
    together(i, state, openIssue),
    h("div", { class: "meta" },
      h("span", { tip: `Last seen ${ago(i.last_seen)}` }, `Found ${ago(i.first_seen)}`),
      p.effort ? h("span", { tip: "Typical effort to close" }, `Takes ${p.effort}`) : null,
      i.likelihood ? h("span", { tip: "Chance of attack in the next 30 days (EPSS)" }, `${Math.min(99, Math.max(1, Math.round(i.likelihood * 100)))}% attack chance`) : null,
      i.cves.length ? h("span", { tip: i.cves.join(", ") }, i.cves[0], i.cves.length > 1 ? ` +${i.cves.length - 1}` : "") : null));
}
