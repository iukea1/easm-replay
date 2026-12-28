// Results belong to one target. Fix deadlines apply to every target of the current customer.
import { showOnly } from "./services.js";
import { assetSheet, needsReview } from "./views.js";
import { get, post } from "./api.js";
import { T, X, can, link } from "./place.js";
import { ago, choice, day, dialog, download, field, fill, form, h, plural, sheetHead, sure, toast } from "./ui.js";

const button = (label, onclick, cls = "link") => h("button", { type: "button", class: cls, onclick }, label);
const submit = (label) => h("button", { class: "btn main" }, label);
const stat = (n, label) => h("div", { class: "stat" }, h("b", null, n), h("span", null, label));
const percent = (n, total) => total ? Math.round(100 * n / total) + "%" : "—";
const heading = (name, ...actions) => h("div", { class: "tools" }, h("h1", { class: "grow" }, name), actions);
const guard = async (run) => {
  try { await run(); } catch (error) { toast(error.message, "bad"); }
};

function inventorySheet(target, replace, reload) {
  const area = h("textarea", { name: "text", rows: 9, required: true, placeholder: "www.example.com", spellcheck: "false" });
  const file = h("input", { type: "file", accept: ".csv,.txt,.jsonl", onchange: () => guard(async () => {
    if (file.files.length) area.value = await file.files[0].text();
  }) });
  const box = dialog("side", form("sheet entry", async ({ text }) => {
    await post(`${X(target)}/coverage`, { text });
    await box.dismiss();
    reload();
  }, sheetHead("Reference inventory", () => box.dismiss()),
  h("p", null, "Use an independent DNS, cloud or CMDB export. This list is only for comparison. It cannot add scan targets or change permissions."),
  h("label", null, "Load a file", file), h("label", null, "One host or address per line", area),
  h("small", null, "CSV with a host column or JSON Lines also work. Optional fields are answer (yes or no, defaults to yes for CSV) and source."),
  submit(replace ? "Replace reference inventory" : "Save inventory")));
}

const GROUPS = [
  ["missed", "Missing from results"], ["not_allowed", "Outside permission"], ["not_theirs", "Listed as someone else’s"],
  ["review", "Found outside the list"], ["found", "Found independently"], ["given", "Supplied to the scan"],
];

export function coverageView(s, { openIssue, refresh }) {
  const target = s.target.name, body = h("div", { class: "stack" });
  const hosts = new Set(s.assets.map((a) => a.host));
  const counted = s.assets.filter((a) => a.mine.state !== "rejected");
  const confirmed = counted.filter((a) => a.mine.state === "confirmed");
  const stale = counted.filter((a) => !a.last_seen || Date.parse(s.generated) - Date.parse(a.last_seen) > 30 * 864e5);
  const check = counted.filter(needsReview);
  const inventory = h("div", { class: "stack" }, h("h2", null, "Current inventory"),
    h("div", { class: "stats" }, stat(confirmed.length, "Confirmed by a person"), stat(check.length, "Awaiting ownership review"),
      stat(percent(counted.length - stale.length, counted.length), "Seen in 30 days")),
    h("p", { class: "soft" }, `Across ${plural(counted.length, "asset")} excluding those marked as someone else’s. Automatic ownership estimates are separate from manual confirmation.`),
    h("a", { href: link(target, "assets"), class: "link" }, "Review ownership and cloud matches"));
  let run = "", turn = 0;
  const read = async () => {
    const id = ++turn;
    fill(body, "Comparing saved evidence…");
    try {
      const r = await get(`${X(target)}/coverage?run=${encodeURIComponent(run)}`);
      if (turn !== id) return;
      const has = Object.keys(r.reference).length, c = r.counts, covered = c && c.found + c.given;
      const clear = () => sure({ title: "Remove reference inventory?", text: "This removes the shared comparison list for this target. Scan evidence stays in place.", button: "Remove" }, async () => {
        await post(`${X(target)}/coverage`, { clear: true });
        read();
      });
      const rows = (title, items) => {
        const list = h("div", { class: "rows" });
        const page = (n) => fill(list, items.slice(0, n).map((a) => h("div", { class: "row" },
          h("span", { class: "host grow" }, a.host),
          h("small", { class: "soft" }, (a.sources || a.how || []).join(" · ")),
          hosts.has(a.host) ? button("Review", () => assetSheet(s, a.host, { openIssue, refresh })) : null)),
          n < items.length ? button("Show more", () => page(n + 50)) : null);
        page(50);
        return h("details", { class: "stack" }, h("summary", null, `${title} · ${items.length}`),
          list);
      };
      fill(body, heading("Coverage",
        button("Export JSON", () => download(`${target}-coverage.json`, JSON.stringify(r, null, 2))),
        can("analyst") && has ? button("Remove list", clear) : null,
        can("analyst") ? button(has ? "Replace list" : "Import inventory", () => inventorySheet(target, has, read), "btn main") : null),
      choice("Compare against", "scan", [["", "Latest finished scan of each profile"], ...s.scans.map((x) => [x.name, `${new Date(x.at).toLocaleString()} · ${x.profile}`])], run,
        { onchange: (e) => { run = e.target.value; read(); } }),
      !has ? h("p", null, "Add a reference list to measure which known assets are missing.") : null,
      !c ? h("p", null, "No finished scans yet. The inventory cannot be assessed.") : has ? [
        h("div", { class: "stats" }, stat(percent(covered, c.known), "Accounted for"), stat(c.missed, "Missing in scope"), stat(c.not_allowed, "Outside permission"), stat(c.review, "To review")),
        h("p", { class: "soft" }, `${covered} of ${c.known} expected hosts or addresses were seen. ${c.found} were found independently and ${c.given} were provided to the scan. Assets outside permission remain in the denominator.`),
        GROUPS.map(([key, title]) => r[key].length ? rows(title, r[key]) : null)] : null,
      h("h2", null, "Evidence and blind spots"),
      !run && r.failed_at ? h("p", { class: "warn" }, "The latest scan failed or stopped on ", day(r.failed_at), ". Results use earlier evidence.") : null,
      r.left_out.map((name) => h("p", { class: "warn" }, `${name} could not be used`)),
      r.runs.map((scan) => h("div", { class: "state-box" }, h("strong", null, `${scan.profile} · ${day(scan.at)}`),
        scan.health.blind.map((b) => h("span", { class: "warn" }, b)),
        ["failed", "skipped"].map((key) => Object.entries(scan.health[key]).map(([name, why]) => h("span", null, `${name} ${key} · ${why}`))),
        scan.health.ok && !Object.keys(scan.health.skipped).length ? "No failures reported" : null)),
      rows("Uncertain ownership", check), rows("No recent evidence", stale));
    } catch (error) { if (turn === id) fill(body, error.message, button("Retry", read)); }
  };
  read();
  return h("div", { class: "wrap operations entry" }, body, inventory);
}

function deadlineSheet(s, refresh) {
  const days = (label, key) => field(label, key, { type: "number", min: 1, max: 3650, required: true, value: s.deadlines[key] });
  const box = dialog("side", form("sheet entry", async (values) => {
    await post(`${T()}/deadlines`, { critical: Number(values.critical), high: Number(values.high) });
    await box.dismiss();
    refresh();
  }, sheetHead("Fix deadlines", () => box.dismiss()),
  h("p", null, "These deadlines apply to every target of this customer, including existing work and historical views. A returning issue starts a new clock."),
  days("Critical · score 80 or higher (days)", "critical"), days("High · score 60–79 (days)", "high"),
  submit("Save customer deadlines")));
}

export function campaignSheet(s, refresh, old = null, ids = []) {
  const selected = new Set(old?.issues || ids), tasks = h("div", { class: "stack" });
  const milestone = (item = {}) => {
    const row = h("div", { class: "milestone" },
      h("input", { "aria-label": "Milestone name", placeholder: "Milestone", value: item.name || "", required: true, maxlength: 150 }),
      h("input", { type: "date", "aria-label": "Milestone date", value: item.due || "", required: true }),
      button("Remove", () => row.remove()));
    tasks.append(row);
  };
  old?.milestones.forEach(milestone);
  const list = h("div", { class: "rows pick-issues" }), count = h("strong");
  const search = h("input", { type: "search", "aria-label": "Find issues", placeholder: "Host, owner or remediation", oninput: () => draw() });
  const update = () => fill(count, `${selected.size} selected`);
  const present = new Set(s.issues.map((i) => i.id));
  const missing = (old?.issues || []).filter((id) => !present.has(id));
  const option = (id, text) => h("label", { class: "tick row" },
    h("input", { type: "checkbox", checked: selected.has(id), onchange: (e) => {
      if (e.target.checked) selected.add(id);
      else selected.delete(id);
      update();
    } }), text);
  const draw = () => {
    const query = search.value.toLowerCase();
    const found = s.issues.filter((i) => (["open", "unseen"].includes(i.status) || selected.has(i.id) || old?.issues.includes(i.id)) &&
      [i.host, i.playbook.title, i.owner, i.name].join(" ").toLowerCase().includes(query));
    const page = (n) => fill(list,
      missing.map((id) => option(id, h("span", { class: "warn" }, "Missing issue · ", id))),
      found.slice(0, n).map((i) => option(i.id, h("span", null, i.playbook.title, h("span", { class: "soft host" }, ` · ${i.host}`)))),
      n < found.length ? button("Show more", () => page(n + 50)) : null);
    page(50);
    update();
  };
  draw();
  const box = dialog("side", form("sheet entry", async (values) => {
    const milestones = [...tasks.children].map((row) => ({ name: row.children[0].value, due: row.children[1].value }));
    await post(`${X(s.target.name)}/campaigns`, { ...values, milestones, issues: [...selected], id: old?.id, version: old?.version });
    await box.dismiss();
    await refresh();
    location.hash = link(s.target.name, "campaigns");
  }, sheetHead(old ? "Edit campaign" : "New campaign", () => box.dismiss()),
  field("Campaign", "name", { value: old?.name || "", required: true, maxlength: 120 }),
  field("Team or person", "owner", { value: old?.owner || "", required: true, maxlength: 100 }, "Responsible for the campaign. Individual issue owners stay as assigned."),
  field("Deadline", "due", { type: "date", value: old?.due || "", required: true }),
  tasks, button("Add milestone", () => milestone()), count, search, list, submit("Save campaign")));
}

export function campaignsView(s, { openIssue, refresh }) {
  const edit = can("analyst"), target = s.target.name, issues = new Map(s.issues.map((i) => [i.id, i]));
  const one = (c) => {
    const change = async (action, fields = {}) => {
      await post(`${X(target)}/campaigns`, { id: c.id, version: c.version, action, ...fields });
      await refresh();
    };
    const remove = () => sure({ title: "Remove campaign?", text: "Its milestones will be removed. The issues, evidence and tickets stay in place.", button: "Remove" }, () => change("remove"));
    const toggle = async (input, index) => {
      input.disabled = true;
      try { await change("milestone", { index, done: input.checked }); }
      catch (e) { input.checked = !input.checked; input.disabled = false; toast(e.message, "bad"); }
    };
    const members = c.issues.map((id) => issues.get(id)).filter(Boolean);
    const state = c.total === c.fixed ? "Complete" : c.overdue ? "Overdue" : "In progress";
    return h("article", { class: "stack proof campaign" },
      h("div", { class: "tools" }, h("h2", { class: "grow" }, c.name),
        h("strong", { class: c.overdue ? "warn" : c.fixed === c.total ? "good" : "" }, state),
        edit ? [button("Edit", () => campaignSheet(s, refresh, c)), button("Remove", remove)] : null),
      h("div", { class: "tools" }, h("span", { class: "grow" }, `${c.owner} · Due ${day(c.due)}`), h("b", null, `${c.fixed} / ${c.total} proven fixed`)),
      h("progress", { value: c.fixed, max: c.total, "aria-label": "Verified fixes" }),
      c.returned ? h("p", { class: "warn" }, `${plural(c.returned, "issue")} back after a fix`) : null,
      c.missing ? h("p", { class: "warn" }, `${plural(c.missing, "issue")} missing from current results. Still counted as unfinished.`) : null,
      c.milestones.map((m, n) => h("label", { class: "tick row" },
        h("input", { type: "checkbox", checked: m.done, disabled: !edit, onchange: (e) => toggle(e.target, n) }),
        h("span", { class: "grow", tip: m.actor }, m.name),
        h("span", { class: !m.done && m.due < s.generated.slice(0, 10) ? "warn" : "soft" }, day(m.due)))),
      h("details", null, h("summary", null, "Issues, checklists and tickets"), h("div", { class: "rows" }, members.map((i) => {
        const steps = i.playbook.steps, done = steps.filter((text, n) => i.steps_done?.[n] === text).length;
        return h("div", { class: "row" }, h("button", { class: "grow", onclick: () => openIssue(i.id) },
          h("div", { class: "link" }, i.playbook.title), h("div", { class: "soft" }, `${i.host} · ${done}/${steps.length} steps · ${i.manual ? "Closed by hand" : i.status}`)),
        i.ticket?.url ? h("a", { href: i.ticket.url, target: "_blank", rel: "noopener noreferrer" }, i.ticket.key) : i.ticket?.key);
      }))));
  };
  return h("div", { class: "wrap operations" },
    heading("Campaigns", edit ? button("New campaign", () => campaignSheet(s, refresh), "btn main") : null),
    h("div", { class: "tools" }, h("span", { class: "grow" }, `Customer deadlines · Critical ${plural(s.deadlines.critical, "day")} · High ${plural(s.deadlines.high, "day")}`),
      can("admin") ? button("Edit deadlines", () => deadlineSheet(s, refresh)) : null),
    s.campaigns.length ? s.campaigns.map(one) : h("p", { class: "soft" }, "No campaigns yet. Group issues here or select them in Fix first. Only verified fixes count toward completion."));
}

const KINDS = [
  ["critical", "Critical exposures"], ["returned", "Critical issues that return"], ["tag", "Changes to tagged assets"],
  ["acceptance", "Accepted risks expiring within 7 days"], ["product", "Product on the known exploited list"],
  ["owner", "Open work by owner"], ["late", "Past fix deadline"], ["coverage", "Coverage gaps"],
];
const VALUES = { product: "Product name", owner: "Team or person", tag: "Asset tag" };
const FREQUENCY = [["instant", "When a match appears"], ["daily", "Daily digest"], ["weekly", "Weekly digest"]];

function watchSheet(s, refresh) {
  const value = field("Name", "value", { maxlength: 150 });
  const set = (key) => {
    value.hidden = !VALUES[key];
    value.firstChild.textContent = VALUES[key] || "Name";
    value.querySelector("input").required = !value.hidden;
  };
  set("critical");
  const channels = [["app", "Inbox"]];
  if (can("admin") && !s.demo) channels.push(["slack", "Inbox and customer Slack"]);
  const box = dialog("side", form("sheet entry", async (data) => {
    await post(`${X(s.target.name)}/watches`, data);
    await box.dismiss();
    refresh();
  }, sheetHead("New watch", () => box.dismiss()),
  h("p", null, "Watches are shared with everyone on this target. The worker checks saved results every five minutes. Tag watches start with the next change."),
  choice("Watch for", "kind", KINDS, "critical", { onchange: (e) => set(e.target.value) }), value,
  choice("Frequency", "frequency", FREQUENCY, "instant"), choice("Deliver to", "channel", channels, "app"),
  h("small", null, "Product watches use the downloaded CISA list. A product match alone does not establish exposure."),
  submit("Create watch")));
}

const unread = (s) => s?.watches?.inbox.filter((e) => e.id > (s.preferences.read_through || 0)).length || 0;

// Each host has one current verdict. Reading watch notifications never resolves an ownership question.
const reviews = (s) => s && can("analyst") ? s.assets.filter(needsReview) : [];
export const inboxCount = (s) => unread(s) + reviews(s).length;

export function inboxView(s, { openIssue, refresh }) {
  const { rules, inbox } = s.watches, target = s.target.name, ids = new Set(s.issues.map((i) => i.id));
  const pending = reviews(s);
  const mark = () => guard(async () => {
    await post(`${X(target)}/preferences`, { read_through: inbox[0].id });
    refresh();
  });
  const watch = (r) => {
    const remove = () => sure({ title: "Remove this watch?", text: "This stops future notifications for everyone on this target.", button: "Remove" }, async () => {
      await post(`${X(target)}/watches`, { remove: r.id });
      await refresh();
    });
    return h("div", { class: "row" }, h("div", { class: "grow" },
      h("h3", null, KINDS.find(([k]) => k === r.kind)?.[1], r.value && ` · ${r.value}`),
      h("span", { class: "soft" }, FREQUENCY.find(([k]) => k === r.frequency)?.[1], r.channel === "slack" ? " · Slack and inbox" : " · Inbox")),
    can(r.channel === "slack" ? "admin" : "analyst") ? button("Remove", remove) : null);
  };
  return h("div", { class: "wrap operations" }, heading("Inbox", button("Refresh", refresh),
    unread(s) ? button("Mark all read", mark) : null, can("analyst") ? button("New watch", () => watchSheet(s, refresh), "btn main") : null),
  pending.length ? h("section", { class: "stack" },
    h("div", { class: "tools" }, h("h2", { class: "grow" }, plural(pending.length, "asset"), " awaiting ownership review"),
      h("a", { class: "link", href: link(target, "assets"), onclick: () => showOnly({ mine: ["unsure"] }) }, "Review in Assets")),
    h("p", { class: "soft" }, "These assets scored below 70/100. Check the evidence and tell us whether each belongs to your organization."),
    h("div", { class: "rows" }, pending.slice(0, 5).map((a) => h("button", { class: "row", onclick: () => assetSheet(s, a.host, { openIssue, refresh }) },
      h("span", { class: "host grow" }, a.host), h("span", { class: "soft" }, `${a.mine.score}/100`), h("span", { class: "link" }, "Review")))),
    pending.length > 5 ? h("p", { class: "soft" }, `Showing 5 of ${pending.length}. See all in Assets.`) : null) : null,
  h("div", { class: "duo" }, h("section", null, h("h2", null, plural(unread(s), "unread notification")),
    !inbox.length ? h("p", { class: "soft" }, "No watch notifications yet.") : null,
    inbox.map((e) => h("details", { class: "notice" }, h("summary", null,
      h("strong", { class: e.id > (s.preferences.read_through || 0) ? "off" : "" }, e.title, e.value && ` · ${e.value}`, ` (${e.count})`),
      h("small", null, " · ", ago(e.at), e.delivery ? ` · Slack ${e.delivery}` : "")),
    h("div", { class: "rows" }, e.lines.map((text, n) => ids.has(e.issues[n]) ? h("button", { class: "row link", onclick: () => openIssue(e.issues[n]) }, text) : h("div", { class: "row" }, text))),
    e.count > e.lines.length ? h("p", null, "Showing the first 30 matches.") : null))),
  h("section", null, h("h2", null, "Shared watches"), rules.length ? rules.map(watch) : h("p", { class: "soft" }, "Watch a team, product, asset tag or deadline to get notified here."))));
}
