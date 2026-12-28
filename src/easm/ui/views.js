// Assets, changes and the report.

import { cloudSheet } from "./cloud.js";
import { trail } from "./issue.js";
import { get, post } from "./api.js";
import { land, rearrange, refuse, underline } from "./motion.js";
import { X, can, onLeave } from "./place.js";
import { additionSheet } from "./targets.js";
import { ago, choice, counter, day, dialog, download, field, fill, form, h, plural, scoreMark, sheetHead, svg, tip, toast } from "./ui.js";

const shot = (src, alt = "") => h("img", { src, alt, loading: "lazy", decoding: "async" });
const RETIRE = { parked: "Parked", broken: "Broken", "default-page": "Default page", "dead-dns": "Points nowhere", stale: "Looks abandoned" };

// ---- assets ----

const STRAY = ["missing", "dangling"];
const keep = { query: "", filter: "all" };
onLeave(() => Object.assign(keep, { query: "", filter: "all" }));
export const showOnly = (filter) => Object.assign(keep, { query: "", filter }); // for links that lead here

export const needsReview = (a) => a.mine.review;
const mark = (s, hosts, body) => post(`${X(s.target.name)}/assets`, { hosts, ...body });

export function assetsView(s, { openIssue, refresh }) {
  const retire = new Map(s.retire.map((r) => [r.host, r]));
  const filters = [["all", "All", (a) => a.mine.state !== "rejected"], ["issues", "Exposed", (a) => a.open_issues], ["new", "New", (a) => a.new], ["retire", "Could be shut down", (a) => retire.has(a.host)], ["unsure", "To confirm", needsReview], ["tracked", "Tracked", (a) => a.mine.tracked && a.mine.state !== "rejected"], ["rejected", "Not yours", (a) => a.mine.state === "rejected"], ["cloud", "Not in your cloud", (a) => STRAY.includes(a.cloud?.verdict)]];
  const unseen = s.cloud?.unseen || [], may = can("analyst"), supplier = s.target.kind === "supplier";
  const grid = h("div", { class: "grid" }), chips = h("div", { class: "filters" }), more = h("div"), bulk = h("div");
  const made = new Map(); // kept, so that pictures don't load again and cards can slide
  let shown = 48;
  const list = () => s.assets.filter((filters.find(([f]) => f === keep.filter) || filters[0])[2]).filter((a) => !keep.query || `${a.host} ${a.ips} ${a.mine.tags} ${a.tech.map((t) => t.name)} ${a.sites.map((x) => x.title)}`.toLowerCase().includes(keep.query))
    .sort((a, b) => b.top_score - a.top_score || !!b.sites[0]?.screenshot - !!a.sites[0]?.screenshot || a.host.localeCompare(b.host));
  const paint = () => {
    if (keep.filter !== "unseen" && !s.assets.some((filters.find(([f]) => f === keep.filter) || filters[0])[2])) keep.filter = "all";
    const only = keep.filter === "unseen" && unseen.length;
    const all = only ? [] : list();
    fill(chips, ...[...filters.map(([f, label, test]) => [f, label, s.assets.filter(test).length]), ["unseen", "Only in your cloud", unseen.length]].filter(([f, , n]) => n || f === "all").map(([f, label, n]) => h("button", { "aria-pressed": String(keep.filter === f), onclick: () => { keep.filter = f; shown = 48; paint(); } }, label, h("span", { class: "num" }, n))));
    underline("assets", chips.querySelector('[aria-pressed="true"]'));
    fill(bulk, may && keep.filter === "unsure" && all.length > 1 && all.every((a) => a.mine.state === "unsure" && a.mine.scope !== "excluded") ? h("button", { class: "btn small", tip: "Everything in this list is yours", onclick: async (e) => {
      const button = e.currentTarget;
      button.disabled = true;
      try {
        await mark(s, all.map((a) => a.host), { mine: "yes" });
        toast(`${plural(all.length, "asset")} confirmed`);
        refresh();
      } catch (error) {
        button.disabled = false;
        refuse(button);
        toast(error.message, "bad");
      }
    } }, `Confirm all ${all.length}`) : null);
    const card = (a) => {
      const site = a.sites.find((x) => x.screenshot) || a.sites[0], old = retire.get(a.host);
      return h("button", { class: "asset", onclick: () => assetSheet(s, a.host, { openIssue, refresh }) },
        h("div", { class: "shot" }, site?.screenshot ? shot(site.screenshot) : h("span", { class: "soft" }, a.last_seen ? "No website" : "Not scanned yet"), a.open_issues ? scoreMark(a.top_score) : null),
        h("div", { class: "host cut" }, a.host),
        h("div", { class: "soft cut" }, [a.mine.review && `Ownership ${a.mine.score}/100`, ...a.mine.tags, a.mine.state === "rejected" && "Not yours", a.mine.state === "vendor" && "Vendor's server", a.mine.state !== "rejected" && a.mine.left_out && "Left out of scans", a.mine.scope === "outside" && "Needs permission", a.new && "New", old && (RETIRE[old.kind] || "Unused"), a.cloud?.verdict === "missing" && "Not in your cloud", a.cloud?.verdict === "dangling" && "Check DNS", ...a.tech.slice(0, 2).map((t) => t.name), !a.tech.length && a.ports.length && plural(a.ports.length, "open port")].filter(Boolean).join(", ")));
    };
    grid.classList.toggle("lines", !!only);
    if (only) return fill(more), rearrange(grid, () => fill(grid, onlyInCloud(unseen)));
    rearrange(grid, () => fill(grid, all.slice(0, shown).map((a) => made.get(a.host) || made.set(a.host, card(a)).get(a.host)), all.length ? null : h("div", { class: "empty" }, "No match")));
    fill(more, ...(all.length > shown ? [h("button", { class: "btn", onclick: () => { shown += 96; paint(); } }, `Show more (${all.length - shown})`)] : []));
  };
  paint();
  const search = h("input", { type: "search", placeholder: "Host, tag, software", value: keep.query, "aria-label": "Filter assets", oninput: (e) => { keep.query = e.target.value.trim().toLowerCase(); shown = 48; paint(); } });
  return h("div", { class: "wrap" }, h("div", { class: "stack" }, h("div", { class: "tools" }, chips), h("div", { class: "tools" }, search, h("span", { class: "grow" }), bulk, may && !supplier ? h("button", { class: "btn small", tip: "Compare with what your cloud accounts say you own", onclick: () => cloudSheet(s, refresh) }, "Cloud match") : null, may ? h("button", { class: "btn small", onclick: () => assetForm(s, refresh) }, "Add asset") : null)), grid, more);
}

function onlyInCloud(unseen) {
  const rows = unseen.filter((u) => !keep.query || `${u.name} ${u.kind} ${u.where}`.toLowerCase().includes(keep.query));
  return h("div", { class: "rows" }, rows.length ? rows.map((u) => h("div", { class: "row" },
    h("span", { class: "grow cut" }, h("span", { class: "host" }, u.name), h("span", { class: "soft host" }, u.where)),
    u.in_scope ? null : h("span", { class: "soft", tabindex: 0, tip: "Your permission doesn't cover it, so scans never look at it" }, "Out of scope"),
    h("span", { class: "soft" }, u.kind === "address" ? "Address" : u.kind))) : h("div", { class: "empty" }, "No match"));
}

const SURE = { confirmed: "Confirmed as yours", verified: "Verified as yours", vendor: "Your name, a vendor's server", rejected: "Not yours", unsure: "Is this yours?" };

// Whether an asset is ours, and its tags. Answers are saved at once.
function ownership(s, a, refresh) {
  const box = h("div", { class: "stack own" }), supplier = s.target.kind === "supplier", may = can("analyst");
  let saving = false;
  const save = async (body) => {
    if (saving) return;
    saving = true;
    try {
      a.mine = (await mark(s, [a.host], body))[a.host] || a.mine;
      paint();
      land(box.firstChild, 2);
      if ("mine" in body) refresh();
    } catch (e) {
      refuse(box);
      toast(e.message, "bad");
    } finally {
      saving = false;
    }
  };
  const paint = () => {
    const m = a.mine, said = m.state === "confirmed" || m.state === "rejected";
    const input = h("input", { type: "text", placeholder: "Add tag", "aria-label": "Add tag", maxlength: 40, autocomplete: "off" });
    fill(box,
      supplier ? null : h("div", { class: "tools" },
        h("h3", { class: "grow" }, SURE[m.state], said ? null : h("span", { class: "soft" }, ` · Ownership score ${m.score}/100`)),
        !may ? null : said ? h("button", { class: "btn small", onclick: () => save({ mine: "" }) }, "Undo")
          : [m.state === "unsure" || m.state === "vendor" ? h("button", { class: `btn small${m.state === "unsure" ? " main" : ""}`, onclick: () => save({ mine: "yes" }) }, "Yes, ours") : null, h("button", { class: "btn small", onclick: () => save({ mine: "no" }) }, "Not ours")]),
      !supplier && !said ? h("div", { class: "soft" }, m.why.length ? m.why.map((w) => h("p", null, w)) : "No evidence of ownership yet.") : null,
      m.review && may ? h("p", { class: "soft" }, "Confirming ownership leaves scan permissions unchanged. Choosing “Not ours” excludes this host from future scans and reports.") : null,
      m.state === "rejected" ? h("p", { class: "soft" }, "Excluded from future scans and reports. Undo to reconsider ownership.")
        : m.left_out ? h("p", { class: "soft" }, `The next scan leaves it out. ${m.left_out}.`)
        : m.seed ? h("p", { class: "soft" }, "The next scan starts here too")
        : m.scope === "outside" && m.state !== "rejected" ? h("div", { class: "tools" }, h("p", { class: "soft grow" }, "Never scanned, because no permission covers it"), supplier ? null : can("admin") ? h("button", { class: "btn small", tip: "Prove it, then say that it may be scanned", onclick: () => additionSheet(s.target.name, a.host, refresh) }, "Add to permission") : h("span", { class: "soft" }, "An admin can add it"))
          : m.scope === "excluded" ? h("p", { class: "soft" }, "Never scanned, because it is off limits") : null,
      !may ? (m.tags.length ? h("p", { class: "soft" }, m.tags.join(", ")) : null) : h("form", { class: "tags", onsubmit: (e) => {
        e.preventDefault();
        if (input.value.trim()) save({ tags: [...m.tags, input.value] }).then(() => box.querySelector("input").focus());
      } }, m.tags.map((t) => h("button", { type: "button", "aria-label": `Remove tag ${t}`, tip: "Remove", onclick: () => save({ tags: m.tags.filter((x) => x !== t) }) }, t)), input));
  };
  paint();
  return box;
}

function assetForm(s, refresh) {
  const names = (text) => text.split(/[\s,;]+/).filter(Boolean);
  const box = dialog("side", form("sheet entry", async (about) => {
    const hosts = names(about.hosts);
    await mark(s, hosts, { mine: about.mine ?? "", tags: about.tags.split(",").map((t) => t.trim()).filter(Boolean) });
    box.dismiss();
    toast(`${hosts.length === 1 ? hosts[0] : plural(hosts.length, "asset")} saved`);
    refresh();
  },
    sheetHead("Add asset", () => box.dismiss()),
    field("Hosts or addresses", "hosts", { required: true, placeholder: "vpn.example.com, 192.0.2.7" }),
    field("Tags", "tags", { placeholder: "Payments, Berlin office" }),
    s.target.kind === "supplier" ? null : choice("Is it yours?", "mine", [["yes", "Yes"], ["", "Not sure yet"]], "yes"),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Save"))));
  box.querySelector("input").focus();
}

export function assetSheet(s, host, { openIssue, refresh, onclose }) {
  const a = s.assets.find((x) => x.host === host);
  if (!a) return;
  const site = a.sites.find((x) => x.screenshot), old = s.retire.find((r) => r.host === host);
  const issues = s.issues.filter((i) => i.host === host && (i.status === "open" || i.status === "unseen"));
  const box = dialog("side", h("div", { class: "sheet" },
    sheetHead(a.host, () => box.dismiss(), "host"),
    site?.screenshot ? h("div", { class: "shot" }, shot(site.screenshot, `Screenshot of ${site.url}`)) : null,
    ownership(s, a, refresh),
    old ? h("div", { class: "state warn" }, old.reason) : null,
    a.cloud ? h("div", { class: STRAY.includes(a.cloud.verdict) ? "state warn" : "soft" }, a.cloud.text) : null,
    issues.length ? h("div", { class: "rows" }, issues.map((i) => h("button", { class: "row", onclick: () => box.dismiss().then(() => openIssue(i.id)) }, scoreMark(i.score.value), h("span", { class: "grow cut" }, i.playbook?.title || i.name)))) : null,
    h("div", { class: "stack" }, h("h3", null, "Found through"), trail(a.path, s.target.targets)),
    a.tech.length ? h("div", { class: "stack" }, h("h3", null, "Runs"), h("p", null, a.tech.map((t) => `${t.name} ${t.version || ""}`.trim()).join(", "))) : null,
    h("div", { class: "meta" }, a.ips.slice(0, 4).map((ip) => h("span", null, ip)), a.ports.map((p) => h("span", null, `:${p}`))),
    h("div", { class: "meta" }, a.last_seen ? [h("span", null, `First seen ${ago(a.first_seen)}`), h("span", null, `Last seen ${ago(a.last_seen)}`)] : h("span", null, "No scan has seen it yet"))), { onclose });
}

// ---- changes ----

const LOOKS = { "new-login": "New login page", changed: "Looks different", "defaced?": "Possibly defaced" };

const REVIEWS = [["", "Unreviewed"], ["expected", "Expected"], ["reviewed", "Reviewed"], ["investigate", "Investigate"]];
const SIDES = [["new", "Appeared"], ["fixed", "Proven fixed"], ["gone", "No longer seen"], ["changed", "Changed properties"], ["visual", "Page changes"]];
const KIND = { hosts: "Host", ports: "Port", findings: "Exposure", addresses: "Addresses", http: "HTTP status" };
const stamp = (s) => `${new Date(s.at).toLocaleString()} · ${s.profile}`;

export function changesView(s, { openIssue }) {
  const scans = s.scans, target = s.target.name, byName = new Map(scans.map((scan) => [scan.name, scan]));
  const oldest = new Map(scans.map((x) => [x.profile, x]));
  const previous = (scan) => scans.filter((x) => x.profile === scan.profile && x.at < scan.at);
  const choices = scans.filter((x) => oldest.get(x.profile).at < x.at);
  const history = h("section", { class: "stack" }, h("h2", null, "Scans"), h("div", { class: "rows" },
    scans.map((x) => h("div", { class: "row" },
      h("span", { class: "grow" }, stamp(x)),
      x.left_out?.count ? h("span", { class: "soft", tabindex: 0, tip: x.left_out.hosts.join(", ") }, `${x.left_out.count} left out`) : null,
      x.health.ok ? null : h("span", { class: "warn", tabindex: 0, tip: () => h("div", null, x.health.blind.map((b) => h("div", null, b))) }, "Blind spot"),
      h("span", { class: "soft num" }, plural(x.hosts, "host")), h("span", { class: "soft num" }, `${x.issues_open} open`)))));
  if (!choices.length) return h("div", { class: "wrap" }, h("h2", null, "Compare scans"),
    h("p", null, "A comparison needs two finished scans with the same profile."), history);
  const controls = h("div", { class: "stack" }), result = h("div", { class: "stack", "aria-live": "polite" });
  let pinned = s.preferences?.baseline, turn = 0, data, importance = "", review = "";
  const baselineEnd = () => choices.find((x) => x.profile === byName.get(pinned)?.profile && x.at > byName.get(pinned).at);
  const pinnedEnd = baselineEnd();
  let after = pinnedEnd || choices[0], before = pinnedEnd ? byName.get(pinned) : previous(after)[0];
  const issueIds = new Set(s.issues.map((i) => i.id));
  const scanPicker = (label, options, value, onchange) => choice(label, label, options.map((x) => [x.name, stamp(x)]),
    value.name, { onchange: (e) => onchange(byName.get(e.target.value)) });
  const pickEnd = (scan) => {
    after = scan;
    const earlier = previous(after);
    before = earlier.find((x) => x.name === pinned) || earlier[0];
    load();
  };
  const pin = async (e) => {
    const button = e.currentTarget;
    button.disabled = true;
    try {
      s.preferences = await post(`${X(target)}/preferences`, { baseline: pinned === before.name ? "" : before.name });
      pinned = s.preferences.baseline;
      draw();
    } catch (error) { toast(error.message, "bad"); }
    finally { button.disabled = false; }
  };
  const draw = () => {
    const earlier = previous(after);
    const interval = (days, label) => {
      const scan = earlier.find((x) => Date.parse(x.at) <= Date.parse(after.at) - days * 864e5);
      return h("button", { class: "link", disabled: !scan, tip: scan ? `From ${stamp(scan)}` : "No earlier scan covers this period",
        onclick: () => { before = scan; load(); } }, label);
    };
    fill(controls, h("h2", null, "Compare scans"),
      h("div", { class: "entry scan-pair" },
        scanPicker("From", earlier, before, (x) => { before = x; load(); }), scanPicker("To", choices, after, pickEnd)),
      h("div", { class: "tools" }, interval(7, "Week"), interval(30, "30 days"),
        h("button", { class: "link", onclick: pin }, pinned === before.name ? "Unpin baseline" : "Pin baseline"),
        pinned && pinned !== before.name && baselineEnd() ? h("button", { class: "link", onclick: () => {
          const end = baselineEnd();
          if (end) pickEnd(end);
        } }, `Use baseline · ${day(byName.get(pinned).at)}`) : null),
      [before, after].map((x) => {
        const gaps = [...x.health.blind, ...(!x.kit ? ["Some checks did not finish"] : []), ...(x.left_out?.count ? [`${x.left_out.count} left out`] : [])];
        return gaps.length ? h("p", { class: "warn" }, `${day(x.at)} · ${gaps.join(" · ")}`) : null;
      }));
  };
  const load = async () => {
    const request = ++turn;
    draw();
    fill(result, "Comparing saved scans…");
    try {
      const answer = await get(`${X(target)}/compare?before=${encodeURIComponent(before.name)}&after=${encodeURIComponent(after.name)}`);
      if (request !== turn) return;
      data = answer;
      paint();
    } catch (e) {
      if (request === turn) fill(result, h("p", { class: "hot" }, e.message), h("button", { class: "link", onclick: load }, "Try again"));
    }
  };
  const status = (row) => {
    const current = row.review?.status || "";
    const save = async (e) => {
      const input = e.target, pair = data;
      input.disabled = true;
      try {
        row.review = await post(`${X(target)}/reviews`, { before: pair.before, after: pair.after, key: row.key, status: input.value });
        if (pair === data && review) paint();
        else input.title = row.review.actor;
      } catch (error) {
        input.value = row.review?.status || "";
        toast(error.message, "bad");
      } finally { input.disabled = false; }
    };
    return can("analyst") ? h("select", { "aria-label": `Review ${row.label}`, onchange: save, title: row.review?.actor },
      REVIEWS.map(([key, label]) => h("option", { value: key, selected: current === key }, label))) :
      h("span", { class: "soft" }, REVIEWS.find(([key]) => key === current)?.[1]);
  };
  const item = (row) => {
    if (row.side === "visual") return h("div", { class: "stack" }, compare(row), h("p", null, row.summary), status(row));
    const link = issueIds.has(row.id);
    return h("div", { class: "row change" },
      h(link ? "button" : "div", { class: "grow", onclick: link ? () => openIssue(row.id) : null },
        h("div", { class: "soft" }, row.severity || KIND[row.kind]),
        h("div", { class: link ? "link" : "host" }, row.label),
        row.host ? h("div", { class: "host" }, row.host) : null,
        row.side === "changed" ? h("div", { class: "host" }, row.before, " → ", row.after) : null, row.why ? h("small", { class: "warn" }, row.why) : null),
      status(row));
  };
  const paint = () => {
    const filtered = data.rows.filter((row) => {
      if (review && (row.review?.status || "pending") !== review) return false;
      if (importance === "high") return ["CRITICAL", "HIGH"].includes(row.severity) || row.kind === "defaced?";
      if (importance === "pages") return row.side === "visual";
      if (importance === "properties") return row.side === "changed";
      return !importance || row.kind === importance;
    });
    const groups = SIDES.map(([key, label]) => [key, label, filtered.filter((r) => r.side === key)]);
    const section = ([key, title, rows]) => {
      if (!rows.length) return null;
      const list = h("div", { class: key === "visual" ? "duo" : "rows" });
      const more = h("button", { class: "link" });
      let shown = 0;
      const next = () => {
        list.append(...rows.slice(shown, shown + 30).map(item));
        shown += 30;
        more.hidden = shown >= rows.length;
        more.textContent = `Show more (${Math.max(0, rows.length - shown)} left)`;
      };
      more.addEventListener("click", next);
      next();
      return h("section", { class: "stack" }, h("h2", null, `${title} · ${rows.length}`), list, more);
    };
    const report = () => download(`${target}-changes.json`, JSON.stringify({
      target, ...data, from: before.at, to: after.at, profile: after.profile, coverage: [before.health, after.health],
      rows: filtered, importance, review, summary: Object.fromEntries(groups.map(([key, , rows]) => [key, rows.length])),
    }, null, 2));
    fill(result,
      h("div", { class: "tools" },
        choice("Importance", "importance", [["", "All changes"], ["high", "High or critical"], ["findings", "All exposures"], ["hosts", "Hosts"], ["ports", "Ports"], ["properties", "Changed properties"], ["pages", "Page changes"]],
          importance, { onchange: (e) => { importance = e.target.value; paint(); } }),
        choice("Review", "review", [["", "Any status"], ["pending", "Unreviewed"], ...REVIEWS.slice(1)], review,
          { onchange: (e) => { review = e.target.value; paint(); } }),
        h("button", { class: "link", onclick: report }, "Export comparison (JSON)")),
      h("p", { class: "soft" }, groups.map(([, title, rows]) => `${rows.length} ${title.toLowerCase()}`).join(" · ")),
      h("p", { class: "soft" }, "Only these two scans are compared. A missing host, port or exposure may still exist. Proven fixes refer to the later scan."),
      data.missing_pictures ? h("p", { class: "warn" }, "Some pictures could not be read.") : null,
      filtered.length ? [section(groups[4]), h("div", { class: "duo" }, groups.slice(0, 4).map(section))] : h("p", null, data.rows.length ? "No matching changes." : "No changes between these scans."));
  };
  load();
  return h("div", { class: "wrap" }, controls, result, history);
}

function compare(v) {
  const box = h("div", { class: "compare", vars: { "--at": "50%" }, onpointerdown: () => box.classList.add("held") }, shot(v.before.src, "Before"), h("img", { class: "after", src: v.after.src, alt: "After" }),
    h("input", { type: "range", min: 0, max: 100, value: "50", "aria-label": "Compare before and after", oninput: (e) => box.style.setProperty("--at", `${e.target.value}%`) }), h("div", { class: "bar" }));
  return h("article", { class: "stack" }, h("div", { class: "tools" }, h("h3", { class: "grow host cut" }, v.host), h("span", { tabindex: 0, class: v.kind === "changed" ? "soft" : "hot", tip: v.summary }, LOOKS[v.kind] || "Changed")), v.before.src && v.after.src ? box : h("p", { class: "soft" }, "No pair of pictures available."));
}

// ---- report ----

export const exportLinks = (target) => [["report.html", "Executive report"], ["issues.csv", "Exposures (CSV)"], ["assets.csv", "Assets (CSV)"], ["evidence.csv", "Audit evidence (CSV)"], ["issues.json", "Exposures (JSON)"], ["results.sarif", "Exposures (SARIF)"]]
  .map(([file, label]) => h("a", { href: `${X(target)}/export/${file}`, ...(file.endsWith("html") ? { target: "_blank", rel: "noopener" } : { download: "" }) }, label));

export function reportView(s, { openIssue, refresh }) {
  const open = s.issues.filter((i) => i.status === "open" || i.status === "unseen"), fixed = s.issues.filter((i) => i.status === "fixed");
  // Fixes proven since the last scan count too, so that the chart ends where the list is.
  const last = s.trend.at(-1), trend = last && last.open !== open.length ? [...s.trend, { at: new Date().toISOString(), open: open.length, new: 0, fixed: Math.max(0, last.open - open.length) }] : s.trend;
  const urgent = open.filter((i) => i.score.value >= 80).length;
  const teams = [...Map.groupBy(open, (i) => i.owner)].sort((a, b) => b[1].length - a[1].length);
  const remove = async (what) => {
    try {
      await post(`${X(s.target.name)}/owners`, { what, owner: "" });
      toast("Rule removed");
      refresh();
    } catch (e) {
      toast(e.message, "bad");
    }
  };
  const audits = Map.groupBy(s.controls, (c) => c.framework);
  const line = (key, n, text, about) => h("div", { class: "row" }, h("span", { class: "grow" }, h("span", { tabindex: about ? 0 : null, tip: about }, text)), h("b", null, n === null ? "–" : counter(`r-${key}`, n)));
  return h("div", { class: "wrap" },
    h("div", { class: "tools" }, h("h1", { class: "grow" }, finding(trend, open.length)), h("div", { class: "acts" }, exportLinks(s.target.name).map((a, n) => (a.classList.add(...(n ? ["link"] : ["btn", "main"])), a)))),
    h("div", { class: "lead" }, chart(trend),
      h("div", { class: "rows ledger" },
        line("crit", urgent, "Urgent", "Priority 80 or higher"),
        line("exploited", open.filter((i) => i.exploited).length, "Attacked in the wild", "On CISA's list of vulnerabilities attackers use"),
        line("fixed", fixed.length, "Proven fixed", "A check after the fix found nothing"),
        line("days", s.time_to_fix === null ? null : Math.round(s.time_to_fix), "Days to fix", "Median, from first seen to proven fixed"))),
    h("div", { class: "duo" },
      h("section", { class: "stack" }, h("h2", null, "Fix next"), h("div", { class: "rows" }, open.slice(0, 5).map((i) => h("button", { class: "row", onclick: () => openIssue(i.id) }, scoreMark(i.score.value, i.score.reasons), h("span", { class: "grow" }, h("div", { class: "cut" }, i.playbook?.title || i.name), h("div", { class: "soft cut" }, i.owner || i.playbook?.owner_hint || i.host)))))),
      h("section", { class: "stack" }, h("h2", null, "Proven fixed"), fixed.length ? h("div", { class: "rows" }, fixed.slice(0, 5).map((i) => h("button", { class: "row add", onclick: () => openIssue(i.id) }, h("span", { class: "grow" }, h("div", { class: "cut" }, i.playbook?.title || i.name), h("div", { class: "host soft cut" }, i.host)), h("span", { class: "soft" }, ago(i.fixed_at))))) : h("p", { class: "soft" }, "Nothing yet"))),
    open.length || s.owners.length ? h("section", { class: "stack" }, h("h2", null, "Who has what"), h("div", { class: "duo" },
      h("div", { class: "rows" }, teams.map(([team, list]) => h("div", { class: "row" }, h("span", { class: `grow cut${team ? "" : " soft"}` }, team || "Nobody yet"), h("span", { class: "soft num" }, `${list.length} open`), scoreMark(list[0].score.value, list[0].score.reasons)))),
      s.owners.length ? h("div", { class: "rows" }, s.owners.map((o) => h("div", { class: "row" }, h("span", { class: "grow" }, h("div", { class: "host cut" }, o.what), h("div", { class: "soft cut" }, o.owner)), can("analyst") && h("button", { class: "link soft", "aria-label": `Remove the rule for ${o.what}`, onclick: () => remove(o.what) }, "Remove")))) : h("p", { class: "soft" }, "Assign an exposure to a team, and choose the whole host to make it a rule."))) : null,
    s.controls.length ? h("section", { class: "stack" }, h("h2", null, h("span", { tabindex: 0, tip: "Evidence for your auditor, not a certificate" }, "Audit controls touched")), h("div", { class: "duo audits" }, [...audits].map(([name, list]) => h("div", { class: "stack" }, h("h3", null, name), h("div", { class: "rows" }, list.map((c) => h("div", { class: "row" },
      h("span", { class: "num code" }, c.control), h("span", { class: "grow cut", tabindex: 0, tip: c.about }, c.about), h("span", { class: c.open ? "num" : "num soft" }, c.open ? `${c.open} open` : "Clear")))))))) : null);
}

function finding(trend, now) {
  if (trend.length < 2) return `${plural(now, "exposure")} open`;
  const then = trend[0], month = new Date(then.at).toLocaleDateString(undefined, { month: "long" });
  return then.open === now ? `${plural(now, "exposure")} open, the same as in ${month}` : `Open exposures ${now > then.open ? "rose" : "fell"} from ${then.open} to ${now} since ${month}`;
}

function chart(trend) {
  if (trend.length < 2) return h("p", { class: "soft" }, "Two scans are needed to draw a trend.");
  const small = innerWidth < 780, W = small ? 400 : 820, H = small ? 220 : 300, L = 34, B = 30, top = Math.max(4, ...trend.map((t) => t.open)), x = (n) => L + 14 + (n / (trend.length - 1)) * (W - L - 40), y = (v) => H - B - (v / top) * (H - B - 34);
  const line = trend.map((t, n) => `${n ? "L" : "M"}${x(n)} ${y(t.open)}`).join("");
  const every = Math.ceil(trend.length / (small ? 3 : 5));
  const pic = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": `Open exposures went from ${trend[0].open} to ${trend.at(-1).open}` },
    svg("line", { class: "base", x1: L, x2: W, y1: y(0), y2: y(0) }), svg("line", { class: "base", x1: L, x2: W, y1: y(top), y2: y(top), "stroke-dasharray": "3 5" }),
    svg("text", { x: 0, y: y(top) + 4 }, top), svg("text", { x: 0, y: y(0) + 4 }, 0),
    svg("path", { class: "area", d: `${line}L${x(trend.length - 1)} ${y(0)}L${x(0)} ${y(0)}Z` }), svg("path", { class: "stroke", d: line, pathLength: 1 }));
  trend.forEach((t, n) => {
    const point = svg("circle", { class: "point", cx: x(n), cy: y(t.open), r: n === trend.length - 1 ? 6 : 4 });
    const zone = svg("rect", { x: x(n) - W / trend.length / 2, y: 0, width: W / trend.length, height: H, fill: "transparent", "data-tip": "" });
    tip(zone, () => h("div", { class: "why" }, h("strong", null, day(t.at)), h("div", null, "Open", h("b", null, t.open)), h("div", null, "New", h("b", null, t.new)), h("div", null, "Fixed", h("b", null, t.fixed))));
    if (n === trend.length - 1) pic.append(svg("text", { class: "last", x: x(n), y: y(t.open) - 14, "text-anchor": "end" }, `${t.open} open`));
    pic.append(point, zone);
    if (n === trend.length - 1 || (n % every === 0 && x(trend.length - 1) - x(n) > 90 && day(t.at) !== day(trend.at(-1).at))) pic.append(svg("text", { x: x(n), y: H - 6, "text-anchor": n ? (n === trend.length - 1 ? "end" : "middle") : "start" }, new Date(t.at).toLocaleDateString(undefined, { day: "numeric", month: "short" })));
  });
  return pic;
}
