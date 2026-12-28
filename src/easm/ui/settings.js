// Settings of one customer: people, targets, rules, other services, versions of the inventory, and who did what.

import { del, get, patch, post } from "./api.js";
import { KINDS, integrationsSection, rulesSection } from "./connect.js";
import { relabeled } from "./labels.js";
import { T, can } from "./place.js";
import { targetsSection } from "./targets.js";
import { ago, choice, copy, day, field, fill, form, h, plural, sure, toast } from "./ui.js";

export const ROLES = {
  viewer: ["Viewer", "Sees everything, changes nothing"],
  analyst: ["Analyst", "Also decides on exposures, checks fixes and stops scans"],
  admin: ["Admin", "Also starts scans and manages targets and people"],
  owner: ["Owner", "Also starts full scans and manages owners"],
};

export const SECTIONS = [
  { id: "targets", label: "Targets", role: "viewer", view: targetsSection },
  { id: "members", label: "Members", role: "viewer", view: membersSection },
  { id: "rules", label: "Rules", role: "admin", view: rulesSection },
  { id: "integrations", label: "Integrations", role: "admin", view: integrationsSection },
  { id: "inventory", label: "Inventory", role: "viewer", view: inventorySection },
  { id: "audit", label: "Audit log", role: "admin", view: auditSection },
];

export const settingsView = (id, detail, ctx) => h("div", { class: "wrap settings" }, SECTIONS.find((s) => s.id === id).view(detail, ctx));

// Something that is read first. Until then a word, afterwards what `draw` makes of it, or what went wrong.
export function later(read, draw) {
  const box = h("div", { class: "contents" }, h("p", { class: "soft late" }, "Loading"));
  const load = async () => {
    try {
      fill(box, draw(await read(), load));
    } catch (e) {
      fill(box, h("div", { class: "acts" }, h("p", { class: "hot" }, e.message), h("button", { class: "btn small", onclick: load }, "Try again")));
    }
  };
  load();
  return box;
}

// ---- members ----

const roles = () => Object.keys(ROLES).filter((r) => r !== "owner" || can("owner"));

function membersSection(_, { user, tenant, reload, leave }) {
  return [h("h1", null, "Members"),
    later(async () => (await get(`${T()}/members`)).members, (members, load) => h("section", { class: "rows" }, members.map((m) => {
      const me = m.id === user.id, may = can(m.role === "owner" ? "owner" : "admin");
      const change = h("select", { "aria-label": `Role of ${m.email}`, onchange: async () => {
        const wanted = change.value;
        const set = async () => {
          await patch(`${T()}/members/${m.id}`, { role: wanted });
          toast(`${m.name || m.email} is now ${wanted}`, "good");
          me ? reload().then(() => dispatchEvent(new HashChangeEvent("hashchange"))) : load();
        };
        if (me) {
          change.value = m.role;
          return sure({ title: `Make yourself ${wanted}?`, text: "You can't undo this yourself.", button: "Change my role" }, set);
        }
        try {
          await set();
        } catch (e) {
          change.value = m.role;
          toast(e.message, "bad");
        }
      } }, roles().map((r) => h("option", { value: r, selected: r === m.role }, ROLES[r][0])));
      return h("div", { class: "row person" }, h("span", { class: "grow" }, h("div", { class: "cut strong" }, m.name || m.email, me ? h("span", { class: "soft" }, " (you)") : null), h("div", { class: "soft cut" }, m.email)),
        may ? change : h("span", { class: "soft", tabindex: 0, tip: ROLES[m.role][1] }, ROLES[m.role][0]),
        may || me ? h("button", { class: "link soft", "aria-label": me ? "Leave" : `Remove ${m.email}`, onclick: () => sure(me
          ? { title: `Leave ${tenant.name}?`, text: "You lose access at once. Only an invitation brings you back.", button: "Leave" }
          : { title: `Remove ${m.name || m.email}?`, text: `They lose access to ${tenant.name} at once. What they did stays in the audit log.`, button: "Remove" }, async () => {
          await del(`${T()}/members/${m.id}`);
          if (me) return leave();
          toast(`${m.email} is removed`);
          load();
        }) }, me ? "Leave" : "Remove") : h("span", { class: "gap" }));
    }))),
    can("admin") ? invitations() : null,
    h("details", null, h("summary", null, "What each role can do"), h("dl", { class: "facts-list" }, Object.values(ROLES).map(([name, about]) => h("div", { class: "row" }, h("dt", null, name), h("dd", { class: "soft grow" }, about)))))];
}

function invitations() {
  const made = h("div", { class: "contents" });
  const open = later(async () => (await get(`${T()}/invitations`)).invitations, (list, load) => {
    reload = load;
    return list.length ? h("section", { class: "stack" }, h("h3", null, "Waiting to be accepted"), h("div", { class: "rows" }, list.map((i) => h("div", { class: "row" }, h("span", { class: "grow" }, h("div", { class: "cut" }, i.email), h("div", { class: "soft cut" }, `${ROLES[i.role]?.[0] || i.role}, invited by ${i.invited_by}, until ${day(i.expires_at)}`)),
      i.role === "owner" && !can("owner") ? null : h("button", { class: "link soft", "aria-label": `Withdraw the invitation of ${i.email}`, onclick: async () => {
        try {
          await del(`${T()}/invitations/${i.id}`);
          made.replaceChildren();
          toast(`The link for ${i.email} no longer works`);
        } catch (e) {
          toast(e.message, "bad");
        }
        load();
      } }, "Withdraw"))))) : null;
  });
  let reload = () => {};
  return h("section", { class: "stack loose" }, h("h2", null, "Invite somebody"),
    form("inline entry", async ({ email, role }, el) => {
      const i = await post(`${T()}/invitations`, { email: email.trim(), role });
      el.reset();
      fill(made, h("div", { class: "proof stack" }, h("h3", null, `Send this link to ${email.trim()}`), h("div", { class: "rows" }, h("div", { class: "row" }, h("code", { class: "grow" }, i.url), h("button", { class: "btn small main", onclick: (e) => copy(i.url, e.currentTarget) }, "Copy"))),
        h("p", { class: "soft" }, `It works once, until ${day(i.expires_at)}. Whoever has it can join, and it is not shown again.`)));
      reload();
    }, field("Email", "email", { type: "email", required: true, maxlength: 254, autocomplete: "off" }), choice("Role", "role", roles().map((r) => [r, ROLES[r][0]]), "viewer"), h("button", { class: "btn" }, "Create link")),
    made, open);
}

// ---- versions of the inventory ----

const STATUS = { active: ["good", "In use"], ready: ["off", "Ready to use"], building: ["soft", "Being built"], failed: ["hot", "Failed"], retired: ["soft", "Used before"] };

function inventorySection(_, { reload }) {
  return [h("div", { class: "stack" }, h("h1", null, "Versions of the inventory"), h("p", { class: "soft" }, "When we learn to read scans better, all of them are read again into a new version. You decide when to switch.")),
    later(async () => (await get(`${T()}/projections`)).projections, (list, load) => (list.length ? h("div", { class: "rows" }, list.map((p) => version(p, load, reload))) : h("p", { class: "soft" }, "None yet. The first scan makes one.")))];
}

function version(p, load, reload) {
  const [cls, text] = STATUS[p.status] || ["soft", p.status], more = h("div", { class: "stack loose more", hidden: true });
  const toggle = async (e) => {
    const button = e.currentTarget;
    more.hidden = !more.hidden;
    button.setAttribute("aria-expanded", String(!more.hidden));
    if (more.hidden || more.children.length) return;
    fill(more, later(() => get(`${T()}/projections/${p.id}/compare`), (c) => compared(p, c, load, reload)));
  };
  return h("div", { class: "version" }, h("button", { class: "row", "aria-expanded": "false", onclick: toggle }, h("span", { class: "grow" }, h("div", { class: "strong" }, `Version ${p.id}`), h("div", { class: "soft cut" }, `Read with pipeline ${p.pipeline}`)), h("span", { class: cls }, text)),
    p.error ? h("p", { class: "hot" }, p.error) : null, more);
}

function compared(p, c, load, reload) {
  const now = c.candidate, bad = now.quarantine || 0, names = { assets: "Assets", asset_edges: "Links between them", observations: "Observations", quarantine: "Set aside as unreadable" };
  const counts = Object.entries(now).filter(([, v]) => typeof v === "number"), other = c.active && p.status !== "active" ? c.active : null;
  return [
    h("dl", { class: "facts-list" }, counts.map(([key, value]) => h("div", { class: "row" }, h("dt", { class: "soft" }, names[key] || key.replaceAll("_", " ")), h("dd", { class: "grow num" }, value, other && other[key] !== value ? h("span", { class: "soft" }, `  now ${other[key]}`) : null)))),
    other ? h("p", null, c.added || c.removed ? `Switching adds ${plural(c.added || 0, "asset")} and removes ${c.removed || 0}.` : "It has the same assets as the one in use.") : null,
    bad ? h("details", { class: "stack" }, h("summary", null, `${plural(bad, "record")} set aside`), quarantine(p.id)) : null,
    can("admin") && p.status === "ready" ? h("div", null, h("button", { class: "btn main", onclick: () => sure({ title: `Use version ${p.id}?`, text: `Everybody sees it at once.${bad ? ` ${plural(bad, "record")} could not be read and will be missing.` : ""}`, button: "Use this version" }, async () => {
      await post(`${T()}/projections/${p.id}/promote`, { allow_quarantine: bad > 0 });
      toast(`Version ${p.id} is in use`, "good");
      reload();
      load();
    }) }, "Use this version")) : null];
}

const quarantine = (id) => pages((after) => get(`${T()}/projections/${id}/quarantine?limit=50${after ? `&after=${encodeURIComponent(after)}` : ""}`), "records",
  (r) => h("div", { class: "row" }, h("span", { class: "grow" }, h("div", null, r.reason), h("div", { class: "soft host cut" }, `${r.object_key}, record ${r.seq}`))));

// ---- long lists, a page at a time ----

function pages(read, key, row) {
  const list = h("div", { class: "rows" }), more = h("div");
  const load = async (from) => {
    try {
      const page = await read(from);
      list.append(...page[key].map(row));
      if (!list.children.length) list.append(h("p", { class: "soft row" }, "Nothing"));
      fill(more, page.next ? h("button", { class: "btn", onclick: (e) => { e.currentTarget.disabled = true; load(page.next); } }, "Show more") : null);
    } catch (e) {
      fill(more, h("p", { class: "hot" }, e.message), h("button", { class: "btn small", onclick: () => load(from) }, "Try again"));
    }
  };
  load(null);
  return h("div", { class: "stack" }, list, more);
}

// ---- audit log ----

// ~ is whom or what it was done to; it comes last if there is none.
const DID = {
  deadlines_changed: "changed fix deadlines", campaign_changed: "changed a campaign for", reference_changed: "updated the reference inventory for", watch_changed: "updated watches for",
  preferences_changed: "updated personal views for", change_reviewed: "reviewed changes to",
  asset_decided: "decided who owns", assets_marked: "marked assets of", cloud_export_added: "compared a cloud export with", companies_changed: "changed the companies of", companies_looked_up: "looked up the companies of", domain_decided: "decided on a domain of",
  demo_created: "created the demo",
  integration_deleted: "disconnected", integration_saved: "set up", invitation_revoked: "withdrew the invitation of", issue_decided: "decided on an exposure of", member_invited: "invited", member_joined: "joined as", member_removed: "removed", member_role_changed: "changed the role of",
  owner_changed: "changed who closes exposures of", permission_granted: "gave permission to scan", projection_promoted: "switched the inventory to version", proof_approved: "approved", proof_withdrawn: "took back the approval of", rules_changed: "changed the rules of",
  scan_cancelled: "cancelled a scan", scan_requested: "started a scan of", scans_resumed: "allowed scans of ~ again", scan_limit_set: "changed the loudest scan allowed here to", scans_stopped: "stopped scans of", schedule_failed: "could not start the planned scan of", schedule_removed: "ended the schedule of", schedule_set: "scheduled scans of", target_archived: "archived the target", target_created: "added the target", tenant_created: "created this customer",
  ticket_opened: "opened a ticket for", ticket_updated: "updated a ticket for",
};
const about = (e) => { // whom or what it was done to
  const d = e.detail || {};
  if (/^scans_/.test(e.action)) return d.target || "all targets";
  if (e.action === "scan_requested" && d.kind === "verify") return `${d.target}, to check a fix`;
  if (e.action === "scan_limit_set") return d.max_intensity;
  if (e.action === "member_role_changed") return `${d.email} to ${d.new}`;
  if (e.action === "member_joined") return ROLES[d.role]?.[0].toLowerCase() || "";
  return d.target ?? d.email ?? d.value ?? d.projection ?? d.key ?? KINDS[d.kind]?.[0] ?? d.kind ?? "";
};

export const said = (e) => {
  if (e.action === "member_removed" && e.actor === e.detail?.email) return "left";
  if (e.action === "integration_saved" && e.detail?.kind === "bbot") return "changed the API keys for scans";
  const text = DID[e.action] || e.action.replaceAll("_", " "), what = about(e);
  if (e.action === "assets_marked" && relabeled(e.detail || {})) return `${text} ${what}: ${relabeled(e.detail)}`;
  return text.includes("~") ? text.replace("~", () => what) : `${text} ${what}`;
};
const WHO = { operator: "The operator", scan: "A scan" };

function auditSection() {
  return [h("div", { class: "stack" }, h("h1", null, "Who did what"), h("p", { class: "soft" }, "Entries can't be changed or deleted.")),
    pages((before) => get(`${T()}/audit?limit=50${before ? `&before=${encodeURIComponent(before)}` : ""}`), "entries", (e) => {
      const detail = Object.entries(e.detail || {}).filter(([, v]) => v !== null && v !== "" && !(Array.isArray(v) && !v.length));
      return h("details", { class: "entry-row" }, h("summary", { class: "row" }, h("span", { class: "grow" }, h("b", null, WHO[e.actor] || e.actor), ` ${said(e)}`), h("span", { class: "soft", title: new Date(e.at).toLocaleString() }, ago(e.at))),
        h("dl", { class: "facts-list" }, [["When", new Date(e.at).toLocaleString()], ...detail].map(([k, v]) => h("div", { class: "row" }, h("dt", { class: "soft" }, k.replaceAll("_", " ")), h("dd", { class: "grow" }, typeof v === "object" ? JSON.stringify(v) : String(v))))));
    })];
}
