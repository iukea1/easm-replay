// What may be scanned, who allowed it, and the proof that it is ours. Used by the settings, and by other views to add
// a host to a permission. Nothing here starts a scan.

import { del, get, post, put } from "./api.js";
import { T, X, can, link } from "./place.js";
import { ago, choice, copy, day, dialog, field, fill, form, h, plural, sentence, sheetHead, sure, toast, until } from "./ui.js";

const LOUD = { passive: "Passive: public sources and DNS", standard: "Standard: also visits websites", full: "Full: also scans ports and tests for vulnerabilities" };
const SHORT = { passive: "Passive", standard: "Standard", full: "Full" };
const KIND = { owned: "Ours", supplier: "Supplier", demo: "Demo" };
const DAYS = [["mon", "Mon"], ["tue", "Tue"], ["wed", "Wed"], ["thu", "Thu"], ["fri", "Fri"], ["sat", "Sat"], ["sun", "Sun"]];
const EVERY = [[24, "Every day"], [168, "Every week"], [720, "Every 30 days"]];
const words = (text) => text.split(/[\s,;]+/).filter(Boolean);
const isNetwork = (entry) => /^[\d.]+(\/\d+)?$/.test(entry) || entry.includes(":");
const covers = (proof, entry) => entry === proof.value || entry.endsWith(`.${proof.value}`);

// ---- the form ----

function permissionFields(p = {}, supplier) {
  const auth = p.authorization || {}, lim = p.limits || {}, [from, to] = (lim.hours || "-").split("-"), area = (label, name, value, more, hint) =>
    h("label", null, label, h("textarea", { name, rows: 3, spellcheck: "false", autocomplete: "off", ...more }, value || ""), hint ? h("small", null, hint) : null);
  const special = p.blacklist?.length || p.limits || p.strict_scope;
  return [
    area("What may be scanned", "targets", p.targets?.join("\n"), { required: true, placeholder: "example.com\n203.0.113.0/28" }, "Domains with everything below them, addresses or networks. One per line."),
    field("Who gave permission", "granted_by", { value: auth.granted_by || "", required: true, maxlength: 300, placeholder: "Jane Doe, Head of IT" }),
    h("div", { class: "pair" },
      field("Until", "expires", { type: "date", value: auth.expires || "", required: true }),
      field("Contract or ticket", "reference", { value: auth.reference || "", maxlength: 300, placeholder: "Optional" })),
    supplier ? h("p", { class: "soft" }, "Suppliers are only watched through public sources. Nothing is sent to them.")
      : choice("Loudest scan allowed", "max_intensity", Object.entries(LOUD), auth.max_intensity || "standard"),
    h("details", { class: "stack", open: !!special }, h("summary", null, "Off limits, hours and speed"), h("div", { class: "stack loose" },
      area("Never touch", "blacklist", p.blacklist?.join("\n"), { rows: 2, placeholder: "legacy.example.com" }),
      h("label", { class: "tick" }, h("input", { type: "checkbox", name: "strict_scope", checked: !!p.strict_scope }), "Only these exact names, nothing below them"),
      h("div", { class: "pair" }, field("Scan from", "from", { type: "time", value: from }), field("to", "to", { type: "time", value: to === "24:00" ? "00:00" : to })),
      h("fieldset", { class: "days" }, h("legend", null, "On these days"), DAYS.map(([d, label]) => h("label", { class: "tick" }, h("input", { type: "checkbox", name: `day-${d}`, checked: !lim.days || lim.days.includes(d) }), label))),
      h("div", { class: "pair" },
        field("Time zone", "timezone", { value: lim.timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC", maxlength: 60 }),
        field("Requests per second", "rate", { type: "number", min: 1, max: 10000, value: lim.max_requests_per_second || "", placeholder: "No limit" })))),
  ];
}

function permissionFrom(f, supplier) {
  const days = DAYS.map(([d]) => d).filter((d) => f[`day-${d}`]), limits = {};
  if (!f.from !== !f.to) throw new Error("Enter both times, or none");
  if (!days.length) throw new Error("Choose at least one day");
  if (f.from) limits.hours = `${f.from}-${f.to}`;
  if (days.length < 7) limits.days = days;
  if (limits.hours || limits.days) limits.timezone = f.timezone.trim() || "UTC";
  if (f.rate) limits.max_requests_per_second = Number(f.rate);
  return {
    authorization: { granted_by: f.granted_by.trim(), ...(f.reference.trim() ? { reference: f.reference.trim() } : {}), expires: f.expires, max_intensity: supplier ? "passive" : f.max_intensity },
    targets: words(f.targets), blacklist: words(f.blacklist), strict_scope: !!f.strict_scope,
    ...(Object.keys(limits).length ? { limits } : {}),
  };
}

export function targetSheet(done) {
  let supplier = false;
  const rest = h("div", { class: "stack loose" }, permissionFields());
  const box = dialog("side", form("sheet entry", async (f) => {
    const id = f.id.trim().toLowerCase();
    await post(`${T()}/targets`, { id, description: f.description.trim(), kind: f.kind, permission: permissionFrom(f, supplier) });
    box.dismiss();
    toast(`${id} added`, "good");
    done(id);
  },
    sheetHead("Add target", () => box.dismiss()),
    field("Short name", "id", { required: true, maxlength: 63, pattern: "[a-zA-Z0-9][a-zA-Z0-9\\-]*", title: "Letters, digits and hyphens", placeholder: "mycorp" }, "Can't be changed later"),
    field("Description", "description", { maxlength: 300, placeholder: "Optional", spellcheck: "true" }),
    choice("Whose systems are these?", "kind", [["owned", "Ours"], ["supplier", "A supplier's, only to watch"]], "owned", { onchange: (e) => {
      supplier = e.target.value === "supplier";
      const typed = Object.fromEntries(new FormData(e.target.form));
      fill(rest, permissionFields({}, supplier));
      for (const [key, value] of Object.entries(typed)) { const el = e.target.form.elements[key]; if (el && el.type !== "checkbox") el.value = value; }
    } }),
    rest,
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Add target"))));
  box.querySelector("input").focus();
}

// `add`: a host somebody wants in it. A person still has to read and save it.
export async function permissionSheet(name, { add, done, about, kind }) {
  try {
    about ||= await get(X(name));
  } catch (e) {
    return toast(e.message, "bad");
  }
  const old = about.permission || {}, supplier = kind === "supplier";
  const box = dialog("side", form("sheet entry", async (f) => {
    await put(`${X(name)}/permission`, { permission: { ...(old.description ? { description: old.description } : {}), ...permissionFrom(f, supplier) } });
    box.dismiss();
    toast("Permission saved", "good");
    done?.();
  },
    sheetHead(`Permission for ${name}`, () => box.dismiss()),
    add ? h("p", null, "Added below: ", h("b", null, add), ". Save only if you may scan it.") : null,
    permissionFields({ ...old, targets: [...new Set([...(old.targets || []), ...(add ? [add] : [])])] }, supplier),
    h("p", { class: "soft" }, "Every version is kept, with your name. A scan that is running under the old one ends."),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Save permission"))));
  box.querySelector("textarea").focus();
}

// ---- from "this is ours" to the permission ----

// One asset that the permission does not cover yet. Three steps, each done by a person: ours, proven, added.
export async function additionSheet(name, host, done) {
  const body = h("div", { class: "sheet" }), box = dialog("side", body);
  const step = (title, ...parts) => fill(body, sheetHead(title, () => box.dismiss()), ...parts);
  const paint = async () => {
    const about = await get(X(name)), row = about.proposed.find((p) => p.host === host), p = about.permission;
    if (!p) return step(host, h("p", null, "First say what may be scanned at all."), h("div", { class: "acts" }, h("a", { class: "btn main", href: link("~settings", "targets", name), onclick: () => box.dismiss() }, "Give permission")));
    if (!row) return step(`Is ${host} yours?`, h("p", { class: "soft" }, "This alone does not allow a scan."), h("div", { class: "acts" }, h("button", { class: "btn main", onclick: (e) => run(e, async () => {
      const said = await post(`${X(name)}/assets`, { hosts: [host], mine: "yes" });
      done?.();
      if (said[host]?.scope !== "outside") return box.dismiss(); // covered or off limits in the meantime
      await paint();
    }) }, "Yes, ours")));
    if (row.problem) return step(host, h("p", { class: "state warn" }, sentence(row.problem)));
    if (!row.proven && !row.domain) return step(`Prove ${host}`, h("p", null, "DNS can't prove addresses. The operator of this service checks them by hand. Ask them, then come back."));
    if (!row.proven) return step(`Prove ${row.domain}`, record(await post(`${T()}/proofs`, { value: row.domain }), true, () => paint().catch(failed)));
    step(`Add ${host}?`,
      h("p", null, `${row.domain || host} is proven. Scans may then visit `, h("b", null, host), p.strict_scope ? "." : row.domain ? " and everything below it." : "."),
      h("p", { class: "soft" }, `It joins the permission given by ${p.authorization.granted_by} until ${day(p.authorization.expires)}. A scan that is running now ends.`),
      h("div", { class: "acts" }, h("button", { class: "btn main", onclick: (e) => run(e, async () => {
        await post(`${X(name)}/additions`, { host });
        box.dismiss();
        toast(`${host} may be scanned now`, "good");
        done?.();
      }) }, "Add to permission")));
  };
  const failed = (e) => step(host, h("p", { class: "hot" }, e.message));
  await paint().catch(failed);
}

function proposedSection(name, about, changed) {
  if (!about.proposed?.length) return null;
  return h("section", { class: "stack" }, h("h2", null, "Yours, but not covered"), h("p", { class: "soft" }, "Somebody confirmed these. They are scanned once they are proven and an admin has added them."),
    h("div", { class: "rows" }, about.proposed.map((p) => h("div", { class: "row" }, h("span", { class: "grow host cut" }, p.host),
      p.problem ? h("span", { class: "warn", tabindex: 0, tip: sentence(p.problem) }, "Can't be added") : h("span", { class: p.proven ? "good" : "soft" }, p.proven ? "Proven" : "Not proven yet"),
      can("admin") && !p.problem ? h("button", { class: "btn small", onclick: () => additionSheet(name, p.host, changed) }, p.proven ? "Add" : "Prove and add") : null))));
}

// ---- settings: all targets, and one of them ----

export function targetsSection(name, ctx) {
  return name ? oneTarget(name, ctx) : allTargets(ctx);
}

function stateOf(t) {
  if (t.error) return ["hot", "Needs attention"];
  if (!t.targets.length) return ["warn", "No permission yet"];
  if (t.expired) return ["warn", "Permission expired"];
  if (t.stopped) return ["hot", "Stopped"];
  if (t.unproven?.length) return ["warn", "Proof missing"];
  return ["soft", t.expires ? `Until ${day(t.expires)}` : ""];
}

function allTargets({ targets, tenant, addTarget, reload }) {
  const stopped = targets.some((t) => t.stopped);
  return [h("div", { class: "tools" }, h("h1", { class: "grow" }, "What may be scanned"), can("admin") ? h("button", { class: "btn main", onclick: addTarget }, "Add target") : null),
    targets.length ? h("div", { class: "rows" }, targets.map((t) => {
      const [cls, text] = stateOf(t);
      return h("a", { class: "row", href: link("~settings", "targets", t.name) }, h("span", { class: "grow" }, h("div", { class: "cut strong" }, t.name), h("div", { class: "soft cut" }, t.targets.join(", ") || t.description)),
        t.kind === "owned" ? null : h("span", { class: "soft" }, KIND[t.kind] || t.kind), h("span", { class: cls }, text));
    })) : h("p", { class: "soft" }, can("admin") ? "Add your first target to begin." : "An admin can add one."),
    can("analyst") && (targets.length > 1 || stopped) ? h("section", { class: "stack" }, h("h2", null, "Emergency stop"), h("p", { class: "soft" }, "Ends every scan of this customer and blocks new ones until somebody resumes."),
      h("div", { class: "acts" },
        h("button", { class: "btn bad", onclick: () => sure({ title: "Stop all scans?", text: `Every scan of ${tenant.name} ends at once, and none can start until an admin resumes.`, button: "Stop everything" }, async () => {
          await post(`${T()}/stop`);
          toast("All scans are stopped", "good");
          reload().then(again);
        }) }, "Stop all scans"),
        can("admin") && stopped ? h("button", { class: "btn", onclick: async () => {
          try {
            const { stopped } = await post(`${T()}/resume`);
            toast(stopped ? "The operator of this service has stopped all scans" : "Scans are allowed again. Targets that were stopped one by one stay stopped.", stopped ? "bad" : "good");
            reload().then(again);
          } catch (e) {
            toast(e.message, "bad");
          }
        } }, "Resume") : null)) : null];
}

// Draw the section again, in place.
const again = () => dispatchEvent(new HashChangeEvent("hashchange"));

function oneTarget(name, ctx) {
  const find = (targets) => targets.find((x) => x.name === name);
  let t = find(ctx.targets);
  if (!t) return [h("h1", null, "No such target"), h("div", null, h("a", { class: "btn", href: link("~settings", "targets") }, "All targets"))];
  const box = h("div", { class: "contents" }, h("p", { class: "soft late" }, "Loading")), admin = can("admin");
  // Only what is below the title is drawn again, so the page stays where the person was.
  const changed = async () => {
    t = find(await ctx.reload());
    t ? draw() : again();
  };
  const draw = () => get(X(name)).then((about) => {
    const p = about.permission, supplier = t.kind === "supplier";
    fill(box,
      t.error ? h("p", { class: "hot" }, t.error) : null,
      h("section", { class: "stack" }, h("div", { class: "tools" }, h("h2", { class: "grow" }, "Permission"), admin ? h("button", { class: `btn small${p ? "" : " main"}`, onclick: () => permissionSheet(name, { about, kind: t.kind, done: changed }) }, p ? "Change" : "Give permission") : null),
        p ? facts([
          ["May be scanned", p.targets.join(", ") + (p.strict_scope ? " (only these exact names)" : "")],
          ["Off limits", p.blacklist?.join(", ")],
          ["Given by", p.authorization.granted_by],
          ["Contract or ticket", p.authorization.reference],
          ["Until", day(p.authorization.expires), t.expired],
          ["Loudest scan", supplier ? "Passive" : SHORT[t.max_intensity || p.authorization.max_intensity]],
          ["Hours and speed", t.limits?.summary],
        ]) : h("p", { class: "soft" }, "Nobody has said what may be scanned, so nothing is.")),
      p && t.kind !== "demo" ? proofSection(about, supplier, changed) : null,
      p && t.tickets !== "Demo" ? proposedSection(name, about, changed) : null,
      p && t.tickets !== "Demo" ? scheduleSection(name, about, ctx, changed) : null, // made up, so never scanned
      h("section", { class: "stack" }, h("h2", null, "Scans"), t.stopped ? h("p", { class: "hot" }, "Stopped. Nothing is scanned until an admin resumes.") : h("p", { class: "soft" }, "Allowed, as far as the permission goes."),
        h("div", { class: "acts" },
          t.stopped ? (admin ? h("button", { class: "btn small", onclick: (e) => run(e, async () => {
            const { stopped } = await post(`${T()}/resume`, { target: name });
            toast(stopped ? "All scans of this customer are stopped. Resume them on the page before." : "Scans are allowed again", stopped ? "bad" : "good");
            changed();
          }) }, "Resume scans") : null) : can("analyst") ? h("button", { class: "btn small bad", onclick: () => sure({ title: `Stop scans of ${name}?`, text: "A running scan ends at once, and none can start until an admin resumes.", button: "Stop scans" }, async () => {
            await post(`${T()}/stop`, { target: name });
            toast("Scans are stopped", "good");
            changed();
          }) }, "Stop scans") : null,
          admin ? h("button", { class: "link", onclick: () => sure({ title: `Archive ${name}?`, text: "It disappears from every list, and its schedule ends. The name can't be used again. What was found is kept, but only the operator can bring it back.", button: "Archive", name }, async () => {
            await del(X(name));
            toast(`${name} is archived`);
            await ctx.reload();
            location.hash = link("~settings", "targets");
          }) }, "Archive target") : null)),
      about.history?.length > 1 ? h("details", { class: "stack" }, h("summary", null, `Earlier permissions (${about.history.length - 1})`), h("div", { class: "rows" }, about.history.slice(1).map((v) => h("div", { class: "row" },
        h("span", { class: "grow" }, h("div", { class: "cut" }, v.permission.targets.join(", ")), h("div", { class: "soft cut" }, `${v.permission.authorization.granted_by}, until ${day(v.permission.authorization.expires)}`)), h("span", { class: "soft" }, `${v.actor}, ${day(v.at)}`))))) : null);
  }).catch((e) => fill(box, h("p", { class: "hot" }, e.message)));
  draw();
  return [h("div", { class: "stack" }, h("a", { class: "link soft", href: link("~settings", "targets") }, "All targets"), h("h1", null, name), t.description ? h("p", { class: "soft" }, t.description) : null), box];
}

async function run(event, work) {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await work();
  } catch (e) {
    toast(e.message, "bad");
  }
  button.disabled = false;
}

const facts = (list) => h("dl", { class: "facts-list" }, list.filter(([, value]) => value).map(([label, value, bad]) => h("div", { class: "row" }, h("dt", { class: "soft" }, label), h("dd", { class: `grow${bad ? " warn" : ""}` }, bad ? `${value}. Expired` : value))));

// ---- proof ----

function proofSection(about, supplier, changed) {
  const missing = (about.unproven || []).toSorted((a, b) => a.length - b.length), // a domain before what is below it
    above = (entry) => missing.find((m) => entry.endsWith(`.${m}`));
  const admin = can("admin"), domains = new Map(), others = [];
  for (const entry of missing) {
    if (supplier || isNetwork(entry)) others.push(entry);
    else {
      const proof = about.proofs.find((p) => p.method === "dns" && covers(p, entry));
      const key = proof?.value || above(entry) || entry;
      domains.set(key, { proof, entries: [...(domains.get(key)?.entries || []), entry] });
    }
  }
  const done = about.proofs.filter((p) => p.verified_at && about.permission.targets.some((entry) => covers(p, entry)));
  const section = h("section", { class: "stack loose" },
    h("h2", null, missing.length ? supplier ? "Waiting for approval" : "Prove it is yours" : "Proof"),
    missing.length && !supplier && domains.size ? h("p", { class: "soft" }, "Only somebody who controls a domain can add a DNS record to it. So one record per domain shows that you may scan it.") : null,
    [...domains].map(([value, { proof }]) => (proof ? record(proof, admin, changed) : h("div", { class: "claim" }, h("div", { class: "grow host cut" }, value), admin ? h("button", { class: "btn small main", onclick: (e) => run(e, async () => {
      const asked = await post(`${T()}/proofs`, { value }), next = proofSection({ ...about, proofs: [...about.proofs, asked] }, supplier, changed);
      section.replaceWith(next); // one record can cover several entries
      next.querySelector(".proof .btn")?.focus();
    }) }, "Show the DNS record") : h("span", { class: "soft" }, "An admin can prove it")))),
    others.length ? h("div", { class: "state-box" }, h("p", null, h("b", null, others.join(", "))), h("p", { class: "soft" }, supplier ? "The operator of this service approves suppliers by hand. Ask them." : "DNS can't prove addresses and networks. The operator of this service checks them by hand. Ask them.")) : null,
    done.filter((p) => p.failed_at && p.record).map((p) => record(p, admin, changed, "It was here before, but the last check didn't find it. Put it back, or the proof ends within a day or two.")),
    done.length ? h("div", { class: "rows" }, done.map((p) => h("div", { class: "row" }, h("span", { class: "grow host cut" }, p.value),
      p.failed_at ? h("span", { class: "warn" }, "Record missing")
        : h("span", { class: "good", tabindex: 0, tip: p.method === "dns" ? `Checked ${ago(p.checked_at)}, and again every day. Leave the record in place.` : "Approved by the operator" }, "Proven")))) : missing.length ? null : h("p", { class: "soft" }, "Nothing left to prove."));
  return section;
}

function record(p, admin, changed, problem) {
  const said = h("p", { class: "state warn", role: "status", hidden: !problem }, problem);
  const line = (label, value, wide) => h("div", { class: "row" }, h("span", { class: "kind" }, label), h("code", { class: "grow" }, value), wide === false ? null : h("button", { class: "btn small", "aria-label": `Copy ${label.toLowerCase()}`, onclick: (e) => copy(value, e.currentTarget) }, "Copy"));
  return h("div", { class: "proof stack" },
    h("h3", { class: "host" }, p.value),
    h("p", null, `Open the DNS settings of ${p.value}, where the domain is registered or hosted, and add this record:`),
    h("div", { class: "rows" }, line("Type", "TXT", false), line("Name", p.record), line("Value", p.token)),
    h("p", { class: "soft" }, `Some providers add “.${p.value}” to the name by themselves. Then enter only “${p.record.slice(0, -p.value.length - 1)}”.`),
    said,
    admin ? h("div", { class: "acts" }, h("button", { class: "btn main", onclick: (e) => run(e, async () => {
      const now = await post(`${T()}/proofs/check`, { value: p.value });
      if (now.verified_at && now.found !== false) {
        toast(`${p.value} is proven`, "good");
        return changed();
      }
      said.textContent = sentence(now.message);
      said.hidden = false;
    }) }, "Check now"), p.checked_at ? h("span", { class: "soft" }, `Last looked ${ago(p.checked_at)}`) : null) : null);
}

// ---- schedule ----

function scheduleSection(name, about, { profiles }, changed) {
  const now = about.schedule, quiet = profiles.filter((p) => ["passive", "standard"].includes(p.name));
  const text = now ? `${EVERY.find(([n]) => n === now.every_hours)?.[1] || `Every ${plural(now.every_hours, "hour")}`}, ${now.profile}. Next ${until(now.next_at)}.` : "Not scanned by itself.";
  if (!can("admin")) return h("section", { class: "stack" }, h("h2", null, "Schedule"), h("p", { class: "soft" }, text));
  const every = [...EVERY, ...(now && !EVERY.some(([n]) => n === now.every_hours) ? [[now.every_hours, `Every ${plural(now.every_hours, "hour")}`]] : [])];
  return h("section", { class: "stack" }, h("h2", null, "Schedule"), h("p", { class: "soft" }, text), form("inline entry", async (f) => {
    await post(`${X(name)}/schedule`, { profile: f.profile || now?.profile || "passive", every_hours: f.every ? Number(f.every) : null });
    toast(f.every ? "Schedule saved" : "No longer scanned by itself", "good");
    changed();
  }, choice("Scan", "every", [["", "Only by hand"], ...every.map(([n, label]) => [String(n), label])], now ? String(now.every_hours) : ""),
  choice("How", "profile", quiet.map((p) => [p.name, SHORT[p.name]]), now?.profile || "passive"), h("button", { class: "btn" }, "Save schedule")));
}
