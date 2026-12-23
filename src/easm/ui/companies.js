// The companies yours owns, and domains that may belong to them. Nothing here starts a scan.

import { post } from "./api.js";
import { foldAway, refuse } from "./motion.js";
import { X, can } from "./place.js";
import { additionSheet, permissionSheet } from "./targets.js";
import { ago, choice, counter, dialog, field, fill, form, h, plural, sheetHead, toast } from "./ui.js";

const STATES = {
  scanned: ["good", "Covered", "Your permission covers it"],
  open: ["off", "Not covered", "No permission covers it"],
  "off-limits": ["soft", "Excluded", "Listed as off limits"],
};

const CERTAIN = {
  yours: ["Yours", "You said so, but no permission covers it"],
  likely: ["Likely yours", "Its owner is one of your companies"],
  possible: ["Possibly yours", "Only a hint. Check who owns it"],
};

export function companiesView(s, { refresh }) {
  const f = s.family, name = s.target.name, may = can("analyst");
  const save = async (body, done) => {
    await post(`${X(name)}/companies`, body);
    toast(done);
    refresh();
  };
  const file = h("input", { type: "file", accept: ".csv,text/csv", hidden: true, onchange: async () => {
    const list = file.files[0];
    if (!list) return;
    try {
      if (list.size > 60000) throw new Error(`This list is too large. Split it into files of at most 60 KB`);
      await save({ action: "import", list: await list.text() }, `${list.name} is imported`);
    } catch (e) {
      toast(e.message, "bad");
    }
    file.value = "";
  } });
  const enter = may && h("div", { class: "acts" }, file,
    h("button", { class: "btn small main", onclick: () => companyForm(f, save) }, "Add company"),
    h("button", { class: "btn small", tip: "Columns: company, domains, acquired, sold, owner", onclick: () => file.click() }, "Import CSV"));
  const search = may && !s.demo ? lookUp(f, save) : null;
  if (!f.companies.length && !f.domains.length && !f.not_ours.length) {
    return h("div", { class: "wrap" }, h("div", { class: "empty" },
      h("h2", null, "Which companies does yours own?"), h("p", null, "Their domains belong on your list too. Nothing is scanned without permission."), enter || h("p", null, "An analyst can add them.")), search);
  }
  const decide = async (domain, ours, row) => {
    try {
      await post(`${X(name)}/domains`, { domain, ours });
      await foldAway(row);
      toast(ours ? `${domain} is back in the list` : `${domain} is set aside`);
      refresh();
    } catch (e) {
      refuse(row);
      toast(e.message, "bad");
    }
  };
  const confirm = async (domain, row) => {
    try {
      await post(`${X(name)}/assets`, { hosts: [domain], mine: "yes" });
      toast(`${domain} is confirmed and tracked`);
      refresh();
    } catch (e) {
      refuse(row);
      toast(e.message, "bad");
    }
  };
  const claim = (d) => {
    const row = h("div", { class: "claim" },
      h("div", { class: "grow" }, h("div", { class: "host cut" }, d.domain), h("div", { class: "soft" }, d.why.join(". "))),
      h("span", { class: d.certainty === "possible" ? "soft" : "off", tabindex: 0, tip: CERTAIN[d.certainty][1] }, CERTAIN[d.certainty][0]),
      !may || d.certainty === "yours" ? null : h("button", { class: "btn small", onclick: () => confirm(d.domain, row) }, "Yes, ours"),
      can("admin") ? h("button", { class: "btn small", tip: "Prove it, then say that it may be scanned", onclick: () => (s.target.kind === "supplier" ? permissionSheet(name, { add: d.domain, kind: s.target.kind, done: refresh }) : additionSheet(name, d.domain, refresh)) }, "Add to permission") : null,
      may ? h("button", { class: "btn small", onclick: () => decide(d.domain, false, row) }, "Not ours") : null);
    return row;
  };
  const aside = f.not_ours.map((domain) => {
    const row = h("div", { class: "row" }, h("span", { class: "grow host cut" }, domain), may ? h("button", { class: "btn small", onclick: () => decide(domain, true, row) }, "Restore") : null);
    return row;
  });
  return h("div", { class: "wrap" },
    h("section", { class: "stack" }, h("h2", null, counter("claims", f.domains.length), ` ${f.domains.length === 1 ? "domain" : "domains"} you may have missed`),
      f.domains.length ? h("div", { class: "kinless" }, f.domains.map(claim)) : h("p", { class: "soft" }, "None found in these sources")),
    h("section", { class: "stack kin" },
      h("div", { class: "tools" }, h("h2", { class: "grow" }, plural(f.companies.filter((c) => c.status !== "sold").length, "company", "companies")), enter),
      f.companies.length ? h("div", { class: "rows" }, f.companies.map((c) => company(c, may && (() => companyForm(f, save, c))))) : null),
    search,
    aside.length ? h("details", { class: "stack" }, h("summary", null, `Not yours (${aside.length})`), h("div", { class: "rows" }, aside)) : null);
}

// Finds the companies ours owns in a public list. Several can share a name; then the answer lists their numbers.
function lookUp(f, save) {
  const others = h("div", { class: "contents" });
  const find = async (company) => {
    others.replaceChildren();
    try {
      await save({ action: "look_up", ...(company ? { company } : {}) }, "The list of companies is up to date");
    } catch (e) {
      const same = [...e.message.matchAll(/\b(Q\d+)(?: \(([^)]*)\))?/g)];
      if (e.status !== 400 || same.length < 2) throw e;
      fill(others, h("div", { class: "stack" }, h("p", { class: "state warn", role: "status" }, "Several companies have this name. Which one is yours?"),
        h("div", { class: "rows" }, same.map(([, id, site]) => h("button", { type: "button", class: "row", onclick: () => { el.elements.company.value = id; el.requestSubmit(); } }, h("span", { class: "grow host cut" }, /^http/.test(site) ? site.replace(/^https?:\/\/|\/$/g, "") : "No website"), h("span", { class: "soft num" }, id))))));
    }
  };
  const el = form("inline entry", ({ company }) => find(company.trim()),
    field("Name, or its Q number at Wikidata", "company", { value: f.id ? f.name : "", required: true, maxlength: 200, placeholder: "My Company" }), h("button", { class: "btn" }, "Look up"));
  return h("section", { class: "stack look" }, h("h2", null, "Look up my company"),
    h("p", { class: "soft" }, "Finds the companies it owns. The search runs on this server, and nothing is sent anywhere."), el, others,
    f.id ? h("p", { class: "soft" }, `Last looked up ${ago(f.at)}. `, h("button", { class: "link", onclick: async (e) => {
      const button = e.currentTarget;
      button.disabled = true;
      try {
        await find();
      } catch (error) {
        button.disabled = false;
        refuse(button);
        toast(error.message, "bad");
      }
    } }, "Refresh")) : null);
}

function companyForm(f, save, c) {
  const known = c && !c.id.startsWith("own-"); // listed publicly, so only what we know about it can change
  const owners = f.companies.filter((x) => x.id !== c?.id && x.status !== "sold");
  const submit = async (body, done) => {
    await save(body, done);
    box.dismiss();
  };
  const remove = async (e) => {
    const button = e.currentTarget;
    try {
      await submit({ action: "remove", name: c.name }, `${c.name} is ${known ? "back to the public entry" : "removed"}`);
    } catch (error) {
      refuse(button);
      toast(error.message, "bad");
    }
  };
  const box = dialog("side", form("sheet entry", (body) => submit({ action: "enter", ...(known ? { name: c.name } : {}), was: c?.name || "", ...body }, `${body.name || c.name} is saved`),
    sheetHead(c ? c.name : "Add company", () => box.dismiss()),
    known ? null : field("Company", "name", { value: c?.name || "", required: true, maxlength: 200 }),
    field("Domains", "domains", { value: c?.domains.filter((d) => d.entered || !known).map((d) => d.domain).join(", ") || "", placeholder: "tinkerfox.com, tinkerfox.io", maxlength: 2000 }),
    h("div", { class: "pair" }, field("Acquired", "since", { value: c?.since || "", placeholder: "2025 or 2025-04-01" }), field("Sold", "until", { value: /^\d/.test(c?.until || "") ? c.until : "", placeholder: "Still ours" })),
    owners.length ? choice("Owned by", "owner", [["", "Your company"], ...owners.map((x) => [x.name, x.name])], c?.parent || "") : null,
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Save"),
      c?.entered ? h("button", { type: "button", class: "btn", onclick: remove }, known ? "Undo my changes" : "Remove") : null)));
  box.querySelector("input").focus();
}

function company(c, edit) {
  const dates = c.status === "sold" ? (/^\d/.test(c.until) ? `Sold ${c.until.slice(0, 4)}` : "Sold") : c.status === "dissolved" ? "Dissolved" : c.since ? `Since ${c.since.slice(0, 4)}` : "";
  return h("div", { class: `row${c.status === "sold" ? " gone" : ""}`, vars: { "--deep": c.depth } },
    edit ? h("button", { class: "grow cut", tip: "Edit", onclick: edit }, c.name) : h("span", { class: "grow cut" }, c.name), dates ? h("span", { class: "soft" }, dates) : null,
    c.status === "sold" ? null : c.domains.map((d) => {
      const [cls, text, tip] = STATES[d.state];
      return h("span", { class: `host ${cls}`, tabindex: 0, tip: `${text}. ${tip}` }, d.domain);
    }));
}
