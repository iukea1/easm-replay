// The customer's own rules, and the other services we may talk to. Secrets go in and never come out again.

import { del, get, post, put } from "./api.js";
import { T, X } from "./place.js";
import { later } from "./settings.js";
import { ago, dialog, field, form, h, plural, sheetHead, sure, toast } from "./ui.js";

// ---- rules ----

const EXAMPLE = `test-system:
  title: Hide the test system
  risk: Test systems are often unpatched and hold copies of real data.
  severity: LOW
  when: {host: '^(dev|test|staging)[.-]'}
  steps:
    - Allow access only through the VPN.
`;
const CONDITIONS = [["port", "An open port, or a list of them"], ["host", "The host name, as a pattern (regular expression)"], ["title", "The title of the website, as a pattern"], ["tech", "The software and version, such as Jenkins 2.426, as a pattern"]];

export function rulesSection(name, { targets }) {
  const head = h("div", { class: "stack" }, h("h1", null, "What must never be on the internet"), h("p", { class: "soft" }, "Every scan is checked against these rules. A broken one becomes an exposure, with your own steps to close it."));
  if (!targets.length) return [head, h("p", { class: "soft" }, "Add a target first.")];
  let chosen = targets.some((t) => t.name === name) ? name : targets[0].name;
  const place = h("div", { class: "contents" });
  const show = () => place.replaceChildren(later(() => get(`${X(chosen)}/rules`), (r) => rules(chosen, r, show)));
  show();
  return [head, targets.length > 1 ? h("label", { class: "entry-label" }, "Target", h("select", { onchange: (e) => { chosen = e.target.value; show(); } }, targets.map((t) => h("option", { value: t.name, selected: t.name === chosen }, t.name)))) : null, place];
}

function rules(name, r, show) {
  const area = h("textarea", { name: "text", rows: 16, class: "code", spellcheck: "false", autocomplete: "off", "aria-label": "Your rules", placeholder: "None yet" }, r.text || "");
  return h("div", { class: "duo rules" },
    form("stack", async ({ text }) => {
      try {
        await post(`${X(name)}/rules`, { text });
      } catch (e) {
        throw new Error(e.message.replace(/ in "<[^>]*>", line/g, ", line").replaceAll(" ^", "").replace(/:$/, ""));
      }
      toast("Rules saved. They count from the next scan on.", "good");
      show();
    }, h("h2", null, "Your rules"), area, h("div", { class: "acts" }, h("button", { class: "btn main" }, "Save rules"), r.text ? null : h("button", { type: "button", class: "link", onclick: () => { area.value = EXAMPLE; area.focus(); } }, "Start with an example"))),
    h("div", { class: "stack loose" },
      h("section", { class: "stack" }, h("h2", null, "Always checked"), h("div", { class: "rows" }, r.common.map((c) => h("div", { class: "row" }, h("span", { class: "grow" }, c.title), h("span", { class: "soft" }, c.severity[0] + c.severity.slice(1).toLowerCase()))))),
      h("section", { class: "stack" }, h("h2", null, "What a rule can look at"), h("dl", { class: "facts-list" }, CONDITIONS.map(([k, about]) => h("div", { class: "row" }, h("dt", null, h("code", null, k)), h("dd", { class: "soft grow" }, about)))), h("p", { class: "soft" }, "All conditions in one “when” must match. In a list, any of them is enough."))));
}

// ---- integrations ----

const SECRET = { type: "password", autocomplete: "new-password" };
export const KINDS = {
  bbot: ["API keys"],
  slack: ["Slack", "One message after a scan that found something new", [["webhook_url", "Webhook address", { ...SECRET, placeholder: "https://hooks.slack.com/services/…" }]]],
  jira: ["Jira", "Open tickets for exposures", [["url", "Address", { placeholder: "https://mycorp.atlassian.net" }], ["email", "Email of the account", { type: "email" }], ["token", "API token", SECRET], ["project", "Project key", { placeholder: "SEC" }], ["type", "Type of ticket", { placeholder: "Task", optional: true }]]],
  servicenow: ["ServiceNow", "Open tickets for exposures", [["url", "Address", { placeholder: "https://mycorp.service-now.com" }], ["username", "User name", {}], ["password", "Password", SECRET], ["group", "Assignment group", { optional: true }]]],
  github: ["GitHub issues", "Open tickets in a private repository", [["repository", "Repository", { placeholder: "owner/name" }], ["token", "Token", SECRET, "Fine-grained, for this repository only, with access to issues"]]],
  splunk: ["Splunk", "Send everything that happens to an exposure", [["url", "Address of the collector", { placeholder: "https://splunk.example.com:8088/services/collector/event" }], ["hectoken", "HEC token", SECRET], ["index", "Index", { optional: true }], ["source", "Source", { optional: true }]]],
  elastic: ["Elastic", "Send everything that happens to an exposure", [["url", "Address of the index", { placeholder: "https://es.example.com:9200/recon-issues/_doc" }], ["username", "User name", {}], ["password", "Password", SECRET]]],
};
const GROUPS = [["Tickets", ["jira", "servicenow", "github"]], ["Alerts and feeds", ["slack", "splunk", "elastic"]]];
// Modules of BBOT that ask somebody else's service, with the key of the customer.
const SOURCES = ["bevigil", "bufferoverrun", "builtwith", "c99", "censys_dns", "certspotter", "chaos", "dnsdumpster", "fullhunt", "leakix", "otilabs", "otx", "securitytrails", "shodan_dns", "subdomainradar", "trickest", "virustotal", "github_codesearch", "github_org", "hunterio", "postman", "postman_download"];

export function integrationsSection() {
  return [h("div", { class: "stack" }, h("h1", null, "Integrations"), h("p", { class: "soft" }, "Passwords and keys are stored encrypted, and nobody can read them here again.")),
    later(() => get(`${T()}/integrations`), ({ integrations, available }, load) => {
      if (!available) return h("p", { class: "state warn" }, "Switched off. The operator of this service has to set a secret key first.");
      const all = Object.fromEntries(integrations.map((i) => [i.kind, i])), keys = Object.keys(all.bbot?.shown || {});
      const row = (kind) => {
        const [title, about] = KINDS[kind], it = all[kind];
        return h("div", { class: "row" }, h("span", { class: "grow" }, h("div", { class: "strong" }, title), h("div", { class: "soft" }, it?.configured ? [it.shown.url || it.shown.repository || "Connected", it.updated_at ? `, ${ago(it.updated_at)}` : ""] : about)),
          it?.configured ? h("button", { class: "link soft", onclick: () => remove(kind, title, load), "aria-label": `Disconnect ${title}` }, "Disconnect") : null,
          h("button", { class: "btn small", onclick: () => connect(kind, it, load), "aria-label": `${it?.configured ? "Change" : "Connect"} ${title}` }, it?.configured ? "Change" : "Connect"));
      };
      return h("div", { class: "contents" },
        h("div", { class: "duo" }, GROUPS.map(([title, kinds]) => h("section", { class: "stack" }, h("h2", null, title), h("div", { class: "rows" }, kinds.map(row))))),
        h("section", { class: "stack" }, h("div", { class: "tools" }, h("h2", { class: "grow" }, "API keys for scans"), h("button", { class: "btn small", onclick: () => addKey(keys, load) }, "Add key")),
          h("p", { class: "soft" }, "Some public sources only answer with a key. Each one you add can find more hosts."),
          keys.length ? h("div", { class: "rows" }, keys.map((module) => h("div", { class: "row" }, h("span", { class: "grow" }, module), h("span", { class: "good" }, "Key saved"), h("button", { class: "link soft", "aria-label": `Remove the key for ${module}`, onclick: () => sure({ title: `Remove the key for ${module}?`, text: "The next scan goes without this source.", button: "Remove" }, async () => {
            await put(`${T()}/integrations/bbot`, { fields: { [module]: null } });
            toast("Key removed");
            load();
          }) }, "Remove")))) : null));
    })];
}

const remove = (kind, title, load) => sure({ title: `Disconnect ${title}?`, text: "Its settings are deleted. Nothing changes over there.", button: "Disconnect" }, async () => {
  await del(`${T()}/integrations/${kind}`);
  toast(`${title} is disconnected`);
  load();
});

function connect(kind, it, load) {
  const [title, about, fields] = KINDS[kind], on = it?.configured;
  const box = dialog("side", form("sheet entry", async (f) => {
    await put(`${T()}/integrations/${kind}`, { fields: Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.trim()])) });
    box.dismiss();
    toast(`${title} is connected`, "good");
    load();
  },
    sheetHead(title, () => box.dismiss()), h("p", { class: "soft" }, `${about}. Leaked secrets are masked before anything is sent.`),
    fields.map(([name, label, { optional, ...more }, hint]) => {
      const secret = more.type === "password";
      return field(optional ? `${label} (optional)` : label, name, { maxlength: 1000, ...more, value: secret ? "" : it?.shown[name] || "", required: !optional && !(secret && on), ...(secret && on ? { placeholder: "Saved. Type to replace it" } : {}) }, hint);
    }),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, on ? "Save" : "Connect"))));
  box.querySelector("input").focus();
}

function addKey(have, load) {
  const box = dialog("side", form("sheet entry", async ({ module, key }) => {
    await put(`${T()}/integrations/bbot`, { fields: { [module]: { api_key: key.trim() } } });
    box.dismiss();
    toast(`Key for ${module} saved`, "good");
    load();
  },
    sheetHead("Add key", () => box.dismiss()),
    h("label", null, "Source", h("select", { name: "module" }, SOURCES.map((m) => h("option", { value: m }, have.includes(m) ? `${m} (replace)` : m)))),
    field("API key", "key", { ...SECRET, required: true, maxlength: 1000 }, plural(have.length, "key") + " saved so far"),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Save key"))));
  box.querySelector("select").focus();
}
