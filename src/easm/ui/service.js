// One service in the drawer. The service sends its row, and the State knows its host. What nobody looked at is
// never said to be missing.

import { get } from "./api.js";
import { changeLog, standingText } from "./changes.js";
import { trail } from "./issue.js";
import { X } from "./place.js";
import { named, runsAt, status, unresolved } from "./search.js";
import { ago, dialog, fill, h, plural, scoreMark, sheetHead } from "./ui.js";
import { ownership, remarks, shot } from "./views.js";

const section = (title, ...inside) => h("section", { class: "stack" }, h("h3", null, title), ...inside);
const software = (tech) => h("p", null, tech.map((t) => `${t.name} ${t.version || ""}`.trim()).join(", "));
const soft = (text) => h("p", { class: "soft" }, text);
const facts = (rows) => h("dl", { class: "about" }, rows.map(([name, value]) => [h("dt", null, name), h("dd", { class: "host" }, value)]));

function portOf(url) {
  try {
    const { port, protocol } = new URL(url);
    return Number(port) || (protocol === "https:" ? 443 : 80);
  } catch {
    return 0;
  }
}

export function serviceSheet(s, host, port, { openIssue, refresh, onclose }) {
  const asset = s.assets.find((a) => a.host === host), issues = s.issues.filter((i) => i.host === host && unresolved(i));
  const leave = (then) => box.dismiss().then(then);
  const issueRow = ({ id, title, score }) => h("button", { class: "row", onclick: () => leave(() => openIssue(id)) }, scoreMark(score), h("span", { class: "grow" }, title));

  const about = (row) => {
    const pictured = row.sites.find((site) => site.src);
    return [
      standingText(row),
      row.title || row.new ? h("p", { class: "soft" }, row.title, row.title && row.new ? " " : null, row.new ? h("b", { class: "mark" }, "New") : null) : null,
      pictured ? h("div", { class: "shot" }, shot(pictured.src, `Screenshot of ${pictured.url}`)) : soft(row.url ? "No picture of this website." : "No website seen on this port."),
      section(row.issues.length ? plural(row.issues.length, "open issue") : "Nothing open here",
        row.issues.length ? h("div", { class: "rows" }, row.issues.map(issueRow)) : null),
      row.sites.length ? section(row.sites.length > 1 ? `${row.sites.length} websites on this port` : "Web", h("div", { class: "rows" }, row.sites.map((site) => h("div", { class: "row" },
        h("div", { class: "grow" }, h("div", { class: "host" }, site.url), h("div", { class: "soft" }, status(site), site.title ? ` · ${site.title}` : "")))))) : null,
      section("Network", facts([["IP address", row.ips.join(", ") || "No address"], ["Network", row.network ? [runsAt(row), row.network.region].filter(Boolean).join(", ") : "Not known"], ...(row.domain ? [["Domain", row.domain]] : [])])),
      section("Technologies", row.tech.length ? software(row.tech) : soft(row.url ? "None recognised" : "Not known")),
      row.host_tech.length ? section("On this address", software(row.host_tech), soft("Seen at the address, without a port.")) : null,
      section("What changed", changeLog(row.changes)),
      h("div", { class: "meta" }, h("span", null, `First seen ${ago(row.first_seen)}`), h("span", null, `Last seen ${ago(row.last_seen)}`)),
    ];
  };

  const others = () => {
    const ports = [...new Set([...(asset?.ports || []), ...issues.map((i) => i.port)])].filter((p) => p && p !== port).sort((a, b) => a - b);
    return ports.length ? section("Other ports of this host", h("div", { class: "rows" }, ports.map((p) => {
      const worst = Math.max(0, ...issues.filter((i) => i.port === p).map((i) => i.score.value));
      return h("button", { class: "row", onclick: () => leave(() => serviceSheet(s, host, p, { openIssue, refresh, onclose })) },
        worst ? scoreMark(worst) : h("span", { class: "nothing", role: "img", "aria-label": "Nothing open" }), h("b", { class: "num" }, `:${p}`), h("span", { class: "grow soft cut" }, asset?.sites.find((site) => portOf(site.url) === p)?.title));
    }))) : null;
  };
  const wide = issues.filter((i) => !i.port);
  const drawn = h("div", { class: "contents" });
  const box = dialog("side", h("div", { class: "sheet service" }, sheetHead(named({ host, port }), () => box.dismiss(), "host"), drawn,
    wide.length ? section("On the whole host, not on one port", h("div", { class: "rows" }, wide.map((i) => issueRow({ id: i.id, title: i.playbook?.title || i.name, score: i.score.value })))) : null,
    asset ? [ownership(s, asset, refresh), remarks(s, asset)] : soft("No scan at hand has this host, so nothing more is known about it."),
    others(),
    asset?.path.length ? section("Found through", trail(asset.path, s.target.targets)) : null), { onclose });

  const read = async () => {
    fill(drawn, h("p", { class: "soft late" }, "Reading the service"));
    try {
      const row = await get(`${X(s.target.name)}/services/${encodeURIComponent(host)}/${port}`);
      fill(drawn, about(row));
    } catch (e) {
      if (e.status === 404) return fill(drawn, h("p", null, "This service is no longer in the list. A newer scan or an answer has changed it."));
      fill(drawn, h("p", null, e.message), h("div", null, h("button", { class: "btn", onclick: read }, "Try again")));
    }
  };
  read();
}
