// One service in the drawer. The service sends its row, and the State knows its host. What nobody looked at is
// never said to be missing.

import { get } from "./api.js";
import { changeLog, standingText } from "./changes.js";
import { trail } from "./issue.js";
import { labelList } from "./labels.js";
import { X } from "./place.js";
import { ends, id, named, runsAt, status, unread, unresolved } from "./search.js";
import { techList } from "./tech.js";
import { ago, day, dialog, fill, h, plural, scoreMark, sheetHead } from "./ui.js";
import { ownership, remarks, shot } from "./views.js";

const section = (title, ...inside) => h("section", { class: "stack" }, h("h3", null, title), ...inside);
const soft = (text) => h("p", { class: "soft" }, text);
const NAMES = 10, SHARED = 50; // names of a certificate, and services that share it, at first and at most
const version = (text) => text.replace(/^(tls|ssl)(\d)(\d)$/, (_, kind, major, minor) => `${kind.toUpperCase()} ${major}.${minor}`);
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

  // The other services that show the same certificate, which are renewed together
  const sharing = (row) => {
    const box = h("div", { class: "contents" });
    const read = async () => {
      fill(box);
      try {
        const { rows, total } = await get(`${X(s.target.name)}/services?${new URLSearchParams({ sha256: row.tls.sha256, sort: "name", limit: SHARED + 1 })}`);
        const more = rows.filter((other) => id(other) !== id(row)).slice(0, SHARED);
        if (more.length) fill(box, section("The same certificate on", h("div", { class: "rows" }, more.map((other) => h("button", { class: "row", onclick: () => leave(() => serviceSheet(s, other.host, other.port, { openIssue, refresh, onclose })) },
          h("span", { class: "grow host" }, named(other))))), total - 1 > more.length ? soft(`And ${total - 1 - more.length} more.`) : null));
      } catch (e) {
        fill(box, soft(`Which other services share it couldn't be read. ${e.message}`), h("div", null, h("button", { class: "btn small", onclick: read }, "Try again")));
      }
    };
    if (row.tls.sha256) read();
    return box;
  };
  const certificate = (row) => {
    const { tls, protocols } = row, { text, tone, about } = ends(row), versions = protocols ? (protocols.versions.length ? protocols.versions : [protocols.version]).filter(Boolean) : [];
    const said = h("p", null, h("b", { class: tone }, text), about && tls.state === "read" ? h("span", { class: "soft" }, ` · ${about}`) : null);
    const speaks = versions.length ? [["Accepts", versions.map(version).join(", ")]] : [];
    if (tls.state !== "read") return section("Certificate", said, soft(tls.state === "none" ? "The last scan that looked here saw only plain http." : unread(row)),
      tls.before ? soft(`Older reading, from ${day(tls.before.at)}: that certificate ${new Date(tls.before.not_after) < new Date() ? "ended" : "ends"} on ${day(tls.before.not_after)}.`) : null, speaks.length ? facts(speaks) : null);
    const names = tls.names || [], lost = tls.more_names ? ` ${tls.more_names} more names weren't kept.` : "";
    return [section("Certificate", said, facts([
      [new Date(tls.not_after) < new Date() ? "Ended" : "Ends", day(tls.not_after)], ...(tls.not_before ? [["Began", day(tls.not_before)]] : []),
      ["Issuer", [tls.issuer || "Not known", tls.self_signed ? h("div", { class: "warn" }, "Signed by itself, so browsers warn every visitor.") : null]],
      ...(tls.subject ? [["Issued to", tls.subject]] : []),
      ...(names.length ? [["Names", [names.slice(0, NAMES).join(", "), names.length > NAMES ? h("details", null, h("summary", { class: "link" }, `${names.length - NAMES} more`), names.slice(NAMES).join(", ")) : null, lost ? h("div", { class: "soft" }, lost) : null]]] : []),
      ...speaks,
    ])), sharing(row)];
  };

  const about = (row) => {
    const pictured = row.sites.find((site) => site.src);
    return [
      standingText(row),
      row.title || row.new ? h("p", { class: "soft" }, row.title, row.title && row.new ? " " : null, row.new ? h("b", { class: "mark" }, "New") : null) : null,
      pictured ? h("div", { class: "shot" }, shot(pictured.src, `Screenshot of ${pictured.url}`)) : soft(row.url ? "No picture of this website." : "No website seen on this port."),
      section(row.issues.length ? plural(row.issues.length, "open issue") : "Nothing open here",
        row.issues.length ? h("div", { class: "rows" }, row.issues.map(issueRow)) : null),
      row.sites.length ? section(row.sites.length > 1 ? `${row.sites.length} websites on this port` : "Web", h("div", { class: "rows" }, row.sites.map((site) => h("div", { class: "row" },
        h("div", { class: "grow" }, h("div", { class: "host" }, site.url), h("div", { class: "soft" }, status(site), site.title ? ` · ${site.title}` : "", site.server ? ` · ${site.server}` : ""), site.redirect ? h("div", { class: "soft" }, "Sends you on to ", h("span", { class: "host" }, site.redirect)) : null)))))
        : null,
      section("Labels", labelList(s, row, refresh)),
      certificate(row),
      section("Network", facts([["IP address", row.ips.join(", ") || "Address not known"], ["Network", row.network ? [runsAt(row), row.network.region].filter(Boolean).join(", ") : "Not known"], ...(row.domain ? [["Domain", row.domain]] : []),
        // Without any, nothing is said: perhaps nobody looked them up.
        ...(row.cname === null ? [["Aliases", "It has several. Their order isn't known."]] : row.cname.length ? [["Alias of", row.cname.map((name, n) => h("div", null, n ? `→ ${name}` : name))]] : [])])),
      section("Technologies", row.tech.length ? techList(row.tech) : soft(row.url ? "None recognised" : "Not known")),
      row.host_tech.length ? section("On this address", techList(row.host_tech), soft("Seen at the address, without a port.")) : null,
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
    asset ? [ownership(s, asset, refresh), remarks(s, asset)] : soft("The newest scans didn't show this host, so its ownership isn't judged now."),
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
