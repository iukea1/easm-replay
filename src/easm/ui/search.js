// What is asked about the services of a target, the last answer, and the words for both. The list, its filters and what
// is selected all go by it.

import { get } from "./api.js";
import { X, onLeave } from "./place.js";
import { plural } from "./ui.js";

export const PAGE = 50; // rows at first, and with each "Show more"
const MOST = 200; // rows the service gives at once
export const GROUPS = 500; // values and groups the service names at most
export const HOSTS = 100; // in one address, which must not get too long
export const DAY = 864e5;

// ---- what was asked for, and the last answer. Both outlive a refresh of the page, but not the target ----

// want: how many rows people want to see of an open group, or of the plain list, whose key is ALL.
// answer: { asked, fits, some, total, hosts, scanned, by, groups, parts: {key: { rows, total }} }
// gone: { fits, total, hosts, open }, the services that fit but are gone. Without a total it couldn't be read. pictures, history: { asked, rows, total }. opened: how many entries people want to see of the open sections below the list.
// goal: the section that a link leads to.
export const ALL = undefined;
const start = () => ({ target: null, q: "", filters: {}, sort: "priority", way: "down", by: "", answer: null, failure: "", counts: {}, gone: null, known: null, want: new Map(), picked: new Map(), pictures: null, history: null, opened: new Map(), goal: "" });
export const keep = start();

// The newest request of each kind. It drops the one before.
const running = {};
export function latest(kind) {
  running[kind]?.abort();
  return (running[kind] = new AbortController()).signal;
}
const reset = (more) => {
  for (const one of Object.values(running)) one.abort();
  Object.assign(keep, start(), more);
};
onLeave(() => reset());

// For links that lead here: {name: [values]}. No target yet, because the link may lead to another one.
export const showOnly = (filters) => reset({ filters });
export const showSection = (name) => reset({ opened: new Map([[name, PAGE]]), goal: name });

// The app opens this target. What was asked about another one is over.
export function arrived(target) {
  if (keep.target && keep.target !== target) reset();
  keep.target = target;
}

export const change = (what) => Object.assign(keep, what);

// "7" is a week back from today, so that a saved view stays true
const sent = (name, value) => (TIMES[name] && /^\d+$/.test(value) ? new Date(Date.now() - value * DAY).toISOString().slice(0, 10) : value);

// A filter without values was not chosen. An empty value was, and means "has none".
export function query({ q, filters = {}, sort, way, offset, limit }) {
  const asked = new URLSearchParams();
  if (q?.trim()) asked.set("q", q.trim());
  for (const [name, values] of Object.entries(filters)) for (const value of values || []) asked.append(name, sent(name, value));
  for (const [name, value] of Object.entries({ sort, way, offset, limit })) if (value) asked.set(name, value);
  return asked;
}

// The rows from `from` on. Never comes back if something newer was asked meanwhile. With `changes` they are what
// changed on the services that fit, the newest first.
export async function load(target, { from = 0, most = PAGE, filters = keep.filters, changes = false, stop = latest("list") } = {}) {
  const what = changes ? { q: keep.q, filters } : { ...keep, filters }, rows = [];
  let page;
  do {
    const asked = query({ ...what, offset: from + rows.length, limit: Math.min(MOST, most - rows.length) });
    page = await (changes ? get(`${X(target)}/services/changes?${asked}`, stop) : get(`${X(target)}/services?${asked}`, stop));
    rows.push(...page.rows);
  } while (page.rows.length && rows.length < most && from + rows.length < page.total);
  if (from && from >= page.total) return load(target, { most, filters, changes, stop }); // the list became shorter
  return { from, rows, total: page.total, hosts: page.hosts, scanned: page.scanned };
}

// The groups of the services that fit, and the values that were chosen of this filter as the groups spell them: a saved
// view may say httpd.
export function groupsBy(target, by, filters, stop) {
  const asked = query({ q: keep.q, filters });
  asked.set("by", by);
  for (const value of keep.filters[by] || []) asked.append("chosen", value);
  return get(`${X(target)}/services/groups?${asked}`, stop);
}

// The hosts of some services, because tags and answers are for hosts
export function hostsOf(rows) {
  const hosts = [...new Set(rows.map((row) => row.host))];
  return { hosts, text: `${plural(rows.length, "service")} on ${plural(hosts.length, "host")}` };
}

// Saved views of services hold lists, those of exposures single texts.
export const ofServices = (view) => Object.values(view).some(Array.isArray);

// Whether a host fits the search box, in the way the service reads it: every word has to be there, and a minus means
// "without". For what the service has no row of. `port:443` and the like fit none of these hosts.
const OF_HOSTS = ["host", "domain", "ip", "tag", "label", "tech", "technology", "title"];
export const matches = (text, q) => [...q.matchAll(/(-?)(?:([a-z]+):)?("[^"]*"?|\S+)/gi)].every(([, minus, key, value]) => {
  const word = `${!key || OF_HOSTS.includes(key.toLowerCase()) ? "" : `${key}:`}${value.replaceAll('"', "")}`;
  return text.toLowerCase().includes(word.toLowerCase()) !== !!minus;
});

// ---- words ----

const UNRESOLVED = ["open", "unseen"]; // "unseen" was not seen lately, but nothing shows that it was fixed
export const unresolved = (issue) => UNRESOLVED.includes(issue.status);
export const named = ({ host, port }) => `${host.includes(":") ? `[${host}]` : host}:${port}`;

const NETWORKS = { aws: "AWS", google: "Google Cloud", azure: "Azure", cloudflare: "Cloudflare" };
const ANSWERS = { 200: "OK", 201: "Created", 204: "No content", 301: "Moved", 302: "Found", 303: "See other", 307: "Moved for now", 308: "Moved", 400: "Bad request", 401: "Sign-in needed", 403: "Forbidden", 404: "Not found", 405: "Method not allowed", 410: "Gone", 429: "Too many requests", 500: "Server error", 501: "Not supported", 502: "Bad gateway", 503: "Unavailable", 504: "Gateway timeout" };
const CLASSES = { 2: "OK", 3: "Moved", 4: "Refused", 5: "Server error" };

// The types of recon/technologies.yml. The rest has a type that nobody described.
const TYPES = {
  server: "Web server", proxy: "Proxy or load balancer", cdn: "Content delivery", cloud: "Cloud or hosting", language: "Programming language", framework: "Framework for web applications", library: "Code library", cms: "Website editor or wiki",
  shop: "Shop or payments", database: "Database", analytics: "Statistics and errors", security: "Security", "sign-in": "Sign-in", mail: "Mail", operations: "System or tool for operations", other: "Other",
};

// What one can filter by, in the order of the menu. `values` are those with words of their own, in their order.
export const FIELDS = {
  priority: { name: "Priority", none: "Nothing open", values: { critical: "Critical, 80 and up", high: "High, 60 to 79", medium: "Medium, 35 to 59", low: "Low, below 35" } },
  status: { name: "Status", many: "kinds of answer", none: "No status", values: { "2xx": "2xx, works", "3xx": "3xx, sends you on", "4xx": "4xx, refused or not found", "5xx": "5xx, server error" } },
  label: { name: "Label", many: "labels", none: "No label", each: true },
  tag: { name: "Tag", none: "No tag", each: true },
  tech: { name: "Technology", many: "technologies", none: "No technology seen", each: true },
  category: { name: "Technology type", many: "technology types", none: "No technology seen", each: true, values: TYPES },
  port: { name: "Port", many: "ports" },
  domain: { name: "Domain", many: "domains", none: "No domain" },
  host: { name: "Host", many: "hosts" },
  ip: { name: "IP address", many: "addresses", none: "Address not known", each: true },
  network: { name: "Network", many: "networks", none: "Network unknown", values: NETWORKS },
  cname: { name: "CNAME target", many: "CNAME targets", none: "Not known", each: true },
  cert: { name: "Certificate", single: "state of a certificate", many: "states of a certificate", none: "Not encrypted", each: true, values: { ended: "Ended", soon: "Ends within 30 days", later: "Good for more than 30 days", self: "Signed by itself", plain: "Not encrypted", unread: "Not read" } },
  issuer: { name: "Certificate issuer", many: "issuers", none: "Not known" },
  cloud: { name: "In your cloud", none: "Not compared", values: { yours: "In your cloud", missing: "Not in your cloud", dangling: "DNS record to check", shared: "Behind shared addresses", unknown: "Can't tell" } },
  mine: { name: "Yours or to confirm", none: "Not known", values: { verified: "Yours, verified", confirmed: "Yours, a person said so", unsure: "To confirm", vendor: "Run by a vendor" } },
  tracked: { name: "Tracked by you", none: "No", values: { yes: "Yes" } },
  web: { name: "Website or not", values: { yes: "Website", no: "Not a website" } },
  title: { name: "Page title", many: "page titles", none: "No page title" },
};
// The filters with a date, and how many days back the menu goes
export const TIMES = { first_since: "First seen", changed_since: "Changed", seen_since: "Last seen" };
export const SPANS = ["7", "30", "90"];
export const ALL_SERVICES = ["yes", "no"]; // of the filter `gone`, which leaves gone ones out as long as nobody asks

export const words = (name, value) => (TIMES[name] ? `${TIMES[name]} ${/^\d+$/.test(value) ? `in ${value} days` : `since ${value}`}` : value ? FIELDS[name]?.values?.[value] || value : FIELDS[name]?.none || "None");
export const nameOf = (name) => FIELDS[name]?.name || name;
export function say(name, values) {
  if (TIMES[name]) return words(name, values[0]);
  if (name === "gone") return values.length > 1 ? "With gone services" : values[0] === "yes" ? "Only gone services" : "Without gone services";
  return `${nameOf(name)}: ${values.slice(0, 2).map((v) => words(name, v)).join(" or ")}${values.length > 2 ? ` or ${values.length - 2} more` : ""}`;
}

export const runsAt = ({ network }) => (network ? NETWORKS[network.provider] || network.provider : "Network unknown");
export const status = ({ url, status: code }) => (code ? `${code} ${ANSWERS[code] || CLASSES[String(code)[0]] || ""}`.trim() : url ? "Status not known" : "No website seen");
export const filtered = () => !!keep.q.trim() || Object.values(keep.filters).some((values) => values?.length);
export const fits = () => query({ q: keep.q, filters: keep.filters }).toString();
export const asked = () => `${keep.by} ${query(keep)}`;
export const like = (a, b) => (a || "").toLowerCase() === (b || "").toLowerCase(); // as the service compares values
export const id = (row) => `${row.host} ${row.port}`;

const midnight = (at) => new Date(at.getFullYear(), at.getMonth(), at.getDate());
const daysTo = (at, now) => Math.round((midnight(at) - midnight(now)) / DAY); // by the calendar, also when the clocks change

export function date(iso) {
  const at = new Date(iso), now = new Date();
  if (daysTo(at, now) === 0) return "Today";
  return at.toLocaleDateString(undefined, { day: "numeric", month: "short", ...(at.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }) });
}

// Why a certificate was not read: in the list, and in the drawer.
const UNREAD = {
  no_certificate: ["", "The last scan that looked here got no certificate."], // perhaps it didn't come to this place
  not_since: ["Not looked since", "A newer scan saw an encrypted website here, but didn't read certificates."],
  no_scan: ["No scan yet", "No scan that reads certificates has looked here."],
  failed: ["The check failed", "The check for certificates failed, so nothing is known about this place."],
  old_scan: ["Older scan", "The last scan that looked here is from before certificates were kept."],
  no_website: ["No website seen", "Certificates are read on encrypted websites and on port 443, and the scan that reads them saw neither here."],
  unreadable: ["Not readable", "It has a certificate, but the scan couldn't read what it says."],
};
export const unread = ({ tls }) => UNREAD[tls.why]?.[1] || "";

// The end of a service's certificate, counted from today. "Not read" is not the same as having none.
export function ends({ tls }, now = new Date()) {
  if (tls.state === "none") return { text: "Not encrypted", tone: "soft", about: "" };
  if (tls.state !== "read") return { text: "Not read", tone: "soft", about: UNREAD[tls.why]?.[0] || "" };
  const end = new Date(tls.not_after), days = daysTo(end, now), read = -daysTo(new Date(tls.at), now), about = read > 7 ? `Read ${read} days ago` : "";
  if (end < now) return { text: days === 0 ? "Ended today" : days === -1 ? "Ended yesterday" : `Ended ${-days} days ago`, tone: "hot", about };
  return { text: days === 0 ? "Ends today" : `${plural(days, "day")} left`, tone: end - now <= 30 * DAY ? "warn" : "", about };
}
