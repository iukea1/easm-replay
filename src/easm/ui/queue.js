// Keep the queue's deadlines in sync with the Executive view.
import { limitOf } from "./figures.js";

export const PAGE = 50;
export const defaults = () => ({ filter: "open", query: "", severity: "", owner: "", tag: "", age: "", due: "", layout: "cards", group: "" });
export const unresolved = (i) => i.status === "open" || i.status === "unseen";
export const FILTERS = [
  ["open", "Open", unresolved],
  ["new", "New", (i) => i.new && i.status === "open"],
  ["exploited", "Exploited", (i) => i.exploited && unresolved(i)],
  ["paths", "Worse together", (i) => i.paths.length > 0],
  ["fixed", "Fixed", (i) => i.status === "fixed"],
  ["accepted", "Accepted", (i) => i.status === "accepted"],
];

const DAY = 864e5;
export function timing(i, now, deadlines) {
  const since = Date.parse(i.opened_at || i.first_seen);
  const days = limitOf(i.score.value, deadlines);
  const left = days && unresolved(i) ? Math.ceil((since + days * DAY - now) / DAY) : null;
  return { age: Math.max(0, Math.floor((now - since) / DAY)), left, late: days && unresolved(i) && now > since + days * DAY };
}

export const remedy = (i) => JSON.stringify([i.playbook.title, i.playbook.steps]);
export function queue(state, options) {
  const { query, owner, severity, tag, age, due, group } = options;
  const now = Date.parse(state.generated), term = query.trim().toLowerCase();
  const tagged = tag && new Set(state.assets.filter((a) => a.mine.tags.includes(tag)).map((a) => a.host));
  const pool = state.issues.filter((i) => {
    if (owner && (owner === "-" ? i.owner : i.owner !== owner.slice(1))) return false;
    if (severity && i.severity !== severity || tagged && !tagged.has(i.host)) return false;
    if (term && ![i.host, i.place, i.name, i.playbook.title, ...i.cves].join(" ").toLowerCase().includes(term)) return false;
    if (!age && !due) return true;
    const t = timing(i, now, state.deadlines);
    if (age && t.age < Number(age)) return false;
    return !due || (due === "late" ? t.late : due === "none" ? t.left === null : t.left !== null && !t.late && t.left <= 7);
  });
  const tabs = FILTERS.map(([f, label, test]) => [f, label, pool.filter(test)]);
  const list = (tabs.find(([f]) => f === options.filter) || tabs[0])[2];
  const groups = new Map();
  if (group) for (const i of list) {
    const key = remedy(i);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(i);
  }
  return { list: group ? [...groups.values()].flat() : list, groups, chips: tabs.map(([f, name, rows]) => [f, name, rows.length]) };
}

export function pageOf(list, page, open) {
  const at = open ? list.findIndex((i) => i.id === open) : -1;
  const index = at >= 0 ? Math.floor(at / PAGE) : Math.max(0, Math.min(page, Math.ceil(list.length / PAGE) - 1));
  return { index, rows: list.slice(index * PAGE, (index + 1) * PAGE) };
}
