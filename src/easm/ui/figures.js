// What the executive view counts, for today or for any earlier moment. Nothing here touches the page or the service,
// so tests can run it by itself. Every count is the length of a list, so that a number can always show what is in it.

const DAY = 864e5;
export const TARGET_DAYS = { critical: 7, high: 30 }; // how long a problem may stay open
export const RECENT = 30; // days that count as lately
export const SOON = 60; // days before something ends
const OLD = 30; // days after which a scan is too old to rely on
const GONE = ["fixed", "closed"]; // proven by a scan, or only said by a person
const DOORS = 5; // other problems in one path, as in the app

const time = (iso) => new Date(iso).getTime();
export const limitOf = (score, days = TARGET_DAYS) => (score >= 80 ? days.critical : score >= 60 ? days.high : null);
const lastOf = (list, at, key) => list.findLast((x) => key(x) <= at) || null;
const evening = (at) => new Date(at).setHours(23, 59, 59, 999);

// The answer of the service with times as numbers, and the days one can go back to.
export function read(answer) {
  const now = time(answer.generated);
  const targets = answer.targets.map((t) => ({ ...t, scans: (t.scans || []).map((s) => ({ ...s, at: time(s.at), ended: s.ended ? time(s.ended) : null })) }));
  const issues = targets.flatMap((t) => (t.issues || []).map((i) => {
    const first = time(i.first_seen);
    return { ...i, target: t, first, before: first === t.scans[0]?.at, states: i.states.map(([at, status]) => ({ at: time(at), status })) };
  })).sort((a, b) => b.score - a.score);
  return { now, targets, issues, deadlines: answer.deadlines || TARGET_DAYS, controls: answer.controls, days: days(targets, issues, now) };
}

// One stop for each day with a scan, and one for today if somebody decided or proved something since.
function days(targets, issues, now) {
  const found = new Map();
  for (const t of targets) for (const s of t.scans) {
    const at = evening(s.at), day = found.get(at) || found.set(at, { at, shown: s.at, who: [] }).get(at);
    day.shown = Math.max(day.shown, s.at);
    if (!day.who.includes(t.title)) day.who.push(t.title);
  }
  const list = [...found.values()].sort((a, b) => a.at - b.at), last = list.at(-1);
  const later = !last || issues.some((i) => i.states.some((s) => s.at > last.at && s.at <= now));
  if (later) list.push({ at: now, shown: now, who: [] });
  else last.at = now;
  return list;
}

// What a scan found could only be seen when it was over, so somebody who looked while it ran saw the day before it.
export function seenBy(target, at) {
  const running = target.scans.find((s) => s.at <= at && s.ended > at);
  return running ? running.at - 1 : at;
}

export const statusAt = (i, at) => lastOf(i.states, at, (s) => s.at)?.status || null;

// Since when it is open without a break. A problem that came back starts again.
function opened(i, at) {
  let since = i.first, gone = false, back = false;
  for (const s of i.states) {
    if (s.at > at) break;
    const now = GONE.includes(s.status);
    if (gone && !now) [since, back] = [s.at, true];
    gone = now;
  }
  return { since, back };
}

// Everything the page says about one moment. `at` can depend on the target, see `seenBy`.
export function moment(model, when) {
  const at = typeof when === "function" ? when : () => when;
  const open = [], fixed = [], closed = [], accepted = [];
  for (const i of model.issues) {
    const T = at(i.target), status = statusAt(i, T);
    if (!status) continue;
    const { since, back } = opened(i, T), limit = limitOf(i.score, model.deadlines), spent = (T - since) / DAY;
    const row = { ...i, status, since, back, limit, age: Math.max(0, Math.floor(spent)), over: limit === null ? 0 : Math.max(0, Math.ceil(spent - limit)) };
    if (status === "accepted") accepted.push(row);
    else if (!GONE.includes(status)) open.push(row);
    else (status === "fixed" ? fixed : closed).push({ ...row, gone: lastOf(i.states, T, (s) => s.at).at });
  }
  const lately = (list) => list.filter((i) => i.gone > at(i.target) - RECENT * DAY).sort((a, b) => b.gone - a.gone);
  return {
    open, accepted, closed: lately(closed), allClosed: closed,
    fixed: fixed.sort((a, b) => b.gone - a.gone),
    recent: lately(fixed),
    urgent: open.filter((i) => i.score >= 80),
    wild: open.filter((i) => i.exploited),
    late: open.filter((i) => i.over > 0),
    unowned: open.filter((i) => !i.owner && !i.target.supplier), // a supplier's problems are theirs
    back: open.filter((i) => i.back),
    unseen: open.filter((i) => i.status === "unseen"),
  };
}

// New and proven fixed since the stop before. What the first scan of a target found was there already.
export function series(model) {
  return model.days.map((day, n) => {
    const from = n ? model.days[n - 1].at : -Infinity, inside = (at) => at > from && at <= day.at;
    const became = (test) => model.issues.filter((i) => i.states.some((s, k) => inside(s.at) && test(s.status, i.states[k - 1]?.status)));
    return {
      ...day,
      open: model.issues.filter((i) => ["open", "unseen"].includes(statusAt(i, day.at))).length,
      added: model.issues.filter((i) => !i.before && inside(i.first)).length,
      fixed: became((now) => now === "fixed").length,
      back: became((now, was) => GONE.includes(was) && !GONE.includes(now)).length,
    };
  });
}

export function median(fixed) {
  const spent = fixed.map((i) => (i.gone - i.since) / DAY).sort((a, b) => a - b), half = spent.length >> 1;
  if (!spent.length) return null;
  return Math.max(1, Math.round(spent.length % 2 ? spent[half] : (spent[half - 1] + spent[half]) / 2));
}

// Problems that are worse together, the worst first, each sort once.
export function routes(model, m, today) {
  const place = (t, id) => `${t.name}/${id}`, open = new Map(m.open.map((i) => [place(i.target, i.id), i])), found = new Map();
  const all = model.targets.flatMap((t) => ((today ? t.paths : t.earlier_paths) || []).map((p) => {
    const byId = (id) => open.get(place(t, id));
    return { ...p, from: byId(p.start), doors: p.others.map(byId).filter(Boolean).slice(0, DOORS) };
  })).filter((p) => p.from && p.doors.length).sort((a, b) => b.from.score - a.from.score);
  for (const p of all) if (!found.has(p.title)) found.set(p.title, p);
  return [...found.values()];
}

// {framework: [{key, control, about, open, fixed, accepted, closed, targets}]} of all controls that a problem touched.
export function audits(model, m) {
  const rows = new Map();
  for (const [kind, list] of [["open", m.open], ["fixed", m.fixed], ["accepted", m.accepted], ["closed", m.allClosed]])
    for (const i of list) for (const key of i.controls) {
      const row = rows.get(key) || rows.set(key, { key, open: 0, fixed: 0, accepted: 0, closed: 0, targets: new Set() }).get(key);
      row[kind]++;
      row.targets.add(i.target);
    }
  const frames = new Map();
  for (const [key, [framework, control, about]] of Object.entries(model.controls)) {
    if (!rows.has(key)) continue;
    const list = frames.get(framework) || frames.set(framework, []).get(framework);
    list.push({ ...rows.get(key), control, about });
  }
  for (const list of frames.values()) list.sort((a, b) => b.open - a.open);
  return frames;
}

// How far each target can be trusted. `gaps` are reasons to doubt a good verdict; a missing key is not, but is told.
export function trust(model, at, today) {
  return model.targets.map((t) => {
    const scan = lastOf(t.scans, at, (s) => s.at), days = scan ? Math.floor((at - scan.at) / DAY) : null, gaps = [];
    if (t.error) gaps.push("could not be read");
    else if (!scan) gaps.push(today ? "was never scanned" : "was not scanned yet");
    else {
      if (days > OLD) gaps.push(`was last scanned ${days} days ago`);
      if (scan.broken) gaps.push("had a scan that did not end well");
      else if (scan.failed.length) gaps.push(`had ${scan.failed.length} ${scan.failed.length === 1 ? "source or check" : "sources or checks"} that failed`);
    }
    if (today && t.failed_scan && !(scan?.at > time(t.failed_scan))) gaps.push("had a later scan that did not finish");
    if (today && t.unreadable) gaps.push(`has ${t.unreadable} unreadable ${t.unreadable === 1 ? "scan" : "scans"}`);
    return { target: t, scan, days, gaps };
  });
}

// A good verdict never hides a scan that failed, is old or never happened.
export function verdict(m, trusted) {
  if (m.urgent.length) return "act";
  if (m.late.length) return "watch";
  return !trusted.length || trusted.some((t) => t.gaps.length) ? "unsure" : "steady";
}

// Accepted risks and permissions that end soon, or have ended.
export function ending(model, m) {
  const left = (iso) => Math.ceil((new Date(`${iso}T23:59:59`) - model.now) / DAY);
  return {
    accepted: m.accepted.filter((i) => i.until && left(i.until) <= SOON),
    permissions: model.targets.filter((t) => t.expires && (t.expired || left(t.expires) <= SOON)),
  };
}
