import { h, svg } from "./ui.js";

// Only an interface choice survives sign-out. Never store a target, scan or result.
export function experimental(person, enabled) {
  if (!person) return false;
  try {
    if (enabled === true) localStorage.setItem(`experimental/${person}`, "1");
    if (enabled === false) localStorage.removeItem(`experimental/${person}`);
    return localStorage.getItem(`experimental/${person}`) === "1";
  } catch {
    return false;
  }
}

const symbols = {
  "~executive": "M4 20V10h4v10m2 0V4h4v16m2 0V7h4v13",
  map: "M2 17 8 6l4 7 3-5 7 9M2 21h20",
  assets: "M3 4h18v6H3zM3 14h18v6H3zM7 7h1M7 17h1",
  companies: "M3 21V8h8v13M11 3h10v18H3M7 12v1m8-5h2m-2 5h2",
  changes: "M4 7h16l-4-4m4 14H4l4 4",
  timeline: "M4 12a8 8 0 1 0 2.6-5.9M4 3v5h5M12 8v5l3 2",
  coverage: "M12 2 3 6v6q1 7 9 10 8-3 9-10V6zM8 12l3 3 5-6",
  campaigns: "M5 21V3l14 4-14 5",
  durability: "M3 12h5l3-8 3 16 3-8h4",
  inbox: "M3 13 6 4h12l3 9v7H3zM3 13h6v3h6v-3h6",
  report: "M5 3h14v18H5zM9 8h6M9 12h6M9 16h3",
};
export const symbol = view => symbols[view] && svg("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": true },
  svg("path", { d: symbols[view] }));

// The discovery tree is capped and only includes unresolved exposures. Bring in the
// queue's missing entries (including fixes) without guessing a discovery path.
export const PEAKS = 48;
export function chart(state, list, chosen) {
  const nodes = state.map.nodes.filter(n => n.kind !== "issue").map(n => ({ ...n }));
  const parents = new Map(nodes.filter(n => n.kind === "host").map(n => [n.host, n.id]));
  const known = new Map(state.map.nodes.filter(n => n.kind === "issue").map(n => [n.issue_id, n]));
  const ranked = [...list].sort((a, b) => b.score.value - a.score.value);
  const shown = ranked.slice(0, PEAKS), selected = ranked.find(i => i.id === chosen);
  if (selected && !shown.includes(selected)) shown[shown.length - 1] = selected;
  for (const i of shown) {
    const node = known.get(i.id);
    if (node) { nodes.push(node); continue; }
    const host = i.host || state.target.targets[0];
    if (host && !parents.has(host)) {
      parents.set(host, "host:" + host);
      nodes.push({ kind: "host", host, label: host, id: parents.get(host), parent: "root", score: i.score.value });
    }
    nodes.push({ kind: "issue", id: "issue:" + i.id, issue_id: i.id, label: i.name, host,
      parent: parents.get(host) || "root", score: i.score.value, new: i.new });
  }
  return { nodes, more: state.map.more };
}

export function replay(scans, change) {
  const runs = [...scans].reverse();
  let timer, index = runs.length;
  const note = h("output", { class: "cut" });
  const slider = h("input", { type: "range", min: 0, max: runs.length, value: index, step: 1,
    "aria-label": "Scan discoveries", oninput: () => { pause(); show(Number(slider.value)); } });
  const play = h("button", { class: "btn small", onclick: () => {
    if (timer) return pause();
    play.textContent = "Pause";
    advance();
  } }, "Play");
  const now = h("button", { class: "btn small", onclick: () => { pause(); show(runs.length); } }, "Now");
  const peak = runs.reduce((max, r) => Math.max(max, r.issues_open), 1);
  const trend = svg("svg", { viewBox: "0 0 100 20", preserveAspectRatio: "none", "aria-hidden": true },
    svg("polyline", { points: runs.map((r, i) => `${100 * i / runs.length},${19 - 18 * r.issues_open / peak}`).join(" ") }));
  const track = h("div", { class: "scan-track" }, trend, slider);
  const el = h("section", { class: "scan-strip", "aria-label": "Scan timeline" }, play, track, now, note);
  function pause() {
    clearTimeout(timer);
    timer = null;
    play.textContent = "Play";
  }
  function advance() {
    if (!el.isConnected) return pause();
    show((index + 1) % (runs.length + 1));
    if (index === runs.length) pause();
    else timer = setTimeout(advance, 2500);
  }
  function show(at, redraw = true) {
    index = at;
    slider.value = at;
    const scan = runs[at];
    const label = scan ? `${scan.at.slice(0, 16).replace("T", " ")} UTC · ${scan.profile} · ${scan.issues_open} open · ${scan.fixed} fixed`
      : `Now · ${runs.length} recorded scan${runs.length === 1 ? "" : "s"} · Replay first discoveries`;
    note.textContent = label;
    slider.setAttribute("aria-valuetext", label);
    if (redraw) change(scan || null);
  }
  show(index, false);
  return { el, pause, reset: () => { pause(); show(runs.length, false); } };
}
