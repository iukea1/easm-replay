// Starting a scan, and watching it find things.

import { beckon, land, refuse } from "./motion.js";
import { can, link } from "./place.js";
import { day, dialog, fill, h, plural, sheetHead, sure } from "./ui.js";

export const active = (job) => job?.status === "queued" || job?.status === "running";

const ABOUT = { passive: "Public sources and DNS", standard: "Also visits websites and takes screenshots", full: "Also scans ports and tests for vulnerabilities" };
// Modules added by each level: quiet, active, loud, invasive. Same colors as in the README.
const PARTS = { passive: [38], standard: [38, 21], full: [38, 21, 6, 2] };
const SHADES = ["var(--sea1)", "var(--faint)", "var(--high)", "var(--critical)"];

export function scanDialog({ target, demo }, profiles, preset, start) {
  const main = profiles.filter((p) => ABOUT[p.name]), more = profiles.filter((p) => !ABOUT[p.name] && p.name !== "lab");
  const levels = ["passive", "standard", "full"], most = levels.indexOf(target.max_intensity);
  const allowed = (p) => levels.indexOf(p.intensity) <= most && (can("owner") || (p.intensity !== "full" && !p.invasive));
  let choice = preset || "passive";
  const refused = (p) => (most < levels.indexOf(p.intensity) ? `The permission allows up to ${target.max_intensity}` : "Only an owner can start this scan");
  const missing = target.unproven || [], go = (text) => h("a", { class: "link", href: link("~settings", "targets", target.name), onclick: () => box.dismiss() }, text);
  const closed = demo ? "This company is made up, so there is nothing to scan."
    : !target.targets.length ? ["Nobody has given permission yet. ", go("Give permission")]
    : target.expired ? ["The permission has expired. ", go("Renew it")]
      : target.stopped ? "Scans are stopped. Resume them first."
        : missing.length ? [missing.length === 1 ? `First prove that ${missing[0]} is yours. ` : `First prove that ${plural(missing.length, "entry", "entries")} of the permission are yours. `, go("Show how")]
          : target.limits && !target.limits.open ? `Outside the scan window (${target.limits.summary})`
            : target.can_scan === false ? "This target can't be scanned right now" : null;
  const body = h("div", { class: "sheet" }), box = dialog("", body);
  const paint = () => {
    const p = profiles.find((x) => x.name === choice) || profiles[0], loud = p.intensity === "full" || p.invasive;
    const wrong = h("p", { class: "hot", role: "alert", hidden: true });
    const typed = h("input", { type: "text", placeholder: `Type ${target.name} to confirm`, "aria-label": `Type ${target.name} to confirm`, autocomplete: "off", spellcheck: "false", oninput: () => {
      const ready = !closed && typed.value.trim() === target.name;
      if (ready && button.disabled) beckon(button);
      button.disabled = !ready;
    } });
    const button = h("button", { class: "btn main", disabled: !!closed || loud, onclick: async () => {
      button.disabled = true;
      try {
        await start(p.name, loud ? typed.value.trim() : undefined);
        box.dismiss();
      } catch (e) {
        wrong.textContent = e.message;
        wrong.hidden = false;
        button.disabled = false;
        refuse(button);
      }
    } }, "Start scan");
    const card = (x) => {
      const ok = allowed(x);
      return h("button", { "aria-pressed": String(choice === x.name), disabled: !ok, tip: ok ? `${x.modules} modules` : refused(x), onclick: () => { choice = x.name; paint(); } },
        h("h3", null, x.name[0].toUpperCase() + x.name.slice(1)),
        h("span", { class: "volume" }, PARTS[x.name].map((n, k) => h("i", { vars: { "--n": n, "--c": SHADES[k] } }))),
        h("small", null, ABOUT[x.name]));
    };
    fill(body,
      sheetHead(`Scan ${target.name}`, () => box.dismiss()),
      h("div", { class: "noise" }, main.map(card)),
      more.filter(allowed).length ? h("details", null, h("summary", null, "Other profiles"), h("div", { class: "filters" }, more.filter(allowed).map((x) => h("button", { "aria-pressed": String(choice === x.name), tip: x.description, onclick: () => { choice = x.name; paint(); body.querySelector("details").open = true; } }, x.name)))) : null,
      loud ? [h("p", null, "This scan sends requests that look like an attack. Tell the people who watch these systems first."), typed] : null,
      closed ? h("div", { class: "state warn" }, closed) : null,
      wrong,
      h("div", { class: "tools" }, h("span", { class: "grow soft", tip: () => h("div", null, target.targets.join(", ")) }, target.granted_by ? `Allowed by ${target.granted_by.split(",")[0]} until ${day(target.expires)}${target.seeds ? `. Starts at ${plural(target.seeds, "known asset")}` : ""}${target.left_out ? `. Leaves out ${plural(target.left_out, "asset")} that ${target.left_out === 1 ? "is" : "are"} not yours` : ""}` : null), button));
    loud ? typed.focus() : body.querySelector('[aria-pressed="true"]')?.focus();
  };
  paint();
}

const KINDS = { DNS_NAME: "Host", URL: "Site", OPEN_TCP_PORT: "Port", FINDING: "Exposure" };

export function liveSheet(job, { stop, onclose }) {
  const nums = Object.fromEntries(["hosts", "ports", "sites", "issues"].map((k) => [k, h("b", { class: "num" }, job.found?.[k] || 0)]));
  const feed = h("ul", { class: "feed" }), last = h("p", { class: "soft cut" }, "");
  const end = h("button", { class: "btn bad", onclick: stop }, "Stop now");
  const seen = new Set(), said = (j) => (j.status === "queued" ? "Waiting for a free scanner" : j.status === "running" ? j.last || "" : { done: "Finished", failed: j.error || "Failed", stopped: j.error || "Stopped" }[j.status]);
  const box = dialog("side", h("div", { class: "sheet" },
    sheetHead([h("span", { class: "pulse" }), job.kind === "verify" ? "Checking the fix" : `Scanning ${job.target}`], () => box.dismiss()),
    h("div", { class: "counts" }, Object.entries(nums).map(([k, b]) => h("div", null, b, h("span", null, k === "issues" ? "exposures" : k)))),
    last, feed, can("analyst") ? h("div", null, end) : null), { onclose });
  const update = (j) => {
    for (const k in nums) {
      const n = String(j.found?.[k] || 0);
      if (nums[k].textContent === n) continue;
      nums[k].textContent = n;
      land(nums[k]);
    }
    last.textContent = said(j);
    for (const f of j.recent || []) {
      const key = `${f.type} ${f.value}`;
      if (seen.has(key)) continue;
      seen.add(key);
      feed.prepend(h("li", null, h("span", { class: "kind" }, KINDS[f.type] || ""), h("span", { class: "host cut" }, f.value)));
    }
    while (feed.children.length > 80) feed.lastChild.remove();
    if (!active(j)) { end.remove(); box.querySelector(".pulse")?.remove(); }
  };
  update(job);
  return { update };
}

export const stopSheet = (name, stop) => sure({ title: "Stop this scan?", text: `It ends at once. New scans of ${name} stay blocked until an admin allows them again.`, button: "Stop the scan" }, stop);
