// What is selected in the list. It is services, but tags and answers are for their hosts.

import { get, post } from "./api.js";
import { X, can } from "./place.js";
import { ALL_SERVICES, HOSTS, hostsOf, id, keep, query } from "./search.js";
import { choice, dialog, field, form, h, keyed, plural, sure, toast } from "./ui.js";

// The services that are on the page now, also those in open groups
export const shown = () => [...(keep.answer?.parts.values() || [])].flatMap((part) => part.rows);

// `body` holds the rows. `back` takes the focus when the bar with its buttons goes away.
export function selection(s, body, { refresh, back }) {
  const target = s.target.name, supplier = s.target.kind === "supplier";
  // One in the head of the table, and one for where the head is hidden: in groups, and on a phone
  const [every, below] = ["every", "every below"].map((key) => h("input", { type: "checkbox", "data-key": key, "aria-label": "Select all shown", onchange: (e) => pick(shown(), e.target.checked) }));
  const all = h("label", { class: "tick every" }, below, "Select all shown");
  const chosenRows = () => [...keep.picked.values()];
  const pick = (rows, on) => {
    for (const row of rows) on ? keep.picked.set(id(row), row) : keep.picked.delete(id(row));
    paint();
  };
  // `hosts` are those from when the button was pressed: the selection can change before this is sent.
  const mark = (hosts, what) => post(`${X(target)}/assets`, { hosts, ...what });
  const marked = (said) => {
    toast(said, "good");
    keep.picked.clear();
    paint();
    back(); // the bar is gone, and the focus with it
    refresh();
  };
  const tagSheet = (add) => {
    const rows = chosenRows(), { hosts, text } = hostsOf(rows), on = plural(hosts.length, "host"), tags = (list) => [...new Set(list.flat())].sort();
    const box = dialog("ask", form("sheet entry", async ({ tag }) => {
      if (!tag.trim()) throw new Error("Enter a tag.");
      await mark(hosts, add ? { add: [tag] } : { drop: [tag] });
      await box.dismiss();
      marked(`“${tag.trim()}” ${add ? "added to" : "removed from"} ${on}`);
    }, h("h2", null, add ? "Add tag" : "Remove tag"), h("p", null, `${text} selected. A tag is for all ports of the host.`),
    add ? [field("Tag", "tag", { maxlength: 40, required: true, list: "known-tags" }), h("datalist", { id: "known-tags" }, tags(s.assets.map((a) => a.mine.tags)).map((tag) => h("option", { value: tag })))]
      : choice("Tag", "tag", tags(rows.map((row) => row.tags)).map((tag) => [tag, tag])),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, add ? "Add tag" : "Remove tag"), h("button", { type: "button", class: "btn", onclick: () => box.dismiss() }, "Cancel"))));
    box.querySelector("input, select").focus();
  };
  let asking = false; // one answer at a time
  const answering = (run) => async () => {
    if (asking) return;
    asking = true;
    try {
      await run();
    } catch (e) {
      toast(e.message, "bad");
    }
    asking = false;
  };
  const confirmHosts = answering(async () => {
    const { hosts } = hostsOf(chosenRows()), on = plural(hosts.length, "host");
    await mark(hosts, { mine: "yes" });
    marked(`${on} confirmed as yours`);
  });
  const rejectHosts = answering(async () => {
    const rows = chosenRows(), { hosts, text } = hostsOf(rows), on = plural(hosts.length, "host");
    let all = 0;
    for (let n = 0; n < hosts.length; n += HOSTS) {
      const asked = query({ filters: { host: hosts.slice(n, n + HOSTS), gone: ALL_SERVICES }, limit: 1 });
      all += (await get(`${X(target)}/services?${asked}`)).total;
    }
    const others = Math.max(0, all - rows.length);
    sure({ title: `Mark ${on} as not yours?`, button: "Not ours", text: [
      `You selected ${text}. The answer is for whole hosts, so it covers ${others ? plural(others, "more service", "more services") : "no further services"} there. `,
      "Names below them go too, unless your permission lists them or somebody confirmed them. All of them leave this list, the reports and future scans. Undo brings them back."] },
    () => mark(hosts, { mine: "no" }), () => marked(`${on} marked as not yours`));
  });
  const picks = h("span", { class: "strong grow", "aria-live": "polite" }), dropper = keyed("drop", "Remove tag", () => tagSheet(false));
  const bar = h("div", { class: "picks", role: "group", "aria-label": "Selected services" }, picks, keyed("tag", "Add tag", () => tagSheet(true)), dropper,
    supplier ? null : [keyed("ours", "Yes, ours", confirmHosts), keyed("theirs", "Not ours", rejectHosts)], keyed("unpick", "Clear", () => { keep.picked.clear(); paint(); back(); }, "link"));

  const paint = () => {
    const rows = chosenRows(), here = new Set(shown().map(id)), away = rows.filter((row) => !here.has(id(row))).length;
    for (const box of body.querySelectorAll("[data-pick]")) {
      box.checked = keep.picked.has(box.dataset.pick);
      box.closest("tr").classList.toggle("picked", box.checked);
    }
    for (const box of [every, below]) {
      box.checked = !!here.size && [...here].every((key) => keep.picked.has(key));
      box.indeterminate = !box.checked && rows.length > away;
    }
    all.hidden = !here.size || !can("analyst");
    bar.hidden = !rows.length || !can("analyst");
    picks.textContent = `${hostsOf(rows).text}${away ? `, ${away} not shown` : ""}`;
    dropper.disabled = !rows.some((row) => row.tags.length);
  };
  return { every, all, bar, pick, paint };
}
