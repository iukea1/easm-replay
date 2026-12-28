// The labels of a service: those that our rules found, each with its reason, and people's own tags. Whoever may mark
// assets can say that a label is not right. That is saved for the host, so it is for all of its ports.

import { can } from "./place.js";
import { id, like, named } from "./search.js";
import { dialog, fill, h, rest, sheetHead, tip, toast } from "./ui.js";
import { mark } from "./views.js";

// For the audit log, which keeps the ids. As in recon/labels.yml.
const NAMES = {
  database: "Database", "remote-access": "Remote access", "internal-tool": "Internal tool", "test-or-old": "Test or old", "sign-in": "Sign-in", payments: "Payments",
  api: "API", mail: "Mail", files: "Files", "public-site": "Public site", "error-page": "Error page", "empty-page": "Empty page",
};
export const labelName = (label) => NAMES[label] || label;

// What a marking did to labels, for the audit log
export function relabeled({ hide, show }) {
  const say = (did, labels) => (labels?.length ? `${did} the ${labels.length > 1 ? "labels" : "label"} ${labels.map(labelName).join(", ")}` : null);
  return [say("hid", hide), say("brought back", show)].filter(Boolean).join(", ");
}

// ---- in the list: tags have an outline, a label tells its reason ----

export const labelKey = (row, group, label) => `label ${group} ${id(row)} ${label.id}`;

export function labelCell(row, group, open) {
  const found = (row.labels || []).filter((label) => !row.tags.some((tag) => like(tag, label.name))); // a person said the same
  const all = [...row.tags.map((tag) => [tag, () => h("span", { class: "tag", title: "Added by a person" }, tag)]), ...found.map((label) => [label.name, () => {
    const button = h("button", { class: "label", "data-key": labelKey(row, group, label), "aria-haspopup": "dialog", onclick: (e) => { e.stopPropagation(); open(label); } }, label.name);
    tip(button, label.why);
    return button;
  }])];
  return all.length ? h("div", null, all.slice(0, 2).map(([, draw], n) => h("div", null, draw(), n && all.length > 2 ? [" ", rest(all.slice(2).map(([name]) => name))] : null))) : null;
}

// ---- with their reasons, "Not right" and Undo ----

// `labels` are some of the row. They keep their places while people change their mind.
function reasons(s, row, labels, refresh) {
  const may = can("analyst"), hidden = new Set((row.hidden_labels || []).map((label) => label.id)), list = h("ul", { class: "labels", "aria-live": "polite" });
  let saving = false;
  const set = async (label, hide) => {
    if (saving) return;
    saving = true;
    try {
      await mark(s, [row.host], hide ? { hide: [label.id] } : { show: [label.id] });
      hide ? hidden.add(label.id) : hidden.delete(label.id);
      const here = list.contains(document.activeElement);
      paint();
      if (here) list.querySelector(`[data-label="${label.id}"]`).focus();
      refresh();
    } catch (e) {
      toast(e.message, "bad");
    }
    saving = false;
  };
  const paint = () => fill(list, labels.map((label) => {
    const off = hidden.has(label.id), text = off ? "Undo" : "Not right";
    return h("li", null, h("div", { class: "grow" }, h(off ? "s" : "b", null, label.name),
      h("p", { class: "soft" }, off ? "Somebody said this is not right, so it is hidden for all ports of the host." : label.why)),
    may ? h("button", { class: "btn small", "data-label": label.id, "aria-label": `${text}: ${label.name}`, onclick: () => set(label, !off) }, text) : null);
  }));
  paint();
  return [list, may ? h("p", { class: "soft" }, "“Not right” hides a label for all ports of the host.") : null];
}

export const labelSheet = (s, row, label, { refresh, onclose }) => {
  const box = dialog("ask", h("div", { class: "sheet" }, sheetHead(named(row), () => box.dismiss(), "host"), h("div", { class: "stack" }, reasons(s, row, [label], refresh))), { onclose });
};

export function labelList(s, row, refresh) {
  const all = [...(row.labels || []), ...(row.hidden_labels || [])];
  return all.length ? reasons(s, row, all, refresh) : h("p", { class: "soft" }, "No label fits.");
}
