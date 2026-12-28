// The labels of a service: those that our rules found, each with its reason, and people's own tags. Whoever may mark
// assets can say that a label is not right. That is saved for the host, so it is for all of its ports.

import { can } from "./place.js";
import { id, like, named } from "./search.js";
import { dialog, fill, h, sheetHead, tip, toast } from "./ui.js";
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

// ---- in the list: tags have an outline. Each of them, and what has no room, opens the sheet that tells more ----

const TAG = "Added by a person";

// `open` gets what the sheet is about, { tags, labels }, and the key of what was pressed.
export function labelCell(row, group, open) {
  const { tags } = row, labels = (row.labels || []).filter((label) => !tags.some((tag) => like(tag, label.name))); // a person said the same
  const press = (cls, name, text, hint, what) => {
    const key = `label ${group} ${id(row)} ${name}`;
    const button = h("button", { class: cls, "data-key": key, "aria-haspopup": "dialog", onclick: (e) => { e.stopPropagation(); open(what, key); } }, text);
    tip(button, hint);
    return button;
  };
  // Two have room, and one of them is a label if there is any, however many tags people added.
  const first = tags.slice(0, labels.length ? 1 : 2), then = labels.slice(0, 2 - first.length), left = [tags.slice(first.length), labels.slice(then.length)];
  const all = [...first.map((tag) => press("tag", `tag ${tag}`, tag, TAG, { tags: [tag], labels: [] })), ...then.map((label) => press("label", label.id, label.name, label.why, { tags: [], labels: [label] }))];
  const n = left[0].length + left[1].length, names = [["Tags", left[0]], ["Labels", left[1].map((label) => label.name)]].filter(([, some]) => some.length).map(([kind, some]) => `${kind}: ${some.join(", ")}`).join(". ");
  const more = n ? press("beyond", "more", `+${n}`, names, { tags, labels }) : null;
  more?.setAttribute("aria-label", `${n} more. ${names}`);
  return all.length ? h("div", null, all.map((one, at) => h("div", null, one, more && at === all.length - 1 ? [" ", more] : null))) : null;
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
      h("p", { class: "soft" }, label.why), off ? h("p", { class: "soft" }, "Somebody said this is not right, so it is hidden for all ports of the host.") : null),
    may ? h("button", { class: "btn small", "data-label": label.id, "aria-label": `${text}: ${label.name}`, onclick: () => set(label, !off) }, text) : null);
  }));
  paint();
  return [list, may ? h("p", { class: "soft" }, "“Not right” hides a label for all ports of the host.") : null];
}

export const labelSheet = (s, row, { tags, labels }, { refresh, onclose }) => {
  const box = dialog("ask", h("div", { class: "sheet" }, sheetHead(named(row), () => box.dismiss(), "host"), 
    tags.length ? h("ul", { class: "labels" }, tags.map((tag) => h("li", null, h("div", null, h("span", { class: "tag" }, tag), h("p", { class: "soft" }, "A tag, added by a person. It is for all ports of the host."))))) : null,
    labels.length ? h("div", { class: "stack" }, reasons(s, row, labels, refresh)) : null), { onclose });
};

export function labelList(s, row, refresh) {
  const all = [...(row.labels || []), ...(row.hidden_labels || [])];
  return all.length ? reasons(s, row, all, refresh) : h("p", { class: "soft" }, "No label fits.");
}
