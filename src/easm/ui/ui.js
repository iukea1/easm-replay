// Small building blocks. Scan data is untrusted, so text only ever enters the page as text
// nodes or through setAttribute on known attributes; there is no HTML string anywhere.

import { FALL, SPRING, arrive, calm, land, leave, move, origin, refuse } from "./motion.js";
import { onLeave } from "./place.js";

const SVG = "http://www.w3.org/2000/svg";

export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "tip") tip(el, value);
    else if (key === "vars") for (const [k, v] of Object.entries(value)) el.style.setProperty(k, v);
    else if (key in el && typeof value !== "string") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  add(el, children);
  return el;
}

function add(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) el.setAttribute(k, v);
  add(el, children);
  return el;
}

const PATHS = {
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM20 20l-4-4",
  chevron: "m7 10 5 5 5-5",
  close: "m6 6 12 12M18 6 6 18",
  plus: "M12 5v14M5 12h14",
  minus: "M5 12h14",
  fit: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  person: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM4 21c0-3.6 3.4-5.5 8-5.5s8 1.9 8 5.5",
};

export function icon(name, label) {
  const el = svg("svg", { viewBox: "0 0 24 24", class: "icon", "aria-hidden": label ? undefined : "true" });
  if (label) el.append(svg("title", null, label));
  el.append(svg("path", { d: PATHS[name] || PATHS.file }));
  return el;
}

// Like replaceChildren, but skips empty values instead of printing them.
export function fill(el, ...children) {
  el.replaceChildren();
  add(el, children);
}

// A button that a refresh of the page finds again by its key, to give it the focus back.
export const keyed = (key, label, onclick, cls = "btn") => h("button", { class: cls, "data-key": key, onclick }, label);
export const keyedAt = (key) => [...document.querySelectorAll("[data-key]")].find((el) => el.dataset.key === key && !el.closest("[hidden]"));

// ---- tooltips: hover or keyboard focus, content is a string or a function returning a node ----

onLeave(() => {
  hideTip();
  document.getElementById("layer").replaceChildren();
  document.getElementById("toasts").replaceChildren();
});

const tips = new WeakMap();
let tipTimer;

export function tip(el, content) {
  tips.set(el, content);
  el.dataset.tip = "";
}

export function showTip(content, x, y, below = true) {
  const box = document.getElementById("tip");
  const body = typeof content === "function" ? content() : content;
  if (!body) return hideTip();
  box.replaceChildren(body instanceof Node ? body : document.createTextNode(body));
  box.hidden = false;
  const w = box.offsetWidth, hgt = box.offsetHeight;
  const left = Math.max(10, Math.min(innerWidth - w - 10, x - w / 2));
  let top = below ? y + 10 : y - hgt - 10;
  if (top + hgt > innerHeight - 10) top = y - hgt - 26;
  box.style.transform = `translate(${Math.round(left)}px, ${Math.round(Math.max(10, top))}px)`;
}

export function hideTip() {
  clearTimeout(tipTimer);
  document.getElementById("tip").hidden = true;
}

function tipFor(event) {
  const el = event.target.closest?.("[data-tip]");
  if (!el || !tips.has(el)) return;
  clearTimeout(tipTimer);
  tipTimer = setTimeout(() => {
    if (!el.isConnected) return;
    const r = el.getBoundingClientRect();
    showTip(tips.get(el), r.left + r.width / 2, r.bottom);
  }, event.type === "focusin" ? 0 : 180);
}
document.addEventListener("pointerover", (e) => e.pointerType !== "touch" && tipFor(e));
document.addEventListener("focusin", (e) => e.target.matches?.(":focus-visible") && tipFor(e));
document.addEventListener("pointerout", (e) => e.target.closest?.("[data-tip]") && hideTip());
document.addEventListener("focusout", hideTip);
document.addEventListener("pointerdown", hideTip);
document.addEventListener("scroll", hideTip, true);

// ---- a row that runs out of room fades where there is more, and shows what is chosen ----

const rows = new ResizeObserver((seen) => seen.forEach((row) => fade(row.target)));
function fade(el) {
  const rest = el.scrollWidth - el.clientWidth - el.scrollLeft;
  el.toggleAttribute("data-before", el.scrollLeft > 4);
  el.toggleAttribute("data-after", rest > 4);
}
export function strip(el, chosen) {
  el.addEventListener("scroll", () => fade(el), { passive: true });
  rows.observe(el);
  chosen?.scrollIntoView({ block: "nearest", inline: "center" });
}

// "+3" for what there is no room for, with the rest as its tip
export function rest(items) {
  if (!items.length) return null;
  const more = h("span", { class: "soft" }, `+${items.length}`);
  tip(more, items.join(", "));
  return more;
}

// ---- feedback ----

export function toast(text, kind = "") {
  const el = h("div", { class: `toast ${kind}` }, text);
  const box = document.getElementById("toasts");
  box.append(el);
  if (box.matches(":popover-open")) box.hidePopover();
  box.showPopover(); // above an open dialog
  move(el, [{ opacity: 0, translate: "0 26px", scale: 0.94 }, { opacity: 1, offset: 0.3 }, { opacity: 1, translate: "0 0", scale: 1 }], 460, SPRING);
  setTimeout(async () => {
    await move(el, [{ opacity: 1, translate: "0 0" }, { opacity: 0, translate: "0 34px" }], 220, "ease-in", { fill: "forwards" });
    el.remove();
  }, kind === "bad" ? 6500 : 3800);
}

// ---- dialogs: one at a time, native <dialog> gives focus trapping and Escape ----
// They open out of what was pressed and drop back into it.

export function dialog(cls, content, { onclose } = {}) {
  const el = h("dialog", { class: cls }), from = origin(), side = cls === "side";
  let closing;
  el.append(content);
  const close = () => (closing ||= (async () => {
    el.dataset.closing = "";
    await leave(el, from, side);
    el.close();
    el.remove();
    land(from);
    onclose?.();
  })());
  el.addEventListener("cancel", (e) => { e.preventDefault(); close(); });
  el.addEventListener("pointerdown", (e) => e.target === el && close());
  document.getElementById("layer").append(el);
  el.showModal();
  arrive(el, from, side);
  el.dismiss = close;
  return el;
}

export const sheetHead = (title, close, cls = "") => h("header", null, h("h2", { class: `grow ${cls}` }, title), h("button", { type: "button", class: "btn square", "aria-label": "Close", onclick: close }, icon("close")));

// ---- a button with a list below it. Escape, a choice or a click elsewhere closes it ----

export function menu(button, items, right) {
  const box = h("div", { class: "menu" }, button);
  button.setAttribute("aria-expanded", "false");
  const open = () => box.querySelector(".pop:not([data-closing])");
  const close = async () => {
    const pop = open();
    removeEventListener("pointerdown", outside);
    removeEventListener("keydown", esc);
    if (!pop) return;
    button.setAttribute("aria-expanded", "false");
    pop.dataset.closing = "";
    await move(pop, [{ opacity: 1, translate: "0 0", scale: 1 }, { opacity: 0, translate: "0 -10px", scale: 0.95 }], 140, FALL, { fill: "forwards" });
    pop.remove();
    land(button, -2);
  };
  const outside = (e) => !box.contains(e.target) && close();
  const esc = (e) => e.key === "Escape" && (close(), button.focus());
  box.addEventListener("focusout", (e) => e.relatedTarget && !box.contains(e.relatedTarget) && close());
  button.addEventListener("click", () => {
    if (open()) return close();
    button.setAttribute("aria-expanded", "true");
    box.append(h("div", { class: `pop${right ? " right" : ""}`, onclick: (e) => e.target.closest("a, button") && close() }, items()));
    addEventListener("pointerdown", outside);
    addEventListener("keydown", esc);
  });
  return box;
}

// ---- forms: what is wrong is said in the form itself, and what was typed stays ----

export const field = (label, name, more, hint) => h("label", null, label, h("input", { type: "text", name, autocomplete: "off", spellcheck: "false", ...more }), hint ? h("small", null, hint) : null);
export const choice = (label, name, options, value, more) => h("label", null, label, h("select", { name, ...more }, options.map(([v, text]) => h("option", { value: v, selected: v === value }, text))));

export function form(cls, run, ...children) {
  let busy = false;
  const wrong = h("p", { class: "hot", role: "alert", hidden: true });
  const el = h("form", { class: cls, onsubmit: async (e) => {
    e.preventDefault();
    if (busy) return;
    busy = true;
    wrong.hidden = true;
    el.setAttribute("aria-busy", "true");
    try {
      await run(Object.fromEntries(new FormData(el)), el);
    } catch (error) {
      wrong.textContent = error.message;
      wrong.hidden = false;
      refuse(el);
      wrong.scrollIntoView({ block: "nearest" });
    }
    busy = false;
    el.removeAttribute("aria-busy");
  } }, children.slice(0, -1), wrong, children.at(-1));
  return el;
}

// Before something that can't be taken back, or that other people will notice. `name` has to be typed if given.
export function sure({ title, text, button, name }, run, done) {
  const typed = name ? h("input", { type: "text", placeholder: `Type ${name} to confirm`, "aria-label": `Type ${name} to confirm`, autocomplete: "off", spellcheck: "false", oninput: () => (yes.disabled = typed.value.trim() !== name) }) : null;
  const yes = h("button", { class: "btn bad", disabled: !!name }, button), no = h("button", { type: "button", class: "btn", onclick: () => box.dismiss() }, "Cancel");
  const box = dialog("ask", form("sheet", async () => {
    if (yes.disabled) return;
    await run();
    box.dismiss().then(done);
  }, h("h2", null, title), text ? h("p", null, text) : null, typed, h("div", { class: "acts" }, yes, no)));
  (typed || no).focus();
}

// ---- words and numbers ----

export const sentence = (text) => text[0].toUpperCase() + text.slice(1);

export const level = (score) => (score >= 80 ? "critical" : score >= 60 ? "high" : score >= 35 ? "medium" : "low");

export const until = (iso) => {
  const hours = Math.round((new Date(iso) - Date.now()) / 36e5);
  return hours < 1 ? "within the hour" : hours < 48 ? `in ${plural(hours, "hour")}` : `in ${plural(Math.round(hours / 24), "day")}`;
};
export function ago(iso) {
  if (!iso) return "never";
  const seconds = (Date.now() - new Date(iso)) / 1000;
  const units = [["month", 2629800], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60]];
  for (const [unit, size] of units) if (seconds >= size) return `${plural(Math.floor(seconds / size), unit)} ago`;
  return "just now";
}

// A date without a time is that day everywhere, also west of Greenwich.
export const day = (iso) => (iso ? new Date(iso.length === 10 ? `${iso}T00:00` : iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "");
export const plural = (n, word, many) => `${n} ${n === 1 ? word : many || word + "s"}`;

export function scoreMark(score, reasons) {
  const el = h("span", { class: `score ${level(score)}`, "aria-label": `Priority ${score} of 100`, role: "img" }, score);
  if (reasons?.length)
    tip(el, () => h("div", { class: "why" }, h("strong", null, "Why this score"),
      reasons.map((r) => h("div", null, h("span", null, r.label), h("b", null, r.points > 0 ? `+${r.points}` : r.points)))));
  return el;
}

// Counts up or down to a number, so a change is noticed: from what was shown last, or from `first`.
const shown = new Map();
onLeave(() => shown.clear());
export function counter(key, value, first) {
  const el = h("span", { class: "num" }, value);
  const known = shown.has(key) && first === undefined, from = known ? shown.get(key) : first || 0;
  shown.set(key, value);
  if (calm() || from === value || typeof value !== "number") return el;
  const start = performance.now();
  const tick = (now) => {
    const t = Math.min(1, (now - start) / 700);
    el.textContent = Math.round(from + (value - from) * (1 - (1 - t) ** 3));
    if (t < 1 && (el.isConnected || t < 0.1)) requestAnimationFrame(tick);
    else {
      el.textContent = value;
      if (known) land(el, 4);
    }
  };
  requestAnimationFrame(tick);
  return el;
}

// The answer appears on the button itself, where the eyes already are.
export async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const label = button.dataset.label ||= button.textContent;
    button.style.setProperty("min-width", `${button.offsetWidth}px`);
    button.textContent = "Copied";
    button.classList.add("good");
    land(button, 2);
    clearTimeout(button.timer);
    button.timer = setTimeout(() => { button.textContent = label; button.classList.remove("good"); }, 1600);
  } catch {
    toast("The browser blocked copying", "bad");
  }
}

// Only plain text or serialized data is downloaded. No scan data enters an HTML document.
export function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
