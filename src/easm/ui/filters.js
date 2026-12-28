// The filter menu: first the filters, then the values of one, with how many services each would leave.

import { FIELDS, GROUPS, groupsBy, keep, latest, like, nameOf, words } from "./search.js";
import { fill, h, icon, menu, plural } from "./ui.js";

// `own` gives the chosen values of a filter, `only` chooses them, and `offered` says whether there is anything to choose.
export function filterMenu(target, button, { own, only, offered }) {
  const pane = h("div", { class: "choose", onclick: (e) => e.target.closest("[data-done]") || e.stopPropagation() }), left = h("span", { class: "soft grow num" });
  let chosen = null; // the filter to begin with
  const edit = (name) => {
    chosen = name;
    button.click();
  };
  const first = () => queueMicrotask(() => pane.querySelector("button, input")?.focus({ preventScroll: true }));
  const allFields = () => {
    latest("values");
    const names = Object.keys(FIELDS).filter((name) => offered(name) || own(name).length);
    fill(pane, names.length ? h("div", { class: "fields" }, names.map((name) => h("button", { onclick: () => valuesOf(name) }, h("span", { class: "grow" }, nameOf(name)), own(name).length ? h("span", { class: "mark num" }, own(name).length) : null)))
      : h("p", { class: "soft" }, "There is nothing to filter by yet."));
    first();
  };
  const valuesOf = async (name) => {
    const stop = latest("values"), values = h("div", { class: "values" }, h("p", { class: "soft" }, "Reading the values")), finder = h("div");
    fill(pane, h("div", { class: "back" }, h("button", { onclick: allFields }, icon("chevron"), "All filters"), h("b", null, nameOf(name))), finder, values,
      h("div", { class: "foot" }, left, h("button", { class: "link", onclick: () => own(name).length && (only(name, []), valuesOf(name)) }, "Clear"), h("button", { class: "btn small main", "data-done": "", onclick: () => button.focus() }, "Done")));
    first();
    let groups, spelled;
    const before = own(name);
    try {
      ({ groups, chosen: spelled } = await groupsBy(target, name, { ...keep.filters, [name]: [] }, stop));
    } catch (e) {
      return fill(values, h("p", { class: "soft" }, e.message));
    }
    const found = groups.map(({ value, count }) => [value || "", count]), fixed = Object.keys(FIELDS[name].values || {}), at = ([value]) => (value ? (fixed.indexOf(value) + 1 || fixed.length + 1) : Infinity);
    const mine = () => own(name).map((v) => spelled[before.indexOf(v)] ?? v); // as the groups spell them
    for (const value of mine()) if (!found.some(([v]) => like(v, value))) found.push([value, 0]);
    found.sort((a, b) => (at(a) === at(b) ? 0 : at(a) - at(b)));
    const paint = (text = "") => {
      const fit = found.filter(([value]) => words(name, value).toLowerCase().includes(text.trim().toLowerCase()));
      fill(values, fit.map(([value, count]) => h("label", { class: "tick" },
        h("input", { type: "checkbox", checked: mine().some((v) => like(v, value)), onchange: (e) => only(name, [...mine().filter((v) => !like(v, value)), ...(e.target.checked ? [value] : [])]) }),
        h("span", { class: "grow" }, words(name, value)), h("span", { class: "soft num" }, count))),
      fit.length ? null : h("p", { class: "soft" }, text ? "No match" : "Nothing to choose here."),
      groups.length < GROUPS ? null : h("p", { class: "soft" }, `These are the ${GROUPS} most frequent. The search box of the page finds the others too.`));
    };
    if (found.length > 8) {
      const label = `Find in ${nameOf(name).toLowerCase()}`;
      fill(finder, h("input", { type: "search", placeholder: label, "aria-label": label, autocomplete: "off", oninput: (e) => paint(e.target.value) }));
    }
    paint();
  };

  const box = menu(button, () => {
    chosen ? valuesOf(chosen) : allFields();
    chosen = null;
    return pane;
  });
  return { box, edit, count: (total) => (left.textContent = total === undefined ? "" : plural(total, "service")) };
}
