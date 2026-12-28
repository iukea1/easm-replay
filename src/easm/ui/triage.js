import { post } from "./api.js";
import { X } from "./place.js";
import { FILTERS, defaults } from "./queue.js";
import { ofServices } from "./services.js";
import { choice, dialog, field, fill, form, h, plural, sheetHead, toast } from "./ui.js";

const unique = (values) => [...new Set(values.filter(Boolean))].sort();
const button = (text, onclick) => h("button", { type: "button", class: "link", onclick }, text);

export function filtersSheet(state, current, apply) {
  const target = state.target.name, saved = h("div", { class: "stack" });
  const owners = unique(state.issues.map((i) => i.owner)), tags = unique(state.assets.flatMap((a) => a.mine.tags));
  const use = (values) => { apply(values); box.dismiss(); };
  const save = async (body) => {
    state.preferences = await post(`${X(target)}/preferences`, body);
    draw();
  };
  const draw = () => {
    const views = Object.entries(state.preferences?.views || {}).filter(([, view]) => !ofServices(view));
    fill(saved, views.length ? h("h3", null, "My views") : null, views.map(([name, values]) =>
      h("div", { class: "tools" }, h("button", { class: "link grow cut", onclick: () => use({ ...defaults(), ...values }) }, name),
        button("Remove", async () => { try { await save({ name }); } catch (e) { toast(e.message, "bad"); } }))));
  };
  const pick = (label, key, options) => choice(label, key, [["", "Any"], ...options], current[key]);
  const content = form("entry stack", async (data) => {
    const { name, ...values } = data;
    if (name.trim()) {
      await save({ name, filters: values });
      toast("View saved for this target", "good");
    }
    use(values);
  }, field("Search", "query", { type: "search", placeholder: "Host, exposure or CVE", maxlength: 200, value: current.query }),
  choice("Show", "filter", FILTERS, current.filter),
  h("div", { class: "filter-pair" },
    pick("Owner", "owner", [["-", "Unassigned"], ...owners.map((v) => ["+" + v, v])]),
    pick("Severity", "severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((v) => [v, v])),
    pick("Asset tag", "tag", tags.map((v) => [v, v])),
    pick("Age", "age", ["7", "30", "90"].map((v) => [v, `${v}+ days`]))),
  pick("Fix deadline", "due", [["late", "Overdue"], ["soon", "Due within 7 days"], ["none", "No active deadline"]]),
  h("div", { class: "filter-pair" },
    choice("Layout", "layout", [["cards", "Cards"], ["table", "Table"]], current.layout),
    choice("Group by", "group", [["", "None"], ["fix", "Same fix"]], current.group)),
  field("Save as a personal view (optional)", "name", { maxlength: 64, placeholder: "e.g. Weekly review" }, "Using an existing name updates that view."),
  h("div", { class: "acts" }, h("button", { class: "btn main" }, "Apply filters"), button("Reset", () => use(defaults()))));
  const box = dialog("side", h("div", { class: "sheet" }, sheetHead("Filter exposures", () => box.dismiss()), saved, content));
  draw();
}

export function bulkSheet(target, selection, action, done) {
  const assign = action === "assign", count = plural(selection.length, "exposure");
  const box = dialog("side", form("entry sheet", async (fields) => {
    if (assign && !fields.owner.trim()) throw new Error("Enter a team or person.");
    await post(`${X(target)}/triage`, { ...fields, action, issues: selection.map((i) => i.id) });
    await box.dismiss();
    toast(`Updated ${count}`, "good");
    done();
  }, sheetHead(assign ? "Assign work" : "Review risk", () => box.dismiss()),
  h("p", null, assign ? `Set one owner for ${count}.` : `Accept the risk of ${count} until the chosen date. They stay in Accepted while the exception is active.`),
  h("div", { class: "rows" }, selection.map((i) => h("div", { class: "row" },
    h("span", { class: "num" }, i.score.value), h("div", { class: "grow" }, i.playbook.title, h("div", { class: "host soft" }, i.host || i.place))))),
  assign ? field("Team or person", "owner", { required: true, maxlength: 80 }) : [
    field("Reason", "reason", { required: true, maxlength: 300 }),
    field("Accept through", "until", { type: "date", required: true, min: new Date().toISOString().slice(0, 10) })],
  h("button", { class: "btn main" }, `${assign ? "Assign" : "Accept risk for"} ${count}`)));
}
