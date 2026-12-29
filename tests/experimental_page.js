import assert from "node:assert/strict";
import { document } from "./fake_dom.js";

const { chart, experimental, replay, symbol } = await import(process.argv[2] + "/experiment.js");
const { Relief, terrain } = await import(process.argv[2] + "/relief.js");
const store = new Map();
globalThis.localStorage = {
  getItem: key => store.get(key),
  setItem: (key, value) => store.set(key, value),
  removeItem: key => store.delete(key),
};
assert.equal(experimental("one"), false);
assert.equal(experimental("one", true), true);
assert.equal(experimental("two"), false);
assert.equal(experimental("one"), true);
assert.equal(experimental("one", false), false);
assert.equal(store.size, 0);
delete globalThis.localStorage;
assert.equal(experimental("one"), false);
assert.equal(symbol("assets").getAttribute("aria-hidden"), "true");

const root = { kind: "root", id: "root", label: "Demo" };
const domain = { kind: "host", id: "domain", host: "demo.example", label: "demo.example", parent: "root" };
const host = { kind: "host", id: "web", host: "web.demo.example", label: "web.demo.example", parent: "domain" };
const site = { kind: "site", id: "site", parent: "web" };
const issue = { kind: "issue", id: "node", issue_id: "first", score: 99, parent: "site", host: host.host };
const state = { map: { nodes: [root, domain, host, site, issue] }, target: { targets: [domain.host] } };
const list = [{ id: "first", score: { value: 99 } }, ...Array.from({ length: 60 }, (_, i) =>
  ({ id: String(i), score: { value: 80 - i }, host: "past.example", name: "Past exposure" }))];
const graph = chart(state, list, "59");
const { hosts, issues } = terrain(graph, state.target.targets);
assert.equal(issues.length, 48);
assert.ok(issues.some(i => i.issue_id === "59"));
assert.ok(issues.every(i => Number.isFinite(i.x + i.y)));
assert.equal(hosts.find(h => h.id === "domain").depth, 0);
assert.equal(issues.find(i => i.id === "node").onHost, "web");
assert.equal(issues.find(i => i.issue_id === "59").onHost, "host:past.example");
assert.equal(chart(state, [], null).nodes.some(n => n.kind === "issue"), false);
assert.equal(domain.w, undefined);
const flag = { box: [0, 0, 25, 25], i: issue };
assert.equal(Relief.prototype.find.call({ flags: [flag] }, 10, 10).issue, "first");

const scans = [2, 1].map(i => ({ name: String(i), at: `2026-03-0${i}T11:30:00Z`, profile: "passive", issues_open: i, fixed: 0 }));
const seen = [];
const strip = replay(scans, scan => seen.push(scan?.name));
document.body.append(strip.el);
const slider = strip.el.querySelector("input"), [play, now] = strip.el.querySelectorAll("button");
assert.equal(slider.value, "2");
play.click();
assert.equal(play.textContent, "Pause");
assert.match(slider.getAttribute("aria-valuetext"), /2026-03-01 11:30 UTC.*1 open/);
slider.value = "1";
slider.fire("input");
assert.equal(play.textContent, "Play");
now.click();
assert.deepEqual(seen, ["1", "2", undefined]);
assert.equal(slider.value, "2");
assert.equal(scans[0].name, "2");
