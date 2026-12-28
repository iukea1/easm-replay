// Presses everything in the executive view that leads to Assets, and counts the hosts one gets to see there.
// Run by test_executive.py: node executive_links.js <folder of the pages> < {answer, states, services}

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { document } from "./fake_dom.js";

Object.assign(globalThis, { IntersectionObserver: class { observe() {} disconnect() {} } });
const ui = process.argv[2], { answer, states, services } = JSON.parse(readFileSync(0, "utf8"));
const { enter } = await import(`${ui}/place.js`);
const { showOnly } = await import(`${ui}/search.js`);
const { servicesView } = await import(`${ui}/services.js`);
const { executiveView } = await import(`${ui}/executive.js`);

globalThis.fetch = async (address) => {
  const url = new URL(address, "http://x"), p = url.searchParams, [, target, what] = /targets\/([^/]+)\/services(.*)$/.exec(url.pathname);
  if (what === "/known") return { ok: true, json: async () => ({ total: services[target].filter((r) => r.seen !== "gone").length, groups: [] }) };
  if (what === "/groups") return { ok: true, json: async () => ({ groups: [] }) };
  const gone = p.getAll("gone").includes("yes"), rows = services[target].filter((r) => (r.seen === "gone") === gone).filter((r) => !p.has("mine") || p.getAll("mine").includes(r.mine));
  return { ok: true, json: async () => ({ rows: rows.slice(Number(p.get("offset") || 0)).slice(0, Number(p.get("limit"))), total: rows.length, hosts: new Set(rows.map((r) => r.host)).size, scanned: "2026-01-02T00:00:00Z" }) };
};
const settle = async () => { for (let n = 0; n < 60; n++) await new Promise(setImmediate); };
const main = document.getElementById("main"), acts = { openIssue() {}, scan() {}, refresh() {} };

// The hosts on the page that a link opens: those in the section it leads to, or all of them
async function arrive(link) {
  link.click();
  const target = decodeURIComponent(link.getAttribute("href").split("/")[2]);
  main.replaceChildren(servicesView(states[target], acts));
  await settle();
  const open = main.querySelectorAll(".below details").find((el) => el.open && !el.hidden);
  if (open) return open.querySelectorAll(".row").map((row) => ({ host: row.querySelector(".host").textContent, text: row.textContent }));
  // `systems` counts what a scan has seen, whether it has a port or not
  main.querySelectorAll(".below details").forEach((el) => { el.open = true; el.fire("toggle"); });
  await settle();
  const without = main.querySelectorAll(".below .row").filter((row) => (row.getAttribute("data-key") || "").startsWith("portless ") && !row.textContent.includes("Not scanned yet"));
  const listed = () => main.querySelectorAll("[data-pick]").map((box) => box.dataset.pick.split(" ")[0]);
  const hosts = [...listed(), ...without.map((row) => row.querySelector(".host").textContent)];
  // A host with only gone services is in neither. The line that counts those opens them.
  const missing = main.querySelector(".gone");
  if (!missing.hidden) {
    missing.querySelector("button").click();
    await settle();
    hosts.push(...listed());
  }
  return [...new Set(hosts)].map((host) => ({ host, text: "" }));
}

enter(answer.tenant, "analyst");
const page = () => {
  const root = executiveView(answer, null, "Customer");
  main.replaceChildren(root);
  return root;
};
const led = {};
const count = page().querySelectorAll('[aria-expanded="false"]').length;
for (let n = 0; n < count; n++) {
  const button = page().querySelectorAll('[aria-expanded="false"]')[n], name = button.textContent;
  button.click();
  await settle();
  const links = main.querySelectorAll("a").filter((a) => /\/assets$/.test(a.getAttribute("href") || ""));
  if (!links.length) continue;
  const all = [];
  for (const link of links) {
    showOnly({ web: ["no"] }); // what was asked for before
    all.push(...await arrive(link));
  }
  led[name] = all;
}
const tile = (label) => Object.entries(led).find(([name]) => name.includes(label));
const number = (name) => Number(/\d+/.exec(name)[0]);
const checked = {};
for (const label of ["Systems found", "Still to be confirmed", "On a vendor's server", "Could be shut down", "In your cloud, never seen"]) {
  const [name, hosts] = tile(label) || [];
  if (!name) continue; // nothing to lead to
  const shown = label === "On a vendor's server" ? hosts.filter(({ text }) => text.includes("Vendor's server")) : hosts;
  assert.equal(shown.length, number(name), `"${name}" leads to ${JSON.stringify(shown.map(({ host }) => host))}`);
  checked[label] = shown.length;
}
const unused = tile("look unused") || tile("looks unused");
if (unused) assert.equal(unused[1].length, number(unused[0].replace(/^\d/, "")), unused[0]); // the first digit is its place in the list
for (const target of answer.targets) // by name, too
  for (const [key, label] of [["vendor", "On a vendor's server"], ["unsure", "Still to be confirmed"], ["retire", "Could be shut down"]])
    for (const one of target[key]?.some || []) assert.ok(tile(label)[1].some(({ host }) => host === (one.host || one)), `${label}: ${one.host || one}`);
console.log(JSON.stringify(checked));
process.exit();
