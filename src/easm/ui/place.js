// Which customer we are at, and what we may do there. Whatever a module remembers about a customer is dropped
// here when we leave, so that nothing of one customer is ever shown at another, or to the next person.

const RANK = { viewer: 0, analyst: 1, admin: 2, owner: 3 };
const forgetters = [];
let person = null, tenant = null, role = "viewer", visit = new AbortController();

export const onLeave = (fn) => forgetters.push(fn);

// A new visit starts empty. Answers that are still on their way belong to the old one (see api.js).
export function enter(id, as = "viewer", who = null) {
  visit.abort();
  visit = new AbortController();
  person = who;
  tenant = id;
  role = as;
  for (const forget of forgetters) forget();
}

// Begins the name of everything a browser keeps for one person at one customer.
export const mine = () => `${person}/${tenant}/`;
export const visiting = () => visit.signal;
export const setRole = (as) => (role = as);
export const can = (needed) => RANK[role] >= RANK[needed];

// Addresses. Everything of a customer lives below the customer.
export const T = () => `/api/tenants/${encodeURIComponent(tenant)}`;
export const X = (target) => `${T()}/targets/${encodeURIComponent(target)}`;
export const link = (...parts) => `#/${[tenant, ...parts].filter(Boolean).map(encodeURIComponent).join("/")}`;
