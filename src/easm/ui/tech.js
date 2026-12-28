// Technologies: an icon for each type, and what is known about each. The icons are our own. No logos of other companies.

import { words } from "./search.js";
import { h, svg } from "./ui.js";

const SHAPES = {
  server: "M4 5h16v6H4ZM4 13h16v6H4ZM7.5 8h1M7.5 16h1",
  proxy: "M3 12h7M10 12l4-6h6M10 12l4 6h6",
  cdn: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c-5 5-5 13 0 18M12 3c5 5 5 13 0 18",
  cloud: "M7 18h10a4 4 0 0 0 .5-8A6 6 0 0 0 6 11a3.5 3.5 0 0 0 1 7Z",
  language: "m8 7-5 5 5 5M16 7l5 5-5 5",
  framework: "M4 4h16v16H4ZM4 9h16M10 9v11",
  library: "M5 4v16M10 4v16M14 5l5 15",
  cms: "M6 3h12v18H6ZM9 8h6M9 12h6M9 16h3",
  shop: "M5 8h14l-1 12H6ZM9 8V7a3 3 0 0 1 6 0v1",
  database: "M5 6c0-4 14-4 14 0s-14 4-14 0ZM5 6v12c0 4 14 4 14 0V6M5 12c0 4 14 4 14 0",
  analytics: "M4 20h16M7 16v-4M12 16V5M17 16V9",
  security: "m12 3 8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6Z",
  "sign-in": "M14 4h5v16h-5M4 12h10M10 8l4 4-4 4",
  mail: "M3 6h18v12H3ZM3 7l9 7 9-7",
  operations: "M5 4v16M12 4v16M19 4v16M3 9h4M10 15h4M17 8h4",
  other: "m12 4 8 8-8 8-8-8Z",
};

export const techIcon = (category) => svg("svg", { viewBox: "0 0 24 24", class: "icon", "aria-hidden": "true" }, svg("path", { d: SHAPES[category] || SHAPES.other }));

// Icon, name and version. `more` goes behind them.
export const techName = ({ name, version, category }, ...more) => h("div", { class: "tech" }, techIcon(category), h("span", null, name, version ? h("span", { class: "soft num" }, ` ${version}`) : null, ...more));

// For the drawer: also the type and what it does. Of what nobody described there is nothing more to say.
export const techList = (tech) => h("ul", { class: "known" }, tech.map((t) => h("li", null, techName(t),
  t.category && t.category !== "other" ? h("p", { class: "soft" }, h("span", null, words("category", t.category)), t.text ? `. ${t.text}` : null) : null)));
