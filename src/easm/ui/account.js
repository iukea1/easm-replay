// Signing in, joining through an invitation, and the password. Nothing typed here is kept.

import { post } from "./api.js";
import { dialog, field, fill, form, h, sheetHead, svg, toast } from "./ui.js";

const NEW = { type: "password", autocomplete: "new-password", required: true, minlength: 12, maxlength: 256 };
const RULE = "At least 12 characters";

// The same chart as on the map, but still empty.
function chart() {
  const ring = (r, n) => svg("circle", { cx: 0, cy: 0, r, class: `depth${n}` });
  const mark = (x, y, r, cls) => svg("path", { d: `M${x} ${y - r}l${r} ${r}-${r} ${r}-${r}-${r}z`, class: cls });
  return svg("svg", { class: "rings", viewBox: "-400 -400 800 800", preserveAspectRatio: "xMidYMid slice", "aria-hidden": "true" },
    ring(560, 4), ring(400, 4), ring(290, 3), ring(185, 2), ring(90, 1),
    svg("path", { d: "M0 0Q60 -80 132 -84T246 -178", class: "way", "stroke-dasharray": "9 6" }),
    svg("circle", { cx: 0, cy: 0, r: 13, class: "ring" }), svg("circle", { cx: 0, cy: 0, r: 8, class: "dot" }),
    svg("circle", { cx: 132, cy: -84, r: 5, class: "dot" }), svg("circle", { cx: -118, cy: 70, r: 4, class: "dot" }), svg("circle", { cx: 40, cy: 205, r: 4, class: "dot" }), svg("circle", { cx: -230, cy: -60, r: 4, class: "dot" }),
    mark(246, -178, 13, "hazard high"), mark(-128, 48, 9, "hazard medium"), mark(62, 214, 8, "hazard low"));
}

function door({ bar, main }, ...content) {
  document.title = "easm-replay";
  fill(bar, h("img", { class: "brand", src: "/icon.svg", alt: "" }), h("strong", null, "easm-replay"));
  fill(main, h("div", { class: "home door" }, h("div", { class: "sea" }, chart(), h("div", { class: "motto" }, h("p", null, "What can the internet see of you?"), h("p", { class: "soft" }, "Find it, fix it, and prove it is fixed."))), h("section", { class: "fix" }, content)));
  main.querySelector("input, button")?.focus();
}

export function signIn({ bar, main, done, note, title = "Sign in", more }) {
  door({ bar, main }, form("sheet entry", async ({ email, password }, el) => {
    try {
      done(await post("/api/auth/login", { email: email.trim(), password }));
    } catch (e) {
      el.elements.password.value = "";
      el.elements.password.focus();
      throw e;
    }
  },
    h("h1", null, title),
    note ? h("p", { class: "state warn" }, note) : null,
    field("Email", "email", { type: "email", autocomplete: "username", required: true, maxlength: 254 }),
    field("Password", "password", { type: "password", autocomplete: "current-password", required: true, maxlength: 256 }),
    more || h("p", { class: "soft" }, "No account? An admin at your company can send you an invitation. Forgot the password? Ask whoever runs this service."),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Sign in"))));
}

// The token stays in this function: not in the address, not in storage.
export function invited({ bar, main, token, user, signOut, done }) {
  const place = { bar, main };
  const accept = async (body) => {
    const before = new Set((user?.tenants || []).map((t) => t.id)), me = await post("/api/auth/invitations/accept", { token, ...body });
    const joined = me.tenants.filter((t) => !before.has(t.id));
    toast(joined.length === 1 ? `Welcome to ${joined[0].name}` : "Welcome", "good");
    done(me, joined.length === 1 ? joined[0] : null);
  };
  const newcomer = () => door(place, form("sheet entry", async ({ name, password, again }) => {
    if (password !== again) throw new Error("The two passwords are not the same");
    try {
      await accept({ name: name.trim(), password });
    } catch (e) {
      if (e.code !== "sign_in_first") throw e;
      member("You already have an account. Sign in to accept.");
    }
  },
    h("h1", null, "You are invited"),
    h("p", { class: "soft" }, "Create your account to join."),
    field("Your name", "name", { autocomplete: "name", required: true, maxlength: 200 }),
    field("Choose a password", "password", NEW, RULE),
    field("Password again", "again", NEW),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Create account"), h("button", { type: "button", class: "link", onclick: () => member() }, "I already have an account"))));
  const member = (note) => signIn({ ...place, note, title: "Sign in to join", done: (me) => { user = { ...me.user, tenants: me.tenants }; join(); },
    more: h("p", null, h("button", { type: "button", class: "link", onclick: newcomer }, "I have no account yet")) });
  const join = () => door(place, form("sheet entry", () => accept({}),
    h("h1", null, "You are invited"),
    h("p", null, "You are signed in as ", h("b", null, user.email), "."),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Accept the invitation"), h("button", { type: "button", class: "link", onclick: async () => {
      try {
        await signOut();
        user = null;
        newcomer();
      } catch (e) {
        toast(e.message, "bad");
      }
    } }, "Use another account"))));
  user ? join() : newcomer();
}

export function passwordSheet() {
  const box = dialog("side", form("sheet entry", async ({ current, fresh, again }) => {
    if (fresh !== again) throw new Error("The two new passwords are not the same");
    await post("/api/auth/password", { current, new: fresh });
    box.dismiss();
    toast("Password changed. All other devices are signed out.", "good");
  },
    sheetHead("Change password", () => box.dismiss()),
    field("Password now", "current", { type: "password", autocomplete: "current-password", required: true, maxlength: 256 }),
    field("New password", "fresh", NEW, RULE),
    field("New password again", "again", NEW),
    h("div", { class: "acts" }, h("button", { class: "btn main" }, "Change password"))));
  box.querySelector("input").focus();
}

export function nobody({ main, user }) {
  fill(main, h("div", { class: "page" }, h("div", { class: "wrap narrow" },
    h("h1", null, "You don't belong to a customer yet"),
    h("p", { class: "soft" }, "Ask an admin for an invitation to ", h("b", null, user.email), ", then open the link in it."),
    h("div", null, h("button", { class: "btn main", onclick: () => location.reload() }, "Look again")))));
}
