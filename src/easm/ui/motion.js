// How things move. One idea: they have weight. What opens comes out of the thing you pressed and
// settles. What closes picks up speed, drops back to where it came from, and that spot gives way
// a little. Everything here does nothing when the system asks for reduced motion.

import { onLeave } from "./place.js";

export const calm = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

export const SETTLE = "cubic-bezier(.2, .8, .2, 1)";
export const FALL = "cubic-bezier(.5, 0, .9, .45)";
// The same curve as --spring in style.css: it goes a little too far and comes back.
export const SPRING = "linear(0, .2 8%, .63 20%, .95 32%, 1.04 44%, 1.05 52%, 1.01 70%, .996 84%, 1)";

export async function move(el, frames, ms, easing = SETTLE, more) {
  if (calm() || !el?.isConnected) return;
  await el.animate(frames, { duration: ms, easing, ...more }).finished.catch(() => {});
}

// Something came down here.
export const land = (el, depth = 3) => move(el, [
  { translate: "0 0", scale: 1 },
  { translate: `0 ${depth}px`, scale: 0.97, offset: 0.25, easing: SPRING },
  { translate: "0 0", scale: 1 },
], 420, "ease-out");

// Your turn: look here.
export const beckon = (el) => move(el, [{ scale: 1 }, { scale: 1.07, offset: 0.3, easing: SPRING }, { scale: 1 }], 520, "ease-out");

// No.
export const refuse = (el) => move(el, [0, -7, 6, -4, 2, 0].map((x) => ({ translate: `${x}px 0` })), 340, "ease-out");

export async function unfold(el) {
  el.hidden = false;
  await move(el, [{ height: 0, opacity: 0, overflow: "clip" }, { height: `${el.offsetHeight}px`, opacity: 1, overflow: "clip" }], 280);
}

export async function foldAway(el) {
  await move(el, [{ height: `${el.offsetHeight}px`, opacity: 1, overflow: "clip" }, { height: 0, opacity: 0, overflow: "clip" }], 180, FALL);
  el.hidden = true;
}

// ---- where a click came from, so that a dialog can go back there ----

let pressed = null, when = 0;
const remember = (e) => {
  pressed = e.target.closest?.("button, a");
  when = performance.now();
};
addEventListener("pointerdown", remember, true);
addEventListener("keydown", (e) => (e.key === "Enter" || e.key === " ") && remember(e), true);
// A key gives the same answer as a finger; the pointer has :active for that.
addEventListener("click", (e) => e.detail === 0 && land(e.target.closest?.("button, a"), 1), true);

export const origin = () => (pressed?.isConnected && performance.now() - when < 1500 && !pressed.closest("dialog") ? pressed : null);

// A step from a box towards the thing it belongs to.
function towards(box, el, share) {
  if (!el?.isConnected) return `0 ${share * 90}px`;
  const a = box.getBoundingClientRect(), b = el.getBoundingClientRect();
  return `${(b.left + b.width / 2 - a.left - a.width / 2) * share}px ${(b.top + b.height / 2 - a.top - a.height / 2) * share}px`;
}

export const arrive = (box, from, side) => side
  ? move(box, [{ translate: "100% 0" }, { translate: "0 0" }], 420)
  : move(box, [{ opacity: 0, scale: 0.94, translate: towards(box, from, 0.16) }, { opacity: 1, offset: 0.35 }, { opacity: 1, scale: 1, translate: "0 0" }], 440, SPRING);

export const leave = (box, to, side) => side
  ? move(box, [{ translate: "0 0" }, { translate: "100% 0" }], 230, FALL, { fill: "forwards" })
  : move(box, [{ opacity: 1, scale: 1, translate: "0 0" }, { opacity: 1, offset: 0.4 }, { opacity: 0, scale: 0.86, translate: towards(box, to, 0.3) }], 210, FALL, { fill: "forwards" });

// ---- the line under the chosen tab slides over from the last one ----

const spots = new Map();
onLeave(() => spots.clear());
export function underline(key, el) {
  if (!el) return;
  const line = document.createElement("i");
  line.className = "under";
  el.append(line);
  requestAnimationFrame(() => {
    const { left, width } = line.getBoundingClientRect(), was = spots.get(key);
    if (!width) return;
    spots.set(key, { left, width, page: innerWidth });
    if (was?.page === innerWidth && Math.abs(was.left - left) > 4)
      move(line, [{ transform: `translateX(${was.left - left}px) scaleX(${was.width / width})` }, { transform: "none" }], 340);
  });
}

// ---- things that stay in a grid slide to their new place, new ones come up ----

export function rearrange(box, change) {
  const before = new Map([...box.children].map((el) => [el, el.getBoundingClientRect()]));
  change();
  if (calm() || !box.isConnected) return;
  [...box.children].forEach((el, n) => {
    const a = before.get(el), b = el.getBoundingClientRect();
    if (b.top > innerHeight) return;
    if (!a) move(el, [{ opacity: 0, translate: "0 14px" }, { opacity: 1, translate: "0 0" }], 320, SETTLE, { delay: Math.min(n, 12) * 18, fill: "backwards" });
    else if (Math.abs(a.left - b.left) + Math.abs(a.top - b.top) > 1) move(el, [{ translate: `${a.left - b.left}px ${a.top - b.top}px` }, { translate: "0 0" }], 380);
  });
}
