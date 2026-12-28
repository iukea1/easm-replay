// As much of a browser's document as the pages need to be drawn, pressed and typed into in Node. No layout, no styles.

const TEST = /^([a-z][a-z0-9]*)?((?:\.[\w-]+|\[[\w-]+(?:="[^"]*")?\]|:popover-open|:focus-visible|:not\([^)]*\))*)$/i;

export class Node {
  parentNode = null;
  childNodes = [];
  get isConnected() { return this === document.body || !!this.parentNode?.isConnected; }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(text) { this.replaceChildren(document.createTextNode(String(text))); }
  contains(other) { return !!other && (other === this || this.contains(other.parentNode)); }
  remove() {
    if (!this.parentNode) return;
    if (this.contains(document.activeElement)) document.activeElement = document.body;
    this.parentNode.childNodes = this.parentNode.childNodes.filter((c) => c !== this);
    this.parentNode = null;
  }
}

class Text extends Node {
  constructor(text) { super(); this.text = text; }
  get textContent() { return this.text; }
}

class Element extends Node {
  constructor(tag) {
    super();
    Object.assign(this, { tagName: tag.toUpperCase(), attributes: new Map(), listeners: {}, disabled: false, checked: false, indeterminate: false, style: { setProperty() {} } });
    this.dataset = new Proxy({}, {
      get: (_, key) => this.getAttribute(`data-${key}`) ?? undefined,
      set: (_, key, value) => (this.setAttribute(`data-${key}`, value), true),
    });
    this.classList = {
      contains: (name) => this.names().includes(name),
      add: (...names) => this.setAttribute("class", [...new Set([...this.names(), ...names])].join(" ")),
      remove: (...names) => this.setAttribute("class", this.names().filter((n) => !names.includes(n)).join(" ")),
      toggle: (name, on = !this.names().includes(name)) => this.classList[on ? "add" : "remove"](name),
    };
  }
  names() { return (this.getAttribute("class") || "").split(" ").filter(Boolean); }
  get children() { return this.childNodes.filter((c) => c instanceof Element); }
  get firstChild() { return this.childNodes[0] || null; }
  get value() { return this.typed ?? this.getAttribute("value") ?? ""; }
  set value(text) { this.typed = String(text); }
  get hidden() { return this.hasAttribute("hidden"); }
  set hidden(on) { on ? this.setAttribute("hidden", "") : this.removeAttribute("hidden"); }
  get open() { return this.hasAttribute("open"); }
  set open(on) { on ? this.setAttribute("open", "") : this.removeAttribute("open"); }
  getAttribute(name) { return this.attributes.get(name) ?? null; }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  removeAttribute(name) { this.attributes.delete(name); }
  hasAttribute(name) { return this.attributes.has(name); }
  append(...nodes) {
    for (const node of nodes) {
      node.remove();
      this.childNodes.push(node);
      node.parentNode = this;
    }
  }
  replaceChildren(...nodes) {
    for (const child of [...this.childNodes]) child.remove();
    this.append(...nodes);
  }
  matches(selector) {
    return selector.split(/,\s*/).some((one) => {
      const steps = one.trim().split(/\s+/), fits = (el, step) => {
        const [, tag, rest] = TEST.exec(step) || (() => { throw new Error(`the fake document can't read "${step}"`); })();
        if (tag && el.tagName !== tag.toUpperCase()) return false;
        return (rest.match(/\.[\w-]+|\[[^\]]+\]|:[\w-]+(\([^)]*\))?/g) || []).every((part) => {
          if (part[0] === ".") return el.classList.contains(part.slice(1));
          if (part.startsWith(":not(")) return !fits(el, part.slice(5, -1));
          if (part[0] === ":") return false;
          const [, name, , value] = /^\[([\w-]+)(="([^"]*)")?\]$/.exec(part);
          return el.hasAttribute(name) && (value === undefined || el.getAttribute(name) === value);
        });
      };
      if (!fits(this, steps.pop())) return false;
      let up = this.parentNode;
      for (const step of steps.reverse()) {
        while (up && !fits(up, step)) up = up.parentNode;
        if (!up) return false;
        up = up.parentNode;
      }
      return true;
    });
  }
  closest(selector) { return this.matches(selector) ? this : this.parentNode?.closest(selector) || null; }
  querySelectorAll(selector) {
    return this.children.flatMap((el) => [...(el.matches(selector) ? [el] : []), ...el.querySelectorAll(selector)]);
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  addEventListener(type, run) { (this.listeners[type] ||= []).push(run); }
  fire(type, more = {}) {
    let on = true;
    const event = { type, target: this, preventDefault() {}, stopPropagation: () => (on = false), ...more };
    for (let el = this; el && on; el = el.parentNode) for (const run of el.listeners?.[type] || []) run(event);
  }
  click() {
    if (this.disabled) return;
    if (this.getAttribute("type") === "checkbox") {
      this.checked = !this.checked;
      this.fire("click");
      return this.fire("change");
    }
    this.fire("click");
  }
  focus() { if (this.isConnected) document.activeElement = this; }
  setSelectionRange(from, to) { Object.assign(this, { selectionStart: from, selectionEnd: to }); }
  getBoundingClientRect() { return { left: 0, top: 0, width: 0, height: 0 }; }
  scrollIntoView() {}
  showPopover() {}
  hidePopover() {}
  showModal() {}
  close() {}
}

class FormData {
  constructor(form) { this.fields = form.querySelectorAll("[name]").map((el) => [el.getAttribute("name"), el.value]); }
  [Symbol.iterator]() { return this.fields[Symbol.iterator](); }
}

export const document = {
  createElement: (tag) => new Element(tag),
  createElementNS: (_, tag) => new Element(tag),
  createTextNode: (text) => new Text(text),
  listeners: {},
  addEventListener(type, run) { (this.listeners[type] ||= []).push(run); },
  fire(type, event) { for (const run of this.listeners[type] || []) run(event); },
  getElementById: (id) => document.body.querySelector(`[id="${id}"]`),
  querySelector: (selector) => document.body.querySelector(selector),
  querySelectorAll: (selector) => document.body.querySelectorAll(selector),
};
document.body = document.activeElement = new Element("body");
for (const id of ["main", "layer", "toasts", "tip"]) {
  const el = new Element("div");
  el.setAttribute("id", id);
  document.body.append(el);
}
Object.assign(globalThis, { document, FormData, Node, ResizeObserver: class { observe() {} }, addEventListener() {}, removeEventListener() {}, matchMedia: () => ({ matches: true }), innerWidth: 1280, innerHeight: 900, requestAnimationFrame: (run) => setTimeout(run, 0) });
