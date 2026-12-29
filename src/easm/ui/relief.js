// The attack surface as a relief. Where a place lies says how it was found: each ring is one
// discovery step from your domain. How high it stands says how urgent it is: height = priority.
// Contour lines are 10 points apart. The classic canvas handles flat mode.
// Plain WebGL2 with a 2D canvas on top for text. It draws only while something moves.

import { PEAKS } from "./experiment.js";
import { calm } from "./motion.js";
import { layout } from "./map.js";

const RINGS = [0.36, 0.68, 0.95], TALL = 0.62;

const HEIGHT = `
uniform vec4 P[${PEAKS}]; uniform int N;
float high(vec2 p) {
  float sum = 0.;
  for (int i = 0; i < N; i++) {
    float r = distance(p, P[i].xy) / P[i].w;
    if (r > 5.) continue;
    float g = P[i].z * exp(-pow(r, 1.3));
    sum += g * g * g * g;
  }
  return sqrt(sqrt(sum));
}`;
const LAND_V = `#version 300 es
precision highp float; in vec2 at; uniform mat4 M; ${HEIGHT}
out vec3 w; out vec3 n;
void main() {
  float h = high(at), e = .006;
  n = vec3(h - high(at + vec2(e, 0)), h - high(at + vec2(0, e)), e);
  w = vec3(at, h); gl_Position = M * vec4(w, 1);
}`;
const LAND_F = `#version 300 es
precision highp float; in vec3 w; in vec3 n; out vec4 o;
uniform vec3 bg, sea, line, low, medium, high, critical, route; uniform float glow, ping;
vec3 ramp(float s) {
  vec3 c = mix(low, medium, smoothstep(24., 38., s));
  c = mix(c, high, smoothstep(52., 62., s));
  return mix(c, critical, smoothstep(74., 82., s));
}
float rule(float v, float wide) { float f = fwidth(v); return (1. - smoothstep(wide * .5, wide * .5 + 1., abs(fract(v - .5) - .5) / max(f, 1e-5))) * (1. - smoothstep(.35, .8, f)); }
void main() {
  float r = length(w.xy), s = w.z / ${TALL.toFixed(2)} * 100., up = smoothstep(2., 26., s);
  vec3 N = normalize(n), L = normalize(vec3(-.5, .65, .62));
  float lit = .42 + .75 * max(dot(N, L), 0.);
  float deep = r < ${RINGS[0]} ? 1. : r < ${RINGS[1]} ? .66 : r < ${RINGS[2]} ? .36 : .14;
  vec3 c = mix(bg, sea, deep);
  c = mix(c, ramp(s), up * mix(.72, .5, glow)) * mix(1., lit, up * .8);
  float mesh = max(rule(w.x * 24., .2), rule(w.y * 24., .2));
  c = mix(c, mix(line, ramp(s), up), mesh * mix(.3, .42, up));
  float ring = 0.;
  ring = max(ring, 1. - smoothstep(.5, 1.6, abs(r - ${RINGS[0]}) / fwidth(r)));
  ring = max(ring, 1. - smoothstep(.5, 1.6, abs(r - ${RINGS[1]}) / fwidth(r)));
  ring = max(ring, 1. - smoothstep(.5, 1.6, abs(r - ${RINGS[2]}) / fwidth(r)));
  c = mix(c, line, ring * .9 * (1. - up));
  float contour = s > 5. ? rule(s / 10., 1.1) : 0.;
  c = mix(c, mix(ramp(s) * .55, min(ramp(s) * 1.25 + .08, 1.), glow), contour);
  if (ping > 0.) { float d = ping - r; c = mix(c, route, step(0., d) * exp(-d * 9.) * .55); }
  o = vec4(mix(c, bg, smoothstep(1., 1.16, r)), 1);
}`;
const LINK_V = `#version 300 es
precision highp float; in vec2 at; uniform mat4 M; ${HEIGHT}
void main() { gl_Position = M * vec4(at, high(at) + .004, 1); gl_Position.z -= .0006; }`;
const LINK_F = `#version 300 es
precision highp float; uniform vec4 ink; out vec4 o; void main() { o = ink; }`;

const times = (a, b) => { const o = new Float32Array(16); for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) for (let k = 0; k < 4; k++) o[c * 4 + r] += a[k * 4 + r] * b[c * 4 + k]; return o; };
const hex = (v) => [1, 3, 5].map((i) => parseInt(v.slice(i, i + 2), 16) / 255);
const mix = (a, b, t) => a + (b - a) * t;

export function terrain(map, domains) {
  const { next, issueNodes } = layout(map, domains);
  const hosts = [...next.values()].filter(n => n.kind !== "issue").map(n => {
    const radius = [0, 0.28, 0.57][n.depth] ?? 0.88 - 0.1 / (n.depth - 2);
    return { ...n, host: n.label, x: Math.cos(n.angle) * radius, y: -Math.sin(n.angle) * radius };
  });
  const byId = new Map(hosts.map(h => [h.id, h]));
  const issues = issueNodes.map(n => {
    const h = byId.get(n.onHost);
    return { ...n, host: h.host, isNew: n.new, x: h.x + (n.tx - h.tx) / 280, y: h.y - (n.ty - h.ty) / 280 };
  });
  return { hosts, issues, byId };
}

export class Relief {
  constructor(box, { onissue, onhost, onclear }, fallback) {
    Object.assign(this, { box, onissue, onhost, onclear });
    this.land = document.createElement("canvas");
    this.top = document.createElement("canvas");
    this.pen = this.top.getContext("2d");
    this.gl = this.land.getContext("webgl2", { antialias: true, alpha: false });
    if (!this.gl || !this.pen) throw new Error("WebGL unavailable");
    try { this.build(); }
    catch (error) {
      this.gl.getExtension("WEBGL_lose_context")?.loseContext();
      throw error;
    }
    box.append(this.land, this.top);
    this.land.addEventListener("webglcontextlost", () => { if (!this.dead) fallback(); });
    this.cam = { yaw: 0.5, pitch: 0.62, far: 3, x: 0, y: 0 };
    this.want = { ...this.cam };
    this.sel = this.over = this.lit = null;
    this.pingAt = 0; this.trace = 1;
    this.theme();
    this.watch = new ResizeObserver(() => this.size());
    this.watch.observe(box);
    this.listen();
    box.tabIndex = 0;
    box.setAttribute("aria-description", "Arrow keys rotate and tilt. Plus and minus zoom. Home resets the view.");
    box.onkeydown = event => {
      const { yaw, pitch } = this.want;
      switch (event.key) {
        case "ArrowLeft": this.aim({ yaw: yaw - 0.2 }); break;
        case "ArrowRight": this.aim({ yaw: yaw + 0.2 }); break;
        case "ArrowUp": this.aim({ pitch: Math.min(1.45, pitch + 0.1) }); break;
        case "ArrowDown": this.aim({ pitch: Math.max(0.22, pitch - 0.1) }); break;
        case "+": this.zoom(1.4); break;
        case "-": this.zoom(0.7); break;
        case "Home": this.fit(); break;
        default: return;
      }
      event.preventDefault();
    };
  }

  destroy() {
    this.dead = true;
    this.box.onkeydown = null;
    this.box.removeAttribute("tabindex");
    this.box.removeAttribute("aria-description");
    this.watch.disconnect();
    cancelAnimationFrame(this.frame);
    this.gl.getExtension("WEBGL_lose_context")?.loseContext();
  }

  set(map, domains) {
    Object.assign(this, terrain(map, domains), { domains });
    this.over = null;
    this.flags = this.spots = [];
    this.highlight(this.lit && [...this.lit]);
    const seg = [];
    for (const h of this.hosts) if (h.up) {
      const u = this.byId.get(h.up);
      for (let k = 0; k < 16; k++) for (const t of [k / 16, (k + 1) / 16]) seg.push(mix(u.x, h.x, t), mix(u.y, h.y, t));
    }
    const gl = this.gl;
    gl.bindBuffer(gl.ARRAY_BUFFER, this.segs.at);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(seg), gl.STATIC_DRAW);
    this.segs.n = seg.length / 2;
  }

  build() {
    const gl = this.gl, make = (v, f) => {
      const p = gl.createProgram();
      for (const [kind, src] of [[gl.VERTEX_SHADER, v], [gl.FRAGMENT_SHADER, f]]) {
        const s = gl.createShader(kind);
        gl.shaderSource(s, src); gl.compileShader(s);
        if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s));
        gl.attachShader(p, s);
      }
      gl.bindAttribLocation(p, 0, "at"); gl.linkProgram(p);
      if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p));
      return { p, u: new Proxy({}, { get: (t, k) => (t[k] ??= gl.getUniformLocation(p, k)) }) };
    };
    this.ground = make(LAND_V, LAND_F); this.links = make(LINK_V, LINK_F);
    const n = innerWidth < 700 ? 190 : 260, at = [], tri = [];
    for (let y = 0; y <= n; y++) for (let x = 0; x <= n; x++) at.push((x / n - 0.5) * 2.36, (y / n - 0.5) * 2.36);
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) { const a = y * (n + 1) + x; tri.push(a, a + 1, a + n + 1, a + 1, a + n + 2, a + n + 1); }
    const buffer = (kind, data) => { const b = gl.createBuffer(); gl.bindBuffer(kind, b); gl.bufferData(kind, data, gl.STATIC_DRAW); return b; };
    this.mesh = { at: buffer(gl.ARRAY_BUFFER, new Float32Array(at)), tri: buffer(gl.ELEMENT_ARRAY_BUFFER, new Uint32Array(tri)), n: tri.length };
    this.segs = { at: gl.createBuffer(), n: 0 };
    gl.enable(gl.DEPTH_TEST);
  }

  theme() {
    const css = getComputedStyle(document.documentElement);
    this.c = Object.fromEntries(["bg", "sea1", "faint", "ink", "soft", "raised", "route", "critical", "high", "medium", "low", "on-hot"].map((k) => [k, css.getPropertyValue("--" + k).trim()]));
    Object.assign(this.c, { sea: this.c.sea1, mesh: this.c.faint, panel: this.c.raised, onhot: this.c["on-hot"] });
    this.dark = css.colorScheme !== "light";
    this.wake();
  }

  highlight(hosts) {
    this.lit = hosts?.length ? new Set(hosts) : null;
    const old = new Map(this.peaks?.map(p => [p.i.id, p.h]));
    this.peaks = this.issues.slice(0, PEAKS).map(i => {
      const goal = !this.lit || this.lit.has(i.host) || i.id === this.sel ? i.score : i.score * 0.1;
      return { i, goal, h: calm() ? goal : old.get(i.id) || 0, wide: 0.034 + i.score * 0.00022 };
    });
    this.wake();
  }
  select(id) {
    if (this.sel === id) return;
    this.sel = id; this.trace = calm() ? 1 : 0;
    if (this.lit) this.highlight([...this.lit]);
    const i = this.issues.find(x => x.id === id);
    if (i) this.aim({ x: i.x * 0.62, y: i.y * 0.62, far: 2.25 });
    else this.fit();
  }
  zoom(k) {
    const far = Math.min(6, Math.max(1.25, this.want.far / k));
    if (far === this.want.far) return false;
    this.aim({ far });
    return true;
  }
  fit() { this.aim({ x: 0, y: 0, far: this.home(), yaw: 0.5, pitch: 0.62 }); }
  home() { return 2.85 * Math.max(1, 1.24 * (this.h || 1) / (this.w || 1)); }
  aim(to) { Object.assign(this.want, to); if (calm()) Object.assign(this.cam, this.want); this.wake(); }
  ping() { if (!calm()) { this.pingAt = 0.001; this.wake(); } }
  thud() { this.ping(); }
  setScanning(on) { if (on && !this.scanning) this.ping(); this.scanning = on; }

  size() {
    const r = Math.min(devicePixelRatio || 1, 2), first = !this.w;
    this.w = this.box.clientWidth; this.h = this.box.clientHeight;
    if (!this.w || !this.h) return;
    for (const c of [this.land, this.top]) { c.width = this.w * r; c.height = this.h * r; }
    this.r = r;
    if (!this.sel) this.want.far = this.home();
    if (calm()) this.cam.far = this.want.far;
    else if (first) this.cam.far = this.want.far * 1.18;
    this.draw();
    this.wake();
  }

  wake() { if (!this.dead && !this.frame) { this.last = performance.now(); this.frame = requestAnimationFrame((t) => this.step(t)); } }
  step(t) {
    const dt = Math.min(50, t - this.last) / 1000; this.last = t; this.frame = 0;
    let busy = false;
    const ease = (o, k, goal, speed, near) => { const d = goal - o[k]; if (Math.abs(d) < near) o[k] = goal; else { o[k] += d * (1 - Math.exp(-dt * speed)); busy = true; } };
    for (const p of this.peaks) ease(p, "h", p.goal, 5.5, 0.05);
    for (const k of Object.keys(this.cam)) ease(this.cam, k, this.want[k], 6, 0.0006);
    if (this.trace < 1) { this.trace = Math.min(1, this.trace + dt / 0.9); busy = true; }
    if (this.pingAt) { this.pingAt += dt * 0.62; if (this.pingAt > 1.7) this.pingAt = 0; busy = true; }
    if (this.w && this.h) this.draw();
    if (busy) this.wake();
  }

  matrix() {
    const { yaw, pitch, far, x, y } = this.cam, f = 1 / Math.tan(0.36), a = this.w / this.h, n = 0.05, z = 12;
    const cy = Math.cos(yaw), sy = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch), lift = 0.1;
    // world: x right, y away, z up. The eye looks down by `pitch` from `far`.
    const move = [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, -x, -y, -lift, 1];
    const turn = [cy, sy * sp, -sy * cp, 0, -sy, cy * sp, -cy * cp, 0, 0, cp, sp, 0, 0, 0, -far, 1];
    const lens = [f / a, 0, 0, 0, 0, f, 0, 0, 0, 0.10, (z + n) / (n - z), -1, 0, 0, (2 * z * n) / (n - z), 0];
    return times(lens, times(turn, move));
  }
  high(x, y) {
    let sum = 0;
    for (const p of this.peaks) if (p.h > 0.3) { const r = Math.hypot(x - p.i.x, y - p.i.y) / p.wide; if (r < 5) sum += ((p.h / 100) * TALL * Math.exp(-(r ** 1.3))) ** 4; }
    return sum ** 0.25;
  }
  spot(x, y, z = this.high(x, y)) {
    const m = this.m, w = m[3] * x + m[7] * y + m[11] * z + m[15];
    return [((m[0] * x + m[4] * y + m[8] * z + m[12]) / w * 0.5 + 0.5) * this.w, (0.5 - (m[1] * x + m[5] * y + m[9] * z + m[13]) / w * 0.5) * this.h, w];
  }

  draw() {
    this.m = this.matrix();
    const live = this.peaks.filter((p) => p.h > 0.3).slice(0, PEAKS), gl = this.gl;
    if (gl) {
      const set = new Float32Array(PEAKS * 4);
      live.forEach((p, k) => set.set([p.i.x, p.i.y, (p.h / 100) * TALL, p.wide], k * 4));
      gl.viewport(0, 0, this.land.width, this.land.height);
      gl.clearColor(...hex(this.c.bg), 1); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
      const use = ({ p, u }) => { gl.useProgram(p); gl.uniformMatrix4fv(u.M, false, this.m); gl.uniform4fv(u.P, set); gl.uniform1i(u.N, live.length); return u; };
      const from = (b) => { gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0); };
      let u = use(this.ground);
      for (const k of ["bg", "sea", "low", "medium", "high", "critical", "route"]) gl.uniform3fv(u[k], hex(this.c[k]));
      gl.uniform3fv(u.line, hex(this.c.mesh)); gl.uniform1f(u.glow, this.dark ? 1 : 0); gl.uniform1f(u.ping, this.pingAt);
      from(this.mesh.at); gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, this.mesh.tri);
      gl.drawElements(gl.TRIANGLES, this.mesh.n, gl.UNSIGNED_INT, 0);
      u = use(this.links); gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
      gl.uniform4f(u.ink, ...hex(this.c.soft), this.sel ? 0.22 : 0.5);
      from(this.segs.at); gl.drawArrays(gl.LINES, 0, this.segs.n); gl.disable(gl.BLEND);
    }
    this.write();
  }

  color(s) { return this.c[s >= 80 ? "critical" : s >= 60 ? "high" : s >= 35 ? "medium" : "low"]; }
  short(host) { const domain = this.domains.find(d => host.endsWith("." + d));
    const name = domain ? host.slice(0, -domain.length - 1) : host;
    return name.length > 26 ? name.slice(0, 25) + "…" : name; }

  write() {
    const g = this.pen, c = this.c, taken = [], later = [];
    g.setTransform(this.r, 0, 0, this.r, 0, 0); g.clearRect(0, 0, this.w, this.h);
    g.lineJoin = "round"; g.textBaseline = "middle";
    const font = (px, w = 560) => (g.font = `${w} ${px}px Archivo, sans-serif`);
    const free = (b) => b[1] > 0 && b[3] < this.h && b[0] > 4 && b[2] < this.w - 4 && !taken.some((t) => b[0] < t[2] && b[2] > t[0] && b[1] < t[3] && b[3] > t[1]);
    const text = (s, x, y, fill) => { g.lineWidth = 4; g.strokeStyle = c.bg + "d9"; g.strokeText(s, x, y); g.fillStyle = fill; g.fillText(s, x, y); };
    const chosen = this.issues.find((i) => i.id === this.sel);

    // hosts
    this.spots = [];
    for (const h of this.hosts) {
      if (h.kind === "center") continue;
      const [x, y] = this.spot(h.x, h.y), on = this.over?.host === h.host;
      this.spots.push({ x, y, h });
      g.globalAlpha = chosen && chosen.host !== h.host && !on ? 0.4 : 1;
      g.beginPath(); g.arc(x, y, h.depth ? (on ? 5 : 2.6) : 6, 0, 7); g.fillStyle = h.depth ? c.ink : c.bg; g.fill();
      if (!h.depth) { g.lineWidth = 2.5; g.strokeStyle = c.ink; g.stroke(); }
      g.globalAlpha = 1;
    }
    // the way in, along the ground
    if (chosen) {
      const stops = []; for (let h = this.byId.get(chosen.onHost); h; h = this.byId.get(h.up)) stops.unshift(h);
      const pts = [];
      [...stops, chosen].forEach((b, k, all) => { if (!k) return; const a = all[k - 1]; for (let s = pts.length ? 1 : 0; s <= 24; s++) pts.push(this.spot(mix(a.x, b.x, s / 24), mix(a.y, b.y, s / 24))); });
      const n = Math.max(2, Math.round(pts.length * this.trace));
      for (const [wide, ink] of [[7, c.bg + "b0"], [3, c.route]]) { g.lineWidth = wide; g.strokeStyle = ink; g.lineCap = "round"; g.beginPath(); pts.slice(0, n).forEach((p, k) => (k ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1]))); g.stroke(); }
      for (const h of stops) { const [x, y] = this.spot(h.x, h.y); g.beginPath(); g.arc(x, y, 5, 0, 7); g.fillStyle = c.route; g.fill(); if (h.depth) { font(14, 640); const s = this.short(h.host), wide = g.measureText(s).width; text(s, x + 11, y + 13, c.ink); taken.push([x, y + 3, x + 14 + wide, y + 23]); } }
    }

    // a flag on each peak that matters: its score, and where it is
    this.flags = [];
    const order = [...this.peaks].filter((p) => !this.lit || this.lit.has(p.i.host) || p.i.id === this.sel).sort((a, b) => (b.i.id === this.sel) - (a.i.id === this.sel) || (b.i.id === this.over?.id) - (a.i.id === this.over?.id) || b.i.score - a.i.score);
    for (const p of order) {
      const i = p.i, big = i.id === this.sel || i.id === this.over?.id, [x, y] = this.spot(i.x, i.y, (p.h / 100) * TALL);
      if (chosen && !big) { this.flags.push({ x, y, i, r: 14 }); g.globalAlpha = 0.45; }
      const named = big || (!chosen && (i.score >= (this.w < 640 ? 60 : 40) || this.lit));
      if (!named) { g.save(); g.translate(x, y); g.rotate(Math.PI / 4); const s = i.score >= 60 ? 5 : 4; g.fillStyle = this.color(i.score); g.fillRect(-s, -s, 2 * s, 2 * s); g.lineWidth = 1.5; g.strokeStyle = c.bg; g.strokeRect(-s, -s, 2 * s, 2 * s); g.restore(); g.globalAlpha = 1; if (!chosen) this.flags.push({ x, y, i, r: 13 }); continue; }
      font(14, 620); const label = this.short(i.host), wide = g.measureText(label).width + 50;
      let box = null;
      for (const lift of [30, 56, 82, 14, -8]) { for (const left of [x - 16, x - wide + 16, x + 14]) { const b = [left, y - lift - 12, left + wide, y - lift + 12]; if (free(b)) { box = b; break; } } if (box) break; }
      if (!box) { g.fillStyle = this.color(i.score); g.beginPath(); g.arc(x, y, 4, 0, 7); g.fill(); this.flags.push({ x, y, i, r: 13 }); continue; }
      taken.push([box[0] - 3, box[1] - 3, box[2] + 3, box[3] + 3]);
      later.push(() => {
      g.lineWidth = 1.5; g.strokeStyle = this.color(i.score); g.beginPath(); g.moveTo(x, y); g.lineTo(Math.max(x, box[0]), Math.min(y, box[3])); g.stroke();
      g.fillStyle = c.panel; g.fillRect(box[0], box[1], wide, 24);
      g.fillStyle = this.color(i.score); g.fillRect(box[0], box[1], 32, 24);
      font(15, 720); g.fillStyle = !this.dark && i.score >= 35 && i.score < 60 ? c.ink : c.onhot; g.textAlign = "center"; g.fillText(i.score, box[0] + 16, box[1] + 13); g.textAlign = "left";
      font(14, 620); g.fillStyle = c.ink; g.fillText(label, box[0] + 40, box[1] + 13);
      if (i.isNew) { g.strokeStyle = c.route; g.lineWidth = 1.5; g.strokeRect(box[0] - 2, box[1] - 2, wide + 4, 28); }
      });
      this.flags.push({ x: (box[0] + box[2]) / 2, y: box[1] + 12, i, box }, { x, y, i, r: 14 });
    }
    for (const flag of later.reverse()) flag();

    // the middle, the rings, and what is under the pointer
    const root = this.hosts.find((h) => !h.depth), [rx, ry] = this.spot(root.x, root.y);
    font(15, 680); const name = root.host, nw = g.measureText(name).width, nb = [rx - nw / 2, ry + 12, rx + nw / 2, ry + 32];
    if (free(nb)) { taken.push(nb); text(name, nb[0], ry + 22, c.ink); }
    font(13, 520);
    RINGS.forEach((r, k) => { const a = -Math.PI / 2 - this.cam.yaw, [x, y] = this.spot(Math.cos(a) * r, Math.sin(a) * r, 0), s = `${k + 1}${k === 2 ? "+" : ""} step${k ? "s" : ""} away`, wide = g.measureText(s).width, b = [x - wide / 2, y - 20, x + wide / 2, y - 4]; if (free(b)) { taken.push(b); text(s, b[0], (b[1] + b[3]) / 2, c.soft); } });
    font(13, 500);
    const zoomed = this.cam.far < 2.4;
    for (const { x, y, h } of this.spots.sort((a, b) => a.h.depth - b.h.depth)) {
      const on = this.over?.host === h.host && !this.over.id;
      if (!h.depth || (!on && (!zoomed || chosen))) continue;
      const s = on ? h.host : this.short(h.host), wide = g.measureText(s).width, b = [x + 7, y - 8, x + 9 + wide, y + 8];
      if (on || free(b)) { taken.push(b); text(s, x + 8, y, on ? c.ink : c.soft); }
    }
  }

  find(x, y) {
    for (const f of this.flags || []) if (f.box && x > f.box[0] && x < f.box[2] && y > f.box[1] && y < f.box[3]) return { id: f.i.id, issue: f.i.issue_id, host: f.i.host };
    let best = null, near = 15;
    for (const f of this.flags || []) { const d = Math.hypot(x - f.x, y - f.y); if (!f.box && d < near) { near = d; best = { id: f.i.id, issue: f.i.issue_id, host: f.i.host }; } }
    if (!best) for (const s of this.spots || []) { const d = Math.hypot(x - s.x, y - s.y); if (d < near) { near = d; best = { host: s.h.host }; } }
    return best;
  }

  listen() {
    const el = this.top, down = new Map(); let moved = 0, gap = 0;
    const at = (e) => { const b = el.getBoundingClientRect(); return [e.clientX - b.left, e.clientY - b.top]; };
    const hover = (o) => { if (o?.id !== this.over?.id || o?.host !== this.over?.host) { this.over = o; el.style.cursor = o ? "pointer" : ""; this.wake(); } };
    el.onpointerdown = (e) => { el.setPointerCapture(e.pointerId); down.set(e.pointerId, at(e)); moved = 0; gap = 0; };
    el.onpointermove = (e) => {
      const p = at(e), was = down.get(e.pointerId);
      if (!was) return hover(this.find(...p));
      const dx = p[0] - was[0], dy = p[1] - was[1]; moved += Math.abs(dx) + Math.abs(dy); down.set(e.pointerId, p);
      if (down.size === 2) { const [a, b] = [...down.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]); if (gap) this.zoom(d / gap); gap = d; return; }
      if (moved < 5) return;
      if (e.shiftKey) { const k = this.cam.far / this.h * 0.75, { yaw } = this.cam; this.aim({ x: this.want.x - (dx * Math.cos(yaw) - dy * Math.sin(yaw)) * k, y: this.want.y + (dx * Math.sin(yaw) + dy * Math.cos(yaw)) * k }); }
      else this.aim({ yaw: this.want.yaw + dx * 0.006, pitch: Math.min(1.45, Math.max(0.22, this.want.pitch + dy * 0.005)) });
    };
    el.onpointerup = el.onpointercancel = (e) => { const p = at(e); down.delete(e.pointerId); if (moved < 5 && e.type === "pointerup") { const o = this.find(...p); o?.id ? this.onissue(o.issue) : o ? this.onhost(o.host) : this.onclear(); } };
    el.onpointerleave = () => hover(null);
    el.addEventListener("wheel", (e) => { e.preventDefault(); this.zoom(Math.exp(-e.deltaY * 0.0011)); }, { passive: false });
  }
}
