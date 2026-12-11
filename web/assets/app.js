/* Wardmoth dashboard: shared helpers, nav status, moth field. Classic script, no build step. */
(function () {
  "use strict";
  const cfg = window.WARDMOTH || {};
  const loc = window.location;
  const isLocal = ["localhost", "127.0.0.1", "", "[::1]"].includes(loc.hostname);
  const API = (cfg.api !== undefined ? cfg.api : (isLocal ? "http://127.0.0.1:8000" : "")).replace(/\/$/, "");

  const WM = (window.WM = { API, cfg });

  /* ---------- tiny DOM helper ---------- */
  WM.el = function (tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "html") n.innerHTML = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return n;
  };
  const el = WM.el;
  WM.esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  WM.qs = (s, r) => (r || document).querySelector(s);

  /* ---------- API ---------- */
  WM.fetchText = async function (path, params, timeout = 20000) {
    const url = new URL(API + path, loc.href);
    for (const [k, v] of Object.entries(params || {})) if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, v);
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), timeout);
    try {
      const r = await fetch(url, { signal: ctl.signal, headers: { accept: "application/json" } });
      const text = await r.text();
      if (!r.ok) {
        let d = text;
        try { d = JSON.parse(text).detail || text; } catch (e) { /* keep raw */ }
        const err = new Error(typeof d === "string" ? d : JSON.stringify(d));
        err.status = r.status;
        throw err;
      }
      return text;
    } catch (e) {
      if (e.name === "AbortError") { const err = new Error("The API did not answer in time."); err.status = 0; throw err; }
      if (e.status === undefined) { const err = new Error("Cannot reach the Wardmoth API" + (API ? " at " + API : "") + "."); err.status = 0; throw err; }
      throw e;
    } finally { clearTimeout(t); }
  };
  WM.api = async (path, params, timeout) => JSON.parse(await WM.fetchText(path, params, timeout));

  /* ---------- formatting ---------- */
  WM.pct = (p, d = 1) => (p === null || p === undefined ? "n/a" : p < 0.001 && p > 0 ? "<0.1%" : (p * 100).toFixed(p >= 0.995 ? 0 : d) + "%");
  WM.short = (s, a = 6, b = 5) => (!s ? "" : s.length <= a + b + 1 ? s : s.slice(0, a) + "…" + s.slice(-b));
  WM.nsToDate = (ns) => new Date(Number(BigInt(ns) / 1000000n));
  WM.ago = function (ms) {
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.round(s / 60) + "m ago";
    if (s < 86400) return Math.round(s / 3600) + "h ago";
    return Math.round(s / 86400) + "d ago";
  };
  WM.agoNs = (ns) => WM.ago(Number(BigInt(ns) / 1000000n));
  WM.num = (n, d = 0) => (n === null || n === undefined ? "n/a" : Number(n).toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: d }));
  WM.signed = (n, d = 3) => (n === null || n === undefined ? "n/a" : (n >= 0 ? "+" : "") + Number(n).toFixed(d));

  /* ---------- reusable view pieces ---------- */
  const MOTH_SVG = '<img class="moth-ico" src="favicon.svg" alt="">';
  WM.loading = (n = 4, h = 62) => el("div", { "aria-busy": "true", "aria-label": "Loading" }, Array.from({ length: n }, () => el("div", { class: "skel line", style: "height:" + h + "px" })));
  WM.empty = (title, body) => el("div", { class: "state", role: "status", html: MOTH_SVG + "<h3>" + WM.esc(title) + "</h3><p>" + body + "</p>" });
  WM.fail = function (err, retry) {
    const box = el("div", { class: "state error", role: "alert", html: MOTH_SVG + "<h3>Could not load this</h3><p>" + WM.esc(err.message || err) + "</p>" });
    if (retry) box.append(el("button", { class: "btn", onclick: retry }, "Try again"));
    return box;
  };
  WM.meter = function (p) {
    const fill = el("i");
    const m = el("div", { class: "meter", role: "meter", "aria-valuemin": "0", "aria-valuemax": "1", "aria-valuenow": p == null ? "" : String(p) }, fill);
    requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = p == null ? "0%" : Math.max(2, p * 100) + "%"; fill.style.backgroundSize = "220px 100%"; }));
    return m;
  };
  WM.pbar = (p) => el("div", { class: "pbar" }, WM.meter(p), el("span", { class: "pv", style: p != null && p >= 0.8 ? "color:var(--alarm)" : p != null && p >= 0.4 ? "color:var(--amber-hot)" : "" }, WM.pct(p)));
  WM.ecoBadge = (e) => el("span", { class: "badge " + (e === "npm" ? "npm" : "pypi") }, e);
  WM.countUp = function (node, to, dec = 0) {
    const from = Number(node.dataset.v || 0);
    node.dataset.v = to;
    if (matchMedia("(prefers-reduced-motion: reduce)").matches || from === to) { node.textContent = WM.num(to, dec); return; }
    const t0 = performance.now();
    (function tick(t) {
      const k = Math.min(1, (t - t0) / 900);
      node.textContent = WM.num(from + (to - from) * (1 - Math.pow(1 - k, 3)), dec);
      if (k < 1) requestAnimationFrame(tick);
    })(t0);
  };
  WM.copyable = function (text) {
    const btn = el("button", { class: "btn copy", onclick: () => { navigator.clipboard.writeText(text).then(() => { btn.textContent = "copied"; setTimeout(() => (btn.textContent = "copy"), 1400); }); } }, "copy");
    return el("pre", {}, btn, el("code", {}, text));
  };
  WM.poll = function (fn, ms) {
    let timer = null, stopped = false;
    const run = async () => { if (stopped) return; try { await fn(); } finally { if (!stopped && !document.hidden) timer = setTimeout(run, ms); } };
    document.addEventListener("visibilitychange", () => { if (!document.hidden && !timer && !stopped) run(); else if (document.hidden) { clearTimeout(timer); timer = null; } });
    run();
    return () => { stopped = true; clearTimeout(timer); };
  };

  /* ---------- big-integer safe JSON (ledger nanosecond stamps exceed 2^53) ---------- */
  WM.parseBig = (text) => JSON.parse(text.replace(/([:\[,]\s*)(-?\d{16,})(?=\s*[,}\]])/g, '$1"__big:$2"'), (k, v) => (typeof v === "string" && v.startsWith("__big:") ? BigInt(v.slice(6)) : v));
  WM.canonical = function canon(v) {
    if (v === null) return "null";
    if (typeof v === "bigint") return v.toString();
    if (typeof v === "number") { if (!Number.isInteger(v)) throw new Error("float in canonical JSON"); return String(v); }
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "string") return JSON.stringify(v);
    if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
    const keys = Object.keys(v).sort((a, b) => { const A = Array.from(a), B = Array.from(b); for (let i = 0; i < Math.min(A.length, B.length); i++) { const d = A[i].codePointAt(0) - B[i].codePointAt(0); if (d) return d; } return A.length - B.length; });
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  };
  WM.sha256 = async function (s) {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
    return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
  };
  WM.entryHash = (e) => WM.sha256(WM.canonical({ seq: e.seq, kind: e.kind, ts_ns: e.ts_ns, prev: e.prev, body: e.body }));

  const io = "IntersectionObserver" in window ? new IntersectionObserver((es) => es.forEach((x) => { if (x.isIntersecting) { x.target.classList.add("in"); io.unobserve(x.target); } }), { threshold: 0.08 }) : null;
  WM.observeReveal = (root) => (root || document).querySelectorAll(".reveal:not(.in)").forEach((n) => (io ? io.observe(n) : n.classList.add("in")));

  /* ---------- nav: mobile toggle, active page, network chip ---------- */
  document.addEventListener("DOMContentLoaded", () => {
    const burger = WM.qs(".burger"), links = WM.qs(".links");
    if (burger) burger.addEventListener("click", () => { const o = links.classList.toggle("open"); burger.setAttribute("aria-expanded", o); });
    const here = (loc.pathname.split("/").pop() || "index.html").replace(/\.html$/, "") || "index";
    document.querySelectorAll(".links a").forEach((a) => { if ((a.getAttribute("href") || "").replace(/\.html$/, "") === here || (here === "index" && a.getAttribute("href") === "index.html")) a.setAttribute("aria-current", "page"); });
    document.addEventListener("pointermove", (e) => {
      const c = e.target.closest && e.target.closest(".card");
      if (c) { const r = c.getBoundingClientRect(); c.style.setProperty("--mx", e.clientX - r.left + "px"); c.style.setProperty("--my", e.clientY - r.top + "px"); }
    }, { passive: true });
    WM.observeReveal();
    const chip = WM.qs("#net-chip");
    if (chip) {
      const dot = WM.qs(".dot", chip), label = WM.qs(".lbl", chip);
      WM.poll(async () => {
        try {
          const n = await WM.api("/v1/network", {}, 8000);
          dot.className = "dot live";
          const id = n.network && n.network.netuid !== undefined ? n.network.netuid : (n.config || {}).netuid;
          label.textContent = "netuid " + (id ?? "?") + (n.network ? " · block " + WM.num(n.network.block) : "");
        } catch (e) { dot.className = "dot down"; label.textContent = "API offline"; }
      }, 30000);
    }
    startMoths();
  });

  /* ---------- the moth field: a lamp, and things that cannot leave it alone ---------- */
  function startMoths() {
    const cv = document.getElementById("moths");
    if (!cv) return;
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const ctx = cv.getContext("2d");
    let W = 0, H = 0, dpr = 1, lamp = { x: 0, y: 0 }, moths = [];
    const mouse = { x: -999, y: -999 };
    let flare = 0;
    const rnd = (a, b) => a + Math.random() * (b - a);
    function resize() {
      dpr = Math.min(2, window.devicePixelRatio || 1);
      W = cv.clientWidth; H = cv.clientHeight;
      cv.width = W * dpr; cv.height = H * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      lamp = { x: W * (W > 800 ? 0.8 : 0.5), y: Math.min(H * 0.24, 230) };
      const n = Math.max(14, Math.min(54, Math.round(W / 26)));
      while (moths.length < n) moths.push(spawn());
      moths.length = n;
    }
    function spawn() {
      const a = rnd(0, Math.PI * 2), r = rnd(80, Math.max(W, H) * 0.7);
      return { x: lamp.x + Math.cos(a) * r, y: lamp.y + Math.sin(a) * r, vx: rnd(-1, 1), vy: rnd(-1, 1), ph: rnd(0, 6.28), s: rnd(5, 11), orbit: rnd(50, 240), dir: Math.random() < 0.5 ? -1 : 1, wob: rnd(0.4, 1.3), hot: 0 };
    }
    addEventListener("resize", resize);
    addEventListener("pointermove", (e) => { mouse.x = e.clientX; mouse.y = e.clientY; }, { passive: true });
    addEventListener("wm:alert", () => { flare = 1; });
    resize();
    let t0 = performance.now();
    function frame(now) {
      const dt = Math.min(0.05, (now - t0) / 1000); t0 = now;
      const t = now / 1000;
      ctx.clearRect(0, 0, W, H);
      const flick = 0.86 + 0.09 * Math.sin(t * 3.1) + 0.05 * Math.sin(t * 7.7 + 1) + 0.03 * Math.sin(t * 19);
      const R = (190 + 40 * flare) * flick;
      for (const [rad, a] of [[R * 3.2, 0.07], [R * 1.7, 0.12], [R * 0.8, 0.22], [R * 0.28, 0.65]]) {
        const g = ctx.createRadialGradient(lamp.x, lamp.y, 0, lamp.x, lamp.y, rad);
        g.addColorStop(0, `rgba(255,200,110,${a * flick})`); g.addColorStop(1, "rgba(255,150,40,0)");
        ctx.fillStyle = g; ctx.beginPath(); ctx.arc(lamp.x, lamp.y, rad, 0, 6.2832); ctx.fill();
      }
      ctx.fillStyle = `rgba(255,236,190,${0.9 * flick})`; ctx.beginPath(); ctx.arc(lamp.x, lamp.y, 5.5, 0, 6.2832); ctx.fill();
      flare = Math.max(0, flare - dt * 0.7);
      for (const m of moths) {
        const dx = lamp.x - m.x, dy = lamp.y - m.y, d = Math.hypot(dx, dy) || 1;
        // pull toward an orbit ring around the lamp, swirl along it, and wander
        const pull = (d - m.orbit) * 0.9, sw = 70 * m.dir;
        let ax = (dx / d) * pull + (-dy / d) * sw + Math.sin(t * m.wob + m.ph) * 60;
        let ay = (dy / d) * pull + (dx / d) * sw + Math.cos(t * m.wob * 1.3 + m.ph) * 60;
        const mx = m.x - mouse.x, my = m.y - mouse.y, md = Math.hypot(mx, my);
        if (md < 150) { const f = (150 - md) / 150; ax += (mx / md) * f * 900; ay += (my / md) * f * 900; }
        if (!reduce) { m.vx = (m.vx + ax * dt) * 0.965; m.vy = (m.vy + ay * dt) * 0.965; }
        const sp = Math.hypot(m.vx, m.vy), cap = 130;
        if (sp > cap) { m.vx *= cap / sp; m.vy *= cap / sp; }
        if (!reduce) { m.x += m.vx * dt; m.y += m.vy * dt; }
        m.hot = Math.max(m.hot - dt, 0);
        if (flare > 0.9) m.hot = 1;
        const near = Math.max(0, 1 - d / 420);
        const ang = Math.atan2(m.vy, m.vx) + Math.PI / 2;
        const flap = reduce ? 0.6 : 0.35 + 0.65 * Math.abs(Math.sin(t * (14 + m.s) + m.ph));
        const alpha = 0.28 + near * 0.6 + m.hot * 0.3;
        ctx.save(); ctx.translate(m.x, m.y); ctx.rotate(ang);
        const s = m.s * (0.8 + near * 0.5);
        ctx.fillStyle = `rgba(255,${200 - Math.round(m.hot * 80)},${120 - Math.round(m.hot * 60)},${alpha})`;
        for (const side of [-1, 1]) {
          ctx.beginPath(); ctx.moveTo(0, -s * 0.3);
          ctx.quadraticCurveTo(side * s * 1.9 * flap, -s * 1.1, side * s * 1.5 * flap, s * 0.35);
          ctx.quadraticCurveTo(side * s * 0.6 * flap, s * 0.8, 0, s * 0.4); ctx.fill();
        }
        ctx.fillStyle = `rgba(40,26,10,${0.55 + near * 0.3})`; ctx.beginPath(); ctx.ellipse(0, 0, s * 0.2, s * 0.7, 0, 0, 6.2832); ctx.fill();
        ctx.restore();
      }
      if (!reduce || flare > 0) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
    if (reduce) { setTimeout(() => frame(performance.now()), 0); }
  }
})();
