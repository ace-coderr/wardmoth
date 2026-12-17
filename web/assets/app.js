/* Wardmoth dashboard: shared helpers, nav status, moth field. Classic script, no build step. */
(function () {
  "use strict";
  const cfg = window.WARDMOTH || {};
  const loc = window.location;
  const isLocal = ["localhost", "127.0.0.1", "", "[::1]"].includes(loc.hostname);
  const API = (cfg.api !== undefined ? cfg.api : (isLocal ? "http://127.0.0.1:8000" : "")).replace(/\/$/, "");

  const SNAP = cfg.snapshot || null;          // a static copy of the data (GitHub Pages), never "live"
  const WM = (window.WM = { API, cfg, SNAP });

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

  /* ---------- snapshot: the same calls answered from exported files ---------- */
  const apiError = (status, message) => Object.assign(new Error(message), { status });
  async function snapshotFile(name) {
    let r;
    try { r = await fetch(SNAP + "/" + name, { cache: "no-cache" }); } catch (e) { throw apiError(0, "Could not read the snapshot."); }
    if (!r.ok) throw apiError(r.status, "Not in this snapshot.");
    return r.text();
  }
  const RAW = "~n" + Math.random().toString(36).slice(2) + ":";      // unguessable, so no data can pose as a number
  const toText = (o) => JSON.stringify(o, (k, v) => (typeof v === "bigint" ? RAW + v : v)).replace(new RegExp('"' + RAW + '(-?\\d+)"', "g"), "$1");
  async function fromSnapshot(path, p) {
    if (path === "/v1/network") return snapshotFile("network.json");
    if (path === "/v1/miners") return snapshotFile("miners.json");
    if (path === "/v1/replay") return snapshotFile("replay.json");
    if (path === "/v1/uptime") return snapshotFile("uptime.json");
    const round = path.match(/^\/v1\/rounds\/(\d+)$/);
    if (round) return snapshotFile("rounds/" + round[1] + ".json");
    if (path === "/v1/rounds") { const d = WM.parseBig(await snapshotFile("rounds.json")); d.rounds = d.rounds.slice(0, Number(p.limit || 50)); return toText(d); }
    if (path === "/v1/feed") {
      const d = WM.parseBig(await snapshotFile("feed.json"));
      d.items = d.items.filter((i) => (!p.source || (i.source === "synthetic") === (p.source === "synthetic")) && (!p.ecosystem || i.ecosystem === p.ecosystem) && (!Number(p.min_p) || (i.verdict.probability_malicious ?? -1) >= Number(p.min_p))).slice(0, Number(p.limit || 50));
      return toText(d);
    }
    if (path === "/v1/check") {
      const all = WM.parseBig(await snapshotFile("check.json"));
      const hit = p.version ? all[p.ecosystem + ":" + p.name + "@" + p.version] : Object.values(all).find((i) => i.ecosystem === p.ecosystem && i.name === p.name);
      return toText(hit || { known: false, ecosystem: p.ecosystem, name: p.name, version: p.version || null, queued: null, predictions: [], message: "not in this snapshot, which holds the most recent releases only; on-demand checks need the live API" });
    }
    if (path === "/v1/ledger" || path === "/v1/ledger/prediction") {
      const d = WM.parseBig(await snapshotFile("ledger.json"));
      if (path === "/v1/ledger") { d.entries = d.entries.filter((e) => e.seq >= Number(p.start || 0)).slice(0, Number(p.limit || 100)); return toText(d); }
      const e = d.entries.find((x) => x.kind === "prediction" && x.body.challenge_id === p.challenge_id && x.body.miner_hotkey === p.miner_hotkey);
      if (e) return toText(e);
    }
    throw apiError(404, "Not in this snapshot.");
  }

  /* ---------- API ---------- */
  WM.fetchText = async function (path, params, timeout = 20000) {
    if (SNAP) return fromSnapshot(path, params || {});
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
  WM.pbar = (p) => el("div", { class: "pbar" }, WM.meter(p), el("span", { class: "pv", style: p != null && p >= 0.5 ? "color:var(--alarm)" : p != null && p >= 0.02 ? "color:var(--amber-hot)" : "" }, WM.pct(p)));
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
  WM.synthBadge = () => el("span", { class: "badge synth", title: "A test package the validator built by mutating a real release. Its label was sealed in advance. It is not on any registry, and it is not a detection." }, "synthetic challenge");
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
  // strings are matched first and left alone: a miner's model name must not be able to look like a number
  WM.parseBig = (text) => JSON.parse(text.replace(/"(?:[^"\\]|\\.)*"|(?<![\d.eE+-])-?\d{16,}(?![\d.eE])/g, (m) => (m[0] === '"' ? m : '"' + RAW + m + '"')), (k, v) => (typeof v === "string" && v.startsWith(RAW) ? BigInt(v.slice(RAW.length)) : v));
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
    dataState(chip);
    if (chip && !SNAP) {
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

  /* ---------- where the numbers come from: live, or a snapshot and how old ---------- */
  const age = (ms) => { const m = Math.max(0, Math.round((Date.now() - ms) / 60000)); return m < 60 ? m + " min" : m < 2880 ? Math.round(m / 60) + " h" : Math.round(m / 1440) + " days"; };
  const utc = (ms) => new Date(ms).toISOString().slice(0, 16).replace("T", " ") + " UTC";
  // Gate status per miner, shared by the network and miner board pages. rows: [{uid, hotkey, gate}]
  WM.gateTable = function (g, rows) {
    const { el } = WM;
    const pr = g.projection;
    const days = (d) => (d == null ? (pr && !pr.opens ? "not at the current rate" : "no rate measured") : d === 0 ? "reached" : "about " + (d < 1 ? "1 day" : Math.ceil(d) + " days"));
    const small = (p) => (p == null ? "–" : p < 0.001 ? p.toExponential(1) : p.toFixed(3));
    const waiting = (n) => "waiting for positives: " + n + " of " + g.needed;
    const open = g.positives_seen >= g.needed;
    const state = el("p", { class: "mono", style: "margin-bottom:12px" }, el("span", { class: "badge " + (open ? "ok" : "amber") }, open ? "open" : "not open yet"), " " + (open ? "Enough malicious releases to judge a miner." : waiting(g.positives_seen) + "."));
    const when = g.evaluated_ns ? "Last evaluated " + WM.agoNs(g.evaluated_ns) + ", over " + WM.num(g.releases) + " releases from the last " + g.window_days + " days." : "Not evaluated yet.";
    const need = "To pass, a miner needs " + g.needed + " malicious releases it was asked about and a one-sided p-value of at most " + small(g.alpha_each) + " (" + WM.pct(g.alpha, 0) + " per " + g.window_days + " days, shared over " + g.hotkeys + " hotkeys and " + g.looks + " evaluations).";
    const day = (iso) => (iso ? new Date(iso + "T00:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" }) : null);
    const how = { a_plus_b: "every first release, including those published while it was stopped (up to 24 hours back), and updates to young unscoped packages", b_new_package_unscoped: "every first release and updates to young unscoped packages",
      a_catch_up: "every first release, including those published while it was stopped (up to 24 hours back), and a 5% sample of updates", now: "every first release and a 5% sample of updates" };
    let proj = null;
    if (pr) {
      const rows = (pr.rows || []).map((r) => el("tr", {}, el("td", { class: "n" }, Math.round(r.uptime * 100) + "%"), el("td", { class: "n" }, String(r.per_window)),
        el("td", { class: "n" }, r.days_to_open == null ? "not reached" : r.per_window >= g.needed ? "about " + Math.ceil(r.days_to_open) + " days" : "not reached"),
        el("td", { class: "n" }, r.days_to_open_in_a_wave == null ? (r.uptime >= 1 ? "–" : "more than 9 days") : "about " + r.days_to_open_in_a_wave + " days")));
      const mine = pr.per_window_at_uptime == null ? "" : ", and about " + pr.per_window_at_uptime + " for this one, which is up " + Math.round(pr.uptime * 100) + "% of the time";
      const closed = pr.opens ? "enough to open at this uptime" : "short of the " + g.needed + " the gate needs at this uptime, so it stays closed";
      const timing = pr.earliest_open_never_stopping
        ? (pr.before_checkpoint_2 ? "It could open before Checkpoint #2 closes on " + day(pr.checkpoint_2_ends) + ", only if a wave of malicious releases arrives." : "It will not open before Checkpoint #2 closes on " + day(pr.checkpoint_2_ends) + ": even a validator that never stops would first hold " + g.needed + " about " + day(pr.earliest_open_never_stopping) + " at the rate since " + pr.since + (pr.earliest_open_in_a_wave ? ", or about " + day(pr.earliest_open_in_a_wave) + " if a wave like the one before " + pr.wave_to + " arrived now" : "") + ".")
        : "It will not open before Checkpoint #2 closes on " + day(pr.checkpoint_2_ends) + ".";
      proj = el("div", { style: "margin-top:10px" },
        el("p", { class: "muted", style: "font-size:.82rem" }, "Projection, measured " + pr.measured.slice(0, 10) + " from public advisories (no package downloaded). This validator now challenges " + how[pr.option] + ". Since " + pr.since + " one that never stops would hold about " + pr.per_window_never_stopping + " distinct malicious releases per " + g.window_days + " days" + mine + ": " + closed + ". " + timing + " Nothing here lowers the " + g.needed + " or the p-value."),
        el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Uptime", "Distinct malicious per " + g.window_days + " days", "Days from the change until the gate opens, at that rate", "…if a wave arrives"].map((h, i) => el("th", { class: i ? "n" : "n" }, h)))), el("tbody", {}, rows))));
    }
    const tb = el("tbody");
    rows.forEach((m) => {
      const x = m.gate || { positives: 0, auc: null, p: null, passed: false, days_to_needed: g.days_to_needed_from_none };
      tb.append(el("tr", {}, el("td", { class: "mono" }, "uid " + m.uid), el("td", { class: "mono muted" }, WM.short(m.hotkey, 6, 4)),
        el("td", {}, x.passed ? el("span", { class: "badge ok" }, "passed") : el("span", { class: "badge" }, x.positives < g.needed ? waiting(x.positives) : "not passed")),
        el("td", { class: "n" }, x.auc == null ? "–" : x.auc.toFixed(3)), el("td", { class: "n" }, small(x.p)),
        el("td", { class: "muted" }, days(x.days_to_needed))));
    });
    const table = rows.length ? el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Miner", "Hotkey", "Gate", "AUC", "p-value", "Time until " + g.needed].map((h, i) => el("th", { class: i === 3 || i === 4 ? "n" : "" }, h)))), tb)) : WM.empty("No miners yet", "Miners appear here once they serve an endpoint.");
    return el("div", {}, state, table, el("p", { class: "muted", style: "margin-top:10px;font-size:.82rem" }, when + " " + need + " AUC is the chance that a malicious release was scored above a benign one that looks the same to the registry; 0.5 is guessing."), proj);
  };

  function dataState(chip) {
    const nav = WM.qs("header.nav");
    if (!nav) return;
    const bar = WM.el("div", { id: "data-state", class: "data-state", role: "status" });
    nav.after(bar);
    const show = (kind, text, short) => {
      bar.className = "data-state " + kind;
      bar.replaceChildren(WM.el("span", {}, WM.el("strong", {}, "For judges: "), text + " "), WM.el("a", { href: "start.html" }, "Start here"));
      if (chip && SNAP) { WM.qs(".dot", chip).className = "dot" + (kind === "off" ? " down" : ""); WM.qs(".lbl", chip).textContent = short; chip.title = text; }
    };
    WM.poll(async () => {
      try {
        if (SNAP) {
          const m = JSON.parse(await snapshotFile("meta.json"));
          const late = Date.now() - m.last_live_ms > 2 * 3600 * 1000;      // snapshots are hourly
          show(late ? "off" : "snap", (late ? "Offline. The machine running the subnet has not published for " + age(m.last_live_ms) + " (off or asleep). " : "Snapshot, not a live feed. ") + "Last live: " + utc(m.last_live_ms) + " (" + age(m.last_live_ms) + " ago).",
            (late ? "offline · " : "snapshot · ") + age(m.last_live_ms) + " old");
        } else {
          const n = await WM.api("/v1/network", {}, 8000);
          const seen = n.network && n.network.updated_ns ? n.network.updated_ns / 1e6 : null;
          if (seen && Date.now() - seen < 5 * 60000) show("live", "Live data from the running validator.", "live");
          else show("off", seen ? "The API answers, but the validator last reported " + age(seen) + " ago (" + utc(seen) + ")." : "The validator has not reported yet.", "stale");
        }
      } catch (e) { show("off", "Offline: no live API and no snapshot could be read.", "offline"); }
    }, 60000);
  }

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
