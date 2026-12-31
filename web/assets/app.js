/* Wardmoth dashboard: shared helpers, navbar, glossary, data status. Classic script, no build step. */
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
  WM.empty = (title, body) => el("div", { class: "state", role: "status", html: MOTH_SVG + "<h2 class=\"h3\">" + WM.esc(title) + "</h2><p>" + body + "</p>" });
  WM.fail = function (err, retry) {
    const box = el("div", { class: "state error", role: "alert", html: MOTH_SVG + "<h2 class=\"h3\">Could not load this</h2><p>" + WM.esc(err.message || err) + "</p>" });
    if (retry) box.append(el("button", { class: "btn", onclick: retry }, "Try again"));
    return box;
  };
  // red means malicious, green means safe; anything between is neutral
  WM.verdictColor = (p) => (p == null ? "" : p >= 0.5 ? "var(--bad)" : p < 0.02 ? "var(--good)" : "var(--dim)");
  /* Why the synthetic part of miner emission is at 0%, from each miner's scored rounds and average; null if nothing explains it. */
  WM.syntheticWhy = function (miners, minRounds) {
    const synthetic = miners.filter((m) => m.synthetic && m.synthetic.rounds > 0);
    const ready = synthetic.filter((m) => m.synthetic.rounds + (m.real ? m.real.rounds : 0) >= minRounds);
    const lead = "Synthetic pay is 0% right now because ";
    if (!synthetic.length) return lead + "no synthetic round has closed yet, and it starts once a miner has " + minRounds + " scored rounds and a synthetic average above zero.";
    if (!ready.length) return lead + "no miner has " + minRounds + " scored rounds yet, and it starts once one does and its synthetic average is above zero.";
    if (ready.some((m) => m.synthetic.ema > 0)) return null;
    return lead + "no miner\u2019s moving average over its synthetic rounds is above zero, which is what the best single constant guess would score, and it returns to a miner as soon as a newly closed round lifts that miner\u2019s average above zero.";
  };
  WM.meter = function (p) {
    const fill = el("i", { class: p == null ? "" : p >= 0.5 ? "hi" : p < 0.02 ? "lo" : "" });
    const m = el("div", { class: "meter", role: "meter", "aria-label": "Probability malicious", "aria-valuemin": "0", "aria-valuemax": "1", "aria-valuenow": p == null ? "0" : String(p) }, fill);
    requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = p == null ? "0%" : Math.max(2, p * 100) + "%"; }));
    return m;
  };
  WM.pbar = (p) => el("div", { class: "pbar" }, WM.meter(p), el("span", { class: "pv", style: "color:" + WM.verdictColor(p) }, WM.pct(p)));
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
  // flash the rows whose value changed since the last refresh
  const last = new Map();
  WM.flash = function (row, key, value) {
    if (last.has(key) && last.get(key) !== value) row.classList.add("flash");
    last.set(key, value);
    return row;
  };
  // a row of big numerals that count up, and count again when they change
  WM.statCards = function (box, items) {
    if (box.children.length !== items.length || !box.querySelector("[data-stat]"))
      box.replaceChildren(...items.map(([label]) => el("div", { class: "card stat" }, el("div", { class: "num", "data-stat": label }, "0"), el("div", { class: "lbl" }, label))));
    items.forEach(([, value, plain], i) => {
      const num = box.children[i].firstChild;
      if (plain) num.textContent = String(value); else WM.countUp(num, Number(value));
    });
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

  const io = "IntersectionObserver" in window ? new IntersectionObserver((es) => es.filter((x) => x.isIntersecting).forEach((x, i) => { x.target.style.setProperty("--d", Math.min(i, 5) * 0.06 + "s"); x.target.classList.add("in"); io.unobserve(x.target); }), { threshold: 0, rootMargin: "0px 0px -24px 0px" }) : null;
  WM.observeReveal = (root) => (root || document).querySelectorAll(".reveal:not(.in)").forEach((n) => (io ? io.observe(n) : n.classList.add("in")));

  /* ---------- words that need explaining, explained where they appear ---------- */
  WM.GLOSSARY = {
    subnet: "A Bittensor market for one kind of work. Miners do the work, validators score it, and the chain pays by the scores.",
    tao: "Bittensor's token. Wardmoth runs on the test network, where TAO is free and has no value.",
    miner: "A program that answers the validator's questions. Here: how likely is this release to be malicious?",
    validator: "The program that asks miners, records their answers, scores them once the truth is known and sets their weights on chain.",
    gate: "The test a miner must pass before real-world scores pay it: ranking malicious releases above benign ones better than chance, on at least 20 malicious releases.",
    burn: "Miner emission that nobody has earned is given to the subnet owner's UID, which the chain burns, instead of going to whoever happens to lead.",
    provisional: "The first label, 12 hours after publication. It can still change.",
    settlement: "The final label, 7 days after publication. Scores are corrected to it.",
  };
  function glossary() {
    let open = null, n = 0;
    const close = () => { if (!open) return; open.tip.remove(); open.btn.removeAttribute("aria-describedby"); open = null; };
    const show = (btn) => {
      const text = WM.GLOSSARY[btn.dataset.term];
      if (!text || (open && open.btn === btn)) return;
      close();
      const tip = el("span", { class: "tip", role: "tooltip", id: "tip-" + ++n }, text);
      document.body.append(tip);
      const r = btn.getBoundingClientRect(), w = tip.offsetWidth, h = tip.offsetHeight;
      tip.style.left = scrollX + Math.max(8, Math.min(r.left, document.documentElement.clientWidth - w - 8)) + "px";
      tip.style.top = scrollY + (r.bottom + h + 10 > innerHeight && r.top > h + 10 ? r.top - h - 8 : r.bottom + 8) + "px";
      btn.setAttribute("aria-describedby", tip.id);
      open = { btn, tip };
    };
    const term = (e) => e.target.closest && e.target.closest(".term[data-term]");
    document.addEventListener("click", (e) => { const t = term(e); if (t) show(t); else close(); });
    document.addEventListener("focusin", (e) => { const t = term(e); if (t) show(t); else close(); });
    document.addEventListener("pointerover", (e) => { const t = term(e); if (t && e.pointerType === "mouse") show(t); });
    document.addEventListener("pointerout", (e) => { const t = term(e); if (t && e.pointerType === "mouse" && document.activeElement !== t) close(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });
  }

  /* ---------- navbar: menus, mobile panel, copy buttons ---------- */
  function navbar() {
    const burger = WM.qs(".burger"), links = WM.qs(".links"), menus = [...document.querySelectorAll(".menu-btn")];
    const shut = (except) => menus.forEach((b) => { if (b !== except) b.setAttribute("aria-expanded", "false"); });
    const mobile = (open) => { links.classList.toggle("open", open); burger.setAttribute("aria-expanded", String(open)); document.body.style.overflow = open ? "hidden" : ""; if (!open) shut(); };
    menus.forEach((b) => b.addEventListener("click", () => { const open = b.getAttribute("aria-expanded") !== "true"; shut(b); b.setAttribute("aria-expanded", String(open)); }));
    if (burger) burger.addEventListener("click", () => mobile(!links.classList.contains("open")));
    document.addEventListener("click", (e) => { if (!e.target.closest(".menu")) shut(); });
    document.addEventListener("focusin", (e) => { if (!e.target.closest(".menu")) shut(); });
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      const b = menus.find((x) => x.getAttribute("aria-expanded") === "true");
      if (b) { shut(); b.focus(); } else if (links.classList.contains("open")) { mobile(false); burger.focus(); }
    });
    matchMedia("(min-width: 901px)").addEventListener("change", (e) => { if (e.matches) mobile(false); });
  }
  WM.copyButtons = (root) => (root || document).querySelectorAll("pre[data-copy]").forEach((pre) => {
    const text = pre.textContent.trim();
    const btn = el("button", { class: "btn copy", type: "button", onclick: () => navigator.clipboard.writeText(text).then(() => { btn.textContent = "copied"; setTimeout(() => (btn.textContent = "copy"), 1400); }) }, "copy");
    pre.removeAttribute("data-copy");
    pre.prepend(btn);
  });

  document.addEventListener("DOMContentLoaded", () => {
    navbar();
    glossary();
    WM.copyButtons();
    WM.observeReveal();
    dataState();
    addEventListener("wm:alert", () => document.querySelectorAll(".sig").forEach((s) => { s.classList.remove("flare"); void s.getBoundingClientRect(); s.classList.add("flare"); }));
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
      const past = pr.checkpoint_2_ends && Date.now() > Date.parse(pr.checkpoint_2_ends + "T23:59:59Z");
      const timing = past
        ? "This projection was made before Checkpoint #2 closed on " + day(pr.checkpoint_2_ends) + (pr.earliest_open_never_stopping ? "; it put the earliest date a validator that never stops could hold " + g.needed + " at " + day(pr.earliest_open_never_stopping) : "") + "."
        : pr.earliest_open_never_stopping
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

  function dataState() {
    const nav = WM.qs("header.nav");
    if (!nav) return;
    const bar = WM.el("div", { class: "data-state", role: "status" }, WM.el("span", { class: "dot" }), WM.el("span", {}, "Checking where this data comes from…"));
    nav.after(bar);
    const show = (kind, text, block) => {
      bar.className = "data-state " + kind;
      bar.replaceChildren(WM.el("span", { class: "dot", "aria-hidden": "true" }), WM.el("span", {}, text + (block ? " Chain block " + WM.num(block) + "." : "")),
        WM.el("span", {}, WM.el("a", { href: "start.html" }, "For judges: start here")));
    };
    WM.poll(async () => {
      try {
        if (SNAP) {
          const m = JSON.parse(await snapshotFile("meta.json"));
          const late = Date.now() - m.last_live_ms > 2 * 3600 * 1000;      // snapshots are hourly
          show(late ? "off" : "snap", (late ? "Offline. The machine running the subnet has not published for " + age(m.last_live_ms) + " (off or asleep). " : "Snapshot, not a live feed. ") + "Last live: " + utc(m.last_live_ms) + " (" + age(m.last_live_ms) + " ago).", m.block);
        } else {
          const n = await WM.api("/v1/network", {}, 8000);
          const seen = n.network && n.network.updated_ns ? n.network.updated_ns / 1e6 : null;
          const block = n.network && n.network.block;
          if (seen && Date.now() - seen < 5 * 60000) show("live", "Live data from the running validator.", block);
          else show("off", seen ? "The API answers, but the validator last reported " + age(seen) + " ago (" + utc(seen) + ")." : "The validator has not reported yet.", block);
        }
      } catch (e) { show("off", "Offline: no live API and no snapshot could be read."); }
    }, 60000);
  }
})();
