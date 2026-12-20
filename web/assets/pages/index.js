(function () {
  const { el, api } = WM;
  const byId = (id) => document.getElementById(id);
  const stillness = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const utc = (ms) => new Date(ms).toISOString().slice(0, 16).replace("T", " ") + " UTC";
  let loaded = false, verdicts = [], shown = 0, lastKey = "";

  function feedRow() {
    const i = verdicts[shown % verdicts.length];
    const p = i.verdict.probability_malicious;
    const box = byId("p-feed");
    const href = "check.html?" + new URLSearchParams({ ecosystem: i.ecosystem, name: i.name, version: i.version });
    const row = el("a", { class: "p-row" + (i.key !== lastKey ? " new" : ""), href },
      el("span", { class: "nm" }, i.name + "@" + i.version),
      p === null ? el("span", { class: "muted" }, "waiting") : el("span", { class: "mono", style: "font-weight:600;color:" + WM.verdictColor(p) }, WM.pct(p) + " malicious"),
      el("span", { class: "meta" }, WM.ecoBadge(i.ecosystem), i.source === "synthetic" ? WM.synthBadge() : null,
        el("span", {}, i.verdict.answers ? i.verdict.answers + " miners answered" : "asked, not answered yet"), el("span", {}, "seen " + WM.agoNs(i.first_seen_ns))));
    lastKey = i.key;
    box.replaceChildren(row);
  }

  function rounds(list) {
    const box = byId("p-rounds");
    if (!list.length) return box.replaceChildren(el("p", { class: "muted" }, "No round has closed yet."));
    box.replaceChildren(...list.slice(0, 2).map((r) => el("a", { class: "p-row", href: "miners.html" },
      el("span", {}, "Round " + r.round_id + " · " + (r.pool === "synthetic" ? "synthetic" : "real-world")),
      el("span", { class: "badge" + (r.final_ns ? " ok" : " amber") }, r.final_ns ? "settled" : "scored"),
      el("span", { class: "meta" }, el("span", {}, WM.num(r.n_releases ?? r.n_items) + " releases, " + WM.num(r.n_positives) + " malicious"), el("span", {}, "closed " + WM.agoNs(r.closed_ns))))));
  }

  function ledger(d) {
    const head = d.live_head || d.signed_head;
    const box = byId("p-ledger");
    if (!head) return box.replaceChildren(el("p", { class: "muted" }, "The ledger is empty."));
    box.replaceChildren(el("a", { class: "p-row", href: "ledger.html" },
      el("span", { class: "nm" }, head.hash),
      el("span", { class: "mono" }, "#" + WM.num(head.seq)),
      el("span", { class: "meta" }, el("span", {}, d.signed_head ? "signed by the validator at entry #" + WM.num(d.signed_head.seq) : "not signed yet"), el("span", {}, "verify in your browser"))));
  }

  const counted = (name, value) => {
    const node = document.querySelector('[data-stat="' + name + '"]');
    if (node.querySelector(".skel")) node.textContent = "0";
    WM.countUp(node, value);
  };

  async function load() {
    try {
      const [feed, r, ledgerText, net, miners, meta] = await Promise.all([
        api("/v1/feed", { limit: 40 }), api("/v1/rounds", { limit: 2 }), WM.fetchText("/v1/ledger", { start: 0, limit: 1 }),
        api("/v1/network"), api("/v1/miners"),
        WM.SNAP ? fetch(WM.SNAP + "/meta.json", { cache: "no-cache" }).then((x) => x.json()) : null]);
      const asOf = meta ? meta.last_live_ms : ((net.network || {}).updated_ns || 0) / 1e6;
      byId("stats").hidden = false;
      counted("releases", feed.totals.n || 0);
      counted("answers", net.counts.answers);
      counted("malicious", feed.totals.pos || 0);
      counted("rounds", net.counts.rounds);
      counted("miners", miners.miners.filter((m) => m.axon).length);
      byId("asof").textContent = (asOf ? "As of " + utc(asOf) + ". " : "") + WM.num(feed.totals.synthetic || 0) + " synthetic challenges, made by the validator, are counted separately.";
      byId("p-when").textContent = asOf ? "as of " + utc(asOf).slice(11) : "";

      const answered = feed.items.filter((i) => i.verdict.probability_malicious !== null).slice(0, 5);
      verdicts = answered.length ? answered : feed.items.slice(0, 1);
      if (verdicts.length) { if (!verdicts.some((i) => i.key === lastKey)) shown = 0; feedRow(); }
      else byId("p-feed").replaceChildren(el("p", { class: "muted" }, "The validator has not challenged a release yet."));
      rounds(r.rounds);
      ledger(WM.parseBig(ledgerText));

      const g = miners.gate;
      if (g) byId("faq-gate").textContent = g.positives_seen >= g.needed ? "There are enough now; a miner still has to pass the test itself." : "Right now there are " + g.positives_seen + " of " + g.needed + ".";
      if (!loaded) { const real = answered.filter((i) => i.source !== "synthetic"); phone(real.find((i) => i.ecosystem === "npm") || real[0] || verdicts[0]); }
      loaded = true;
    } catch (e) {
      if (loaded) return;                       // keep the last good numbers; the status line says the API is gone
      byId("stats").hidden = true;
      byId("asof").replaceChildren(WM.fail(e, load));
      for (const id of ["p-feed", "p-rounds", "p-ledger"]) byId(id).replaceChildren(el("p", { class: "muted" }, "Could not be read."));
      phone(null);
    }
  }

  // the phone shows the real Check page, loaded only when it comes near the screen
  let phoneSet = false;
  function phone(item) {
    if (phoneSet) return;
    phoneSet = true;
    const frame = byId("phone");
    const q = new URLSearchParams(item ? { embed: 1, ecosystem: item.ecosystem, name: item.name, version: item.version } : { embed: 1 });
    const show = () => (frame.src = "check.html?" + q);
    if (!("IntersectionObserver" in window)) return show();
    const io = new IntersectionObserver((es) => { if (es.some((x) => x.isIntersecting)) { io.disconnect(); show(); } }, { rootMargin: "300px" });
    io.observe(frame);
  }

  WM.poll(load, 15000);
  if (!stillness) setInterval(() => { if (!document.hidden && verdicts.length > 1 && !byId("p-feed").matches(":hover, :focus-within")) { shown++; feedRow(); } }, 5000);
})();
