(function () {
  const { el, api } = WM;
  function split(e, net, whyText) {
    const box = document.getElementById("split");
    if (!e) return box.replaceChildren(WM.empty("Not available", "This validator does not report it yet."));
    const parts = [["Paid for synthetic challenges", Number(e.synthetic), "var(--gold)", "at most " + WM.pct(Number(e.synthetic_cap), 0) + " for all miners"],
      ["Paid for real releases", Number(e.real), "var(--text)", "only to miners that pass the real-world gate"],
      ["Burned", Number(e.burned), "var(--muted)", "unearned: to the owner UID"]];
    const bar = el("div", { style: "display:flex;height:14px;border-radius:8px;overflow:hidden;background:var(--ink-700);margin-bottom:12px", role: "img", "aria-label": parts.map((p) => p[0] + " " + WM.pct(p[1], 1)).join(", ") },
      parts.map((p) => el("i", { style: "width:" + p[1] * 100 + "%;background:" + p[2] })));
    const cards = el("div", { class: "grid cols-3" }, parts.map((p) => el("div", { class: "card stat" }, el("div", { class: "num", style: "color:" + p[2] }, WM.pct(p[1], 1)), el("div", { class: "lbl" }, p[0]), el("div", { class: "muted", style: "font-size:.78rem;margin-top:6px" }, p[3]))));
    const owner = net && net.neurons.find((x) => x.uid === net.owner_uid);
    const next = e.next_real_round;
    const chain = owner && net.neurons.some((x) => x.incentive > 0) ? "The chain's last epoch gave the owner UID " + WM.pct(Number(owner.incentive), 1) + " of miner incentive; it follows the weights with a delay. " : "";
    const rounds = "Real-world rounds closed: " + e.real_rounds + ". The next needs " + next.needed + " malicious releases; " + next.malicious + " so far among " + WM.num(next.releases) + " matured ones.";
    const why = el("p", { id: "synthetic-why", role: "status", style: "margin-top:12px", hidden: "" });
    if (whyText) { why.textContent = whyText; why.hidden = false; }
    box.replaceChildren(bar, cards, why, el("p", { class: "muted", style: "margin-top:10px;font-size:.84rem" }, chain + rounds));
    document.getElementById("split-meta").textContent = "by the weight rule, from the current averages";
  }

  async function load() {
    const ids = ["neurons", "weights", "anchors", "params"].map((i) => document.getElementById(i));
    try {
      const n = await api("/v1/network");
      const net = n.network;
      let why = null;
      if (n.emission && !Number(n.emission.synthetic)) {
        try { why = WM.syntheticWhy((await api("/v1/miners")).miners, ((n.config || {}).params || {}).min_rounds || 3); } catch (e) { /* the split still shows without the reason */ }
      }
      split(n.emission, net, why);
      const serving = net ? net.neurons.filter((x) => x.uid !== net.owner_uid && x.axon && !(x.dividends > 0)) : [];
      document.getElementById("gate").replaceChildren(n.gate ? WM.gateTable(n.gate, serving.map((x) => ({ uid: x.uid, hotkey: x.hotkey, gate: n.gate.miners[x.hotkey] }))) : WM.empty("Not available", "This validator does not report it yet."));
      const st = document.getElementById("net-stats");
      WM.statCards(st, [["netuid", net ? net.netuid : (n.config || {}).netuid, true], ...(net ? [["block", net.block], ["neurons", net.neurons.length]] : []), ["miner answers", n.counts.answers || 0]]);
      document.getElementById("net-meta").textContent = net ? "tempo " + net.tempo + " · owner uid " + net.owner_uid : "";
      ids[0].replaceChildren();
      if (!net) ids[0].append(WM.empty("Metagraph not read yet", "The validator refreshes it every minute once running."));
      else {
        const tb = el("tbody");
        net.neurons.forEach((x) => tb.append(WM.flash(el("tr", {}, el("td", { class: "mono" }, x.uid), el("td", { class: "mono muted" }, WM.short(x.hotkey, 8, 6)), el("td", {}, x.uid === net.owner_uid ? el("span", { class: "badge amber" }, "owner") : x.dividends > 0 || (x.validator_permit && !x.axon) ? el("span", { class: "badge ok" }, "validator") : x.axon ? el("span", { class: "badge" }, "miner") : el("span", { class: "badge" }, "idle")), el("td", { class: "mono muted" }, x.axon || "–"), el("td", { class: "n" }, WM.num(x.stake, 2)), el("td", { class: "n" }, WM.pct(x.incentive, 1)), el("td", { class: "n" }, WM.pct(x.dividends, 1))), "neuron-" + x.uid, x.hotkey + x.incentive + x.dividends)));
        ids[0].append(el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["UID", "Hotkey", "Role", "Axon", "Stake (alpha)", "Incentive", "Dividends"].map((h, i) => el("th", { class: i > 3 ? "n" : "" }, h)))), tb)));
      }
      ids[1].replaceChildren();
      if (!n.weight_sets.length) ids[1].append(WM.empty("No weights yet", "The validator sets weights every few minutes once it is registered."));
      else n.weight_sets.slice(0, 8).forEach((w) => ids[1].append(el("div", { class: "card", style: "margin-bottom:10px" }, el("div", { class: "row spread" }, el("span", { class: w.ok ? "verify-ok mono" : /rate limit/.test(w.detail || "") ? "muted mono" : "verify-bad mono" }, w.ok ? "accepted" : /rate limit/.test(w.detail || "") ? "too soon after the last one" : "failed"), el("span", { class: "muted mono" }, WM.agoNs(w.at_ns))), el("div", { class: "mono", style: "margin-top:8px;font-size:.8rem;word-break:break-all" }, Object.entries(w.weights).map(([u, v]) => "uid " + u + ": " + (v * 100).toFixed(1) + "%").join(" · ")), w.detail ? el("div", { class: "muted", style: "font-size:.78rem;margin-top:6px" }, w.detail) : null)));
      ids[2].replaceChildren();
      if (!n.anchors.length) ids[2].append(WM.empty("No anchors yet", "The head is committed on chain about once an hour."));
      else n.anchors.slice(0, 8).forEach((a) => ids[2].append(el("div", { class: "card", style: "margin-bottom:10px" }, el("div", { class: "row spread" }, el("span", { class: a.ok ? "verify-ok mono" : "verify-bad mono" }, a.ok ? "committed on chain" : "failed"), el("span", { class: "muted mono" }, WM.agoNs(a.at_ns))), el("div", { class: "mono", style: "margin-top:8px;font-size:.78rem;word-break:break-all" }, "#" + a.seq + " " + a.hash), a.detail ? el("div", { class: "muted", style: "font-size:.78rem" }, a.detail) : null)));
      const cfg = n.config;
      ids[3].replaceChildren();
      if (cfg) { const dl = el("dl", { class: "kv" }); const p = cfg.params || {};
        [["Validator", cfg.validator], ["Provisional score", (cfg.maturity_s / 3600) + " h after publication"], ["Final settlement", cfg.final_s ? (cfg.final_s / 86400) + " days after publication" : "–"], ["Challenge window", cfg.window_s + " s"], ["Re-check stages", cfg.stages_s.map((s) => s / 60 + " min").join(", ")], ["Sampling", "all first releases + " + cfg.update_sample * 100 + "% of updates, max " + cfg.max_per_min + "/min"], ["Miss : false-alarm penalty", p.beta + " : 1"], ["Stage weights", (p.stage_weights || []).join(", ")], ["Abstain allowance", (p.abstain_cap * 100) + "% of a round"], ["Moving average", "α = " + p.ema_alpha], ["Rounds before earning", p.min_rounds], ["Synthetic challenges", cfg.synthetic && cfg.synthetic.per_hour ? cfg.synthetic.per_hour + " per hour; a round closes at " + cfg.synthetic.round_items + " with " + cfg.synthetic.round_positives + " malicious" : "off"], ...(p.synthetic_cap == null ? [] : [["Most that synthetic challenges can pay, all miners together", p.synthetic_cap * 100 + "% of miner emission, falling to " + p.synthetic_cap_proven * 100 + "% as real-world skill appears"], ["Real-world part", "the rest, only to miners that pass the gate, by their proper score; unclaimed is burned"], ["Real-world gate", p.gate_positives + " malicious releases in " + p.gate_window_days + " days and a rank test at " + p.gate_alpha * 100 + "% per window, shared over " + p.gate_hotkeys + " hotkeys and " + p.gate_looks + " evaluations"]]), ["Real-world round closes at", p.min_items + " challenges, " + p.min_positives + " malicious releases"]].forEach(([k, v]) => dl.append(el("dt", {}, k), el("dd", { class: "mono" }, String(v))));
        ids[3].append(el("div", { class: "card" }, dl)); }
    } catch (e) { ids.forEach((b, i) => b.replaceChildren(i === 0 ? WM.fail(e, load) : "")); }
  }
  const KIND = { "laptop asleep": "amber", "restart": "amber", "not recorded": "", "not started after a restart": "bad", "chain unreachable": "bad", "slow network": "amber" };
  const at = (ms) => new Date(Number(ms)).toISOString().slice(0, 16).replace("T", " ");
  const long = (s) => (s >= 3600 ? Math.floor(s / 3600) + " h " : "") + Math.round((s % 3600) / 60) + " min";
  const table = (heads, body) => el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, heads.map((h) => el("th", { class: h === "For" ? "n" : "" }, h)))), body));

  function chainState(u) {
    const box = document.getElementById("chain-state"), since = u.chain && u.chain.unreachable_since_ms;
    if (!since) return box.replaceChildren();
    box.replaceChildren(el("div", { class: "callout", role: "status", style: "border-color:var(--alarm)" },
      el("span", { class: "badge bad" }, "chain unreachable"), " since " + at(since) + " UTC. The validator keeps asking the miners it last saw and scoring their answers; weights and ledger commitments wait until the chain answers."));
  }

  function chainLog(u) {
    const box = document.getElementById("chain-outages"), list = (u.chain && u.chain.outages) || [];
    if (!list.length) return box.replaceChildren();
    const tb = el("tbody");
    list.slice().reverse().forEach((o) => tb.append(el("tr", {}, el("td", { class: "mono" }, at(o.from_ms)), el("td", { class: "mono" }, at(o.to_ms)), el("td", { class: "n" }, long(Number(o.seconds))))));
    box.replaceChildren(el("h3", { style: "margin:18px 0 8px" }, "Chain unreachable"), el("p", { class: "muted" }, "Stretches in which the laptop was awake and the testnet chain did not answer."), table(["From (UTC)", "Until (UTC)", "For"], tb));
  }

  function sockets(u) {
    const s = u.sockets, box = document.getElementById("sockets");
    if (!s) return box.replaceChildren();
    const sum = (o) => Object.values(o).reduce((a, b) => a + Number(b), 0);
    box.replaceChildren(el("p", { class: "muted", style: "margin-top:10px;font-size:.84rem" }, "Open sockets, counted every five minutes: " + WM.num(Number(s.latest.host_tcp) + Number(s.latest.host_udp)) + " on the laptop and " + sum(s.latest.services) + " in Wardmoth's three services at the last count; the most seen were " + WM.num(Number(s.most_host)) + " and " + Number(s.most_services) + ". Windows has " + WM.num(Number(s.ports)) + " outgoing ports."));
  }

  const ms = (v) => (v == null ? "failed" : WM.num(Number(v)) + " ms");

  function network(u) {
    const n = u.network, banner = document.getElementById("network-state"), box = document.getElementById("network-log");
    if (!n) return void (banner.replaceChildren(), box.replaceChildren());
    banner.replaceChildren(...(n.slow_since_ms ? [el("div", { class: "callout", role: "status", style: "border-color:var(--amber)" },
      el("span", { class: "badge amber" }, "slow network"), " since " + at(n.slow_since_ms) + " UTC. Name lookups or connections from the laptop are taking seconds, so feeds, downloads and chain calls lag.")] : []));
    const parts = [el("h3", { style: "margin:18px 0 8px" }, "Slow network"),
      el("p", { class: "muted" }, "Timed once a minute. The last, at " + at(n.latest.at_ms) + " UTC: name lookup " + ms(n.latest.dns_ms) + ", connection to the chain endpoint " + ms(n.latest.chain_ms) + ". Slow means a lookup of " + ms(n.slow_at.dns_ms) + " or more, or failed, or a connection of " + ms(n.slow_at.chain_ms) + " or more, " + Number(n.slow_at.samples) + " times in a row.")];
    if (n.slow.length) {
      const tb = el("tbody");
      n.slow.slice().reverse().forEach((o) => tb.append(el("tr", {}, el("td", { class: "mono" }, at(o.from_ms)), el("td", { class: "mono" }, at(o.to_ms)), el("td", { class: "n" }, long(Number(o.seconds))))));
      parts.push(table(["From (UTC)", "Until (UTC)", "For"], tb));
    } else parts.push(el("p", { class: "muted" }, "No slow stretch recorded."));
    box.replaceChildren(...parts);
  }

  const SOURCE = { npm_changes: "npm changes feed", npm_documents: "npm package documents", npm_tarballs: "npm package files", npm_documents_synthetic: "npm documents for synthetic sources", npm_tarballs_synthetic: "npm files for synthetic sources", osv_synthetic: "OSV for synthetic sources", npm_changes_synthetic: "npm changes feed for synthetic sources", pypi: "PyPI",
    osv: "OSV advisories", chain: "chain", miners: "miners (on this machine)", api_clients: "this site's visitors", other: "other" };
  function size(b) { b = Number(b) || 0; return b >= 1e9 ? (b / 1e9).toFixed(2) + " GB" : b >= 1e6 ? (b / 1e6).toFixed(1) + " MB" : b >= 1e3 ? (b / 1e3).toFixed(0) + " kB" : b + " B"; }

  // Data taken from the network, by source, against the day's budget.
  function usage(u) {
    const t = u.traffic, box = document.getElementById("data-use");
    if (!t) return void box.replaceChildren(el("p", { class: "muted" }, "No byte counts yet."));
    const used = Number(t.used_today_bytes) || 0, budget = Number(t.budget_bytes) || 0;
    const cls = t.status === "paused" ? "bad" : t.status === "saving" ? "amber" : "";
    const rows = Object.entries(t.today).sort((a, b) => (b[1].rx + b[1].tx) - (a[1].rx + a[1].tx));
    const tb = el("tbody");
    rows.forEach(([k, v]) => tb.append(el("tr", {}, el("td", {}, SOURCE[k] || k, v.local ? el("span", { class: "muted" }, " (not network)") : ""), el("td", { class: "n mono" }, size(v.rx)), el("td", { class: "n mono" }, size(v.tx)), el("td", { class: "n mono" }, String(v.requests)))));
    const counts = t.counts_today || {};
    const hours = t.hours.slice().reverse().slice(0, 24), hb = el("tbody");
    hours.forEach((h) => {
      const net = Object.entries(h.sources).filter(([k]) => k !== "miners" && k !== "api_clients").reduce((a, [, v]) => a + v.rx + v.tx, 0);
      hb.append(el("tr", {}, el("td", { class: "mono" }, h.at.replace("T", " ").slice(0, 13) + ":00"), el("td", { class: "n mono" }, size(net)), el("td", { class: "n mono" }, h.interface && (h.interface.rx + h.interface.tx) ? size(h.interface.rx + h.interface.tx) : "n/a")));
    });
    box.replaceChildren(
      el("p", {}, el("span", { class: "badge " + cls }, t.status === "paused" ? "paused for today" : t.status === "saving" ? "saving" : "within budget"),
        " " + size(used) + " of " + (budget ? size(budget) : "no limit") + " used on " + t.day + " (UTC). The last 24 whole hours: " + size(t.last_24h_bytes) + "."),
      el("p", { class: "muted" }, "Spending is paced over the day. Past that pace the validator stops fetching ordinary updates; at 85% of the budget it also stops following PyPI, which is only watched; at 100% it stops following the registries until midnight UTC, then starts again from near the head. New packages are always looked at while it is following. Documents fetched: " + (counts.docs_new_revision || 0) + " for new packages, " + (counts.docs_sampled || 0) + " sampled updates; " + (counts.npm_changes_seen || 0) + " changes seen; " + (counts.npm_changes_skipped || 0) + " skipped after a stop."),
      table(["Source today", "Received", "Sent", "Requests"], tb),
      el("h3", { style: "margin:18px 0 8px" }, "By hour"),
      el("p", { class: "muted" }, "Counted at the HTTP layer from the validator's own requests (headers and compressed bodies), and from the kernel for the chain connection. The machine column is every program on the laptop's network card, so it shows what the counts leave out."),
      table(["Hour (UTC)", "Counted", "Whole machine"], hb));
  }

  function days(u) {
    const box = document.getElementById("uptime-days");
    if (!box) return;
    if (!(u.days || []).length) return box.replaceChildren(WM.empty("No days yet", "The ledger has no entries."));
    const tb = el("tbody");
    u.days.slice().reverse().forEach((d) => {
      const cls = d.up_fraction >= 0.9 ? "ok" : d.up_fraction >= 0.5 ? "amber" : "bad";
      tb.append(el("tr", {}, el("td", { class: "mono" }, d.day + (d.partial ? " (part)" : "")),
        el("td", { class: "n" }, el("span", { class: "badge " + cls }, WM.pct(Number(d.up_fraction), 1))),
        el("td", { class: "n" }, d.down_seconds ? long(Number(d.down_seconds)) : "none"),
        el("td", {}, d.parts.map((p) => el("div", { style: "white-space:nowrap;margin-bottom:4px" }, el("span", { class: "badge " + (KIND[p.kind] || "") }, p.kind), el("span", { class: "muted mono", style: "font-size:.75rem" }, " " + long(Number(p.seconds))))))));
    });
    box.replaceChildren(table(["Day (UTC)", "Up", "Down", "Why"], tb));
  }

  async function uptime() {
    const box = document.getElementById("uptime");
    try {
      const u = await api("/v1/uptime");
      chainState(u);
      chainLog(u);
      network(u);
      usage(u);
      sockets(u);
      days(u);
      document.getElementById("uptime-meta").textContent = u.up_fraction == null ? "" : "up " + WM.pct(Number(u.up_fraction), 1) + " since " + at(u.since_ms) + " UTC";
      if (!u.gaps.length) return box.replaceChildren(WM.empty("No gaps", "Nothing has stopped since the ledger began."));
      const tb = el("tbody");
      u.gaps.slice().reverse().forEach((g) => tb.append(el("tr", {}, el("td", { class: "mono" }, at(g.from_ms)), el("td", { class: "mono" }, at(g.to_ms)), el("td", { class: "n" }, long(Number(g.seconds))),
        el("td", {}, (g.parts || []).map((p) => el("div", { style: "white-space:nowrap;margin-bottom:4px" }, el("span", { class: "badge " + (KIND[p.kind] || "") }, p.kind), el("span", { class: "muted mono", style: "font-size:.75rem" }, " " + long(Number(p.seconds)))))),
        el("td", { class: "muted" }, g.cause))));
      box.replaceChildren(table(["Down from (UTC)", "Back at (UTC)", "For", "What", "Cause"], tb));
    } catch (e) { box.replaceChildren(WM.fail(e, uptime)); }
  }
  WM.poll(uptime, 60000);
  ["neurons", "weights", "anchors", "params", "split", "gate"].forEach((i) => document.getElementById(i).append(WM.loading(2, 80)));
  WM.poll(load, 20000);
})();
