(function () {
  const { el, api } = WM;
  const ATTACKS = {
    "attack-spammer": ["Always flag", "Says every release is malicious. Looks vigilant; a proper score against the best constant guess makes it worse than nothing.", "spammer"],
    "attack-lazy": ["Always safe", "Says nothing is malicious and downloads nothing. A confident miss costs four times a confident false alarm.", "lazy"],
    "attack-leech": ["Copier (API leech)", "Answers a guess at first sight, then copies the honest miner's public answer at each re-check. The API withholds answers until the deadline, and originality credit spans every stage of a release.", "leech"],
    "attack-twin": ["Sybil twin", "A second hotkey running the honest model a beat later with a little noise. Near-duplicates earn no positive credit, so two keys do not earn twice.", "twin"],
    "attack-late": ["Late lookup", "Looks each release up in OSV, back-dates its claimed analysis time, and sometimes answers past the deadline. Answers committed after the label time score nothing, and the validator stamps arrival time itself.", "late"],
    "attack-diff": ["Diff attack", "Indexes registry releases, subtracts everything it has seen from a synthetic challenge and judges only what is left. Measured offline, it beats the honest detector about two to one on synthetic challenges. It detects nothing about real releases: the 30% cap and the real-world gate are what contain it.", "diff"],
    "attack-overfit": ["Generator overfit", "Knows the public mutation templates and matches their exact strings. It learns nothing about real malware. Private templates limit what it can win, and synthetic challenges can pay at most 30% of miner emission, all miners together.", "overfit"],
  };
  const honestName = (m) => /^wardmoth-(static|capability)/.test(m || "");
  const strategy = (m) => (m || "").split(":")[0];        // the twin appends the detector it copies
  const cards = document.getElementById("attack-cards");
  Object.entries(ATTACKS).forEach(([k, [t, d]]) => cards.append(el("div", { class: "card lift reveal" }, el("span", { class: "badge amber" }, k.replace("attack-", "")), el("h3", { style: "margin-top:10px" }, t), el("p", {}, d))));
  WM.observeReveal(cards);

  async function load() {
    const tbl = document.getElementById("attack-table"), sum = document.getElementById("attack-summary");
    try {
      const [miners, rounds] = await Promise.all([api("/v1/miners"), api("/v1/rounds", { limit: 1 })]);
      const live = miners.miners.filter((m) => m.axon && m.uid !== miners.owner_uid);
      const strat = (model) => (honestName(model) ? "honest (static analysis + model)" : strategy(model).replace("attack-", "") || "–");
      const rows = live.map((m) => ({ uid: m.uid, strategy: strat(m.model), weight: m.weight, rounds: m.rounds, incentive: m.incentive, eligible: m.eligible, answers: m.answers, failures: m.failures, skill: m.latest_round ? m.latest_round.skill : null, real: m.real, synthetic: m.synthetic }));
      document.getElementById("attack-meta").textContent = rounds.rounds.length ? "after round " + rounds.rounds[0].round_id : "no round closed yet";
      tbl.replaceChildren(); sum.replaceChildren();
      if (!rows.length) { tbl.append(WM.empty("No experiment data yet", "A round closes once enough releases are 12 hours old and three of them are labelled malicious. Run your own with <code>bash scripts/attack_experiment.sh start</code>.")); return; }
      rows.sort((a, b) => (b.incentive || 0) - (a.incentive || 0));
      const tb = el("tbody");
      rows.forEach((r) => tb.append(el("tr", {}, el("td", { class: "mono" }, "uid " + r.uid), el("td", {}, r.strategy || "–"), el("td", { class: "n" }, r.rounds ?? "–"), el("td", { class: "n" }, r.real ? WM.signed(r.real.ema) : "–"), el("td", { class: "n" }, r.synthetic ? WM.signed(r.synthetic.ema) : "–"), el("td", { class: "n" }, r.weight == null ? "–" : WM.pct(r.weight, 1)),
        el("td", {}, el("div", { class: "rank-bar" }, el("i", { style: "width:" + (r.incentive || 0) * 100 + "%" })), el("span", { class: "mono", style: "font-size:.78rem" }, WM.pct(r.incentive || 0, 1))), el("td", { class: "n" }, r.answers ?? "–"), el("td", { class: "n" }, r.failures ?? "–"))));
      tbl.append(el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Miner", "Strategy", "Rounds", "Real-world avg", "Synthetic avg", "Weight by rule", "Share of miner emission", "Answers", "Missed deadlines"].map((h, i) => el("th", { class: i === 1 || i === 6 ? "" : i ? "n" : "" }, h)))), tb)));
      sum.append(el("div", { class: "callout" }, "The rest of miner emission goes to the owner UID, which the chain burns. The diff attacker and the template matcher are not running here; they are measured offline, in ", el("a", { href: "https://github.com/ace-coderr/wardmoth/blob/main/docs/ATTACKS.md" }, "docs/ATTACKS.md"), "."));
    } catch (e) { tbl.replaceChildren(WM.fail(e, load)); }
  }
  document.getElementById("attack-table").append(WM.loading(3, 70));
  WM.poll(load, 30000);
})();
