(function () {
  const { el, api } = WM;
  const box = document.getElementById("board"), det = document.getElementById("detail"), detSec = document.getElementById("detail-sec");
  let data = null;

  function calibration(cal) {
    const W = 360, H = 220, pad = 30;
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Reliability diagram");
    const X = (v) => pad + v * (W - pad - 8), Y = (v) => H - pad - v * (H - pad - 10);
    let s = `<line x1="${X(0)}" y1="${Y(0)}" x2="${X(1)}" y2="${Y(1)}" stroke="#3a4260" stroke-dasharray="4 4"/><line x1="${X(0)}" y1="${Y(0)}" x2="${X(1)}" y2="${Y(0)}" stroke="#242a3d"/><line x1="${X(0)}" y1="${Y(0)}" x2="${X(0)}" y2="${Y(1)}" stroke="#242a3d"/>`;
    const pts = cal.filter((b) => b.n > 0);
    if (pts.length) s += `<polyline fill="none" stroke="#ffb43a" stroke-width="2" points="${pts.map((b) => X(b.mean_p) + "," + Y(b.freq)).join(" ")}"/>` + pts.map((b) => `<circle cx="${X(b.mean_p)}" cy="${Y(b.freq)}" r="${3 + Math.min(7, Math.log10(b.n + 1) * 2.5)}" fill="#ffd479" opacity=".85"><title>${b.n} answers, said ${(b.mean_p * 100).toFixed(1)}%, was malicious ${(b.freq * 100).toFixed(1)}%</title></circle>`).join("");
    s += `<text x="${W / 2}" y="${H - 6}" fill="#7f869b" font-size="10" text-anchor="middle" font-family="monospace">said (probability)</text><text x="10" y="${H / 2}" fill="#7f869b" font-size="10" transform="rotate(-90 10 ${H / 2})" text-anchor="middle" font-family="monospace">actually malicious</text>`;
    svg.innerHTML = s; return svg;
  }

  function show(m) {
    detSec.hidden = false; det.replaceChildren();
    document.getElementById("detail-title").textContent = "uid " + m.uid + " · " + WM.short(m.hotkey, 8, 6);
    const r = m.latest_real || m.latest_synthetic, f = m.latest_settled;
    const synth = !m.latest_real && !!m.latest_synthetic;
    if (!r) { det.append(WM.empty("No scored round yet", "This miner has answered " + m.answers + " challenges. Its first round is scored when enough releases have matured.")); return; }
    const kv = el("dl", { class: "kv" });
    [[synth ? "Skill (last synthetic round)" : "Skill (last real-world round, at 12 h)", WM.signed(r.skill)], ["Last synthetic round", m.latest_synthetic ? WM.signed(m.latest_synthetic.skill) : "none yet"], ["Last settled round", f ? "#" + f.round_id + ": " + WM.signed(f.provisional_skill) + " at 12 h, " + WM.signed(f.final_skill) + " at day 7" : "none yet (rounds settle at day 7)"], ["Average, real-world", m.real ? WM.signed(m.real.ema) + " over " + m.real.rounds : "no round yet"], ["Average, synthetic", m.synthetic ? WM.signed(m.synthetic.ema) + " over " + m.synthetic.rounds : "no round yet"], ["Share of miner emission by the rule", WM.pct(m.weight || 0, 1)], ["Rounds scored", m.rounds], ["Detector (latest round)", m.latest_round_detector || "not the reference detector"], ["Precision", r.precision == null ? "n/a" : WM.pct(r.precision)], ["Recall", r.recall == null ? "n/a" : WM.pct(r.recall)], ["False-alarm rate", r.false_positive_rate == null ? "n/a" : WM.pct(r.false_positive_rate, 2)], ["Originality", r.originality == null ? "n/a" : r.originality.toFixed(2)], ["Late answers ignored", r.late], ["Abstained / missing", r.abstained + " / " + r.missing], ["Charged abstentions", r.penalised_abstains], ["TP / FP / TN / FN", [r.tp, r.fp, r.tn, r.fn].join(" / ")]].forEach(([k, v]) => kv.append(el("dt", {}, k), el("dd", {}, String(v))));
    det.append(el("div", { class: "grid cols-2" }, el("div", { class: "card" }, el("h3", {}, synth ? "Latest round (synthetic challenges)" : "Latest round (real-world)"), kv), el("div", { class: "card" }, el("h3", {}, "Calibration"), el("p", { class: "muted", style: "font-size:.82rem" }, "Points on the dashed line mean the miner's stated probabilities match how often it was right."), calibration(r.calibration || []))));
    detSec.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function load() {
    try {
      data = await api("/v1/miners");
      const ms = data.miners.filter((m) => m.hotkey && m.uid !== data.owner_uid && (m.axon || m.answers));
      document.getElementById("board-meta").textContent = "block " + WM.num(data.block) + " · needs " + data.min_rounds + " rounds to earn";
      const stats = document.getElementById("boardstats"); stats.replaceChildren(
        el("div", { class: "card stat" }, el("div", { class: "num" }, String(ms.length)), el("div", { class: "lbl" }, "miners serving")),
        el("div", { class: "card stat" }, el("div", { class: "num" }, String(ms.filter((m) => m.eligible).length)), el("div", { class: "lbl" }, "earning weight")),
        el("div", { class: "card stat" }, el("div", { class: "num" }, data.latest_round_id ?? "–"), el("div", { class: "lbl" }, "latest round")));
      const serving = ms.filter((x) => x.axon && x.uid !== data.owner_uid && !(x.dividends > 0)).sort((a, b) => a.uid - b.uid);
      document.getElementById("gate").replaceChildren(data.gate ? WM.gateTable(data.gate, serving) : WM.empty("Not available", "This validator does not report it yet."));
      box.replaceChildren();
      if (!ms.length) { box.append(WM.empty("No miners yet", "Miners appear here once they register and serve an endpoint.")); return; }
      const syn = (m) => (m.synthetic ? m.synthetic.ema : -9);
      ms.sort((a, b) => (b.weight || 0) - (a.weight || 0) || syn(b) - syn(a) || b.answers - a.answers);
      const tb = el("tbody");
      ms.forEach((m, i) => {
        const r = m.latest_real || m.latest_synthetic, w = m.weight || 0;
        const tr = el("tr", { style: "cursor:pointer", tabindex: "0", onclick: () => show(m), onkeydown: (ev) => { if (ev.key === "Enter") show(m); } },
          el("td", { class: "mono" }, "#" + (i + 1)), el("td", { class: "mono" }, "uid " + m.uid), el("td", { class: "mono muted" }, WM.short(m.hotkey, 6, 4)), el("td", { class: "mono" }, (m.detector || "–") + (m.detector_real && m.detector_real !== m.detector ? " · real " + m.detector_real : "")),
          el("td", {}, el("div", { class: "rank-bar", title: "share of miner emission the weight rule gives" }, el("i", { style: "width:" + w * 100 + "%" })), el("span", { class: "mono", style: "font-size:.78rem" }, m.rounds ? WM.pct(w, 1) : "not scored")),
          el("td", { class: "n" }, m.real ? WM.signed(m.real.ema) : "–"), el("td", { class: "n" }, m.synthetic ? WM.signed(m.synthetic.ema) : "–"), el("td", { class: "n" }, m.latest_real ? WM.signed(m.latest_real.skill) : "–"), el("td", { class: "n" }, m.latest_settled ? WM.signed(m.latest_settled.provisional_skill) + " → " + WM.signed(m.latest_settled.final_skill) : "pending"),
          el("td", { class: "n" }, m.rounds), el("td", {}, m.eligible ? el("span", { class: "badge ok" }, "earning") : el("span", { class: "badge" }, m.rounds < data.min_rounds ? "probation" : "no skill")),
          el("td", { class: "n" }, r && r.precision != null ? WM.pct(r.precision, 0) : "–"), el("td", { class: "n" }, r && r.recall != null ? WM.pct(r.recall, 0) : "–"), el("td", { class: "n" }, r && r.false_positive_rate != null ? WM.pct(r.false_positive_rate, 1) : "–"),
          el("td", { class: "n" }, WM.num(m.incentive * 100, 1) + "%"), el("td", { class: "n" }, WM.num(m.answers)), el("td", { class: "n" }, m.mean_latency_ms ? Math.round(m.mean_latency_ms) + " ms" : "–"), el("td", { class: "n" }, m.failures));
        tb.append(tr);
      });
      box.append(el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Rank", "Miner", "Hotkey", "Detector", "Weight by rule", "Real-world avg", "Synthetic avg", "Provisional (12 h)", "Final (12 h → day 7)", "Rounds", "Status", "Precision", "Recall", "False alarms", "Incentive", "Answers", "Latency", "Missed"].map((h, i) => el("th", { class: i >= 5 && i !== 10 ? "n" : "" }, h)))), tb)));
      box.append(el("p", { class: "muted", style: "margin-top:12px;font-size:.82rem" }, "Select a row for calibration and the last round in detail. Real-world and synthetic-challenge rounds are scored and averaged separately and pay from separate parts. Synthetic challenges can pay at most 30% of miner emission, all miners together. The rest goes only to miners that pass the real-world gate below, and whatever nobody earns is burned. Precision, recall and calibration below are from the latest real-world round, or the synthetic one while no real-world round has closed, and the table's columns for them follow the same rule. Provisional is the latest real-world round's score 12 hours after publication; it can be wrong, because some advisories arrive later. Final shows the latest settled round, before and after the day-7 correction. Precision, recall and false alarms are provisional. Incentive is the share of miner emission the chain assigned in the last epoch. Detector is the version of the reference analyser behind a miner's newest synthetic-challenge answer, read from the model tag it signs; where registry releases are read by another version it is named too. Other strategies show a dash."));
    } catch (e) { box.replaceChildren(WM.fail(e, load)); }
  }
  box.append(WM.loading(5));
  WM.poll(load, 20000);
})();
