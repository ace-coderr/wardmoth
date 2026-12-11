(function () {
  const { el, api } = WM;
  const box = document.getElementById("sets");
  function resultsTable(res) {
    const tb = el("tbody");
    res.strategies.forEach((s) => tb.append(el("tr", {}, el("td", {}, s.name, s.note ? el("div", { class: "muted", style: "font-size:.75rem" }, s.note) : null),
      el("td", { class: "n" }, WM.signed(s.skill)), el("td", { class: "n" }, s.roc_auc == null ? "–" : s.roc_auc.toFixed(3)),
      el("td", { class: "n" }, s.precision == null ? "–" : WM.pct(s.precision, 0)), el("td", { class: "n" }, s.recall == null ? "–" : WM.pct(s.recall, 0)),
      el("td", { class: "n" }, s.false_positive_rate == null ? "–" : WM.pct(s.false_positive_rate, 1)), el("td", { class: "n" }, s.live_weight))));
    return el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Strategy", "Skill vs base rate", "ROC AUC", "Precision", "Recall", "False alarms", "Live emission weight"].map((h, i) => el("th", { class: i ? "n" : "" }, h)))), tb));
  }
  async function load() {
    try {
      const d = await api("/v1/replay");
      box.replaceChildren();
      if (!d.sets.length) { box.append(WM.empty("No replay set sealed yet", "Run <code>python scripts/build_replay_bittensor.py</code> to seal one.")); return; }
      d.sets.forEach((s) => {
        const items = s.items.slice().sort((a, b) => a.name.localeCompare(b.name));
        const tb = el("tbody");
        const revealed = s.results && s.results.labels;
        items.forEach((it) => { const k = it.ecosystem + ":" + it.name + "@" + it.version; const lab = revealed ? s.results.labels[k] : null;
          tb.append(el("tr", {}, el("td", {}, WM.ecoBadge(it.ecosystem)), el("td", { class: "mono" }, it.name), el("td", { class: "mono muted" }, it.version), el("td", {}, lab == null ? el("span", { class: "badge" }, "sealed") : lab.label ? el("span", { class: "badge bad" }, "malicious " + (lab.sources || []).join(", ")) : el("span", { class: "badge ok" }, "benign")))); });
        box.append(el("div", { class: "card reveal", style: "margin-bottom:24px" },
          el("div", { class: "row spread" }, el("h2", { style: "margin:0" }, s.set_id), el("span", { class: "badge amber" }, s.mode || "replay")),
          el("dl", { class: "kv", style: "margin:14px 0" }, el("dt", {}, "Items"), el("dd", {}, String(s.count)), el("dt", {}, "Commitment"), el("dd", { class: "mono" }, s.commitment), el("dt", {}, "Answer key"), el("dd", {}, revealed ? "revealed (salt + labels checked against the commitment)" : "sealed")),
          s.results ? el("div", {}, el("h3", {}, "Benchmark results"), resultsTable(s.results), el("p", { class: "muted", style: "font-size:.82rem;margin-top:10px" }, s.results.note || "")) : el("p", { class: "muted" }, "No benchmark has been run on this set yet."),
          el("details", { style: "margin-top:16px" }, el("summary", { style: "cursor:pointer;color:var(--amber-hot)" }, "Show all " + s.count + " releases"), el("div", { class: "tbl-wrap", style: "margin-top:12px;max-height:420px;overflow:auto" }, el("table", {}, el("thead", {}, el("tr", {}, ["Ecosystem", "Name", "Version", "Label"].map((h) => el("th", {}, h)))), tb)))));
      });
      WM.observeReveal(box);
    } catch (e) { box.replaceChildren(WM.fail(e, load)); }
  }
  box.append(WM.loading(2, 180)); load();
})();
