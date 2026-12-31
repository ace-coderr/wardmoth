(function () {
  const { el } = WM;
  const entriesBox = document.getElementById("entries"), headBox = document.getElementById("head"), verdict = document.getElementById("verdict");
  let cache = [], liveHead = null;
  const startIn = document.getElementById("start");
  const q = new URLSearchParams(location.search);
  if (q.get("seq")) startIn.value = Math.max(0, Number(q.get("seq")) - 3);

  async function fetchRange() {
    let start = startIn.value === "" ? null : Number(startIn.value);
    const first = await WM.parseBig(await WM.fetchText("/v1/ledger", { start: start ?? 0, limit: 1 }));
    liveHead = first;
    if (start === null) { start = Math.max(0, (first.live_head ? first.live_head.seq : 0) - 59); startIn.value = start; }
    const d = WM.parseBig(await WM.fetchText("/v1/ledger", { start, limit: 60 }));
    return d;
  }
  function kind(e) { const k = e.kind; return el("span", { class: "badge " + (k === "commit" ? "synth" : k === "label" || k === "final_label" || k === "reveal" ? (Number(e.body.label) ? "bad" : "ok") : k === "prediction" ? "amber" : "") }, k.replace("_", " ")); }
  const skill = (ppm) => WM.signed(Number(ppm) / 1e6);
  function summary(e) {
    const b = e.body;
    if (e.kind === "challenge") return b.challenge.release.ecosystem + ":" + b.challenge.release.name + "@" + b.challenge.release.version + " · stage " + b.challenge.stage + " · asked " + (b.asked || []).length;
    if (e.kind === "prediction") return "uid-hotkey " + WM.short(b.miner_hotkey, 6, 4) + " said " + (b.abstain ? "abstain" : (Number(b.p_ppm) / 1e4).toFixed(2) + "%") + " (" + b.model + ")";
    if (e.kind === "round") return "round " + b.round_id + (b.pool === "synthetic" ? " synthetic · " : " provisional · ") + b.n_positives + " malicious of " + b.n_releases + " releases · " + Object.entries(b.miners).map(([m, v]) => WM.short(m, 4, 3) + " " + skill(v.score_ppm)).join(" · ");
    if (e.kind === "commit") return "synthetic challenge " + b.key + " · label sealed: " + WM.short(b.commitment, 12, 8);
    if (e.kind === "reveal") return "synthetic challenge " + b.key + " → " + (Number(b.label) ? "malicious" : "benign") + " (revealed; template " + b.template + ")";
    if (e.kind === "gate") return "real-world gate: " + b.releases + " releases, " + b.positives.length + " malicious · " + Object.values(b.miners).filter((v) => v.passed).length + " of " + Object.keys(b.miners).length + " miners pass";
    if (e.kind === "excluded") return b.key + " not scored: " + b.reason;
    if (e.kind === "void") return "challenge " + WM.short(b.challenge_id, 8, 6) + " not scored for anyone: " + b.reason;
    if (e.kind === "settlement") return "round " + b.round_id + " final · " + b.changed_labels + (Number(b.changed_labels) === 1 ? " label" : " labels") + " changed · " + Object.entries(b.miners).map(([m, v]) => WM.short(m, 4, 3) + " " + skill(v.provisional_ppm) + " → " + skill(v.final_ppm)).join(" · ");
    if (e.kind === "final_label") return b.key + " → " + (Number(b.label) ? "malicious" : "benign") + " at day 7 (was " + (Number(b.provisional_label) ? "malicious" : "benign") + " at 12 h) · " + b.sources.join(", ");
    return b.key + " → " + (Number(b.label) ? "malicious" : "benign") + " (provisional)" + (b.sources ? " · " + b.sources.join(", ") : "");
  }
  function renderHead(d) {
    headBox.replaceChildren();
    const h = d.signed_head, lh = d.live_head;
    const dl = el("dl", { class: "kv" });
    dl.append(el("dt", {}, "Entries so far"), el("dd", {}, lh ? WM.num(lh.seq + 1) : "0"), el("dt", {}, "Live head"), el("dd", { class: "mono" }, lh ? lh.hash : "–"), el("dt", {}, "Signed head"), el("dd", { class: "mono" }, h ? "#" + h.seq + " " + h.hash : "none yet"), el("dt", {}, "Validator"), el("dd", { class: "mono" }, h ? h.validator : "–"), el("dt", {}, "Signature"), el("dd", { class: "mono" }, h ? WM.short(h.signature, 14, 10) : "–"), el("dt", {}, "Message signed"), el("dd", { class: "mono" }, d.head_message ? d.head_message.replace(/\n/g, " ⏎ ") : "–"));
    const an = el("div", {});
    if (d.anchors && d.anchors.length) { an.append(el("h3", { style: "margin-top:20px" }, "On-chain anchors"), ...d.anchors.slice(0, 5).map((a) => el("div", { class: "ev" }, el("b", {}, a.ok ? "anchored" : "failed"), el("span", { class: "mono" }, "#" + a.seq + " " + WM.short(a.hash, 12, 8)), el("span", { class: "muted mono", style: "margin-left:auto" }, WM.agoNs(a.at_ns))))); }
    headBox.append(el("div", { class: "card" }, el("h2", { class: "h3" }, "Chain head"), dl, an));
  }
  function renderEntries(rows) {
    entriesBox.replaceChildren();
    if (!rows.length) { entriesBox.append(WM.empty("No entries here", "The ledger is empty from this position. Try an earlier start.")); return; }
    const tb = el("tbody");
    rows.forEach((e) => tb.append(el("tr", { id: "e" + e.seq }, el("td", { class: "mono" }, "#" + e.seq), el("td", {}, kind(e)), el("td", { class: "mono muted" }, WM.agoNs(e.ts_ns)), el("td", { style: "max-width:520px;word-break:break-word" }, summary(e)), el("td", { class: "mono muted" }, WM.short(e.hash, 8, 6)))));
    entriesBox.append(el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Seq", "Kind", "When", "What", "Hash"].map((h) => el("th", {}, h)))), tb)));
    if (q.get("seq")) { const t = document.getElementById("e" + q.get("seq")); if (t) { t.style.background = "rgba(212,165,72,.18)"; t.scrollIntoView({ block: "center" }); } }
  }
  async function loadRounds() {
    const box = document.getElementById("rounds");
    try {
      const d = await WM.api("/v1/rounds", { limit: 8 });
      box.replaceChildren();
      if (!d.rounds.length) { box.append(WM.empty("No round closed yet", "The first provisional round closes once enough releases are 12 hours old and three of them are labelled malicious.")); return; }
      d.rounds.forEach((r) => {
        const final = r.status === "final", synthetic = r.pool === "synthetic";
        const tb = el("tbody");
        r.miners.forEach((m) => {
          const p = m.provisional_skill, f = m.final_skill;
          tb.append(el("tr", {}, el("td", { class: "mono" }, m.uid == null ? "–" : "uid " + m.uid), el("td", { class: "mono muted" }, WM.short(m.hotkey, 6, 4)),
            el("td", { class: "n" }, p == null ? "–" : WM.signed(p)), el("td", { class: "n" }, synthetic ? "" : final && f != null ? WM.signed(f) : "pending"), el("td", { class: "n" }, synthetic ? "" : final && f != null && p != null ? WM.signed(f - p) : "–")));
        });
        const when = synthetic ? r.n_positives + " malicious and " + (r.n_releases - r.n_positives) + " benign variants; labels were committed before each challenge and revealed after its deadline" : final ? r.final_changed + (r.final_changed === 1 ? " label" : " labels") + " changed at day 7; " + r.final_n_positives + " malicious releases (was " + r.n_positives + ")" : r.n_positives + " malicious releases so far" + (r.final_due_ns ? "; settles " + new Date(r.final_due_ns / 1e6).toLocaleDateString() : "");
        box.append(el("div", { class: "card reveal", style: "margin-bottom:12px" }, el("div", { class: "row spread" }, el("h3", {}, "Round " + r.round_id + " · " + r.n_releases + (synthetic ? " synthetic challenges" : " real-world releases")), synthetic ? WM.synthBadge() : el("span", { class: "badge " + (final ? "ok" : "amber") }, r.status), r.detector ? el("span", { class: "badge" }, "detector " + r.detector) : "", r.generator ? el("span", { class: "badge" }, r.generator + " bases") : ""), el("p", { class: "muted mono", style: "font-size:.78rem" }, when),
          el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Miner", "Hotkey", synthetic ? "Score (sealed labels)" : "Provisional (12 h)", synthetic ? "" : "Final (day 7)", synthetic ? "" : "Change"].map((h, i) => el("th", { class: i > 1 ? "n" : "" }, h)))), tb))));
      });
      WM.observeReveal(box);
    } catch (e) { box.replaceChildren(WM.fail(e, loadRounds)); }
  }
  async function load() {
    entriesBox.replaceChildren(WM.loading(5, 48)); verdict.replaceChildren();
    try { const d = await fetchRange(); cache = d.entries; renderHead(d); renderEntries(cache); }
    catch (e) { entriesBox.replaceChildren(WM.fail(e, load)); }
  }
  async function verify() {
    if (!cache.length) return;
    verdict.replaceChildren(el("div", { class: "callout" }, "Recomputing " + cache.length + " hashes with SHA-256 in this tab…"));
    let bad = null;
    for (let i = 0; i < cache.length; i++) {
      const e = cache[i];
      const h = await WM.entryHash(e);
      if (h !== e.hash) { bad = "entry #" + e.seq + " does not match its recorded hash"; break; }
      if (i > 0 && cache[i - 1].hash !== e.prev) { bad = "entry #" + e.seq + " does not link to #" + cache[i - 1].seq; break; }
      if (i > 0 && cache[i - 1].seq + 1 !== e.seq) { bad = "gap before entry #" + e.seq; break; }
    }
    verdict.replaceChildren(el("div", { class: "callout", style: "border-color:" + (bad ? "var(--alarm)" : "var(--mint)") }, el("b", { class: bad ? "verify-bad" : "verify-ok" }, bad ? "Chain broken: " : "Verified: "), bad || cache.length + " entries recomputed in your browser; every hash matches and every entry links to the one before it. Signatures use sr25519; check those with the MCP tool verify_commitment."));
  }
  document.getElementById("load").addEventListener("click", load);
  document.getElementById("verify").addEventListener("click", verify);
  headBox.append(WM.loading(1, 180)); load(); loadRounds();
})();
