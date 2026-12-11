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
  function kind(e) { const k = e.kind; return el("span", { class: "badge " + (k === "label" ? (e.body.label ? "bad" : "ok") : k === "prediction" ? "amber" : "") }, k); }
  function summary(e) {
    const b = e.body;
    if (e.kind === "challenge") return b.challenge.release.ecosystem + ":" + b.challenge.release.name + "@" + b.challenge.release.version + " · stage " + b.challenge.stage + " · asked " + (b.asked || []).length;
    if (e.kind === "prediction") return "uid-hotkey " + WM.short(b.miner_hotkey, 6, 4) + " said " + (b.abstain ? "abstain" : (Number(b.p_ppm) / 1e4).toFixed(2) + "%") + " (" + b.model + ")";
    return b.key + " → " + (b.label ? "malicious" : "benign") + (b.sources ? " · " + b.sources.join(", ") : "");
  }
  function renderHead(d) {
    headBox.replaceChildren();
    const h = d.signed_head, lh = d.live_head;
    const dl = el("dl", { class: "kv" });
    dl.append(el("dt", {}, "Entries so far"), el("dd", {}, lh ? WM.num(lh.seq + 1) : "0"), el("dt", {}, "Live head"), el("dd", { class: "mono" }, lh ? lh.hash : "–"), el("dt", {}, "Signed head"), el("dd", { class: "mono" }, h ? "#" + h.seq + " " + h.hash : "none yet"), el("dt", {}, "Validator"), el("dd", { class: "mono" }, h ? h.validator : "–"), el("dt", {}, "Signature"), el("dd", { class: "mono" }, h ? WM.short(h.signature, 14, 10) : "–"), el("dt", {}, "Message signed"), el("dd", { class: "mono" }, d.head_message ? d.head_message.replace(/\n/g, " ⏎ ") : "–"));
    const an = el("div", {});
    if (d.anchors && d.anchors.length) { an.append(el("h3", { style: "margin-top:20px" }, "On-chain anchors"), ...d.anchors.slice(0, 5).map((a) => el("div", { class: "ev" }, el("b", {}, a.ok ? "anchored" : "failed"), el("span", { class: "mono" }, "#" + a.seq + " " + WM.short(a.hash, 12, 8)), el("span", { class: "muted mono", style: "margin-left:auto" }, WM.agoNs(a.at_ns))))); }
    headBox.append(el("div", { class: "card" }, el("h3", {}, "Chain head"), dl, an));
  }
  function renderEntries(rows) {
    entriesBox.replaceChildren();
    if (!rows.length) { entriesBox.append(WM.empty("No entries here", "The ledger is empty from this position. Try an earlier start.")); return; }
    const tb = el("tbody");
    rows.forEach((e) => tb.append(el("tr", { id: "e" + e.seq }, el("td", { class: "mono" }, "#" + e.seq), el("td", {}, kind(e)), el("td", { class: "mono muted" }, WM.agoNs(e.ts_ns)), el("td", { style: "max-width:520px;word-break:break-word" }, summary(e)), el("td", { class: "mono muted" }, WM.short(e.hash, 8, 6)))));
    entriesBox.append(el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Seq", "Kind", "When", "What", "Hash"].map((h) => el("th", {}, h)))), tb)));
    if (q.get("seq")) { const t = document.getElementById("e" + q.get("seq")); if (t) { t.style.background = "rgba(255,180,58,.14)"; t.scrollIntoView({ block: "center" }); } }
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
    verdict.replaceChildren(el("div", { class: "callout", style: "border-color:" + (bad ? "var(--alarm)" : "var(--mint)") }, el("b", { class: bad ? "verify-bad" : "verify-ok" }, bad ? "Chain broken: " : "Verified: "), bad || cache.length + " entries recomputed in your browser; every hash matches and every entry links to the one before it. Signatures use sr25519; check those with the MCP tool verify_commitment or scripts/verify_ledger.py."));
  }
  document.getElementById("load").addEventListener("click", load);
  document.getElementById("verify").addEventListener("click", verify);
  headBox.append(WM.loading(1, 180)); load();
})();
