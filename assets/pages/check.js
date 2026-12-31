(function () {
  const { el, api } = WM;
  const out = document.getElementById("out"), form = document.getElementById("form"), go = document.getElementById("go");
  let stopPoll = null;

  function evidenceBlock(preds) {
    const rows = [];
    preds.filter((p) => !p.abstain).forEach((p) => p.evidence.slice(0, 6).forEach((e) => rows.push({ p, e })));
    if (!rows.length) return el("p", { class: "muted" }, "Miners attached no evidence to their answers.");
    const box = el("div");
    rows.slice(0, 18).forEach(({ p, e }) => box.append(el("div", { class: "ev" }, el("b", {}, e.signal), el("span", {}, e.detail || ""), el("span", { class: "muted mono", style: "margin-left:auto;white-space:nowrap" }, "uid " + p.uid))));
    return box;
  }

  function render(r) {
    out.replaceChildren();
    const v = r.verdict || {};
    const p = v.probability_malicious;
    const head = el("div", { class: "card reveal" },
      el("div", { class: "row spread" },
        el("div", {}, el("div", { class: "row" }, WM.ecoBadge(r.ecosystem), r.source === "synthetic" ? WM.synthBadge() : null, r.source === "synthetic" ? el("span", { class: "badge" }, r.label === 1 ? "sealed label: malicious" : r.label === 0 ? "sealed label: benign" : "label still sealed") : r.label === 1 ? el("span", { class: "badge bad" }, "confirmed malicious") : r.label === 0 ? el("span", { class: "badge ok" }, r.label_stage === "final" ? "no advisory after 7 days" : "no advisory yet (12 h, provisional)") : el("span", { class: "badge" }, "label pending"), r.first_publish ? el("span", { class: "badge amber" }, "first release of this name") : null, r.ecosystem === "PyPI" ? el("span", { class: "badge" }, "monitored, not scored") : null),
          el("h2", { style: "margin:.5em 0 0;word-break:break-all;font-family:var(--mono);font-size:1.25rem" }, r.name + "@" + r.version)),
        el("div", { style: "min-width:260px" }, el("div", { class: "muted mono", style: "font-size:.7rem;letter-spacing:.14em" }, "PROBABILITY MALICIOUS"), el("div", { class: "stat" }, el("div", { class: "num", style: p >= 0.5 ? "color:var(--alarm)" : "" }, WM.pct(p))), WM.meter(p))),
      el("p", { class: "muted", style: "margin:14px 0 0;font-size:.85rem" }, v.method ? "Combined by: " + v.method + " · " + v.answers + " miners answered at stage " + v.stage : "No miner has answered yet."));
    out.append(head);
    if (r.source === "synthetic") out.append(el("div", { class: "callout", style: "margin-top:14px" }, "This is a synthetic challenge: a real release the validator renamed and mutated, with every script disabled. It is not on any registry, and the result says nothing about any published package."));
    const preds = r.predictions || [];
    if (preds.length) {
      const tb = el("tbody");
      preds.forEach((x) => tb.append(el("tr", {},
        el("td", { class: "mono" }, "uid " + x.uid), el("td", { class: "mono muted" }, WM.short(x.miner_hotkey, 6, 4)),
        el("td", {}, x.model || ""), el("td", { class: "n" }, "stage " + x.stage),
        el("td", {}, x.abstain ? el("span", { class: "muted" }, "abstained") : WM.pbar(x.probability_malicious)),
        el("td", { class: "n mono" }, x.latency_ms + " ms"),
        el("td", { class: "mono" }, el("a", { href: "ledger.html?seq=" + x.ledger_seq }, "#" + x.ledger_seq)))));
      out.append(el("div", { class: "sec reveal" }, el("div", { class: "sec-head" }, el("h2", {}, "Every miner's answer")),
        el("div", { class: "tbl-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, ["Miner", "Hotkey", "Model", "Stage", "Probability", "Latency", "Ledger"].map((h, i) => el("th", { class: i === 3 || i === 5 ? "n" : "" }, h)))), tb))));
      out.append(el("div", { class: "sec reveal" }, el("div", { class: "sec-head" }, el("h2", {}, "Evidence")), el("div", { class: "card" }, evidenceBlock(preds))));
    }
    const meta = r.metadata || {};
    const facts = [];
    const inst = meta.install_scripts && Object.keys(meta.install_scripts);
    if (inst && inst.length) facts.push(["Install scripts", inst.join(", ")]);
    if (meta.description) facts.push(["Description", meta.description]);
    if (meta.repository) facts.push(["Repository", meta.repository]);
    if (meta.version_count || meta.release_count) facts.push(["Releases so far", meta.version_count || meta.release_count]);
    if (meta.has_provenance !== undefined) facts.push(["Provenance attestation", meta.has_provenance ? "yes" : "no"]);
    if (meta.maintainers) facts.push(["Maintainers", meta.maintainers.join(", ")]);
    if (facts.length || (r.challenges || []).length) {
      const dl = el("dl", { class: "kv" }); facts.forEach(([k, val]) => dl.append(el("dt", {}, k), el("dd", {}, String(val))));
      const tl = el("div", { class: "timeline" });
      (r.challenges || []).forEach((c) => tl.append(el("div", { class: "t" }, el("b", { class: "mono", style: "font-size:.8rem" }, "stage " + c.stage), el("div", { class: "muted", style: "font-size:.82rem" }, "asked " + c.miners + " miners, " + c.answers + " answered · " + WM.agoNs(c.issued_ns) + " · ledger #" + c.ledger_seq))));
      out.append(el("div", { class: "grid cols-2 sec reveal" }, el("div", { class: "card" }, el("h2", { class: "h3" }, "Registry facts"), facts.length ? dl : el("p", { class: "muted" }, "No registry metadata recorded.")), el("div", { class: "card" }, el("h2", { class: "h3" }, "Challenge timeline"), tl)));
    }
    WM.observeReveal(out);
  }

  async function ask(submit) {
    const q = { ecosystem: form.ecosystem.value, name: form.name.value.trim(), version: form.version.value.trim() || undefined, submit: submit ? "1" : undefined };
    go.disabled = true;
    try {
      const r = await api("/v1/check", q);
      if (!r.known) {
        out.replaceChildren(el("div", { class: "state", role: "status", html: '<img class="moth-ico" src="favicon.svg" alt=""><h2 class="h3">Queued for the miners</h2><p>' + WM.esc(r.message || "") + " This page updates when they answer.</p>" }));
        if (stopPoll) stopPoll();
        let tries = 0;
        stopPoll = WM.poll(async () => {
          const rr = await api("/v1/check", { ...q, submit: undefined }).catch(() => null);
          tries++;
          if (rr && rr.known) { stopPoll(); render(rr); history.replaceState(null, "", "?" + new URLSearchParams({ ecosystem: q.ecosystem, name: q.name, version: rr.version })); }
          else if (tries > 24) { stopPoll(); out.replaceChildren(WM.empty("Still waiting", "The queue is busy or the release is not on the registry. Try again in a minute.")); }
        }, 5000);
      } else { if (stopPoll) stopPoll(); render(r); }
    } catch (e) {
      out.replaceChildren(e.status === 400 ? WM.empty("That does not look like a package name", WM.esc(e.message)) : WM.fail(e, () => ask(submit)));
    } finally { go.disabled = false; }
  }
  form.addEventListener("submit", (e) => { e.preventDefault(); out.replaceChildren(WM.loading(3, 90)); ask(true); });
  const q = new URLSearchParams(location.search);
  if (q.get("name")) { form.ecosystem.value = q.get("ecosystem") || "npm"; form.name.value = q.get("name"); form.version.value = q.get("version") || ""; out.append(WM.loading(3, 90)); ask(false); }
  else out.append(WM.empty("Nothing checked yet", "Try a package you are about to install, or a release from the live feed."));
})();
