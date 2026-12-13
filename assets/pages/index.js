(function () {
  const { el, api } = WM;
  const feedBox = document.getElementById("feed");
  let eco = "", minP = "0", paused = false, seen = new Set(), firstLoad = true;

  function row(i, idx) {
    const p = i.verdict.probability_malicious;
    const hot = p !== null && p >= 0.8;
    const [e, rest] = [i.ecosystem, i.name + "@" + i.version];
    const chips = [];
    const synthetic = i.source === "synthetic";
    if (synthetic) chips.push(WM.synthBadge());
    if (e === "PyPI") chips.push(el("span", { class: "badge", title: "PyPI answers are shown but not part of any scoring round" }, "monitored, not scored"));
    if (i.first_publish) chips.push(el("span", { class: "badge amber" }, "first release"));
    if (synthetic) chips.push(el("span", { class: "badge" }, i.label === 1 ? "sealed label: malicious" : i.label === 0 ? "sealed label: benign" : "label still sealed"));
    else if (i.label === 1) chips.push(el("span", { class: "badge bad" }, "confirmed malicious"));
    else if (i.label === 0) chips.push(el("span", { class: "badge ok" }, i.label_stage === "final" ? "no advisory (final)" : "no advisory yet"));
    const a = el("a", { class: "item" + (hot ? " hot" : ""), href: "check.html?ecosystem=" + encodeURIComponent(e) + "&name=" + encodeURIComponent(i.name) + "&version=" + encodeURIComponent(i.version), style: "animation-delay:" + Math.min(idx, 12) * 40 + "ms" },
      el("div", {}, el("div", { class: "nm" }, rest), el("div", { class: "sub" }, WM.ecoBadge(e), el("span", {}, "seen " + WM.agoNs(i.first_seen_ns)), el("span", {}, i.verdict.answers ? i.verdict.answers + " miners answered" : "waiting for answers"), ...chips)),
      i.verdict.probability_malicious === null ? el("span", { class: "muted" }, "no verdict yet") : WM.pbar(p),
      el("span", { class: "muted mono" }, "→"));
    return a;
  }

  async function load() {
    if (paused) return;
    try {
      const [feed, miners, net] = await Promise.all([
        api("/v1/feed", { limit: 40, ecosystem: eco, min_p: minP }),
        api("/v1/miners").catch(() => null), api("/v1/network").catch(() => null)]);
      WM.countUp(document.getElementById("s-items"), feed.totals.n || 0);
      document.getElementById("s-synth").textContent = feed.totals.synthetic ? "Counts above are real registry releases only. " + WM.num(feed.totals.synthetic) + " synthetic challenges are listed and scored separately." : "";
      WM.countUp(document.getElementById("s-pos"), feed.totals.pos || 0);
      WM.countUp(document.getElementById("s-miners"), miners ? miners.miners.filter((m) => m.axon).length : 0);
      WM.countUp(document.getElementById("s-rounds"), net ? net.counts.rounds : 0);
      feedBox.replaceChildren();
      if (!feed.items.length) {
        feedBox.append(WM.empty(minP > 0 ? "Nothing at this risk level" : "No releases yet", minP > 0 ? "No judged release is at or above that probability right now. That is the normal state: most packages are fine." : "The validator has not challenged a release yet. New npm releases appear here within moments of publication."));
        return;
      }
      let fresh = false;
      feed.items.forEach((it, idx) => {
        if (!seen.has(it.key)) { fresh = true; if (!firstLoad && it.verdict.probability_malicious >= 0.8) window.dispatchEvent(new CustomEvent("wm:alert")); }
        seen.add(it.key);
        feedBox.append(row(it, fresh ? idx : 0));
      });
      firstLoad = false;
    } catch (e) {
      feedBox.replaceChildren(WM.fail(e, load));
    }
  }
  feedBox.append(WM.loading(6));
  function seg(id, set) {
    document.querySelectorAll("#" + id + " button").forEach((b) => b.addEventListener("click", () => {
      document.querySelectorAll("#" + id + " button").forEach((x) => x.setAttribute("aria-pressed", x === b));
      set(b.dataset.v); seen = new Set(); feedBox.replaceChildren(WM.loading(5)); load();
    }));
  }
  seg("f-eco", (v) => (eco = v)); seg("f-risk", (v) => (minP = v));
  const pb = document.getElementById("pause");
  pb.addEventListener("click", () => { paused = !paused; pb.setAttribute("aria-pressed", paused); pb.textContent = paused ? "Resume" : "Pause"; if (!paused) load(); });
  WM.poll(load, 10000);
})();
