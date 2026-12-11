(function () {
  const { el } = WM;
  const base = WM.API || location.origin;
  document.getElementById("curl1").append(WM.copyable(`# is this release malicious?\ncurl '${base}/v1/check?ecosystem=npm&name=left-pad&version=1.3.0&submit=1'\n\n# newest releases the network rates at 0.8 or above\ncurl '${base}/v1/feed?min_p=0.8&limit=20'\n\n# verify one answer yourself: signature and hash chain\ncurl '${base}/v1/ledger/prediction?challenge_id=<64 hex>&miner_hotkey=<ss58>'`));
  const eps = [["GET /v1/check", "Verdict and every miner's answer for one release. <code>submit=1</code> queues an on-demand check."], ["GET /v1/feed", "Recent challenged releases with the network verdict; filter by <code>min_p</code> and <code>ecosystem</code>."], ["GET /v1/miners", "Standings: moving average, rounds, calibration inputs, incentive."], ["GET /v1/rounds", "Closed scoring rounds and the weights each produced."], ["GET /v1/ledger", "Signed head, on-chain anchors and entries of the hash-chained log."], ["GET /v1/replay", "Sealed replay sets, commitments and benchmark results."], ["GET /v1/network", "Metagraph snapshot, weight submissions, anchors, parameters."]];
  const tb = document.getElementById("endpoints");
  eps.forEach(([a, b]) => tb.append(el("tr", {}, el("td", { class: "mono" }, a), el("td", { html: b }))));
  document.getElementById("mcp-stdio").append(WM.copyable(`{\n  "mcpServers": {\n    "wardmoth": {\n      "command": "python",\n      "args": ["-m", "mcp_server", "--api", "${base}"]\n    }\n  }\n}`));
  document.getElementById("mcp-http").append(WM.copyable(`python -m mcp_server --transport http --port 8765 --api ${base}\n# endpoint: http://127.0.0.1:8765/mcp (streamable HTTP)`));
  document.getElementById("miner-cmd").append(WM.copyable(`pip install -e .\npython -m subnet.miner.server \\\n  --wallet-name my-miner --netuid <NETUID> \\\n  --port 8091 --external-ip <your public ip> \\\n  --strategy honest`));
  const form = document.getElementById("try"), out = document.getElementById("try-out");
  form.addEventListener("submit", async (e) => { e.preventDefault(); out.textContent = "…"; try { const r = await WM.api("/v1/check", { ecosystem: document.getElementById("t-eco").value, name: document.getElementById("t-name").value.trim() }); out.textContent = JSON.stringify(r, null, 2).slice(0, 4000); } catch (err) { out.textContent = "Error: " + err.message; } });
})();
