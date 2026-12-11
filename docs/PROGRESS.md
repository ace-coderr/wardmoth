# Progress

| Task | Status | Notes |
| --- | --- | --- |
| T0 Scaffold | done | repo, licence, layout |
| T1 Verify Bittensor 11 | done | docs/V11_NOTES.md; bittensor 11.3.11; testnet costs checked live |
| T2 Local chain | done | `scripts/localnet_up.sh`: official localnet image, owner + validator + 5 miners, weights to incentive verified |
| T3 Protocol | done | btauth/1 transport, signed prediction commitments, hash-chained SQLite ledger with tamper tests |
| T4 Real feeds | done | npm replicate `_changes` + packuments, PyPI XML-RPC serial log; hardened downloader with hostile-archive tests; docs/FEEDS.md |
| T5 Ground truth | done | OSV MAL sync + npm security-holding labels with timestamps; sealed Bittensor replay set (153 items); docs/GROUNDTRUTH.md |
| T6 Scoring | done | Beta-weighted proper rule (β=4), skill vs base rate, originality credit, abstain cap, EMA, min rounds, burn fallback; docs/MECHANISM.md; 15 tests |
| T7 Honest miner | done | npm-trained static-analysis model, evidence per answer; held-out metrics and sampling caveats in docs/DETECTOR.md; PyPI unscored and untrained |
| T8 Adversary miners | running | spammer, lazy, leech, twin, late and the honest miner are live on a local chain; rounds need a 12 h maturity window; ATTACKS.md to follow |
| T9 Testnet deployment | waiting | owner coldkey created; waiting for organiser test TAO (request: τ6; plan: τ1 subnet, spaced registrations about τ0.6, τ2 validator stake, rest retry margin) |
| T10 API | done | FastAPI over the validator's SQLite (read-only): check, feed, miners, rounds, ledger, replay, network |
| T11 MCP server | done | check_package, explain_risk, recent_alerts, verify_commitment over stdio and HTTP; commitment verification is independent of the API |
| T12 Dashboard | built | eight static pages on the live API, in-browser ledger hash verification, icons and manifest; Attack Lab and Replay Lab results fill in once those runs finish |
| T13 Audit | pending | |
| T14 Docs | pending | |
| T15 Submission check | pending | |
