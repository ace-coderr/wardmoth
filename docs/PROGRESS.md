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
| T8 Adversary miners | done | spammer, lazy, leech, twin, late and the honest miner run on testnet; synthetic rounds measured in ATTACKS.md; no real-world round has closed (no matured release labelled malicious yet) |
| T9 Testnet deployment | done | netuid 705; validator and six miners running from a laptop; τ7.53 of the τ12 ceiling |
| T10 API | done | FastAPI over the validator's SQLite (read-only): check, feed, miners, rounds, ledger, replay, network |
| T11 MCP server | done | check_package, explain_risk, recent_alerts, verify_commitment over stdio and HTTP; commitment verification is independent of the API |
| T12 Dashboard | built | eight static pages on the live API, in-browser ledger hash verification, icons and manifest; Attack Lab and Replay Lab results fill in once those runs finish |
| T13 Audit | done, repeat before submission | docs/AUDIT.md, including a second pass on two-stage settlement |
| T14 Docs | done | README, MECHANISM, ATTACKS, AUDIT, JUDGES, DEPLOY, DETECTOR |
| T15 Submission check | pending | |
| Data use | done | byte counters per source (HTTP layer, chain from the kernel), hourly `traffic.jsonl`, a daily budget that paces and pauses, cheaper fetches; docs/DATA_USE.md |
| Baseline subtraction | measured, not live | table in ATTACKS.md; `scripts/measure_baseline_rule.py`; the honest miner is paid nothing under it once the diff attackers are in the pool |
| Two-stage settlement | done | provisional at 12 h, final at 7 days; `subnet/validator/settlement.py`, `tests/test_settlement.py` |
| Gate projection | measured; selection and catch-up live since 17 December | `scripts/measure_gate_projection.py`; before the change the gate held about 20 distinct malicious releases per 14 days at best (6 at this validator's uptime); with updates taken from young unscoped packages and first releases found after a stop it is 17 at 27% uptime, 22 at 60%, 29 at 90%; rule tested by fitting on one period and scoring on the other; `feeds/selection.py`; synthetic generator cut to 24 an hour; MECHANISM.md |
| Catch-up and server move | catch-up tried on a real 9.5-minute stop; move planned, nothing bought | validator held stopped 10:11 to 10:20 UTC on 17 December, 69 then 84 first-release names read, none challenged (nothing to run, too old, or gone); every outcome has a counter; `testnet.sh hold`/`release`; four providers priced and Oracle's idle rule read in DEPLOY.md; MIGRATION.md has the runbook and dry-run checklist; `scripts/measure_traffic_day.py` replaces the data-use estimates with the validator's counters (DATA_USE.md) |
