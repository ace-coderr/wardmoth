# Wardmoth

**Judges: [start here](docs/JUDGES.md)** (five minutes) or on the dashboard, https://ace-coderr.github.io/wardmoth/start.html

**Run it yourself in two commands, no wallet and no laptop of ours: [docs/TRY_IT.md](docs/TRY_IT.md)** (`docker compose up` replays and audits a recorded run; a second compose file starts a throwaway local chain).

**A Bittensor subnet where miners race to flag malicious npm releases within minutes of publication.**

Every new release is a moth. Some carry fire. Validators challenge miners the moment a package appears, then pay for calibrated, early, original answers once security reviewers settle the truth. On top sit a public HTTP API, an MCP server for coding agents, and a dashboard.

> Network: Bittensor 11.3.11 on the **test network only**. No real TAO is involved anywhere.
> Testnet NetUID: **705** (created 2026-12-12; plan and spend in [docs/TESTNET_PLAN.md](docs/TESTNET_PLAN.md)).
>
> **Where testnet 705 stands (31 December 2026, 09:56 UTC).** The validator has been up **29.6%** of the time since 13 December. The real-world gate is closed: **4 of the 20** malicious releases it needs in 14 days. **2 real-world rounds** have closed (24 and 29 December, both still provisional) and 76 synthetic ones, with about **317,000 miner answers in closed rounds** (350,000 logged). Synthetic pay is at its **30% cap** and 70% is burned. The Network and Miner Board pages show the current figures.
> Progress by task: [docs/PROGRESS.md](docs/PROGRESS.md).

## Scope

**npm is the scored ecosystem.** Only npm releases enter scoring rounds and earn emissions. PyPI is watched: its feed is polled, miners answer PyPI challenges, and the dashboard shows them, but those answers are not scored. The reason is data, not preference. Nearly all malicious PyPI releases are removed within hours, so none remain downloadable to train or validate a detector on (in a sample of 57 recent PyPI advisories, 2 were still downloadable, against 25 of 50 for npm). PyPI is used for the feed and as a source of benign negatives only. No PyPI detection result is claimed anywhere. The Replay Lab set is made of PyPI names, but it is a name-level benchmark that pays nothing and says what it is. The dashboard marks PyPI items as monitored, not scored.

## The problem

Software supply-chain attacks arrive as ordinary releases. A typosquat, a hijacked maintainer account or a poisoned update is live for minutes to days before anyone files an advisory, and installs happen in the gap. Real examples from the Bittensor ecosystem are in [docs/PITCH.md](docs/PITCH.md) as incident context. Single scanners are a single point of failure, and static detectors trained once go stale as attackers adapt.

A subnet suits this problem because detection is a **race with a verifiable answer**. The truth arrives later and from third parties (OpenSSF malicious-packages advisories in OSV, and registry security takedowns), so nobody can fake a label, and miners can be paid for being right early.

## How the mechanism works

1. **Challenge.** The validator watches the npm feed (and PyPI, unscored). Every first release of a name and a sample of updates is challenged at once. It signs a challenge (release, registry metadata, tarball URL, deadline) and sends it to every miner over `btauth/1`. Releases are re-asked at 30 min, 2 h and 6 h, so slow, thorough analysis can still earn.
2. **Answer.** A miner downloads the artifact, analyses it however it likes, and returns a probability of malice plus evidence, signed with its hotkey. The validator stamps arrival time itself and appends the answer to a hash-chained ledger.
3. **Judge, in two stages.** A release gets a **provisional** label 12 hours after publication and can then join a scoring round. Seven days after publication every release in that round is labelled again with everything that has arrived, and the round is **settled for good**.
4. **Score.** A strictly proper rule, weighted so a miss costs four times a false alarm, measured against the best constant guess on the releases the miner answered. Earlier stages count more. Answers that merely follow earlier ones earn nothing, across stages and across hotkeys.
5. **Pay.** Each miner has a moving average of skill over real-world rounds and another over synthetic rounds, and earns **only after at least 3 scored rounds**. **The real-world part is paid only to miners that pass the real-world gate**: a daily rank test of whether their first answers on the last 14 days of releases put malicious ones above benign ones better than chance ([how it works](docs/MECHANISM.md#the-real-world-gate)). How much a passing miner gets follows its proper score. Everyone else shares the synthetic part, **at most 30% of miner emission, all miners together**, and whatever nobody earns is burned.

### Two sources, scored apart

**Real-world** releases are the point, and malicious ones are rare. So the validator also sends **synthetic challenges**: real releases it has mutated with inert malicious-style or benign changes, with the label committed in the ledger before the challenge and revealed after the deadline. They close rounds in about an hour. The two are scored and averaged separately, and everything synthetic is labelled "synthetic challenge". A synthetic result is never a real-world detection. Details: [docs/MECHANISM.md](docs/MECHANISM.md#8-synthetic-challenges).

**The guarantee on weights.** Hotkeys that have not passed the gate get at most 30% of miner emission together, however many they are and however well they do on synthetic challenges. The chance that any of up to 256 hotkeys with no skill passes at all in 14 days is at most 0.05, assuming releases that are not secretly one campaign ([statement, proof and limits](docs/MECHANISM.md#the-guarantee)). The price, which is intentional: until a miner passes, at least 70% is burned, and the gate needs about a week of malicious releases before anyone can ([what it costs](docs/MECHANISM.md#what-the-burn-costs)).

### Provisional and final scores (real-world)

| | Provisional | Final |
| --- | --- | --- |
| When | once a release is 12 hours old and its round is full (50 challenges, 3 malicious releases) | once every release in the round is 7 days old |
| Labels | what is known when the round closes | everything known at day 7, recomputed from scratch |
| Effect | `EMA ← 0.75·EMA + 0.25·score` | `EMA ← EMA + 0.25·(final − provisional)` |

**Provisional scores can be wrong.** An advisory often arrives days after a release. Until it does, a miner that correctly flagged that release is marked down for a false alarm, and a miner that called it safe is rewarded. At day 7 both are corrected: the flag is credited as a catch. Weights set in between are paid on provisional scores and are not clawed back; the correction moves future weights. Summed over time, each round counts in a miner's average with exactly its final score.

### Where live-round positives come from

A live positive is an npm release that was challenged as it appeared and was later named malicious by a **third party**, in one of two ways (`groundtruth/labeler.py`):

- an OSV `MAL-` advisory (the OpenSSF malicious-packages feed) that covers that exact version; or
- npm's security team replacing the package with its `0.0.1-security` holding version.

Either must be published within 7 days of the release. At the provisional stage a release counts as malicious if that has happened by the time its round closes, which is at least 12 hours after publication. Everything with no advisory and no takedown is a negative. Registry deletions and author-triggered unpublishes are never labels, because an author could manufacture them. The labels are the ones the world already uses, so nobody on the subnet, including the subnet owner, decides what is malicious.

### A positive is never already labelled when it is challenged

Three independent rules, each tested, applied identically at both stages:

1. **Challenges are issued on first sight.** The validator challenges a release when its feed shows the release, minutes after publication, so a normal advisory cannot exist yet. The label records the time the advisory became public (`label_ns`, the earlier of the advisory's own `published` field and the holding package's publish time).
2. **Late challenges are discarded.** When a round is built, any challenge issued at or after the release's `label_ns` is dropped (`subnet/scoring/rounds.py`, `test_a_positive_is_never_already_labelled_when_challenged`). A release whose advisory predates its challenge contributes nothing.
3. **Late answers are discarded.** An answer counts only if the validator's own receive time, recorded in the hash-chained ledger, is strictly before `label_ns`. A miner cannot read the advisory and then answer (`tests/test_scoring.py`).

You do not have to trust this: `python -m scripts.audit_rounds --data-dir <validator data>` reads a validator's database and ledger and checks, for every round at both stages, that no counted challenge was issued at or after its label, that the stored scores reproduce, that each counted answer matches its ledger entry, and that replaying scores and day-7 corrections gives the averages the validator holds. It exits non-zero on any mismatch. The same ledger is verifiable in the browser on the Ledger page, which shows provisional and final scores side by side.

Everything above, with formulas and the attack-to-defence table, is in [docs/MECHANISM.md](docs/MECHANISM.md). Measured behaviour of the cheating miners is in [docs/ATTACKS.md](docs/ATTACKS.md) once the experiment's rounds have closed.

## What is in the repository

| Folder | Purpose |
| --- | --- |
| `subnet/protocol/` | `btauth/1` signing, canonical encoding, signed prediction commitments, hash-chained ledger |
| `subnet/validator/` | Feed polling, challenge fan-out, labelling, provisional rounds and day-7 settlement, weights, on-chain ledger anchors |
| `subnet/scoring/` | The scoring engine and its tests |
| `subnet/miner/` | Miner server, static analysis, feature extraction, logistic model and its training data |
| `feeds/` | npm (scored) and PyPI (monitored) release streams and the hostile-archive-safe downloader |
| `groundtruth/` | OSV `MAL-` index, registry takedown labels, sealed replay sets |
| `attacks/` | Cheating miners used to stress the mechanism |
| `api/` | Public read-only HTTP API (FastAPI over the validator's SQLite) |
| `mcp_server/` | MCP server: `check_package`, `explain_risk`, `recent_alerts`, `verify_commitment` |
| `web/` | Static dashboard (nine pages) |
| `scripts/` | Localnet, testnet provisioning, dataset building, training, replay, experiments |
| `docs/` | Mechanism, Bittensor 11 notes, ground truth, feeds, testnet plan, detector, attacks, audit, pitch |

## Run it locally

Bittensor 11 does not run natively on Windows, so use Linux, macOS or WSL 2 (Ubuntu).

```bash
bash scripts/localnet_up.sh          # starts a local subtensor chain, makes throwaway wallets,
                                     # registers a subnet, 1 validator and 5 miners (0.25 s blocks)
python -m pytest -q tests            # unit tests (protocol, downloader, ground truth, scoring, settlement, model)
```

- The chain is the official `ghcr.io/raofoundation/subtensor-localnet:devnet` image. Docker is used when present; otherwise `scripts/fetch_localnet_image.py` pulls the same image, verifies every layer digest, and runs its node binaries directly.
- Local wallets live in `~/.wardmoth/wallets/localnet`, have no password and are never committed.

### The attack experiment

```bash
bash scripts/attack_experiment.sh start     # chain + validator + API + six miners
bash scripts/attack_experiment.sh status
```

One honest miner and five adversaries (always-flag, always-safe, copier, Sybil twin, late lookup) run on live npm releases against real OSV labels (PyPI is answered but not scored). [docs/ATTACKS.md](docs/ATTACKS.md) says what has been measured so far.

### Public API

```bash
WARDMOTH_VALIDATOR_DATA=~/.wardmoth/experiment/validator \
  python -m uvicorn api.app:app --port 8000
curl 'http://127.0.0.1:8000/v1/check?ecosystem=npm&name=left-pad&version=1.3.0'
```

Endpoints: `/v1/check`, `/v1/feed`, `/v1/miners`, `/v1/rounds`, `/v1/ledger`, `/v1/replay`, `/v1/network`. Interactive docs at `/docs`. The API only reads; miner answers appear only after their challenge deadline.

### MCP server

Works with any MCP client, over stdio or HTTP.

```bash
python -m mcp_server --api http://127.0.0.1:8000                       # stdio
python -m mcp_server --transport http --port 8765 --api http://127.0.0.1:8000
```

`verify_commitment` checks a miner's sr25519 signature, the entry hash, the chain link and the validator's signed head itself, without trusting the API.

### Dashboard

```bash
python -m http.server 8088 --directory web     # then open http://localhost:8088
python web/build.py                             # regenerate the pages from web/src after editing
```

Pages: Home, Start here, Live Feed, Check a package, Ledger (recomputes the hash chain in your browser), Replay Lab, Attack Lab, Miner Board, Network, Build. The design is described in [docs/UI.md](docs/UI.md). PyPI items are labelled "monitored, not scored". `web/config.js` points at the API.

## Safety of the analysis

Every downloaded package is treated as hostile. Packages are fetched and read, never installed, imported or executed. Extraction goes into an isolated temporary directory with hard caps on size, file count and compression ratio, and rejects path traversal, symlinks and special files. See [docs/FEEDS.md](docs/FEEDS.md) and `tests/test_download.py`.

## Honest limits

- Ground truth lags: advisories appear hours to weeks after a release (in a sample, about half of them within 24 hours). So provisional scores label some malicious releases as benign until the day-7 settlement, an advisory published after day 7 never counts, and some releases are never labelled.
- Real-world positives are rare. In the first two days of the localnet experiment no advisory had yet matched any of about 2,700 challenged releases, so real-world rounds can take days to close. On testnet the first closed on 24 December, and the reference miner's skill in the two real-world rounds closed so far (provisional, 3 malicious releases each) was −5.28 and −0.20, both below zero.
- Synthetic challenges test a narrower thing than the real world does: telling injected behaviour from harmless edits. A miner can be good at one and poor at the other, and the validator that writes them knows the answers ([docs/AUDIT.md](docs/AUDIT.md)).
- The detector is a baseline for miners to beat. Synthetic challenges are read by v2, which analyses the JavaScript syntax tree; registry releases by v1, a small model over pattern counts, because v2 scored below it on real held-out releases. v2 is still weak on templates it has not seen. Numbers for both, and what they do not show, are in [docs/DETECTOR.md](docs/DETECTOR.md).
- Only npm is scored; PyPI detection is not measured anywhere in this repository.
- A malicious release that is never reported is indistinguishable from a benign one to the validator.

More in [docs/MECHANISM.md](docs/MECHANISM.md) (known limits) and [docs/AUDIT.md](docs/AUDIT.md).

## License

MIT. See [LICENSE](LICENSE).
