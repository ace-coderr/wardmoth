# Wardmoth incentive mechanism

Miners are paid for one thing: **telling the network, before anyone else knows, how likely a fresh npm release is to be malicious**, with probabilities that turn out to be calibrated. Only npm is scored (PyPI is monitored, not scored: no malicious PyPI releases stay downloadable long enough to build or validate a detector on). Everything below is implemented in [`subnet/scoring/`](../subnet/scoring) and [`groundtruth/`](../groundtruth). The tests in [`tests/test_scoring.py`](../tests/test_scoring.py) check each property stated here. Measured attack results are in [ATTACKS.md](ATTACKS.md).

## 1. The task

1. The validator watches the live registry feeds (docs/FEEDS.md). For each sampled new release it issues a **challenge** to every miner at the same moment: ecosystem, name, version, publish time, registry tarball URL, integrity hash, registry metadata and a deadline.
2. Each miner downloads the artifact itself, analyses it statically, and answers with `probability_malicious ∈ [0, 1]`, up to 12 evidence items, or `abstain`. The answer is signed by the miner's hotkey over a commitment bound to that challenge and that validator (`subnet/protocol/models.py:commitment_bytes`).
3. The validator stamps the receive time and appends the challenge and every answer to a **hash-chained ledger** (`subnet/protocol/ledger.py`). It publishes the signed head and periodically anchors it on chain with a `Commitments.set_commitment`, so it cannot later insert, edit or back-date anything.
4. Twelve hours after publication the release gets a **provisional label** (docs/GROUNDTRUTH.md): 1 if an OSV `MAL-` advisory or an npm security takedown covers it, else 0. A label carries the time the answer became public.
5. Releases at least 12 hours old are grouped into **rounds**. A round closes at ≥ 50 items and ≥ 3 malicious items, so skill is never computed on an all-benign set. The round is scored, the per-miner moving average is updated, and the validator calls `set_weights`.
6. When every release in a round is 7 days old, the round is **settled**: labelled and scored again, and each average corrected (section 7).

### Releases with nothing to run are not scored

npm publishes a `0.0.0-stage` placeholder for staged publishing, and people publish a `package.json` with a README to hold a name. Installing one runs nothing, so there is nothing to detect. They were 17% of the benign releases our validators had sampled, and 29% of the testnet sample.

A release is set aside when its own archive holds only `package.json` and documentation, with no script but `test`, command, entry point, dependency or native build (and no `main` naming a file it holds, since Node runs whatever that points at) ([`feeds/inert.py`](../feeds/inert.py)). The check is an allow list: anything it does not recognise is a normal release. The validator does not challenge miners on such a release and no real-world round takes it. The ledger gets an `excluded` entry with the archive's integrity hash, so anyone can download it and check, and `scripts/audit_rounds.py` fails if one is scored afterwards. A release asked for by name through the API is still put to the miners, whose answers are shown and never scored.

**Why excluded, not capped like a name family.** Releases that can be recognised for free pay a miner that knows nothing about malware. One that answers 0 on placeholders and the best single number on everything else beats the best constant by about `5·q·f / 2(1−f)`, where `q` is the malicious share and `f` the placeholder share. That is small at live prevalence but above zero, and the guarantee in section 7 rests on "no skill, no positive average". A cap would shrink this; leaving them out removes it. The cost: a miner that raises a false alarm on a placeholder is not charged for it.

## 2. Scoring rule: strictly proper and asymmetric

Loss for forecast `p` and outcome `y`, with `β = 4` (`subnet/scoring/rules.py`):

```
L(p, 1) = (1−p)^(β+1) / (β+1)                                       # missed malware
L(p, 0) = 1/β − 1/(β+1) − (1−p)^β/β + (1−p)^(β+1)/(β+1)             # false alarm
```

This is the Schervish mixture of cost-weighted losses with threshold weight `w(c) = (1−c)^(β−1)`. Two properties follow.

- **Strictly proper.** `d/dp E_q[L] = w(p)(p − q)`, so expected loss is minimised only by reporting your true belief `q`. Rounding up to look vigilant, or down to look safe, always costs.
- **Asymmetric.** The worst miss costs `1/(β+1)` and the worst false alarm costs `1/(β(β+1))`. The ratio is exactly `β = 4`, so a confident miss of real malware costs 4× a confident false alarm. Weight is concentrated on low decision thresholds, where "block this install?" decisions are actually made.

Class-weighted Brier also punishes misses harder, but it is improper: it pays miners to inflate probabilities, which would wreck the calibration that the API sells. With `β = 1` this rule reduces to half the Brier score.

## 3. Skill relative to the best constant

Each item `i` has a stage weight `s_i`. Stage 0 is the first look at publication, weight 1. Re-checks get 0.5, then 0.25, then 0.125. Each miner is compared with the best constant guess **on the items it answered**:

```
b   = Σ s_i y_i / Σ s_i                     over the round's items
b_j = Σ s_i y_i / Σ s_i                     over the items miner j answered
gain_ij = L(b_j, y_i) − L(p_ij, y_i)
SS_j = Σ_i s_i · credit_ij / Σ_i s_i · L(b, y_i)     (denominator over the items j was sent)
```

For any proper rule, the best constant forecast on a sample is that sample's frequency. So **a miner that gives one probability to everything has `SS ≤ 0` in every round**, whichever items it was sent and whichever it abstains on, even if it could choose them knowing the labels (`test_a_constant_answer_never_has_positive_skill_whenever_it_joins_or_abstains`). Only telling releases apart earns.

A round counts for a miner only if it was sent at least half of the items; a handful of items is mostly luck.

Until 14 December 2026 the comparison was with the whole round's base rate, so a miner that joined after a round's malicious releases and answered "safe" to the rest scored +1.0. Found while proving the weight guarantee, and closed (`test_joining_after_the_malware_has_passed_earns_nothing`).

## 4. Originality: the copier and Sybil defence

Answers on a release are ordered by commit time. The round is first scored with no discount, to find the **sources**: the miners whose skill in this round is above zero. Then, for miner `j`, take every earlier non-abstaining answer `k` on the same release from a source:

```
orig_ij = min over earlier source answers k of  min(1, |logit p_ij − logit p_ik| / δ)      (δ = 1 logit; 1 if nobody was earlier)
credit_ij = gain_ij · orig_ij   if gain_ij > 0
credit_ij = gain_ij             otherwise (losses are never discounted)
```

An answer that near-duplicates an earlier one earns no positive credit, but still carries its full losses. Consequences:

- A **copier** is by construction later than its source, so it gets nothing positive. Adding noise to escape the δ test costs it accuracy under a proper rule, so it still scores below the original (`test_noisy_copier_still_loses`).
- **Sybil twins** running the same model split one reward: the first gets the credit and the twin gets ~0 (`test_sybil_twins_do_not_multiply_reward`). Registering more hotkeys with the same detector does not multiply income.
- Independent miners whose answers differ by ≥ 1 logit both get full credit. In logit space, 0.01 vs 0.03 is 1.1 logits apart, so confident benign calls from different detectors rarely collide.
- A **constant** answer claims nothing, however early. Before this rule, two miners answering fixed probabilities the instant they were asked could take all positive credit from everyone whose honest answer fell within δ of them, at no cost but registration (`test_early_constants_cannot_take_the_credit_of_a_skilled_miner`). A constant never has skill, so it is never a source.
- What remains: a miner with a *weak but positive* detector that answers first still discounts near-identical later answers. That is bounded by needing real skill in every round it wants to block in.

Rounds closed before this rule (testnet round 1) are recorded and recomputed with the old one.

## 5. Timing: early detection, no back-dating

- **Commit before label.** An answer counts only if `commit_ns < label_ns`. `commit_ns` is the validator's receive time in the ledger. It is never a time the miner claims, and the on-chain anchor bounds it from above. An answer given after the advisory was public scores nothing, so reading the OSV feed is worthless.
- **No late submissions.** Challenges have a deadline (60 s live). Miners cannot push answers: the only accepted answer is the HTTP response to the validator's own signed request. Each response is bound to its `challenge_id`, which commits to netuid, validator, release, stage, issue time and a random nonce. btauth/1 rejects replays, stale requests and wrong receivers.
- **Earliness.** Re-check stages exist, so a miner can upgrade a weak first answer. Stage weights decay (1, 0.5, 0.25, 0.125), so the same correct flag is worth more at first sight than hours later.

## 6. Abstaining

A miner may abstain, or fail to answer, on up to 20% of a round's items for free. Those items score zero and are left out of its baseline `b_j`. Every abstention beyond the cap is charged `−L(b, y_i)`, as if the miner had doubled the baseline's loss. Because skill is normalised over all items, not just answered ones, a miner cannot cherry-pick easy items. Going offline is treated the same way.

## 7. From rounds to weights

Each miner has two moving averages, one over real-world rounds (`R_j`) and one over synthetic rounds (`S_j`):

```
E ← (1 − α) E + α SS_j                 α = 0.25, per scored round of that kind
```

The two never mix. Miner emission is split into two parts, and a miner takes part only after 3 scored rounds of either kind (rounds count as soon as they close, before settlement).

```
claim_j   = min(1, n_j / 3) · max(0,R_j)² / max( Σ_k max(0,R_k)²,  0.1² )     n_j = real-world rounds
synthetic = 0.3 − 0.2 · Σ claim                                   (0 if nobody has S > 0)
w_j       = synthetic · max(0,S_j)² / Σ_k max(0,S_k)²  +  (1 − synthetic) · claim_j
burned    = 1 − Σ w_j                                             (paid to the owner UID)
```

Code: `shares` and `weights` in [`subnet/scoring/engine.py`](../subnet/scoring/engine.py).

### The guarantee

For **any set of hotkeys S**, however many, whatever they do on synthetic challenges:

```
Σ_S w_j  ≤  0.3 + 0.7 · min(1, x)          x = Σ_S ( max(0,R_j) / 0.1 )²
```

So **a set of hotkeys with no positive real-world average gets at most 30% of miner emission, all of them together.** The bound is reached (a specialist alone, with no real-world round closed, takes the full 30%), so it cannot be stated any tighter.

*Proof.* Let `y = Σ claim ≤ 1` and `p` the synthetic part, `0 ≤ p ≤ 0.3`. S receives at most all of `p`, plus `(1 − p)` times its own claims, which are at most `min(1, x)` because every denominator is at least `0.1²` and at least the sum itself. `p + (1 − p)·min(1,x)` grows with `p`, so it is largest at `p = 0.3`. ∎

[`tests/test_weight_guarantee.py`](../tests/test_weight_guarantee.py) checks the bound on 20,000 random states and groups, with a hundred perfect synthetic specialists, and end to end through scoring.

**What it covers and what it does not.**

- It binds the weights this validator's code submits. On chain they are rounded to 16 bits, and emission follows them only as far as other validators' weights agree; today there is one validator.
- It is about synthetic challenges. It does not say a positive real-world average proves skill: with 3 malicious releases in 50, luck can produce one. A hotkey that flags one random release has about a 6% chance of catching one and coming out ahead for that round. The floor (`0.1²`) and the three-round ramp limit what that pays, and do not remove it; many hotkeys flagging different releases will have lucky ones. Measured in [ATTACKS.md](ATTACKS.md#the-synthetic-only-specialist).
- A miner that answers one probability for every real release can never have `R > 0` (section 3), and a day-7 correction cannot lift an average above zero with a round whose final score is not positive.

### Why this shape

- **A cap on the synthetic part, not a gate on real skill.** Gating all pay on a non-negative real-world score would block specialists too, but real rounds need 3 malicious releases and none has closed on the subnet yet. Until one does, a gate either lets everyone through (then it guards nothing) or nobody (the honest miner starves), and one unlucky round, three missed releases, would cut off an honest miner for days.
- **Separate parts, not one weighted average.** The earlier rule squared `0.7·R + 0.3·S`. With no real round closed, synthetic skill took 100%; "synthetic is 30%" was never true of weight.
- **Unclaimed emission is burned**, not handed to whoever leads on synthetic. That is what makes the cap a cap.
- **The synthetic part shrinks as real skill appears**, from 30% to 10%, so that once there is real evidence a miner with none cannot keep a large share just by being good at made-up packages.

### The honest miner when real positives are rare

The real-world pool is every sampled release that has matured, mostly benign ones, so false alarms are charged from the first round. But a round only closes with 3 malicious releases, so real evidence arrives slowly. What the honest miner can count on:

- its synthetic pay is never gated on its own real-world results: none, unlucky or negative, it still splits the synthetic part by synthetic skill;
- the real-world part only adds. Its first real round opens a third of it, the third round all of it;
- nobody without real skill can take the real-world part, so what it cannot claim yet is burned rather than given to someone else.

The price, stated plainly: **until real-world rounds close, at most 30% of miner emission is paid and at least 70% is burned**, the honest miner's share included.

### What the burn costs

**The burn is intentional.** Without real-world ground truth, performance on synthetic challenges is not paid beyond the proven 30%: the validator writes those challenges and they can be gamed ([ATTACKS.md](ATTACKS.md#found-a-leak-built-the-attacker)). The subnet gives up emission efficiency to get robustness. It does not hand the remainder to whoever leads on made-up packages.

**How much is burned.** It depends on one thing: the best real-world average among miners (`R`, after three real rounds, one miner holding it).

| Best real-world average | Synthetic part | Real-world part | Burned |
| --- | --- | --- | --- |
| zero or below, or no real round yet | 30% | 0% | **70%** |
| 0.03 | 28% | 7% | 65% |
| 0.05 | 25% | 19% | 56% |
| 0.1 or more | 10% | 90% | 0% |

**Expected today: 70% burned**, and it stays there in steady state unless something below changes.

**How often a real round can close.** From the OSV feed and the registry, 7 November to 7 December 2026 ([`scripts/measure_real_rate.py`](../scripts/measure_real_rate.py), public metadata only, [results](attack-run/real-positive-rate.json)): 662 npm releases got an advisory or takedown within 7 days of publication, late enough that a miner could have answered first. With the validator's sampling (every first release, 5% of updates) that is about **6 countable malicious releases a day**, so a round could close about **every half day** (median 6 hours between rounds, nine in ten within 37 hours, longest 4 days) if the validator never stops. A round then holds about 3,900 releases. Our own validators' record is still far thinner than that: of 3,301 releases they challenged, at a median age of two days, 2 are malicious and countable so far, and no real-world round has closed. Advisories take a while (median 38 hours from publication).

**Why data volume alone does not unlock the rest.** A real round holds every release since the last one, so its size is 3 divided by the share of releases that are malicious. Against the best constant guess, a miner's skill is at most `1 − N·m / 0.6`, where `N` is the releases in the round and `m` its mean false-alarm loss per benign release, even if it catches all three. So its real-world skill can be positive only if

```
m  <  about a fifth of the share of releases that are malicious
```

Waiting longer for more positives lets more benign releases in at the same rate. About a dozen confident false alarms for every three real catches wipe a round out. **Today the reference miner is about twice over that line.** On the benign releases that could still be checked it loses 0.00029 per release against the 0.00015 a round can bear, so even with perfect catches its real-world score would be about −0.9 ([DETECTOR.md](DETECTOR.md#releases-with-nothing-to-run)). More rounds would not change that.

**What would unlock it.** All of these, not any one:

1. real rounds closing (three countable malicious releases each), and three of them for the full part;
2. a miner whose false alarms on the live feed cost less than the bound above, which is a matter of detector quality and calibration, not of this rule;
3. an average of at least 0.1 for the whole part.

A very bad round also takes long to work off: the average moves a quarter of the way to each new score.

### An alternative, not implemented: score the real world with each side counting half

For the subnet owner to decide. It keeps the guarantee's shape and removes the dependence on how rare malware is.

**The change.** Replace per-round real-world scoring with a score over a window: every matured npm release of the last `D` days, once the window holds at least `M` malicious ones. Give each malicious release the weight `1 / (2·positives)` and each benign one `1 / (2·benign)`, compare with the best constant under the same weights (which is 0.5), and use that score as `R` directly, with no moving average. Ramp the claim with `M` instead of with rounds. `shares()` does not change.

**What it gains.** False alarms are averaged over the benign releases instead of summed, so prevalence stops mattering; every benign release in the window counts towards the benign half; and luck shrinks as `M` grows.

**What it costs.** A miner's best answer becomes its belief at even odds, not at live prevalence, so the protocol's meaning of `probability_malicious` changes and the API has to convert it back with the measured prior. A false alarm no longer costs in proportion to how many installs it would block: a detector with a 5% false-alarm rate could score well and still be wrong about almost everything it flags at live prevalence. That is a real loss, and it is the reason this is a choice and not a fix.

**Proof obligations before it could replace the current rule:**

1. **Constants never win.** For item weights that depend only on labels and on which items were answered, one probability for everything scores ≤ 0 over any answered subset (a proper rule's weighted loss is minimised by the weighted frequency). Extend the existing random test to weighted baselines.
2. **No miner chooses the window.** Membership and weights are functions of the ledger and the labels alone; no miner's answer moves a release in or out.
3. **The bound carries over unchanged**, because `shares()` only needs "no skill implies `R ≤ 0`", which is obligation 1.
4. **Luck is bounded in numbers.** For answers independent of the package, bound `P(R > 0)` and the expected claim of `K` hotkeys as a function of `M` and `K`, and pick `M` from that bound, not by feel. Show it by simulation on the measured feed too.
5. **Settlement is a recomputation.** Late labels change the window's score only by scoring it again from scratch; show that no correction can leave a constant above zero (the cap in settlement then goes away).
6. **Influence is bounded.** Each release is counted for `D` days, once per window; no single one moves a score by more than its side's `1 / (2·M)`.
7. **Partial presence.** A miner sent only part of a window cannot gain from which part: same rule as today (at least half the items, baseline over the answered ones), shown to satisfy obligation 1.
8. **Strict propriety under the new weights**, so the best answer is the even-odds posterior, and an exact, published conversion to live probability.
9. **Anyone can recompute it** from the public ledger, as `scripts/audit_rounds.py` does now.

A bootstrap schedule that lets synthetic pay more while real data is thin was not chosen as the alternative: any schedule that raises synthetic above 30% gives up the guarantee for exactly the period in which nothing else protects it.

### Day-7 settlement

Every release in the round is labelled again from scratch with all evidence published within 7 days of the release, so late advisories turn negatives into positives and withdrawn ones turn them back. The whole round is then rescored: same challenges, same signed answers, same family cap, the same commit-before-label rule against the final label times, and the new base rate. Then

```
E_j ← E_j + α (SS_j,final − SS_j,provisional)
```

(applied to the real-world average; if the final score is not positive, the result is capped at `max(E_j, 0)`, so a round that never showed skill cannot create a positive average out of a harsher first score). The correction is applied with the weight of a new round, not with whatever weight the old round still has inside the average. By day 7 that weight has decayed to nearly nothing, so a decayed correction would leave a miner who caught a late-labelled release with no credit. Summed over all later time, the provisional score contributes `SS_provisional` to the average and the correction adds the difference, so each round ends up counting exactly its final score. Settlement does not add to `rounds_j`.

**What this means for miners.** Provisional scores can be wrong, and they are what early weights are paid on. A miner that flags a release whose advisory comes late is marked down at first and credited at day 7; compared with an otherwise identical miner that called it safe, it ends ahead. Nothing already paid is clawed back.

The scores of both stages are written to the ledger (`round` and `settlement` entries, plus one `final_label` entry per changed label). Each round also records the scoring rules it closed with, and `scripts/audit_rounds.py` recomputes it under those, so a change of rules does not rewrite earlier results.

Whatever no miner earns goes to the subnet owner's UID, all of it when nobody is eligible. Subtensor does not pay miner emission to the owner's hotkeys: it burns it, or recycles it if the owner chose `Recycle`, and records the withheld share as `MinerBurned` (`distribute_dividends_and_incentives` in [`run_coinbase.rs`](https://github.com/RaoFoundation/subtensor/blob/main/pallets/subtensor/src/coinbase/run_coinbase.rs), read 2026-12-11). So unearned emission is paid to nobody, and the owner gains nothing from it. A new hotkey, including a re-registration under a fresh key, starts at `E = 0` with zero rounds. It must survive three scored rounds before it earns, and it paid the registration burn to get there. The validator submits with `bt.SetWeights`, which in v11 automatically uses timelocked commit-reveal, so other validators cannot copy weights before they are revealed.

## 8. Synthetic challenges

Real malicious npm releases are too rare for rounds to close on any useful schedule, so the validator runs a second, separately labelled source. **A synthetic challenge is a test, never a detection.** Code: [`subnet/synthetic/`](../subnet/synthetic) and [`subnet/validator/synthetic.py`](../subnet/validator/synthetic.py).

**How one is made.** A variant is a *chimera*: a new package spliced from source files of three unrelated, established npm releases, drawn from random points of the registry's history (at least 90 days old, no advisory). Files are moved to new paths under a new package name, the dependency lists are merged, and every script, base and added code alike, is refactored: local names renamed, comments dropped, quotes swapped, functions reordered, layout changed. Then the validator adds either a malicious-style mutation (install hook, environment harvesting, obfuscated `eval`, beacon, token read, lookalike metadata) or a benign one (comments, dependency bump, helper file, a harmless hook). Each source release is used once, and labels come from a shuffled deck with equal numbers of both, so "this is a made package" says nothing about which it is. The package is not expected to work; it is read, never run.

Until 14 December 2026 a variant was a copy of one recent release with the addition, which a miner could undo by subtracting the original. What chimeras fix and what they do not is measured in [ATTACKS.md](ATTACKS.md#found-a-leak-built-the-attacker).

**Nothing in it can run.** Every script file starts with a syntax error, every lifecycle script is prefixed with `exit 0`, `package.json` is `private` with an `os` no machine has, the only hosts and addresses in added code are reserved ones (`.invalid`, `.example`, TEST-NET; a template naming anything else is refused at load), binaries are dropped, and the artifact is served only by the validator, by hash. It is never published to npm.

**Sealed labels.** In this order, all in the ledger:

1. `commit`: `sha256(key, label, artifact hash, template, salt)`;
2. `challenge`: the same commitment is inside the challenge id that each miner's answer signs;
3. `reveal`, after the deadline: label, template and salt.

`scripts/audit_rounds.py` recomputes every commitment, checks the order, checks that no answer after the reveal counted, and fails on a label that stays unrevealed for an hour or on more than 5% of challenges being voided. Synthetic challenges are asked once; there is no re-check after the reveal.

**Public and private templates.** [`subnet/synthetic/catalog.py`](../subnet/synthetic/catalog.py) is public. A miner can match its strings exactly (we built that miner, `overfit`). So each validator adds its own private templates, kept outside the repository, and a validator that has them builds its variants from them; a reveal names a private template by hash only. The public ones serve as the fallback and as training material.

**Scoring.** Same loss, same originality rule. Synthetic rounds are separate (40 challenges with at least 10 malicious, no family cap), keep their own moving average and close about once an hour at 48 challenges an hour. What a synthetic average can pay is limited by section 7: 30% of miner emission at most, everyone together.

**Stated plainly:** until the first real-world round closes, everything that is paid is paid for synthetic skill. It rewards recognising injected behaviour in a package, which is related to, and not the same as, catching real campaigns.

## 9. What each design choice stops

| Attack | Stopped by |
| --- | --- |
| Always-flag spammer | Proper rule + skill vs best constant: `SS < 0`, weight 0 |
| Always-safe lazy miner | Same: a constant has `SS ≤ 0` on whatever it answers, and misses cost 4× |
| A miner that only solves synthetic challenges | Synthetic pays at most 30% of miner emission to everyone together (section 7) |
| Copying another miner's answers | Originality: later near-duplicates get no positive credit; noisy copies lose to the source under a proper rule |
| Sybil twins / many hotkeys, one model | Originality splits one reward; `min_rounds` plus registration burn price each new identity |
| Reading advisories, then "predicting" | `commit_ns < label_ns` at both stages, with receive time stamped by the validator and anchored on chain |
| Saying "safe" about everything that has no advisory yet | Day-7 settlement: a late advisory turns that into a miss, charged in full |
| Back-dating, replaying old signatures, reusing nonces | Prediction signature bound to `challenge_id` (nonce, issue time, validator, release, stage); btauth/1 freshness, receiver binding and nonce store; no unsolicited submissions |
| Cherry-picking easy items, or joining mid-round | Baseline over the items answered; abstain cap with penalty; a round counts only with half its items |
| Label poisoning by deleting your own package | Only third-party labels (OSV/OpenSSF reviewers, npm security team) count; PyPI deletions and npm unpublishes are ignored |
| Gaming the replay benchmark by lookup | Replay pays nothing; only live rounds feed weights |
| Free skill from releases that are obviously empty | Placeholders and name reservations are not scored (section 1) |
| One campaign or monorepo burst dominating a round | Per-family cap: at most 5 releases per name family (scope, or longest name token) enter a round, chosen by hash so the pick cannot depend on the label |
| Validator weight copying | v11 timelocked commit-reveal (on by default for new subnets) |
| Reading other miners' live answers from the public ledger | Nothing written after a still-open challenge is published or signed until its deadline has passed |
| Guessing that a modified package is the malicious one | Equal numbers of malicious and benign mutations, each source release used once |
| Changing a synthetic label after seeing the answers | Commitment in the ledger and inside the signed challenge id before anything is asked |

## 10. Parameters

| Name | Value | Where |
| --- | --- | --- |
| `beta` | 4 | `Params.beta` |
| stage weights | 1, 0.5, 0.25, 0.125 | `Params.stage_weights` |
| abstain cap | 20% of round items | `Params.abstain_cap` |
| originality δ | 1 logit | `Params.originality_delta` |
| EMA α | 0.25 | `Params.ema_alpha` |
| min rounds | 3 | `Params.min_rounds` |
| round size | ≥ 50 items and ≥ 3 malicious | `Params.min_items`, `Params.min_positives` |
| weight sharpening | square | `Params.sharpen` |
| releases with nothing to run | not scored; listed in the ledger | `feeds/inert.py` |
| family cap | 5 releases per name family per round | `Params.family_cap`, `subnet/scoring/families.py` |
| provisional window | 12 hours (testnet and localnet experiment alike) | `subnet/config.py`, `--provisional-hours` |
| final window | 7 days | `subnet/config.py`, `--final-hours` |
| settlement correction | α × (final − provisional) | `subnet/validator/settlement.py` |
| scored ecosystems | npm | `Params.scored_ecosystems` |
| synthetic rate | 48 per hour on testnet | `--synthetic-per-hour` |
| synthetic round | ≥ 40 challenges and ≥ 10 malicious | `--synthetic-round-items`, `--synthetic-round-positives` |
| synthetic part of miner emission | 0.3, falling to 0.1 as real-world skill fills the rest | `Params.synthetic_cap`, `Params.synthetic_cap_proven` |
| real-world floor | 0.1 (average needed to claim the whole part) | `Params.real_floor` |
| real-world ramp | 3 rounds | `Params.real_ramp` |
| items a miner must be sent | half a round | `Params.min_sent` |
| challenge window | 60 s | validator config |

## 11. Known limits (stated honestly)

- **Label lag.** In a sample of collected advisories, roughly half were published within 24 hours of the release. Provisional scores are therefore wrong for some releases until day 7, emissions paid meanwhile stay paid, and an advisory published after day 7 never counts.
- **Rare positives.** A round needs 3 malicious releases. In the first two days of the localnet experiment no advisory had matched any challenged release, so rounds can take days to close. A release that is still waiting when its advisory arrives is scored as malicious in the round it joins.
- **Leaving before the correction.** A miner can deregister its hotkey before day 7 and escape a negative correction. It loses its average and its probation, and pays the registration burn again.
- **Label sources are third parties.** OSV/OpenSSF coverage of PyPI is good; npm has a very high MAL volume, much of it spam. A miner that is better than the label sources is partly scored as wrong on the cases only it caught.
- **Self-dealing publishers.** A miner who publishes its own malware and flags it can earn on that item, but only if a third party then labels it, which gets the publisher's account banned, and only up to the family cap (five releases of one name family per round). Publishing under many unrelated names costs a new registry account each time and every one of them is exposed to all other miners as well. Sampling is validator-side and randomised.
- **Originality favours speed among identical models.** Two independent miners that return near-identical answers split credit by commit order. We accept this: it is what makes duplicate models worthless.
