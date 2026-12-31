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

The two never mix. Miner emission is split into two parts, and a miner takes part only after 3 scored rounds of either kind (rounds count as soon as they close, before settlement). The synthetic part is open to every miner with a positive synthetic average. **The real-world part is open only to miners that pass the real-world gate.**

### The real-world gate

The gate asks one thing: does this miner put malicious releases above benign ones more often than chance would? It does not ask how much the miner should be paid; the proper score does that.

Once a day ([`subnet/validator/gating.py`](../subnet/validator/gating.py), [`subnet/scoring/gate.py`](../subnet/scoring/gate.py)):

- **Window.** Real npm releases published in the last 14 days and at least 12 hours old.
- **Malicious** means an advisory or takedown is known at the time of the evaluation. Only releases the miners were asked about before that answer became public count.
- **Answers.** Each miner's first answer on each release, and no later one. Nothing about it has been published when it is given, so there is nothing to copy. A release it was sent and did not answer ranks below every answer.
- **Like with like.** Releases are compared only with releases that match them on four things the registry says for free: first release of the name, install script, linked repository, provenance. A rule built on those earns nothing. A malicious release with no benign release like it is not counted.
- **One per campaign.** One release per publisher, per npm scope and per numbered name (`tool-1`, `tool-2`).
- **Statistic.** The Mann-Whitney statistic within each group, added up. Divided by the number of pairs it is the **AUC**: the chance that a malicious release was scored above a benign one like it. 0.5 is guessing.
- **p-value.** One-sided permutation test: the share of random reassignments of "malicious", within each group, that rank this miner's answers at least as well, counted as `(c + 1) / (B + 1)` with `B` = 500,000.
- **Pass** if the miner was asked about at least **K = 20** malicious releases and `p ≤ 0.05 / (256 × 14)`, about 0.000014: a passing miner is one that at most 5 of the random reassignments matched.

Each evaluation is a `gate` entry in the ledger naming the settings, the malicious releases and every miner's AUC, p-value and result, and `scripts/audit_rounds.py` runs it again.

**Why α = 0.05 per 14 days.** 0.05 is the chance that any hotkey without skill passes at all in a window's worth of evaluations. It is shared over 256 hotkeys, the most a subnet holds, and over 14 daily evaluations (Bonferroni over both).

**Why 14 days and K = 20.** Measured on the public advisory data ([results](attack-run/real-positive-rate.json)), counting distinct malicious releases known at each daily evaluation. Campaigns are counted once. The registry no longer names a publisher for most removed malware, so there are two counts: grouped by what is still known, and, pessimistically, also treating releases published within one hour as one campaign. One publisher alone accounted for 134 releases under 134 names.

| Window | Lowest | Median | Highest | Evaluations |
| --- | --- | --- | --- | --- |
| 7 days, pessimistic | 3 | 18 | 30 | 30 |
| 14 days, pessimistic | 22 | 50 | 67 | 23 |
| 14 days, grouped by what is known | 27 | 59 | 80 | 23 |

A 7-day window often holds fewer than 20, and in a quiet week almost none. The 14-day window held at least 22 **in that month (7 November to 7 December), which was a wave of malicious first releases**; since 3 December the same measure gives about 20 for a validator that never stops (below). **K = 20** is not changed to make the gate open. K does not affect the false-pass bound, which the permutation test gives for any number of positives. It decides how much evidence a pass rests on: at 20, a miner needs an observed AUC of about 0.77.

### From the gate to weights

```
q_j       = 1 / (1 − min(R_j, 0.99))          the best constant guess's loss ÷ the miner's
claim_j   = passed_j · o_j · q_j² / max( Σ_k passed_k · o_k · q_k², 1 )
synthetic = 0.3 − 0.2 · Σ claim               (0 if nobody has S > 0)
w_j       = synthetic · max(0,S_j)² / Σ_k max(0,S_k)²  +  (1 − synthetic) · claim_j
burned    = 1 − Σ w_j                          (paid to the owner UID)
```

`R = 0` means a miner loses exactly what the best constant guess loses, so `q = 1`: a passing miner at least that good can claim the whole real-world part. One that ranks well but states its probabilities badly claims less, falling with the square of its loss. `o_j` is its originality among passing miners: on each malicious release, an answer within one logit of one a passing miner committed earlier earns less, down to nothing for a copy, so one model on two hotkeys is paid about once.

A pass alone pays nothing until a real-world round has closed for that miner, because there is no score to pay it by.

Code: `shares` and `weights` in [`subnet/scoring/engine.py`](../subnet/scoring/engine.py).

### The guarantee

Two statements, and no more.

**1. Hotkeys that have not passed get at most 30% of miner emission, all of them together**, however many they are and whatever they score on synthetic challenges or in real-world rounds. The bound is reached (a specialist alone, with nobody passing, takes the full 30%), so it cannot be stated any tighter.

*Proof.* The real-world part is shared only among passing hotkeys. Everyone else is paid from the synthetic part, which is at most 0.3. ∎ Checked on 20,000 random states in [`tests/test_weight_guarantee.py`](../tests/test_weight_guarantee.py).

**2. A hotkey with no skill passes one evaluation with probability at most 0.05 / (256 × 14), and the chance that any of up to 256 such hotkeys passes any of the 14 evaluations in 14 days is at most 0.05.** "No skill" means: within each group of like releases, its answers have nothing to do with which releases are the malicious ones. Constant answers, random answers, copies of published answers and rules on the four registry facts are all of this kind, or cannot pass at all.

*Why.* If the answers carry no information about the labels, the labels as observed are one draw among the random reassignments the test compares them with, so `P(p ≤ a) ≤ a` for every `a`, ties included. The union bound over 256 hotkeys and 14 evaluations gives 0.05. Checked by simulation in [`tests/test_gate.py`](../tests/test_gate.py): 2,000 trials for each of four answer distributions, including heavily tied ones and ones that depend on the group.

**Repeated evaluations.** The gate is evaluated daily on overlapping windows, and a pass lasts until the next evaluation. The 0.05 is per 14 days, not for all time: the windows overlap, and the union bound needs no independence, but over `D` days one no-skill hotkey passes at least once with probability at most `D × 0.000014` (a year: 0.5%), and any of 256 with probability at most `D / 14 × 0.05`. A validator run with a shorter evaluation interval tests each miner at a correspondingly stricter level.

**What these statements do not cover.**

- **The bound needs releases to be exchangeable.** Grouping by publisher, scope and numbered name removes the obvious campaigns. A campaign spread over unrelated accounts and names still counts many times, and a miner that scores on whatever that campaign shares has a better chance than α.
- **It is not proof of code analysis.** Anything that really does separate malware passes, including a metadata rule the four groups do not cover or a faster advisory feed ([ATTACKS.md](ATTACKS.md#against-the-real-world-gate)).
- **A lucky pass is not necessarily a small one.** A miner with no skill that states probabilities close to the base rate has a score near zero, and on the rare evaluation it passed it could claim the real-world part until the next.
- It binds the weights this validator's code submits. On chain they are rounded to 16 bits, and emission follows them only as far as other validators' weights agree; today there is one validator.
- **Deregistration can move shares briefly.** The chain drops a weight set before its UID was re-registered and renormalises the rest. If a UID that held real-world weight is replaced, the others' shares rise, possibly above 30%, until the validator next sets weights. A UID is only replaced when the subnet is full (256).

### Why this shape

- **A rank test, not "beat the constant".** The rule until 14 December paid real-world work only to a positive real-world average. A real round holds thousands of benign releases for three malicious ones, so that average is dominated by the cost of false alarms, and a detector that ranked well stayed at zero with 70% burned. A rank test is not moved by how rare malware is.
- **A proper score for the amount.** Ranking says nothing about whether "0.9" means 0.9. Paying by the proper score keeps honest probabilities the best answer, and pays a miner that shouts less than one that does not.
- **Separate parts, and a cap.** Synthetic challenges are written by the validator and can be gamed, so they are capped at 30% for everyone together and shrink to 10% as passing miners take up the real-world part. Unclaimed emission is burned, not handed to whoever leads on synthetic.

### The honest miner when real positives are rare

- Its synthetic pay is never gated: passed or not, it splits the synthetic part by synthetic skill.
- Passing needs 20 malicious releases it was asked about, so a new hotkey waits for them, about a week at the measured rate. The dashboard shows each miner's count, AUC, p-value, and how long 20 takes at the measured rate.
- The real-world part only adds.

The price, stated plainly: **until a miner passes, at most 30% of miner emission is paid and at least 70% is burned**, the honest miner's share included.

### What the burn costs

**The burn is intentional.** Without real-world ground truth, performance on synthetic challenges is not paid beyond the proven 30%: the validator writes those challenges and they can be gamed ([ATTACKS.md](ATTACKS.md#found-a-leak-built-the-attacker)).

**How much is burned** depends on whether anyone passes, and then on the passing miner's real-world average (one passing miner):

| Passing miner's real-world average | Synthetic part | Real-world part | Burned |
| --- | --- | --- | --- |
| nobody passes | 30% | 0% | **70%** |
| −4 | 29% | 3% | 68% |
| −0.9 | 25% | 21% | 55% |
| −0.3 | 18% | 48% | 33% |
| zero or above | 10% | 90% | 0% |

Several passing miners add their claims, so the burn can only be lower.

**The gate does not by itself end the burn.** It decides who may be paid. A passing miner whose real-world average is below zero is paid for only part of what it could claim. Until 14 December the reference miner assumed a 2% share of malicious releases, 25 times the measured one, and its expected real-world score was about −1.3: 60% would have been burned with it passing. With the prior [corrected in the miner](DETECTOR.md#calibration-to-the-live-rate) the expected score is **+0.08 to +0.20**, which burns nothing once it passes. That is an estimate from held-out training rows, and the margin is small: somewhat weaker catches on live malware would put it below zero again. It has: the reference miner's skill in the two real-world rounds closed so far (provisional, 3 malicious releases each) was −5.28 and −0.20, both below zero (rounds closed 24 and 29 December).

**When the gate can first open (re-measured on 16 December).** On 31 December the gate is still closed, at 4 of 20, with the validator up 29.6% of the time since 13 December; what follows is the measurement as made on the 16th. The earlier statement here, "a median of 7 days, so about 20 December", was the rate of the month it was measured on. It does not hold now, and the numbers below say why. Everything is from public advisory and registry metadata and the validator's own database (`scripts/measure_gate_projection.py`, [results](attack-run/gate-projection.json), [the 3,766 malicious releases](attack-run/malicious-releases.json)); nothing is a guess except where it says so.

| Step | Measured |
| --- | --- |
| Releases the validator challenges per day of uptime | **4,373**: 228 first releases with something to run, 4,144 updates (the 5% sample). A further 1,352 first releases a day are set aside as empty. From 20.7 hours of uptime, 3,777 challenged |
| Malicious releases a day that were public late enough for a miner to answer first | 25.5 in the wave (9 November to 2 December), 21.1 since (3 to 12 December) |
| Of those, first releases a day | **6.35 in the wave, 1.44 since** |
| Distinct ones a day after one-per-campaign, for a validator that never stops and takes every first release and 5% of updates | **4.73 in the wave, 1.43 since** |
| That per challenged release | 0.108% in the wave, **0.033%** since (0.155% and 0.045% before one-per-campaign) |
| Needed in a 14-day window | 20, that is **1.43 a day** |
| The gate's window on 16 December | 1,743 releases, 0 malicious; at 0.033% a never-stopping validator would hold about 0.6, this one (up 24.5% of the time) less |

Reconciling the two figures. The 7-day estimate used 4.7 distinct releases a day, which was true of 9 November to 2 December, when first releases arrived at 6 a day; 20 take 4.2 days to arrive and about two more to be published as advisories (the median wait is 38 hours), so about 7. Since 3 December first releases came at 1.4 a day and updates (sampled at 5%) add 0.2, so a validator that never stopped would hold 20 per window only on average and, started on 13 December, would not have opened it. Of the 134 npm advisories published since the validator started, 180 malicious versions were published: 7 first releases and 173 updates. 121 of them were already public, or became public within two minutes of being published, so no miner could answer first. The 59 that could count were 2 first releases and 57 updates; 24 were published while the validator was up. At the sampling it uses, a validator up all the time would have been asked about 4.8 of them, this one 2.2, and it was asked about none.

The weekly count of first releases that could count, per day: 1.1, 4.9, 8.7, 6.1, then **0.7, 1.7** (the last week is incomplete, because an advisory arrives a median 38 hours after the release and for one in ten more than 5.5 days).

**What each option changes.** Distinct malicious releases per 14 days since 3 December (needs 20), and in the wave the median days to 20 (within 9 days; "–" is not within 9 for most starts). A validator that is up 27%, 60% and 90% of the time, with stops of 3.8 hours as measured:

| Option | 27% up | 60% up | 90% up | 100% up |
| --- | --- | --- | --- | --- |
| now: every first release while up, 5% of updates | 6.9 (wave –) | 12.6 (wave –) | 18.2 (wave 8 d) | 20.0 |
| a: also look at first releases published in the last 24 hours when it comes back, from the feed and each new package's document, 3.3 kB (+69, +38, +9 MB a day at these uptimes) | 12.7 (wave 9 d) | 15.4 (wave 8 d) | 19.2 (wave 8 d) | 20.2 |
| b: the same count of updates, taken from packages less than 7 days old, with at most 6 earlier versions, unscoped; 1% of the rest at random | 10.5 (wave –) | **21.0 (wave 9 d)** | **27.3 (wave 7 d)** | 30.4 |
| a and b | 17.2 (wave 8 d) | 22.0 (wave 7 d) | 28.8 (wave 7 d) | 30.2 |

At 27% up nothing opens the gate if the quiet continues. With option b, 60% up gives 21 per window (about 16 days, so around 1 January) and 90% gives 27 (about 12 days, 28 December). A new wave of first releases would open it in 7 to 9 days at 90% up under any option. Opening is not passing: a miner still has to rank them. Nothing here lowers K or alpha.

Why b. The facts it uses are free in the registry's own feed and document: revision (few versions), age of the package, and a scope. Among the 723 malicious updates that could count, 82% were on packages less than a week old, against 17% of the 3,578 benign updates challenged; 52% were unscoped, against 16%; together with at most 6 earlier versions, 35% against 3.5%, so taking all of them and 1% of the rest costs 4.5% of updates instead of 5% and sees 35% of malicious updates instead of 5%. Typosquat similarity (an edit away from a popular name) is no use here: 14% of malicious updates and 15% of benign ones, and 3% of malicious first releases against 10% of benign ones. An install script is a stronger sign (25% of malicious updates whose manifest remains, against 6%) but needs a manifest for every changed package, about 120,000 requests a day, and the manifest is gone for most removed malware (it is known for 293 of the 723), so it is not used. Data: documents for updates (revision 8 or lower, and a blind 1%) come to about 111 MB a day, against 336 MB for the 5% sample now; real npm falls from about 445 MB a day to about 212 (the costs and where each figure was measured are in `COST` in the script; measured later over 24.25 hours up, real npm cost 358 MB per 24 hours of uptime: documents 258, archives 86, changes feed 14, see [DATA_USE.md](DATA_USE.md)). Calibration: the share of challenged releases that turn out malicious rises from 0.045% to 0.13% since 3 December (0.155% to 0.28% in the wave); the reference miner's assumed share is 0.08%, so it stays within a factor of 2 in quiet times and 3.5 in a wave; the validator's own base rate is computed from each round's labels, so scoring needs no change. A miner gains nothing from ranking by those facts: all but a hundredth of the updates challenged share them, and the gate compares like with like on the others. The 1% of updates taken at random is how a change in what those facts miss would show.

**Implemented on 17 December: a and b together.** The validator now runs `--update-selection young --catch-up-hours 24` ([`feeds/selection.py`](../feeds/selection.py)), and the synthetic generator is cut from 48 to 24 an hour. K and alpha are unchanged.

- **Which updates.** An update is challenged if its package is unscoped, has at most 6 earlier versions and was first published less than 7 days before; plus 1% of all the other updates at random. The rule reads the package name, the version count, the first-publication time and the feed row's revision (at most 8, which keeps a package with 6 earlier versions: in 360 documents sampled at revisions 4 to 40, every one of the 66 that fit the rule was at revision 8 or lower). The module imports nothing that holds an advisory, a label, a score or an answer, and a test fails if it does.
- **First releases found late.** When the validator has been stopped long enough to skip more than 2,000 changes, it reads the changes it skipped (at most 450,000 sequence numbers, about a day: the feed runs at about 17,800 an hour) for packages at their first revisions, fetches each document, and challenges the ones published in the last 24 hours. Each is looked at once, at that moment, and is kept as source `catchup`: never in a provisional round, counted by the real-world gate like any other release, and the miners' first look is the one the gate uses. A release found this way is labelled only after that look, whatever its age.
- **Guards, for both.** A release is skipped if an advisory for it is already in the validator's store when it is admitted or when the challenge is sent (the store is synced from OSV first in a catch-up), if the registry no longer serves that version, has replaced the package with `0.0.1-security`, or has unpublished it, and if it has nothing to run (the check that already applies). A skipped release is counted (`releases_skipped_advisory_known`, `releases_skipped_removed`) in the hourly traffic line.
- **Budget.** The day's budget is 1 GB. The synthetic generator stops at 85% of the day's pace line, or once 85% of the budget is used, before any real release is held back: updates wait for the pace line, first releases only for the cap, and PyPI (watched, not scored) stops first of all.

**Does the 35% hold on another period?** The rule (at most 6 earlier versions, under 7 days old, unscoped) was chosen after looking at both periods, so its own numbers are not a test. To test, a rule was fitted on one period and scored on the other, both ways. A fit tries 208 rules (0 to 12 earlier versions, six ages from 1 to 90 days or none, scoped allowed or not) and keeps the one that catches the most campaigns while passing at most 4% of benign updates, so that it is still no more than 5% of updates with the 1% blind sample. Malicious: the updates that could count, 435 in 90 campaigns from 10 November to 3 December ("wave") and 211 in 44 campaigns from 4 to 13 December ("quiet"). Benign: the 3,744 updates this validator challenged from 13 to 17 December (the only period there is a record of; the share the rule passes was 4.1%, 2.8% and 4.4% on the three days). Intervals resample whole campaigns. Results in [selection-validation.json](attack-run/selection-validation.json).

| Rule, period it is scored on | Malicious updates caught | Campaigns caught |
| --- | --- | --- |
| The rule, in the wave | 38.9% (22 to 50) | 46.7% (37 to 57) |
| The rule, in the quiet | 31.8% (16 to 51) | 27.3% (14 to 41) |
| The rule, both periods | **36.5%** | 40.3% |
| Fitted on the wave ("at most 1 earlier version"), scored on the quiet | **47.9%** (14 to 75) | 34.1% (21 to 50) |
| Fitted on the quiet ("at most 1 earlier version, under 1 day old"), scored on the wave | **25.5%** (16 to 33) | 57.8% (48 to 69) |
| A random 5% | 5% | about 5% |

So the 35% holds as a range, not a point: 26% to 48% on a period the rule was not fitted on, with a lowest interval bound of 14%, nearly three times what a random 5% catches. The two periods differ more than the two rules do (the narrow rule catches 26% in the wave and 48% in the quiet, because the quiet had more attacks on brand-new packages). A narrower rule does not reliably beat the one in use, so it was kept. The limits: 208 rules fitted on 44 and 90 campaigns is little; the benign share the rule passes comes from four days; the malicious side lacks packages npm removed whole, which leave no history.

**Cost, re-measured.** A fresh count of 50,692 feed rows found 83% of them scoped (a flood of scoped packages that day), so that only 2.7% of rows were unscoped at revisions 4 to 8, against 9.9% (scoped or not) in the earlier sample of 1,709 rows; their documents averaged 7.4 kB. The documents fetched to decide on those come to between 24 MB a day (this count) and 60 MB (the earlier one); the validator's own counters since replace both: 141 candidate documents in the first 1.3 hours up, about 7 kB each, which is about 18 MB a day of uptime at that rate. The measured day (17 December 13:00 to 20 December 23:47 UTC, 24.25 hours up) is 551 MB per 24 hours of uptime for the network, 55% of the budget of 1,000, so the pace line was not reached and trimmed nothing. The short windows before it ran higher (1,050 to 1,350 MB) because they were short and began just after restarts ([DATA_USE.md](DATA_USE.md#what-the-validators-own-counters-say-17-december-update-selection-on)).

### An alternative for the amount, not implemented

The gate settles who is paid. How much still depends on a score in which benign releases outnumber malicious ones by thousands. For the subnet owner to decide: score a passing miner over a window with the malicious releases and the benign ones counting half each (weights `1 / (2·positives)` and `1 / (2·benign)`), against the best constant under the same weights (0.5), and use that as `R`.

**What it gains.** How rare malware is stops mattering, so less is burned among passing miners.

**What it costs.** A miner's best answer becomes its belief at even odds, not at live prevalence, so `probability_malicious` changes meaning and the API would have to convert it back with the measured prior. A false alarm would no longer cost in proportion to how many installs it would block. That is a real loss, and the reason this is a choice and not a fix.

**Proof obligations before it could replace the current score:** constants never win under the new weights, over any answered subset; no miner's answer moves a release in or out of the window; strict propriety under the new weights, with a published conversion to live probability; a late label changes the score only by scoring the window again from scratch; partial presence cannot help; and anyone can recompute it from the public ledger. The guarantee above would not change, because it rests on the gate.

A bootstrap schedule that lets synthetic pay more while real data is thin was not chosen: any schedule that raises synthetic above 30% gives up the first guarantee for exactly the period in which nothing else protects it.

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
| A miner that only solves synthetic challenges | It never passes the real-world gate, and all miners that have not passed share at most 30% (section 7) |
| A spammer or constant answerer drawing real-world pay | The gate: a rank test a constant cannot pass |
| Passing the gate by copying | The gate reads first looks, given before any answer is published |
| Passing the gate on metadata such as "first release" | Releases are compared only with releases like them on four registry facts |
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
| synthetic part of miner emission | 0.3, falling to 0.1 as passing miners take up the rest | `Params.synthetic_cap`, `Params.synthetic_cap_proven` |
| real-world gate: window | 14 days, evaluated daily | `Params.gate_window_days`, `--gate-every-hours` |
| real-world gate: malicious releases needed | 20 | `Params.gate_positives` |
| real-world gate: α | 0.05 per 14 days, shared over 256 hotkeys and 14 evaluations | `Params.gate_alpha`, `Params.gate_hotkeys`, `Params.gate_looks` |
| real-world gate: permutations | 500,000 | `Params.gate_draws` |
| items a miner must be sent | half a round | `Params.min_sent` |
| challenge window | 60 s | validator config |

## 11. Known limits (stated honestly)

- **Label lag.** In a sample of collected advisories, roughly half were published within 24 hours of the release. Provisional scores are therefore wrong for some releases until day 7, emissions paid meanwhile stay paid, and an advisory published after day 7 never counts.
- **Rare positives.** A round needs 3 malicious releases. In the first two days of the localnet experiment no advisory had matched any challenged release, so rounds can take days to close. A release that is still waiting when its advisory arrives is scored as malicious in the round it joins.
- **Leaving before the correction.** A miner can deregister its hotkey before day 7 and escape a negative correction. It loses its average and its probation, and pays the registration burn again.
- **Label sources are third parties.** OSV/OpenSSF coverage of PyPI is good; npm has a very high MAL volume, much of it spam. A miner that is better than the label sources is partly scored as wrong on the cases only it caught.
- **Self-dealing publishers.** A miner who publishes its own malware and flags it can earn on that item, but only if a third party then labels it, which gets the publisher's account banned, and only up to the family cap (five releases of one name family per round). Publishing under many unrelated names costs a new registry account each time and every one of them is exposed to all other miners as well. Sampling is validator-side and randomised.
- **Originality favours speed among identical models.** Two independent miners that return near-identical answers split credit by commit order. We accept this: it is what makes duplicate models worthless.
