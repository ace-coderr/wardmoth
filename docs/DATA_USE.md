# Data use

The validator runs on a laptop that may be on a phone's data plan, so what it downloads is counted, shown,
limited and kept as low as coverage allows. This page says what is counted, what each way of reading the
registries costs, what was changed, and what the changes cost in coverage.

## What is counted

`subnet/traffic.py`. Every HTTP client the validator builds counts what crosses the wire at the HTTP layer
(request and response headers estimated from their text, bodies as they travel, so a gzip body counts compressed).
TLS and TCP framing are not included, which is a few percent. The chain connection is a long-lived websocket;
its bytes are read from the kernel's counters for that socket (`ss`), matched by the addresses of the chain host.
Sources: `npm_changes`, `npm_documents`, `npm_tarballs`, `pypi`, `osv`, `chain`, `miners` (on this machine, so not
network data), `api_clients` (what the public API sends to its visitors), and a `_synthetic` form of each npm and OSV source for what the
synthetic generator takes. `interface` in each hourly line is the whole machine's network card, to show what the counted sources leave out.

Once a minute the totals are folded into the day's state (`traffic_state.json`, kept across restarts). Once an hour a line
is appended to `traffic.jsonl` (the API's own to `traffic_api.jsonl`). `/v1/uptime` returns them as `traffic`, and the Network page shows today against the budget, by source, and by hour.

## What each way of reading npm costs

Measured by `scripts/measure_data_use.py` on 60 recent changes (`docs/data-use/candidates.json`). Bytes on the wire.

| fetch | mean | median | 90th percentile | largest |
| --- | --- | --- | --- | --- |
| full package document (what was used) | 204,231 | 45,506 | 638,974 | 3,175,400 |
| abbreviated document (`vnd.npm.install-v1+json`) | 118,686 | 34,230 | 453,175 | 1,204,172 |
| manifest of one version (`/<name>/<version>` or `/latest`) | 2,257 | 2,019 | 3,134 | 8,208 |
| a page of 300 changes from the changes feed | 5,521 | | | |

The abbreviated document saves 42% and does not carry the publication times, so it cannot give the age of the
package or the time of a release; it was not used. The one-version manifest carries everything in the release's own
manifest (scripts, dependencies, repository, publisher, maintainers, file count and size, provenance, description):
for all 60 names it gave the same values as the full document. It does not say which version is new. It is used to screen
the synthetic generator's candidate source packages (below).

The four things the detector needs from the registry and where each comes from:

1. the release's own manifest: the full document or a one-version manifest;
2. when it was published, and when the package was created: only the full document (`time`);
3. how many versions came before it: only the full document, or the count of versions in the abbreviated one (equal for 60 of 60);
4. whether the name is new: the full document, or a feed row whose revision is 3 or lower.

OSV's list of advisories modified (`modified_id.csv`) is **8.9 MB** each time it is read whole, and it was read every
2.4 minutes for each ecosystem. A ranged read of its first 32 KB (the list is newest first, so that reaches the last
cursor) costs 33.8 KB; with the previous ETag and nothing changed the answer is 304 and costs 523 bytes.

## What was changed

- **Revision filter.** A change row carries the revision of the package document. A new package is at revision 1 or 2
  (3 of 3 new packages in a sample of 141 names; 7 of 138 updates were also below revision 5). The document is fetched for
  revision 3 or lower, and for updates only if they are picked: at the existing 5% rate, and only while the day's spending is within its pace.
  Before, every changed name's document was fetched and 95% were then thrown away. The hourly line counts
  `new_package_found_above_revision_filter`: updates picked at random above the filter that were first publications, which is the check on it.
- **Document size.** A feed document is dropped once 400 kB have arrived (`documents_cut_off`). A new package's is a few kB; the larger ones belong to packages with hundreds of versions.
- **PyPI.** The same: documents only for projects the feed announces as created, and for updates at one fifth of npm's rate. PyPI is only watched, so it is the first thing to stop when the budget runs low.
- **Package files.** An update is downloaded only within the day's pace and only if it unpacks to 3 MB or less (`not_downloaded_too_big`, `not_downloaded_for_budget`). A new package always is, until the hard stop.
- **OSV.** Ranged, conditional reads as above. The ETag is kept only after the cursor has moved, so an advisory that failed to download is retried.
- **Names seen too big.** A name whose document went over the limit is not fetched again for a day (`docs_skipped_known_big`); a dropped document still costs what had arrived.
- **New PyPI projects.** The project document that gives a release's history is not fetched for a first release.
- **Synthetic generator.** Candidate source packages are screened with the 2 kB manifest (size and file count) before the 200 kB document is fetched.
- **Skip ahead.** After a stop, an outage or a pause longer than ten minutes, the feeds start again from near the head (npm: if more than 2,000 changes behind, PyPI likewise), where before only 20,000 or more behind triggered it. A release that old is past its first looks and cannot be scored early.
- **Daily budget.** `--daily-mb` (1000 by default; 0 for none), per UTC day, counting everything that crosses the network except the miners and the visitors. Spending is paced: by the time a fraction of the day has gone, at most a tenth plus nine tenths of that fraction of the budget has been used, and past that pace updates are not fetched or downloaded. At 85% PyPI stops. At 100% the feeds stop until midnight UTC; the validator keeps running, answering miners, labelling and setting weights, and does not crash. The Network page shows which of these is in force.

## Measured

Windows of about ten minutes after each change, from the counters, in MB per hour (and what that comes to over a day if the validator ran all of it; it ran about 25% of the time so far). The windows start just after a restart, which includes the synthetic generator refilling its sources, so they run high.

| window | change just made | counted, MB/h | GB/day |
| --- | --- | --- | --- |
| before | the old code, interface counters of the whole machine | about 1,500 | about 36 |
| 1 | counters and revision filter | 221 | 5.3 |
| 2 | PyPI documents only for new projects and picked updates; synthetic sources labelled; downloads paced | 89 | 2.1 |
| 3 | PyPI updates at a fifth, no update downloads over 3 MB | 66 | 1.6 |
| 4 | | 72 | 1.7 |
| 5 | feed documents dropped past 400 kB for every name | 95 | 2.3 |
| 6 | names whose document was dropped are remembered for a day; a new PyPI project's project document is not fetched; the same names are not fetched twice | 54 | 1.3 |

In the last window the sources were: npm documents 2.2 MB, PyPI 1.7 MB, package files 1.7 MB (of which 1.2 MB for the synthetic generator), synthetic documents and manifests 1.4 MB, chain 0.5 MB, everything else under 0.1 MB, in 8.7 minutes.

So the unthrottled demand is about 1.3 GB a day, a third of it the synthetic generator's, which is not paced because the synthetic pool is 30% of what miners earn. The budget is set at 1 GB, which the pace holds: about 12 MB an hour of the 54 has to give, and it comes from updates to existing packages and from PyPI (about 29 MB an hour of the 54 is sampled updates and PyPI, so roughly two fifths fewer of those), not from new packages and not from the synthetic generator. This is an estimate from one window, not a measured day: the hourly lines in `traffic.jsonl` and the Network page give the measured days from now on. If the trade is wrong, `--daily-mb` raises it, and `--update-sample` and `--synthetic-per-hour` move the two big shares directly.

## Coverage, against data

- **New packages (first publications):** unchanged. Always fetched while the feed is followed.
- **Updates to existing packages:** the sample is still 5% nominal. What is lost is the part of it that is large (documents over 400 kB, downloads over 3 MB unpacked: the heaviest 10% to 20% of updates by the numbers above) and the part that falls past the day's pace.
- **PyPI updates:** 1% rather than 5%; PyPI new projects unchanged.
- **How much real malware that is:** of 166 npm `MAL-` advisories held, 93 name no version list (the whole package is malicious, so it was malicious from its first release); the other 73 list versions, 36 of them a single one, and the advisory does not say whether that was a first release or an update. At least 56% is therefore a first publication, and at most 44% is an update to an existing package. The updates are sampled at 5% either way, so this cost is a reduction of a sample that was already small, and the large packages that the cap drops are the ones whose maintainers are best known.
- **After a long stop:** releases published while the validator was off are skipped, not replayed. They were missed either way; replaying them downloaded gigabytes for releases already too old to be judged early.

## Budget under the update selection (from 17 December)

Per full day, in MB, from the last window above and the measurements in [gate-projection.json](attack-run/gate-projection.json) (`COST` in `scripts/measure_gate_projection.py` says where each figure came from). The right-hand column is what the validator has run with since 17 December (`--update-selection young --catch-up-hours 24 --synthetic-per-hour 24`); it is an estimate until a full day of the validator's own counters replaces it, and the first such day is added below.

| | now | updates taken from young, unscoped packages (MECHANISM.md) |
| --- | --- | --- |
| real npm (feed, documents, archives) | 445 | 212 |
| PyPI (only watched; stops first at 85% of the budget) | 278 | 278 |
| synthetic generator at 48 an hour | 432 | 432 |
| chain, OSV, other | 90 | 90 |
| **total** | **1,245** | **1,012** |
| with the synthetic generator at 24 an hour | 1,029 | **796** |
| plus looking at the last 24 hours of first releases on return, at 27% / 60% / 90% uptime | +69 / +38 / +9 | +69 / +38 / +9 |

So the budget of 1 GB holds if the synthetic generator is cut before anything real is, and the code does that: the generator stops at 85% of the day's pace line, real updates at 100%, first releases only at the cap. Halving it (`--synthetic-per-hour 24`) leaves about 800 MB, 870 with the catch-up at 27% uptime. Synthetic rounds then close about half as fast. Without the change to updates the same cut leaves about 1,030 MB, and the pace takes the rest from updates and PyPI as it does now.
