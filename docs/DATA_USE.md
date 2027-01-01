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
| before | the old code, interface counters of the whole machine (not the validator's own count) | about 1,500 | about 36 |
| 1 | counters and revision filter | 221 | 5.3 |
| 2 | PyPI documents only for new projects and picked updates; synthetic sources labelled; downloads paced | 89 | 2.1 |
| 3 | PyPI updates at a fifth, no update downloads over 3 MB | 66 | 1.6 |
| 4 | | 72 | 1.7 |
| 5 | feed documents dropped past 400 kB for every name | 95 | 2.3 |
| 6 | names whose document was dropped are remembered for a day; a new PyPI project's project document is not fetched; the same names are not fetched twice | 54 | 1.3 |

In the last window the sources were: npm documents 2.2 MB, PyPI 1.7 MB, package files 1.7 MB (of which 1.2 MB for the synthetic generator), synthetic documents and manifests 1.4 MB, chain 0.5 MB, everything else under 0.1 MB, in 8.7 minutes.

So these short windows suggested an unthrottled demand of about 1.3 GB a day (superseded: the measured day, 551 MB per 24 hours of uptime, is in the next section), a third of it the synthetic generator's, which is not paced because the synthetic pool is 30% of what miners earn. The budget is set at 1 GB, which the pace holds: about 12 MB an hour of the 54 has to give, and it comes from updates to existing packages and from PyPI (about 29 MB an hour of the 54 is sampled updates and PyPI, so roughly two fifths fewer of those), not from new packages and not from the synthetic generator. That was an estimate from short windows that began just after restarts and so ran high; the measured day is in the next section (551 MB per 24 hours of uptime, 55% of the budget, so the pace line was not reached). If the trade is wrong, `--daily-mb` raises it, and `--update-sample` and `--synthetic-per-hour` move the two big shares directly.

## Coverage, against data

- **New packages (first publications):** unchanged. Always fetched while the feed is followed.
- **Updates to existing packages:** the sample is still 5% nominal. What is lost is the part of it that is large (documents over 400 kB, downloads over 3 MB unpacked: the heaviest 10% to 20% of updates by the numbers above) and the part that falls past the day's pace.
- **PyPI updates:** 1% rather than 5%; PyPI new projects unchanged.
- **How much real malware that is:** of 166 npm `MAL-` advisories held, 93 name no version list (the whole package is malicious, so it was malicious from its first release); the other 73 list versions, 36 of them a single one, and the advisory does not say whether that was a first release or an update. At least 56% is therefore a first publication, and at most 44% is an update to an existing package. The updates are sampled at 5% either way, so this cost is a reduction of a sample that was already small, and the large packages that the cap drops are the ones whose maintainers are best known.
- **After a long stop:** releases published while the validator was off are skipped, not replayed. They were missed either way; replaying them downloaded gigabytes for releases already too old to be judged early.

## What the validator's own counters say (17 December, update selection on)

The estimates that stood here (about 800 to 870 MB a day) are replaced by the validator's counters, read by `scripts/measure_traffic_day.py` from `traffic.jsonl` and the current hour, and divided by the time the validator was up in the window (from the gaps `/v1/uptime` reports). Both windows are in `docs/data-use/`; "per day" means 24 hours of uptime, not a calendar day, since the laptop was up 29% of the second window's 82.8 hours.

| MB per 24 hours of uptime | 15 Dec 22:00 to 17 Dec 10:30 UTC, 8.4 hours up, 13 hourly records (the old 5% sample until 09:16 UTC on the 17th, then the new selection) | 13:00 UTC on 17 Dec to 23:47 UTC on 20 Dec, 24.25 hours up, 37 hourly records (the last one partial), the new selection and the catch-up after each stop |
| --- | --- | --- |
| real npm: documents | 739 | 258 |
| real npm: archives | 125 | 86 |
| real npm: changes feed | 10 | 14 |
| PyPI (only watched) | 170 | 22 |
| synthetic generator (documents, archives, changes, OSV; 24 an hour in the second column, 48 in the first until 17 Dec) | 247 | 143 |
| chain and OSV | 60 | 29 |
| **network total** (the figure held to the budget) | **1,350** | **551** |
| miners (on this machine, not network) | 159 | 106 |

What it says, plainly:
- **The steady day is lower than the short windows suggested.** Real npm documents cost 258 MB per 24 hours of uptime over 24.25 hours up, against 579 in the 1.3-hour window and 739 in the 8.4-hour one, and the network total is 551 MB against 1,053 and 1,350. The earlier windows were short and each held restarts and catch-ups (below); this one averages over three days. How much of the difference is the selection and how much is the short windows was not separated further.
- **Demand at full uptime is 551 MB a day against a budget of 1,000 MB (55%).** With the miners, which run on this machine and not on the network, the validator host moves 657 MB. The pace line was not reached: no document or archive was skipped for the budget (`not_downloaded_for_budget` never counted), so the 85% and 100% stops did not act. 541 updates were left undownloaded for their size (over the unpacked-size cap) and 97 document transfers were stopped at the per-document limit on bytes received.
- **The window holds three validator starts, none while up.** The validator was started at 16:11 and 19:45 UTC on 17 December and 08:11 UTC on 20 December, each after the laptop had been off or restarted (the gaps `/v1/uptime` lists), and each time ran the catch-up over the releases it missed (35 packages challenged in the window, 14,053 feed documents read in catch-up). The last hourly record is partial: the hour being counted when the figures were taken.
- **The catch-up** read 2,085 feed rows and 153 package documents in the two passes below: a few hundred kilobytes to a megabyte (documents of a few kB each), too small to separate from the rest. Over the full window it read 122,885 feed rows.

The full day under the selection was taken from 13:00 UTC on 17 December, after the 24-hour catch-up test below (which would otherwise sit in it), once 24 hours of uptime had accumulated: `python scripts/measure_traffic_day.py --since 2026-12-17T13:00:00Z --write docs/data-use/traffic-new-policy.json`, and the right-hand column is that file. Over a window cut with `--until`, the uptime is now counted to the same hour.

### The catch-up, tried on a real stop

The validator was stopped on purpose from 10:11:13 to 10:20:44 UTC on 17 December (9 minutes 31 seconds; the ledger head did not move meanwhile). On return it found itself 2,523 feed changes behind and read them for first releases, then read the same range a second time with a counter on every outcome (the first pass lacked a counter on two of the paths).

| first pass | second pass |
| --- | --- |
| 69 packages at their first revision | 84 (all of the first pass's, with later ones) |
| 47 set aside: nothing in them to run | 8 newly set aside; 53 already set aside |
| 10 first published more than 24 hours ago | 11 |
| 5 no longer served by the registry (404) | 12 |
| 7 on paths the first pass did not count | 0 |
| 0 challenged | 0 challenged |

No advisory was known for any of them at that point, none had its version removed from a document the registry still serves, none had been replaced by npm's security holding package, and none had been unpublished (all four counters read zero). That is a real result about nine and a half minutes of new packages, mostly empty placeholders; the guards are exercised by `tests/test_selection.py`, not by this run. No item has the source `catchup`, so none could have entered a provisional round.

### The catch-up over a full 24 hours

To see the worst case, the same catch-up was queued over the longest range it will read (450,000 feed sequence numbers, a day), with the whole stack pinned to one core. It read about 74,800 feed rows (2,000 to a page) and 7,070 packages at their first revision, and took 36 minutes.

| outcome | packages |
| --- | --- |
| nothing in them to run (set aside) | about 3,280 |
| first published over 24 hours ago | about 3,240 |
| already set aside earlier | about 495 |
| replaced by npm's security holding package | 2 |
| no longer served by the registry (404) | 5 |
| already challenged | 1 |
| advisory known, version removed, unpublished | 0, 0, 0 |
| **challenged** | **8** |

The cost on the wire, read as the excess of the two hourly records it ran in over the neighbouring hours: about 15 MB in all (documents of about 2 kB; the feed pages 2 MB). That is a fifth of what the earlier estimate gave for a stop of this length. The 8 challenged releases have the source `catchup`; none was in a provisional round.

## Email addresses in package metadata

The validator records what the registries publish about each release it challenges. For npm, the publisher and maintainers
are recorded as account names, without addresses. For PyPI, the author field and the description are recorded, and some
maintainers put their email address there. Addresses recorded that way are in older ledger entries, and so they can appear in
the published snapshot, past snapshots included, and in the replay recording; free text such as a description can hold one in either
registry. These addresses are already public on the registries. The ledger is hash-chained, so an old entry cannot be edited
without breaking every entry after it. New entries leave email addresses out of the PyPI author field; descriptions are
recorded as their publisher wrote them.
