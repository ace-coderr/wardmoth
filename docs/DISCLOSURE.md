# Disclosure and responsible use

## What Wardmoth publishes

For each new npm or PyPI release it samples (only npm is scored; PyPI is monitored), Wardmoth publishes a probability that the release is malicious, with short evidence strings (for example "install hook invokes an interpreter or downloader"), after the challenge deadline. It never publishes package contents, extracted payloads or working indicators beyond what is needed to explain a score.

A probability is an estimate. A high score does not mean a maintainer did something wrong, and a low score does not mean a release is safe. Use it as a second opinion next to your own review, not as a verdict about a person.

## Reporting a suspected malicious package

Miners and users who believe a release is malicious should report it to the registry's security team (npm: `security@npmjs.com`; PyPI: `security@pypi.org`) and to the OpenSSF malicious-packages project. Wardmoth's labels come only from those third parties, so a report is what turns a strong guess into ground truth, and removal protects everyone.

Wardmoth does not take packages down and does not contact maintainers on its own.

## If a score about your package is wrong

Open an issue on the repository with the package, version and the answer id (ledger sequence number) from the dashboard. A false alarm costs the miner that raised it under the scoring rule, which is the intended pressure, but we also want to hear about systematic cases (for example an install script pattern that is common and harmless) so detectors can be fixed. Scores on a release are never edited: the ledger is append-only, and corrections appear as new, later answers.

## Reporting a vulnerability in Wardmoth

Please report it privately first, using GitHub's private vulnerability reporting on the repository. Include what you did, what happened, and the commit you tested. Mechanism attacks (a way to earn without skill) are in scope and welcome: the point of the Attack Lab is to make them cheap to find. We aim to acknowledge within 3 days and will credit reporters who want credit.

In scope: the validator, miner server, protocol, scoring, ledger, API, MCP server and dashboard in this repository. Out of scope: the Bittensor chain itself, npm, PyPI and OSV.

## How packages are handled

Every downloaded archive is treated as hostile. It is fetched with a size cap, extracted into an isolated temporary directory with caps on file count and compression ratio, checked for path traversal, symlinks and special files, read as text, and deleted. Nothing is installed, imported or executed. Details and tests: [FEEDS.md](FEEDS.md), `tests/test_download.py`.

## Data

Wardmoth stores public registry metadata (names, versions, timestamps, maintainer and repository fields the registries already publish), miner answers and ledger entries. It does not collect personal data about users of the API or dashboard beyond what a web server's access log holds.

## Network

The subnet runs on the Bittensor **test** network. No real TAO is used, and the throwaway wallets it uses must never be reused on mainnet.
