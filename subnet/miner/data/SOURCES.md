# Detector data files

| File | What | Source | Licence |
| --- | --- | --- | --- |
| `popular_npm.txt` | First 5,000 names of the npm "high impact" list (most downloaded or most depended on) | [wooorm/npm-high-impact](https://github.com/wooorm/npm-high-impact) `lib/top.js`, fetched 2026-12-11 | MIT, © Titus Wormer |
| `popular_pypi.txt` | 5,000 most downloaded PyPI projects (30 days), names only, PEP 503-normalised | [hugovk/top-pypi-packages](https://github.com/hugovk/top-pypi-packages) dump of 2026-12-01, itself derived from the public PyPI BigQuery dataset | The repository declares no licence. We keep package names only (public facts, no download counts). |
| `model.json` | Trained detector weights | `scripts/train_detector.py` on data from `scripts/build_training_set.py` | MIT (this project) |

The lists are used only to measure name distance (typosquats and impersonation). Refresh them with the URLs above.
