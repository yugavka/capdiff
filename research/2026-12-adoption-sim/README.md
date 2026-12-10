# Simulated adoption

Replays the config history of public repositories as if each had adopted capdiff, to
check the 1.0 stability promises (no crashes, stable ids, low noise) before any outside
team runs it. Results: [RESULTS.md](RESULTS.md). Scripts: `search.py` (GitHub code
search), `harvest.py` (stratified sample, partial clones in /tmp), `label.py` (commits to
hand-label, shown before any capdiff output), `sim.py` (init + replay), `aggregate.py`
(numbers). `labels.csv` holds hashed repository ids only; no repository is named anywhere
in this folder.
