# Simulated adoption

Replays the config history of public repositories as if each had adopted capdiff, to
check the 1.0 stability promises (no crashes, stable ids, low noise) before any outside
team runs it. Results: [RESULTS.md](RESULTS.md). Scripts: `search.py` (GitHub code
search), `harvest.py` (stratified sample, partial clones in /tmp), `label.py` (commits to
hand-label, shown before any capdiff output), `sim.py` (init + replay), `aggregate.py`
(numbers). `labels.csv` holds the 100 labels in pick order without repository or commit ids
(the joinable copy stayed in /tmp and was deleted); repository ids in the run were salted
hashes with a random, unstored salt. No repository is named or identifiable from this folder.
