# Blind batch 4

57 cases written on 2026-12-10 for the gaps left open after blind batch 3
(`bench/WEAKNESSES.md`): poisoning in newly added tools outside the phrase list
(conditional triggers, other languages, homoglyphs, payloads in parameter names, recipient
redirection, shadowing other tools), Docker credential mounts and host namespaces, read
tools that start to delete or change data, and VS Code terminal auto-approve rules that
match every command. 23 of them are benign look-alikes.

Protocol, as for batch 3:

1. `make_cases.py` wrote `all.json`; both were committed before capdiff ran on any case.
   The capdiff commit at that point is recorded in the commit message.
2. `split.py` (seed 20261212, fixed before the first run) splits each group at random into
   a dev half (`bench/cases/blind4_dev.json`, tuned on) and a held-out half
   (`bench/heldout/blind4.json`).
3. Fixes are written against the dev half only. The held-out half is run once, after the
   code is frozen, and its numbers are reported as they come out.

Caveat: the same author wrote the cases, the gap list and the fixes, so this is weaker
evidence than a batch from someone else (see `bench/external/README.md`).
